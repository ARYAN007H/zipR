use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use rayon::prelude::*;
use zipr_codecs::{
    blake2sp_hash, crc32_hash, ct_eq, decode_bcj_arm, decode_bcj_arm64, decode_bcj_x86,
    decode_delta, decrypt_aes256_cbc_nopad, derive_rar5_keys,
};
use zipr_core::{
    ArchiveContainer, ArchiveSource, CodecId, ExtractOptions, ExtractSummary, FormatId,
    ProgressUpdate, Result, VfsEntry, ZiprError, has_duplicate_target_paths,
    open_target_for_policy, prepare_extract_targets,
};
#[cfg(unix)]
use zipr_core::set_file_permissions_safe;

use crate::bitstream::{BitReader, HuffTable, read_vint};

pub const RAR5_MAGIC: &[u8; 8] = b"Rar!\x1A\x07\x01\x00";

const HDR_MAIN: u64 = 1;
const HDR_FILE: u64 = 2;
const HDR_SERVICE: u64 = 3;
const HDR_CRYPT: u64 = 4;
const HDR_END: u64 = 5;

const HFL_EXTRA: u64 = 0x0001;
const HFL_DATA: u64 = 0x0002;
const HFL_SPLITBEFORE: u64 = 0x0004;
const HFL_SPLITAFTER: u64 = 0x0008;

const FHEXTRA_CRYPT: u64 = 0x01;
const FHEXTRA_HASH: u64 = 0x02;
const FHEXTRA_HTIME: u64 = 0x03;

#[derive(Debug, Clone)]
struct Rar5CryptMeta {
    kdf_count: u8,
    salt: [u8; 16],
    iv: [u8; 16],
    check_value: Option<[u8; 12]>,
}

#[derive(Debug, Clone)]
struct Rar5FileMeta {
    unpacked_size: u64,
    packed_offset: usize,
    packed_size: usize,
    method: u8,
    dict_bits: u32,
    is_solid: bool,
    is_split: bool,
    crc32: Option<u32>,
    blake2sp: Option<[u8; 32]>,
    crypt: Option<Rar5CryptMeta>,
}

#[derive(Debug, Clone)]
struct Rar5FilterOp {
    start_out_pos: usize,
    block_len: usize,
    filter_type: u8,
    channels: usize,
}

pub struct Rar5Container {
    source: ArchiveSource,
    entries: Vec<VfsEntry>,
    metas: Vec<Rar5FileMeta>,
    #[allow(dead_code)]
    header_crypt: Option<Rar5CryptMeta>,
}

impl Rar5Container {
    pub fn open(source: ArchiveSource) -> Result<Self> {
        let bytes = source.as_bytes();
        if bytes.len() < 16 || &bytes[0..8] != RAR5_MAGIC {
            return Err(ZiprError::CorruptHeader("missing RAR5 magic".into()));
        }

        let mut pos = 8usize;
        let mut entries = Vec::new();
        let mut metas = Vec::new();
        let mut header_crypt = None;
        let mut solid_group = 0u32;

        while pos + 7 <= bytes.len() {
            let expected_crc = u32::from_le_bytes(bytes[pos..pos + 4].try_into().expect("4"));
            pos += 4;
            let hdr_size_start = pos;
            let hdr_size = usize::try_from(read_vint(bytes, &mut pos)?)
                .map_err(|_| ZiprError::CorruptHeader("RAR5 header size overflow".into()))?;
            let hdr_body_start = pos;
            let hdr_end = hdr_body_start
                .checked_add(hdr_size)
                .ok_or_else(|| ZiprError::CorruptHeader("RAR5 header size overflow".into()))?;
            if hdr_end > bytes.len() {
                return Err(ZiprError::CorruptHeader("RAR5 header truncated".into()));
            }
            let actual_crc = crc32_hash(&bytes[hdr_size_start..hdr_end]);
            if actual_crc != expected_crc {
                return Err(ZiprError::ChecksumMismatch {
                    entry: "<rar5-header>".into(),
                    expected: format!("{expected_crc:08x}"),
                    actual: format!("{actual_crc:08x}"),
                });
            }

            let htype = read_vint(bytes, &mut pos)?;
            let hflags = read_vint(bytes, &mut pos)?;
            let extra_size = if (hflags & HFL_EXTRA) != 0 {
                usize::try_from(read_vint(bytes, &mut pos)?)
                    .map_err(|_| ZiprError::CorruptHeader("RAR5 extra size overflow".into()))?
            } else {
                0
            };
            let data_size = if (hflags & HFL_DATA) != 0 {
                usize::try_from(read_vint(bytes, &mut pos)?)
                    .map_err(|_| ZiprError::CorruptHeader("RAR5 data size overflow".into()))?
            } else {
                0
            };

            match htype {
                HDR_CRYPT => {
                    let _ver = read_vint(bytes, &mut pos)?;
                    let cflags = read_vint(bytes, &mut pos)?;
                    let kdf = *bytes
                        .get(pos)
                        .ok_or_else(|| ZiprError::CorruptHeader("RAR5 crypt header EOF".into()))?;
                    pos += 1;
                    if pos + 16 > hdr_end {
                        return Err(ZiprError::CorruptHeader("RAR5 crypt salt EOF".into()));
                    }
                    let mut salt = [0u8; 16];
                    salt.copy_from_slice(&bytes[pos..pos + 16]);
                    pos += 16;
                    let check_value = if (cflags & 0x01) != 0 && pos + 12 <= hdr_end {
                        let mut chk = [0u8; 12];
                        chk.copy_from_slice(&bytes[pos..pos + 12]);
                        Some(chk)
                    } else {
                        None
                    };
                    header_crypt = Some(Rar5CryptMeta {
                        kdf_count: kdf,
                        salt,
                        iv: [0u8; 16],
                        check_value,
                    });
                }
                HDR_MAIN | HDR_SERVICE => {}
                HDR_FILE => {
                    let fflags = read_vint(bytes, &mut pos)?;
                    let unpacked_size = read_vint(bytes, &mut pos)?;
                    let attrs = read_vint(bytes, &mut pos)?;
                    let mtime_unix = if (fflags & 0x02) != 0 && pos + 4 <= hdr_end {
                        let m = u32::from_le_bytes(bytes[pos..pos + 4].try_into().expect("4"));
                        pos += 4;
                        Some(m as i64)
                    } else {
                        None
                    };
                    let data_crc = if (fflags & 0x04) != 0 && pos + 4 <= hdr_end {
                        let c = u32::from_le_bytes(bytes[pos..pos + 4].try_into().expect("4"));
                        pos += 4;
                        Some(c)
                    } else {
                        None
                    };
                    let comp_info = read_vint(bytes, &mut pos)?;
                    let _host_os = read_vint(bytes, &mut pos)?;
                    let name_len = usize::try_from(read_vint(bytes, &mut pos)?)
                        .map_err(|_| ZiprError::CorruptHeader("RAR5 filename length overflow".into()))?;
                    let name_end = pos
                        .checked_add(name_len)
                        .ok_or_else(|| ZiprError::CorruptHeader("RAR5 filename overflow".into()))?;
                    if name_end > hdr_end {
                        return Err(ZiprError::CorruptHeader("RAR5 filename truncated".into()));
                    }
                    let raw_name = String::from_utf8_lossy(&bytes[pos..name_end]).into_owned();
                    pos = name_end;

                    // Parse RAR5 extra area blocks (encryption, BLAKE2sp hash, high-precision time)
                    let extra_start = hdr_end.saturating_sub(extra_size);
                    let mut epos = pos.max(extra_start);
                    let mut file_crypt = None;
                    let mut file_blake2sp = None;
                    let mut htime = mtime_unix;
                    while epos < hdr_end {
                        let rec_size = match read_vint(bytes, &mut epos) {
                            Ok(v) => v as usize,
                            Err(_) => break,
                        };
                        let rec_end = epos.saturating_add(rec_size).min(hdr_end);
                        if epos >= rec_end {
                            break;
                        }
                        let rec_type = read_vint(bytes, &mut epos).unwrap_or(0);
                        match rec_type {
                            FHEXTRA_CRYPT => {
                                let _ver = read_vint(bytes, &mut epos).unwrap_or(0);
                                let cflags = read_vint(bytes, &mut epos).unwrap_or(0);
                                if epos < rec_end {
                                    let kdf = bytes[epos];
                                    epos += 1;
                                    if epos + 32 <= rec_end {
                                        let mut salt = [0u8; 16];
                                        let mut iv = [0u8; 16];
                                        salt.copy_from_slice(&bytes[epos..epos + 16]);
                                        iv.copy_from_slice(&bytes[epos + 16..epos + 32]);
                                        epos += 32;
                                        let check_value =
                                            if (cflags & 0x01) != 0 && epos + 12 <= rec_end {
                                                let mut chk = [0u8; 12];
                                                chk.copy_from_slice(&bytes[epos..epos + 12]);
                                                Some(chk)
                                            } else {
                                                None
                                            };
                                        file_crypt = Some(Rar5CryptMeta {
                                            kdf_count: kdf,
                                            salt,
                                            iv,
                                            check_value,
                                        });
                                    }
                                }
                            }
                            FHEXTRA_HASH => {
                                let h_type = read_vint(bytes, &mut epos).unwrap_or(0);
                                if h_type == 0 && epos + 32 <= rec_end {
                                    let mut dig = [0u8; 32];
                                    dig.copy_from_slice(&bytes[epos..epos + 32]);
                                    file_blake2sp = Some(dig);
                                }
                            }
                            FHEXTRA_HTIME => {
                                let tflags = read_vint(bytes, &mut epos).unwrap_or(0);
                                let is_unix = (tflags & 0x01) != 0;
                                if (tflags & 0x02) != 0 {
                                    if is_unix && epos + 4 <= rec_end {
                                        let ts = u32::from_le_bytes(
                                            bytes[epos..epos + 4].try_into().expect("4"),
                                        );
                                        htime = Some(ts as i64);
                                    } else if !is_unix && epos + 8 <= rec_end {
                                        let win_ft = u64::from_le_bytes(
                                            bytes[epos..epos + 8].try_into().expect("8"),
                                        );
                                        let secs = win_ft / 10_000_000;
                                        if let Ok(secs_i64) = i64::try_from(secs) {
                                            htime = secs_i64.checked_sub(11_644_473_600);
                                        }
                                    }
                                }
                            }
                            _ => {}
                        }
                        epos = rec_end;
                    }

                    let is_dir = (fflags & 0x01) != 0;
                    let method = ((comp_info >> 7) & 0x07) as u8;
                    let is_solid = (comp_info & 0x40) != 0;
                    let dict_code = ((comp_info >> 10) & 0x0F) as u32;
                    let dict_bits = 17 + dict_code.min(15);
                    if !is_solid && !is_dir {
                        solid_group += 1;
                    }

                    let id = entries.len() as u64;
                    let mut entry = VfsEntry::from_raw_path(id, &raw_name, is_dir);
                    entry.size = if is_dir { 0 } else { unpacked_size };
                    entry.packed_size = data_size as u64;
                    entry.codec = if method == 0 {
                        CodecId::Store
                    } else {
                        CodecId::Rar5
                    };
                    entry.modified_unix = htime;
                    entry.permissions = Some(attrs as u32);
                    entry.crc32 = data_crc;
                    entry.encrypted = file_crypt.is_some();
                    entry.solid_group = if is_solid { Some(solid_group) } else { None };
                    entry.data_offset = hdr_end as u64;
                    entry.data_len = data_size as u64;

                    entries.push(entry);
                    let is_split = (hflags & (HFL_SPLITBEFORE | HFL_SPLITAFTER)) != 0;
                    metas.push(Rar5FileMeta {
                        unpacked_size,
                        packed_offset: hdr_end,
                        packed_size: data_size,
                        method,
                        dict_bits,
                        is_solid,
                        is_split,
                        crc32: data_crc,
                        blake2sp: file_blake2sp,
                        crypt: file_crypt,
                    });
                }
                HDR_END => {
                    break;
                }
                _ => {}
            }

            pos = hdr_end
                .checked_add(data_size)
                .ok_or_else(|| ZiprError::CorruptHeader("RAR5 data offset overflow".into()))?;
            if pos > bytes.len() {
                break;
            }
        }

        if header_crypt.is_some() && entries.is_empty() {
            return Err(ZiprError::PasswordRequired);
        }
        Ok(Self {
            source,
            entries,
            metas,
            header_crypt,
        })
    }

    fn decode_entry_with_state(
        &self,
        idx: usize,
        password: Option<&str>,
        verify_checksums: bool,
        solid_state: Option<&mut Rar5SolidState>,
        output: &mut Vec<u8>,
    ) -> Result<()> {
        output.clear();
        let meta = self
            .metas
            .get(idx)
            .ok_or_else(|| ZiprError::EntryNotFound(idx.to_string()))?;
        let entry = &self.entries[idx];
        if entry.is_dir {
            return Ok(());
        }
        if meta.is_split {
            return Err(ZiprError::UnsupportedFormat(format!(
                "multi-volume split RAR5 entry '{}' requires all volumes",
                entry.path
            )));
        }
        let bytes = self.source.as_bytes();
        let end = meta
            .packed_offset
            .checked_add(meta.packed_size)
            .ok_or_else(|| ZiprError::CorruptHeader("RAR5 entry data overflow".into()))?;
        if end > bytes.len() {
            return Err(ZiprError::CorruptHeader("RAR5 entry data truncated".into()));
        }
        let raw_slice = &bytes[meta.packed_offset..end];

        let decrypted_buf;
        let payload = if let Some(crypt) = &meta.crypt {
            if crypt.kdf_count > 24 {
                return Err(ZiprError::CorruptHeader(format!(
                    "RAR5 KDF iteration count {} exceeds spec maximum 24",
                    crypt.kdf_count
                )));
            }
            let pw = password.ok_or(ZiprError::PasswordRequired)?;
            let (dk_key, _, psw_check) = derive_rar5_keys(pw, &crypt.salt, crypt.kdf_count);
            if let Some(expected_chk) = crypt.check_value
                && !ct_eq(&psw_check[..8], &expected_chk[..8])
            {
                return Err(ZiprError::InvalidPassword);
            }
            decrypted_buf = decrypt_aes256_cbc_nopad(&dk_key, &crypt.iv, raw_slice)?;
            &decrypted_buf[..]
        } else {
            raw_slice
        };

        if meta.unpacked_size > 2 * 1024 * 1024 * 1024 {
            return Err(ZiprError::Codec {
                codec: "RAR5".into(),
                message: "RAR5 entry unpacked size exceeds 2 GiB safety limit".into(),
            });
        }
        let unpacked_len = usize::try_from(meta.unpacked_size)
            .map_err(|_| ZiprError::CorruptHeader("RAR5 unpacked size overflow".into()))?;
        let max_shift = usize::BITS.saturating_sub(2);
        let dict_size = 1usize << meta.dict_bits.min(max_shift);

        if meta.method == 0 {
            let len = unpacked_len.min(payload.len());
            output.extend_from_slice(&payload[..len]);
            if let Some(st) = solid_state {
                st.window.extend_from_slice(output);
                st.trim_to_dict(dict_size);
            }
        } else if let Some(st) = solid_state {
            st.dict_size = dict_size;
            let base = st.window.len();
            decode_rar5_lzss_with_state(payload, unpacked_len, st, meta.is_solid)?;
            let end_pos = base.saturating_add(unpacked_len).min(st.window.len());
            output.extend_from_slice(&st.window[base..end_pos]);
            st.trim_to_dict(dict_size);
        } else {
            let mut local_state = Rar5SolidState::new(dict_size);
            decode_rar5_lzss_with_state(payload, unpacked_len, &mut local_state, false)?;
            output.extend_from_slice(&local_state.window[..unpacked_len.min(local_state.window.len())]);
        }

        if verify_checksums {
            if let Some(expected_b2) = meta.blake2sp {
                let actual = blake2sp_hash(output);
                if actual != expected_b2 {
                    return Err(ZiprError::ChecksumMismatch {
                        entry: entry.path.clone(),
                        expected: "blake2sp".into(),
                        actual: "mismatch".into(),
                    });
                }
            }
            if let Some(expected_crc) = meta.crc32 {
                let actual = crc32_hash(output);
                if actual != expected_crc {
                    return Err(ZiprError::ChecksumMismatch {
                        entry: entry.path.clone(),
                        expected: format!("{expected_crc:08x}"),
                        actual: format!("{actual:08x}"),
                    });
                }
            }
        }
        output.truncate(unpacked_len);
        Ok(())
    }

    fn decode_single_entry(&self, idx: usize, password: Option<&str>) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.decode_entry_with_state(idx, password, true, None, &mut out)?;
        Ok(out)
    }

    fn solid_chain_anchor(&self, idx: usize) -> usize {
        let mut start = idx;
        while start > 0 && self.metas[start].is_solid {
            start -= 1;
            while start > 0 && self.entries[start].is_dir {
                start -= 1;
            }
        }
        start
    }
}

impl ArchiveContainer for Rar5Container {
    fn format(&self) -> FormatId {
        FormatId::Rar5
    }

    fn source_name(&self) -> &str {
        self.source.name()
    }

    fn entries(&self) -> &[VfsEntry] {
        &self.entries
    }

    fn try_borrow_store_slice(&self, entry_id: u64) -> Option<&[u8]> {
        let idx = entry_id as usize;
        let meta = self.metas.get(idx)?;
        if meta.method != 0 || meta.crypt.is_some() || self.entries[idx].is_dir {
            return None;
        }
        let bytes = self.source.as_bytes();
        let end = meta.packed_offset.checked_add(meta.packed_size)?;
        let len = (meta.unpacked_size as usize).min(meta.packed_size);
        bytes.get(meta.packed_offset..end)?.get(..len)
    }

    fn read_entry_bytes(
        &self,
        entry_id: u64,
        password: Option<&str>,
        max_bytes: Option<usize>,
    ) -> Result<Vec<u8>> {
        let idx = entry_id as usize;
        let meta = self
            .metas
            .get(idx)
            .ok_or_else(|| ZiprError::EntryNotFound(entry_id.to_string()))?;

        // If solid, walk back to non-solid anchor and decode sequentially with persistent dictionary.
        let mut decoded = if meta.is_solid {
            let chain_start = self.solid_chain_anchor(idx);
            let anchor_dict = 1usize << self.metas[chain_start].dict_bits.min(usize::BITS.saturating_sub(2));
            let mut state = Rar5SolidState::new(anchor_dict);
            let mut last = Vec::new();
            for cur in chain_start..=idx {
                if !self.entries[cur].is_dir {
                    self.decode_entry_with_state(cur, password, true, Some(&mut state), &mut last)?;
                }
            }
            last
        } else {
            self.decode_single_entry(idx, password)?
        };

        if let Some(limit) = max_bytes {
            decoded.truncate(limit);
        }
        Ok(decoded)
    }

    fn extract_to(
        &self,
        options: &ExtractOptions,
        progress: Option<&flume::Sender<ProgressUpdate>>,
    ) -> Result<ExtractSummary> {
        let start = Instant::now();
        let (file_targets, dirs_created) = prepare_extract_targets(self.entries(), options)?;

        let total_files = file_targets.len() as u64;
        let total_bytes: u64 = file_targets
            .iter()
            .fold(0u64, |acc, (e, _)| acc.saturating_add(e.size));
        let completed_files = AtomicU64::new(0);
        let processed_bytes = AtomicU64::new(0);
        let skipped = AtomicU64::new(0);
        let files_extracted = AtomicU64::new(0);

        // Map selected entry id -> target path for solid chain reconstruction.
        let mut target_map: std::collections::HashMap<usize, Vec<&Path>> =
            std::collections::HashMap::with_capacity(file_targets.len());
        for (entry, path) in &file_targets {
            target_map
                .entry(entry.id as usize)
                .or_default()
                .push(path.as_path());
        }

        // Partition non-solid standalone entries vs solid chains (anchor + trailing solid entries).
        let mut solid_chain_ranges: Vec<(usize, usize)> = Vec::new();
        let mut in_solid_chain = vec![false; self.metas.len()];
        let mut i = 0usize;
        while i < self.metas.len() {
            if self.entries[i].is_dir {
                i += 1;
                continue;
            }
            // Look ahead past dirs to see if the next file is solid.
            let mut next_file = i + 1;
            while next_file < self.metas.len() && self.entries[next_file].is_dir {
                next_file += 1;
            }
            if next_file < self.metas.len() && self.metas[next_file].is_solid {
                let chain_start = i;
                let mut chain_end = next_file;
                let mut probe = next_file + 1;
                while probe < self.metas.len() {
                    if self.entries[probe].is_dir {
                        probe += 1;
                        continue;
                    }
                    if self.metas[probe].is_solid {
                        chain_end = probe;
                        probe += 1;
                    } else {
                        break;
                    }
                }
                let any_selected = (chain_start..=chain_end).any(|k| target_map.contains_key(&k));
                if any_selected {
                    solid_chain_ranges.push((chain_start, chain_end));
                }
                for flag in &mut in_solid_chain[chain_start..=chain_end] {
                    *flag = true;
                }
                i = chain_end + 1;
            } else {
                i += 1;
            }
        }

        let non_solid: Vec<(&VfsEntry, &Path)> = file_targets
            .iter()
            .filter(|(e, _)| !in_solid_chain[e.id as usize])
            .map(|(e, p)| (*e, p.as_path()))
            .collect();

        let write_buf = |entry: &VfsEntry, target_ref: &Path, data: &[u8]| -> Result<()> {
            let Some(mut f) = open_target_for_policy(target_ref, options.conflict)? else {
                skipped.fetch_add(1, Ordering::Relaxed);
                return Ok(());
            };
            f.write_all(data)?;
            #[cfg(unix)]
            if options.preserve_permissions
                && let Some(mode) = entry.permissions
            {
                set_file_permissions_safe(&f, mode);
            }
            let len = data.len() as u64;
            let done_b = processed_bytes.fetch_add(len, Ordering::Relaxed) + len;
            let done_f = completed_files.fetch_add(1, Ordering::Relaxed) + 1;
            files_extracted.fetch_add(1, Ordering::Relaxed);
            if let Some(tx) = progress
                && (done_f.is_multiple_of(64) || done_f == total_files)
            {
                let _ = tx.try_send(ProgressUpdate {
                    completed_files: done_f,
                    total_files,
                    processed_bytes: done_b,
                    total_bytes,
                    current_entry: entry.path.clone(),
                });
            }
            Ok(())
        };

        let write_non_solid = |entry: &VfsEntry, target_ref: &Path, scratch: &mut Vec<u8>| -> Result<()> {
            if options.cancel_flag.load(Ordering::Relaxed) {
                return Err(ZiprError::Cancelled);
            }
            if let Some(slice) = self.try_borrow_store_slice(entry.id) {
                if options.verify_checksums {
                    let meta = &self.metas[entry.id as usize];
                    if let Some(expected_b2) = meta.blake2sp
                        && blake2sp_hash(slice) != expected_b2
                    {
                        return Err(ZiprError::ChecksumMismatch {
                            entry: entry.path.clone(),
                            expected: "blake2sp".into(),
                            actual: "mismatch".into(),
                        });
                    }
                    if let Some(expected_crc) = meta.crc32 {
                        let actual = crc32_hash(slice);
                        if actual != expected_crc {
                            return Err(ZiprError::ChecksumMismatch {
                                entry: entry.path.clone(),
                                expected: format!("{expected_crc:08x}"),
                                actual: format!("{actual:08x}"),
                            });
                        }
                    }
                }
                return write_buf(entry, target_ref, slice);
            }
            self.decode_entry_with_state(
                entry.id as usize,
                options.password.as_deref(),
                options.verify_checksums,
                None,
                scratch,
            )?;
            write_buf(entry, target_ref, scratch)
        };

        let run_solid_chain = |(chain_start, chain_end): &(usize, usize)| -> Result<()> {
            let anchor_dict =
                1usize << self.metas[*chain_start].dict_bits.min(usize::BITS.saturating_sub(2));
            let mut state = Rar5SolidState::new(anchor_dict);
            let mut scratch = Vec::<u8>::with_capacity(1024 * 1024);
            for cur in *chain_start..=*chain_end {
                if options.cancel_flag.load(Ordering::Relaxed) {
                    return Err(ZiprError::Cancelled);
                }
                if self.entries[cur].is_dir {
                    continue;
                }
                let targets = target_map.get(&cur);
                let should_verify = options.verify_checksums && targets.is_some();
                self.decode_entry_with_state(
                    cur,
                    options.password.as_deref(),
                    should_verify,
                    Some(&mut state),
                    &mut scratch,
                )?;
                if let Some(paths) = targets {
                    for &t in paths {
                        write_buf(&self.entries[cur], t, &scratch)?;
                    }
                }
            }
            Ok(())
        };

        let dup_targets = has_duplicate_target_paths(&file_targets);
        let (res_non_solid, res_solid) = rayon::join(
            || -> Result<()> {
                if dup_targets {
                    let mut scratch = Vec::<u8>::with_capacity(1024 * 1024);
                    for &(e, t) in &non_solid {
                        write_non_solid(e, t, &mut scratch)?;
                    }
                    Ok(())
                } else {
                    non_solid.par_iter().try_for_each_init(
                        || Vec::<u8>::with_capacity(1024 * 1024),
                        |scratch, (e, t)| write_non_solid(e, t, scratch),
                    )
                }
            },
            || -> Result<()> {
                if dup_targets {
                    for range in &solid_chain_ranges {
                        run_solid_chain(range)?;
                    }
                    Ok(())
                } else {
                    solid_chain_ranges.par_iter().try_for_each(run_solid_chain)
                }
            },
        );
        res_non_solid?;
        res_solid?;

        Ok(ExtractSummary {
            files_extracted: files_extracted.load(Ordering::Relaxed),
            dirs_created,
            bytes_written: processed_bytes.load(Ordering::Relaxed),
            skipped: skipped.load(Ordering::Relaxed),
            elapsed_ms: start.elapsed().as_millis() as u64,
        })
    }
}

/// Persistent sliding-window & Huffman state for RAR5 solid archive chains.
struct Rar5SolidState {
    window: Vec<u8>,
    dist_hist: [usize; 4],
    last_len: usize,
    block_tables: Option<Rar5Tables>,
    dict_size: usize,
}

impl Rar5SolidState {
    fn new(dict_size: usize) -> Self {
        Self {
            window: Vec::new(),
            dist_hist: [0usize; 4],
            last_len: 0,
            block_tables: None,
            dict_size,
        }
    }

    fn trim_to_dict(&mut self, dict_size: usize) {
        let cap = dict_size.max(4096);
        if self.window.len() > cap.saturating_mul(2) {
            let drop = self.window.len() - cap;
            self.window.drain(0..drop);
        }
    }
}

/// Clean-room RAR5 Huffman + LZSS block decoder written strictly from the published RAR5 specification.
#[cfg(test)]
fn decode_rar5_lzss(input: &[u8], expected_size: usize, dict_size: usize) -> Result<Vec<u8>> {
    let mut state = Rar5SolidState::new(dict_size);
    decode_rar5_lzss_with_state(input, expected_size, &mut state, false)?;
    Ok(state.window)
}

fn decode_rar5_lzss_with_state(
    input: &[u8],
    expected_size: usize,
    state: &mut Rar5SolidState,
    preserve_state: bool,
) -> Result<()> {
    if expected_size == 0 {
        return Ok(());
    }
    if !preserve_state {
        state.dist_hist = [0usize; 4];
        state.last_len = 0;
        state.block_tables = None;
    }
    let start_out = state.window.len();
    let max_out_len = start_out
        .checked_add(expected_size)
        .ok_or_else(|| ZiprError::Codec {
            codec: "RAR5".into(),
            message: "RAR5 output size overflow".into(),
        })?;
    let reserve_cap = expected_size
        .min(input.len().saturating_mul(256).max(4096))
        .min(64 * 1024 * 1024);
    state.window.reserve(reserve_cap);

    let out = &mut state.window;
    let dict_size = state.dict_size;
    let dist_hist = &mut state.dist_hist;
    let last_len = &mut state.last_len;
    let mut br = BitReader::new(input);
    let mut filters: Vec<Rar5FilterOp> = Vec::new();
    let input_total_bits = input.len().saturating_mul(8);

    'block_loop: while out.len() < max_out_len {
        br.align_byte();
        let flags = br.read_bits(8)? as u8;
        let bit_size = ((flags & 0x07) + 1) as usize;
        let byte_count = ((flags >> 3) & 0x03) + 1;
        if byte_count > 3 {
            return Err(ZiprError::CorruptHeader(
                "RAR5 block header byte count exceeds 3".into(),
            ));
        }
        let is_last_block = (flags & 0x40) != 0;
        let table_present = (flags & 0x80) != 0;
        let saved_checksum = br.read_bits(8)? as u8;

        let mut block_size = 0usize;
        let mut calc_check = 0x5Au8 ^ flags;
        for i in 0..byte_count {
            let b = br.read_bits(8)? as u8;
            calc_check ^= b;
            block_size |= (b as usize) << (i * 8);
        }
        if block_size == 0 {
            return Err(ZiprError::CorruptHeader(
                "RAR5 block header reports zero block_size".into(),
            ));
        }
        if calc_check != saved_checksum {
            return Err(ZiprError::ChecksumMismatch {
                entry: "<rar5-block>".into(),
                expected: format!("{saved_checksum:02x}"),
                actual: format!("{calc_check:02x}"),
            });
        }

        let block_start_bit = br.bit_position();
        let block_total_bits = block_size.saturating_sub(1).saturating_mul(8).saturating_add(bit_size);
        let block_end_bit = block_start_bit
            .saturating_add(block_total_bits)
            .min(input_total_bits);

        if table_present {
            state.block_tables = Some(read_rar5_tables(&mut br)?);
        }
        let tables = state.block_tables.as_ref().ok_or_else(|| ZiprError::Codec {
            codec: "RAR5".into(),
            message: "RAR5 block missing Huffman tables".into(),
        })?;

        while out.len() < max_out_len && br.bit_position() < block_end_bit {
            let sym = tables.main.decode(&mut br)? as usize;
            if sym < 256 {
                out.push(sym as u8);
            } else if sym == 256 {
                // Embedded filter descriptor in RAR5 stream
                let block_start_delta = read_vint_bits(&mut br)? as usize;
                let block_length = read_vint_bits(&mut br)? as usize;
                let filter_type = br.read_bits(3)? as u8;
                let channels = if filter_type == 0 {
                    (br.read_bits(5)? as usize) + 1
                } else {
                    1
                };
                filters.push(Rar5FilterOp {
                    start_out_pos: out.len().saturating_add(block_start_delta),
                    block_len: block_length,
                    filter_type,
                    channels,
                });
            } else if sym == 257 {
                // Repeat previous match distance & length
                copy_match(out, dist_hist[0], *last_len, dict_size, max_out_len)?;
            } else if sym < 262 {
                let d_idx = sym - 258;
                let dist = dist_hist[d_idx];
                match d_idx {
                    0 => {}
                    1 => {
                        dist_hist[1] = dist_hist[0];
                        dist_hist[0] = dist;
                    }
                    2 => {
                        dist_hist[2] = dist_hist[1];
                        dist_hist[1] = dist_hist[0];
                        dist_hist[0] = dist;
                    }
                    _ => {
                        dist_hist[3] = dist_hist[2];
                        dist_hist[2] = dist_hist[1];
                        dist_hist[1] = dist_hist[0];
                        dist_hist[0] = dist;
                    }
                }
                let len = decode_rar5_length(&tables.len, &mut br)?;
                *last_len = len;
                copy_match(out, dist, len, dict_size, max_out_len)?;
            } else {
                let mut len = slot_to_length(sym - 262, &mut br)?;
                let dist_slot = tables.dist.decode(&mut br)? as usize;
                let dist = if dist_slot < 4 {
                    dist_slot + 1
                } else {
                    let extra = (dist_slot - 2) >> 1;
                    if extra > 30 {
                        return Err(ZiprError::Codec {
                            codec: "RAR5".into(),
                            message: "RAR5 distance extra bits overflow".into(),
                        });
                    }
                    let base = (2 | (dist_slot & 1)) << extra;
                    if extra >= 4 {
                        let hi = br.read_bits((extra - 4) as u8)? as usize;
                        let lo = tables.low_dist.decode(&mut br)? as usize;
                        base.saturating_add(hi << 4).saturating_add(lo).saturating_add(1)
                    } else {
                        let lo = br.read_bits(extra as u8)? as usize;
                        base.saturating_add(lo).saturating_add(1)
                    }
                };
                if dist > 0x100 {
                    len = len.saturating_add(1);
                    if dist > 0x2000 {
                        len = len.saturating_add(1);
                        if dist > 0x40000 {
                            len = len.saturating_add(1);
                        }
                    }
                }
                dist_hist[3] = dist_hist[2];
                dist_hist[2] = dist_hist[1];
                dist_hist[1] = dist_hist[0];
                dist_hist[0] = dist;
                *last_len = len;
                copy_match(out, dist, len, dict_size, max_out_len)?;
            }
        }

        if is_last_block {
            break 'block_loop;
        }
    }

    for f in filters {
        let end = f.start_out_pos.saturating_add(f.block_len).min(out.len());
        if f.start_out_pos < end {
            let ip_base = f.start_out_pos.saturating_sub(start_out) as u32;
            let slice = &mut out[f.start_out_pos..end];
            match f.filter_type {
                0 => decode_delta(slice, f.channels),
                1 | 2 => decode_bcj_x86(slice, ip_base),
                3 => decode_bcj_arm(slice, ip_base),
                4 => decode_bcj_arm64(slice, ip_base),
                _ => {}
            }
        }
    }

    Ok(())
}

struct Rar5Tables {
    main: HuffTable,
    dist: HuffTable,
    low_dist: HuffTable,
    len: HuffTable,
}

fn read_rar5_tables(br: &mut BitReader<'_>) -> Result<Rar5Tables> {
    let mut bit_lengths = [0u8; 20];
    let mut i = 0usize;
    while i < 20 {
        let len = br.read_bits(4)? as u8;
        if len == 15 {
            let zero_cnt = br.read_bits(4)? as usize;
            if zero_cnt == 0 {
                bit_lengths[i] = 15;
                i += 1;
            } else {
                let count = (zero_cnt + 2).min(20 - i);
                for _ in 0..count {
                    bit_lengths[i] = 0;
                    i += 1;
                }
            }
        } else {
            bit_lengths[i] = len;
            i += 1;
        }
    }

    let pre = HuffTable::from_lengths(&bit_lengths)?;
    const TOTAL_SYMS: usize = 306 + 64 + 16 + 44;
    let mut all_lens = [0u8; TOTAL_SYMS];
    let mut idx = 0usize;
    while idx < TOTAL_SYMS {
        let sym = pre.decode(br)? as usize;
        if sym < 16 {
            all_lens[idx] = sym as u8;
            idx += 1;
        } else if sym == 16 || sym == 17 {
            let rep = if sym == 16 {
                br.read_bits(3)? as usize + 3
            } else {
                br.read_bits(7)? as usize + 11
            };
            let prev = if idx > 0 { all_lens[idx - 1] } else { 0 };
            for _ in 0..rep.min(TOTAL_SYMS - idx) {
                all_lens[idx] = prev;
                idx += 1;
            }
        } else {
            let rep = if sym == 18 {
                br.read_bits(3)? as usize + 3
            } else {
                br.read_bits(7)? as usize + 11
            };
            for _ in 0..rep.min(TOTAL_SYMS - idx) {
                all_lens[idx] = 0;
                idx += 1;
            }
        }
    }

    Ok(Rar5Tables {
        main: HuffTable::from_lengths(&all_lens[0..306])?,
        dist: HuffTable::from_lengths(&all_lens[306..370])?,
        low_dist: HuffTable::from_lengths(&all_lens[370..386])?,
        len: HuffTable::from_lengths(&all_lens[386..430])?,
    })
}

fn read_vint_bits(br: &mut BitReader<'_>) -> Result<u64> {
    let byte_count = (br.read_bits(2)? + 1) as usize;
    let mut val = 0u64;
    for i in 0..byte_count {
        val |= (br.read_bits(8)? as u64) << (i * 8);
    }
    Ok(val)
}

fn decode_rar5_length(tbl: &HuffTable, br: &mut BitReader<'_>) -> Result<usize> {
    let sym = tbl.decode(br)? as usize;
    slot_to_length(sym, br)
}

fn slot_to_length(slot: usize, br: &mut BitReader<'_>) -> Result<usize> {
    if slot < 8 {
        return Ok(slot + 2);
    }
    let extra = (slot / 4).saturating_sub(1);
    if extra > 24 {
        return Err(ZiprError::Codec {
            codec: "RAR5".into(),
            message: "RAR5 length slot extra bits overflow".into(),
        });
    }
    let base = ((4 + (slot & 3)) << extra) + 2;
    let add = br.read_bits(extra as u8)? as usize;
    Ok(base.saturating_add(add))
}

#[inline(always)]
fn copy_match(
    out: &mut Vec<u8>,
    dist: usize,
    len: usize,
    dict_size: usize,
    max_out_len: usize,
) -> Result<()> {
    if dist == 0 || dist > out.len() || dist > dict_size {
        return Err(ZiprError::Codec {
            codec: "RAR5".into(),
            message: format!("invalid LZSS back-reference dist={dist}, out={}", out.len()),
        });
    }
    if out.len().checked_add(len).is_none_or(|end| end > max_out_len) {
        return Err(ZiprError::Codec {
            codec: "RAR5".into(),
            message: format!("LZSS match len={len} exceeds expected unpacked limit {max_out_len}"),
        });
    }
    let start = out.len() - dist;
    if dist >= len {
        // Non-overlapping match: pure memcpy
        out.extend_from_within(start..start + len);
    } else if dist == 1 {
        // Run-length byte repeat: pure memset
        let byte = out[start];
        out.resize(out.len() + len, byte);
    } else {
        // Overlapping copy via geometric doubling (O(log(len/dist)) memcpys)
        let mut remaining = len;
        let mut avail = dist;
        while remaining > 0 {
            let take = remaining.min(avail);
            out.extend_from_within(start..start + take);
            remaining -= take;
            avail += take;
        }
    }
    Ok(())
}

// Keep Arc used without warnings if needed by caller
pub fn open_rar5_arc(source: ArchiveSource) -> Result<Arc<dyn ArchiveContainer>> {
    Ok(Arc::new(Rar5Container::open(source)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct BitWriter {
        bytes: Vec<u8>,
        cur: u8,
        used: u8,
    }

    impl BitWriter {
        fn new() -> Self {
            Self {
                bytes: Vec::new(),
                cur: 0,
                used: 0,
            }
        }
        fn write_bits(&mut self, val: u32, n: u8) {
            for shift in (0..n).rev() {
                let bit = ((val >> shift) & 1) as u8;
                self.cur = (self.cur << 1) | bit;
                self.used += 1;
                if self.used == 8 {
                    self.bytes.push(self.cur);
                    self.cur = 0;
                    self.used = 0;
                }
            }
        }
        fn finish(mut self) -> (Vec<u8>, usize) {
            let bit_size = if self.used == 0 { 8 } else { self.used as usize };
            if self.used > 0 {
                self.cur <<= 8 - self.used;
                self.bytes.push(self.cur);
            }
            (self.bytes, bit_size)
        }
    }

    #[test]
    fn decode_compressed_rar5_block_with_checksum() {
        // Build minimal canonical pre-code: sym 0 (len 2), sym 1 (len 2), sym 18 (len 2), sym 19 (len 2)
        // Codes: 0->00, 1->01, 18->10, 19->11
        let mut bw = BitWriter::new();
        for s in 0..20usize {
            let l = if matches!(s, 0 | 1 | 18 | 19) { 2 } else { 0 };
            bw.write_bits(l, 4);
        }
        // Encode 430 symbol lengths: first 256 literals all length 8 -> we just set 'A' (65) and 'B' (66) to len 1!
        // Zero 65 times via sym 18 (rep=3..10): 65 = 10*6 + 5 => write sym 19?
        // Actually sym 19 takes 7 bits (rep 11..138): zero 65 = 11 + 54 => sym 19 (11), 54 (7 bits)
        bw.write_bits(3, 2); // sym 19 (zeros 11..138)
        bw.write_bits(65 - 11, 7);
        bw.write_bits(1, 2); // sym 1 (len 1 for 'A'=65)
        bw.write_bits(1, 2); // sym 1 (len 1 for 'B'=66)
        // Remaining zeros: 430 - 67 = 363 = 138 + 138 + 87
        bw.write_bits(3, 2);
        bw.write_bits(127, 7); // 138
        bw.write_bits(3, 2);
        bw.write_bits(127, 7); // 138
        bw.write_bits(3, 2);
        bw.write_bits(87 - 11, 7);
        // Payload: 'A' (bit 0), 'B' (bit 1), 'A' (bit 0) -> "ABA"
        bw.write_bits(0, 1);
        bw.write_bits(1, 1);
        bw.write_bits(0, 1);

        let (payload, bit_size) = bw.finish();
        let block_size = payload.len();
        let flags: u8 = 0x80 | 0x40 | ((bit_size as u8 - 1) & 7); // byte_count = 1 (bits 3..4 = 0)
        let checksum = 0x5Au8 ^ flags ^ (block_size as u8);
        let mut full = vec![flags, checksum, block_size as u8];
        full.extend_from_slice(&payload);

        let decoded = decode_rar5_lzss(&full, 3, 1 << 17).unwrap();
        assert_eq!(decoded, b"ABA");
    }

    #[test]
    fn copy_match_overlapping_geometric_doubling() {
        let mut out: Vec<u8> = (0..254u8).collect();
        let dist = 113;
        let len = 340;
        let mut expected = out.clone();
        for _ in 0..len {
            let b = expected[expected.len() - dist];
            expected.push(b);
        }
        copy_match(&mut out, dist, len, 1 << 20, 1 << 20).unwrap();
        assert_eq!(out, expected);
    }

    #[test]
    fn rar5_rejects_oversized_lzss_match_and_malformed_headers() {
        let mut out = vec![b'A'; 64];
        // Excess match beyond max_out_len must return Err cleanly without OOM
        assert!(copy_match(&mut out, 1, 1024, 1 << 17, 128).is_err());
        // Corrupt RAR5 archive payloads never panic
        for junk in [
            b"Rar!\x1A\x07\x01\x00".to_vec(),
            b"Rar!\x1A\x07\x01\x00\x00\x00\x00\x00\xff\xff\xff\xff".to_vec(),
        ] {
            assert!(Rar5Container::open(ArchiveSource::from_bytes("bad.rar", junk)).is_err());
        }
    }

    #[test]
    fn rar5_solid_state_preserves_window_across_files() {
        // First file emits "ABAB", second solid file copies 4 bytes from dist=4 using repeat-dist.
        let mut bw1 = BitWriter::new();
        for s in 0..20usize {
            let l = if matches!(s, 0 | 1 | 18 | 19) { 2 } else { 0 };
            bw1.write_bits(l, 4);
        }
        // Main table: 'A'(65)=len1, 'B'(66)=len1; rest 0
        bw1.write_bits(3, 2);
        bw1.write_bits(65 - 11, 7);
        bw1.write_bits(1, 2);
        bw1.write_bits(1, 2);
        bw1.write_bits(3, 2);
        bw1.write_bits(127, 7);
        bw1.write_bits(3, 2);
        bw1.write_bits(127, 7);
        bw1.write_bits(3, 2);
        bw1.write_bits(87 - 11, 7);
        bw1.write_bits(0, 1); // 'A'
        bw1.write_bits(1, 1); // 'B'
        bw1.write_bits(0, 1); // 'A'
        bw1.write_bits(1, 1); // 'B'
        let (p1, bs1) = bw1.finish();
        let f1: u8 = 0x80 | 0x40 | ((bs1 as u8 - 1) & 7);
        let c1 = 0x5Au8 ^ f1 ^ (p1.len() as u8);
        let mut b1 = vec![f1, c1, p1.len() as u8];
        b1.extend_from_slice(&p1);

        let mut st = Rar5SolidState::new(1 << 17);
        decode_rar5_lzss_with_state(&b1, 4, &mut st, false).unwrap();
        assert_eq!(st.window, b"ABAB");

        // Second solid block reuses table (table_present=0) and emits "BA"
        let mut bw2 = BitWriter::new();
        bw2.write_bits(1, 1); // 'B'
        bw2.write_bits(0, 1); // 'A'
        let (p2, bs2) = bw2.finish();
        let f2: u8 = 0x40 | ((bs2 as u8 - 1) & 7);
        let c2 = 0x5Au8 ^ f2 ^ (p2.len() as u8);
        let mut b2 = vec![f2, c2, p2.len() as u8];
        b2.extend_from_slice(&p2);
        decode_rar5_lzss_with_state(&b2, 2, &mut st, true).unwrap();
        assert_eq!(st.window, b"ABABBA");
    }
}
