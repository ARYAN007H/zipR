use std::borrow::Cow;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;

use rayon::prelude::*;
use zipr_codecs::codecs::MAX_DECOMPRESS_LIMIT;
use zipr_codecs::{
    blake2sp_hash, crc32_hash, ct_eq, decode_rar5_arm, decode_rar5_delta, decode_rar5_e8,
    decrypt_aes256_cbc_nopad, derive_rar5_keys, rar5_hash_mac_blake2sp, rar5_hash_mac_crc32,
};
#[cfg(unix)]
use zipr_core::set_file_permissions_safe;
use zipr_core::{
    ArchiveContainer, ArchiveSource, BombGuard, BombLimits, CodecId, ExtractOptions,
    ExtractSummary, FormatId, OpenedTarget, OutputCacheFlusher, ProgressUpdate, Result, VfsEntry,
    ZiprError, has_duplicate_target_paths, open_target_for_policy_checked, prepare_extract_targets,
    set_file_mtime_safe, should_drop_source_cache,
};

use crate::bitstream::{BitReader, HuffTable, read_vint};

pub const RAR5_MAGIC: &[u8; 8] = b"Rar!\x1A\x07\x01\x00";

const HDR_MAIN: u64 = 1;
const HDR_FILE: u64 = 2;
const HDR_SERVICE: u64 = 3;
const HDR_CRYPT: u64 = 4;
const HDR_END: u64 = 5;

const HFL_EXTRA: u64 = 0x0001;
const HFL_DATA: u64 = 0x0002;
#[allow(dead_code)]
const HFL_SKIPIFUNKNOWN: u64 = 0x0004;
const HFL_SPLITBEFORE: u64 = 0x0008;
const HFL_SPLITAFTER: u64 = 0x0010;

const FHEXTRA_CRYPT: u64 = 0x0001;
const FHEXTRA_HASH: u64 = 0x0002;
const FHEXTRA_HTIME: u64 = 0x0003;
const FHEXTRA_CRYPT_PSWCHECK: u64 = 0x0001;
const FHEXTRA_CRYPT_HASHMAC: u64 = 0x0002;
const CHFL_CRYPT_PSWCHECK: u64 = 0x0001;
const MAX_RAR5_HEADER_SIZE: usize = 2 * 1024 * 1024;
const MAX_RAR5_FILTER_BLOCK_SIZE: usize = 4 * 1024 * 1024;
const MAX_RAR5_FILTERS: usize = 8192;

#[derive(Debug, Clone)]
struct Rar5CryptMeta {
    kdf_count: u8,
    salt: [u8; 16],
    iv: [u8; 16],
    check_value: Option<[u8; 12]>,
    use_hash_mac: bool,
}

#[derive(Debug, Clone)]
struct Rar5FileMeta {
    unpacked_size: u64,
    packed_offset: usize,
    packed_size: usize,
    /// Continuation segments `(vol_idx, offset, size)` for multi-volume `.partN.rar` entries.
    extra_segments: Vec<(usize, usize, usize)>,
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
    file_offset: usize,
    block_len: usize,
    filter_type: u8,
    channels: usize,
}

pub struct Rar5Container {
    source: ArchiveSource,
    /// Additional volume sources (`part2`, `part3`, ...), indexed at `vol_idx - 1`.
    extra_volumes: Vec<ArchiveSource>,
    entries: Vec<VfsEntry>,
    metas: Vec<Rar5FileMeta>,
    #[allow(dead_code)]
    header_crypt: Option<Rar5CryptMeta>,
}

/// Parses `<prefix>.part<digits>.rar` (case-insensitive), returning `(parent, prefix, number, width)`.
pub fn parse_rar_part_path(path: &Path) -> Option<(PathBuf, String, usize, usize)> {
    let fname = path.file_name()?.to_str()?;
    let lower = fname.to_ascii_lowercase();
    let stem_lower = lower.strip_suffix(".rar")?;
    let part_pos = stem_lower.rfind(".part")?;
    let digits_str = &fname[part_pos + 5..fname.len() - 4];
    if digits_str.is_empty() || !digits_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let num = digits_str.parse::<usize>().ok()?;
    let width = digits_str.len();
    let prefix = fname[..part_pos].to_string();
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    Some((parent, prefix, num, width))
}

fn discover_rar_next_volume_path(
    parent: &Path,
    prefix: &str,
    part_num: usize,
    width: usize,
) -> PathBuf {
    parent.join(format!("{prefix}.part{part_num:0width$}.rar"))
}

impl Rar5Container {
    pub fn open(source: ArchiveSource) -> Result<Self> {
        Self::open_with_password(source, None)
    }

    /// Opens a RAR5 archive from disk, auto-discovering consecutive non-symlink
    /// `.part1.rar` / `.part01.rar` / `.part001.rar` multi-volume siblings.
    pub fn open_path(path: &Path, password: Option<&str>) -> Result<Self> {
        let first = ArchiveSource::open_file(path)?;
        if let Some((parent, prefix, start_num, width)) = parse_rar_part_path(path)
            && start_num == 1
        {
            let mut extra_volumes = Vec::new();
            let mut next_num = 2usize;
            while next_num <= 99_999 {
                let cand = discover_rar_next_volume_path(&parent, &prefix, next_num, width);
                let meta = match fs::symlink_metadata(&cand) {
                    Ok(m) => m,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                    Err(e) => return Err(ZiprError::Io(e)),
                };
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(ZiprError::PathTraversal(cand));
                }
                extra_volumes.push(ArchiveSource::open_file(&cand)?);
                next_num += 1;
            }
            let expected_missing =
                discover_rar_next_volume_path(&parent, &prefix, next_num, width);
            return Self::open_volumes_with_password(
                first,
                extra_volumes,
                Some(&expected_missing),
                password,
            );
        }
        Self::open_with_password(first, password)
    }

    pub fn open_with_password(source: ArchiveSource, password: Option<&str>) -> Result<Self> {
        Self::open_volumes_with_password(source, Vec::new(), None, password)
    }

    fn open_volumes_with_password(
        source: ArchiveSource,
        extra_volumes: Vec<ArchiveSource>,
        next_missing_hint: Option<&Path>,
        password: Option<&str>,
    ) -> Result<Self> {
        let mut entries: Vec<VfsEntry> = Vec::new();
        let mut metas: Vec<Rar5FileMeta> = Vec::new();
        let mut header_crypt = None;
        let mut solid_group = 0u32;
        let mut pending_split: Option<(usize, String)> = None;

        let total_vols = 1 + extra_volumes.len();
        for vol_idx in 0..total_vols {
            let vol_source = if vol_idx == 0 {
                &source
            } else {
                &extra_volumes[vol_idx - 1]
            };
            let bytes = vol_source.as_bytes();
            if bytes.len() < 16 || &bytes[0..8] != RAR5_MAGIC {
                return Err(ZiprError::CorruptHeader(format!(
                    "missing RAR5 magic in volume '{}'",
                    vol_source.name()
                )));
            }

            let mut pos = 8usize;
            let mut header_key: Option<[u8; 32]> = None;

            while pos < bytes.len() {
                let mut decrypted_header = None;
                let (mut hdr_cursor, hdr_end, data_offset) = if let Some(hkey) = header_key {
                    if pos.checked_add(32).is_none_or(|end| end > bytes.len()) {
                        return Err(ZiprError::CorruptHeader(
                            "RAR5 encrypted header truncated".into(),
                        ));
                    }
                    let mut iv = [0u8; 16];
                    iv.copy_from_slice(&bytes[pos..pos + 16]);
                    let ct_start = pos + 16;
                    let first_block =
                        decrypt_aes256_cbc_nopad(&hkey, &iv, &bytes[ct_start..ct_start + 16])?;
                    let expected_crc =
                        u32::from_le_bytes(first_block[0..4].try_into().expect("4"));
                    let mut size_cursor = 4usize;
                    let hdr_size = usize::try_from(
                        read_vint(&first_block, &mut size_cursor)
                            .map_err(|_| ZiprError::InvalidPassword)?,
                    )
                    .map_err(|_| ZiprError::InvalidPassword)?;
                    let hdr_body_start = size_cursor;
                    let plain_end = hdr_body_start
                        .checked_add(hdr_size)
                        .filter(|&end| end <= MAX_RAR5_HEADER_SIZE)
                        .ok_or(ZiprError::InvalidPassword)?;
                    let enc_hdr_len = plain_end
                        .checked_next_multiple_of(16)
                        .ok_or(ZiprError::InvalidPassword)?;
                    let ct_end = ct_start
                        .checked_add(enc_hdr_len)
                        .filter(|&end| end <= bytes.len())
                        .ok_or(ZiprError::InvalidPassword)?;
                    let plain = if enc_hdr_len == 16 {
                        first_block
                    } else {
                        decrypt_aes256_cbc_nopad(&hkey, &iv, &bytes[ct_start..ct_end])?
                    };
                    if crc32_hash(&plain[4..plain_end]) != expected_crc {
                        return Err(ZiprError::InvalidPassword);
                    }
                    decrypted_header = Some(plain);
                    (hdr_body_start, plain_end, ct_end)
                } else {
                    if pos.checked_add(7).is_none_or(|end| end > bytes.len()) {
                        break;
                    }
                    let expected_crc =
                        u32::from_le_bytes(bytes[pos..pos + 4].try_into().expect("4"));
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
                    if hdr_end.saturating_sub(hdr_size_start) > MAX_RAR5_HEADER_SIZE {
                        return Err(ZiprError::CorruptHeader(
                            "RAR5 header exceeds 2 MiB safety limit".into(),
                        ));
                    }
                    let actual_crc = crc32_hash(&bytes[hdr_size_start..hdr_end]);
                    if actual_crc != expected_crc {
                        return Err(ZiprError::ChecksumMismatch {
                            entry: "<rar5-header>".into(),
                            expected: format!("{expected_crc:08x}"),
                            actual: format!("{actual_crc:08x}"),
                        });
                    }
                    (hdr_body_start, hdr_end, hdr_end)
                };
                let header_bytes = &decrypted_header.as_deref().unwrap_or(bytes)[..hdr_end];

                let htype = read_vint(header_bytes, &mut hdr_cursor)?;
                let hflags = read_vint(header_bytes, &mut hdr_cursor)?;
                let extra_size = if (hflags & HFL_EXTRA) != 0 {
                    usize::try_from(read_vint(header_bytes, &mut hdr_cursor)?)
                        .map_err(|_| ZiprError::CorruptHeader("RAR5 extra size overflow".into()))?
                } else {
                    0
                };
                let data_size = if (hflags & HFL_DATA) != 0 {
                    usize::try_from(read_vint(header_bytes, &mut hdr_cursor)?)
                        .map_err(|_| ZiprError::CorruptHeader("RAR5 data size overflow".into()))?
                } else {
                    0
                };

                match htype {
                    HDR_CRYPT => {
                        let _ver = read_vint(header_bytes, &mut hdr_cursor)?;
                        let cflags = read_vint(header_bytes, &mut hdr_cursor)?;
                        let kdf = *header_bytes.get(hdr_cursor).ok_or_else(|| {
                            ZiprError::CorruptHeader("RAR5 crypt header EOF".into())
                        })?;
                        hdr_cursor += 1;
                        if hdr_cursor.checked_add(16).is_none_or(|end| end > hdr_end) {
                            return Err(ZiprError::CorruptHeader("RAR5 crypt salt EOF".into()));
                        }
                        let mut salt = [0u8; 16];
                        salt.copy_from_slice(&header_bytes[hdr_cursor..hdr_cursor + 16]);
                        hdr_cursor += 16;
                        let check_value = if (cflags & CHFL_CRYPT_PSWCHECK) != 0 {
                            if hdr_cursor.checked_add(12).is_none_or(|end| end > hdr_end) {
                                return Err(ZiprError::CorruptHeader(
                                    "RAR5 crypt password check truncated".into(),
                                ));
                            }
                            let mut chk = [0u8; 12];
                            chk.copy_from_slice(&header_bytes[hdr_cursor..hdr_cursor + 12]);
                            Some(chk)
                        } else {
                            None
                        };
                        if kdf > 24 {
                            return Err(ZiprError::CorruptHeader(format!(
                                "RAR5 KDF iteration count {kdf} exceeds spec maximum 24"
                            )));
                        }
                        let pw = password.ok_or(ZiprError::PasswordRequired)?;
                        let (dk_key, _, psw_check) = derive_rar5_keys(pw, &salt, kdf)?;
                        if let Some(expected_chk) = check_value
                            && !ct_eq(&psw_check, &expected_chk)
                        {
                            return Err(ZiprError::InvalidPassword);
                        }
                        header_key = Some(dk_key);
                        header_crypt = Some(Rar5CryptMeta {
                            kdf_count: kdf,
                            salt,
                            iv: [0u8; 16],
                            check_value,
                            use_hash_mac: false,
                        });
                    }
                    HDR_MAIN | HDR_SERVICE => {}
                    HDR_FILE => {
                        let fflags = read_vint(header_bytes, &mut hdr_cursor)?;
                        let unpacked_size = read_vint(header_bytes, &mut hdr_cursor)?;
                        let attrs = read_vint(header_bytes, &mut hdr_cursor)?;
                        let mtime_unix = if (fflags & 0x02) != 0 {
                            if hdr_cursor.checked_add(4).is_none_or(|end| end > hdr_end) {
                                return Err(ZiprError::CorruptHeader(
                                    "RAR5 file header mtime truncated".into(),
                                ));
                            }
                            let m = u32::from_le_bytes(
                                header_bytes[hdr_cursor..hdr_cursor + 4]
                                    .try_into()
                                    .expect("4"),
                            );
                            hdr_cursor += 4;
                            Some(m as i64)
                        } else {
                            None
                        };
                        let data_crc = if (fflags & 0x04) != 0 {
                            if hdr_cursor.checked_add(4).is_none_or(|end| end > hdr_end) {
                                return Err(ZiprError::CorruptHeader(
                                    "RAR5 file header data CRC32 truncated".into(),
                                ));
                            }
                            let c = u32::from_le_bytes(
                                header_bytes[hdr_cursor..hdr_cursor + 4]
                                    .try_into()
                                    .expect("4"),
                            );
                            hdr_cursor += 4;
                            Some(c)
                        } else {
                            None
                        };
                        let comp_info = read_vint(header_bytes, &mut hdr_cursor)?;
                        let host_os = read_vint(header_bytes, &mut hdr_cursor)?;
                        let name_len = usize::try_from(read_vint(header_bytes, &mut hdr_cursor)?)
                            .map_err(|_| {
                                ZiprError::CorruptHeader("RAR5 filename length overflow".into())
                            })?;
                        let name_end = hdr_cursor.checked_add(name_len).ok_or_else(|| {
                            ZiprError::CorruptHeader("RAR5 filename overflow".into())
                        })?;
                        if name_end > hdr_end {
                            return Err(ZiprError::CorruptHeader("RAR5 filename truncated".into()));
                        }
                        let raw_name =
                            String::from_utf8_lossy(&header_bytes[hdr_cursor..name_end])
                                .into_owned();
                        hdr_cursor = name_end;

                        // Parse RAR5 extra area blocks (encryption, BLAKE2sp hash, high-precision time)
                        let extra_start = hdr_end.saturating_sub(extra_size);
                        let mut epos = hdr_cursor.max(extra_start);
                        let mut file_crypt = None;
                        let mut file_blake2sp = None;
                        let mut htime = mtime_unix;
                        while epos < hdr_end {
                            let rec_size = usize::try_from(read_vint(header_bytes, &mut epos)?)
                                .map_err(|_| {
                                    ZiprError::CorruptHeader("RAR5 extra record size overflow".into())
                                })?;
                            let rec_end = epos
                                .checked_add(rec_size)
                                .filter(|&end| end <= hdr_end)
                                .ok_or_else(|| {
                                    ZiprError::CorruptHeader("RAR5 extra record truncated".into())
                                })?;
                            if epos >= rec_end {
                                break;
                            }
                            let rec_bytes = &header_bytes[..rec_end];
                            let rec_type = read_vint(rec_bytes, &mut epos)?;
                            match rec_type {
                                FHEXTRA_CRYPT => {
                                    let _ver = read_vint(rec_bytes, &mut epos)?;
                                    let cflags = read_vint(rec_bytes, &mut epos)?;
                                    let kdf = *rec_bytes.get(epos).ok_or_else(|| {
                                        ZiprError::CorruptHeader(
                                            "RAR5 file crypt KDF count truncated".into(),
                                        )
                                    })?;
                                    epos += 1;
                                    if epos.checked_add(32).is_none_or(|end| end > rec_end) {
                                        return Err(ZiprError::CorruptHeader(
                                            "RAR5 file crypt salt/IV truncated".into(),
                                        ));
                                    }
                                    let mut salt = [0u8; 16];
                                    let mut iv = [0u8; 16];
                                    salt.copy_from_slice(&rec_bytes[epos..epos + 16]);
                                    iv.copy_from_slice(&rec_bytes[epos + 16..epos + 32]);
                                    epos += 32;
                                    let check_value = if (cflags & FHEXTRA_CRYPT_PSWCHECK) != 0 {
                                        if epos.checked_add(12).is_none_or(|end| end > rec_end) {
                                            return Err(ZiprError::CorruptHeader(
                                                "RAR5 file crypt password check truncated".into(),
                                            ));
                                        }
                                        let mut chk = [0u8; 12];
                                        chk.copy_from_slice(&rec_bytes[epos..epos + 12]);
                                        Some(chk)
                                    } else {
                                        None
                                    };
                                    file_crypt = Some(Rar5CryptMeta {
                                        kdf_count: kdf,
                                        salt,
                                        iv,
                                        check_value,
                                        use_hash_mac: (cflags & FHEXTRA_CRYPT_HASHMAC) != 0,
                                    });
                                }
                                FHEXTRA_HASH => {
                                    let h_type = read_vint(rec_bytes, &mut epos)?;
                                    if h_type == 0 {
                                        if epos.checked_add(32).is_none_or(|end| end > rec_end) {
                                            return Err(ZiprError::CorruptHeader(
                                                "RAR5 file BLAKE2sp hash truncated".into(),
                                            ));
                                        }
                                        let mut dig = [0u8; 32];
                                        dig.copy_from_slice(&rec_bytes[epos..epos + 32]);
                                        file_blake2sp = Some(dig);
                                    }
                                }
                                FHEXTRA_HTIME => {
                                    let tflags = read_vint(rec_bytes, &mut epos)?;
                                    let is_unix = (tflags & 0x01) != 0;
                                    if (tflags & 0x02) != 0 {
                                        if is_unix
                                            && epos.checked_add(4).is_some_and(|end| end <= rec_end)
                                        {
                                            let ts = u32::from_le_bytes(
                                                rec_bytes[epos..epos + 4]
                                                    .try_into()
                                                    .expect("4"),
                                            );
                                            htime = Some(ts as i64);
                                        } else if !is_unix
                                            && epos.checked_add(8).is_some_and(|end| end <= rec_end)
                                        {
                                            let win_ft = u64::from_le_bytes(
                                                rec_bytes[epos..epos + 8]
                                                    .try_into()
                                                    .expect("8"),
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

                        let split_before = (hflags & HFL_SPLITBEFORE) != 0;
                        let split_after = (hflags & HFL_SPLITAFTER) != 0;
                        let seg_end = data_offset.checked_add(data_size).ok_or_else(|| {
                            ZiprError::CorruptHeader("RAR5 segment offset overflow".into())
                        })?;
                        if seg_end > bytes.len() {
                            return Err(ZiprError::CorruptHeader(format!(
                                "RAR5 segment truncated in volume '{}'",
                                vol_source.name()
                            )));
                        }

                        if split_before
                            && let Some((open_idx, ref open_name)) = pending_split
                            && *open_name == raw_name
                        {
                            metas[open_idx]
                                .extra_segments
                                .push((vol_idx, data_offset, data_size));
                            entries[open_idx].packed_size = entries[open_idx]
                                .packed_size
                                .saturating_add(data_size as u64);
                            entries[open_idx].data_len = entries[open_idx]
                                .data_len
                                .saturating_add(data_size as u64);
                            if data_crc.is_some() {
                                metas[open_idx].crc32 = data_crc;
                                entries[open_idx].crc32 = data_crc;
                            }
                            if file_blake2sp.is_some() {
                                metas[open_idx].blake2sp = file_blake2sp;
                            }
                            if !split_after {
                                metas[open_idx].is_split = false;
                                pending_split = None;
                            }
                            pos = seg_end;
                            continue;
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
                        entry.permissions = if host_os == 1 { Some(attrs as u32) } else { None };
                        entry.crc32 = data_crc;
                        entry.encrypted = file_crypt.is_some();
                        entry.solid_group = if is_solid { Some(solid_group) } else { None };
                        entry.data_offset = data_offset as u64;
                        entry.data_len = data_size as u64;

                        let is_split = split_before || split_after;
                        let extra_segments = if vol_idx > 0 {
                            vec![(vol_idx, data_offset, data_size)]
                        } else {
                            Vec::new()
                        };
                        let (packed_offset, packed_size) = if vol_idx == 0 {
                            (data_offset, data_size)
                        } else {
                            (0, 0)
                        };

                        entries.push(entry);
                        metas.push(Rar5FileMeta {
                            unpacked_size,
                            packed_offset,
                            packed_size,
                            extra_segments,
                            method,
                            dict_bits,
                            is_solid,
                            is_split,
                            crc32: data_crc,
                            blake2sp: file_blake2sp,
                            crypt: file_crypt,
                        });
                        if split_after {
                            pending_split = Some((id as usize, raw_name));
                        }
                    }
                    HDR_END => {
                        break;
                    }
                    _ => {}
                }

                pos = data_offset
                    .checked_add(data_size)
                    .ok_or_else(|| ZiprError::CorruptHeader("RAR5 data offset overflow".into()))?;
                if pos > bytes.len() {
                    break;
                }
            }
        }

        if let Some((_, open_name)) = pending_split
            && let Some(missing_path) = next_missing_hint
        {
            return Err(ZiprError::CorruptHeader(format!(
                "missing next RAR5 volume '{}' required for split entry '{open_name}'",
                missing_path.display()
            )));
        }

        Ok(Self {
            source,
            extra_volumes,
            entries,
            metas,
            header_crypt,
        })
    }

    fn volume_source(&self, vol_idx: usize) -> Result<&ArchiveSource> {
        if vol_idx == 0 {
            Ok(&self.source)
        } else {
            self.extra_volumes.get(vol_idx - 1).ok_or_else(|| {
                ZiprError::CorruptHeader(format!("missing RAR5 volume index {vol_idx}"))
            })
        }
    }

    fn raw_payload_total_len(&self, meta: &Rar5FileMeta) -> Result<usize> {
        let mut total = meta.packed_size;
        for &(_, _, seg_len) in &meta.extra_segments {
            total = total.checked_add(seg_len).ok_or_else(|| {
                ZiprError::CorruptHeader("RAR5 multi-volume segment size overflow".into())
            })?;
        }
        Ok(total)
    }

    fn gather_raw_payload_capped(
        &self,
        meta: &Rar5FileMeta,
        entry_path: &str,
        max_len: Option<usize>,
    ) -> Result<Cow<'_, [u8]>> {
        if meta.extra_segments.is_empty() {
            let bytes = self.source.as_bytes();
            let end = meta
                .packed_offset
                .checked_add(meta.packed_size)
                .ok_or_else(|| ZiprError::CorruptHeader("RAR5 entry data overflow".into()))?;
            if end > bytes.len() {
                return Err(ZiprError::CorruptHeader("RAR5 entry data truncated".into()));
            }
            let take = max_len.map_or(meta.packed_size, |cap| meta.packed_size.min(cap));
            return Ok(Cow::Borrowed(
                &bytes[meta.packed_offset..meta.packed_offset + take],
            ));
        }

        let total = self.raw_payload_total_len(meta)?;
        let need = max_len.map_or(total, |cap| total.min(cap));
        if need > MAX_DECOMPRESS_LIMIT {
            return Err(ZiprError::Codec {
                codec: "RAR5".into(),
                message: format!(
                    "multi-volume RAR5 entry '{entry_path}' exceeds 2 GiB safety limit"
                ),
            });
        }
        let mut buf = Vec::with_capacity(need);
        if meta.packed_size > 0 && buf.len() < need {
            let bytes = self.source.as_bytes();
            let end = meta
                .packed_offset
                .checked_add(meta.packed_size)
                .ok_or_else(|| ZiprError::CorruptHeader("RAR5 entry data overflow".into()))?;
            if end > bytes.len() {
                return Err(ZiprError::CorruptHeader("RAR5 entry data truncated".into()));
            }
            let take = meta.packed_size.min(need - buf.len());
            buf.extend_from_slice(&bytes[meta.packed_offset..meta.packed_offset + take]);
            if should_drop_source_cache(self.source.len(), take) {
                self.source.advise_dontneed(meta.packed_offset, take);
            }
        }
        for &(vol_idx, seg_off, seg_len) in &meta.extra_segments {
            if buf.len() >= need {
                break;
            }
            let vsrc = self.volume_source(vol_idx)?;
            let vbytes = vsrc.as_bytes();
            let end = seg_off
                .checked_add(seg_len)
                .ok_or_else(|| ZiprError::CorruptHeader("RAR5 segment offset overflow".into()))?;
            if end > vbytes.len() {
                return Err(ZiprError::CorruptHeader(format!(
                    "RAR5 segment truncated in volume '{}'",
                    vsrc.name()
                )));
            }
            let take = seg_len.min(need - buf.len());
            buf.extend_from_slice(&vbytes[seg_off..seg_off + take]);
            if should_drop_source_cache(vsrc.len(), take) {
                vsrc.advise_dontneed(seg_off, take);
            }
        }
        Ok(Cow::Owned(buf))
    }

    fn advise_meta_dontneed(&self, meta: &Rar5FileMeta) {
        if meta.packed_size > 0 && should_drop_source_cache(self.source.len(), meta.packed_size) {
            self.source.advise_dontneed(meta.packed_offset, meta.packed_size);
        }
        for &(vol_idx, seg_off, seg_len) in &meta.extra_segments {
            if let Ok(vsrc) = self.volume_source(vol_idx)
                && should_drop_source_cache(vsrc.len(), seg_len)
            {
                vsrc.advise_dontneed(seg_off, seg_len);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn decode_entry_with_state(
        &self,
        idx: usize,
        password: Option<&str>,
        verify_checksums: bool,
        mut solid_state: Option<&mut Rar5SolidState>,
        output: &mut Vec<u8>,
        cancel_flag: Option<&AtomicBool>,
        bomb_guard: Option<&BombGuard>,
        preview_limit: Option<usize>,
        capture_output: bool,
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
        if cancel_flag.is_some_and(|f| f.load(Ordering::Relaxed)) {
            return Err(ZiprError::Cancelled);
        }
        if meta.is_split {
            return Err(ZiprError::UnsupportedFormat(format!(
                "multi-volume split RAR5 entry '{}' requires all volumes",
                entry.path
            )));
        }
        if meta.unpacked_size > MAX_DECOMPRESS_LIMIT as u64 {
            return Err(ZiprError::Codec {
                codec: "RAR5".into(),
                message: "RAR5 entry unpacked size exceeds 2 GiB safety limit".into(),
            });
        }
        let unpacked_len = usize::try_from(meta.unpacked_size)
            .map_err(|_| ZiprError::CorruptHeader("RAR5 unpacked size overflow".into()))?;
        let target_len = preview_limit.map_or(unpacked_len, |limit| unpacked_len.min(limit));
        let is_truncated_preview = preview_limit.is_some() && target_len < unpacked_len;
        let effective_verify = verify_checksums && !is_truncated_preview && capture_output;

        let mut dk_key_opt = None;
        let mut hash_key = None;
        if let Some(crypt) = &meta.crypt {
            if crypt.kdf_count > 24 {
                return Err(ZiprError::CorruptHeader(format!(
                    "RAR5 KDF iteration count {} exceeds spec maximum 24",
                    crypt.kdf_count
                )));
            }
            let pw = password.ok_or(ZiprError::PasswordRequired)?;
            let (dk_key, dk_hash, psw_check) = derive_rar5_keys(pw, &crypt.salt, crypt.kdf_count)?;
            if let Some(expected_chk) = crypt.check_value
                && !ct_eq(&psw_check, &expected_chk)
            {
                return Err(ZiprError::InvalidPassword);
            }
            hash_key = if crypt.use_hash_mac {
                Some(dk_hash)
            } else {
                None
            };
            dk_key_opt = Some(dk_key);
        }

        if let Some(guard) = bomb_guard
            && !is_truncated_preview
        {
            if let Some(max_bytes) = guard.limits().max_total_bytes
                && meta.unpacked_size > max_bytes
            {
                return Err(ZiprError::CorruptHeader(format!(
                    "extraction bomb limit exceeded: entry '{}' unpacked size {} > max {max_bytes}",
                    entry.path, meta.unpacked_size
                )));
            }
            guard.check_ratio(&entry.path, meta.unpacked_size, entry.packed_size)?;
        }

        let max_shift = usize::BITS.saturating_sub(2);
        let dict_size = 1usize << meta.dict_bits.min(max_shift);

        if meta.method == 0 {
            let raw_total_len = self.raw_payload_total_len(meta)?;
            if (raw_total_len as u64) < meta.unpacked_size {
                return Err(ZiprError::CorruptHeader(format!(
                    "RAR5 stored entry '{}' truncated: expected {}, got {}",
                    entry.path, unpacked_len, raw_total_len
                )));
            }
            let raw_cap = if meta.crypt.is_some() {
                if !raw_total_len.is_multiple_of(16) {
                    return Err(ZiprError::Codec {
                        codec: "AES-256-CBC".into(),
                        message: "ciphertext length is not a 16-byte block multiple".into(),
                    });
                }
                if is_truncated_preview {
                    Some(
                        target_len
                            .checked_next_multiple_of(16)
                            .ok_or_else(|| {
                                ZiprError::CorruptHeader("RAR5 preview size overflow".into())
                            })?
                            .min(raw_total_len),
                    )
                } else {
                    None
                }
            } else if is_truncated_preview {
                Some(target_len)
            } else {
                None
            };
            if is_truncated_preview && target_len == 0 {
                return Ok(());
            }
            let raw_cow = self.gather_raw_payload_capped(meta, &entry.path, raw_cap)?;
            let raw_slice = raw_cow.as_ref();
            let decrypted_buf;
            let payload = if let (Some(crypt), Some(dk_key)) = (&meta.crypt, &dk_key_opt) {
                decrypted_buf = decrypt_aes256_cbc_nopad(dk_key, &crypt.iv, raw_slice)?;
                &decrypted_buf[..]
            } else {
                raw_slice
            };
            if payload.len() < target_len {
                return Err(ZiprError::CorruptHeader(format!(
                    "RAR5 stored entry '{}' truncated: expected {}, got {}",
                    entry.path,
                    target_len,
                    payload.len()
                )));
            }
            if let Some(st) = solid_state.as_deref_mut() {
                if !meta.is_solid {
                    st.dict_size = dict_size;
                    st.window.clear();
                } else {
                    st.dict_size = st.dict_size.max(dict_size);
                }
            }
            let mut written = 0u64;
            for chunk in payload[..target_len].chunks(256 * 1024) {
                if cancel_flag.is_some_and(|f| f.load(Ordering::Relaxed)) {
                    return Err(ZiprError::Cancelled);
                }
                if let Some(guard) = bomb_guard {
                    let next_total = written.saturating_add(chunk.len() as u64);
                    guard.record_bytes(chunk.len() as u64)?;
                    guard.check_ratio(&entry.path, next_total, entry.packed_size)?;
                }
                if capture_output {
                    output.extend_from_slice(chunk);
                }
                if let Some(st) = solid_state.as_deref_mut() {
                    st.window.extend_from_slice(chunk);
                }
                written = written.saturating_add(chunk.len() as u64);
            }
            if let Some(st) = solid_state.as_deref_mut()
                && !is_truncated_preview
            {
                st.trim_to_dict(st.dict_size);
            }
        } else {
            if is_truncated_preview && target_len == 0 {
                return Ok(());
            }
            let raw_cow = self.gather_raw_payload_capped(meta, &entry.path, None)?;
            let raw_slice = raw_cow.as_ref();
            let decrypted_buf;
            let payload = if let (Some(crypt), Some(dk_key)) = (&meta.crypt, &dk_key_opt) {
                decrypted_buf = decrypt_aes256_cbc_nopad(dk_key, &crypt.iv, raw_slice)?;
                &decrypted_buf[..]
            } else {
                raw_slice
            };

            if let Some(st) = solid_state.as_deref_mut() {
                if !meta.is_solid {
                    st.dict_size = dict_size;
                    st.window.clear();
                } else {
                    st.dict_size = st.dict_size.max(dict_size);
                }
                let base = st.window.len();
                let (filters, stopped_early) = decode_rar5_lzss_with_state_guarded(
                    payload,
                    unpacked_len,
                    st,
                    meta.is_solid,
                    cancel_flag,
                    bomb_guard,
                    Some(&entry.path),
                    entry.packed_size,
                    preview_limit,
                )?;
                let produced = st.window.len().saturating_sub(base);
                if !stopped_early && produced != unpacked_len {
                    return Err(ZiprError::Codec {
                        codec: "RAR5".into(),
                        message: format!(
                            "RAR5 LZSS stream for '{}' produced {produced} bytes, expected {unpacked_len}",
                            entry.path
                        ),
                    });
                }
                if capture_output {
                    let end_pos = base.saturating_add(target_len).min(st.window.len());
                    output.extend_from_slice(&st.window[base..end_pos]);
                    apply_rar5_filters_for_len(output, &filters, stopped_early)?;
                }
                if !is_truncated_preview {
                    st.trim_to_dict(st.dict_size);
                }
            } else {
                let mut local_state = Rar5SolidState::new(dict_size);
                std::mem::swap(&mut local_state.window, output);
                local_state.window.clear();
                let res = decode_rar5_lzss_with_state_guarded(
                    payload,
                    unpacked_len,
                    &mut local_state,
                    false,
                    cancel_flag,
                    bomb_guard,
                    Some(&entry.path),
                    entry.packed_size,
                    preview_limit,
                );
                std::mem::swap(&mut local_state.window, output);
                let (filters, stopped_early) = res?;
                if !stopped_early && output.len() != unpacked_len {
                    return Err(ZiprError::Codec {
                        codec: "RAR5".into(),
                        message: format!(
                            "RAR5 LZSS stream for '{}' produced {} bytes, expected {unpacked_len}",
                            entry.path,
                            output.len()
                        ),
                    });
                }
                output.truncate(target_len.min(output.len()));
                if capture_output {
                    apply_rar5_filters_for_len(output, &filters, stopped_early)?;
                }
            }
        }

        if effective_verify {
            if let Some(expected_b2) = meta.blake2sp {
                let raw_b2 = blake2sp_hash(output);
                let actual = if let Some(hk) = hash_key.as_ref() {
                    rar5_hash_mac_blake2sp(hk, &raw_b2)
                } else {
                    raw_b2
                };
                if !ct_eq(&actual, &expected_b2) {
                    return Err(ZiprError::ChecksumMismatch {
                        entry: entry.path.clone(),
                        expected: "blake2sp".into(),
                        actual: "mismatch".into(),
                    });
                }
            }
            if let Some(expected_crc) = meta.crc32 {
                let raw_crc = crc32_hash(output);
                let actual = if let Some(hk) = hash_key.as_ref() {
                    rar5_hash_mac_crc32(hk, raw_crc)
                } else {
                    raw_crc
                };
                if actual != expected_crc {
                    return Err(ZiprError::ChecksumMismatch {
                        entry: entry.path.clone(),
                        expected: format!("{expected_crc:08x}"),
                        actual: format!("{actual:08x}"),
                    });
                }
            }
        }
        if capture_output {
            output.truncate(target_len);
        }
        self.advise_meta_dontneed(meta);
        Ok(())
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
        if meta.method != 0
            || meta.crypt.is_some()
            || meta.is_split
            || !meta.extra_segments.is_empty()
            || (meta.packed_size as u64) < meta.unpacked_size
            || self.entries[idx].is_dir
        {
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

        let full_entry = max_bytes.is_none_or(|limit| (limit as u64) >= meta.unpacked_size);
        let preview_limit = if full_entry { None } else { max_bytes };
        let mut out = Vec::new();

        // If solid and compressed, walk back to non-solid anchor and replay sequentially with BombGuard.
        if meta.is_solid && meta.method != 0 {
            let chain_start = self.solid_chain_anchor(idx);
            let anchor_dict = 1usize
                << self.metas[chain_start]
                    .dict_bits
                    .min(usize::BITS.saturating_sub(2));
            let replay_guard = BombGuard::new(BombLimits {
                max_total_bytes: Some(MAX_DECOMPRESS_LIMIT as u64),
                ..BombLimits::default()
            });
            let mut state = Rar5SolidState::new(anchor_dict);
            for cur in chain_start..idx {
                if !self.entries[cur].is_dir {
                    self.decode_entry_with_state(
                        cur,
                        password,
                        false,
                        Some(&mut state),
                        &mut out,
                        None,
                        Some(&replay_guard),
                        None,
                        false,
                    )?;
                }
            }
            self.decode_entry_with_state(
                idx,
                password,
                full_entry,
                Some(&mut state),
                &mut out,
                None,
                Some(&replay_guard),
                preview_limit,
                true,
            )?;
        } else {
            self.decode_entry_with_state(
                idx,
                password,
                full_entry,
                None,
                &mut out,
                None,
                None,
                preview_limit,
                true,
            )?;
        }
        Ok(out)
    }

    fn write_entry_to(
        &self,
        entry_id: u64,
        password: Option<&str>,
        limits: &BombLimits,
        cancel_flag: Option<&AtomicBool>,
        out: &mut dyn Write,
    ) -> Result<u64> {
        let idx = entry_id as usize;
        let meta = self
            .metas
            .get(idx)
            .ok_or_else(|| ZiprError::EntryNotFound(entry_id.to_string()))?;
        let entry = &self.entries[idx];
        if entry.is_dir {
            return Ok(0);
        }
        let default_cancel = AtomicBool::new(false);
        let cancel = cancel_flag.unwrap_or(&default_cancel);
        if cancel.load(Ordering::Relaxed) {
            return Err(ZiprError::Cancelled);
        }
        let guard = BombGuard::new(*limits);
        guard.record_file()?;

        // Zero-copy streaming fast path for unencrypted single-volume Store entries.
        if let Some(slice) = self.try_borrow_store_slice(entry_id) {
            if let Some(max_b) = limits.max_total_bytes
                && (slice.len() as u64) > max_b
            {
                return Err(ZiprError::CorruptHeader(format!(
                    "extraction bomb limit exceeded: entry '{}' size {} > max {max_b}",
                    entry.path,
                    slice.len()
                )));
            }
            guard.check_ratio(&entry.path, slice.len() as u64, entry.packed_size)?;
            let chunk_size = 256 * 1024usize;
            let drop_cache = should_drop_source_cache(self.source.len(), slice.len());
            let mut crc_hasher = meta.crc32.map(|_| crc32fast::Hasher::new());
            let mut total = 0u64;
            for (chunk_idx, chunk) in slice.chunks(chunk_size).enumerate() {
                if cancel.load(Ordering::Relaxed) {
                    return Err(ZiprError::Cancelled);
                }
                let next_total = total.saturating_add(chunk.len() as u64);
                guard.record_bytes(chunk.len() as u64)?;
                guard.check_ratio(&entry.path, next_total, entry.packed_size)?;
                if let Some(h) = crc_hasher.as_mut() {
                    h.update(chunk);
                }
                out.write_all(chunk)?;
                total = next_total;
                if drop_cache && (chunk_idx + 1).is_multiple_of(16) {
                    let off = meta.packed_offset + (chunk_idx + 1).saturating_sub(16) * chunk_size;
                    self.source.advise_dontneed(off, 16 * chunk_size);
                }
            }
            if let (Some(exp), Some(h)) = (meta.crc32, crc_hasher) {
                let actual = h.finalize();
                if actual != exp {
                    return Err(ZiprError::ChecksumMismatch {
                        entry: entry.path.clone(),
                        expected: format!("{exp:08x}"),
                        actual: format!("{actual:08x}"),
                    });
                }
            }
            if let Some(expected_b2) = meta.blake2sp
                && !ct_eq(&blake2sp_hash(slice), &expected_b2)
            {
                return Err(ZiprError::ChecksumMismatch {
                    entry: entry.path.clone(),
                    expected: "blake2sp".into(),
                    actual: "mismatch".into(),
                });
            }
            if drop_cache {
                self.source.advise_dontneed(meta.packed_offset, slice.len());
            }
            return Ok(total);
        }

        let mut decoded = Vec::new();
        if meta.is_solid && meta.method != 0 {
            let chain_start = self.solid_chain_anchor(idx);
            let anchor_dict = 1usize
                << self.metas[chain_start]
                    .dict_bits
                    .min(usize::BITS.saturating_sub(2));
            let mut state = Rar5SolidState::new(anchor_dict);
            for cur in chain_start..idx {
                if cancel.load(Ordering::Relaxed) {
                    return Err(ZiprError::Cancelled);
                }
                if !self.entries[cur].is_dir {
                    self.decode_entry_with_state(
                        cur,
                        password,
                        false,
                        Some(&mut state),
                        &mut decoded,
                        Some(cancel),
                        Some(&guard),
                        None,
                        false,
                    )?;
                }
            }
            self.decode_entry_with_state(
                idx,
                password,
                true,
                Some(&mut state),
                &mut decoded,
                Some(cancel),
                Some(&guard),
                None,
                true,
            )?;
        } else {
            self.decode_entry_with_state(
                idx,
                password,
                true,
                None,
                &mut decoded,
                Some(cancel),
                Some(&guard),
                None,
                true,
            )?;
        }
        let mut total = 0u64;
        for chunk in decoded.chunks(256 * 1024) {
            if cancel.load(Ordering::Relaxed) {
                return Err(ZiprError::Cancelled);
            }
            out.write_all(chunk)?;
            total = total.saturating_add(chunk.len() as u64);
        }
        Ok(total)
    }

    /// Zero-disk integrity verification across all entries, reusing solid windows
    /// in a single pass per solid group and never retaining prior entry buffers.
    fn verify_all(&self, password: Option<&str>) -> Result<(u64, u64)> {
        let verified_files = AtomicU64::new(0);
        let verified_bytes = AtomicU64::new(0);

        let mut solid_chain_ranges: Vec<(usize, usize)> = Vec::new();
        let mut in_solid_chain = vec![false; self.metas.len()];
        let mut i = 0usize;
        while i < self.metas.len() {
            if self.entries[i].is_dir {
                i += 1;
                continue;
            }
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
                solid_chain_ranges.push((chain_start, chain_end));
                for flag in &mut in_solid_chain[chain_start..=chain_end] {
                    *flag = true;
                }
                i = chain_end + 1;
            } else {
                i += 1;
            }
        }

        let non_solid: Vec<usize> = (0..self.metas.len())
            .filter(|&idx| !self.entries[idx].is_dir && !in_solid_chain[idx])
            .collect();

        let (res_non_solid, res_solid) = rayon::join(
            || -> Result<()> {
                non_solid.par_iter().try_for_each_init(
                    || Vec::<u8>::with_capacity(256 * 1024),
                    |scratch, &idx| -> Result<()> {
                        let entry = &self.entries[idx];
                        let meta = &self.metas[idx];
                        if let Some(slice) = self.try_borrow_store_slice(entry.id) {
                            if let Some(expected_b2) = meta.blake2sp
                                && !ct_eq(&blake2sp_hash(slice), &expected_b2)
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
                            self.advise_meta_dontneed(meta);
                            verified_files.fetch_add(1, Ordering::Relaxed);
                            verified_bytes.fetch_add(slice.len() as u64, Ordering::Relaxed);
                            return Ok(());
                        }
                        self.decode_entry_with_state(
                            idx, password, true, None, scratch, None, None, None, true,
                        )?;
                        verified_files.fetch_add(1, Ordering::Relaxed);
                        verified_bytes.fetch_add(scratch.len() as u64, Ordering::Relaxed);
                        Ok(())
                    },
                )
            },
            || -> Result<()> {
                solid_chain_ranges
                    .par_iter()
                    .try_for_each(|&(chain_start, chain_end)| -> Result<()> {
                        let anchor_dict = 1usize
                            << self.metas[chain_start]
                                .dict_bits
                                .min(usize::BITS.saturating_sub(2));
                        let mut state = Rar5SolidState::new(anchor_dict);
                        let mut scratch = Vec::<u8>::with_capacity(256 * 1024);
                        for cur in chain_start..=chain_end {
                            if self.entries[cur].is_dir {
                                continue;
                            }
                            self.decode_entry_with_state(
                                cur,
                                password,
                                true,
                                Some(&mut state),
                                &mut scratch,
                                None,
                                None,
                                None,
                                true,
                            )?;
                            verified_files.fetch_add(1, Ordering::Relaxed);
                            verified_bytes.fetch_add(scratch.len() as u64, Ordering::Relaxed);
                        }
                        Ok(())
                    })
            },
        );
        res_non_solid?;
        res_solid?;

        Ok((
            verified_files.load(Ordering::Relaxed),
            verified_bytes.load(Ordering::Relaxed),
        ))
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
        let bomb_guard = BombGuard::new(options.bomb_limits);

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

        let cleanup_opened = |opened: OpenedTarget| {
            let created_new = opened.created_new;
            let opened_path = opened.path;
            drop(opened.file);
            if created_new {
                let _ = std::fs::remove_file(&opened_path);
            }
        };

        let write_opened_data = |entry: &VfsEntry,
                                 opened: OpenedTarget,
                                 data: &[u8],
                                 req_mode: Option<u32>,
                                 charge_guard: bool|
         -> Result<()> {
            let created_new = opened.created_new;
            let opened_path = opened.path;
            let needs_fchmod = opened.needs_fchmod;
            let mut file = opened.file;
            let write_res: Result<()> = (|| {
                let mut flusher = OutputCacheFlusher::new();
                if (data.len() as u64) >= flusher.threshold() {
                    let step = (flusher.window() as usize).max(1);
                    let mut pos = 0usize;
                    while pos < data.len() {
                        if options.cancel_flag.load(Ordering::Relaxed) {
                            return Err(ZiprError::Cancelled);
                        }
                        let end = (pos + step).min(data.len());
                        if charge_guard {
                            bomb_guard.record_bytes((end - pos) as u64)?;
                            bomb_guard.check_ratio(&entry.path, end as u64, entry.packed_size)?;
                        }
                        file.write_all(&data[pos..end])?;
                        flusher.on_write(&file, (end - pos) as u64);
                        pos = end;
                    }
                    flusher.finish(&file);
                } else {
                    if charge_guard {
                        bomb_guard.record_bytes(data.len() as u64)?;
                        bomb_guard.check_ratio(&entry.path, data.len() as u64, entry.packed_size)?;
                    }
                    file.write_all(data)?;
                }
                Ok(())
            })();
            if let Err(err) = write_res {
                drop(file);
                if created_new {
                    let _ = std::fs::remove_file(&opened_path);
                }
                return Err(err);
            }
            #[cfg(unix)]
            if needs_fchmod
                && let Some(mode) = req_mode
            {
                set_file_permissions_safe(&file, mode);
            }
            set_file_mtime_safe(&file, entry.modified_unix);
            drop(file);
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

        let write_non_solid =
            |entry: &VfsEntry, target_ref: &Path, scratch: &mut Vec<u8>| -> Result<()> {
                if options.cancel_flag.load(Ordering::Relaxed) {
                    return Err(ZiprError::Cancelled);
                }
                let req_mode = if options.preserve_permissions {
                    entry.permissions
                } else {
                    None
                };
                let Some(opened) =
                    open_target_for_policy_checked(target_ref, options.conflict, req_mode)?
                else {
                    skipped.fetch_add(1, Ordering::Relaxed);
                    return Ok(());
                };
                if let Err(err) = bomb_guard.record_file() {
                    cleanup_opened(opened);
                    return Err(err);
                }
                if let Some(slice) = self.try_borrow_store_slice(entry.id) {
                    if let Some(max_b) = bomb_guard.limits().max_total_bytes
                        && (slice.len() as u64) > max_b
                    {
                        cleanup_opened(opened);
                        return Err(ZiprError::CorruptHeader(format!(
                            "extraction bomb limit exceeded: entry '{}' size {} > max {max_b}",
                            entry.path,
                            slice.len()
                        )));
                    }
                    if let Err(err) =
                        bomb_guard.check_ratio(&entry.path, slice.len() as u64, entry.packed_size)
                    {
                        cleanup_opened(opened);
                        return Err(err);
                    }
                    if options.verify_checksums {
                        let meta = &self.metas[entry.id as usize];
                        if let Some(expected_b2) = meta.blake2sp
                            && !ct_eq(&blake2sp_hash(slice), &expected_b2)
                        {
                            cleanup_opened(opened);
                            return Err(ZiprError::ChecksumMismatch {
                                entry: entry.path.clone(),
                                expected: "blake2sp".into(),
                                actual: "mismatch".into(),
                            });
                        }
                        if let Some(expected_crc) = meta.crc32 {
                            let actual = crc32_hash(slice);
                            if actual != expected_crc {
                                cleanup_opened(opened);
                                return Err(ZiprError::ChecksumMismatch {
                                    entry: entry.path.clone(),
                                    expected: format!("{expected_crc:08x}"),
                                    actual: format!("{actual:08x}"),
                                });
                            }
                        }
                    }
                    let res = write_opened_data(entry, opened, slice, req_mode, true);
                    self.advise_meta_dontneed(&self.metas[entry.id as usize]);
                    return res;
                }
                if let Err(err) = self.decode_entry_with_state(
                    entry.id as usize,
                    options.password.as_deref(),
                    options.verify_checksums,
                    None,
                    scratch,
                    Some(&options.cancel_flag),
                    Some(&bomb_guard),
                    None,
                    true,
                ) {
                    cleanup_opened(opened);
                    return Err(err);
                }
                write_opened_data(entry, opened, scratch, req_mode, false)
            };

        let run_solid_chain = |(chain_start, chain_end): &(usize, usize)| -> Result<()> {
            let Some(last_needed) =
                (*chain_start..=*chain_end).rfind(|k| target_map.contains_key(k))
            else {
                return Ok(());
            };
            let anchor_dict = 1usize
                << self.metas[*chain_start]
                    .dict_bits
                    .min(usize::BITS.saturating_sub(2));
            let mut state = Rar5SolidState::new(anchor_dict);
            let mut scratch = Vec::<u8>::with_capacity(1024 * 1024);
            for cur in *chain_start..=last_needed {
                if options.cancel_flag.load(Ordering::Relaxed) {
                    return Err(ZiprError::Cancelled);
                }
                let entry = &self.entries[cur];
                if entry.is_dir {
                    continue;
                }
                let Some(paths) = target_map.get(&cur) else {
                    self.decode_entry_with_state(
                        cur,
                        options.password.as_deref(),
                        false,
                        Some(&mut state),
                        &mut scratch,
                        Some(&options.cancel_flag),
                        Some(&bomb_guard),
                        None,
                        false,
                    )?;
                    continue;
                };
                let req_mode = if options.preserve_permissions {
                    entry.permissions
                } else {
                    None
                };
                let mut first_opened = None;
                let mut rest_paths: &[&Path] = &[];
                for (p_idx, &t) in paths.iter().enumerate() {
                    if let Some(opened) =
                        open_target_for_policy_checked(t, options.conflict, req_mode)?
                    {
                        first_opened = Some(opened);
                        rest_paths = &paths[p_idx + 1..];
                        break;
                    }
                    skipped.fetch_add(1, Ordering::Relaxed);
                }
                let Some(opened) = first_opened else {
                    if cur < last_needed {
                        self.decode_entry_with_state(
                            cur,
                            options.password.as_deref(),
                            false,
                            Some(&mut state),
                            &mut scratch,
                            Some(&options.cancel_flag),
                            Some(&bomb_guard),
                            None,
                            false,
                        )?;
                    }
                    continue;
                };
                if let Err(err) = bomb_guard.record_file() {
                    cleanup_opened(opened);
                    return Err(err);
                }
                if let Err(err) = self.decode_entry_with_state(
                    cur,
                    options.password.as_deref(),
                    options.verify_checksums,
                    Some(&mut state),
                    &mut scratch,
                    Some(&options.cancel_flag),
                    Some(&bomb_guard),
                    None,
                    true,
                ) {
                    cleanup_opened(opened);
                    return Err(err);
                }
                write_opened_data(entry, opened, &scratch, req_mode, false)?;
                for &dup_path in rest_paths {
                    let Some(dup_opened) =
                        open_target_for_policy_checked(dup_path, options.conflict, req_mode)?
                    else {
                        skipped.fetch_add(1, Ordering::Relaxed);
                        continue;
                    };
                    if let Err(err) = bomb_guard.record_file() {
                        cleanup_opened(dup_opened);
                        return Err(err);
                    }
                    write_opened_data(entry, dup_opened, &scratch, req_mode, true)?;
                }
            }
            Ok(())
        };

        let dup_targets = has_duplicate_target_paths(&file_targets);
        if dup_targets {
            let mut scratch = Vec::<u8>::with_capacity(1024 * 1024);
            let mut ns_idx = 0usize;
            let mut sc_idx = 0usize;
            while ns_idx < non_solid.len() || sc_idx < solid_chain_ranges.len() {
                let take_non_solid = match (non_solid.get(ns_idx), solid_chain_ranges.get(sc_idx)) {
                    (Some(&(e, _)), Some(&(cs, _))) => (e.id as usize) < cs,
                    (Some(_), None) => true,
                    (None, Some(_)) => false,
                    (None, None) => break,
                };
                if take_non_solid {
                    let (e, t) = non_solid[ns_idx];
                    ns_idx += 1;
                    write_non_solid(e, t, &mut scratch)?;
                } else {
                    let range = &solid_chain_ranges[sc_idx];
                    sc_idx += 1;
                    run_solid_chain(range)?;
                }
            }
        } else {
            let (res_non_solid, res_solid) = rayon::join(
                || -> Result<()> {
                    non_solid.par_iter().try_for_each_init(
                        || Vec::<u8>::with_capacity(1024 * 1024),
                        |scratch, &(e, t)| write_non_solid(e, t, scratch),
                    )
                },
                || -> Result<()> { solid_chain_ranges.par_iter().try_for_each(run_solid_chain) },
            );
            res_non_solid?;
            res_solid?;
        }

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
    let filters = decode_rar5_lzss_with_state(input, expected_size, &mut state, false)?;
    let mut output = state.window;
    apply_rar5_filters(&mut output, &filters)?;
    Ok(output)
}

#[inline]
fn flush_lzss_guard(
    produced: usize,
    extra_len: usize,
    accounted: &mut usize,
    bomb_guard: Option<&BombGuard>,
    entry_name: &str,
    packed_size: u64,
) -> Result<()> {
    if let Some(guard) = bomb_guard {
        let target = produced.saturating_add(extra_len);
        let delta = target.saturating_sub(*accounted);
        if delta > 0 {
            guard.record_bytes(delta as u64)?;
            guard.check_ratio(entry_name, target as u64, packed_size)?;
            *accounted = target;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
#[inline]
fn emit_match(
    out: &mut Vec<u8>,
    start_out: usize,
    dist: usize,
    len: usize,
    dict_size: usize,
    max_out_len: usize,
    stop_out_len: usize,
    is_preview: bool,
    accounted: &mut usize,
    bomb_guard: Option<&BombGuard>,
    entry_name: &str,
    packed_size: u64,
    cancel_flag: Option<&AtomicBool>,
) -> Result<()> {
    if dist == 0 || dist > out.len() || dist > dict_size {
        return Err(ZiprError::Codec {
            codec: "RAR5".into(),
            message: format!("invalid LZSS back-reference dist={dist}, out={}", out.len()),
        });
    }
    if out
        .len()
        .checked_add(len)
        .is_none_or(|end| end > max_out_len)
    {
        return Err(ZiprError::Codec {
            codec: "RAR5".into(),
            message: format!("LZSS match len={len} exceeds expected unpacked limit {max_out_len}"),
        });
    }
    let copy_len = if is_preview {
        len.min(stop_out_len.saturating_sub(out.len()))
    } else {
        len
    };
    if copy_len == 0 {
        return Ok(());
    }
    flush_lzss_guard(
        out.len().saturating_sub(start_out),
        copy_len,
        accounted,
        bomb_guard,
        entry_name,
        packed_size,
    )?;
    if copy_len >= 4096 && cancel_flag.is_some_and(|f| f.load(Ordering::Relaxed)) {
        return Err(ZiprError::Cancelled);
    }
    copy_match(out, dist, copy_len, dict_size, max_out_len)
}

#[cfg(test)]
fn decode_rar5_lzss_with_state(
    input: &[u8],
    expected_size: usize,
    state: &mut Rar5SolidState,
    preserve_state: bool,
) -> Result<Vec<Rar5FilterOp>> {
    let (filters, _stopped) = decode_rar5_lzss_with_state_guarded(
        input,
        expected_size,
        state,
        preserve_state,
        None,
        None,
        None,
        0,
        None,
    )?;
    Ok(filters)
}

#[allow(clippy::too_many_arguments)]
fn decode_rar5_lzss_with_state_guarded(
    input: &[u8],
    expected_size: usize,
    state: &mut Rar5SolidState,
    preserve_state: bool,
    cancel_flag: Option<&AtomicBool>,
    bomb_guard: Option<&BombGuard>,
    entry_name: Option<&str>,
    packed_size: u64,
    preview_limit: Option<usize>,
) -> Result<(Vec<Rar5FilterOp>, bool)> {
    if expected_size == 0 {
        return Ok((Vec::new(), false));
    }
    let target_size = preview_limit.map_or(expected_size, |limit| expected_size.min(limit));
    if target_size == 0 {
        return Ok((Vec::new(), true));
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
    let stop_out_len = start_out
        .checked_add(target_size)
        .ok_or_else(|| ZiprError::Codec {
            codec: "RAR5".into(),
            message: "RAR5 output size overflow".into(),
        })?;
    let is_preview = target_size < expected_size;
    let mut reserve_cap = target_size
        .min(input.len().saturating_mul(256).max(4096))
        .min(64 * 1024 * 1024);
    if let Some(guard) = bomb_guard
        && let Some(max_b) = guard.limits().max_total_bytes
    {
        reserve_cap = reserve_cap.min(usize::try_from(max_b).unwrap_or(usize::MAX));
    }
    state.window.reserve(reserve_cap);

    let label = entry_name.unwrap_or("<rar5-entry>");
    let mut accounted = 0usize;
    let guard_step: usize = bomb_guard.map_or(usize::MAX, |g| {
        g.limits().max_total_bytes.map_or(64 * 1024, |m| {
            usize::try_from(m.clamp(1, 16 * 1024)).unwrap_or(16 * 1024)
        })
    });
    let mut ops_since_cancel = 0u32;

    let out = &mut state.window;
    let dict_size = state.dict_size;
    let dist_hist = &mut state.dist_hist;
    let last_len = &mut state.last_len;
    let mut br = BitReader::new(input);
    let mut filters: Vec<Rar5FilterOp> = Vec::new();
    let input_total_bits = input.len().saturating_mul(8);

    'block_loop: while out.len() < stop_out_len {
        if cancel_flag.is_some_and(|f| f.load(Ordering::Relaxed)) {
            return Err(ZiprError::Cancelled);
        }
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
        if calc_check != saved_checksum {
            return Err(ZiprError::ChecksumMismatch {
                entry: "<rar5-block>".into(),
                expected: format!("{saved_checksum:02x}"),
                actual: format!("{calc_check:02x}"),
            });
        }

        let block_start_bit = br.bit_position();
        let block_total_bits = if block_size == 0 {
            0
        } else {
            (block_size - 1)
                .checked_mul(8)
                .and_then(|value| value.checked_add(bit_size))
                .ok_or_else(|| ZiprError::CorruptHeader("RAR5 block bit length overflow".into()))?
        };
        let block_end_bit = block_start_bit
            .saturating_add(block_total_bits)
            .min(input_total_bits);

        if block_size == 0 {
            if is_last_block {
                break 'block_loop;
            }
            continue;
        }

        if table_present {
            state.block_tables = Some(read_rar5_tables(&mut br)?);
        }
        let tables = state
            .block_tables
            .as_ref()
            .ok_or_else(|| ZiprError::Codec {
                codec: "RAR5".into(),
                message: "RAR5 block missing Huffman tables".into(),
            })?;

        while out.len() < stop_out_len && br.bit_position() < block_end_bit {
            ops_since_cancel = ops_since_cancel.wrapping_add(1);
            if ops_since_cancel & 0x0FFF == 0
                && cancel_flag.is_some_and(|f| f.load(Ordering::Relaxed))
            {
                return Err(ZiprError::Cancelled);
            }
            let sym = tables.main.decode(&mut br)? as usize;
            if sym < 256 {
                out.push(sym as u8);
                let produced = out.len().saturating_sub(start_out);
                if bomb_guard.is_some() && produced.saturating_sub(accounted) >= guard_step {
                    flush_lzss_guard(produced, 0, &mut accounted, bomb_guard, label, packed_size)?;
                }
            } else if sym == 256 {
                // Embedded filter descriptor in RAR5 stream
                let block_start_delta = read_vint_bits(&mut br)? as usize;
                let block_length = read_vint_bits(&mut br)? as usize;
                let filter_type = br.read_bits(3)? as u8;
                if filter_type > 3 {
                    return Err(ZiprError::Codec {
                        codec: "RAR5".into(),
                        message: format!("unsupported RAR5 filter type {filter_type}"),
                    });
                }
                let channels = if filter_type == 0 {
                    (br.read_bits(5)? as usize) + 1
                } else {
                    1
                };
                if filters.len() >= MAX_RAR5_FILTERS {
                    return Err(ZiprError::CorruptHeader(
                        "RAR5 filter queue limit exceeded".into(),
                    ));
                }
                filters.push(Rar5FilterOp {
                    file_offset: out
                        .len()
                        .saturating_sub(start_out)
                        .saturating_add(block_start_delta),
                    block_len: block_length,
                    filter_type,
                    channels,
                });
            } else if sym == 257 {
                // Repeat previous match distance & length
                if *last_len != 0 {
                    emit_match(
                        out,
                        start_out,
                        dist_hist[0],
                        *last_len,
                        dict_size,
                        max_out_len,
                        stop_out_len,
                        is_preview,
                        &mut accounted,
                        bomb_guard,
                        label,
                        packed_size,
                        cancel_flag,
                    )?;
                }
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
                emit_match(
                    out,
                    start_out,
                    dist,
                    len,
                    dict_size,
                    max_out_len,
                    stop_out_len,
                    is_preview,
                    &mut accounted,
                    bomb_guard,
                    label,
                    packed_size,
                    cancel_flag,
                )?;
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
                        base.saturating_add(hi << 4)
                            .saturating_add(lo)
                            .saturating_add(1)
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
                emit_match(
                    out,
                    start_out,
                    dist,
                    len,
                    dict_size,
                    max_out_len,
                    stop_out_len,
                    is_preview,
                    &mut accounted,
                    bomb_guard,
                    label,
                    packed_size,
                    cancel_flag,
                )?;
            }
        }

        if is_last_block {
            break 'block_loop;
        }
    }

    let produced = out.len().saturating_sub(start_out);
    flush_lzss_guard(produced, 0, &mut accounted, bomb_guard, label, packed_size)?;
    let stopped_early = is_preview && out.len() >= stop_out_len && out.len() < max_out_len;
    if !stopped_early && produced != expected_size {
        return Err(ZiprError::Codec {
            codec: "RAR5".into(),
            message: format!("RAR5 LZSS stream produced {produced} bytes, expected {expected_size}"),
        });
    }
    Ok((filters, stopped_early))
}

fn apply_rar5_filters_for_len(
    output: &mut [u8],
    filters: &[Rar5FilterOp],
    allow_truncated_preview: bool,
) -> Result<()> {
    for f in filters {
        if f.block_len == 0 {
            continue;
        }
        if f.block_len > MAX_RAR5_FILTER_BLOCK_SIZE {
            return Err(ZiprError::Codec {
                codec: "RAR5".into(),
                message: format!(
                    "RAR5 filter block size {} exceeds {MAX_RAR5_FILTER_BLOCK_SIZE} byte safety limit",
                    f.block_len
                ),
            });
        }
        if allow_truncated_preview
            && f.file_offset
                .checked_add(f.block_len)
                .is_none_or(|end| end > output.len())
        {
            continue;
        }
        let end = f.file_offset.saturating_add(f.block_len).min(output.len());
        if f.file_offset < end {
            let file_off = f.file_offset as u64;
            let slice = &mut output[f.file_offset..end];
            match f.filter_type {
                0 => decode_rar5_delta(slice, f.channels),
                1 => decode_rar5_e8(slice, file_off, false),
                2 => decode_rar5_e8(slice, file_off, true),
                3 => decode_rar5_arm(slice, file_off),
                other => {
                    return Err(ZiprError::Codec {
                        codec: "RAR5".into(),
                        message: format!("unsupported RAR5 filter type {other}"),
                    });
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
fn apply_rar5_filters(output: &mut [u8], filters: &[Rar5FilterOp]) -> Result<()> {
    apply_rar5_filters_for_len(output, filters, false)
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
            if idx == 0 {
                return Err(ZiprError::CorruptHeader(
                    "RAR5 Huffman table repeats previous length at index 0".into(),
                ));
            }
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
    if out
        .len()
        .checked_add(len)
        .is_none_or(|end| end > max_out_len)
    {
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
    use zipr_codecs::{
        blake2sp_hash, crc32_hash, derive_rar5_keys, encrypt_aes256_cbc_nopad,
        rar5_hash_mac_blake2sp, rar5_hash_mac_crc32,
    };
    use zipr_core::ConflictPolicy;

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
            let bit_size = if self.used == 0 {
                8
            } else {
                self.used as usize
            };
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

    fn push_vint(dst: &mut Vec<u8>, mut value: u64) {
        loop {
            let mut byte = (value & 0x7F) as u8;
            value >>= 7;
            if value != 0 {
                byte |= 0x80;
            }
            dst.push(byte);
            if value == 0 {
                break;
            }
        }
    }

    fn append_plain_header(archive: &mut Vec<u8>, body: &[u8]) {
        let mut header = Vec::new();
        push_vint(&mut header, body.len() as u64);
        header.extend_from_slice(body);
        archive.extend_from_slice(&crc32_hash(&header).to_le_bytes());
        archive.extend_from_slice(&header);
    }

    fn append_encrypted_header(archive: &mut Vec<u8>, key: &[u8; 32], iv: &[u8; 16], body: &[u8]) {
        let mut header = Vec::new();
        push_vint(&mut header, body.len() as u64);
        header.extend_from_slice(body);
        let mut plaintext = crc32_hash(&header).to_le_bytes().to_vec();
        plaintext.extend_from_slice(&header);
        while !plaintext.len().is_multiple_of(16) {
            plaintext.push(0);
        }
        archive.extend_from_slice(iv);
        archive.extend_from_slice(&encrypt_aes256_cbc_nopad(key, iv, &plaintext).unwrap());
    }

    fn append_extra_record(extra: &mut Vec<u8>, record_type: u64, data: &[u8]) {
        let mut record = Vec::new();
        push_vint(&mut record, record_type);
        record.extend_from_slice(data);
        push_vint(extra, record.len() as u64);
        extra.extend_from_slice(&record);
    }

    fn file_header_body(
        name: &[u8],
        hflags: u64,
        data_size: usize,
        unpacked_size: usize,
        data_crc: u32,
        extra: &[u8],
    ) -> Vec<u8> {
        let mut body = vec![HDR_FILE as u8];
        push_vint(&mut body, hflags);
        if hflags & HFL_EXTRA != 0 {
            push_vint(&mut body, extra.len() as u64);
        }
        if hflags & HFL_DATA != 0 {
            push_vint(&mut body, data_size as u64);
        }
        body.push(0x04); // CRC32 present
        push_vint(&mut body, unpacked_size as u64);
        push_vint(&mut body, 0x20); // attrs
        body.extend_from_slice(&data_crc.to_le_bytes());
        push_vint(&mut body, 0); // Store method
        push_vint(&mut body, 0); // host_os
        push_vint(&mut body, name.len() as u64);
        body.extend_from_slice(name);
        body.extend_from_slice(extra);
        body
    }

    fn crypt_extra(
        salt: &[u8; 16],
        iv: &[u8; 16],
        kdf_count: u8,
        cflags: u64,
        check_value: Option<&[u8; 12]>,
    ) -> Vec<u8> {
        let mut data = Vec::new();
        push_vint(&mut data, 0); // crypt record version
        push_vint(&mut data, cflags);
        data.push(kdf_count);
        data.extend_from_slice(salt);
        data.extend_from_slice(iv);
        if let Some(check_value) = check_value {
            data.extend_from_slice(check_value);
        }
        let mut extra = Vec::new();
        append_extra_record(&mut extra, FHEXTRA_CRYPT, &data);
        extra
    }

    fn rar5_store_archive(name: &[u8], flags: u64, payload: &[u8]) -> Vec<u8> {
        let mut archive = RAR5_MAGIC.to_vec();
        let body = file_header_body(
            name,
            HFL_DATA | flags,
            payload.len(),
            payload.len(),
            crc32_hash(payload),
            &[],
        );
        append_plain_header(&mut archive, &body);
        archive.extend_from_slice(payload);
        archive
    }

    fn rar5_header_crypt_body(password: &str, salt: &[u8; 16]) -> ([u8; 32], Vec<u8>) {
        let (key, _, check_value) = derive_rar5_keys(password, salt, 0).unwrap();
        let mut body = vec![HDR_CRYPT as u8];
        push_vint(&mut body, 0); // header flags
        push_vint(&mut body, 0); // crypt version
        push_vint(&mut body, CHFL_CRYPT_PSWCHECK);
        body.push(0); // kdf count
        body.extend_from_slice(salt);
        body.extend_from_slice(&check_value);
        (key, body)
    }

    fn padded_aes_plaintext(data: &[u8]) -> Vec<u8> {
        let mut padded = data.to_vec();
        while !padded.len().is_multiple_of(16) {
            padded.push(0);
        }
        padded
    }

    fn temp_extract_dir(label: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "zipr_rar5_wave2_{label}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    fn tables_with_symbols(symbols: &[usize]) -> Rar5Tables {
        let mut main_lengths = vec![0u8; 306];
        for &symbol in symbols {
            main_lengths[symbol] = 3;
        }
        Rar5Tables {
            main: HuffTable::from_lengths(&main_lengths).unwrap(),
            dist: HuffTable::from_lengths(&[1]).unwrap(),
            low_dist: HuffTable::from_lengths(&[1]).unwrap(),
            len: HuffTable::from_lengths(&[1]).unwrap(),
        }
    }

    fn wrap_lzss_block(payload: &[u8], bit_size: usize, last: bool) -> Vec<u8> {
        assert!(!payload.is_empty() && payload.len() < 256);
        let flags = ((bit_size as u8 - 1) & 7) | if last { 0x40 } else { 0 };
        let checksum = 0x5Au8 ^ flags ^ (payload.len() as u8);
        let mut block = vec![flags, checksum, payload.len() as u8];
        block.extend_from_slice(payload);
        block
    }

    #[test]
    fn rar5_solid_filter_does_not_mutate_lzss_window() {
        let symbols = [2usize, 3, 10, 255, 256, 257];
        let mut state = Rar5SolidState::new(1 << 17);
        state.block_tables = Some(tables_with_symbols(&symbols));

        let mut first_writer = BitWriter::new();
        first_writer.write_bits(4, 3); // filter descriptor, symbol 256
        first_writer.write_bits(0, 2); // start offset vint: one byte
        first_writer.write_bits(0, 8);
        first_writer.write_bits(0, 2); // filter length vint: one byte
        first_writer.write_bits(4, 8);
        first_writer.write_bits(0, 3); // FILTER_DELTA
        first_writer.write_bits(0, 5); // one channel
        first_writer.write_bits(2, 3); // literal 10
        first_writer.write_bits(0, 3); // literal 2
        first_writer.write_bits(1, 3); // literal 3
        first_writer.write_bits(3, 3); // literal 255
        let (first_payload, first_bit_size) = first_writer.finish();
        let first_block = wrap_lzss_block(&first_payload, first_bit_size, true);

        let filters = decode_rar5_lzss_with_state(&first_block, 4, &mut state, true).unwrap();
        assert_eq!(state.window, [10, 2, 3, 255]);
        let mut first_file = state.window[..4].to_vec();
        apply_rar5_filters(&mut first_file, &filters).unwrap();
        assert_eq!(first_file, [246, 244, 241, 242]);
        assert_eq!(state.window, [10, 2, 3, 255]);

        // The previous LZSS block established a 4-byte repeat distance and length.
        state.dist_hist[0] = 4;
        state.last_len = 4;
        let mut second_writer = BitWriter::new();
        second_writer.write_bits(5, 3); // repeat previous match, symbol 257
        let (second_payload, second_bit_size) = second_writer.finish();
        let second_block = wrap_lzss_block(&second_payload, second_bit_size, true);
        let second_filters =
            decode_rar5_lzss_with_state(&second_block, 4, &mut state, true).unwrap();
        let mut second_file = state.window[4..].to_vec();
        apply_rar5_filters(&mut second_file, &second_filters).unwrap();
        assert!(second_filters.is_empty());
        assert_eq!(second_file, [10, 2, 3, 255]);
        assert_eq!(state.window, [10, 2, 3, 255, 10, 2, 3, 255]);
    }

    #[test]
    fn rar5_encrypted_file_hashmac_and_12byte_psw_check() {
        let password = "wave-two-password";
        let payload = b"RAR5 keyed file checksum payload";
        let salt = [0x41; 16];
        let iv = [0x52; 16];
        let (key, hash_key, check_value) = derive_rar5_keys(password, &salt, 0).unwrap();
        let padded = padded_aes_plaintext(payload);
        let ciphertext = encrypt_aes256_cbc_nopad(&key, &iv, &padded).unwrap();
        let crc_mac = rar5_hash_mac_crc32(&hash_key, crc32_hash(payload));
        let blake_mac = rar5_hash_mac_blake2sp(&hash_key, &blake2sp_hash(payload));

        let crypt = crypt_extra(
            &salt,
            &iv,
            0,
            FHEXTRA_CRYPT_PSWCHECK | FHEXTRA_CRYPT_HASHMAC,
            Some(&check_value),
        );
        let mut hash_data = Vec::new();
        push_vint(&mut hash_data, 0); // BLAKE2sp hash type
        hash_data.extend_from_slice(&blake_mac);
        let mut extra = crypt;
        append_extra_record(&mut extra, FHEXTRA_HASH, &hash_data);

        let body = file_header_body(
            b"hashmac.txt",
            HFL_EXTRA | HFL_DATA,
            ciphertext.len(),
            payload.len(),
            crc_mac,
            &extra,
        );
        let mut archive = RAR5_MAGIC.to_vec();
        append_plain_header(&mut archive, &body);
        archive.extend_from_slice(&ciphertext);

        let container =
            Rar5Container::open(ArchiveSource::from_bytes("hashmac.rar", archive)).unwrap();
        assert_eq!(
            container.read_entry_bytes(0, Some(password), None).unwrap(),
            payload
        );
        assert!(matches!(
            container.read_entry_bytes(0, Some("wrong password"), None),
            Err(ZiprError::InvalidPassword)
        ));

        let mut bad_check = check_value;
        bad_check[10] ^= 0x80;
        let crypt = crypt_extra(
            &salt,
            &iv,
            0,
            FHEXTRA_CRYPT_PSWCHECK | FHEXTRA_CRYPT_HASHMAC,
            Some(&bad_check),
        );
        let mut bad_extra = crypt;
        append_extra_record(&mut bad_extra, FHEXTRA_HASH, &hash_data);
        let bad_body = file_header_body(
            b"bad-check.txt",
            HFL_EXTRA | HFL_DATA,
            ciphertext.len(),
            payload.len(),
            crc_mac,
            &bad_extra,
        );
        let mut bad_archive = RAR5_MAGIC.to_vec();
        append_plain_header(&mut bad_archive, &bad_body);
        bad_archive.extend_from_slice(&ciphertext);
        let bad_container =
            Rar5Container::open(ArchiveSource::from_bytes("bad-check.rar", bad_archive)).unwrap();
        assert!(matches!(
            bad_container.read_entry_bytes(0, Some(password), None),
            Err(ZiprError::InvalidPassword)
        ));
    }

    #[test]
    fn rar5_hp_encrypted_headers_roundtrip() {
        let password = "header-password";
        let header_salt = [0x63; 16];
        let (header_key, crypt_body) = rar5_header_crypt_body(password, &header_salt);
        let payload = b"encrypted RAR5 header data";
        let file_salt = [0x74; 16];
        let file_iv = [0x85; 16];
        let (file_key, _, check_value) = derive_rar5_keys(password, &file_salt, 0).unwrap();
        let ciphertext =
            encrypt_aes256_cbc_nopad(&file_key, &file_iv, &padded_aes_plaintext(payload)).unwrap();
        let extra = crypt_extra(
            &file_salt,
            &file_iv,
            0,
            FHEXTRA_CRYPT_PSWCHECK,
            Some(&check_value),
        );
        let file_body = file_header_body(
            b"hp.txt",
            HFL_EXTRA | HFL_DATA,
            ciphertext.len(),
            payload.len(),
            crc32_hash(payload),
            &extra,
        );
        let mut end_body = vec![HDR_END as u8];
        push_vint(&mut end_body, 0);

        let mut archive = RAR5_MAGIC.to_vec();
        append_plain_header(&mut archive, &crypt_body);
        append_encrypted_header(&mut archive, &header_key, &[0x96; 16], &file_body);
        archive.extend_from_slice(&ciphertext);
        append_encrypted_header(&mut archive, &header_key, &[0xA7; 16], &end_body);

        let source = || ArchiveSource::from_bytes("hp.rar", archive.clone());
        assert!(matches!(
            Rar5Container::open_with_password(source(), None),
            Err(ZiprError::PasswordRequired)
        ));
        assert!(matches!(
            Rar5Container::open_with_password(source(), Some("wrong")),
            Err(ZiprError::InvalidPassword)
        ));
        let container = Rar5Container::open_with_password(source(), Some(password)).unwrap();
        assert_eq!(container.entries().len(), 1);
        assert_eq!(container.entries()[0].path, "hp.txt");
        let meta = &container.metas[0];
        assert_eq!(meta.packed_size, ciphertext.len());
        assert_eq!(
            &container.source.as_bytes()[meta.packed_offset..meta.packed_offset + meta.packed_size],
            &ciphertext
        );
        let meta_crypt = meta.crypt.as_ref().unwrap();
        assert_eq!(meta_crypt.salt, file_salt);
        assert_eq!(meta_crypt.iv, file_iv);
        let direct_plain = zipr_codecs::decrypt_aes256_cbc_nopad(
            &file_key,
            &file_iv,
            &container.source.as_bytes()[meta.packed_offset..meta.packed_offset + meta.packed_size],
        )
        .unwrap();
        assert_eq!(&direct_plain[..payload.len()], payload);
        assert_eq!(
            container.read_entry_bytes(0, Some(password), None).unwrap(),
            payload
        );
    }

    #[test]
    fn rar5_split_flags_distinguish_skipifunknown_from_split() {
        let payload = b"store payload";
        let skip_archive = rar5_store_archive(b"skip.txt", HFL_SKIPIFUNKNOWN, payload);
        let skip_container =
            Rar5Container::open(ArchiveSource::from_bytes("skip.rar", skip_archive)).unwrap();
        assert!(!skip_container.metas[0].is_split);
        assert_eq!(
            skip_container.read_entry_bytes(0, None, None).unwrap(),
            payload
        );

        let skip_dir = temp_extract_dir("skip");
        let summary = skip_container
            .extract_to(&ExtractOptions::new(&skip_dir), None)
            .unwrap();
        assert_eq!(summary.files_extracted, 1);
        assert_eq!(std::fs::read(skip_dir.join("skip.txt")).unwrap(), payload);
        let _ = std::fs::remove_dir_all(&skip_dir);

        for split_flag in [HFL_SPLITAFTER, HFL_SPLITBEFORE] {
            let archive = rar5_store_archive(b"split.txt", split_flag, payload);
            let container =
                Rar5Container::open(ArchiveSource::from_bytes("split.rar", archive)).unwrap();
            assert!(container.metas[0].is_split);
            assert!(matches!(
                container.read_entry_bytes(0, None, None),
                Err(ZiprError::UnsupportedFormat(_))
            ));
            let split_dir = temp_extract_dir("split");
            assert!(matches!(
                container.extract_to(&ExtractOptions::new(&split_dir), None),
                Err(ZiprError::UnsupportedFormat(_))
            ));
            let _ = std::fs::remove_dir_all(&split_dir);
        }
    }

    #[test]
    fn rar5_truncated_store_entries_are_rejected_during_read_and_extract() {
        let payload = b"short";
        let body = file_header_body(
            b"truncated.txt",
            HFL_DATA,
            payload.len(),
            payload.len() + 3,
            crc32_hash(payload),
            &[],
        );
        let mut archive = RAR5_MAGIC.to_vec();
        append_plain_header(&mut archive, &body);
        archive.extend_from_slice(payload);
        let container =
            Rar5Container::open(ArchiveSource::from_bytes("truncated.rar", archive)).unwrap();
        assert!(matches!(
            container.read_entry_bytes(0, None, None),
            Err(ZiprError::CorruptHeader(_))
        ));
        let target = temp_extract_dir("truncated");
        assert!(matches!(
            container.extract_to(&ExtractOptions::new(&target), None),
            Err(ZiprError::CorruptHeader(_))
        ));
        let _ = std::fs::remove_dir_all(&target);
    }

    #[test]
    fn rar5_lzss_edge_cases_zero_block_repeat_idx0_and_sym257() {
        let flags = 0x40; // final block, one-byte block-size field, one significant bit
        let checksum = 0x5Au8 ^ flags;
        let zero_block = [flags, checksum, 0];
        let mut state = Rar5SolidState::new(1 << 17);
        // Final zero-byte block must fail when 1 byte is expected (no silent short output).
        assert!(matches!(
            decode_rar5_lzss_with_state(&zero_block, 1, &mut state, false),
            Err(ZiprError::Codec { .. })
        ));
        assert!(state.window.is_empty());

        let mut repeat_lengths = vec![0u8; 306];
        repeat_lengths[257] = 1;
        state.block_tables = Some(Rar5Tables {
            main: HuffTable::from_lengths(&repeat_lengths).unwrap(),
            dist: HuffTable::from_lengths(&[1]).unwrap(),
            low_dist: HuffTable::from_lengths(&[1]).unwrap(),
            len: HuffTable::from_lengths(&[1]).unwrap(),
        });
        let repeat_payload = [0u8]; // sole main-table symbol 257 has code 0
        let repeat_block = wrap_lzss_block(&repeat_payload, 1, true);
        // sym 257 with last_len == 0 emits nothing, so exact-length check rejects 0 < 1.
        assert!(matches!(
            decode_rar5_lzss_with_state(&repeat_block, 1, &mut state, true),
            Err(ZiprError::Codec { .. })
        ));
        assert!(state.window.is_empty());

        let mut writer = BitWriter::new();
        for symbol in 0..20usize {
            writer.write_bits(if symbol == 16 { 1 } else { 0 }, 4);
        }
        writer.write_bits(0, 1); // sym 16 is the only pre-code symbol and occurs at index 0
        let (table_bits, _) = writer.finish();
        let mut bit_reader = BitReader::new(&table_bits);
        assert!(matches!(
            read_rar5_tables(&mut bit_reader),
            Err(ZiprError::CorruptHeader(_))
        ));
    }

    #[test]
    fn rar5_conflict_skip_does_not_count_against_bomb_limits() {
        let mut archive = RAR5_MAGIC.to_vec();
        let items: [(&[u8], &[u8]); 2] = [(b"a.txt", b"aaaa"), (b"b.txt", b"bbbb")];
        for (name, payload) in items {
            let body = file_header_body(
                name,
                HFL_DATA,
                payload.len(),
                payload.len(),
                crc32_hash(payload),
                &[],
            );
            append_plain_header(&mut archive, &body);
            archive.extend_from_slice(payload);
        }

        let container =
            Rar5Container::open(ArchiveSource::from_bytes("skip_bomb.rar", archive)).unwrap();
        let out = temp_extract_dir("skip_bomb");
        std::fs::create_dir_all(&out).unwrap();
        std::fs::write(out.join("a.txt"), b"keep-a").unwrap();
        std::fs::write(out.join("b.txt"), b"keep-b").unwrap();

        // Tight max_total_files must not reject 2 conflict-skipped files.
        let mut file_opts = ExtractOptions::new(&out);
        file_opts.conflict = ConflictPolicy::Skip;
        file_opts.bomb_limits.max_total_files = Some(1);
        let sum_files = container.extract_to(&file_opts, None).unwrap();
        assert_eq!(sum_files.files_extracted, 0);
        assert_eq!(sum_files.skipped, 2);
        assert_eq!(sum_files.bytes_written, 0);
        assert_eq!(std::fs::read(out.join("a.txt")).unwrap(), b"keep-a");
        assert_eq!(std::fs::read(out.join("b.txt")).unwrap(), b"keep-b");

        // Tight max_total_bytes must not charge conflict-skipped bytes.
        let mut bytes_opts = ExtractOptions::new(&out);
        bytes_opts.conflict = ConflictPolicy::Skip;
        bytes_opts.bomb_limits.max_total_bytes = Some(4);
        let sum_bytes = container.extract_to(&bytes_opts, None).unwrap();
        assert_eq!(sum_bytes.files_extracted, 0);
        assert_eq!(sum_bytes.skipped, 2);
        assert_eq!(sum_bytes.bytes_written, 0);

        // One skipped + one new 4-byte file fits within max_total_bytes = Some(4).
        std::fs::remove_file(out.join("b.txt")).unwrap();
        let sum_one = container.extract_to(&bytes_opts, None).unwrap();
        assert_eq!(sum_one.files_extracted, 1);
        assert_eq!(sum_one.skipped, 1);
        assert_eq!(sum_one.bytes_written, 4);
        assert_eq!(std::fs::read(out.join("a.txt")).unwrap(), b"keep-a");
        assert_eq!(std::fs::read(out.join("b.txt")).unwrap(), b"bbbb");

        // Tight ratio limit must not reject skipped files, and must clean up a rejected new file.
        let mut ratio_opts = ExtractOptions::new(&out);
        ratio_opts.conflict = ConflictPolicy::Skip;
        ratio_opts.bomb_limits.max_compression_ratio = Some(0.5);
        ratio_opts.bomb_limits.ratio_check_min_bytes = 1;
        let sum_ratio = container.extract_to(&ratio_opts, None).unwrap();
        assert_eq!(sum_ratio.files_extracted, 0);
        assert_eq!(sum_ratio.skipped, 2);

        std::fs::remove_file(out.join("b.txt")).unwrap();
        assert!(container.extract_to(&ratio_opts, None).is_err());
        assert!(
            !out.join("b.txt").exists(),
            "rejected newly-created file must be removed on ratio error"
        );

        // Two new files exceed max_total_files = Some(1); rejected file must be removed.
        std::fs::remove_file(out.join("a.txt")).unwrap();
        assert!(container.extract_to(&file_opts, None).is_err());
        let surviving: Vec<&str> = ["a.txt", "b.txt"]
            .into_iter()
            .filter(|name| out.join(name).exists())
            .collect();
        assert_eq!(surviving.len(), 1, "rejected newly-created file must be removed");
        assert_eq!(std::fs::metadata(out.join(surviving[0])).unwrap().len(), 4);
        let _ = std::fs::remove_dir_all(&out);
    }

    #[test]
    fn rar5_truncated_file_header_and_crypt_extra_are_rejected() {
        // 1. Truncated mtime field (fflags = 0x02, but fewer than 4 bytes remain).
        let mut mtime_body = vec![HDR_FILE as u8];
        push_vint(&mut mtime_body, 0); // hflags
        mtime_body.push(0x02); // fflags: mtime present
        push_vint(&mut mtime_body, 0); // unpacked_size
        push_vint(&mut mtime_body, 0x20); // attrs
        mtime_body.extend_from_slice(&[0x01, 0x02]); // truncated mtime (2 < 4 bytes)
        let mut mtime_arc = RAR5_MAGIC.to_vec();
        append_plain_header(&mut mtime_arc, &mtime_body);
        assert!(matches!(
            Rar5Container::open(ArchiveSource::from_bytes("trunc_mtime.rar", mtime_arc)),
            Err(ZiprError::CorruptHeader(_))
        ));

        // 2. Truncated data CRC32 field (fflags = 0x04, but fewer than 4 bytes remain).
        let mut crc_body = vec![HDR_FILE as u8];
        push_vint(&mut crc_body, 0); // hflags
        crc_body.push(0x04); // fflags: CRC32 present
        push_vint(&mut crc_body, 0); // unpacked_size
        push_vint(&mut crc_body, 0x20); // attrs
        crc_body.extend_from_slice(&[0xAA, 0xBB, 0xCC]); // truncated CRC32 (3 < 4 bytes)
        let mut crc_arc = RAR5_MAGIC.to_vec();
        append_plain_header(&mut crc_arc, &crc_body);
        assert!(matches!(
            Rar5Container::open(ArchiveSource::from_bytes("trunc_crc.rar", crc_arc)),
            Err(ZiprError::CorruptHeader(_))
        ));

        // 3. Truncated FHEXTRA_CRYPT (missing salt/IV) must NOT silently leave file_crypt = None.
        let mut short_crypt_data = Vec::new();
        push_vint(&mut short_crypt_data, 0); // ver
        push_vint(&mut short_crypt_data, 0); // cflags
        short_crypt_data.push(0); // kdf_count (missing 32-byte salt+IV)
        let mut short_extra = Vec::new();
        append_extra_record(&mut short_extra, FHEXTRA_CRYPT, &short_crypt_data);
        let crypt_body = file_header_body(
            b"enc.txt",
            HFL_EXTRA | HFL_DATA,
            16,
            16,
            crc32_hash(&[0u8; 16]),
            &short_extra,
        );
        let mut crypt_arc = RAR5_MAGIC.to_vec();
        append_plain_header(&mut crypt_arc, &crypt_body);
        crypt_arc.extend_from_slice(&[0u8; 16]);
        assert!(matches!(
            Rar5Container::open(ArchiveSource::from_bytes("trunc_crypt.rar", crypt_arc)),
            Err(ZiprError::CorruptHeader(_))
        ));

        // 4. Truncated FHEXTRA_CRYPT where next extra record immediately follows must not overread.
        let mut overread_extra = Vec::new();
        append_extra_record(&mut overread_extra, FHEXTRA_CRYPT, &[0]); // only ver byte in record
        append_extra_record(&mut overread_extra, FHEXTRA_HASH, &[0; 33]);
        let overread_body = file_header_body(
            b"overread.txt",
            HFL_EXTRA | HFL_DATA,
            16,
            16,
            crc32_hash(&[0u8; 16]),
            &overread_extra,
        );
        let mut overread_arc = RAR5_MAGIC.to_vec();
        append_plain_header(&mut overread_arc, &overread_body);
        overread_arc.extend_from_slice(&[0u8; 16]);
        assert!(matches!(
            Rar5Container::open(ArchiveSource::from_bytes("overread_crypt.rar", overread_arc)),
            Err(ZiprError::CorruptHeader(_))
        ));
    }

    #[test]
    fn rar5_oversized_filter_returns_codec_error() {
        let mut buf = vec![0u8; 16];
        let oversized = [Rar5FilterOp {
            file_offset: 0,
            block_len: MAX_RAR5_FILTER_BLOCK_SIZE + 1,
            filter_type: 0,
            channels: 1,
        }];
        let err = apply_rar5_filters(&mut buf, &oversized).unwrap_err();
        assert!(
            matches!(err, ZiprError::Codec { .. }),
            "expected ZiprError::Codec for oversized filter, got: {err}"
        );
    }

    #[test]
    fn rar5_preview_stops_early_and_write_entry_to_enforces_guard() {
        // Multi-volume Store preview reads only the prefix from volume 1 without requiring volume 2 bytes.
        let part1 = b"HELLO_FROM_VOLUME_ONE_";
        let part2 = b"CONTINUED_IN_VOLUME_TWO";
        let full_len = part1.len() + part2.len();
        let mut full = Vec::with_capacity(full_len);
        full.extend_from_slice(part1);
        full.extend_from_slice(part2);

        let v1_body = file_header_body(
            b"big.txt",
            HFL_DATA | HFL_SPLITAFTER,
            part1.len(),
            full_len,
            crc32_hash(&full),
            &[],
        );
        let mut v1 = RAR5_MAGIC.to_vec();
        append_plain_header(&mut v1, &v1_body);
        v1.extend_from_slice(part1);

        let v2_body = file_header_body(
            b"big.txt",
            HFL_DATA | HFL_SPLITBEFORE,
            part2.len(),
            full_len,
            crc32_hash(&full),
            &[],
        );
        let mut v2 = RAR5_MAGIC.to_vec();
        append_plain_header(&mut v2, &v2_body);
        v2.extend_from_slice(part2);

        let container = Rar5Container::open_volumes_with_password(
            ArchiveSource::from_bytes("a.part1.rar", v1),
            vec![ArchiveSource::from_bytes("a.part2.rar", v2)],
            None,
            None,
        )
        .unwrap();
        assert_eq!(
            container.read_entry_bytes(0, None, Some(5)).unwrap(),
            b"HELLO"
        );
        assert_eq!(
            container.read_entry_bytes(0, None, Some(0)).unwrap(),
            b""
        );

        // write_entry_to rejects oversized compressed/encrypted entry before buffering full output.
        let password = "pw";
        let salt = [0x11; 16];
        let iv = [0x22; 16];
        let (key, _, chk) = derive_rar5_keys(password, &salt, 0).unwrap();
        let payload = vec![b'Z'; 64];
        let ct = encrypt_aes256_cbc_nopad(&key, &iv, &payload).unwrap();
        let extra = crypt_extra(&salt, &iv, 0, FHEXTRA_CRYPT_PSWCHECK, Some(&chk));
        let enc_body = file_header_body(
            b"enc.bin",
            HFL_EXTRA | HFL_DATA,
            ct.len(),
            payload.len(),
            crc32_hash(&payload),
            &extra,
        );
        let mut enc_arc = RAR5_MAGIC.to_vec();
        append_plain_header(&mut enc_arc, &enc_body);
        enc_arc.extend_from_slice(&ct);
        let enc_c = Rar5Container::open(ArchiveSource::from_bytes("enc.rar", enc_arc)).unwrap();
        let tight = BombLimits {
            max_total_bytes: Some(16),
            ..BombLimits::default()
        };
        assert!(
            enc_c
                .write_entry_to(0, Some(password), &tight, None, &mut Vec::new())
                .is_err()
        );
        assert_eq!(
            enc_c.read_entry_bytes(0, Some(password), Some(10)).unwrap(),
            &payload[..10]
        );
    }

    #[test]
    fn rar5_duplicate_targets_non_solid_and_solid_extract_sequentially() {
        // Entry 0 (non-solid Store) and Entry 1 (solid chain anchor) share target path `dup.txt`.
        let mut archive = RAR5_MAGIC.to_vec();
        let p0 = b"FIRST_NON_SOLID";
        let p1 = b"SECOND_SOLID_ANCHOR";
        let p2 = b"THIRD_SOLID_CHILD";
        let b0 = file_header_body(b"dup.txt", HFL_DATA, p0.len(), p0.len(), crc32_hash(p0), &[]);
        append_plain_header(&mut archive, &b0);
        archive.extend_from_slice(p0);

        let b1 = file_header_body(b"dup.txt", HFL_DATA, p1.len(), p1.len(), crc32_hash(p1), &[]);
        append_plain_header(&mut archive, &b1);
        archive.extend_from_slice(p1);

        // Build solid child (comp_info = 0x40 -> method 0 Store with solid bit set)
        let mut b2 = vec![HDR_FILE as u8];
        push_vint(&mut b2, HFL_DATA);
        push_vint(&mut b2, p2.len() as u64);
        b2.push(0x04); // CRC32 present
        push_vint(&mut b2, p2.len() as u64);
        push_vint(&mut b2, 0x20);
        b2.extend_from_slice(&crc32_hash(p2).to_le_bytes());
        push_vint(&mut b2, 0x40); // Store + solid flag
        push_vint(&mut b2, 0); // host_os
        push_vint(&mut b2, b"child.txt".len() as u64);
        b2.extend_from_slice(b"child.txt");
        append_plain_header(&mut archive, &b2);
        archive.extend_from_slice(p2);

        let container =
            Rar5Container::open(ArchiveSource::from_bytes("dup_mix.rar", archive)).unwrap();
        let out = temp_extract_dir("dup_mix");
        let mut opts = ExtractOptions::new(&out);
        opts.conflict = ConflictPolicy::Overwrite;
        let summary = container.extract_to(&opts, None).unwrap();
        assert_eq!(summary.files_extracted, 3);
        assert_eq!(std::fs::read(out.join("dup.txt")).unwrap(), p1);
        assert_eq!(std::fs::read(out.join("child.txt")).unwrap(), p2);
        let _ = std::fs::remove_dir_all(&out);
    }

    #[test]
    fn rar5_lzss_preview_stops_before_full_stream() {
        // 4-literal block emitting "ABAB", preview limited to 2 bytes stops at "AB".
        let mut state = Rar5SolidState::new(1 << 17);
        state.block_tables = Some(tables_with_symbols(&[b'A' as usize, b'B' as usize]));
        let mut bw = BitWriter::new();
        // 'A' (65) is symbol 0 -> 000, 'B' (66) is symbol 1 -> 001 (3-bit codes)
        bw.write_bits(0, 3); // A
        bw.write_bits(1, 3); // B
        bw.write_bits(0, 3); // A
        bw.write_bits(1, 3); // B
        let (payload, bit_size) = bw.finish();
        let block = wrap_lzss_block(&payload, bit_size, true);

        let (_filters, stopped_early) = decode_rar5_lzss_with_state_guarded(
            &block,
            4,
            &mut state,
            true,
            None,
            None,
            Some("preview.bin"),
            block.len() as u64,
            Some(2),
        )
        .unwrap();
        assert!(stopped_early);
        assert_eq!(state.window, b"AB");

        // Tight bomb_guard stops LZSS decoding before emitting all 4 bytes.
        let mut guarded_state = Rar5SolidState::new(1 << 17);
        guarded_state.block_tables = Some(tables_with_symbols(&[b'A' as usize, b'B' as usize]));
        let guard = BombGuard::new(BombLimits {
            max_total_bytes: Some(2),
            ..BombLimits::default()
        });
        assert!(
            decode_rar5_lzss_with_state_guarded(
                &block,
                4,
                &mut guarded_state,
                true,
                None,
                Some(&guard),
                Some("bomb.bin"),
                block.len() as u64,
                None,
            )
            .is_err()
        );
    }
}
