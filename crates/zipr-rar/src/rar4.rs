use std::collections::HashMap;
use std::io::{BufWriter, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;

use rayon::prelude::*;
use zipr_codecs::codecs::MAX_DECOMPRESS_LIMIT;
use zipr_codecs::{crc32_hash, decrypt_rar4_aes128_cbc};
#[cfg(unix)]
use zipr_core::set_file_permissions_safe;
use zipr_core::{
    ArchiveContainer, ArchiveSource, BombGuard, BombLimits, CodecId, DropCacheBufWriter,
    ExtractOptions, ExtractSummary, FormatId, ProgressUpdate, Result, VfsEntry, ZiprError,
    has_duplicate_target_paths, open_target_for_policy_checked, prepare_extract_targets,
    restore_dir_mtimes, set_file_mtime_safe, should_drop_source_cache,
};

use crate::rar29::Rar4SolidState;

pub const RAR4_MAGIC: &[u8; 7] = b"Rar!\x1A\x07\x00";

const HEAD_MAIN: u8 = 0x73;
const HEAD_FILE: u8 = 0x74;
const HEAD_ENDARC: u8 = 0x7B;

const LHD_SPLIT_BEFORE: u16 = 0x0001;
const LHD_SPLIT_AFTER: u16 = 0x0002;
const LHD_UNICODE: u16 = 0x0200;
const LHD_SOLID: u16 = 0x0010;
const LHD_PASSWORD: u16 = 0x0004;
const LHD_LARGE: u16 = 0x0100;
const LHD_EXTTIME: u16 = 0x1000;
const LHD_SALT: u16 = 0x0400;
const LHD_DIRECTORY_MASK: u16 = 0x00E0;

const STORE_CHUNK_SIZE: usize = 256 * 1024;

#[derive(Debug, Clone)]
struct Rar4FileMeta {
    data_offset: usize,
    packed_size: usize,
    unpacked_size: u64,
    method: u8,
    unp_ver: u8,
    is_solid: bool,
    solid_group: u32,
    crc32: u32,
    encrypted: bool,
    salt: Option<[u8; 8]>,
    mode: Option<u32>,
    mtime: Option<i64>,
}

pub struct Rar4Container {
    source: ArchiveSource,
    entries: Vec<VfsEntry>,
    metas: Vec<Rar4FileMeta>,
}

impl Rar4Container {
    pub fn open(source: ArchiveSource) -> Result<Self> {
        let bytes = source.as_bytes();
        if bytes.len() < 14 || &bytes[0..7] != RAR4_MAGIC {
            return Err(ZiprError::CorruptHeader("missing RAR4 magic".into()));
        }

        let mut pos = 7usize;
        let mut entries = Vec::new();
        let mut metas = Vec::new();
        let mut solid_group = 0u32;

        while pos + 7 <= bytes.len() {
            let hdr_crc = u16::from_le_bytes([bytes[pos], bytes[pos + 1]]);
            let htype = bytes[pos + 2];
            let hflags = u16::from_le_bytes([bytes[pos + 3], bytes[pos + 4]]);
            let hsize = u16::from_le_bytes([bytes[pos + 5], bytes[pos + 6]]) as usize;
            let hdr_end = pos
                .checked_add(hsize)
                .ok_or_else(|| ZiprError::CorruptHeader("RAR4 header overflow".into()))?;
            if hsize < 7 || hdr_end > bytes.len() {
                return Err(ZiprError::CorruptHeader("RAR4 block truncated".into()));
            }

            let crc_calc = (crc32_hash(&bytes[pos + 2..hdr_end]) & 0xFFFF) as u16;
            if crc_calc != hdr_crc && htype != HEAD_ENDARC {
                return Err(ZiprError::ChecksumMismatch {
                    entry: format!("rar4-block-0x{htype:02x}"),
                    expected: format!("{hdr_crc:04x}"),
                    actual: format!("{crc_calc:04x}"),
                });
            }

            let add_size: usize = if (hflags & 0x8000) != 0 && pos + 11 <= hdr_end {
                u32::from_le_bytes(bytes[pos + 7..pos + 11].try_into().expect("4")) as usize
            } else {
                0
            };

            if htype == HEAD_MAIN {
                pos = hdr_end
                    .checked_add(add_size)
                    .ok_or_else(|| ZiprError::CorruptHeader("RAR4 block offset overflow".into()))?;
                continue;
            }
            if htype == HEAD_ENDARC {
                break;
            }
            if htype == HEAD_FILE && pos + 32 <= hdr_end {
                let pack_lo =
                    u32::from_le_bytes(bytes[pos + 7..pos + 11].try_into().expect("4")) as u64;
                let unp_lo =
                    u32::from_le_bytes(bytes[pos + 11..pos + 15].try_into().expect("4")) as u64;
                let host_os = bytes[pos + 15];
                let file_crc = u32::from_le_bytes(bytes[pos + 16..pos + 20].try_into().expect("4"));
                let dos_dt = u32::from_le_bytes(bytes[pos + 20..pos + 24].try_into().expect("4"));
                let unp_ver = bytes[pos + 24];
                let method = bytes[pos + 25];
                let name_size =
                    u16::from_le_bytes([bytes[pos + 26], bytes[pos + 27]]) as usize;
                let attr = u32::from_le_bytes(bytes[pos + 28..pos + 32].try_into().expect("4"));

                let mut cursor = pos + 32;
                let (pack_hi, unp_hi) = if (hflags & LHD_LARGE) != 0 {
                    if cursor.checked_add(8).is_none_or(|e| e > hdr_end) {
                        return Err(ZiprError::CorruptHeader(
                            "RAR4 LHD_LARGE flag set but header lacks 8-byte high sizes".into(),
                        ));
                    }
                    let ph = u32::from_le_bytes(bytes[cursor..cursor + 4].try_into().expect("4"))
                        as u64;
                    let uh =
                        u32::from_le_bytes(bytes[cursor + 4..cursor + 8].try_into().expect("4"))
                            as u64;
                    cursor += 8;
                    (ph << 32, uh << 32)
                } else {
                    (0, 0)
                };

                let pack_size = usize::try_from(pack_lo | pack_hi)
                    .map_err(|_| ZiprError::CorruptHeader("RAR4 packed size overflow".into()))?;
                let unp_size = unp_lo | unp_hi;

                let name_end = cursor.saturating_add(name_size).min(hdr_end);
                let name_raw = &bytes[cursor..name_end];
                let decoded_name = if (hflags & LHD_UNICODE) != 0 {
                    decode_rar3_unicode_name(name_raw)
                } else {
                    String::from_utf8_lossy(name_raw).into_owned()
                };

                if (hflags & (LHD_SPLIT_BEFORE | LHD_SPLIT_AFTER)) != 0 {
                    return Err(ZiprError::UnsupportedFormat(format!(
                        "multi-volume split RAR4 entry '{decoded_name}' is not supported"
                    )));
                }

                let is_dir = (hflags & LHD_DIRECTORY_MASK) == LHD_DIRECTORY_MASK;
                let is_solid = (hflags & LHD_SOLID) != 0;
                if !is_solid && !is_dir {
                    solid_group = solid_group.saturating_add(1);
                }

                let has_salt = (hflags & LHD_SALT) != 0;
                let salt = if has_salt {
                    if name_end.checked_add(8).is_some_and(|e| e <= hdr_end) {
                        let mut s = [0u8; 8];
                        s.copy_from_slice(&bytes[name_end..name_end + 8]);
                        Some(s)
                    } else {
                        return Err(ZiprError::CorruptHeader(
                            "RAR4 LHD_SALT flag set but header lacks 8-byte salt".into(),
                        ));
                    }
                } else {
                    None
                };
                let _has_exttime = (hflags & LHD_EXTTIME) != 0;
                let encrypted = (hflags & LHD_PASSWORD) != 0;
                // RAR4 host_os: 3 = Unix (POSIX mode); 0=MS-DOS, 1=OS/2, 2=Windows store DOS attrs.
                let mode = if host_os == 3 { Some(attr) } else { None };
                let mtime = dos_datetime_to_unix((dos_dt & 0xFFFF) as u16, (dos_dt >> 16) as u16);

                let data_offset = hdr_end;
                let id = entries.len() as u64;
                let mut entry = VfsEntry::from_raw_path(id, &decoded_name, is_dir);
                entry.size = if is_dir { 0 } else { unp_size };
                entry.packed_size = pack_size as u64;
                entry.codec = match method {
                    0x30 => CodecId::Store,
                    0x31..=0x35 => CodecId::Rar4Lz,
                    _ => CodecId::Unknown,
                };
                entry.permissions = mode;
                entry.modified_unix = mtime;
                entry.crc32 = Some(file_crc);
                entry.encrypted = encrypted;
                entry.solid_group = if is_solid { Some(solid_group) } else { None };
                entry.data_offset = data_offset as u64;
                entry.data_len = pack_size as u64;

                entries.push(entry);
                metas.push(Rar4FileMeta {
                    data_offset,
                    packed_size: pack_size,
                    unpacked_size: unp_size,
                    method,
                    unp_ver,
                    is_solid,
                    solid_group,
                    crc32: file_crc,
                    encrypted,
                    salt,
                    mode,
                    mtime,
                });

                pos = data_offset
                    .checked_add(pack_size)
                    .ok_or_else(|| ZiprError::CorruptHeader("RAR4 entry offset overflow".into()))?;
                continue;
            }

            pos = hdr_end
                .checked_add(add_size)
                .ok_or_else(|| ZiprError::CorruptHeader("RAR4 block offset overflow".into()))?;
        }

        Ok(Self {
            source,
            entries,
            metas,
        })
    }

    /// Find the first non-solid file index belonging to `idx`'s solid group.
    fn solid_chain_anchor(&self, idx: usize) -> usize {
        let target_group = self.metas[idx].solid_group;
        let mut cur = idx;
        while cur > 0 {
            let prev = cur - 1;
            if self.entries[prev].is_dir || self.entries[prev].is_symlink {
                cur = prev;
                continue;
            }
            if self.metas[prev].solid_group != target_group {
                break;
            }
            cur = prev;
            if !self.metas[prev].is_solid {
                break;
            }
        }
        cur
    }

    /// Look ahead within the current solid chain for the first compressed entry's `unp_ver`.
    /// Returns `None` if no solid compressed entry follows `idx` before the chain ends.
    fn solid_chain_decoder_ver(&self, idx: usize) -> Option<u8> {
        let mut probe = idx + 1;
        while probe < self.metas.len() {
            if self.entries[probe].is_dir || self.entries[probe].is_symlink {
                probe += 1;
                continue;
            }
            if !self.metas[probe].is_solid {
                break;
            }
            if (0x31..=0x35).contains(&self.metas[probe].method) {
                return Some(self.metas[probe].unp_ver);
            }
            probe += 1;
        }
        None
    }

    /// Partition non-directory file indices into standalone entries vs solid chain ranges.
    fn partition_solid_chains(&self) -> (Vec<usize>, Vec<(usize, usize)>) {
        let mut solid_chain_ranges = Vec::new();
        let mut in_solid_chain = vec![false; self.metas.len()];
        let mut i = 0usize;
        while i < self.metas.len() {
            if self.entries[i].is_dir || self.entries[i].is_symlink {
                i += 1;
                continue;
            }
            let mut next_file = i + 1;
            while next_file < self.metas.len()
                && (self.entries[next_file].is_dir || self.entries[next_file].is_symlink)
            {
                next_file += 1;
            }
            if next_file < self.metas.len() && self.metas[next_file].is_solid {
                let chain_start = i;
                let mut chain_end = next_file;
                let mut probe = next_file + 1;
                while probe < self.metas.len() {
                    if self.entries[probe].is_dir || self.entries[probe].is_symlink {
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
        let non_solid = (0..self.metas.len())
            .filter(|&idx| {
                !self.entries[idx].is_dir
                    && !self.entries[idx].is_symlink
                    && !in_solid_chain[idx]
            })
            .collect();
        (non_solid, solid_chain_ranges)
    }

    fn check_encrypted(meta: &Rar4FileMeta, password: Option<&str>) -> Result<()> {
        if !meta.encrypted {
            return Ok(());
        }
        if password.is_none() {
            return Err(ZiprError::PasswordRequired);
        }
        if meta.salt.is_none() {
            return Err(ZiprError::Codec {
                codec: "RAR4-AES128".into(),
                message: "encrypted RAR4 entry is missing LHD_SALT 8-byte salt (legacy RAR 2.x cipher is not supported)".into(),
            });
        }
        Ok(())
    }

    fn entry_slice(&self, meta: &Rar4FileMeta) -> Result<&[u8]> {
        let bytes = self.source.as_bytes();
        let end = meta
            .data_offset
            .checked_add(meta.packed_size)
            .ok_or_else(|| ZiprError::CorruptHeader("RAR4 entry offset overflow".into()))?;
        if end > bytes.len() {
            return Err(ZiprError::CorruptHeader("RAR4 entry truncated".into()));
        }
        Ok(&bytes[meta.data_offset..end])
    }

    /// Stream-decode a single RAR4 entry (updating `state` for `m1..=m5` streams and for
    /// stored `0x30` entries when `update_solid_state` is true).
    /// Returns `(decoded_bytes, computed_crc32)`.
    #[allow(clippy::too_many_arguments)]
    fn decode_entry_streaming(
        &self,
        idx: usize,
        password: Option<&str>,
        state: &mut Option<Rar4SolidState>,
        cancel_flag: Option<&AtomicBool>,
        verify_crc: bool,
        update_solid_state: bool,
        sink: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> Result<(u64, u32)> {
        let meta = &self.metas[idx];
        let entry = &self.entries[idx];
        Self::check_encrypted(meta, password)?;
        let raw_slice = self.entry_slice(meta)?;
        let drop_cache = should_drop_source_cache(self.source.len(), raw_slice.len());
        let decrypted_owned: Option<Vec<u8>> = if meta.encrypted {
            let pw = password.ok_or(ZiprError::PasswordRequired)?;
            let salt = meta.salt.as_ref().ok_or_else(|| ZiprError::Codec {
                codec: "RAR4-AES128".into(),
                message: "encrypted RAR4 entry is missing 8-byte salt".into(),
            })?;
            Some(decrypt_rar4_aes128_cbc(raw_slice, pw, salt)?)
        } else {
            None
        };
        let slice = decrypted_owned.as_deref().unwrap_or(raw_slice);

        let mut hasher = if verify_crc {
            Some(crc32fast::Hasher::new())
        } else {
            None
        };
        let mut total_out = 0u64;

        let res: Result<()> = if meta.method == 0x30 {
            let take = usize::try_from(meta.unpacked_size)
                .map_err(|_| ZiprError::CorruptHeader("RAR4 unpacked size overflow".into()))?
                .min(slice.len());
            if (take as u64) < meta.unpacked_size {
                return Err(ZiprError::CorruptHeader(format!(
                    "RAR4 store entry '{}' is truncated ({} < {})",
                    entry.path, take, meta.unpacked_size
                )));
            }
            let solid_ver = if update_solid_state {
                self.solid_chain_decoder_ver(idx)
            } else {
                None
            };
            if let Some(target_ver) = solid_ver {
                if !meta.is_solid {
                    if state
                        .as_ref()
                        .is_none_or(|s| !state_matches_version(s, target_ver))
                    {
                        *state = Some(Rar4SolidState::for_version(target_ver)?);
                    } else if let Some(dec) = state.as_mut() {
                        dec.reset_for_non_solid();
                    }
                } else if let Some(existing) = state.as_ref() {
                    if !state_matches_version(existing, target_ver) {
                        return Err(ZiprError::Codec {
                            codec: format!("RAR4-v{target_ver}"),
                            message: format!(
                                "RAR4 solid chain mixes incompatible decoder versions (entry '{}' expects v{target_ver})",
                                entry.path
                            ),
                        });
                    }
                } else {
                    *state = Some(Rar4SolidState::for_version(target_ver)?);
                }
            }
            let payload = &slice[..take];
            for (chunk_idx, chunk) in payload.chunks(STORE_CHUNK_SIZE).enumerate() {
                if cancel_flag.is_some_and(|f| f.load(Ordering::Relaxed)) {
                    return Err(ZiprError::Cancelled);
                }
                if let Some(h) = hasher.as_mut() {
                    h.update(chunk);
                }
                sink(chunk)?;
                if solid_ver.is_some()
                    && let Some(dec) = state.as_mut()
                {
                    dec.push_stored_bytes(chunk);
                }
                total_out = total_out.saturating_add(chunk.len() as u64);
                if drop_cache && (chunk_idx + 1).is_multiple_of(16) {
                    let off =
                        meta.data_offset + (chunk_idx + 1).saturating_sub(16) * STORE_CHUNK_SIZE;
                    self.source.advise_dontneed(off, 16 * STORE_CHUNK_SIZE);
                }
            }
            Ok(())
        } else if (0x31..=0x35).contains(&meta.method) {
            if !meta.is_solid {
                if state
                    .as_ref()
                    .is_none_or(|s| !state_matches_version(s, meta.unp_ver))
                {
                    *state = Some(Rar4SolidState::for_version(meta.unp_ver)?);
                }
            } else if let Some(existing) = state.as_ref() {
                if !state_matches_version(existing, meta.unp_ver) {
                    return Err(ZiprError::Codec {
                        codec: format!("RAR4-v{}", meta.unp_ver),
                        message: format!(
                            "RAR4 solid chain mixes incompatible decoder versions (entry '{}' expects v{})",
                            entry.path, meta.unp_ver
                        ),
                    });
                }
            } else {
                *state = Some(Rar4SolidState::for_version(meta.unp_ver)?);
            }
            let dec = state.as_mut().expect("initialized above");
            dec.decode_entry(
                slice,
                meta.unpacked_size,
                meta.is_solid,
                cancel_flag,
                &mut |chunk| {
                    if let Some(h) = hasher.as_mut() {
                        h.update(chunk);
                    }
                    total_out = total_out.saturating_add(chunk.len() as u64);
                    sink(chunk)
                },
            )
        } else {
            let level = meta.method.checked_sub(0x30).unwrap_or(meta.method);
            Err(ZiprError::Codec {
                codec: format!("RAR4-m{level}"),
                message: format!(
                    "unsupported RAR4 compression method m{level} (0x{:02x})",
                    meta.method
                ),
            })
        };

        if drop_cache {
            self.source.advise_dontneed(meta.data_offset, slice.len());
        }
        res?;
        let crc = hasher.map_or(0, |h| h.finalize());
        Ok((total_out, crc))
    }

    fn replay_solid_entry(
        &self,
        cur: usize,
        password: Option<&str>,
        state: &mut Option<Rar4SolidState>,
        cancel_flag: Option<&AtomicBool>,
        guard: &BombGuard,
    ) -> Result<()> {
        let cur_entry = &self.entries[cur];
        let mut replayed = 0u64;
        self.decode_entry_streaming(
            cur,
            password,
            state,
            cancel_flag,
            false,
            true,
            &mut |chunk| {
                if cancel_flag.is_some_and(|f| f.load(Ordering::Relaxed)) {
                    return Err(ZiprError::Cancelled);
                }
                let next_total = replayed.saturating_add(chunk.len() as u64);
                guard.record_bytes(chunk.len() as u64)?;
                guard.check_ratio(&cur_entry.path, next_total, cur_entry.packed_size)?;
                replayed = next_total;
                Ok(())
            },
        )?;
        Ok(())
    }

    fn verify_crc(entry: &VfsEntry, meta: &Rar4FileMeta, actual: u32) -> Result<()> {
        if actual != meta.crc32 {
            return Err(ZiprError::ChecksumMismatch {
                entry: entry.path.clone(),
                expected: format!("{:08x}", meta.crc32),
                actual: format!("{actual:08x}"),
            });
        }
        Ok(())
    }
}

impl ArchiveContainer for Rar4Container {
    fn format(&self) -> FormatId {
        FormatId::Rar4
    }

    fn source_name(&self) -> &str {
        self.source.name()
    }

    fn entries(&self) -> &[VfsEntry] {
        &self.entries
    }

    fn try_borrow_store_slice(&self, entry_id: u64) -> Option<&[u8]> {
        let idx = entry_id as usize;
        let entry = self.entries.get(idx)?;
        let meta = self.metas.get(idx)?;
        if entry.is_dir || entry.is_symlink || meta.encrypted || meta.method != 0x30 {
            return None;
        }
        let len = usize::try_from(meta.unpacked_size).ok()?;
        let bytes = self.source.as_bytes();
        let end = meta.data_offset.checked_add(meta.packed_size)?;
        bytes.get(meta.data_offset..end)?.get(..len)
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
        let entry = &self.entries[idx];
        if entry.is_dir || entry.is_symlink {
            return Ok(Vec::new());
        }
        Self::check_encrypted(meta, password)?;

        let is_preview = max_bytes.is_some();
        if !is_preview && meta.unpacked_size > MAX_DECOMPRESS_LIMIT as u64 {
            return Err(ZiprError::Codec {
                codec: "RAR4".into(),
                message: format!(
                    "RAR4 entry '{}' unpacked size {} exceeds {MAX_DECOMPRESS_LIMIT} byte safety limit",
                    entry.path, meta.unpacked_size
                ),
            });
        }
        let cap = max_bytes
            .unwrap_or(MAX_DECOMPRESS_LIMIT)
            .min(MAX_DECOMPRESS_LIMIT);
        let mut out = Vec::new();
        let mut truncated_by_preview = false;
        let mut state: Option<Rar4SolidState> = None;

        if meta.is_solid {
            let replay_guard = BombGuard::new(BombLimits {
                max_total_bytes: Some(MAX_DECOMPRESS_LIMIT as u64),
                ..BombLimits::default()
            });
            let anchor = self.solid_chain_anchor(idx);
            for cur in anchor..idx {
                if self.entries[cur].is_dir || self.entries[cur].is_symlink {
                    continue;
                }
                self.replay_solid_entry(cur, password, &mut state, None, &replay_guard)?;
            }
        }

        let verify_crc = !is_preview;
        let decode_res = self.decode_entry_streaming(
            idx,
            password,
            &mut state,
            None,
            verify_crc,
            false,
            &mut |chunk| {
                let remaining = cap.saturating_sub(out.len());
                if !is_preview {
                    if chunk.len() > remaining {
                        return Err(ZiprError::Codec {
                            codec: "RAR4".into(),
                            message: format!(
                                "RAR4 entry '{}' exceeds {MAX_DECOMPRESS_LIMIT} byte safety limit",
                                entry.path
                            ),
                        });
                    }
                    out.extend_from_slice(chunk);
                    return Ok(());
                }
                if remaining == 0 {
                    truncated_by_preview = true;
                    return Err(ZiprError::Cancelled);
                }
                let take = chunk.len().min(remaining);
                out.extend_from_slice(&chunk[..take]);
                if take < chunk.len() || out.len() >= cap {
                    truncated_by_preview = true;
                    return Err(ZiprError::Cancelled);
                }
                Ok(())
            },
        );

        let crc = match decode_res {
            Ok((_written, crc)) => crc,
            Err(ZiprError::Cancelled) if truncated_by_preview && is_preview => 0,
            Err(e) => return Err(e),
        };

        if verify_crc {
            Self::verify_crc(entry, meta, crc)?;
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
        if entry.is_dir || entry.is_symlink {
            return Ok(0);
        }
        if cancel_flag.is_some_and(|f| f.load(Ordering::Relaxed)) {
            return Err(ZiprError::Cancelled);
        }
        Self::check_encrypted(meta, password)?;

        let guard = BombGuard::new(*limits);
        guard.record_file()?;

        let mut state: Option<Rar4SolidState> = None;
        if meta.is_solid {
            let anchor = self.solid_chain_anchor(idx);
            for cur in anchor..idx {
                if self.entries[cur].is_dir || self.entries[cur].is_symlink {
                    continue;
                }
                self.replay_solid_entry(cur, password, &mut state, cancel_flag, &guard)?;
            }
        }

        let mut streamed = 0u64;
        let (written, crc) = self.decode_entry_streaming(
            idx,
            password,
            &mut state,
            cancel_flag,
            true,
            false,
            &mut |chunk| {
                if cancel_flag.is_some_and(|f| f.load(Ordering::Relaxed)) {
                    return Err(ZiprError::Cancelled);
                }
                let next_total = streamed.saturating_add(chunk.len() as u64);
                guard.record_bytes(chunk.len() as u64)?;
                guard.check_ratio(&entry.path, next_total, entry.packed_size)?;
                out.write_all(chunk)?;
                streamed = next_total;
                Ok(())
            },
        )?;
        Self::verify_crc(entry, meta, crc)?;
        Ok(written)
    }

    fn verify_all(&self, password: Option<&str>) -> Result<(u64, u64)> {
        let verified_files = AtomicU64::new(0);
        let verified_bytes = AtomicU64::new(0);
        let (non_solid, solid_chains) = self.partition_solid_chains();

        let (res_non_solid, res_solid) = rayon::join(
            || -> Result<()> {
                non_solid.par_iter().try_for_each(|&idx| -> Result<()> {
                    let entry = &self.entries[idx];
                    let meta = &self.metas[idx];
                    let mut state: Option<Rar4SolidState> = None;
                    let (len, crc) = self.decode_entry_streaming(
                        idx,
                        password,
                        &mut state,
                        None,
                        true,
                        false,
                        &mut |_| Ok(()),
                    )?;
                    Self::verify_crc(entry, meta, crc)?;
                    verified_files.fetch_add(1, Ordering::Relaxed);
                    verified_bytes.fetch_add(len, Ordering::Relaxed);
                    Ok(())
                })
            },
            || -> Result<()> {
                solid_chains
                    .par_iter()
                    .try_for_each(|&(chain_start, chain_end)| -> Result<()> {
                        let mut state: Option<Rar4SolidState> = None;
                        for cur in chain_start..=chain_end {
                            let entry = &self.entries[cur];
                            if entry.is_dir || entry.is_symlink {
                                continue;
                            }
                            let meta = &self.metas[cur];
                            let (len, crc) = self.decode_entry_streaming(
                                cur,
                                password,
                                &mut state,
                                None,
                                true,
                                cur < chain_end,
                                &mut |_| Ok(()),
                            )?;
                            Self::verify_crc(entry, meta, crc)?;
                            verified_files.fetch_add(1, Ordering::Relaxed);
                            verified_bytes.fetch_add(len, Ordering::Relaxed);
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

        let mut target_map: HashMap<usize, Vec<&Path>> = HashMap::with_capacity(file_targets.len());
        for (entry, path) in &file_targets {
            if entry.is_symlink {
                skipped.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            target_map
                .entry(entry.id as usize)
                .or_default()
                .push(path.as_path());
        }

        let (all_non_solid, all_solid_chains) = self.partition_solid_chains();
        let non_solid: Vec<usize> = all_non_solid
            .into_iter()
            .filter(|idx| target_map.contains_key(idx))
            .collect();
        let solid_chains: Vec<(usize, usize)> = all_solid_chains
            .into_iter()
            .filter(|&(cs, ce)| (cs..=ce).any(|k| target_map.contains_key(&k)))
            .collect();

        let extract_one = |idx: usize,
                           paths: &[&Path],
                           state: &mut Option<Rar4SolidState>,
                           need_solid_after: bool|
         -> Result<()> {
            if options.cancel_flag.load(Ordering::Relaxed) {
                return Err(ZiprError::Cancelled);
            }
            let entry = &self.entries[idx];
            let meta = &self.metas[idx];
            let req_mode = if options.preserve_permissions {
                meta.mode
            } else {
                None
            };

            // Primary target streamed through DropCacheBufWriter; duplicate targets (if any) reuse it.
            let Some((&first_path, rest_paths)) = paths.split_first() else {
                return Ok(());
            };
            let Some(opened) =
                open_target_for_policy_checked(first_path, options.conflict, req_mode)?
            else {
                // Target skipped by conflict policy; still advance decoder state
                // if a later solid entry needs it.
                skipped.fetch_add(1, Ordering::Relaxed);
                if need_solid_after {
                    self.replay_solid_entry(
                        idx,
                        options.password.as_deref(),
                        state,
                        Some(&options.cancel_flag),
                        &bomb_guard,
                    )?;
                }
                return Ok(());
            };

            let created_new = opened.created_new;
            let opened_path = opened.path.clone();
            if let Err(err) = bomb_guard.record_file() {
                drop(opened.file);
                if created_new {
                    let _ = std::fs::remove_file(&opened_path);
                }
                return Err(err);
            }
            let mut writer =
                DropCacheBufWriter::new(BufWriter::with_capacity(STORE_CHUNK_SIZE, opened.file));
            let mut entry_bytes = 0u64;

            let decode_res = self.decode_entry_streaming(
                idx,
                options.password.as_deref(),
                state,
                Some(&options.cancel_flag),
                options.verify_checksums,
                need_solid_after,
                &mut |chunk| {
                    if options.cancel_flag.load(Ordering::Relaxed) {
                        return Err(ZiprError::Cancelled);
                    }
                    let next_total = entry_bytes.saturating_add(chunk.len() as u64);
                    bomb_guard.record_bytes(chunk.len() as u64)?;
                    bomb_guard.check_ratio(&entry.path, next_total, entry.packed_size)?;
                    writer.write_all(chunk)?;
                    entry_bytes = next_total;
                    Ok(())
                },
            );

            let finish_res: Result<()> = match decode_res {
                Ok((_written, crc)) => {
                    let crc_res = if options.verify_checksums {
                        Self::verify_crc(entry, meta, crc)
                    } else {
                        Ok(())
                    };
                    if let Err(e) = crc_res {
                        drop(writer);
                        Err(e)
                    } else {
                        match writer.finish() {
                            Ok(file) => {
                                #[cfg(unix)]
                                if options.preserve_permissions
                                    && let Some(mode) = meta.mode
                                {
                                    set_file_permissions_safe(&file, mode);
                                }
                                set_file_mtime_safe(&file, meta.mtime);
                                Ok(())
                            }
                            Err(e) => Err(ZiprError::Io(e)),
                        }
                    }
                }
                Err(e) => {
                    drop(writer);
                    Err(e)
                }
            };

            if let Err(err) = finish_res {
                if created_new {
                    let _ = std::fs::remove_file(&opened_path);
                }
                return Err(err);
            }

            // If entry mapped to multiple destination paths (rare alias), copy cleanly.
            for &dup_path in rest_paths {
                let Some(dup_opened) =
                    open_target_for_policy_checked(dup_path, options.conflict, req_mode)?
                else {
                    skipped.fetch_add(1, Ordering::Relaxed);
                    continue;
                };
                let dup_created = dup_opened.created_new;
                let dup_target = dup_opened.path.clone();
                if let Err(err) = bomb_guard.record_file() {
                    drop(dup_opened.file);
                    if dup_created {
                        let _ = std::fs::remove_file(&dup_target);
                    }
                    return Err(err);
                }
                let mut dup_writer = dup_opened.file;
                let copy_res: Result<()> = (|| {
                    let mut src = std::fs::File::open(&opened_path)?;
                    let mut buf = vec![0u8; STORE_CHUNK_SIZE];
                    let mut copied = 0u64;
                    loop {
                        if options.cancel_flag.load(Ordering::Relaxed) {
                            return Err(ZiprError::Cancelled);
                        }
                        let n = match src.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => n,
                            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                            Err(e) => return Err(ZiprError::Io(e)),
                        };
                        let next_total = copied.saturating_add(n as u64);
                        bomb_guard.record_bytes(n as u64)?;
                        bomb_guard.check_ratio(&entry.path, next_total, entry.packed_size)?;
                        dup_writer.write_all(&buf[..n])?;
                        copied = next_total;
                    }
                    Ok(())
                })();
                match copy_res {
                    Ok(()) => {
                        #[cfg(unix)]
                        if options.preserve_permissions
                            && let Some(mode) = meta.mode
                        {
                            set_file_permissions_safe(&dup_writer, mode);
                        }
                        set_file_mtime_safe(&dup_writer, meta.mtime);
                    }
                    Err(err) => {
                        drop(dup_writer);
                        if dup_created {
                            let _ = std::fs::remove_file(&dup_target);
                        }
                        return Err(err);
                    }
                }
            }

            let done_b = processed_bytes.fetch_add(entry_bytes, Ordering::Relaxed) + entry_bytes;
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

        let run_solid_chain = |&(chain_start, chain_end): &(usize, usize)| -> Result<()> {
            let Some(last_needed) =
                (chain_start..=chain_end).rfind(|k| target_map.contains_key(k))
            else {
                return Ok(());
            };
            let mut state: Option<Rar4SolidState> = None;
            for cur in chain_start..=last_needed {
                if options.cancel_flag.load(Ordering::Relaxed) {
                    return Err(ZiprError::Cancelled);
                }
                if self.entries[cur].is_dir || self.entries[cur].is_symlink {
                    continue;
                }
                if let Some(paths) = target_map.get(&cur) {
                    extract_one(cur, paths.as_slice(), &mut state, cur < last_needed)?;
                } else {
                    self.replay_solid_entry(
                        cur,
                        options.password.as_deref(),
                        &mut state,
                        Some(&options.cancel_flag),
                        &bomb_guard,
                    )?;
                }
            }
            Ok(())
        };

        let dup_targets = has_duplicate_target_paths(&file_targets);
        if dup_targets {
            let mut ns_idx = 0usize;
            let mut sc_idx = 0usize;
            while ns_idx < non_solid.len() || sc_idx < solid_chains.len() {
                let take_non_solid = match (non_solid.get(ns_idx), solid_chains.get(sc_idx)) {
                    (Some(&idx), Some(&(cs, _))) => idx < cs,
                    (Some(_), None) => true,
                    (None, Some(_)) => false,
                    (None, None) => break,
                };
                if take_non_solid {
                    let idx = non_solid[ns_idx];
                    ns_idx += 1;
                    let mut state: Option<Rar4SolidState> = None;
                    let paths = target_map.get(&idx).map(Vec::as_slice).unwrap_or(&[]);
                    extract_one(idx, paths, &mut state, false)?;
                } else {
                    let range = &solid_chains[sc_idx];
                    sc_idx += 1;
                    run_solid_chain(range)?;
                }
            }
        } else {
            let (res_non_solid, res_solid) = rayon::join(
                || -> Result<()> {
                    non_solid.par_iter().try_for_each(|&idx| -> Result<()> {
                        let mut state: Option<Rar4SolidState> = None;
                        let paths = target_map.get(&idx).map(Vec::as_slice).unwrap_or(&[]);
                        extract_one(idx, paths, &mut state, false)
                    })
                },
                || -> Result<()> { solid_chains.par_iter().try_for_each(run_solid_chain) },
            );
            res_non_solid?;
            res_solid?;
        }
        restore_dir_mtimes(self.entries(), options);

        Ok(ExtractSummary {
            files_extracted: files_extracted.load(Ordering::Relaxed),
            dirs_created,
            bytes_written: processed_bytes.load(Ordering::Relaxed),
            skipped: skipped.load(Ordering::Relaxed),
            elapsed_ms: start.elapsed().as_millis() as u64,
        })
    }
}

fn state_matches_version(state: &Rar4SolidState, unp_ver: u8) -> bool {
    matches!(
        (state, unp_ver),
        (Rar4SolidState::V29(_), 29 | 30 | 36) | (Rar4SolidState::V20(_), 20 | 26)
    )
}

/// Convert MS-DOS packed time/date (as stored in RAR4 file headers) to Unix epoch seconds.
fn dos_datetime_to_unix(dos_time: u16, dos_date: u16) -> Option<i64> {
    if dos_time == 0 && dos_date == 0 {
        return None;
    }
    let sec = ((dos_time & 0x1F) * 2) as u32;
    let min = ((dos_time >> 5) & 0x3F) as u32;
    let hour = ((dos_time >> 11) & 0x1F) as u32;
    let day = (dos_date & 0x1F) as i64;
    let month = ((dos_date >> 5) & 0x0F) as i64;
    let year = ((dos_date >> 9) & 0x7F) as i64 + 1980;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour >= 24 || min >= 60 || sec >= 60
    {
        return None;
    }
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = if month > 2 { month - 3 } else { month + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + (day as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + (doe as i64) - 719_468;
    Some(days * 86_400 + (hour as i64) * 3_600 + (min as i64) * 60 + (sec as i64))
}

/// Decode RAR3/RAR4 hybrid ASCII + packed UTF-16 filename encoding.
fn decode_rar3_unicode_name(raw: &[u8]) -> String {
    let Some(nul) = raw.iter().position(|&b| b == 0) else {
        return String::from_utf8_lossy(raw).into_owned();
    };
    let ascii = &raw[..nul];
    let enc = &raw[nul + 1..];
    if enc.is_empty() {
        return String::from_utf8_lossy(ascii).into_owned();
    }

    let mut enc_pos = 0usize;
    let high_byte = (enc[enc_pos] as u16) << 8;
    enc_pos += 1;
    let mut flags = 0u8;
    let mut flag_bits = 0u8;
    let mut ascii_pos = 0usize;
    let mut utf16 = Vec::with_capacity(ascii.len() + 8);

    while enc_pos < enc.len() {
        if flag_bits == 0 {
            flags = enc[enc_pos];
            enc_pos += 1;
            flag_bits = 8;
        }
        let op = flags >> 6;
        flags <<= 2;
        flag_bits -= 2;

        match op {
            0 => {
                if enc_pos < enc.len() {
                    utf16.push(enc[enc_pos] as u16);
                    enc_pos += 1;
                    ascii_pos += 1;
                }
            }
            1 => {
                if enc_pos < enc.len() {
                    utf16.push(high_byte | (enc[enc_pos] as u16));
                    enc_pos += 1;
                    ascii_pos += 1;
                }
            }
            2 => {
                if enc_pos + 1 < enc.len() {
                    let ch = (enc[enc_pos] as u16) | ((enc[enc_pos + 1] as u16) << 8);
                    utf16.push(ch);
                    enc_pos += 2;
                    ascii_pos += 1;
                }
            }
            _ => {
                if enc_pos >= enc.len() {
                    break;
                }
                let mut len = enc[enc_pos];
                enc_pos += 1;
                if (len & 0x80) != 0 {
                    let corr = *enc.get(enc_pos).unwrap_or(&0);
                    enc_pos += 1;
                    let cnt = ((len & 0x7F) + 2) as usize;
                    for _ in 0..cnt {
                        if ascii_pos < ascii.len() {
                            utf16.push(
                                (((ascii[ascii_pos] as u16) + (corr as u16)) & 0xFF) | high_byte,
                            );
                            ascii_pos += 1;
                        }
                    }
                } else {
                    len += 2;
                    for _ in 0..len {
                        if ascii_pos < ascii.len() {
                            utf16.push(ascii[ascii_pos] as u16);
                            ascii_pos += 1;
                        }
                    }
                }
            }
        }
    }

    String::from_utf16_lossy(&utf16)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};

    use zipr_core::{ConflictPolicy};

    use crate::rar29::test_enc::{
        BitWriter, build_simple_rar29_table, canonical_codes, encode_rar29_literals,
        write_rar29_table, write_rar29_vm_filter,
    };
    use crate::rar29::{
        LDC, NC, Rar29Decoder, StandardFilter, apply_rar3_delta, apply_rar3_e8,
        apply_rar3_itanium, apply_rar3_rgb, apply_rar3_upcase, apply_standard_filter,
    };

    fn unique_tmp_dir(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!("zipr_rar4_{tag}_{}_{nanos}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[allow(clippy::too_many_arguments)]
    fn push_rar4_file(
        archive: &mut Vec<u8>,
        name: &[u8],
        packed: &[u8],
        unpacked_len: u32,
        crc32: u32,
        method: u8,
        unp_ver: u8,
        extra_flags: u16,
        dos_dt: u32,
        host_os: u8,
        attr: u32,
    ) {
        let mut hdr = Vec::new();
        hdr.push(HEAD_FILE);
        hdr.extend_from_slice(&(0x8000u16 | extra_flags).to_le_bytes());
        let total_hdr_len = (32 + name.len()) as u16;
        hdr.extend_from_slice(&total_hdr_len.to_le_bytes());
        hdr.extend_from_slice(&(packed.len() as u32).to_le_bytes());
        hdr.extend_from_slice(&unpacked_len.to_le_bytes());
        hdr.push(host_os);
        hdr.extend_from_slice(&crc32.to_le_bytes());
        hdr.extend_from_slice(&dos_dt.to_le_bytes());
        hdr.push(unp_ver);
        hdr.push(method);
        hdr.extend_from_slice(&(name.len() as u16).to_le_bytes());
        hdr.extend_from_slice(&attr.to_le_bytes());
        hdr.extend_from_slice(name);
        let crc16 = (crc32_hash(&hdr) & 0xFFFF) as u16;
        archive.extend_from_slice(&crc16.to_le_bytes());
        archive.extend_from_slice(&hdr);
        archive.extend_from_slice(packed);
    }

    fn write_ld(bw: &mut BitWriter, ld: &[(u32, u8)], sym: usize) {
        let (c, cl) = ld[sym];
        bw.write_bits(c, cl);
    }

    fn write_dd(bw: &mut BitWriter, dd: &[(u32, u8)], sym: usize) {
        let (c, cl) = dd[sym];
        bw.write_bits(c, cl);
    }

    fn write_rd(bw: &mut BitWriter, rd: &[(u32, u8)], sym: usize) {
        let (c, cl) = rd[sym];
        bw.write_bits(c, cl);
    }

    /// Minimal carryless range encoder matching `PpmdModelH`'s initial order-0 uniform model
    /// (`num_stats = 256`, `summ_freq = 257`, each symbol freq = 1, incremented by +4 on use).
    struct SimplePpmdEncoder {
        low: u32,
        range: u32,
        out: Vec<u8>,
        freqs: [u16; 256],
        summ: u16,
    }

    impl SimplePpmdEncoder {
        fn new() -> Self {
            Self {
                low: 0,
                range: u32::MAX,
                out: Vec::new(),
                freqs: [1; 256],
                summ: 257,
            }
        }

        fn encode_symbol(&mut self, sym: u8) {
            let mut cum = 0u32;
            for i in 0..sym as usize {
                cum += self.freqs[i] as u32;
            }
            let freq = self.freqs[sym as usize] as u32;
            let total = self.summ as u32;
            self.range /= total;
            self.low = self.low.wrapping_add(cum.wrapping_mul(self.range));
            self.range = freq.wrapping_mul(self.range);
            self.normalize();
            let nf = self.freqs[sym as usize].saturating_add(4);
            self.freqs[sym as usize] = nf;
            self.summ = self.summ.saturating_add(4);
            assert!(nf <= 124, "test helper does not rescale");
        }

        fn normalize(&mut self) {
            const TOP: u32 = 1 << 24;
            const BOT: u32 = 1 << 15;
            while (self.low ^ self.low.wrapping_add(self.range)) < TOP
                || (self.range < BOT && {
                    self.range = 0u32.wrapping_sub(self.low) & (BOT - 1);
                    true
                })
            {
                self.out.push((self.low >> 24) as u8);
                self.range <<= 8;
                self.low <<= 8;
            }
        }

        fn finish(mut self) -> Vec<u8> {
            for _ in 0..4 {
                self.out.push((self.low >> 24) as u8);
                self.low <<= 8;
            }
            self.out
        }
    }

    #[test]
    fn rar4_m3_lz_decompress_and_crc32_roundtrip() {
        // Exercises literals, LZ match (271+), LRU old_dist[0] (259), repeat last (257),
        // short distance (263), and multi-block table switch (256 + bit=1).
        let table = build_simple_rar29_table();
        let ld = canonical_codes(&table[0..NC]);
        let dd = canonical_codes(&table[NC..NC + crate::rar29::DC]);
        let rd = canonical_codes(&table[NC + crate::rar29::DC + LDC..crate::rar29::HUFF_TABLE_SIZE]);

        let mut bw = BitWriter::new();
        write_rar29_table(&mut bw, true, &table);

        // Emit "ABCD"
        for &b in b"ABCD" {
            write_ld(&mut bw, &ld, b as usize);
        }
        // Match sym 272 => len=4, d_slot=3 => dist=4 -> "ABCDABCD"
        write_ld(&mut bw, &ld, 272);
        write_dd(&mut bw, &dd, 3);
        // Repeat last (sym 257) => len=4, dist=4 -> "ABCDABCDABCD"
        write_ld(&mut bw, &ld, 257);
        // LRU old_dist[0] (sym 259) + RD 2 (len=4) -> dist=4, len=4 -> "ABCD"*4
        write_ld(&mut bw, &ld, 259);
        write_rd(&mut bw, &rd, 2);
        // Short dist (sym 263, extra 2 bits = 3 => dist=4, len=2) -> "ABCD"*4 + "AB"
        write_ld(&mut bw, &ld, 263);
        bw.write_bits(3, 2);
        // Multi-block table switch: sym 256 + bit=1, then fresh table header
        write_ld(&mut bw, &ld, 256);
        bw.write_bits(1, 1);
        write_rar29_table(&mut bw, true, &table);
        // Emit "END!"
        for &b in b"END!" {
            write_ld(&mut bw, &ld, b as usize);
        }
        // End of file: sym 256 + 00
        write_ld(&mut bw, &ld, 256);
        bw.write_bits(0b00, 2);
        let packed = bw.finish();

        let expected = b"ABCDABCDABCDABCDABEND!";
        let mut archive = Vec::new();
        archive.extend_from_slice(RAR4_MAGIC);
        push_rar4_file(
            &mut archive,
            b"lz_multi.txt",
            &packed,
            expected.len() as u32,
            crc32_hash(expected),
            0x33,
            29,
            0,
            0,
            3,
            0o100644,
        );

        let c = Rar4Container::open(ArchiveSource::from_bytes("m3_lz.rar", archive)).unwrap();
        let got = c.read_entry_bytes(0, None, None).unwrap();
        assert_eq!(got, expected);
        assert_eq!(c.verify_all(None).unwrap(), (1, expected.len() as u64));
    }

    #[test]
    fn rar4_solid_chain_extract_to_and_verify_all() {
        let table = build_simple_rar29_table();
        let ld = canonical_codes(&table[0..NC]);
        let dd = canonical_codes(&table[NC..NC + crate::rar29::DC]);

        let file1 = b"SOLID_DICT_SEED!";
        let mut bw1 = BitWriter::new();
        write_rar29_table(&mut bw1, true, &table);
        for &b in file1 {
            write_ld(&mut bw1, &ld, b as usize);
        }
        // Keep table active for solid child (sym 256 + 0b00)
        write_ld(&mut bw1, &ld, 256);
        bw1.write_bits(0b00, 2);
        let packed1 = bw1.finish();

        // File 2 (LHD_SOLID) starts immediately with a match referencing file1 bytes at dist=16!
        // Match sym 274 => len=6, d_slot=7 (bits=2, base=8) => 8 + 3 + 1 = 12...
        // Use d_slot=8 (base=16, bits=3) => extra=0 => dist=17? Wait: d_slot=7 (base=8, bits=2) covers 9..12.
        // d_slot=8 (base=16, bits=3) => dist = 16 + 0 + 1 = 17, wait: emit one prefix byte '-' first so
        // distance to "SOLID_" (16 + 1 = 17) is exact d_slot=8 extra=0!
        let mut bw2 = BitWriter::new();
        write_ld(&mut bw2, &ld, b'-' as usize);
        // sym 274 => len=6, d_slot=8 extra=0 => dist=17 -> copies "SOLID_" from file1!
        write_ld(&mut bw2, &ld, 274);
        write_dd(&mut bw2, &dd, 8);
        bw2.write_bits(0, 3);
        for &b in b"OK" {
            write_ld(&mut bw2, &ld, b as usize);
        }
        write_ld(&mut bw2, &ld, 256);
        bw2.write_bits(0b00, 2);
        let packed2 = bw2.finish();
        let file2 = b"-SOLID_OK";

        let mut archive = Vec::new();
        archive.extend_from_slice(RAR4_MAGIC);
        // DOS timestamp: 2024-06-15 12:30:00
        let dos_time = (12u16 << 11) | (30u16 << 5);
        let dos_date = ((2024u16 - 1980) << 9) | (6u16 << 5) | 15u16;
        let dos_dt = (dos_time as u32) | ((dos_date as u32) << 16);
        push_rar4_file(
            &mut archive,
            b"sub/first.txt",
            &packed1,
            file1.len() as u32,
            crc32_hash(file1),
            0x33,
            29,
            0,
            dos_dt,
            3,
            0o100640,
        );
        push_rar4_file(
            &mut archive,
            b"sub/second.txt",
            &packed2,
            file2.len() as u32,
            crc32_hash(file2),
            0x33,
            29,
            LHD_SOLID,
            dos_dt,
            3,
            0o100644,
        );

        let c = Rar4Container::open(ArchiveSource::from_bytes("solid.rar", archive)).unwrap();
        assert_eq!(c.entries().len(), 2);
        assert_eq!(c.entries()[1].solid_group, Some(1));
        assert!(c.entries()[0].modified_unix.is_some());

        // read_entry_bytes on solid child walks chain transparently
        assert_eq!(c.read_entry_bytes(1, None, None).unwrap(), file2);
        // Single-pass zero-disk verify_all
        assert_eq!(
            c.verify_all(None).unwrap(),
            (2, (file1.len() + file2.len()) as u64)
        );
        // Full streaming extract_to
        let out = unique_tmp_dir("solid");
        let opts = ExtractOptions::new(&out);
        let summary = c.extract_to(&opts, None).unwrap();
        assert_eq!(summary.files_extracted, 2);
        assert_eq!(std::fs::read(out.join("sub/first.txt")).unwrap(), file1);
        assert_eq!(std::fs::read(out.join("sub/second.txt")).unwrap(), file2);
        let _ = std::fs::remove_dir_all(&out);
    }

    #[test]
    fn rar4_e8_and_delta_vm_filters_decode_accurately() {
        // E8 filter roundtrip: encoded address at pos 0 (offset=1) = 0x100 + 1 = 0x101 -> decoded 0x100.
        let mut e8_buf = vec![0xE8, 0x01, 0x01, 0x00, 0x00, 0x90, 0x90];
        apply_rar3_e8(&mut e8_buf, 0, false);
        assert_eq!(&e8_buf[1..5], &0x0000_0100u32.to_le_bytes());

        // E8E9 filter handles 0xE9 jump too.
        let mut e8e9_buf = vec![0xE9, 0x11, 0x02, 0x00, 0x00, 0x00];
        apply_rar3_e8(&mut e8e9_buf, 0x10, true);
        assert_eq!(&e8e9_buf[1..5], &0x0000_0200u32.to_le_bytes());

        // Planar DELTA filter (2 channels): encode [10, 20, 13, 25] -> ch0 deltas [-10, -3], ch1 deltas [-20, -5].
        let mut delta_buf = vec![
            0u8.wrapping_sub(10),
            0u8.wrapping_sub(3),
            0u8.wrapping_sub(20),
            0u8.wrapping_sub(5),
        ];
        apply_rar3_delta(&mut delta_buf, 2).unwrap();
        assert_eq!(delta_buf, vec![10, 20, 13, 25]);

        // RGB / Itanium / Upcase sanity checks (must decode deterministically without panicking).
        let mut rgb = vec![10u8, 20, 30, 1, 2, 3, 4, 5, 6];
        apply_rar3_rgb(&mut rgb, 3, 0).unwrap();
        assert_eq!(rgb.len(), 9);

        let mut ia64 = vec![0u8; 32];
        ia64[0] = 0x10;
        apply_rar3_itanium(&mut ia64, 0x20);
        assert_eq!(ia64.len(), 32);

        assert_eq!(apply_rar3_upcase(&[b'h', 2, b'i', 2, 2]), vec![b'h', b'I', 2]);

        let mut regs = [0u32; 7];
        regs[0] = 2;
        let mut d_vec = vec![
            0u8.wrapping_sub(5),
            0u8.wrapping_sub(2),
            0u8.wrapping_sub(8),
            0u8.wrapping_sub(1),
        ];
        apply_standard_filter(StandardFilter::Delta, &mut d_vec, &regs).unwrap();
        assert_eq!(d_vec, vec![5, 8, 7, 9]);

        // Non-standard bytecode must NOT match the allow-list.
        assert_eq!(StandardFilter::identify(b"arbitrary-untrusted-vm"), None);
    }

    #[test]
    fn rar4_ppmd_block_decodes_cleanly() {
        let payload = b"PPMD-H_CLEAN_ROOM_OK!";
        let mut enc = SimplePpmdEncoder::new();
        for &b in payload {
            enc.encode_symbol(b);
        }
        // Emit esc_char (2) + opcode 2 (end of file)
        enc.encode_symbol(2);
        enc.encode_symbol(2);
        let range_bytes = enc.finish();

        // Header byte: 0x80 (PPMd) | 0x20 (Reset) | 0x03 (max_order = 4)
        // Next byte: 0x00 (max_mb = 1 MiB)
        let mut packed = vec![0x80 | 0x20 | 0x03, 0x00];
        packed.extend_from_slice(&range_bytes);

        let mut dec = Rar29Decoder::new();
        let mut out = Vec::new();
        dec.decode_entry(&packed, payload.len() as u64, false, None, &mut |chunk| {
            out.extend_from_slice(chunk);
            Ok(())
        })
        .unwrap();
        assert_eq!(out, payload);
    }

    #[test]
    fn rar4_corrupt_huffman_and_unknown_vm_rejected_without_panic() {
        // 1. Unknown custom VM bytecode must be explicitly rejected with ZiprError::Codec.
        let table = build_simple_rar29_table();
        let ld = canonical_codes(&table[0..NC]);
        let mut bw = BitWriter::new();
        write_rar29_table(&mut bw, true, &table);
        write_rar29_vm_filter(
            &mut bw,
            &ld,
            0,
            16,
            Some(&[(0, 1)]),
            b"EVIL_CUSTOM_VM_BYTECODE_PAYLOAD",
        );
        write_ld(&mut bw, &ld, 256);
        bw.write_bits(0b00, 2);
        let vm_stream = bw.finish();

        let mut dec = Rar29Decoder::new();
        let err = dec
            .decode_entry(&vm_stream, 64, false, None, &mut |_| Ok(()))
            .unwrap_err();
        assert!(
            matches!(err, ZiprError::Codec { ref codec, .. } if codec == "RAR4-VM"),
            "expected RAR4-VM rejection, got: {err}"
        );

        // 2. Truncated / corrupt Huffman table must error cleanly without panicking.
        let corrupt = [0x00u8, 0xFF, 0xFF, 0xFF];
        assert!(
            dec.decode_entry(&corrupt, 128, false, None, &mut |_| Ok(()))
                .is_err()
        );

        // 3. Repeat distance referencing uninitialized LRU slot (sym 259) must error.
        let mut bw_lru = BitWriter::new();
        write_rar29_table(&mut bw_lru, true, &table);
        write_ld(&mut bw_lru, &ld, 259);
        write_ld(&mut bw_lru, &ld, 256);
        bw_lru.write_bits(0b00, 2);
        let lru_stream = bw_lru.finish();
        assert!(
            dec.decode_entry(&lru_stream, 16, false, None, &mut |_| Ok(()))
                .is_err()
        );

        // 4. Unsupported legacy RAR 1.5 version returns a clear version-specific error.
        let mut archive = Vec::new();
        archive.extend_from_slice(RAR4_MAGIC);
        push_rar4_file(
            &mut archive,
            b"old.bin",
            b"1234",
            16,
            0,
            0x33,
            15,
            0,
            0,
            3,
            0o100644,
        );
        let c = Rar4Container::open(ArchiveSource::from_bytes("old.rar", archive)).unwrap();
        let verr = c.read_entry_bytes(0, None, None).unwrap_err();
        assert!(verr.to_string().contains("15"), "unexpected error: {verr}");
    }

    #[test]
    fn rar4_extract_to_enforces_bomb_guard_and_cancel_flag() {
        let payload = b"BOMB_GUARD_AND_CANCEL_TEST_PAYLOAD_".repeat(64);
        let packed = encode_rar29_literals(&payload);
        let mut archive = Vec::new();
        archive.extend_from_slice(RAR4_MAGIC);
        push_rar4_file(
            &mut archive,
            b"big.txt",
            &packed,
            payload.len() as u32,
            crc32_hash(&payload),
            0x33,
            29,
            0,
            0,
            3,
            0o100644,
        );
        let c = Rar4Container::open(ArchiveSource::from_bytes("bomb.rar", archive)).unwrap();

        // Bomb guard rejects oversized extraction and cleans up newly created partial file.
        let out_bomb = unique_tmp_dir("bomb");
        let mut opts = ExtractOptions::new(&out_bomb);
        opts.conflict = ConflictPolicy::Overwrite;
        opts.bomb_limits.max_total_bytes = Some(128);
        assert!(c.extract_to(&opts, None).is_err());
        assert!(
            !out_bomb.join("big.txt").exists(),
            "created_new partial file must be removed on bomb error"
        );
        let _ = std::fs::remove_dir_all(&out_bomb);

        // Pre-set cancel flag aborts before creating output file.
        let out_cancel = unique_tmp_dir("cancel");
        let mut cancel_opts = ExtractOptions::new(&out_cancel);
        cancel_opts.cancel_flag = Arc::new(AtomicBool::new(true));
        let err = c.extract_to(&cancel_opts, None).unwrap_err();
        assert!(matches!(err, ZiprError::Cancelled));
        assert!(!out_cancel.join("big.txt").exists());
        let _ = std::fs::remove_dir_all(&out_cancel);

        // CRC mismatch removes newly created output file.
        let mut bad_archive = Vec::new();
        bad_archive.extend_from_slice(RAR4_MAGIC);
        push_rar4_file(
            &mut bad_archive,
            b"bad_crc.txt",
            &packed,
            payload.len() as u32,
            crc32_hash(&payload) ^ 0xDEAD_BEEF,
            0x33,
            29,
            0,
            0,
            3,
            0o100644,
        );
        let c_bad = Rar4Container::open(ArchiveSource::from_bytes("bad.rar", bad_archive)).unwrap();
        let out_crc = unique_tmp_dir("badcrc");
        assert!(c_bad.extract_to(&ExtractOptions::new(&out_crc), None).is_err());
        assert!(
            !out_crc.join("bad_crc.txt").exists(),
            "created_new output must be removed on CRC mismatch"
        );
        let _ = std::fs::remove_dir_all(&out_crc);
    }

    #[test]
    fn rar4_write_entry_to_streams_and_enforces_limits() {
        let store_data = b"store-stream-data";
        let lz_data = b"compressed-stream-data-payload!";
        let packed_lz = encode_rar29_literals(lz_data);

        let mut archive = Vec::new();
        archive.extend_from_slice(RAR4_MAGIC);
        push_rar4_file(
            &mut archive,
            b"s.bin",
            store_data,
            store_data.len() as u32,
            crc32_hash(store_data),
            0x30,
            29,
            0,
            0,
            3,
            0o100644,
        );
        push_rar4_file(
            &mut archive,
            b"z.txt",
            &packed_lz,
            lz_data.len() as u32,
            crc32_hash(lz_data),
            0x33,
            29,
            0,
            0,
            3,
            0o100644,
        );

        let c = Rar4Container::open(ArchiveSource::from_bytes("stream.rar", archive)).unwrap();
        let mut sink0 = Vec::new();
        assert_eq!(
            c.write_entry_to(0, None, &BombLimits::default(), None, &mut sink0)
                .unwrap(),
            store_data.len() as u64
        );
        assert_eq!(sink0, store_data);

        let mut sink1 = Vec::new();
        assert_eq!(
            c.write_entry_to(1, None, &BombLimits::default(), None, &mut sink1)
                .unwrap(),
            lz_data.len() as u64
        );
        assert_eq!(sink1, lz_data);

        // Enforce BombLimits
        let tiny = BombLimits {
            max_total_bytes: Some(8),
            ..BombLimits::default()
        };
        assert!(
            c.write_entry_to(1, None, &tiny, None, &mut Vec::new())
                .is_err()
        );

        // Enforce cancel_flag
        let cancel = AtomicBool::new(true);
        let err = c
            .write_entry_to(1, None, &BombLimits::default(), Some(&cancel), &mut Vec::new())
            .unwrap_err();
        assert!(matches!(err, ZiprError::Cancelled));
    }

    #[allow(clippy::too_many_arguments)]
    fn push_rar4_file_with_salt(
        archive: &mut Vec<u8>,
        name: &[u8],
        salt: &[u8; 8],
        packed: &[u8],
        unpacked_len: u32,
        crc32: u32,
        method: u8,
        unp_ver: u8,
        extra_flags: u16,
    ) {
        let mut hdr = Vec::new();
        hdr.push(HEAD_FILE);
        hdr.extend_from_slice(&(0x8000u16 | LHD_PASSWORD | LHD_SALT | extra_flags).to_le_bytes());
        let total_hdr_len = (32 + name.len() + 8) as u16;
        hdr.extend_from_slice(&total_hdr_len.to_le_bytes());
        hdr.extend_from_slice(&(packed.len() as u32).to_le_bytes());
        hdr.extend_from_slice(&unpacked_len.to_le_bytes());
        hdr.push(3); // Unix host_os
        hdr.extend_from_slice(&crc32.to_le_bytes());
        hdr.extend_from_slice(&0u32.to_le_bytes());
        hdr.push(unp_ver);
        hdr.push(method);
        hdr.extend_from_slice(&(name.len() as u16).to_le_bytes());
        hdr.extend_from_slice(&0o100644u32.to_le_bytes());
        hdr.extend_from_slice(name);
        hdr.extend_from_slice(salt);
        let crc16 = (crc32_hash(&hdr) & 0xFFFF) as u16;
        archive.extend_from_slice(&crc16.to_le_bytes());
        archive.extend_from_slice(&hdr);
        archive.extend_from_slice(packed);
    }

    #[test]
    fn rar4_aes128_kdf_and_decrypt_m0_and_m3_roundtrip() {
        use zipr_codecs::encrypt_rar4_aes128_cbc;

        let salt_m0 = [0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF];
        let pt_m0 = b"RAR4 AES-128-CBC stored secret payload!!";
        let ct_m0 = encrypt_rar4_aes128_cbc(pt_m0, "hunter2", &salt_m0).unwrap();

        let salt_m3 = [0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10];
        let pt_m3 = b"RAR4_AES128_M3_COMPRESSED_PAYLOAD_OK!".repeat(3);
        let raw_m3 = encode_rar29_literals(&pt_m3);
        let ct_m3 = encrypt_rar4_aes128_cbc(&raw_m3, "hunter2", &salt_m3).unwrap();

        let mut archive = Vec::new();
        archive.extend_from_slice(RAR4_MAGIC);
        push_rar4_file_with_salt(
            &mut archive,
            b"secret_m0.txt",
            &salt_m0,
            &ct_m0,
            pt_m0.len() as u32,
            crc32_hash(pt_m0),
            0x30,
            29,
            0,
        );
        push_rar4_file_with_salt(
            &mut archive,
            b"secret_m3.txt",
            &salt_m3,
            &ct_m3,
            pt_m3.len() as u32,
            crc32_hash(&pt_m3),
            0x33,
            29,
            0,
        );

        let c = Rar4Container::open(ArchiveSource::from_bytes("enc.rar", archive)).unwrap();
        assert!(c.entries()[0].encrypted);
        assert!(c.entries()[1].encrypted);
        assert!(matches!(
            c.read_entry_bytes(0, None, None),
            Err(ZiprError::PasswordRequired)
        ));
        assert_eq!(c.read_entry_bytes(0, Some("hunter2"), None).unwrap(), pt_m0);
        assert_eq!(c.read_entry_bytes(1, Some("hunter2"), None).unwrap(), pt_m3);
        assert_eq!(
            c.verify_all(Some("hunter2")).unwrap(),
            (2, (pt_m0.len() + pt_m3.len()) as u64)
        );
    }

    #[test]
    fn rar4_aes128_wrong_password_fails_cleanly() {
        use zipr_codecs::encrypt_rar4_aes128_cbc;

        let salt = [0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44];
        let pt = b"confidential m0 payload";
        let ct = encrypt_rar4_aes128_cbc(pt, "right-password", &salt).unwrap();

        let mut archive = Vec::new();
        archive.extend_from_slice(RAR4_MAGIC);
        push_rar4_file_with_salt(
            &mut archive,
            b"sec.txt",
            &salt,
            &ct,
            pt.len() as u32,
            crc32_hash(pt),
            0x30,
            29,
            0,
        );
        let c = Rar4Container::open(ArchiveSource::from_bytes("wrongpw.rar", archive)).unwrap();
        assert!(c.read_entry_bytes(0, Some("wrong-password"), None).is_err());
        assert!(c.verify_all(Some("wrong-password")).is_err());
    }

    #[test]
    fn rar4_conflict_skip_solid_anchor_separated_by_dir() {
        let table = build_simple_rar29_table();
        let ld = canonical_codes(&table[0..NC]);
        let dd = canonical_codes(&table[NC..NC + crate::rar29::DC]);

        let file1 = b"SOLID_DICT_SEED!";
        let mut bw1 = BitWriter::new();
        write_rar29_table(&mut bw1, true, &table);
        for &b in file1 {
            write_ld(&mut bw1, &ld, b as usize);
        }
        write_ld(&mut bw1, &ld, 256);
        bw1.write_bits(0b00, 2);
        let packed1 = bw1.finish();

        let mut bw2 = BitWriter::new();
        write_ld(&mut bw2, &ld, b'-' as usize);
        write_ld(&mut bw2, &ld, 274); // len=6
        write_dd(&mut bw2, &dd, 8); // dist=17 -> copies "SOLID_" from file1
        bw2.write_bits(0, 3);
        for &b in b"OK" {
            write_ld(&mut bw2, &ld, b as usize);
        }
        write_ld(&mut bw2, &ld, 256);
        bw2.write_bits(0b00, 2);
        let packed2 = bw2.finish();
        let file2 = b"-SOLID_OK";

        let mut archive = Vec::new();
        archive.extend_from_slice(RAR4_MAGIC);
        push_rar4_file(
            &mut archive,
            b"sub/first.txt",
            &packed1,
            file1.len() as u32,
            crc32_hash(file1),
            0x33,
            29,
            0,
            0,
            3,
            0o100644,
        );
        // Intervening directory entry between non-solid anchor and LHD_SOLID child.
        push_rar4_file(
            &mut archive,
            b"sub",
            &[],
            0,
            0,
            0x30,
            29,
            LHD_DIRECTORY_MASK,
            0,
            3,
            0o040755,
        );
        push_rar4_file(
            &mut archive,
            b"sub/second.txt",
            &packed2,
            file2.len() as u32,
            crc32_hash(file2),
            0x33,
            29,
            LHD_SOLID,
            0,
            3,
            0o100644,
        );

        let c = Rar4Container::open(ArchiveSource::from_bytes("dir_gap_solid.rar", archive))
            .unwrap();
        assert!(c.entries()[1].is_dir);
        assert_eq!(c.entries()[2].solid_group, Some(1));

        let out = unique_tmp_dir("dir_gap_solid");
        let sub_dir = out.join("sub");
        std::fs::create_dir_all(&sub_dir).unwrap();
        let first_path = sub_dir.join("first.txt");
        let second_path = sub_dir.join("second.txt");
        std::fs::write(&first_path, b"KEEP_EXISTING").unwrap();

        let mut opts = ExtractOptions::new(&out);
        opts.conflict = ConflictPolicy::Skip;
        let summary = c.extract_to(&opts, None).unwrap();
        assert_eq!(summary.skipped, 1);
        assert_eq!(summary.files_extracted, 1);
        assert_eq!(std::fs::read(&first_path).unwrap(), b"KEEP_EXISTING");
        assert_eq!(std::fs::read(&second_path).unwrap(), file2);
        let _ = std::fs::remove_dir_all(&out);
    }

    #[test]
    fn rar4_stored_anchor_populates_solid_window() {
        let table = build_simple_rar29_table();
        let ld = canonical_codes(&table[0..NC]);
        let dd = canonical_codes(&table[NC..NC + crate::rar29::DC]);

        let file1 = b"SOLID_DICT_SEED!";
        let mut bw2 = BitWriter::new();
        // Stored anchor has no Huffman table, so solid child emits its own table header first.
        write_rar29_table(&mut bw2, true, &table);
        write_ld(&mut bw2, &ld, b'-' as usize);
        write_ld(&mut bw2, &ld, 274); // len=6
        write_dd(&mut bw2, &dd, 8); // dist=17 -> copies "SOLID_" from stored anchor
        bw2.write_bits(0, 3);
        for &b in b"OK" {
            write_ld(&mut bw2, &ld, b as usize);
        }
        write_ld(&mut bw2, &ld, 256);
        bw2.write_bits(0b00, 2);
        let packed2 = bw2.finish();
        let file2 = b"-SOLID_OK";

        // Cover both unp_ver=29 and legacy unp_ver=20 on the stored anchor.
        for anchor_ver in [29u8, 20u8] {
            let mut archive = Vec::new();
            archive.extend_from_slice(RAR4_MAGIC);
            push_rar4_file(
                &mut archive,
                b"seed.txt",
                file1,
                file1.len() as u32,
                crc32_hash(file1),
                0x30,
                anchor_ver,
                0,
                0,
                3,
                0o100644,
            );
            push_rar4_file(
                &mut archive,
                b"child.txt",
                &packed2,
                file2.len() as u32,
                crc32_hash(file2),
                0x33,
                29,
                LHD_SOLID,
                0,
                3,
                0o100644,
            );

            let c = Rar4Container::open(ArchiveSource::from_bytes("stored_anchor.rar", archive))
                .unwrap();
            assert_eq!(c.read_entry_bytes(1, None, None).unwrap(), file2);
            assert_eq!(
                c.verify_all(None).unwrap(),
                (2, (file1.len() + file2.len()) as u64)
            );

            let out = unique_tmp_dir(&format!("stored_anchor_v{anchor_ver}"));
            let summary = c.extract_to(&ExtractOptions::new(&out), None).unwrap();
            assert_eq!(summary.files_extracted, 2);
            assert_eq!(std::fs::read(out.join("seed.txt")).unwrap(), file1);
            assert_eq!(std::fs::read(out.join("child.txt")).unwrap(), file2);

            // Skipping the stored anchor must still populate the solid window for child.txt.
            std::fs::write(out.join("seed.txt"), b"KEEP_SEED").unwrap();
            std::fs::remove_file(out.join("child.txt")).unwrap();
            let mut skip_opts = ExtractOptions::new(&out);
            skip_opts.conflict = ConflictPolicy::Skip;
            let skip_sum = c.extract_to(&skip_opts, None).unwrap();
            assert_eq!(skip_sum.skipped, 1);
            assert_eq!(skip_sum.files_extracted, 1);
            assert_eq!(std::fs::read(out.join("seed.txt")).unwrap(), b"KEEP_SEED");
            assert_eq!(std::fs::read(out.join("child.txt")).unwrap(), file2);
            let _ = std::fs::remove_dir_all(&out);
        }
    }

    #[test]
    fn rar4_mid_chain_stored_entry_preserves_huffman_tables() {
        let table = build_simple_rar29_table();
        let ld = canonical_codes(&table[0..NC]);
        let dd = canonical_codes(&table[NC..NC + crate::rar29::DC]);

        let file0 = b"AAAA";
        let mut bw0 = BitWriter::new();
        write_rar29_table(&mut bw0, true, &table);
        for &b in file0 {
            write_ld(&mut bw0, &ld, b as usize);
        }
        write_ld(&mut bw0, &ld, 256);
        bw0.write_bits(0b00, 2); // keep table active across solid entries
        let packed0 = bw0.finish();

        let file1 = b"SOLID_DICT_SEED!";

        // Reuses file0's Huffman table without emitting a new table header,
        // while copying "SOLID_" from the mid-chain stored entry file1.
        let mut bw2 = BitWriter::new();
        write_ld(&mut bw2, &ld, b'-' as usize);
        write_ld(&mut bw2, &ld, 274); // len=6
        write_dd(&mut bw2, &dd, 8); // dist=17 -> copies "SOLID_" from file1
        bw2.write_bits(0, 3);
        for &b in b"OK" {
            write_ld(&mut bw2, &ld, b as usize);
        }
        write_ld(&mut bw2, &ld, 256);
        bw2.write_bits(0b00, 2);
        let packed2 = bw2.finish();
        let file2 = b"-SOLID_OK";

        let mut archive = Vec::new();
        archive.extend_from_slice(RAR4_MAGIC);
        push_rar4_file(
            &mut archive,
            b"a.txt",
            &packed0,
            file0.len() as u32,
            crc32_hash(file0),
            0x33,
            29,
            0,
            0,
            3,
            0o100644,
        );
        push_rar4_file(
            &mut archive,
            b"b_store.txt",
            file1,
            file1.len() as u32,
            crc32_hash(file1),
            0x30,
            29,
            LHD_SOLID,
            0,
            3,
            0o100644,
        );
        push_rar4_file(
            &mut archive,
            b"c.txt",
            &packed2,
            file2.len() as u32,
            crc32_hash(file2),
            0x33,
            29,
            LHD_SOLID,
            0,
            3,
            0o100644,
        );

        let c = Rar4Container::open(ArchiveSource::from_bytes("mid_store.rar", archive)).unwrap();
        assert_eq!(c.read_entry_bytes(2, None, None).unwrap(), file2);
        assert_eq!(
            c.verify_all(None).unwrap(),
            (3, (file0.len() + file1.len() + file2.len()) as u64)
        );

        let out = unique_tmp_dir("mid_store");
        let summary = c.extract_to(&ExtractOptions::new(&out), None).unwrap();
        assert_eq!(summary.files_extracted, 3);
        assert_eq!(std::fs::read(out.join("a.txt")).unwrap(), file0);
        assert_eq!(std::fs::read(out.join("b_store.txt")).unwrap(), file1);
        assert_eq!(std::fs::read(out.join("c.txt")).unwrap(), file2);

        // Skipping the mid-chain stored entry must still preserve tables and append window bytes.
        std::fs::write(out.join("b_store.txt"), b"KEEP_MID").unwrap();
        std::fs::remove_file(out.join("c.txt")).unwrap();
        let mut skip_opts = ExtractOptions::new(&out);
        skip_opts.conflict = ConflictPolicy::Skip;
        let skip_sum = c.extract_to(&skip_opts, None).unwrap();
        assert_eq!(skip_sum.skipped, 2);
        assert_eq!(skip_sum.files_extracted, 1);
        assert_eq!(std::fs::read(out.join("b_store.txt")).unwrap(), b"KEEP_MID");
        assert_eq!(std::fs::read(out.join("c.txt")).unwrap(), file2);
        let _ = std::fs::remove_dir_all(&out);
    }

    #[test]
    fn rar4_conflict_skip_does_not_count_against_max_total_files() {
        let mut archive = Vec::new();
        archive.extend_from_slice(RAR4_MAGIC);
        push_rar4_file(
            &mut archive,
            b"a.txt",
            b"aaaa",
            4,
            crc32_hash(b"aaaa"),
            0x30,
            29,
            0,
            0,
            3,
            0o100644,
        );
        push_rar4_file(
            &mut archive,
            b"b.txt",
            b"bbbb",
            4,
            crc32_hash(b"bbbb"),
            0x30,
            29,
            0,
            0,
            3,
            0o100644,
        );

        let c = Rar4Container::open(ArchiveSource::from_bytes("skip_bomb.rar", archive)).unwrap();
        let out = unique_tmp_dir("skip_bomb");
        std::fs::write(out.join("a.txt"), b"keep-a").unwrap();
        std::fs::write(out.join("b.txt"), b"keep-b").unwrap();

        let mut opts = ExtractOptions::new(&out);
        opts.conflict = ConflictPolicy::Skip;
        opts.bomb_limits.max_total_files = Some(1);

        let summary = c.extract_to(&opts, None).unwrap();
        assert_eq!(summary.files_extracted, 0);
        assert_eq!(summary.skipped, 2);
        assert_eq!(summary.bytes_written, 0);
        assert_eq!(std::fs::read(out.join("a.txt")).unwrap(), b"keep-a");
        assert_eq!(std::fs::read(out.join("b.txt")).unwrap(), b"keep-b");

        // One skipped + one newly extracted file still fits within max_total_files = Some(1).
        std::fs::remove_file(out.join("b.txt")).unwrap();
        let summary2 = c.extract_to(&opts, None).unwrap();
        assert_eq!(summary2.files_extracted, 1);
        assert_eq!(summary2.skipped, 1);
        assert_eq!(std::fs::read(out.join("a.txt")).unwrap(), b"keep-a");
        assert_eq!(std::fs::read(out.join("b.txt")).unwrap(), b"bbbb");

        // Two new files exceed max_total_files = Some(1); rejected file must not remain on disk.
        std::fs::remove_file(out.join("a.txt")).unwrap();
        std::fs::remove_file(out.join("b.txt")).unwrap();
        assert!(c.extract_to(&opts, None).is_err());
        let surviving: Vec<&str> = ["a.txt", "b.txt"]
            .into_iter()
            .filter(|name| out.join(name).exists())
            .collect();
        assert_eq!(surviving.len(), 1, "rejected newly-created file must be removed");
        assert_eq!(std::fs::metadata(out.join(surviving[0])).unwrap().len(), 4);
        let _ = std::fs::remove_dir_all(&out);
    }

    #[test]
    fn rar4_solid_replay_enforces_bomb_limits_on_all_paths() {
        let seed = b"SEED_PAYLOAD_0123456789ABCDEF";
        let packed_seed = encode_rar29_literals(seed);
        let child = b"CHILD!";
        let table = build_simple_rar29_table();
        let ld = canonical_codes(&table[0..NC]);
        let mut bw_child = BitWriter::new();
        // seed's EOB (sym 256 + 0b00) keeps the Huffman table active for the solid child.
        for &b in child {
            write_ld(&mut bw_child, &ld, b as usize);
        }
        write_ld(&mut bw_child, &ld, 256);
        bw_child.write_bits(0b00, 2);
        let packed_child = bw_child.finish();

        let mut archive = Vec::new();
        archive.extend_from_slice(RAR4_MAGIC);
        push_rar4_file(
            &mut archive,
            b"seed.txt",
            &packed_seed,
            seed.len() as u32,
            crc32_hash(seed),
            0x33,
            29,
            0,
            0,
            3,
            0o100644,
        );
        push_rar4_file(
            &mut archive,
            b"child.txt",
            &packed_child,
            child.len() as u32,
            crc32_hash(child),
            0x33,
            29,
            LHD_SOLID,
            0,
            3,
            0o100644,
        );
        let c = Rar4Container::open(ArchiveSource::from_bytes("replay_bomb.rar", archive)).unwrap();

        // write_entry_to enforces max_total_bytes on solid predecessor replay.
        let tight = BombLimits {
            max_total_bytes: Some(16),
            ..BombLimits::default()
        };
        assert!(
            c.write_entry_to(1, None, &tight, None, &mut Vec::new())
                .is_err()
        );

        // extract_to enforces max_total_bytes on unselected solid predecessor replay.
        let out_unsel = unique_tmp_dir("replay_unsel");
        let mut unsel_opts = ExtractOptions::new(&out_unsel);
        unsel_opts.selected_ids = Some(vec![1]);
        unsel_opts.bomb_limits = tight;
        assert!(c.extract_to(&unsel_opts, None).is_err());
        assert!(!out_unsel.join("child.txt").exists());
        let _ = std::fs::remove_dir_all(&out_unsel);

        // extract_to enforces max_total_bytes on conflict-skipped solid predecessor replay.
        let out_skip = unique_tmp_dir("replay_skip");
        std::fs::write(out_skip.join("seed.txt"), b"KEEP_SEED").unwrap();
        let mut skip_opts = ExtractOptions::new(&out_skip);
        skip_opts.conflict = ConflictPolicy::Skip;
        skip_opts.bomb_limits = tight;
        assert!(c.extract_to(&skip_opts, None).is_err());
        assert_eq!(std::fs::read(out_skip.join("seed.txt")).unwrap(), b"KEEP_SEED");
        assert!(!out_skip.join("child.txt").exists());
        let _ = std::fs::remove_dir_all(&out_skip);

        // read_entry_bytes still replays valid predecessor cleanly.
        assert_eq!(c.read_entry_bytes(1, None, None).unwrap(), child);
    }

    #[test]
    fn rar4_duplicate_target_paths_extract_without_race() {
        let first = b"FIRST_DUP_ENTRY_PAYLOAD";
        let second = b"SECOND_DUP_ENTRY_PAYLOAD";
        let mut archive = Vec::new();
        archive.extend_from_slice(RAR4_MAGIC);
        push_rar4_file(
            &mut archive,
            b"dup.txt",
            first,
            first.len() as u32,
            crc32_hash(first),
            0x30,
            29,
            0,
            0,
            3,
            0o100644,
        );
        push_rar4_file(
            &mut archive,
            b"dup.txt",
            second,
            second.len() as u32,
            crc32_hash(second),
            0x30,
            29,
            0,
            0,
            3,
            0o100644,
        );
        let c = Rar4Container::open(ArchiveSource::from_bytes("dups.rar", archive)).unwrap();
        let out = unique_tmp_dir("dups");
        let mut opts = ExtractOptions::new(&out);
        opts.conflict = ConflictPolicy::Overwrite;
        let summary = c.extract_to(&opts, None).unwrap();
        assert_eq!(summary.files_extracted, 2);
        assert_eq!(std::fs::read(out.join("dup.txt")).unwrap(), second);
        let _ = std::fs::remove_dir_all(&out);
    }

    #[test]
    fn rar4_read_entry_bytes_rejects_unpacked_size_above_limit() {
        let mut archive = Vec::new();
        archive.extend_from_slice(RAR4_MAGIC);
        push_rar4_file(
            &mut archive,
            b"x",
            b"",
            0,
            0,
            0x30,
            29,
            LHD_LARGE,
            0,
            3,
            0o100644,
        );
        // Patch the header's LHD_LARGE high 32-bit fields so unpacked_size = 3 GiB (packed_size = 0).
        let mut patched = Vec::new();
        let name = b"huge.bin";
        let mut hdr = Vec::new();
        hdr.push(HEAD_FILE);
        hdr.extend_from_slice(&(0x8000u16 | LHD_LARGE).to_le_bytes());
        let total_hdr_len = (32 + 8 + name.len()) as u16;
        hdr.extend_from_slice(&total_hdr_len.to_le_bytes());
        hdr.extend_from_slice(&0u32.to_le_bytes()); // pack_lo
        hdr.extend_from_slice(&0xC000_0000u32.to_le_bytes()); // unp_lo (3 GiB)
        hdr.push(3); // host_os
        hdr.extend_from_slice(&0u32.to_le_bytes()); // crc32
        hdr.extend_from_slice(&0u32.to_le_bytes()); // dos_dt
        hdr.push(29); // unp_ver
        hdr.push(0x30); // store
        hdr.extend_from_slice(&(name.len() as u16).to_le_bytes());
        hdr.extend_from_slice(&0o100644u32.to_le_bytes());
        hdr.extend_from_slice(&0u32.to_le_bytes()); // pack_hi
        hdr.extend_from_slice(&0u32.to_le_bytes()); // unp_hi
        hdr.extend_from_slice(name);
        let crc16 = (crc32_hash(&hdr) & 0xFFFF) as u16;
        patched.extend_from_slice(RAR4_MAGIC);
        patched.extend_from_slice(&crc16.to_le_bytes());
        patched.extend_from_slice(&hdr);

        let c = Rar4Container::open(ArchiveSource::from_bytes("huge.rar", patched)).unwrap();
        let err = c.read_entry_bytes(0, None, None).unwrap_err();
        assert!(
            matches!(err, ZiprError::Codec { .. }),
            "expected ZiprError::Codec for entry above MAX_DECOMPRESS_LIMIT, got: {err}"
        );

        // Truncated LHD_LARGE header (missing 8-byte high sizes) must return CorruptHeader.
        assert!(matches!(
            Rar4Container::open(ArchiveSource::from_bytes("trunc_large.rar", archive)),
            Err(ZiprError::CorruptHeader(_))
        ));
    }

    #[test]
    fn rar4_rejects_split_flags_and_mixed_solid_versions() {
        for flag in [LHD_SPLIT_BEFORE, LHD_SPLIT_AFTER] {
            let mut archive = Vec::new();
            archive.extend_from_slice(RAR4_MAGIC);
            push_rar4_file(
                &mut archive,
                b"part.bin",
                b"abc",
                3,
                crc32_hash(b"abc"),
                0x30,
                29,
                flag,
                0,
                3,
                0o100644,
            );
            assert!(matches!(
                Rar4Container::open(ArchiveSource::from_bytes("split.rar", archive)),
                Err(ZiprError::UnsupportedFormat(_))
            ));
        }

        // Mixed v29 -> mid-chain stored -> v20 inside one solid chain must return Codec error.
        let file0 = b"AAAA";
        let packed0 = encode_rar29_literals(file0);
        let mid = b"MIDDLE";
        let mut archive = Vec::new();
        archive.extend_from_slice(RAR4_MAGIC);
        push_rar4_file(
            &mut archive,
            b"a.txt",
            &packed0,
            file0.len() as u32,
            crc32_hash(file0),
            0x33,
            29,
            0,
            0,
            3,
            0o100644,
        );
        push_rar4_file(
            &mut archive,
            b"b_store.txt",
            mid,
            mid.len() as u32,
            crc32_hash(mid),
            0x30,
            29,
            LHD_SOLID,
            0,
            3,
            0o100644,
        );
        push_rar4_file(
            &mut archive,
            b"c_v20.txt",
            b"1234",
            4,
            0,
            0x33,
            20,
            LHD_SOLID,
            0,
            3,
            0o100644,
        );
        let c = Rar4Container::open(ArchiveSource::from_bytes("mixed_ver.rar", archive)).unwrap();
        assert!(matches!(
            c.read_entry_bytes(2, None, None),
            Err(ZiprError::Codec { .. })
        ));
        assert!(matches!(c.verify_all(None), Err(ZiprError::Codec { .. })));

        // Direct v29 -> v20 solid transition (without stored entry) must also return Codec error.
        let mut direct_archive = Vec::new();
        direct_archive.extend_from_slice(RAR4_MAGIC);
        push_rar4_file(
            &mut direct_archive,
            b"a.txt",
            &packed0,
            file0.len() as u32,
            crc32_hash(file0),
            0x33,
            29,
            0,
            0,
            3,
            0o100644,
        );
        push_rar4_file(
            &mut direct_archive,
            b"b_v20.txt",
            b"1234",
            4,
            0,
            0x33,
            20,
            LHD_SOLID,
            0,
            3,
            0o100644,
        );
        let c_direct =
            Rar4Container::open(ArchiveSource::from_bytes("mixed_direct.rar", direct_archive))
                .unwrap();
        assert!(matches!(
            c_direct.read_entry_bytes(1, None, None),
            Err(ZiprError::Codec { .. })
        ));
    }
}
