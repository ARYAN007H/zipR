use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::io::{self, BufReader, BufWriter, Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use flate2::{Decompress, FlushDecompress, Status};
use rayon::prelude::*;
use sevenz_rust2::{Archive as SevenZArchive, BlockDecoder, Password as SevenZPassword};
use tar::Archive as TarArchive;
use zip::{CompressionMethod, HasZipMetadata, ZipArchive};
use zipr_codecs::{
    crc32_hash, decode_unix_compress_z, decompress_bytes, decompress_gzip, decompress_raw_deflate,
    decompress_raw_deflate_into, parse_rfc1952_header,
};
use zipr_core::{
    ArchiveContainer, ArchiveSource, BombGuard, BombLimits, CodecId, ExtractOptions,
    ExtractSummary, FormatId, OutputCacheFlusher, ProgressUpdate, Result, SolidBlockCache,
    VfsEntry, ZiprError, has_duplicate_target_paths, is_clean_rel_vfs, is_tight_memory_budget,
    normalize_vfs_path, open_target_for_policy_checked,
    prepare_extract_targets, read_to_end_capped, restore_dir_mtimes, sanitize_extract_path,
    set_file_mtime_safe, set_file_permissions_safe, stream_copy_guarded, AdvisingSliceReader,
    DropCacheBufWriter, should_drop_source_cache, strip_vfs_components,
    verify_existing_dir_not_symlink, write_archive_slice_to_file,
};

#[derive(Debug, Clone, Copy)]
enum FastZipMethod {
    Store,
    Deflate,
    Zstd,
    Bzip2,
    Fallback,
}

#[derive(Debug, Clone, Copy)]
struct ZipEntryMeta {
    lfh_or_data_offset: usize,
    resolve_lfh: bool,
    compressed_size: usize,
    uncompressed_size: usize,
    method: FastZipMethod,
    encrypted: bool,
}

impl ZipEntryMeta {
    #[inline(always)]
    fn data_start(&self, bytes: &[u8]) -> Result<usize> {
        if !self.resolve_lfh {
            return Ok(self.lfh_or_data_offset);
        }
        let off = self.lfh_or_data_offset;
        if off.checked_add(30).is_none_or(|e| e > bytes.len())
            || &bytes[off..off + 4] != b"PK\x03\x04"
        {
            return Err(ZiprError::CorruptHeader(
                "invalid PKZIP local file header".into(),
            ));
        }
        let fname_len = u16::from_le_bytes([bytes[off + 26], bytes[off + 27]]) as usize;
        let extra_len = u16::from_le_bytes([bytes[off + 28], bytes[off + 29]]) as usize;
        off.checked_add(30)
            .and_then(|n| n.checked_add(fname_len))
            .and_then(|n| n.checked_add(extra_len))
            .ok_or_else(|| ZiprError::CorruptHeader("PKZIP LFH offset overflow".into()))
    }
}

/// Fast zero-copy PKZIP Central Directory parser: reads EOCD + CD once linearly
/// without touching any Local File Header during `open()`, letting worker threads
/// compute exact payload slices in parallel during extraction.
/// Converts MS-DOS packed date/time fields from a ZIP central directory entry into Unix seconds (UTC).
#[inline]
fn dos_datetime_to_unix(dos_time: u16, dos_date: u16) -> Option<i64> {
    let sec = ((dos_time & 0x1F) * 2) as u32;
    let min = ((dos_time >> 5) & 0x3F) as u32;
    let hour = ((dos_time >> 11) & 0x1F) as u32;
    let day = (dos_date & 0x1F) as i64;
    let month = ((dos_date >> 5) & 0x0F) as i64;
    let year = ((dos_date >> 9) & 0x7F) as i64 + 1980;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour >= 24 || min >= 60 || sec >= 60 {
        return None;
    }
    // Howard Hinnant civil-from-days inverse (proleptic Gregorian -> Unix epoch days).
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = if month > 2 { month - 3 } else { month + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + (day as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + (doe as i64) - 719_468;
    Some(days * 86_400 + (hour as i64) * 3_600 + (min as i64) * 60 + (sec as i64))
}

fn try_fast_open_zip(bytes: &[u8]) -> Option<(Vec<VfsEntry>, Vec<ZipEntryMeta>)> {
    if bytes.len() < 22 {
        return None;
    }
    let min_off = bytes.len().saturating_sub(65_557);
    let mut eocd_pos = None;
    let mut p = bytes.len() - 22;
    loop {
        if bytes[p] == 0x50
            && bytes[p + 1] == 0x4B
            && bytes[p + 2] == 0x05
            && bytes[p + 3] == 0x06
        {
            let comment_len = u16::from_le_bytes([bytes[p + 20], bytes[p + 21]]) as usize;
            if p + 22 + comment_len == bytes.len() {
                eocd_pos = Some(p);
                break;
            }
        }
        if p <= min_off {
            break;
        }
        p -= 1;
    }
    let eocd = eocd_pos?;
    let disk_no = u16::from_le_bytes([bytes[eocd + 4], bytes[eocd + 5]]);
    let cd_disk = u16::from_le_bytes([bytes[eocd + 6], bytes[eocd + 7]]);
    let disk_entries = u16::from_le_bytes([bytes[eocd + 8], bytes[eocd + 9]]);
    let total_entries = u16::from_le_bytes([bytes[eocd + 10], bytes[eocd + 11]]);
    let cd_size = u32::from_le_bytes(bytes[eocd + 12..eocd + 16].try_into().ok()?) as usize;
    let cd_offset = u32::from_le_bytes(bytes[eocd + 16..eocd + 20].try_into().ok()?) as usize;

    if disk_no != 0
        || cd_disk != 0
        || disk_entries != total_entries
        || total_entries == u16::MAX
        || cd_size == u32::MAX as usize
        || cd_offset == u32::MAX as usize
        || cd_offset.checked_add(cd_size)? > eocd
    {
        return None;
    }

    let count = total_entries as usize;
    let mut entries = Vec::with_capacity(count);
    let mut metas = Vec::with_capacity(count);
    let mut cur = cd_offset;
    let cd_end = cd_offset + cd_size;

    for i in 0..count {
        if cur + 46 > cd_end || &bytes[cur..cur + 4] != b"PK\x01\x02" {
            return None;
        }
        let version_made_by_os = bytes[cur + 5];
        let flags = u16::from_le_bytes([bytes[cur + 8], bytes[cur + 9]]);
        let method_raw = u16::from_le_bytes([bytes[cur + 10], bytes[cur + 11]]);
        let dos_time = u16::from_le_bytes([bytes[cur + 12], bytes[cur + 13]]);
        let dos_date = u16::from_le_bytes([bytes[cur + 14], bytes[cur + 15]]);
        let crc32 = u32::from_le_bytes(bytes[cur + 16..cur + 20].try_into().ok()?);
        let comp_u32 = u32::from_le_bytes(bytes[cur + 20..cur + 24].try_into().ok()?);
        let uncomp_u32 = u32::from_le_bytes(bytes[cur + 24..cur + 28].try_into().ok()?);
        let fname_len = u16::from_le_bytes([bytes[cur + 28], bytes[cur + 29]]) as usize;
        let extra_len = u16::from_le_bytes([bytes[cur + 30], bytes[cur + 31]]) as usize;
        let comment_len = u16::from_le_bytes([bytes[cur + 32], bytes[cur + 33]]) as usize;
        let ext_attr = u32::from_le_bytes(bytes[cur + 38..cur + 42].try_into().ok()?);
        let lfh_u32 = u32::from_le_bytes(bytes[cur + 42..cur + 46].try_into().ok()?);

        if (flags & 0x0001) != 0
            || comp_u32 == u32::MAX
            || uncomp_u32 == u32::MAX
            || lfh_u32 == u32::MAX
        {
            return None;
        }

        let name_start = cur + 46;
        let next = name_start
            .checked_add(fname_len)?
            .checked_add(extra_len)?
            .checked_add(comment_len)?;
        if next > cd_end {
            return None;
        }
        let raw_name = std::str::from_utf8(&bytes[name_start..name_start + fname_len]).ok()?;
        let is_dir = raw_name.ends_with('/');

        let (codec, fast_method) = match method_raw {
            0 => (CodecId::Store, FastZipMethod::Store),
            8 => (CodecId::Deflate, FastZipMethod::Deflate),
            9 => (CodecId::Deflate64, FastZipMethod::Fallback),
            12 => (CodecId::Bzip2, FastZipMethod::Bzip2),
            14 => (CodecId::Lzma, FastZipMethod::Fallback),
            93 => (CodecId::Zstd, FastZipMethod::Zstd),
            _ => (CodecId::Unknown, FastZipMethod::Fallback),
        };

        let mut entry = VfsEntry::from_raw_path(i as u64, raw_name, is_dir);
        entry.size = if is_dir { 0 } else { uncomp_u32 as u64 };
        entry.packed_size = comp_u32 as u64;
        entry.crc32 = Some(crc32);
        entry.modified_unix = dos_datetime_to_unix(dos_time, dos_date);
        entry.permissions = if version_made_by_os == 3 { Some(ext_attr >> 16).filter(|&m| m != 0) } else { None };
        entry.encrypted = false;
        entry.codec = codec;
        entry.data_offset = lfh_u32 as u64;
        entry.data_len = comp_u32 as u64;

        metas.push(ZipEntryMeta {
            lfh_or_data_offset: lfh_u32 as usize,
            resolve_lfh: true,
            compressed_size: comp_u32 as usize,
            uncompressed_size: entry.size as usize,
            method: fast_method,
            encrypted: false,
        });
        entries.push(entry);
        cur = next;
    }

    Some((entries, metas))
}

/// High-throughput ZIP container:
/// Parses central directory ONCE on `open()` without seeking Local File Headers,
/// enabling lock-free O(1) parallel slice decompression across Rayon threads via SIMD `zlib-rs`.
struct SourceBytes(ArchiveSource);

impl AsRef<[u8]> for SourceBytes {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

pub struct ZipContainer {
    source: ArchiveSource,
    entries: Vec<VfsEntry>,
    metas: Vec<ZipEntryMeta>,
}

impl ZipContainer {
    pub fn open(source: ArchiveSource) -> Result<Self> {
        let bytes = source.as_bytes();
        if let Some((entries, metas)) = try_fast_open_zip(bytes) {
            return Ok(Self {
                source,
                entries,
                metas,
            });
        }

        let mut archive = ZipArchive::new(Cursor::new(bytes))
            .map_err(|e| ZiprError::CorruptHeader(format!("ZIP header error: {e}")))?;
        let count = archive.len();
        let mut entries = Vec::with_capacity(count);
        let mut metas = Vec::with_capacity(count);

        for i in 0..count {
            let file = archive
                .by_index_raw(i)
                .map_err(|e| ZiprError::CorruptHeader(format!("ZIP entry #{i}: {e}")))?;
            let is_dir = file.is_dir();
            let raw_name = file
                .name()
                .map(|s| s.into_owned())
                .unwrap_or_else(|_| format!("entry_{i}"));
            let mut entry = VfsEntry::from_raw_path(i as u64, &raw_name, is_dir);
            entry.size = if is_dir { 0 } else { file.size() };
            entry.packed_size = file.compressed_size();
            let is_ae2 = file
                .get_metadata()
                .aes_settings()
                .is_some_and(|(_, vendor_version)| vendor_version.is_ae2_encrypted());
            entry.crc32 = if is_ae2 { None } else { Some(file.crc32()) };
            entry.permissions = file.unix_mode();
            entry.encrypted = file.encrypted();
            entry.codec = match file.compression() {
                CompressionMethod::Stored => CodecId::Store,
                CompressionMethod::Deflated => CodecId::Deflate,
                CompressionMethod::Deflate64 => CodecId::Deflate64,
                CompressionMethod::Bzip2 => CodecId::Bzip2,
                CompressionMethod::Zstd => CodecId::Zstd,
                CompressionMethod::Lzma => CodecId::Lzma,
                _ => CodecId::Unknown,
            };
            let data_start_opt = file.data_start();
            let data_start = match data_start_opt {
                Some(off) => usize::try_from(off).map_err(|_| {
                    ZiprError::CorruptHeader("ZIP data offset exceeds platform usize".into())
                })?,
                None => 0,
            };
            let compressed_size = usize::try_from(file.compressed_size()).map_err(|_| {
                ZiprError::CorruptHeader("ZIP compressed size exceeds platform usize".into())
            })?;
            let uncompressed_size = usize::try_from(entry.size).map_err(|_| {
                ZiprError::CorruptHeader("ZIP uncompressed size exceeds platform usize".into())
            })?;
            entry.data_offset = data_start as u64;
            entry.data_len = file.compressed_size();

            let fast_method = if data_start_opt.is_some() {
                match file.compression() {
                    CompressionMethod::Stored => FastZipMethod::Store,
                    CompressionMethod::Deflated => FastZipMethod::Deflate,
                    CompressionMethod::Zstd => FastZipMethod::Zstd,
                    CompressionMethod::Bzip2 => FastZipMethod::Bzip2,
                    _ => FastZipMethod::Fallback,
                }
            } else {
                FastZipMethod::Fallback
            };

            metas.push(ZipEntryMeta {
                lfh_or_data_offset: data_start,
                resolve_lfh: false,
                compressed_size,
                uncompressed_size,
                method: fast_method,
                encrypted: file.encrypted(),
            });
            entries.push(entry);
        }

        Ok(Self {
            source,
            entries,
            metas,
        })
    }
}

impl ArchiveContainer for ZipContainer {
    fn format(&self) -> FormatId {
        FormatId::Zip
    }

    /// Parallel zero-disk ZIP integrity check enforcing `BombLimits::default()` and
    /// releasing processed mmap pages on large archives.
    fn verify_all(&self, password: Option<&str>) -> Result<(u64, u64)> {
        self.verify_all_with_limits(password, &BombLimits::default())
    }

    /// Parallel zero-disk ZIP integrity check with per-worker decompressor, archive handle,
    /// `BombGuard` enforcement, and `advise_dontneed` mmap page release on large archives.
    fn verify_all_with_limits(
        &self,
        password: Option<&str>,
        limits: &BombLimits,
    ) -> Result<(u64, u64)> {
        let bytes = self.source.as_bytes();
        let bomb_guard = BombGuard::new(*limits);

        // Reject overlapping compressed entry spans (Fifield zip bombs) before verifying.
        if limits.reject_overlapping_entries {
            let mut spans: Vec<(usize, usize)> = Vec::with_capacity(self.metas.len());
            for (idx, meta) in self.metas.iter().enumerate() {
                if self.entries[idx].is_dir || meta.compressed_size == 0 {
                    continue;
                }
                if let Ok(start) = meta.data_start(bytes)
                    && let Some(end) = start.checked_add(meta.compressed_size)
                {
                    spans.push((start, end));
                }
            }
            spans.sort_unstable();
            let mut max_end = 0usize;
            for (start, end) in spans {
                if start < max_end {
                    return Err(ZiprError::CorruptHeader(
                        "ZIP archive contains overlapping compressed entry spans (zip bomb detected)"
                            .into(),
                    ));
                }
                max_end = max_end.max(end);
            }
        }

        let drop_archive = should_drop_source_cache(self.source.len(), self.source.len());
        let verified_files = AtomicU64::new(0);
        let verified_bytes = AtomicU64::new(0);
        let entries: Vec<&VfsEntry> = self
            .entries
            .iter()
            .filter(|e| !e.is_dir && !e.is_symlink)
            .collect();

        entries.par_iter().try_for_each_init(
            || {
                (
                    Decompress::new(false),
                    Vec::<u8>::with_capacity(128 * 1024),
                    None::<ZipArchive<Cursor<SourceBytes>>>,
                )
            },
            |(dec, scratch, zip_cache), entry| -> Result<()> {
                let idx = entry.id as usize;
                let meta = self
                    .metas
                    .get(idx)
                    .ok_or_else(|| ZiprError::EntryNotFound(entry.id.to_string()))?;

                bomb_guard.record_file()?;
                let packed_size = meta.compressed_size as u64;
                bomb_guard.check_ratio(&entry.path, meta.uncompressed_size as u64, packed_size)?;

                let (len, actual_crc) =
                    if !meta.encrypted && !matches!(meta.method, FastZipMethod::Fallback) {
                        let data_start = meta.data_start(bytes)?;
                        let end = data_start.checked_add(meta.compressed_size).ok_or_else(|| {
                            ZiprError::CorruptHeader("ZIP entry offset overflow".into())
                        })?;
                        if end > bytes.len() {
                            return Err(ZiprError::CorruptHeader(
                                "ZIP entry compressed slice out of bounds".into(),
                            ));
                        }
                        let raw = &bytes[data_start..end];
                        let drop_cache = should_drop_source_cache(self.source.len(), raw.len());
                        match meta.method {
                            FastZipMethod::Store => {
                                if raw.len() != meta.uncompressed_size {
                                    return Err(ZiprError::CorruptHeader(format!(
                                        "ZIP size mismatch for '{}': expected {}, got {}",
                                        entry.path,
                                        meta.uncompressed_size,
                                        raw.len()
                                    )));
                                }
                                let crc = if drop_cache {
                                    let mut hasher = crc32fast::Hasher::new();
                                    let chunk_size = 256 * 1024usize;
                                    let mut dropped = 0usize;
                                    for (chunk_idx, chunk) in raw.chunks(chunk_size).enumerate() {
                                        hasher.update(chunk);
                                        if (chunk_idx + 1).is_multiple_of(16) {
                                            let end_rel = (chunk_idx + 1)
                                                .saturating_mul(chunk_size)
                                                .min(raw.len());
                                            self.source.advise_dontneed(
                                                data_start + dropped,
                                                end_rel - dropped,
                                            );
                                            dropped = end_rel;
                                        }
                                    }
                                    if raw.len() > dropped {
                                        self.source.advise_dontneed(
                                            data_start + dropped,
                                            raw.len() - dropped,
                                        );
                                    }
                                    hasher.finalize()
                                } else {
                                    let crc = crc32_hash(raw);
                                    if drop_archive {
                                        self.source.advise_dontneed(data_start, raw.len());
                                    }
                                    crc
                                };
                                (raw.len() as u64, crc)
                            }
                            FastZipMethod::Deflate => {
                                if meta.uncompressed_size == 0 && !raw.is_empty() {
                                    let res = stream_to_sink_crc32_bounded(
                                        flate2::read::DeflateDecoder::new(raw),
                                        &entry.path,
                                        0,
                                    )?;
                                    if drop_archive {
                                        self.source.advise_dontneed(data_start, raw.len());
                                    }
                                    res
                                } else if meta.uncompressed_size <= 2 * 1024 * 1024 {
                                    decompress_raw_deflate_into(
                                        raw,
                                        Some(meta.uncompressed_size),
                                        dec,
                                        scratch,
                                    )?;
                                    if scratch.len() != meta.uncompressed_size {
                                        return Err(ZiprError::CorruptHeader(format!(
                                            "decompressed size mismatch for '{}': expected {}, got {}",
                                            entry.path,
                                            meta.uncompressed_size,
                                            scratch.len()
                                        )));
                                    }
                                    if drop_archive {
                                        self.source.advise_dontneed(data_start, raw.len());
                                    }
                                    (scratch.len() as u64, crc32_hash(scratch))
                                } else {
                                    let res = stream_to_sink_crc32_bounded(
                                        flate2::read::DeflateDecoder::new(
                                            AdvisingSliceReader::new(&self.source, data_start, raw),
                                        ),
                                        &entry.path,
                                        meta.uncompressed_size as u64,
                                    )?;
                                    if drop_archive && !drop_cache {
                                        self.source.advise_dontneed(data_start, raw.len());
                                    }
                                    res
                                }
                            }
                            FastZipMethod::Zstd => {
                                let decoder = zstd::stream::read::Decoder::new(
                                    AdvisingSliceReader::new(&self.source, data_start, raw),
                                )
                                .map_err(|e| ZiprError::Codec {
                                    codec: "Zstd".into(),
                                    message: e.to_string(),
                                })?;
                                let res = stream_to_sink_crc32_bounded(
                                    decoder,
                                    &entry.path,
                                    meta.uncompressed_size as u64,
                                )?;
                                if drop_archive && !drop_cache {
                                    self.source.advise_dontneed(data_start, raw.len());
                                }
                                res
                            }
                            FastZipMethod::Bzip2 => {
                                let res = stream_to_sink_crc32_bounded(
                                    bzip2::read::BzDecoder::new(AdvisingSliceReader::new(
                                        &self.source,
                                        data_start,
                                        raw,
                                    )),
                                    &entry.path,
                                    meta.uncompressed_size as u64,
                                )?;
                                if drop_archive && !drop_cache {
                                    self.source.advise_dontneed(data_start, raw.len());
                                }
                                res
                            }
                            FastZipMethod::Fallback => unreachable!(),
                        }
                    } else {
                        let archive = match zip_cache {
                            Some(a) => a,
                            None => {
                                let opened = ZipArchive::new(Cursor::new(SourceBytes(
                                    self.source.clone(),
                                )))
                                .map_err(|e| {
                                    ZiprError::CorruptHeader(format!("ZIP open error: {e}"))
                                })?;
                                zip_cache.insert(opened)
                            }
                        };
                        let res = if meta.encrypted {
                            let pw = password.ok_or(ZiprError::PasswordRequired)?;
                            let file = archive
                                .by_index_decrypt(idx, pw.as_bytes())
                                .map_err(|_| ZiprError::InvalidPassword)?;
                            stream_to_sink_crc32_bounded(
                                file,
                                &entry.path,
                                meta.uncompressed_size as u64,
                            )?
                        } else {
                            let file = archive.by_index(idx).map_err(|e| ZiprError::Codec {
                                codec: "ZIP".into(),
                                message: e.to_string(),
                            })?;
                            stream_to_sink_crc32_bounded(
                                file,
                                &entry.path,
                                meta.uncompressed_size as u64,
                            )?
                        };
                        if drop_archive
                            && meta.lfh_or_data_offset > 0
                            && let Ok(data_start) = meta.data_start(bytes)
                            && data_start
                                .checked_add(meta.compressed_size)
                                .is_some_and(|e| e <= bytes.len())
                        {
                            self.source.advise_dontneed(data_start, meta.compressed_size);
                        }
                        res
                    };

                if len != meta.uncompressed_size as u64 {
                    return Err(ZiprError::CorruptHeader(format!(
                        "decompressed size mismatch for '{}': expected {}, got {}",
                        entry.path, meta.uncompressed_size, len
                    )));
                }
                bomb_guard.record_bytes(len)?;
                bomb_guard.check_ratio(&entry.path, len, packed_size)?;

                if let Some(expected_crc) = entry.crc32
                    && actual_crc != expected_crc
                {
                    return Err(ZiprError::ChecksumMismatch {
                        entry: entry.path.clone(),
                        expected: format!("{expected_crc:08x}"),
                        actual: format!("{actual_crc:08x}"),
                    });
                }
                verified_files.fetch_add(1, Ordering::Relaxed);
                verified_bytes.fetch_add(len, Ordering::Relaxed);
                Ok(())
            },
        )?;

        Ok((
            verified_files.load(Ordering::Relaxed),
            verified_bytes.load(Ordering::Relaxed),
        ))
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
        if meta.encrypted || !matches!(meta.method, FastZipMethod::Store) || self.entries[idx].is_dir
        {
            return None;
        }
        let bytes = self.source.as_bytes();
        let data_start = meta.data_start(bytes).ok()?;
        let end = data_start.checked_add(meta.compressed_size)?;
        bytes.get(data_start..end)
    }

    #[inline]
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
        if self.entries[idx].is_dir {
            return Ok(Vec::new());
        }

        let bytes = self.source.as_bytes();
        // Fast O(1) lock-free path for unencrypted standard ZIP methods
        if !meta.encrypted && !matches!(meta.method, FastZipMethod::Fallback) {
            let data_start = meta.data_start(bytes)?;
            let end = data_start
                .checked_add(meta.compressed_size)
                .ok_or_else(|| ZiprError::CorruptHeader("ZIP entry offset overflow".into()))?;
            if end > bytes.len() {
                return Err(ZiprError::CorruptHeader(
                    "ZIP entry compressed slice out of bounds".into(),
                ));
            }
            let raw = &bytes[data_start..end];
            let mut decoded = match meta.method {
                FastZipMethod::Store => {
                    if raw.len() != meta.uncompressed_size {
                        return Err(ZiprError::CorruptHeader(format!(
                            "ZIP size mismatch for '{}': expected {}, got {}",
                            self.entries[idx].path,
                            meta.uncompressed_size,
                            raw.len()
                        )));
                    }
                    let take = max_bytes.unwrap_or(raw.len()).min(raw.len());
                    return Ok(raw[..take].to_vec());
                }
                FastZipMethod::Deflate => {
                    if meta.uncompressed_size == 0 && !raw.is_empty() {
                        stream_to_sink_crc32_bounded(
                            flate2::read::DeflateDecoder::new(raw),
                            &self.entries[idx].path,
                            0,
                        )?;
                        Vec::new()
                    } else {
                        decompress_raw_deflate(raw, Some(meta.uncompressed_size))?
                    }
                }
                FastZipMethod::Zstd => {
                    decompress_bytes(CodecId::Zstd, raw, Some(meta.uncompressed_size))?
                }
                FastZipMethod::Bzip2 => {
                    decompress_bytes(CodecId::Bzip2, raw, Some(meta.uncompressed_size))?
                }
                FastZipMethod::Fallback => unreachable!(),
            };
            if decoded.len() != meta.uncompressed_size {
                return Err(ZiprError::CorruptHeader(format!(
                    "decompressed size mismatch for '{}': expected {}, got {}",
                    self.entries[idx].path,
                    meta.uncompressed_size,
                    decoded.len()
                )));
            }
            if let Some(limit) = max_bytes {
                decoded.truncate(limit);
            }
            return Ok(decoded);
        }

        // Encrypted or fallback path via `zip` crate
        let mut archive = ZipArchive::new(Cursor::new(bytes))
            .map_err(|e| ZiprError::CorruptHeader(format!("ZIP open error: {e}")))?;
        let mut file = if meta.encrypted {
            let pw = password.ok_or(ZiprError::PasswordRequired)?;
            archive
                .by_index_decrypt(idx, pw.as_bytes())
                .map_err(|_| ZiprError::InvalidPassword)?
        } else {
            archive.by_index(idx).map_err(|e| ZiprError::Codec {
                codec: "ZIP".into(),
                message: e.to_string(),
            })?
        };
        Ok(read_to_end_capped(&mut file, max_bytes)?)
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
        let bytes = self.source.as_bytes();
        let packed_size = meta.compressed_size as u64;
        let expected_crc = entry.crc32;

        if !meta.encrypted && !matches!(meta.method, FastZipMethod::Fallback) {
            let data_start = meta.data_start(bytes)?;
            let end = data_start
                .checked_add(meta.compressed_size)
                .ok_or_else(|| ZiprError::CorruptHeader("ZIP entry offset overflow".into()))?;
            if end > bytes.len() {
                return Err(ZiprError::CorruptHeader(
                    "ZIP entry compressed slice out of bounds".into(),
                ));
            }
            let raw = &bytes[data_start..end];
            let (written, actual_crc) = match meta.method {
                FastZipMethod::Store => {
                    if raw.len() != meta.uncompressed_size {
                        return Err(ZiprError::CorruptHeader(format!(
                            "ZIP size mismatch for '{}': expected {}, got {}",
                            entry.path,
                            meta.uncompressed_size,
                            raw.len()
                        )));
                    }
                    let mut total = 0u64;
                    let mut hasher = expected_crc.map(|_| crc32fast::Hasher::new());
                    let chunk_size = 256 * 1024usize;
                    let drop_cache = should_drop_source_cache(self.source.len(), raw.len());
                    for (chunk_idx, chunk) in raw.chunks(chunk_size).enumerate() {
                        if cancel.load(Ordering::Relaxed) {
                            return Err(ZiprError::Cancelled);
                        }
                        let next_total = total.saturating_add(chunk.len() as u64);
                        guard.record_bytes(chunk.len() as u64)?;
                        guard.check_ratio(&entry.path, next_total, packed_size)?;
                        if let Some(h) = hasher.as_mut() {
                            h.update(chunk);
                        }
                        out.write_all(chunk)?;
                        total = next_total;
                        if drop_cache && (chunk_idx + 1).is_multiple_of(16) {
                            let off = data_start + (chunk_idx + 1).saturating_sub(16) * chunk_size;
                            self.source.advise_dontneed(off, 16 * chunk_size);
                        }
                    }
                    if drop_cache {
                        self.source.advise_dontneed(data_start, raw.len());
                    }
                    (total, hasher.map(|h| h.finalize()))
                }
                FastZipMethod::Deflate => {
                    let reader = flate2::read::DeflateDecoder::new(AdvisingSliceReader::new(
                        &self.source,
                        data_start,
                        raw,
                    ));
                    stream_copy_guarded(
                        reader,
                        out,
                        &entry.path,
                        packed_size,
                        Some(meta.uncompressed_size as u64),
                        expected_crc.is_some(),
                        cancel,
                        &guard,
                    )?
                }
                FastZipMethod::Zstd => {
                    let reader = zstd::stream::read::Decoder::new(AdvisingSliceReader::new(
                        &self.source,
                        data_start,
                        raw,
                    ))
                    .map_err(|e| ZiprError::Codec {
                        codec: "Zstd".into(),
                        message: e.to_string(),
                    })?;
                    stream_copy_guarded(
                        reader,
                        out,
                        &entry.path,
                        packed_size,
                        Some(meta.uncompressed_size as u64),
                        expected_crc.is_some(),
                        cancel,
                        &guard,
                    )?
                }
                FastZipMethod::Bzip2 => {
                    let reader = bzip2::read::BzDecoder::new(AdvisingSliceReader::new(
                        &self.source,
                        data_start,
                        raw,
                    ));
                    stream_copy_guarded(
                        reader,
                        out,
                        &entry.path,
                        packed_size,
                        Some(meta.uncompressed_size as u64),
                        expected_crc.is_some(),
                        cancel,
                        &guard,
                    )?
                }
                FastZipMethod::Fallback => unreachable!(),
            };
            if written != meta.uncompressed_size as u64 {
                return Err(ZiprError::CorruptHeader(format!(
                    "decompressed size mismatch for '{}': expected {}, got {written}",
                    entry.path, meta.uncompressed_size
                )));
            }
            if let (Some(exp), Some(act)) = (expected_crc, actual_crc)
                && act != exp
            {
                return Err(ZiprError::ChecksumMismatch {
                    entry: entry.path.clone(),
                    expected: format!("{exp:08x}"),
                    actual: format!("{act:08x}"),
                });
            }
            return Ok(written);
        }

        // Encrypted or fallback path via `zip` crate (streaming).
        let mut archive = ZipArchive::new(Cursor::new(bytes))
            .map_err(|e| ZiprError::CorruptHeader(format!("ZIP open error: {e}")))?;
        let file = if meta.encrypted {
            let pw = password.ok_or(ZiprError::PasswordRequired)?;
            archive
                .by_index_decrypt(idx, pw.as_bytes())
                .map_err(|_| ZiprError::InvalidPassword)?
        } else {
            archive.by_index(idx).map_err(|e| ZiprError::Codec {
                codec: "ZIP".into(),
                message: e.to_string(),
            })?
        };
        let (written, actual_crc) = stream_copy_guarded(
            file,
            out,
            &entry.path,
            packed_size,
            Some(meta.uncompressed_size as u64),
            expected_crc.is_some(),
            cancel,
            &guard,
        )?;
        if written != meta.uncompressed_size as u64 {
            return Err(ZiprError::CorruptHeader(format!(
                "decompressed size mismatch for '{}': expected {}, got {written}",
                entry.path, meta.uncompressed_size
            )));
        }
        if let (Some(exp), Some(act)) = (expected_crc, actual_crc)
            && act != exp
        {
            return Err(ZiprError::ChecksumMismatch {
                entry: entry.path.clone(),
                expected: format!("{exp:08x}"),
                actual: format!("{act:08x}"),
            });
        }
        Ok(written)
    }

    /// Zero-allocation thread-local parallel ZIP extraction:
    /// Reuses 1 `Decompress` instance + 1 output scratch `Vec<u8>` per Rayon worker thread,
    /// and writes STORE entries straight from the mmap slice without copying.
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
        let bytes = self.source.as_bytes();
        let has_dups = has_duplicate_target_paths(&file_targets);
        let bomb_guard = BombGuard::new(options.bomb_limits);

        // Fifield-style overlap bomb armor: reject ZIP archives whose compressed entry
        // spans overlap before a single byte is written to disk.
        if options.bomb_limits.reject_overlapping_entries {
            let mut spans: Vec<(usize, usize)> = Vec::with_capacity(self.metas.len());
            for (idx, meta) in self.metas.iter().enumerate() {
                if self.entries[idx].is_dir || meta.compressed_size == 0 {
                    continue;
                }
                if let Ok(start) = meta.data_start(bytes)
                    && let Some(end) = start.checked_add(meta.compressed_size)
                {
                    spans.push((start, end));
                }
            }
            spans.sort_unstable();
            let mut max_end = 0usize;
            for (start, end) in spans {
                if start < max_end {
                    return Err(ZiprError::CorruptHeader(
                        "ZIP archive contains overlapping compressed entry spans (zip bomb detected)"
                            .into(),
                    ));
                }
                max_end = max_end.max(end);
            }
        }

        let extract_one =
            |dec: &mut Decompress,
             scratch: &mut Vec<u8>,
             zip_cache: &mut Option<ZipArchive<Cursor<SourceBytes>>>,
             (entry, target_ref): &(&VfsEntry, PathBuf)|
             -> Result<()> {
                if options.cancel_flag.load(Ordering::Relaxed) {
                    return Err(ZiprError::Cancelled);
                }

                let idx = entry.id as usize;
                let meta = self
                    .metas
                    .get(idx)
                    .ok_or_else(|| ZiprError::EntryNotFound(entry.id.to_string()))?;

                let req_mode = if options.preserve_permissions {
                    entry.permissions
                } else {
                    None
                };

                let written_len: u64 =
                    if !meta.encrypted && !matches!(meta.method, FastZipMethod::Fallback) {
                        let data_start = meta.data_start(bytes)?;
                        let end = data_start.checked_add(meta.compressed_size).ok_or_else(|| {
                            ZiprError::CorruptHeader("ZIP entry offset overflow".into())
                        })?;
                        if end > bytes.len() {
                            return Err(ZiprError::CorruptHeader(
                                "ZIP entry compressed slice out of bounds".into(),
                            ));
                        }
                        let raw = &bytes[data_start..end];
                        match meta.method {
                            FastZipMethod::Store => {
                                if raw.len() != meta.uncompressed_size {
                                    return Err(ZiprError::CorruptHeader(format!(
                                        "ZIP size mismatch for '{}': expected {}, got {}",
                                        entry.path,
                                        meta.uncompressed_size,
                                        raw.len()
                                    )));
                                }
                                bomb_guard.record_bytes(raw.len() as u64)?;
                                if options.verify_checksums
                                    && let Some(expected_crc) = entry.crc32
                                {
                                    let actual_crc = crc32_hash(raw);
                                    if actual_crc != expected_crc {
                                        return Err(ZiprError::ChecksumMismatch {
                                            entry: entry.path.clone(),
                                            expected: format!("{expected_crc:08x}"),
                                            actual: format!("{actual_crc:08x}"),
                                        });
                                    }
                                }
                                let Some(mut opened) =
                                    open_target_for_policy_checked(target_ref, options.conflict, req_mode)?
                                else {
                                    skipped.fetch_add(1, Ordering::Relaxed);
                                    return Ok(());
                                };
                                if let Err(e) = (|| -> Result<()> {
                                    bomb_guard.record_file()?;
                                    write_archive_slice_to_file(
                                        &self.source,
                                        data_start,
                                        raw,
                                        &mut opened.file,
                                    )?;
                                    if should_drop_source_cache(self.source.len(), raw.len()) {
                                        self.source.advise_dontneed(data_start, raw.len());
                                    }
                                    Ok(())
                                })() {
                                    let created_new = opened.created_new;
                                    let opened_path = opened.path;
                                    drop(opened.file);
                                    if created_new {
                                        let _ = fs::remove_file(&opened_path);
                                    }
                                    return Err(e);
                                }
                                let f = opened.file;
                                let needs_fchmod = opened.needs_fchmod;
                                if needs_fchmod
                                    && let Some(mode) = req_mode
                                {
                                    set_file_permissions_safe(&f, mode);
                                }
                                set_file_mtime_safe(&f, entry.modified_unix);
                                raw.len() as u64
                            }
                            FastZipMethod::Deflate => {
                                if meta.uncompressed_size <= 2 * 1024 * 1024 {
                                    if meta.uncompressed_size == 0 && !raw.is_empty() {
                                        stream_to_sink_crc32_bounded(
                                            flate2::read::DeflateDecoder::new(raw),
                                            &entry.path,
                                            0,
                                        )?;
                                        scratch.clear();
                                    } else {
                                        decompress_raw_deflate_into(
                                            raw,
                                            Some(meta.uncompressed_size),
                                            dec,
                                            scratch,
                                        )?;
                                    }
                                    if scratch.len() != meta.uncompressed_size {
                                        return Err(ZiprError::CorruptHeader(format!(
                                            "decompressed size mismatch for '{}': expected {}, got {}",
                                            entry.path,
                                            meta.uncompressed_size,
                                            scratch.len()
                                        )));
                                    }
                                    bomb_guard.record_bytes(scratch.len() as u64)?;
                                    bomb_guard.check_ratio(
                                        &entry.path,
                                        scratch.len() as u64,
                                        meta.compressed_size as u64,
                                    )?;
                                    if options.verify_checksums
                                        && let Some(expected_crc) = entry.crc32
                                    {
                                        let actual_crc = crc32_hash(scratch);
                                        if actual_crc != expected_crc {
                                            return Err(ZiprError::ChecksumMismatch {
                                                entry: entry.path.clone(),
                                                expected: format!("{expected_crc:08x}"),
                                                actual: format!("{actual_crc:08x}"),
                                            });
                                        }
                                    }
                                    let Some(mut opened) =
                                        open_target_for_policy_checked(target_ref, options.conflict, req_mode)?
                                    else {
                                        skipped.fetch_add(1, Ordering::Relaxed);
                                        return Ok(());
                                    };
                                    if let Err(e) = (|| -> Result<()> {
                                        bomb_guard.record_file()?;
                                        opened.file.write_all(scratch)?;
                                        Ok(())
                                    })() {
                                        let created_new = opened.created_new;
                                        let opened_path = opened.path;
                                        drop(opened.file);
                                        if created_new {
                                            let _ = fs::remove_file(&opened_path);
                                        }
                                        return Err(e);
                                    }
                                    let f = opened.file;
                                    let needs_fchmod = opened.needs_fchmod;
                                    if needs_fchmod
                                        && let Some(mode) = req_mode
                                    {
                                        set_file_permissions_safe(&f, mode);
                                    }
                                    set_file_mtime_safe(&f, entry.modified_unix);
                                    scratch.len() as u64
                                } else {
                                    // Large entry: zero-copy inflate directly from mmap slice into
                                    // reusable worker buffer with batched BombGuard atomics and no BufWriter copy.
                                    let Some(written) = extract_large_deflate_direct(
                                        &self.source,
                                        data_start,
                                        raw,
                                        dec,
                                        scratch,
                                        target_ref,
                                        &entry.path,
                                        entry.permissions,
                                        entry.modified_unix,
                                        meta.compressed_size as u64,
                                        meta.uncompressed_size as u64,
                                        entry.crc32,
                                        options,
                                        &bomb_guard,
                                    )?
                                    else {
                                        skipped.fetch_add(1, Ordering::Relaxed);
                                        return Ok(());
                                    };
                                    written
                                }
                            }
                            FastZipMethod::Zstd | FastZipMethod::Bzip2 => {
                                let written_opt = if matches!(meta.method, FastZipMethod::Zstd) {
                                    let decoder = zstd::stream::read::Decoder::new(
                                        AdvisingSliceReader::new(&self.source, data_start, raw),
                                    ).map_err(
                                            |e| ZiprError::Codec {
                                                codec: "Zstd".into(),
                                                message: e.to_string(),
                                            },
                                        )?;
                                    stream_to_target_with_guard(
                                        decoder,
                                        target_ref,
                                        &entry.path,
                                        entry.permissions,
                                        entry.modified_unix,
                                        meta.compressed_size as u64,
                                        Some(meta.uncompressed_size as u64),
                                        Some(meta.uncompressed_size as u64),
                                        entry.crc32,
                                        options,
                                        &bomb_guard,
                                    )?
                                } else {
                                    let decoder = bzip2::read::BzDecoder::new(
                                        AdvisingSliceReader::new(&self.source, data_start, raw),
                                    );
                                    stream_to_target_with_guard(
                                        decoder,
                                        target_ref,
                                        &entry.path,
                                        entry.permissions,
                                        entry.modified_unix,
                                        meta.compressed_size as u64,
                                        Some(meta.uncompressed_size as u64),
                                        Some(meta.uncompressed_size as u64),
                                        entry.crc32,
                                        options,
                                        &bomb_guard,
                                    )?
                                };
                                let Some(written) = written_opt else {
                                    skipped.fetch_add(1, Ordering::Relaxed);
                                    return Ok(());
                                };
                                written
                            }
                            FastZipMethod::Fallback => unreachable!(),
                        }
                    } else {
                        // Encrypted or exotic-method entries: reuse per-worker ZipArchive handle (O(N)).
                        let archive = match zip_cache {
                            Some(a) => a,
                            None => {
                                let opened = ZipArchive::new(Cursor::new(SourceBytes(self.source.clone()))).map_err(|e| {
                                    ZiprError::CorruptHeader(format!("ZIP open error: {e}"))
                                })?;
                                zip_cache.insert(opened)
                            }
                        };
                        let packed_size = meta.compressed_size as u64;
                        let written_opt = if meta.encrypted {
                            let pw = options
                                .password
                                .as_deref()
                                .ok_or(ZiprError::PasswordRequired)?;
                            let file = archive
                                .by_index_decrypt(idx, pw.as_bytes())
                                .map_err(|_| ZiprError::InvalidPassword)?;
                            stream_to_target_with_guard(
                                file,
                                target_ref,
                                &entry.path,
                                entry.permissions,
                                entry.modified_unix,
                                packed_size,
                                Some(meta.uncompressed_size as u64),
                                Some(meta.uncompressed_size as u64),
                                entry.crc32,
                                options,
                                &bomb_guard,
                            )?
                        } else {
                            let file = archive.by_index(idx).map_err(|e| ZiprError::Codec {
                                codec: "ZIP".into(),
                                message: e.to_string(),
                            })?;
                            stream_to_target_with_guard(
                                file,
                                target_ref,
                                &entry.path,
                                entry.permissions,
                                entry.modified_unix,
                                packed_size,
                                Some(meta.uncompressed_size as u64),
                                Some(meta.uncompressed_size as u64),
                                entry.crc32,
                                options,
                                &bomb_guard,
                            )?
                        };
                        let Some(written) = written_opt else {
                            skipped.fetch_add(1, Ordering::Relaxed);
                            return Ok(());
                        };
                        written
                    };

                let done_b = processed_bytes.fetch_add(written_len, Ordering::Relaxed) + written_len;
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

        let init_scratch_cap = if is_tight_memory_budget() {
            256 * 1024
        } else {
            1024 * 1024
        };
        if has_dups {
            let mut dec = Decompress::new(false);
            let mut scratch = Vec::<u8>::with_capacity(init_scratch_cap);
            let mut zip_cache = None;
            for item in &file_targets {
                extract_one(&mut dec, &mut scratch, &mut zip_cache, item)?;
            }
        } else {
            file_targets.par_iter().try_for_each_init(
                || (Decompress::new(false), Vec::<u8>::with_capacity(init_scratch_cap), None),
                |(dec, scratch, zip_cache), item| extract_one(dec, scratch, zip_cache, item),
            )?;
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

/// Zero-copy raw-Deflate large-entry extractor reading directly from the mmap compressed slice
/// into a reusable per-worker output buffer (`256 KiB` under tight cgroups, `2 MiB` otherwise),
/// bypassing `AdvisingSliceReader` and `BufWriter` copies and batching `BombGuard` atomics.
#[allow(clippy::too_many_arguments)]
fn extract_large_deflate_direct(
    source: &ArchiveSource,
    data_start: usize,
    raw: &[u8],
    dec: &mut Decompress,
    scratch: &mut Vec<u8>,
    target_ref: &Path,
    entry_name: &str,
    permissions: Option<u32>,
    modified_unix: Option<i64>,
    packed_size: u64,
    expected_size: u64,
    expected_crc: Option<u32>,
    options: &ExtractOptions,
    guard: &BombGuard,
) -> Result<Option<u64>> {
    let req_mode = if options.preserve_permissions {
        permissions
    } else {
        None
    };
    guard.check_ratio(entry_name, expected_size, packed_size)?;
    let Some(mut opened) = open_target_for_policy_checked(target_ref, options.conflict, req_mode)?
    else {
        return Ok(None);
    };
    let opened_path = opened.path;
    let needs_fchmod = opened.needs_fchmod;
    let created_new = opened.created_new;
    let tight = is_tight_memory_budget();
    let buf_len = if tight { 256 * 1024 } else { 2 * 1024 * 1024 };
    if scratch.len() < buf_len {
        scratch.resize(buf_len, 0);
    }
    let out_buf = &mut scratch[..buf_len];
    let drop_input = should_drop_source_cache(source.len(), raw.len());
    let advise_window = if tight {
        4 * 1024 * 1024
    } else {
        16 * 1024 * 1024
    };
    let mut in_dropped = 0usize;
    let mut flusher = OutputCacheFlusher::new();
    let verify_crc = options.verify_checksums && expected_crc.is_some();
    let mut hasher = if verify_crc {
        Some(crc32fast::Hasher::new())
    } else {
        None
    };
    let limits = guard.limits();
    let has_total_cap = limits.max_total_bytes.is_some();
    const ATOMIC_BATCH_BYTES: u64 = 4 * 1024 * 1024;

    let res = (|| -> Result<u64> {
        guard.record_file()?;
        dec.reset(false);
        let mut in_off = 0usize;
        let mut total_written = 0u64;
        let mut pending_bytes = 0u64;

        loop {
            if options.cancel_flag.load(Ordering::Relaxed) {
                return Err(ZiprError::Cancelled);
            }
            let prev_in = dec.total_in();
            let prev_out = dec.total_out();
            let flush = if in_off == raw.len() {
                FlushDecompress::Finish
            } else {
                FlushDecompress::None
            };
            let status = dec
                .decompress(&raw[in_off..], out_buf, flush)
                .map_err(|e| ZiprError::Codec {
                    codec: "Deflate(zlib-rs)".into(),
                    message: e.to_string(),
                })?;
            let consumed = dec.total_in().saturating_sub(prev_in) as usize;
            let produced = dec.total_out().saturating_sub(prev_out) as usize;
            in_off = in_off.saturating_add(consumed);

            if drop_input && in_off.saturating_sub(in_dropped) >= advise_window {
                source.advise_dontneed(data_start + in_dropped, in_off - in_dropped);
                in_dropped = in_off;
            }

            if produced > 0 {
                let chunk = &out_buf[..produced];
                let next_total = total_written.saturating_add(produced as u64);
                if next_total > expected_size {
                    return Err(ZiprError::CorruptHeader(format!(
                        "entry '{entry_name}' decompressed size exceeds declared/configured limit ({expected_size} bytes)"
                    )));
                }
                pending_bytes = pending_bytes.saturating_add(produced as u64);
                if has_total_cap || pending_bytes >= ATOMIC_BATCH_BYTES {
                    guard.record_bytes(pending_bytes)?;
                    pending_bytes = 0;
                }
                if limits.max_compression_ratio.is_some()
                    && next_total >= limits.ratio_check_min_bytes
                {
                    guard.check_ratio(entry_name, next_total, packed_size)?;
                }
                if let Some(h) = hasher.as_mut() {
                    h.update(chunk);
                }
                opened.file.write_all(chunk)?;
                flusher.on_write(&opened.file, produced as u64);
                total_written = next_total;
            }

            match status {
                Status::StreamEnd => break,
                Status::Ok => {
                    if consumed == 0 && produced == 0 {
                        return Err(ZiprError::Codec {
                            codec: "Deflate(zlib-rs)".into(),
                            message: "truncated or corrupt Deflate stream (stalled)".into(),
                        });
                    }
                }
                Status::BufError => {
                    if consumed == 0 && produced == 0 {
                        return Err(ZiprError::Codec {
                            codec: "Deflate(zlib-rs)".into(),
                            message: "truncated or corrupt Deflate stream (unexpected EOF)".into(),
                        });
                    }
                }
            }
        }

        if pending_bytes > 0 {
            guard.record_bytes(pending_bytes)?;
        }
        if drop_input && in_off > in_dropped {
            source.advise_dontneed(data_start + in_dropped, in_off - in_dropped);
        }
        flusher.finish(&opened.file);

        if total_written != expected_size {
            return Err(ZiprError::CorruptHeader(format!(
                "decompressed size mismatch for '{entry_name}': expected {expected_size}, got {total_written}"
            )));
        }
        if verify_crc && let Some(exp_crc) = expected_crc {
            let actual_crc = hasher.map(|h| h.finalize()).unwrap_or_else(|| crc32fast::hash(&[]));
            if actual_crc != exp_crc {
                return Err(ZiprError::ChecksumMismatch {
                    entry: entry_name.to_string(),
                    expected: format!("{exp_crc:08x}"),
                    actual: format!("{actual_crc:08x}"),
                });
            }
        }
        Ok(total_written)
    })();

    match res {
        Ok(written) => {
            if needs_fchmod
                && let Some(mode) = req_mode
            {
                set_file_permissions_safe(&opened.file, mode);
            }
            set_file_mtime_safe(&opened.file, modified_unix);
            Ok(Some(written))
        }
        Err(e) => {
            drop(opened.file);
            if created_new {
                let _ = fs::remove_file(&opened_path);
            }
            Err(e)
        }
    }
}

/// Streams a decoded reader into a destination file with bounded memory, bomb-limit
/// enforcement, optional CRC32 verification, expected-size validation, and partial-file
/// cleanup if decompression fails mid-stream. Returns `Ok(None)` when `ConflictPolicy::Skip`
/// leaves an existing file untouched.
#[allow(clippy::too_many_arguments)]
fn stream_to_target_with_guard<R: Read>(
    reader: R,
    target_ref: &Path,
    entry_name: &str,
    permissions: Option<u32>,
    modified_unix: Option<i64>,
    packed_size: u64,
    max_entry_bytes: Option<u64>,
    expected_size: Option<u64>,
    expected_crc: Option<u32>,
    options: &ExtractOptions,
    guard: &BombGuard,
) -> Result<Option<u64>> {
    let req_mode = if options.preserve_permissions {
        permissions
    } else {
        None
    };
    // Pre-check declared expansion ratio before opening any output file so bomb entries write 0 bytes.
    if let Some(exp) = expected_size {
        guard.check_ratio(entry_name, exp, packed_size)?;
    }
    let Some(opened) =
        open_target_for_policy_checked(target_ref, options.conflict, req_mode)?
    else {
        return Ok(None);
    };
    let opened_path = opened.path;
    let needs_fchmod = opened.needs_fchmod;
    let created_new = opened.created_new;
    let mut writer = DropCacheBufWriter::new(BufWriter::with_capacity(256 * 1024, opened.file));
    let verify_crc = options.verify_checksums && expected_crc.is_some();
    let res = (|| -> Result<u64> {
        guard.record_file()?;
        let (written, crc) = stream_copy_guarded(
            reader,
            &mut writer,
            entry_name,
            packed_size,
            max_entry_bytes,
            verify_crc,
            &options.cancel_flag,
            guard,
        )?;
        if let Some(expected) = expected_size
            && written != expected
        {
            return Err(ZiprError::CorruptHeader(format!(
                "decompressed size mismatch for '{entry_name}': expected {expected}, got {written}"
            )));
        }
        if verify_crc && let Some(expected_crc) = expected_crc {
            let actual_crc = crc.unwrap_or_else(|| crc32fast::hash(&[]));
            if actual_crc != expected_crc {
                return Err(ZiprError::ChecksumMismatch {
                    entry: entry_name.to_string(),
                    expected: format!("{expected_crc:08x}"),
                    actual: format!("{actual_crc:08x}"),
                });
            }
        }
        writer.flush()?;
        Ok(written)
    })();
    match res {
        Ok(written) => {
            let f = writer.finish()?;
            if needs_fchmod
                && let Some(mode) = req_mode
            {
                set_file_permissions_safe(&f, mode);
            }
            set_file_mtime_safe(&f, modified_unix);
            Ok(Some(written))
        }
        Err(e) => {
            drop(writer);
            if created_new {
                let _ = fs::remove_file(&opened_path);
            }
            Err(e)
        }
    }
}

/// Builds a streaming decompressor for single-stream formats, borrowing the compressed
/// slice without materializing the full decoded payload in memory.

/// Streams `reader` to `io::sink()` in bounded 256 KiB chunks, returning `(bytes_read, crc32)`.
fn stream_to_sink_crc32<R: Read>(mut reader: R) -> Result<(u64, u32)> {
    let mut buf = vec![0u8; 256 * 1024];
    let mut hasher = crc32fast::Hasher::new();
    let mut total = 0u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    Ok((total, hasher.finalize()))
}

/// Streams `reader` to `io::sink()` up to `max_bytes`, failing immediately if output exceeds
/// the declared entry size so spoofed headers cannot trigger unbounded verification work.
fn stream_to_sink_crc32_bounded<R: Read>(
    mut reader: R,
    entry_name: &str,
    max_bytes: u64,
) -> Result<(u64, u32)> {
    let mut buf = vec![0u8; 256 * 1024];
    let mut hasher = crc32fast::Hasher::new();
    let mut total = 0u64;
    loop {
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        let next_total = total.saturating_add(n as u64);
        if next_total > max_bytes {
            return Err(ZiprError::CorruptHeader(format!(
                "ZIP entry '{entry_name}' decompressed size exceeds declared size ({max_bytes} bytes)"
            )));
        }
        hasher.update(&buf[..n]);
        total = next_total;
    }
    Ok((total, hasher.finalize()))
}

struct PrefixedReader<R> {
    prefix: [u8; 512],
    pos: usize,
    len: usize,
    inner: R,
}

impl<R: Read> Read for PrefixedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos < self.len {
            let take = (self.len - self.pos).min(buf.len());
            buf[..take].copy_from_slice(&self.prefix[self.pos..self.pos + take]);
            self.pos += take;
            return Ok(take);
        }
        self.inner.read(buf)
    }
}

enum StreamChunk {
    Data(Vec<u8>),
    /// Sent after member 1's raw inflate completes when concatenated gzip member(s) follow.
    VerifyMember1AndContinue(u32, u32),
    Eof,
}

struct GzipCrcCheck {
    hasher: crc32fast::Hasher,
    expected_crc: u32,
    expected_isize: u32,
    total_len: u32,
    verified: bool,
}

struct PipelinedStreamReader {
    rx: flume::Receiver<Result<StreamChunk>>,
    pool_tx: Option<flume::Sender<Vec<u8>>>,
    cur: Vec<u8>,
    pos: usize,
    done: bool,
    crc_check: Option<GzipCrcCheck>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl PipelinedStreamReader {
    #[inline]
    fn recycle_cur(&mut self) {
        if let Some(ref ptx) = self.pool_tx
            && self.cur.capacity() >= 64 * 1024
            && self.cur.capacity() <= 512 * 1024
        {
            let mut buf = std::mem::take(&mut self.cur);
            buf.clear();
            let _ = ptx.try_send(buf);
        }
    }

    #[inline]
    fn verify_crc_check(&mut self) -> io::Result<()> {
        if let Some(chk) = self.crc_check.take()
            && !chk.verified
        {
            let actual = chk.hasher.finalize();
            if actual != chk.expected_crc || chk.total_len != chk.expected_isize {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "gzip CRC32/ISIZE mismatch (got crc={actual:08x}/len={}, expected crc={:08x}/len={})",
                        chk.total_len, chk.expected_crc, chk.expected_isize
                    ),
                ));
            }
        }
        Ok(())
    }

    fn finish_and_verify(mut self) -> io::Result<()> {
        if !self.done {
            drain_reader_to_eof(&mut self)?;
        }
        if let Some(handle) = self.join.take()
            && handle.join().is_err()
        {
            return Err(io::Error::other("stream decompression worker panicked"));
        }
        self.verify_crc_check()
    }
}

enum StreamReader {
    Direct(BufReader<Box<dyn Read>>),
    Pipelined(PipelinedStreamReader),
}

impl Read for StreamReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Direct(r) => r.read(buf),
            Self::Pipelined(r) => r.read(buf),
        }
    }
}

impl StreamReader {
    fn finish_and_verify(self) -> io::Result<()> {
        match self {
            Self::Direct(mut r) => drain_reader_to_eof(&mut r),
            Self::Pipelined(r) => r.finish_and_verify(),
        }
    }
}

fn drain_reader_to_eof<R: Read>(reader: &mut R) -> io::Result<()> {
    let mut buf = [0u8; 64 * 1024];
    let mut drained = 0u64;
    loop {
        match reader.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => {
                drained = drained.saturating_add(n as u64);
                if drained > zipr_codecs::codecs::MAX_DECOMPRESS_LIMIT as u64 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "trailing compressed stream data exceeds safety limit ({} bytes)",
                            zipr_codecs::codecs::MAX_DECOMPRESS_LIMIT
                        ),
                    ));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

impl Read for PipelinedStreamReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while !self.done {
            if self.pos < self.cur.len() {
                let take = (self.cur.len() - self.pos).min(buf.len());
                buf[..take].copy_from_slice(&self.cur[self.pos..self.pos + take]);
                self.pos += take;
                if self.pos == self.cur.len() {
                    self.recycle_cur();
                    self.pos = 0;
                }
                return Ok(take);
            }
            match self.rx.recv() {
                Ok(Ok(StreamChunk::Data(chunk))) => {
                    if let Some(chk) = self.crc_check.as_mut() {
                        chk.hasher.update(&chunk);
                        chk.total_len = chk.total_len.wrapping_add(chunk.len() as u32);
                    }
                    self.cur = chunk;
                    self.pos = 0;
                }
                Ok(Ok(StreamChunk::VerifyMember1AndContinue(m1_crc, m1_isize))) => {
                    if let Some(ref mut chk) = self.crc_check {
                        chk.expected_crc = m1_crc;
                        chk.expected_isize = m1_isize;
                    }
                    if let Err(e) = self.verify_crc_check() {
                        self.done = true;
                        return Err(e);
                    }
                }
                Ok(Ok(StreamChunk::Eof)) => {
                    self.done = true;
                    self.verify_crc_check()?;
                    break;
                }
                Ok(Err(e)) => {
                    self.done = true;
                    return Err(io::Error::other(e.to_string()));
                }
                Err(_) => {
                    self.done = true;
                    if let Some(handle) = self.join.take()
                        && handle.join().is_err()
                    {
                        return Err(io::Error::other("stream decompression worker panicked"));
                    }
                    self.verify_crc_check()?;
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "stream decompression worker exited before EOF",
                    ));
                }
            }
        }
        Ok(0)
    }
}

impl Drop for PipelinedStreamReader {
    fn drop(&mut self) {
        self.done = true;
        self.pool_tx = None;
        let (dummy_tx, dummy_rx) = flume::bounded(0);
        drop(dummy_tx);
        let old_rx = std::mem::replace(&mut self.rx, dummy_rx);
        drop(old_rx);
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

/// Safe `'static` owned stream reader backed by `Cursor<SourceBytes>`.
fn open_owned_stream_reader(format: FormatId, source: ArchiveSource) -> Result<Box<dyn Read>> {
    let cursor = Cursor::new(SourceBytes(source));
    match format {
        FormatId::Gzip => Ok(Box::new(flate2::read::MultiGzDecoder::new(cursor))),
        FormatId::Xz => Ok(Box::new(lzma_rust2::XzReader::new(cursor, true))),
        FormatId::Lzma => Ok(Box::new(
            lzma_rust2::LzmaReader::new_mem_limit(cursor, 128 * 1024 * 1024, None).map_err(
                |e| ZiprError::Codec {
                    codec: "LZMA".into(),
                    message: e.to_string(),
                },
            )?,
        )),
        FormatId::Bzip2 => Ok(Box::new(bzip2::read::BzDecoder::new(cursor))),
        FormatId::Zstd => Ok(Box::new(zstd::stream::read::Decoder::new(cursor).map_err(
            |e| ZiprError::Codec {
                codec: "Zstd".into(),
                message: e.to_string(),
            },
        )?)),
        FormatId::Brotli => Ok(Box::new(brotli::Decompressor::new(cursor, 64 * 1024))),
        FormatId::Lz4 => Ok(Box::new(lz4_flex::frame::FrameDecoder::new(cursor))),
        FormatId::Split => Err(ZiprError::UnsupportedFormat(
            "split volume (.001) requires a filesystem path for multi-volume assembly; use open_path instead of open_source".into(),
        )),
        other => Err(ZiprError::UnsupportedFormat(other.descriptor().name.into())),
    }
}

/// Opens a stream reader, spawning a bounded background decode thread for large streams
/// (>= 2 MiB compressed) so CPU decompression overlaps with tar parsing and disk writes.
/// Reuses 256 KiB chunk buffers via a bounded return channel, and for clean single-member
/// RFC 1952 `.gz` streams offloads CRC32 verification to the consumer thread (with seamless
/// multi-member continuation via `MultiGzDecoder` when trailing gzip members exist).
pub(crate) fn open_pipelined_stream_reader(
    format: FormatId,
    source: ArchiveSource,
) -> Result<Box<dyn Read>> {
    Ok(Box::new(open_stream_reader_verifiable(format, source)?))
}

fn open_stream_reader_verifiable(
    format: FormatId,
    source: ArchiveSource,
) -> Result<StreamReader> {
    if source.len() < 2 * 1024 * 1024 {
        let owned = open_owned_stream_reader(format, source)?;
        return Ok(StreamReader::Direct(BufReader::with_capacity(
            256 * 1024,
            owned,
        )));
    }
    const CHUNK_BYTES: usize = 256 * 1024;
    const CHAN_CAP: usize = 12;
    let advise_input = should_drop_source_cache(source.len(), source.len())
        || is_tight_memory_budget();
    let (tx, rx) = flume::bounded::<Result<StreamChunk>>(CHAN_CAP);
    let (pool_tx, pool_rx) = flume::bounded::<Vec<u8>>(CHAN_CAP + 4);
    let pool_tx_consumer = pool_tx.clone();

    // Check if this is a clean RFC 1952 gzip header.
    let single_gz_info = if format == FormatId::Gzip {
        let raw = source.as_bytes();
        parse_rfc1952_header(raw).map(|deflate_start| {
            let trailer = &raw[raw.len() - 8..];
            let expected_crc =
                u32::from_le_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
            let expected_isize =
                u32::from_le_bytes([trailer[4], trailer[5], trailer[6], trailer[7]]);
            (deflate_start, expected_crc, expected_isize)
        })
    } else {
        None
    };

    let crc_check = single_gz_info.map(|(_, expected_crc, expected_isize)| GzipCrcCheck {
        hasher: crc32fast::Hasher::new(),
        expected_crc,
        expected_isize,
        total_len: 0,
        verified: false,
    });

    let join = std::thread::Builder::new()
        .name("zipr-stream-dec".into())
        .spawn(move || {
            if let Some((deflate_start, _, _)) = single_gz_info {
                let raw = source.as_bytes();
                let compressed = &raw[deflate_start..raw.len() - 8];
                let mut input_advice = advise_input.then(|| {
                    InputAdviceTracker::new(source.clone(), deflate_start, true)
                });
                let mut dec = Decompress::new(false);
                let mut in_off = 0usize;
                let hit_end;
                loop {
                    let mut buf = pool_rx.try_recv().unwrap_or_default();
                    if buf.len() < CHUNK_BYTES {
                        buf.resize(CHUNK_BYTES, 0);
                    }
                    let prev_in = dec.total_in();
                    let prev_out = dec.total_out();
                    let flush = if in_off == compressed.len() {
                        FlushDecompress::Finish
                    } else {
                        FlushDecompress::None
                    };
                    match dec.decompress(&compressed[in_off..], &mut buf[..CHUNK_BYTES], flush) {
                        Ok(status) => {
                            let consumed = dec.total_in().saturating_sub(prev_in) as usize;
                            let produced = dec.total_out().saturating_sub(prev_out) as usize;
                            in_off = in_off.saturating_add(consumed);
                            if let Some(tracker) = input_advice.as_mut() {
                                tracker.advance(in_off);
                            }
                            if produced > 0 {
                                buf.truncate(produced);
                                if tx.send(Ok(StreamChunk::Data(buf))).is_err() {
                                    return;
                                }
                            } else {
                                buf.clear();
                                let _ = pool_tx.try_send(buf);
                            }
                            if matches!(status, Status::StreamEnd) {
                                hit_end = true;
                                break;
                            }
                            if consumed == 0 && produced == 0 {
                                let _ = tx.send(Err(ZiprError::Codec {
                                    codec: "Gzip".into(),
                                    message: "truncated or corrupt gzip deflate stream".into(),
                                }));
                                return;
                            }
                        }
                        Err(e) => {
                            let _ = tx.send(Err(ZiprError::Codec {
                                codec: "Gzip".into(),
                                message: e.to_string(),
                            }));
                            return;
                        }
                    }
                }
                if hit_end && in_off < compressed.len() {
                    // Concatenate-safe fallback for multi-member gzip streams:
                    // member 1's actual 8-byte trailer sits at `deflate_start + in_off`,
                    // not `raw.len() - 8` — so stream the entire archive via MultiGzDecoder
                    // if we didn't consume up to the final trailer. Wait: we already emitted
                    // member 1's bytes! Check member 1's actual trailer here and continue
                    // decoding member 2+ with MultiGzDecoder cleanly.
                    let member1_trailer_off = deflate_start + in_off;
                    if member1_trailer_off + 8 <= raw.len() {
                        let m1_tr = &raw[member1_trailer_off..member1_trailer_off + 8];
                        let m1_crc =
                            u32::from_le_bytes([m1_tr[0], m1_tr[1], m1_tr[2], m1_tr[3]]);
                        let m1_isize =
                            u32::from_le_bytes([m1_tr[4], m1_tr[5], m1_tr[6], m1_tr[7]]);
                        let _ = tx.send(Ok(StreamChunk::VerifyMember1AndContinue(m1_crc, m1_isize)));
                        let tail = &raw[member1_trailer_off + 8..];
                        if !tail.is_empty() {
                            let tail_input: Box<dyn Read + '_> = if advise_input {
                                let tail_reader = SourceTrackingReader::new(
                                    source.clone(),
                                    member1_trailer_off + 8,
                                    tail,
                                    true,
                                );
                                Box::new(tail_reader)
                            } else {
                                Box::new(Cursor::new(tail))
                            };
                            let mut rest = flate2::read::MultiGzDecoder::new(tail_input);
                            loop {
                                let mut buf = pool_rx.try_recv().unwrap_or_default();
                                if buf.len() < CHUNK_BYTES {
                                    buf.resize(CHUNK_BYTES, 0);
                                }
                                match rest.read(&mut buf[..CHUNK_BYTES]) {
                                    Ok(0) => break,
                                    Ok(n) => {
                                        buf.truncate(n);
                                        if tx.send(Ok(StreamChunk::Data(buf))).is_err() {
                                            return;
                                        }
                                    }
                                    Err(e) => {
                                        let _ = tx.send(Err(ZiprError::Io(e)));
                                        return;
                                    }
                                }
                            }
                        }
                        let _ = tx.send(Ok(StreamChunk::Eof));
                        return;
                    }
                }
                let _ = tx.send(Ok(StreamChunk::Eof));
                return;
            }

            let opened = if advise_input {
                let input = SourceTrackingReader::new(
                    source.clone(),
                    0,
                    source.as_bytes(),
                    true,
                );
                open_stream_reader_from_reader(format, Box::new(input))
            } else {
                open_stream_reader(format, source.as_bytes())
            };
            let mut reader = match opened {
                Ok(r) => r,
                Err(e) => {
                    let _ = tx.send(Err(e));
                    return;
                }
            };
            loop {
                let mut buf = pool_rx.try_recv().unwrap_or_default();
                if buf.len() < CHUNK_BYTES {
                    buf.resize(CHUNK_BYTES, 0);
                }
                match reader.read(&mut buf[..CHUNK_BYTES]) {
                    Ok(0) => {
                        let _ = tx.send(Ok(StreamChunk::Eof));
                        break;
                    }
                    Ok(n) => {
                        buf.truncate(n);
                        if tx.send(Ok(StreamChunk::Data(buf))).is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = tx.send(Err(ZiprError::Io(e)));
                        break;
                    }
                }
            }
        })
        .map_err(ZiprError::Io)?;
    Ok(StreamReader::Pipelined(PipelinedStreamReader {
        rx,
        pool_tx: Some(pool_tx_consumer),
        cur: Vec::new(),
        pos: 0,
        done: false,
        crc_check,
        join: Some(join),
    }))
}

struct InputAdviceTracker {
    source: ArchiveSource,
    base_offset: usize,
    dropped_end: usize,
    consumed_end: usize,
    enabled: bool,
}

impl InputAdviceTracker {
    const WINDOW: usize = 4 * 1024 * 1024;

    fn new(source: ArchiveSource, base_offset: usize, enabled: bool) -> Self {
        Self {
            source,
            base_offset,
            dropped_end: 0,
            consumed_end: 0,
            enabled,
        }
    }

    fn advance(&mut self, consumed: usize) {
        self.consumed_end = self.consumed_end.max(consumed);
        if self.enabled && consumed.saturating_sub(self.dropped_end) >= Self::WINDOW {
            self.source
                .advise_dontneed(self.base_offset + self.dropped_end, consumed - self.dropped_end);
            self.dropped_end = consumed;
        }
    }
}

impl Drop for InputAdviceTracker {
    fn drop(&mut self) {
        if self.enabled && self.consumed_end > self.dropped_end {
            self.source.advise_dontneed(
                self.base_offset + self.dropped_end,
                self.consumed_end - self.dropped_end,
            );
        }
    }
}

struct SourceTrackingReader<'a> {
    input: Cursor<&'a [u8]>,
    tracker: InputAdviceTracker,
}

impl<'a> SourceTrackingReader<'a> {
    fn new(source: ArchiveSource, base_offset: usize, raw: &'a [u8], enabled: bool) -> Self {
        Self {
            input: Cursor::new(raw),
            tracker: InputAdviceTracker::new(source, base_offset, enabled),
        }
    }
}

impl Read for SourceTrackingReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.input.read(buf)?;
        self.tracker.advance(self.input.position() as usize);
        Ok(n)
    }
}

fn open_stream_reader<'a>(format: FormatId, raw: &'a [u8]) -> Result<Box<dyn Read + 'a>> {
    open_stream_reader_from_reader(format, Box::new(Cursor::new(raw)))
}

fn open_stream_reader_from_reader<'a>(
    format: FormatId,
    input: Box<dyn Read + 'a>,
) -> Result<Box<dyn Read + 'a>> {
    match format {
        FormatId::Gzip => Ok(Box::new(flate2::read::MultiGzDecoder::new(input))),
        FormatId::Xz => Ok(Box::new(lzma_rust2::XzReader::new(input, true))),
        FormatId::Lzma => Ok(Box::new(
            lzma_rust2::LzmaReader::new_mem_limit(input, 128 * 1024 * 1024, None)
                .map_err(|e| ZiprError::Codec {
                    codec: "LZMA".into(),
                    message: e.to_string(),
                })?,
        )),
        FormatId::Bzip2 => Ok(Box::new(bzip2::read::BzDecoder::new(input))),
        FormatId::Zstd => Ok(Box::new(
            zstd::stream::read::Decoder::new(input).map_err(|e| ZiprError::Codec {
                codec: "Zstd".into(),
                message: e.to_string(),
            })?,
        )),
        FormatId::Brotli => Ok(Box::new(brotli::Decompressor::new(input, 64 * 1024))),
        FormatId::Lz4 => Ok(Box::new(lz4_flex::frame::FrameDecoder::new(input))),
        FormatId::Split => Err(ZiprError::UnsupportedFormat(
            "split volume (.001) requires a filesystem path for multi-volume assembly; use open_path instead of open_source".into(),
        )),
        other => Err(ZiprError::UnsupportedFormat(other.descriptor().name.into())),
    }
}

type SevenZBlockTargets<'a> = HashMap<&'a str, VecDeque<(&'a VfsEntry, PathBuf)>>;

/// 7-Zip (.7z) container backed by `sevenz-rust2` + cached parsed metadata + LRU `SolidBlockCache`.
pub struct SevenZContainer {
    source: ArchiveSource,
    archive: Arc<SevenZArchive>,
    entries: Vec<VfsEntry>,
    entry_block_index: Vec<Option<usize>>,
    entry_names: Vec<String>,
    solid_cache: SolidBlockCache,
    archive_key: u64,
}

impl SevenZContainer {
    pub fn open(source: ArchiveSource, password: Option<&str>) -> Result<Self> {
        let bytes = source.as_bytes();
        let pw = password
            .map(SevenZPassword::from)
            .unwrap_or_else(SevenZPassword::empty);
        let mut cursor = Cursor::new(bytes);
        let archive = SevenZArchive::read(&mut cursor, &pw)
            .map_err(|e| ZiprError::CorruptHeader(format!("7z header error: {e}")))?;

        let mut entries = Vec::with_capacity(archive.files.len());
        let mut entry_block_index = Vec::with_capacity(archive.files.len());
        let mut entry_names = Vec::with_capacity(archive.files.len());

        // Single O(N) pass mapping file_index -> solid block_index via archive.stream_map.
        let file_to_block: Vec<Option<usize>> = (0..archive.files.len())
            .map(|fi| archive.stream_map.file_block_index.get(fi).copied().flatten())
            .collect();

        for (i, f) in archive.files.iter().enumerate() {
            let mut e = VfsEntry::from_raw_path(i as u64, &f.name, f.is_directory);
            e.size = if f.is_directory { 0 } else { f.size };
            e.packed_size = f.compressed_size;
            e.crc32 = if f.has_crc { Some(f.crc as u32) } else { None };
            e.codec = CodecId::Lzma2;
            e.solid_group = file_to_block[i].map(|b| b as u32);
            if f.has_last_modified_date {
                let st: std::time::SystemTime = f.last_modified_date.into();
                if let Ok(dur) = st.duration_since(std::time::UNIX_EPOCH) {
                    e.modified_unix = Some(dur.as_secs() as i64);
                }
            }
            if f.has_windows_attributes && (f.windows_attributes & 0x8000) != 0 {
                let mode = f.windows_attributes >> 16;
                if mode != 0 {
                    e.permissions = Some(mode & 0o777);
                }
            }
            entries.push(e);
            entry_block_index.push(file_to_block[i]);
            entry_names.push(f.name.clone());
        }

        let key = crc32fast::hash(bytes.get(..1024).unwrap_or(bytes)) as u64;
        Ok(Self {
            source,
            archive: Arc::new(archive),
            entries,
            entry_block_index,
            entry_names,
            solid_cache: SolidBlockCache::new(32, 128 * 1024 * 1024),
            archive_key: key,
        })
    }

    fn decode_block_entries(
        &self,
        block_idx: usize,
        password: Option<&str>,
    ) -> Result<Vec<(String, Vec<u8>)>> {
        self.decode_block_entries_capped(
            block_idx,
            password,
            zipr_codecs::codecs::MAX_DECOMPRESS_LIMIT,
        )
    }

    fn decode_block_entries_capped(
        &self,
        block_idx: usize,
        password: Option<&str>,
        max_block_bytes: usize,
    ) -> Result<Vec<(String, Vec<u8>)>> {
        let bytes = self.source.as_bytes();
        let pw = password
            .map(SevenZPassword::from)
            .unwrap_or_else(SevenZPassword::empty);
        let mut cursor = Cursor::new(bytes);
        let dec = BlockDecoder::new(1, block_idx, &self.archive, &pw, &mut cursor);
        let out: Mutex<Vec<(String, Vec<u8>)>> = Mutex::new(Vec::new());
        let total_bytes = std::sync::atomic::AtomicUsize::new(0);
        dec.for_each_entries(&mut |entry, reader| {
            if entry.is_directory {
                return Ok(true);
            }
            let used = total_bytes.load(Ordering::Relaxed);
            let remaining = max_block_bytes.saturating_sub(used);
            let read_cap = remaining.saturating_add(1);
            let buf = read_to_end_capped(reader, Some(read_cap))?;
            if buf.len() > remaining {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("7z solid block exceeds safety limit ({max_block_bytes} bytes)"),
                )
                .into());
            }
            total_bytes.store(used.saturating_add(buf.len()), Ordering::Relaxed);
            if let Ok(mut guard) = out.lock() {
                guard.push((entry.name.clone(), buf));
            }
            Ok(true)
        })
        .map_err(|e| ZiprError::Codec {
            codec: "7z".into(),
            message: e.to_string(),
        })?;
        Ok(out.into_inner().unwrap_or_default())
    }
}

impl ArchiveContainer for SevenZContainer {
    fn format(&self) -> FormatId {
        FormatId::SevenZ
    }

    /// Single-pass per solid block parallel zero-disk 7z integrity verification
    /// enforcing `BombLimits::default()`.
    fn verify_all(&self, password: Option<&str>) -> Result<(u64, u64)> {
        self.verify_all_with_limits(password, &BombLimits::default())
    }

    /// Single-pass per solid block parallel zero-disk 7z integrity verification
    /// enforcing `BombGuard`, declared entry sizes, and CRC32 checksums.
    fn verify_all_with_limits(
        &self,
        password: Option<&str>,
        limits: &BombLimits,
    ) -> Result<(u64, u64)> {
        let bomb_guard = BombGuard::new(*limits);
        let cancel = AtomicBool::new(false);
        let archive_packed_bytes = self.source.len() as u64;

        let mut block_indices: Vec<usize> = self
            .entry_block_index
            .iter()
            .filter_map(|&b| b)
            .collect();
        block_indices.sort_unstable();
        block_indices.dedup();

        let mut empty_files = 0u64;
        for (i, e) in self.entries.iter().enumerate() {
            if !e.is_dir && !e.is_symlink && self.entry_block_index[i].is_none() {
                if e.size != 0 {
                    return Err(ZiprError::CorruptHeader(format!(
                        "7z entry '{}' declares {} bytes but has no backing data stream",
                        e.path, e.size
                    )));
                }
                if let Some(expected_crc) = e.crc32
                    && expected_crc != 0
                {
                    return Err(ZiprError::ChecksumMismatch {
                        entry: e.path.clone(),
                        expected: format!("{expected_crc:08x}"),
                        actual: "00000000".into(),
                    });
                }
                bomb_guard.record_file()?;
                bomb_guard.record_bytes(0)?;
                empty_files += 1;
            }
        }

        let verified_files = AtomicU64::new(empty_files);
        let verified_bytes = AtomicU64::new(0);
        let bytes = self.source.as_bytes();
        let pw = password
            .map(SevenZPassword::from)
            .unwrap_or_else(SevenZPassword::empty);
        let block_threads: u32 = if block_indices.len() <= 1 {
            std::thread::available_parallelism()
                .map(|n| n.get() as u32)
                .unwrap_or(4)
        } else {
            1
        };
        let first_err: Mutex<Option<ZiprError>> = Mutex::new(None);

        block_indices
            .into_par_iter()
            .try_for_each(|block_idx| -> Result<()> {
                let mut cursor = Cursor::new(bytes);
                let dec =
                    BlockDecoder::new(block_threads, block_idx, &self.archive, &pw, &mut cursor);
                dec.for_each_entries(&mut |ae, reader| {
                    if ae.is_directory {
                        return Ok(true);
                    }
                    let store_err = |e: ZiprError| -> io::Error {
                        let msg = e.to_string();
                        if let Ok(mut slot) = first_err.lock() {
                            slot.get_or_insert(e);
                        }
                        io::Error::other(msg)
                    };
                    if let Err(e) = bomb_guard.record_file().and_then(|()| {
                        bomb_guard.check_ratio(&ae.name, ae.size, archive_packed_bytes)
                    }) {
                        return Err(store_err(e).into());
                    }
                    let (written, actual_crc_opt) = match stream_copy_guarded(
                        reader,
                        io::sink(),
                        &ae.name,
                        archive_packed_bytes,
                        Some(ae.size),
                        ae.has_crc,
                        &cancel,
                        &bomb_guard,
                    ) {
                        Ok(pair) => pair,
                        Err(e) => return Err(store_err(e).into()),
                    };
                    if written != ae.size {
                        return Err(store_err(ZiprError::CorruptHeader(format!(
                            "7z decompressed size mismatch for '{}': expected {}, got {written}",
                            ae.name, ae.size
                        )))
                        .into());
                    }
                    if ae.has_crc {
                        let actual_crc = actual_crc_opt.unwrap_or_else(|| crc32fast::hash(&[]));
                        if actual_crc != ae.crc as u32 {
                            return Err(store_err(ZiprError::ChecksumMismatch {
                                entry: ae.name.clone(),
                                expected: format!("{:08x}", ae.crc as u32),
                                actual: format!("{actual_crc:08x}"),
                            })
                            .into());
                        }
                    }
                    verified_files.fetch_add(1, Ordering::Relaxed);
                    verified_bytes.fetch_add(written, Ordering::Relaxed);
                    Ok(true)
                })
                .map_err(|e| {
                    if let Ok(mut slot) = first_err.lock()
                        && let Some(orig) = slot.take()
                    {
                        return orig;
                    }
                    ZiprError::Codec {
                        codec: "7z".into(),
                        message: e.to_string(),
                    }
                })
                .map(|_| ())
            })?;

        Ok((
            verified_files.load(Ordering::Relaxed),
            verified_bytes.load(Ordering::Relaxed),
        ))
    }

    fn source_name(&self) -> &str {
        self.source.name()
    }

    fn entries(&self) -> &[VfsEntry] {
        &self.entries
    }

    fn read_entry_bytes(
        &self,
        entry_id: u64,
        password: Option<&str>,
        max_bytes: Option<usize>,
    ) -> Result<Vec<u8>> {
        let idx = entry_id as usize;
        let entry = self
            .entries
            .get(idx)
            .ok_or_else(|| ZiprError::EntryNotFound(entry_id.to_string()))?;
        if entry.is_dir {
            return Ok(Vec::new());
        }
        let target_name = &self.entry_names[idx];

        if let Some(block_idx) = self.entry_block_index[idx] {
            if let Some(cached) = self.solid_cache.get(self.archive_key, idx as u32) {
                let mut v = cached.as_ref().clone();
                if let Some(limit) = max_bytes {
                    v.truncate(limit);
                }
                return Ok(v);
            }
            if let Some(limit) = max_bytes {
                // Bounded preview/sniff: stream only the target entry up to `limit` bytes
                // without buffering every sibling file in the solid block into RAM.
                let bytes = self.source.as_bytes();
                let pw = password
                    .map(SevenZPassword::from)
                    .unwrap_or_else(SevenZPassword::empty);
                let mut cursor = Cursor::new(bytes);
                let dec = BlockDecoder::new(1, block_idx, &self.archive, &pw, &mut cursor);
                let mut found = None;
                dec.for_each_entries(&mut |ae, reader| {
                    if ae.is_directory {
                        return Ok(true);
                    }
                    if ae.name == *target_name {
                        let data = read_to_end_capped(reader, Some(limit))?;
                        found = Some(data);
                        return Ok(false);
                    }
                    Ok(true)
                })
                .map_err(|e| ZiprError::Codec {
                    codec: "7z".into(),
                    message: e.to_string(),
                })?;
                if let Some(v) = found {
                    return Ok(v);
                }
            } else {
                let decoded_block = self.decode_block_entries(block_idx, password)?;
                let mut name_to_id: HashMap<&str, usize> =
                    HashMap::with_capacity(self.entry_names.len());
                for (i, n) in self.entry_names.iter().enumerate() {
                    name_to_id.entry(n.as_str()).or_insert(i);
                }
                let mut found = None;
                for (name, data) in decoded_block {
                    if name == *target_name && found.is_none() {
                        found = Some(data.clone());
                    }
                    if let Some(&match_id) = name_to_id.get(name.as_str()) {
                        self.solid_cache
                            .insert(self.archive_key, match_id as u32, Arc::new(data));
                    }
                }
                if let Some(v) = found {
                    return Ok(v);
                }
            }
        }

        // Fallback full-archive scan
        let bytes = self.source.as_bytes();
        let pw = password
            .map(SevenZPassword::from)
            .unwrap_or_else(SevenZPassword::empty);
        let mut out = None;
        sevenz_rust2::decompress_with_extract_fn_and_password(
            Cursor::new(bytes),
            ".",
            pw,
            |e, reader, _| {
                if e.name == *target_name {
                    let data = read_to_end_capped(reader, max_bytes)?;
                    out = Some(data);
                    return Ok(false);
                }
                Ok(true)
            },
        )
        .map_err(|e| ZiprError::Codec {
            codec: "7z".into(),
            message: e.to_string(),
        })?;
        out.ok_or_else(|| ZiprError::EntryNotFound(target_name.clone()))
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
        let entry = self
            .entries
            .get(idx)
            .ok_or_else(|| ZiprError::EntryNotFound(entry_id.to_string()))?;
        if entry.is_dir {
            return Ok(0);
        }
        let default_cancel = AtomicBool::new(false);
        let cancel = cancel_flag.unwrap_or(&default_cancel);
        if cancel.load(Ordering::Relaxed) {
            return Err(ZiprError::Cancelled);
        }
        let target_name = &self.entry_names[idx];
        let guard = BombGuard::new(*limits);
        guard.record_file()?;
        let packed_size = self.source.len() as u64;
        let bytes = self.source.as_bytes();
        let pw = password
            .map(SevenZPassword::from)
            .unwrap_or_else(SevenZPassword::empty);

        if let Some(block_idx) = self.entry_block_index[idx] {
            let mut cursor = Cursor::new(bytes);
            let dec = BlockDecoder::new(1, block_idx, &self.archive, &pw, &mut cursor);
            let mut written_opt: Option<u64> = None;
            let mut inner_err: Option<ZiprError> = None;
            let res = dec.for_each_entries(&mut |ae, reader| {
                if ae.is_directory {
                    return Ok(true);
                }
                if ae.name == *target_name {
                    match stream_copy_guarded(
                        reader,
                        &mut *out,
                        &entry.path,
                        packed_size,
                        Some(entry.size),
                        entry.crc32.is_some(),
                        cancel,
                        &guard,
                    ) {
                        Ok((w, actual_crc)) => {
                            if let (Some(exp), Some(act)) = (entry.crc32, actual_crc)
                                && act != exp
                            {
                                inner_err = Some(ZiprError::ChecksumMismatch {
                                    entry: entry.path.clone(),
                                    expected: format!("{exp:08x}"),
                                    actual: format!("{act:08x}"),
                                });
                                return Ok(false);
                            }
                            written_opt = Some(w);
                        }
                        Err(e) => {
                            inner_err = Some(e);
                        }
                    }
                    return Ok(false);
                }
                Ok(true)
            });
            if let Some(err) = inner_err {
                return Err(err);
            }
            if let Err(e) = res {
                return Err(ZiprError::Codec {
                    codec: "7z".into(),
                    message: e.to_string(),
                });
            }
            if let Some(w) = written_opt {
                return Ok(w);
            }
        }

        let mut written_opt: Option<u64> = None;
        let mut inner_err: Option<ZiprError> = None;
        let res = sevenz_rust2::decompress_with_extract_fn_and_password(
            Cursor::new(bytes),
            ".",
            pw,
            |e, reader, _| {
                if e.name == *target_name {
                    match stream_copy_guarded(
                        reader,
                        &mut *out,
                        &entry.path,
                        packed_size,
                        Some(entry.size),
                        entry.crc32.is_some(),
                        cancel,
                        &guard,
                    ) {
                        Ok((w, actual_crc)) => {
                            if let (Some(exp), Some(act)) = (entry.crc32, actual_crc)
                                && act != exp
                            {
                                inner_err = Some(ZiprError::ChecksumMismatch {
                                    entry: entry.path.clone(),
                                    expected: format!("{exp:08x}"),
                                    actual: format!("{act:08x}"),
                                });
                                return Ok(false);
                            }
                            written_opt = Some(w);
                        }
                        Err(err) => {
                            inner_err = Some(err);
                        }
                    }
                    return Ok(false);
                }
                Ok(true)
            },
        );
        if let Some(err) = inner_err {
            return Err(err);
        }
        if let Err(e) = res {
            return Err(ZiprError::Codec {
                codec: "7z".into(),
                message: e.to_string(),
            });
        }
        written_opt.ok_or_else(|| ZiprError::EntryNotFound(target_name.clone()))
    }

    /// Single-pass solid-block extraction: decodes each `.7z` solid block ONCE across Rayon
    /// cores and streams entries directly to disk instead of re-decoding per file.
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

        let mut blocks_map: HashMap<usize, SevenZBlockTargets<'_>> = HashMap::new();
        let mut empty_targets: Vec<(&VfsEntry, PathBuf)> = Vec::new();

        for (entry, target) in file_targets {
            let idx = entry.id as usize;
            if let Some(bidx) = self.entry_block_index[idx] {
                blocks_map
                    .entry(bidx)
                    .or_default()
                    .entry(self.entry_names[idx].as_str())
                    .or_default()
                    .push_back((entry, target));
            } else {
                if entry.size != 0 {
                    return Err(ZiprError::CorruptHeader(format!(
                        "7z entry '{}' declares {} bytes but has no backing data stream",
                        entry.path, entry.size
                    )));
                }
                if options.verify_checksums
                    && let Some(expected_crc) = entry.crc32
                    && expected_crc != 0
                {
                    return Err(ZiprError::ChecksumMismatch {
                        entry: entry.path.clone(),
                        expected: format!("{expected_crc:08x}"),
                        actual: "00000000".into(),
                    });
                }
                empty_targets.push((entry, target));
            }
        }

        let bomb_guard = BombGuard::new(options.bomb_limits);

        // Write 0-byte / unblocked files directly
        for (entry, target_ref) in empty_targets {
            if options.cancel_flag.load(Ordering::Relaxed) {
                return Err(ZiprError::Cancelled);
            }
            let req_mode = if options.preserve_permissions {
                entry.permissions
            } else {
                None
            };
            let Some(opened) =
                open_target_for_policy_checked(&target_ref, options.conflict, req_mode)?
            else {
                skipped.fetch_add(1, Ordering::Relaxed);
                completed_files.fetch_add(1, Ordering::Relaxed);
                continue;
            };
            if let Err(e) = bomb_guard
                .record_file()
                .and_then(|()| bomb_guard.record_bytes(0))
            {
                let created_new = opened.created_new;
                let opened_path = opened.path;
                drop(opened.file);
                if created_new {
                    let _ = fs::remove_file(&opened_path);
                }
                return Err(e);
            }
            if opened.needs_fchmod
                && let Some(mode) = req_mode
            {
                set_file_permissions_safe(&opened.file, mode);
            }
            set_file_mtime_safe(&opened.file, entry.modified_unix);
            files_extracted.fetch_add(1, Ordering::Relaxed);
            completed_files.fetch_add(1, Ordering::Relaxed);
        }
        let archive_packed_bytes = self.source.len() as u64;
        let block_jobs: Vec<(usize, SevenZBlockTargets<'_>)> = blocks_map.into_iter().collect();
        let bytes = self.source.as_bytes();
        let pw = options
            .password
            .as_deref()
            .map(SevenZPassword::from)
            .unwrap_or_else(SevenZPassword::empty);
        let total_threads = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4);
        let block_threads: u32 = (total_threads / block_jobs.len().max(1)).max(1) as u32;

        let first_err: Mutex<Option<ZiprError>> = Mutex::new(None);
        let was_cancelled = AtomicBool::new(false);

        block_jobs
            .into_par_iter()
            .try_for_each_init(
                || {
                    Vec::<u8>::with_capacity(if is_tight_memory_budget() {
                        256 * 1024
                    } else {
                        512 * 1024
                    })
                },
                |scratch, (block_idx, mut target_by_name)| -> Result<()> {
                if options.cancel_flag.load(Ordering::Relaxed) {
                    was_cancelled.store(true, Ordering::Relaxed);
                    return Err(ZiprError::Cancelled);
                }
                let mut cursor = Cursor::new(bytes);
                let dec = BlockDecoder::new(block_threads, block_idx, &self.archive, &pw, &mut cursor);

                dec.for_each_entries(&mut |ae, reader| {
                    if options.cancel_flag.load(Ordering::Relaxed) {
                        was_cancelled.store(true, Ordering::Relaxed);
                        return Ok(false);
                    }
                    if ae.is_directory {
                        return Ok(true);
                    }
                    let Some(queue) = target_by_name.get_mut(ae.name.as_str()) else {
                        return Ok(true);
                    };
                    let Some((vfs_entry, target_ref)) = queue.pop_front() else {
                        return Ok(true);
                    };

                    let req_mode = if options.preserve_permissions {
                        vfs_entry.permissions
                    } else {
                        None
                    };
                    if let Err(e) = bomb_guard.check_ratio(&vfs_entry.path, vfs_entry.size, archive_packed_bytes) {
                        let msg = e.to_string();
                        if let Ok(mut slot) = first_err.lock() {
                            slot.get_or_insert(e);
                        }
                        return Err(std::io::Error::other(msg).into());
                    }
                    let opened = match open_target_for_policy_checked(&target_ref, options.conflict, req_mode) {
                        Ok(o) => o,
                        Err(e) => {
                            let msg = e.to_string();
                            if let Ok(mut slot) = first_err.lock() {
                                slot.get_or_insert(e);
                            }
                            return Err(std::io::Error::other(msg).into());
                        }
                    };
                    let Some(mut opened) = opened else {
                        skipped.fetch_add(1, Ordering::Relaxed);
                        return Ok(true);
                    };
                    let opened_path = opened.path;
                    let needs_fchmod = opened.needs_fchmod;
                    let created_new = opened.created_new;
                    if let Err(e) = bomb_guard.record_file() {
                        drop(opened.file);
                        if created_new {
                            let _ = fs::remove_file(&opened_path);
                        }
                        let msg = e.to_string();
                        if let Ok(mut slot) = first_err.lock() {
                            slot.get_or_insert(e);
                        }
                        return Err(std::io::Error::other(msg).into());
                    }
                    let buf_cap = if is_tight_memory_budget() {
                        256 * 1024
                    } else {
                        512 * 1024
                    };
                    if scratch.len() < buf_cap {
                        scratch.resize(buf_cap, 0);
                    }
                    let buf = &mut scratch[..buf_cap];
                    let mut flusher = OutputCacheFlusher::new();
                    let verify_crc = options.verify_checksums && ae.has_crc;
                    let mut hasher = if verify_crc {
                        Some(crc32fast::Hasher::new())
                    } else {
                        None
                    };
                    let limits = bomb_guard.limits();
                    let has_total_cap = limits.max_total_bytes.is_some();
                    const ATOMIC_BATCH_BYTES: u64 = 4 * 1024 * 1024;
                    let res = (|| -> Result<u64> {
                        let mut total_written = 0u64;
                        let mut pending_bytes = 0u64;
                        loop {
                            if options.cancel_flag.load(Ordering::Relaxed) {
                                return Err(ZiprError::Cancelled);
                            }
                            let n = match reader.read(buf) {
                                Ok(0) => break,
                                Ok(n) => n,
                                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                                Err(e) => return Err(e.into()),
                            };
                            let chunk = &buf[..n];
                            let next_total = total_written.saturating_add(n as u64);
                            if next_total > vfs_entry.size {
                                return Err(ZiprError::CorruptHeader(format!(
                                    "entry '{}' decompressed size exceeds declared/configured limit ({} bytes)",
                                    vfs_entry.path, vfs_entry.size
                                )));
                            }
                            pending_bytes = pending_bytes.saturating_add(n as u64);
                            if has_total_cap || pending_bytes >= ATOMIC_BATCH_BYTES {
                                bomb_guard.record_bytes(pending_bytes)?;
                                pending_bytes = 0;
                            }
                            if limits.max_compression_ratio.is_some()
                                && next_total >= limits.ratio_check_min_bytes
                            {
                                bomb_guard.check_ratio(&vfs_entry.path, next_total, archive_packed_bytes)?;
                            }
                            if let Some(h) = hasher.as_mut() {
                                h.update(chunk);
                            }
                            opened.file.write_all(chunk)?;
                            flusher.on_write(&opened.file, n as u64);
                            total_written = next_total;
                        }
                        if pending_bytes > 0 {
                            bomb_guard.record_bytes(pending_bytes)?;
                        }
                        if total_written != vfs_entry.size {
                            return Err(ZiprError::CorruptHeader(format!(
                                "7z decompressed size mismatch for '{}': expected {}, got {total_written}",
                                vfs_entry.path, vfs_entry.size
                            )));
                        }
                        flusher.finish(&opened.file);
                        if verify_crc {
                            let expected_crc = ae.crc as u32;
                            let actual_crc = hasher.map(|h| h.finalize()).unwrap_or_else(|| crc32fast::hash(&[]));
                            if actual_crc != expected_crc {
                                return Err(ZiprError::ChecksumMismatch {
                                    entry: vfs_entry.path.clone(),
                                    expected: format!("{expected_crc:08x}"),
                                    actual: format!("{actual_crc:08x}"),
                                });
                            }
                        }
                        Ok(total_written)
                    })();
                    let len = match res {
                        Ok(written) => {
                            if needs_fchmod
                                && let Some(mode) = req_mode
                            {
                                set_file_permissions_safe(&opened.file, mode);
                            }
                            set_file_mtime_safe(&opened.file, vfs_entry.modified_unix);
                            written
                        }
                        Err(e) => {
                            drop(opened.file);
                            if created_new {
                                let _ = fs::remove_file(&opened_path);
                            }
                            let msg = e.to_string();
                            if let Ok(mut slot) = first_err.lock() {
                                slot.get_or_insert(e);
                            }
                            return Err(std::io::Error::other(msg).into());
                        }
                    };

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
                            current_entry: vfs_entry.path.clone(),
                        });
                    }
                    Ok(true)
                })
                .map_err(|e| {
                    if let Ok(mut slot) = first_err.lock()
                        && let Some(typed) = slot.take()
                    {
                        typed
                    } else if was_cancelled.load(Ordering::Relaxed) {
                        ZiprError::Cancelled
                    } else {
                        ZiprError::Codec {
                            codec: "7z".into(),
                            message: e.to_string(),
                        }
                    }
                })?;
                if was_cancelled.load(Ordering::Relaxed) {
                    return Err(ZiprError::Cancelled);
                }
                Ok(())
            })?;

        if was_cancelled.load(Ordering::Relaxed) {
            return Err(ZiprError::Cancelled);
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

#[derive(Debug, Clone, Copy)]
struct TarSpan {
    offset: usize,
    size: usize,
    is_special: bool,
}

#[inline]
pub(crate) fn parse_tar_octal(field: &[u8]) -> Option<u64> {
    if field.first().is_some_and(|&b| b & 0x80 != 0) {
        return None; // base-256 GNU extension falls back to `tar` crate
    }
    let mut val = 0u64;
    let mut any = false;
    for b in field {
        if *b == b' ' && !any {
            continue;
        }
        if *b == 0 || *b == b' ' {
            break;
        }
        if !b.is_ascii_digit() || *b >= b'8' {
            return None;
        }
        val = val.checked_mul(8)?.checked_add((*b - b'0') as u64)?;
        any = true;
    }
    Some(val)
}

#[inline]
fn parse_pax_block_inner(
    data: &[u8],
    pax_path: &mut Option<String>,
    pax_size: &mut Option<u64>,
) -> Option<bool> {
    let mut has_sparse = false;
    let mut i = 0usize;
    while i < data.len() {
        let sp_rel = data[i..].iter().position(|&b| b == b' ')?;
        let sp = i + sp_rel;
        let len_bytes = &data[i..sp];
        if len_bytes.is_empty()
            || len_bytes[0] == b'0'
            || !len_bytes.iter().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        let len_str = std::str::from_utf8(len_bytes).ok()?;
        let rec_len: usize = len_str.parse().ok()?;
        if rec_len < 5 {
            return None;
        }
        let end = i.checked_add(rec_len)?;
        if end > data.len() || sp + 1 >= end || data[end - 1] != b'\n' {
            return None;
        }
        let body = &data[sp + 1..end - 1];
        let eq = body.iter().position(|&b| b == b'=')?;
        let key = &body[..eq];
        let val = &body[eq + 1..];
        if key.is_empty() {
            return None;
        }
        if key == b"path" {
            *pax_path = Some(std::str::from_utf8(val).ok()?.to_string());
        } else if key == b"size" {
            let s = std::str::from_utf8(val).ok()?.parse::<u64>().ok()?;
            *pax_size = Some(s);
        } else if key.starts_with(b"GNU.sparse") {
            has_sparse = true;
        }
        i = end;
    }
    Some(has_sparse)
}

#[inline]
pub(crate) fn parse_pax_block(
    data: &[u8],
    pax_path: &mut Option<String>,
    pax_size: &mut Option<u64>,
) -> Option<()> {
    parse_pax_block_inner(data, pax_path, pax_size).map(|_| ())
}

#[inline]
fn try_fast_open_tar(bytes: &[u8]) -> Option<(Vec<VfsEntry>, Vec<TarSpan>)> {
    if bytes.len() < 1024 || !bytes.len().is_multiple_of(512) {
        return None;
    }
    let mut entries = Vec::with_capacity((bytes.len() / 8192).clamp(64, 65_536));
    let mut spans = Vec::with_capacity(entries.capacity());
    let mut pos = 0usize;
    let mut pax_path: Option<String> = None;
    let mut pax_size: Option<u64> = None;
    let mut gnu_longname: Option<String> = None;

    while pos + 512 <= bytes.len() {
        let hdr = &bytes[pos..pos + 512];
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        // Validate standard ustar/gnu header checksum treating [148..156] as spaces
        let expected_chk = parse_tar_octal(&hdr[148..156])?;
        let mut sum: u32 = 8 * (b' ' as u32);
        for &b in &hdr[0..148] {
            sum += b as u32;
        }
        for &b in &hdr[156..512] {
            sum += b as u32;
        }
        if sum as u64 != expected_chk {
            return None;
        }

        let typeflag = hdr[156];
        if typeflag == b'x' || typeflag == b'g' {
            let meta_size = parse_tar_octal(&hdr[124..136])? as usize;
            if meta_size > 1024 * 1024 {
                return None;
            }
            let data_offset = pos + 512;
            let aligned = (meta_size + 511) & !511;
            let next_pos = data_offset.checked_add(aligned)?;
            if next_pos > bytes.len() {
                return None;
            }
            if typeflag == b'g' {
                if meta_size > 0 {
                    return None;
                }
            } else {
                if parse_pax_block_inner(
                    &bytes[data_offset..data_offset + meta_size],
                    &mut pax_path,
                    &mut pax_size,
                )? {
                    return None;
                }
            }
            pos = next_pos;
            continue;
        }

        if typeflag == b'L' {
            let meta_size = parse_tar_octal(&hdr[124..136])? as usize;
            if meta_size > 64 * 1024 {
                return None;
            }
            let data_offset = pos + 512;
            let aligned = (meta_size + 511) & !511;
            let next_pos = data_offset.checked_add(aligned)?;
            if next_pos > bytes.len() {
                return None;
            }
            let raw_name = std::str::from_utf8(&bytes[data_offset..data_offset + meta_size]).ok()?;
            gnu_longname = Some(raw_name.trim_end_matches('\0').to_string());
            pos = next_pos;
            continue;
        }

        // Fast path handles standard regular files ('0' or '\0') and directories ('5');
        // symlinks, hardlinks, GNU long links ('K'), sparse files, etc. fall back to `tar::Archive`.
        if !matches!(typeflag, b'0' | 0 | b'5') {
            return None;
        }

        let pax_p = pax_path.take();
        let gnu_p = gnu_longname.take();
        let overridden_path = pax_p.or(gnu_p);
        let full_path = if let Some(p) = overridden_path {
            p
        } else {
            let name_end = hdr[0..100].iter().position(|&b| b == 0).unwrap_or(100);
            let name_str = std::str::from_utf8(&hdr[0..name_end]).ok()?;
            let prefix_end = hdr[345..500].iter().position(|&b| b == 0).unwrap_or(155);
            if prefix_end > 0 && &hdr[257..263] == b"ustar\0" {
                let prefix_str = std::str::from_utf8(&hdr[345..345 + prefix_end]).ok()?;
                format!("{prefix_str}/{name_str}")
            } else {
                name_str.to_string()
            }
        };

        let is_dir = typeflag == b'5' || full_path.ends_with('/');
        let overridden_size = pax_size.take();
        let size = if is_dir {
            0
        } else if let Some(s) = overridden_size {
            s
        } else {
            parse_tar_octal(&hdr[124..136])?
        };
        let mode = parse_tar_octal(&hdr[100..108]).map(|m| m as u32);
        let mtime = parse_tar_octal(&hdr[136..148]).map(|m| m as i64);

        let size_usize = usize::try_from(size).ok()?;
        let data_offset = pos + 512;
        let aligned = size_usize.checked_add(511)? & !511;
        let next_pos = data_offset.checked_add(aligned)?;
        if next_pos > bytes.len() {
            return None;
        }

        let mut vfs = VfsEntry::from_raw_path(entries.len() as u64, &full_path, is_dir);
        vfs.size = size;
        vfs.packed_size = size;
        vfs.codec = CodecId::Store;
        vfs.modified_unix = mtime;
        vfs.permissions = mode;
        vfs.data_offset = data_offset as u64;
        vfs.data_len = size;

        entries.push(vfs);
        spans.push(TarSpan {
            offset: data_offset,
            size: size_usize,
            is_special: false,
        });
        pos = next_pos;
    }

    if pax_path.is_some() || pax_size.is_some() || gnu_longname.is_some() {
        return None;
    }

    Some((entries, spans))
}

/// POSIX/GNU TAR container with O(1) slice extraction.
pub struct TarContainer {
    source: ArchiveSource,
    entries: Vec<VfsEntry>,
    spans: Vec<TarSpan>,
}

impl TarContainer {
    pub fn open(source: ArchiveSource) -> Result<Self> {
        let bytes = source.as_bytes();
        if let Some((entries, spans)) = try_fast_open_tar(bytes) {
            return Ok(Self {
                source,
                entries,
                spans,
            });
        }

        let mut tar = TarArchive::new(Cursor::new(bytes));
        let mut entries = Vec::new();
        let mut spans = Vec::new();

        let iter = tar
            .entries()
            .map_err(|e| ZiprError::CorruptHeader(format!("TAR header error: {e}")))?;
        for (i, item) in iter.enumerate() {
            let entry = item.map_err(|e| ZiprError::CorruptHeader(format!("TAR entry: {e}")))?;
            let path = entry
                .path()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|_| format!("entry_{i}"));
            let entry_type = entry.header().entry_type();
            let is_dir = entry_type.is_dir();
            let is_special = entry_type.is_hard_link()
                || entry_type.is_fifo()
                || entry_type.is_block_special()
                || entry_type.is_character_special();
            let size = if is_dir || is_special { 0 } else { entry.size() };
            let offset = usize::try_from(entry.raw_file_position()).map_err(|_| {
                ZiprError::CorruptHeader("TAR entry offset exceeds platform usize".into())
            })?;
            let size_usize = usize::try_from(size).map_err(|_| {
                ZiprError::CorruptHeader("TAR entry size exceeds platform usize".into())
            })?;

            let mut vfs = VfsEntry::from_raw_path(i as u64, &path, is_dir);
            vfs.size = size;
            vfs.packed_size = size;
            vfs.codec = CodecId::Store;
            vfs.modified_unix = entry.header().mtime().ok().map(|m| m as i64);
            vfs.permissions = entry.header().mode().ok();
            vfs.is_symlink = entry.header().entry_type().is_symlink();
            if let Ok(Some(link)) = entry.link_name() {
                vfs.symlink_target = Some(link.to_string_lossy().into_owned());
            }
            vfs.data_offset = offset as u64;
            vfs.data_len = size;

            entries.push(vfs);
            spans.push(TarSpan {
                offset,
                size: size_usize,
                is_special,
            });
        }

        Ok(Self {
            source,
            entries,
            spans,
        })
    }
}

impl ArchiveContainer for TarContainer {
    fn format(&self) -> FormatId {
        FormatId::Tar
    }

    /// Zero-copy TAR integrity check: validates every span offset and detects truncated payloads.
    fn verify_all(&self, _password: Option<&str>) -> Result<(u64, u64)> {
        let len = self.source.len();
        let mut files = 0u64;
        let mut total_bytes = 0u64;
        for entry in &self.entries {
            if entry.is_dir || entry.is_symlink {
                continue;
            }
            let span = self
                .spans
                .get(entry.id as usize)
                .ok_or_else(|| ZiprError::EntryNotFound(entry.id.to_string()))?;
            if span.is_special {
                continue;
            }
            let end = span
                .offset
                .checked_add(span.size)
                .ok_or_else(|| ZiprError::CorruptHeader("TAR span offset overflow".into()))?;
            if end > len {
                return Err(ZiprError::CorruptHeader(format!(
                    "TAR entry '{}' truncated: expected {} bytes, archive ended early",
                    entry.path, span.size
                )));
            }
            files += 1;
            total_bytes = total_bytes.saturating_add(span.size as u64);
        }
        Ok((files, total_bytes))
    }

    fn source_name(&self) -> &str {
        self.source.name()
    }

    fn entries(&self) -> &[VfsEntry] {
        &self.entries
    }

    fn try_borrow_store_slice(&self, entry_id: u64) -> Option<&[u8]> {
        let idx = entry_id as usize;
        if self.entries.get(idx)?.is_dir {
            return None;
        }
        let span = self.spans.get(idx)?;
        let bytes = self.source.as_bytes();
        let end = span.offset.checked_add(span.size)?.min(bytes.len());
        bytes.get(span.offset..end)
    }

    fn read_entry_bytes(
        &self,
        entry_id: u64,
        _password: Option<&str>,
        max_bytes: Option<usize>,
    ) -> Result<Vec<u8>> {
        let idx = entry_id as usize;
        let span = self
            .spans
            .get(idx)
            .ok_or_else(|| ZiprError::EntryNotFound(entry_id.to_string()))?;
        if self.entries[idx].is_dir {
            return Ok(Vec::new());
        }
        let bytes = self.source.as_bytes();
        let end = span.offset.saturating_add(span.size).min(bytes.len());
        if span.offset > bytes.len() {
            return Err(ZiprError::CorruptHeader("TAR span out of bounds".into()));
        }
        let take = max_bytes.unwrap_or(end - span.offset).min(end - span.offset);
        Ok(bytes[span.offset..span.offset + take].to_vec())
    }

    fn write_entry_to(
        &self,
        entry_id: u64,
        _password: Option<&str>,
        limits: &BombLimits,
        cancel_flag: Option<&AtomicBool>,
        out: &mut dyn Write,
    ) -> Result<u64> {
        let idx = entry_id as usize;
        let span = self
            .spans
            .get(idx)
            .ok_or_else(|| ZiprError::EntryNotFound(entry_id.to_string()))?;
        let entry = &self.entries[idx];
        if entry.is_dir || span.is_special {
            return Ok(0);
        }
        let default_cancel = AtomicBool::new(false);
        let cancel = cancel_flag.unwrap_or(&default_cancel);
        if cancel.load(Ordering::Relaxed) {
            return Err(ZiprError::Cancelled);
        }
        let bytes = self.source.as_bytes();
        let end = span
            .offset
            .checked_add(span.size)
            .ok_or_else(|| ZiprError::CorruptHeader("TAR span offset overflow".into()))?;
        if end > bytes.len() {
            return Err(ZiprError::CorruptHeader(format!(
                "TAR entry '{}' truncated: expected {} bytes, archive ended early",
                entry.path, span.size
            )));
        }
        let slice = &bytes[span.offset..end];
        let guard = BombGuard::new(*limits);
        guard.record_file()?;
        let chunk_size = 256 * 1024usize;
        let drop_cache = should_drop_source_cache(self.source.len(), slice.len());
        let mut total = 0u64;
        for (chunk_idx, chunk) in slice.chunks(chunk_size).enumerate() {
            if cancel.load(Ordering::Relaxed) {
                return Err(ZiprError::Cancelled);
            }
            let next_total = total.saturating_add(chunk.len() as u64);
            guard.record_bytes(chunk.len() as u64)?;
            guard.check_ratio(&entry.path, next_total, entry.packed_size)?;
            out.write_all(chunk)?;
            total = next_total;
            if drop_cache && (chunk_idx + 1).is_multiple_of(16) {
                let off = span.offset + (chunk_idx + 1).saturating_sub(16) * chunk_size;
                self.source.advise_dontneed(off, 16 * chunk_size);
            }
        }
        if drop_cache {
            self.source.advise_dontneed(span.offset, slice.len());
        }
        Ok(total)
    }

    /// Adaptive zero-copy TAR extraction: keeps sequential archive order for many small files
    /// (zero VFS inode lock contention), while using Rayon + kernel-to-kernel `copy_file_range`
    /// across cores on Linux for large multi-megabyte shards (avoiding mmap page faults and
    /// userspace memcpy).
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
        let avg_size = total_bytes / total_files.max(1);
        let has_dups = has_duplicate_target_paths(&file_targets);
        let bomb_guard = BombGuard::new(options.bomb_limits);
        #[cfg(not(target_os = "linux"))]
        self.source.advise_sequential();
        #[cfg(target_os = "linux")]
        if self.source.source_file().is_none() {
            self.source.advise_sequential();
        }
        let bytes = self.source.as_bytes();

        let write_one = |entry: &VfsEntry,
                         target_ref: &Path,
                         skipped: &AtomicU64,
                         processed_bytes: &AtomicU64,
                         files_extracted: &AtomicU64|
         -> Result<()> {
            if options.cancel_flag.load(Ordering::Relaxed) {
                return Err(ZiprError::Cancelled);
            }

            let span = self
                .spans
                .get(entry.id as usize)
                .ok_or_else(|| ZiprError::EntryNotFound(entry.id.to_string()))?;
            if span.is_special {
                skipped.fetch_add(1, Ordering::Relaxed);
                return Ok(());
            }
            let end = span
                .offset
                .checked_add(span.size)
                .ok_or_else(|| ZiprError::CorruptHeader("TAR span offset overflow".into()))?;
            if end > bytes.len() {
                return Err(ZiprError::CorruptHeader(format!(
                    "TAR entry '{}' truncated: expected {} bytes, archive ended early",
                    entry.path, span.size
                )));
            }
            let slice = &bytes[span.offset..end];
            let req_mode = if options.preserve_permissions {
                entry.permissions
            } else {
                None
            };
            if let Some(mut opened) =
                open_target_for_policy_checked(target_ref, options.conflict, req_mode)?
            {
                if let Err(err) = (|| -> Result<()> {
                    bomb_guard.record_file()?;
                    bomb_guard.record_bytes(slice.len() as u64)?;
                    write_archive_slice_to_file(&self.source, span.offset, slice, &mut opened.file)?;
                    if should_drop_source_cache(self.source.len(), slice.len())
                        && (is_tight_memory_budget()
                            || slice.len() < 64 * 1024
                            || self.source.source_file().is_none())
                    {
                        self.source.advise_dontneed(span.offset, slice.len());
                    }
                    Ok(())
                })() {
                    let created_new = opened.created_new;
                    let opened_path = opened.path;
                    drop(opened.file);
                    if created_new {
                        let _ = fs::remove_file(&opened_path);
                    }
                    return Err(err);
                }
                let f = opened.file;
                let needs_fchmod = opened.needs_fchmod;
                if needs_fchmod
                    && let Some(mode) = req_mode
                {
                    set_file_permissions_safe(&f, mode);
                }
                set_file_mtime_safe(&f, entry.modified_unix);
            } else {
                skipped.fetch_add(1, Ordering::Relaxed);
                return Ok(());
            }

            let done_b =
                processed_bytes.fetch_add(slice.len() as u64, Ordering::Relaxed) + slice.len() as u64;
            let done_f = files_extracted.fetch_add(1, Ordering::Relaxed) + 1;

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

        let processed_bytes = AtomicU64::new(0);
        let skipped = AtomicU64::new(0);
        let files_extracted = AtomicU64::new(0);
        let use_parallel = !has_dups
            && file_targets.len() > 1
            && total_bytes >= 4 * 1024 * 1024
            && (avg_size >= 256 * 1024 || (file_targets.len() >= 16 && avg_size >= 16 * 1024));

        if use_parallel {
            file_targets.par_iter().try_for_each(|(entry, target_ref)| {
                write_one(
                    entry,
                    target_ref,
                    &skipped,
                    &processed_bytes,
                    &files_extracted,
                )
            })?;
        } else {
            for (entry, target_ref) in &file_targets {
                write_one(
                    entry,
                    target_ref,
                    &skipped,
                    &processed_bytes,
                    &files_extracted,
                )?;
            }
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


/// Lazily streams consecutive split volume files (`.001`, `.002`, `.003`, ...)
/// keeping at most one file descriptor open at a time (constant O(1) RAM & FDs).
struct SplitVolumeReader {
    volumes: Vec<PathBuf>,
    next_idx: usize,
    current: Option<BufReader<fs::File>>,
}

impl SplitVolumeReader {
    fn new(volumes: Vec<PathBuf>) -> Self {
        Self {
            volumes,
            next_idx: 0,
            current: None,
        }
    }
}

impl Read for SplitVolumeReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if let Some(reader) = self.current.as_mut() {
                match reader.read(buf) {
                    Ok(0) => {
                        self.current = None;
                        continue;
                    }
                    other => return other,
                }
            }
            if self.next_idx >= self.volumes.len() {
                return Ok(0);
            }
            let path = &self.volumes[self.next_idx];
            self.next_idx += 1;
            let file = fs::File::open(path)?;
            self.current = Some(BufReader::with_capacity(128 * 1024, file));
        }
    }
}

/// Parses a first split volume filename such as `archive.tar.001` or `dump.bin.0001`.
/// Returns `(base_name, suffix_width)` when the suffix is 3+ digits representing volume `1`.
fn parse_first_split_name(file_name: &str) -> Option<(String, usize)> {
    let (base, ext) = file_name.rsplit_once('.')?;
    if base.is_empty() || ext.len() < 3 || !ext.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let bytes = ext.as_bytes();
    if bytes[..bytes.len() - 1].iter().all(|&b| b == b'0') && bytes[bytes.len() - 1] == b'1' {
        Some((base.to_string(), ext.len()))
    } else {
        None
    }
}

/// Discovers consecutive non-symlink split volume parts in the same parent directory.
fn discover_split_volumes(first_path: &Path) -> Result<(String, Vec<PathBuf>, u64)> {
    const MAX_SPLIT_VOLUMES: usize = 9_999;

    let file_name = first_path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| ZiprError::CorruptHeader("invalid split volume filename".into()))?;
    let (base, width) = parse_first_split_name(file_name).ok_or_else(|| {
        ZiprError::CorruptHeader(format!("not a first split volume (.001): {file_name}"))
    })?;
    let parent = first_path.parent().unwrap_or_else(|| Path::new("."));
    let first_meta = fs::symlink_metadata(first_path)?;
    if first_meta.file_type().is_symlink() || !first_meta.is_file() {
        return Err(ZiprError::PathTraversal(first_path.to_path_buf()));
    }

    let mut volumes = vec![first_path.to_path_buf()];
    let mut total_size = first_meta.len();

    for idx in 2..=MAX_SPLIT_VOLUMES {
        let part_name = format!("{base}.{idx:0width$}");
        let part_path = parent.join(&part_name);
        let meta = match fs::symlink_metadata(&part_path) {
            Ok(m) => m,
            Err(_) => break,
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            // Stop safely rather than following a symlinked volume outside the directory.
            break;
        }
        total_size = total_size
            .checked_add(meta.len())
            .ok_or_else(|| ZiprError::CorruptHeader("split volume total size overflow".into()))?;
        volumes.push(part_path);
    }

    Ok((base, volumes, total_size))
}

/// Multi-volume streaming container for `.001`, `.002`, `.003`, ... split files.
/// Reassembles volumes sequentially with constant O(1) memory and at most 1 open fd.
pub struct SplitVolumeContainer {
    source_name: String,
    inner_name: String,
    volumes: Vec<PathBuf>,
    total_size: u64,
    entries: Vec<VfsEntry>,
}

impl SplitVolumeContainer {
    /// Returns `true` when `path` matches the naming pattern of a first split volume (`.001`).
    pub fn is_first_volume_path(path: &Path) -> bool {
        path.file_name()
            .and_then(|s| s.to_str())
            .and_then(parse_first_split_name)
            .is_some()
    }

    /// Returns `true` when `first_path` is a `.001` volume and a non-symlink sibling `.002` exists.
    pub fn has_multiple_volumes(first_path: &Path) -> bool {
        let Some((base, width)) = first_path
            .file_name()
            .and_then(|s| s.to_str())
            .and_then(parse_first_split_name)
        else {
            return false;
        };
        let parent = first_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let second_path = parent.join(format!("{base}.{:0width$}", 2));
        fs::symlink_metadata(&second_path).is_ok_and(|m| m.file_type().is_file())
    }

    pub fn open_path(first_path: &Path) -> Result<Self> {
        let (inner_name, volumes, total_size) = discover_split_volumes(first_path)?;
        let source_name = first_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("archive.001")
            .to_string();
        let mut entry = VfsEntry::from_raw_path(0, &inner_name, false);
        entry.size = total_size;
        entry.packed_size = total_size;
        entry.codec = CodecId::Store;
        Ok(Self {
            source_name,
            inner_name,
            volumes,
            total_size,
            entries: vec![entry],
        })
    }

    pub fn volume_count(&self) -> usize {
        self.volumes.len()
    }
}

impl ArchiveContainer for SplitVolumeContainer {
    fn format(&self) -> FormatId {
        FormatId::Split
    }

    fn verify_all(&self, _password: Option<&str>) -> Result<(u64, u64)> {
        let reader = SplitVolumeReader::new(self.volumes.clone());
        let (written, _crc) = stream_to_sink_crc32(reader)?;
        if written != self.total_size {
            return Err(ZiprError::CorruptHeader(format!(
                "split volume byte count mismatch: expected {}, read {}",
                self.total_size, written
            )));
        }
        Ok((1, written))
    }

    fn source_name(&self) -> &str {
        &self.source_name
    }

    fn entries(&self) -> &[VfsEntry] {
        &self.entries
    }

    fn read_entry_bytes(
        &self,
        entry_id: u64,
        _password: Option<&str>,
        max_bytes: Option<usize>,
    ) -> Result<Vec<u8>> {
        if entry_id != 0 {
            return Err(ZiprError::EntryNotFound(entry_id.to_string()));
        }
        let reader = SplitVolumeReader::new(self.volumes.clone());
        let cap = max_bytes.or(Some(zipr_codecs::codecs::MAX_DECOMPRESS_LIMIT));
        Ok(read_to_end_capped(reader, cap)?)
    }

    fn extract_to(
        &self,
        options: &ExtractOptions,
        progress: Option<&flume::Sender<ProgressUpdate>>,
    ) -> Result<ExtractSummary> {
        let start = Instant::now();
        let (file_targets, dirs_created) = prepare_extract_targets(self.entries(), options)?;
        let total_files = file_targets.len() as u64;
        let mut files_extracted = 0u64;
        let mut bytes_written = 0u64;
        let mut skipped = 0u64;
        let bomb_guard = BombGuard::new(options.bomb_limits);

        for (entry, target_ref) in &file_targets {
            if options.cancel_flag.load(Ordering::Relaxed) {
                return Err(ZiprError::Cancelled);
            }
            let reader = SplitVolumeReader::new(self.volumes.clone());
            match stream_to_target_with_guard(
                reader,
                target_ref,
                &entry.path,
                entry.permissions,
                entry.modified_unix,
                self.total_size,
                None,
                None,
                None,
                options,
                &bomb_guard,
            )? {
                Some(written) => {
                    bytes_written = bytes_written.saturating_add(written);
                    files_extracted += 1;
                }
                None => {
                    skipped += 1;
                }
            }
        }

        if let Some(tx) = progress {
            let _ = tx.try_send(ProgressUpdate {
                completed_files: files_extracted + skipped,
                total_files,
                processed_bytes: bytes_written,
                total_bytes: self.total_size,
                current_entry: self.inner_name.clone(),
            });
        }

        restore_dir_mtimes(self.entries(), options);
        Ok(ExtractSummary {
            files_extracted,
            dirs_created,
            bytes_written,
            skipped,
            elapsed_ms: start.elapsed().as_millis() as u64,
        })
    }
}

/// Single-stream decompression container (XZ, LZMA, GZIP, BZip2, Zstd, Brotli, LZ4, .Z, Base64, Split).
pub struct SingleStreamContainer {
    format: FormatId,
    source: ArchiveSource,
    inner_name: String,
    entries: Vec<VfsEntry>,
    decoded: Mutex<Option<Arc<Vec<u8>>>>,
}

impl SingleStreamContainer {
    pub fn open(format: FormatId, source: ArchiveSource) -> Result<Self> {
        let name = source.name().to_string();
        let inner_name = strip_stream_ext(&name);
        let packed_size = source.len() as u64;
        let codec = match format {
            FormatId::Xz => CodecId::Lzma2,
            FormatId::Lzma => CodecId::Lzma,
            FormatId::Gzip => CodecId::Deflate,
            FormatId::Bzip2 => CodecId::Bzip2,
            FormatId::Zstd => CodecId::Zstd,
            FormatId::Brotli => CodecId::Brotli,
            FormatId::Lz4 => CodecId::Lz4,
            FormatId::CompressZ => CodecId::Lzw,
            _ => CodecId::Store,
        };

        // Pre-decompress once if small/medium or on demand
        let mut entry = VfsEntry::from_raw_path(0, &inner_name, false);
        entry.packed_size = packed_size;
        entry.codec = codec;
        entry.size = packed_size;

        let mut container = Self {
            format,
            source,
            inner_name,
            entries: vec![entry],
            decoded: Mutex::new(None),
        };
        // Probe the uncompressed size only for small compressed streams (<= 512 KiB),
        // using a streaming decoder capped at 16 MiB. Never materialize the full payload
        // via `decode_all()` here so bombs cannot expand during `open()`.
        const MAX_PROBE_COMPRESSED: u64 = 512 * 1024;
        const MAX_PROBE_DECODED: u64 = 16 * 1024 * 1024;
        if packed_size <= MAX_PROBE_COMPRESSED {
            let probed = {
                let raw = container.source.as_bytes();
                if let Ok(reader) = open_stream_reader(format, raw) {
                    let mut limited = reader.take(MAX_PROBE_DECODED + 1);
                    let mut buf = Vec::new();
                    if limited.read_to_end(&mut buf).is_ok()
                        && buf.len() as u64 <= MAX_PROBE_DECODED
                    {
                        Some(buf)
                    } else {
                        None
                    }
                } else {
                    None
                }
            };
            if let Some(buf) = probed {
                container.entries[0].size = buf.len() as u64;
                if let Ok(mut guard) = container.decoded.lock() {
                    *guard = Some(Arc::new(buf));
                }
            }
        }

        Ok(container)
    }

    fn decode_all(&self) -> Result<Arc<Vec<u8>>> {
        if let Ok(guard) = self.decoded.lock()
            && let Some(cached) = guard.as_ref()
        {
            return Ok(cached.clone());
        }
        let raw = self.source.as_bytes();
        let data = match self.format {
            FormatId::Gzip => decompress_gzip(raw)?,
            FormatId::Xz => decompress_bytes(CodecId::Lzma2, raw, None)?,
            FormatId::Lzma => decompress_bytes(CodecId::Lzma, raw, None)?,
            FormatId::Bzip2 => decompress_bytes(CodecId::Bzip2, raw, None)?,
            FormatId::Zstd => decompress_bytes(CodecId::Zstd, raw, None)?,
            FormatId::Brotli => decompress_bytes(CodecId::Brotli, raw, None)?,
            FormatId::Lz4 => decompress_bytes(CodecId::Lz4, raw, None)?,
            FormatId::CompressZ => decode_unix_compress_z(raw)?,
            FormatId::Base64 => decode_pem_or_base64(raw)?,
            FormatId::Split => {
                return Err(ZiprError::UnsupportedFormat(
                    "split volume (.001) requires a filesystem path for multi-volume assembly; use open_path instead of open_source".into(),
                ));
            }
            other => {
                return Err(ZiprError::UnsupportedFormat(other.descriptor().name.into()));
            }
        };
        let arc = Arc::new(data);
        if let Ok(mut guard) = self.decoded.lock() {
            *guard = Some(arc.clone());
        }
        Ok(arc)
    }
}

impl ArchiveContainer for SingleStreamContainer {
    fn format(&self) -> FormatId {
        self.format
    }

    /// Bounded-RAM single-stream verification: drains decompressor directly to `io::sink()`.
    fn verify_all(&self, _password: Option<&str>) -> Result<(u64, u64)> {
        let written = match self.format {
            FormatId::CompressZ | FormatId::Base64 => self.decode_all()?.len() as u64,
            format => {
                let reader = open_stream_reader(format, self.source.as_bytes())?;
                stream_to_sink_crc32(reader)?.0
            }
        };
        Ok((1, written))
    }

    fn source_name(&self) -> &str {
        self.source.name()
    }

    fn entries(&self) -> &[VfsEntry] {
        &self.entries
    }

    fn read_entry_bytes(
        &self,
        entry_id: u64,
        _password: Option<&str>,
        max_bytes: Option<usize>,
    ) -> Result<Vec<u8>> {
        if entry_id != 0 {
            return Err(ZiprError::EntryNotFound(entry_id.to_string()));
        }
        if let Some(limit) = max_bytes
            && !matches!(self.format, FormatId::CompressZ | FormatId::Base64)
        {
            if let Ok(guard) = self.decoded.lock()
                && let Some(cached) = guard.as_ref()
            {
                return Ok(cached[..limit.min(cached.len())].to_vec());
            }
            let reader = open_stream_reader(self.format, self.source.as_bytes())?;
            return Ok(read_to_end_capped(reader, Some(limit))?);
        }
        let decoded = self.decode_all()?;
        let take = max_bytes.unwrap_or(decoded.len()).min(decoded.len());
        Ok(decoded[..take].to_vec())
    }

    fn read_entry_arc(&self, entry_id: u64, _password: Option<&str>) -> Result<Arc<Vec<u8>>> {
        if entry_id != 0 {
            return Err(ZiprError::EntryNotFound(entry_id.to_string()));
        }
        self.decode_all()
    }

    fn write_entry_to(
        &self,
        entry_id: u64,
        _password: Option<&str>,
        limits: &BombLimits,
        cancel_flag: Option<&AtomicBool>,
        out: &mut dyn Write,
    ) -> Result<u64> {
        if entry_id != 0 {
            return Err(ZiprError::EntryNotFound(entry_id.to_string()));
        }
        let entry = &self.entries[0];
        let default_cancel = AtomicBool::new(false);
        let cancel = cancel_flag.unwrap_or(&default_cancel);
        if cancel.load(Ordering::Relaxed) {
            return Err(ZiprError::Cancelled);
        }
        let guard = BombGuard::new(*limits);
        guard.record_file()?;
        let packed_size = self.source.len() as u64;
        match self.format {
            FormatId::CompressZ | FormatId::Base64 => {
                let decoded = self.decode_all()?;
                let mut total = 0u64;
                for chunk in decoded.chunks(256 * 1024) {
                    if cancel.load(Ordering::Relaxed) {
                        return Err(ZiprError::Cancelled);
                    }
                    let next_total = total.saturating_add(chunk.len() as u64);
                    guard.record_bytes(chunk.len() as u64)?;
                    guard.check_ratio(&entry.path, next_total, packed_size)?;
                    out.write_all(chunk)?;
                    total = next_total;
                }
                Ok(total)
            }
            format => {
                let reader = open_stream_reader(format, self.source.as_bytes())?;
                let (written, _) = stream_copy_guarded(
                    reader,
                    out,
                    &entry.path,
                    packed_size,
                    None,
                    false,
                    cancel,
                    &guard,
                )?;
                Ok(written)
            }
        }
    }

    fn extract_to(
        &self,
        options: &ExtractOptions,
        progress: Option<&flume::Sender<ProgressUpdate>>,
    ) -> Result<ExtractSummary> {
        let start = Instant::now();
        let (file_targets, dirs_created) = prepare_extract_targets(self.entries(), options)?;
        let total_files = file_targets.len() as u64;
        let mut files_extracted = 0u64;
        let mut bytes_written = 0u64;
        let mut skipped = 0u64;
        let bomb_guard = BombGuard::new(options.bomb_limits);
        let raw = self.source.as_bytes();
        let packed_size = raw.len() as u64;

        for (entry, target_ref) in &file_targets {
            if options.cancel_flag.load(Ordering::Relaxed) {
                return Err(ZiprError::Cancelled);
            }
            let req_mode = if options.preserve_permissions {
                entry.permissions
            } else {
                None
            };
            let written = match self.format {
                FormatId::CompressZ | FormatId::Base64 => {
                    let decoded = self.decode_all()?;
                    bomb_guard.check_ratio(&entry.path, decoded.len() as u64, packed_size)?;
                    let Some(opened) =
                        open_target_for_policy_checked(target_ref, options.conflict, req_mode)?
                    else {
                        skipped += 1;
                        continue;
                    };
                    let opened_path = opened.path;
                    let needs_fchmod = opened.needs_fchmod;
                    let created_new = opened.created_new;
                    let mut writer = BufWriter::with_capacity(256 * 1024, opened.file);
                    let res = (|| -> Result<()> {
                        bomb_guard.record_file()?;
                        bomb_guard.record_bytes(decoded.len() as u64)?;
                        writer.write_all(&decoded)?;
                        writer.flush()?;
                        Ok(())
                    })();
                    match res {
                        Ok(()) => {
                            let f = writer
                                .into_inner()
                                .map_err(|e| ZiprError::Io(e.into_error()))?;
                            if needs_fchmod
                                && let Some(mode) = req_mode
                            {
                                set_file_permissions_safe(&f, mode);
                            }
                            set_file_mtime_safe(&f, entry.modified_unix);
                            decoded.len() as u64
                        }
                        Err(e) => {
                            drop(writer);
                            if created_new {
                                let _ = fs::remove_file(&opened_path);
                            }
                            return Err(e);
                        }
                    }
                }
                format => {
                    let reader = open_stream_reader(format, raw)?;
                    match stream_to_target_with_guard(
                        reader,
                        target_ref,
                        &entry.path,
                        entry.permissions,
                        entry.modified_unix,
                        packed_size,
                        None,
                        None,
                        None,
                        options,
                        &bomb_guard,
                    )? {
                        Some(written) => written,
                        None => {
                            skipped += 1;
                            continue;
                        }
                    }
                }
            };
            bytes_written = bytes_written.saturating_add(written);
            files_extracted += 1;
        }

        if let Some(tx) = progress {
            let _ = tx.try_send(ProgressUpdate {
                completed_files: files_extracted + skipped,
                total_files,
                processed_bytes: bytes_written,
                total_bytes: bytes_written,
                current_entry: self.inner_name.clone(),
            });
        }

        restore_dir_mtimes(self.entries(), options);
        Ok(ExtractSummary {
            files_extracted,
            dirs_created,
            bytes_written,
            skipped,
            elapsed_ms: start.elapsed().as_millis() as u64,
        })
    }
}

fn strip_stream_ext(name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    for (suffix, repl) in [
        (".tar.gz", ".tar"),
        (".tgz", ".tar"),
        (".tar.xz", ".tar"),
        (".txz", ".tar"),
        (".tar.zst", ".tar"),
        (".tzst", ".tar"),
        (".tar.bz2", ".tar"),
        (".tbz2", ".tar"),
        (".tbz", ".tar"),
        (".gz", ""),
        (".xz", ""),
        (".lzma", ""),
        (".bz2", ""),
        (".zst", ""),
        (".br", ""),
        (".lz4", ""),
        (".z", ""),
        (".001", ""),
    ] {
        if lower.ends_with(suffix) {
            let base = &name[..name.len() - suffix.len()];
            return if repl.is_empty() {
                if base.is_empty() {
                    "stream.bin".into()
                } else {
                    base.to_string()
                }
            } else {
                format!("{base}{repl}")
            };
        }
    }
    format!("{name}.out")
}

fn decode_pem_or_base64(raw: &[u8]) -> Result<Vec<u8>> {
    let text = String::from_utf8_lossy(raw);
    let mut b64 = String::with_capacity(text.len());
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("-----BEGIN ") || trimmed.starts_with("-----END ") || trimmed.is_empty() {
            continue;
        }
        b64.push_str(trimmed);
    }
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut rev = [255u8; 256];
    for (i, &c) in TABLE.iter().enumerate() {
        rev[c as usize] = i as u8;
    }
    const MAX_DECODE_BYTES: usize = 2 * 1024 * 1024 * 1024;
    let est = ((b64.len() as u64).saturating_mul(3) / 4).min(64 * 1024 * 1024) as usize;
    let mut out = Vec::with_capacity(est);
    let mut buf = 0u32;
    let mut bits = 0u8;
    for b in b64.bytes() {
        if b == b'=' {
            break;
        }
        let v = rev[b as usize];
        if v == 255 {
            continue;
        }
        buf = (buf << 6) | (v as u32);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            if out.len() >= MAX_DECODE_BYTES {
                return Err(ZiprError::CorruptHeader(
                    "base64 decoded payload exceeds safety limit".into(),
                ));
            }
            out.push((buf >> bits) as u8);
        }
    }
    Ok(out)
}

/// Returns true if the filename indicates a compound compressed tar archive.
#[inline]
pub fn is_compound_tar_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        ".tar.gz",
        ".tgz",
        ".tar.xz",
        ".txz",
        ".tar.zst",
        ".tzst",
        ".tar.bz2",
        ".tbz2",
        ".tbz",
        ".tar.lz4",
        ".tar.lzma",
        ".tar.br",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
}

/// Returns true if the first 512 decoded bytes look like a valid POSIX/GNU tar header.
#[inline]
fn looks_like_tar_header(hdr: &[u8]) -> bool {
    if hdr.len() < 512 {
        return false;
    }
    if &hdr[257..262] != b"ustar" {
        return false;
    }
    let Some(expected_chk) = parse_tar_octal(&hdr[148..156]) else {
        return false;
    };
    let mut sum: u32 = 8 * (b' ' as u32);
    for &b in &hdr[0..148] {
        sum += b as u32;
    }
    for &b in &hdr[156..512] {
        sum += b as u32;
    }
    sum as u64 == expected_chk
}

/// Streaming compound compressed-TAR container (`.tar.gz`, `.tgz`, `.tar.xz`, `.txz`,
/// `.tar.zst`, `.tzst`, `.tar.bz2`, `.tbz2`, `.tar.lz4`, `.tar.lzma`, `.tar.br`).
/// Lists and extracts entries directly from the decompression stream with bounded RAM.
pub struct CompoundTarContainer {
    format: FormatId,
    source: ArchiveSource,
    entries: Vec<VfsEntry>,
    is_special: Vec<bool>,
}

impl CompoundTarContainer {
    /// Attempts to open `source` as a streaming compound tar archive.
    /// Returns `Ok(None)` when the decompressed stream does not start with a valid tar header.
    pub fn try_open(format: FormatId, source: ArchiveSource) -> Result<Option<Self>> {
        if !matches!(
            format,
            FormatId::Gzip
                | FormatId::Xz
                | FormatId::Lzma
                | FormatId::Bzip2
                | FormatId::Zstd
                | FormatId::Brotli
                | FormatId::Lz4
        ) {
            return Ok(None);
        }
        let raw = source.as_bytes();
        // Fast magic check on first 512 decoded bytes before scanning the full stream.
        let mut sniff = [0u8; 512];
        let mut read_total = 0usize;
        {
            let Ok(mut reader) = open_stream_reader(format, raw) else {
                return Ok(None);
            };
            while read_total < 512 {
                match reader.read(&mut sniff[read_total..]) {
                    Ok(0) => break,
                    Ok(n) => read_total += n,
                    Err(_) => return Ok(None),
                }
            }
        }
        if !looks_like_tar_header(&sniff[..read_total]) {
            return Ok(None);
        }

        let mut entries = Vec::new();
        let mut is_special = Vec::new();
        {
            let reader = open_stream_reader(format, raw)?;
            let mut tar = TarArchive::new(reader);
            let iter = match tar.entries() {
                Ok(it) => it,
                Err(_) => return Ok(None),
            };
            for (i, item) in iter.enumerate() {
            let entry = match item {
                Ok(e) => e,
                Err(_) => return Ok(None),
            };
            let path = entry
                .path()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|_| format!("entry_{i}"));
            let entry_type = entry.header().entry_type();
            let is_dir = entry_type.is_dir();
            let special = entry_type.is_hard_link()
                || entry_type.is_fifo()
                || entry_type.is_block_special()
                || entry_type.is_character_special();
            let size = if is_dir || special { 0 } else { entry.size() };
            let mut vfs = VfsEntry::from_raw_path(i as u64, &path, is_dir);
            vfs.size = size;
            vfs.packed_size = size;
            vfs.codec = match format {
                FormatId::Gzip => CodecId::Deflate,
                FormatId::Xz => CodecId::Lzma2,
                FormatId::Lzma => CodecId::Lzma,
                FormatId::Bzip2 => CodecId::Bzip2,
                FormatId::Zstd => CodecId::Zstd,
                FormatId::Brotli => CodecId::Brotli,
                FormatId::Lz4 => CodecId::Lz4,
                _ => CodecId::Store,
            };
            vfs.modified_unix = entry.header().mtime().ok().map(|m| m as i64);
            vfs.permissions = entry.header().mode().ok();
            vfs.is_symlink = entry_type.is_symlink();
            if let Ok(Some(link)) = entry.link_name() {
                vfs.symlink_target = Some(link.to_string_lossy().into_owned());
            }
                entries.push(vfs);
                is_special.push(special);
            }
        }
        Ok(Some(Self {
            format,
            source,
            entries,
            is_special,
        }))
    }
}

impl ArchiveContainer for CompoundTarContainer {
    fn format(&self) -> FormatId {
        self.format
    }

    /// Single-pass zero-disk compound-TAR verification (O(N) instead of O(N^2)).
    fn verify_all(&self, _password: Option<&str>) -> Result<(u64, u64)> {
        let reader = open_stream_reader_verifiable(self.format, self.source.clone())?;
        let mut tar = TarArchive::new(reader);
        let iter = tar
            .entries()
            .map_err(|e| ZiprError::CorruptHeader(format!("TAR header error: {e}")))?;
        let mut files = 0u64;
        let mut total_bytes = 0u64;
        for item in iter {
            let entry = item.map_err(|e| ZiprError::CorruptHeader(format!("TAR entry: {e}")))?;
            let et = entry.header().entry_type();
            if et.is_dir()
                || et.is_symlink()
                || et.is_hard_link()
                || et.is_fifo()
                || et.is_block_special()
                || et.is_character_special()
            {
                continue;
            }
            let declared = entry.size();
            let (read_bytes, _) = stream_to_sink_crc32(entry)?;
            if read_bytes != declared {
                return Err(ZiprError::CorruptHeader(format!(
                    "TAR entry truncated: expected {declared} bytes, got {read_bytes}"
                )));
            }
            files += 1;
            total_bytes = total_bytes.saturating_add(read_bytes);
        }
        tar.into_inner()
            .finish_and_verify()
            .map_err(|e| ZiprError::CorruptHeader(format!("stream integrity check failed: {e}")))?;
        Ok((files, total_bytes))
    }

    fn source_name(&self) -> &str {
        self.source.name()
    }

    fn entries(&self) -> &[VfsEntry] {
        &self.entries
    }

    fn read_entry_bytes(
        &self,
        entry_id: u64,
        _password: Option<&str>,
        max_bytes: Option<usize>,
    ) -> Result<Vec<u8>> {
        let target_idx = entry_id as usize;
        let meta = self
            .entries
            .get(target_idx)
            .ok_or_else(|| ZiprError::EntryNotFound(entry_id.to_string()))?;
        if meta.is_dir || meta.is_symlink || self.is_special.get(target_idx).copied().unwrap_or(false)
        {
            return Ok(Vec::new());
        }
        let reader = open_stream_reader(self.format, self.source.as_bytes())?;
        let mut tar = TarArchive::new(reader);
        let iter = tar
            .entries()
            .map_err(|e| ZiprError::CorruptHeader(format!("TAR header error: {e}")))?;
        for (i, item) in iter.enumerate() {
            let entry = item.map_err(|e| ZiprError::CorruptHeader(format!("TAR entry: {e}")))?;
            if i == target_idx {
                return Ok(read_to_end_capped(entry, max_bytes)?);
            }
        }
        Err(ZiprError::EntryNotFound(entry_id.to_string()))
    }

    fn write_entry_to(
        &self,
        entry_id: u64,
        _password: Option<&str>,
        limits: &BombLimits,
        cancel_flag: Option<&AtomicBool>,
        out: &mut dyn Write,
    ) -> Result<u64> {
        let target_idx = entry_id as usize;
        let meta = self
            .entries
            .get(target_idx)
            .ok_or_else(|| ZiprError::EntryNotFound(entry_id.to_string()))?;
        if meta.is_dir
            || meta.is_symlink
            || self.is_special.get(target_idx).copied().unwrap_or(false)
        {
            return Ok(0);
        }
        let default_cancel = AtomicBool::new(false);
        let cancel = cancel_flag.unwrap_or(&default_cancel);
        if cancel.load(Ordering::Relaxed) {
            return Err(ZiprError::Cancelled);
        }
        let guard = BombGuard::new(*limits);
        guard.record_file()?;
        let packed_size = self.source.len() as u64;
        let reader = open_stream_reader(self.format, self.source.as_bytes())?;
        let mut tar = TarArchive::new(reader);
        let iter = tar
            .entries()
            .map_err(|e| ZiprError::CorruptHeader(format!("TAR header error: {e}")))?;
        for (i, item) in iter.enumerate() {
            if cancel.load(Ordering::Relaxed) {
                return Err(ZiprError::Cancelled);
            }
            let entry = item.map_err(|e| ZiprError::CorruptHeader(format!("TAR entry: {e}")))?;
            if i == target_idx {
                let (written, _) = stream_copy_guarded(
                    entry,
                    out,
                    &meta.path,
                    packed_size,
                    Some(meta.size),
                    false,
                    cancel,
                    &guard,
                )?;
                return Ok(written);
            }
        }
        Err(ZiprError::EntryNotFound(entry_id.to_string()))
    }

    fn extract_to(
        &self,
        options: &ExtractOptions,
        progress: Option<&flume::Sender<ProgressUpdate>>,
    ) -> Result<ExtractSummary> {
        let start = Instant::now();
        let (file_targets, dirs_created) = prepare_extract_targets(self.entries(), options)?;
        let mut targets_by_id: HashMap<u64, PathBuf> =
            HashMap::with_capacity(file_targets.len());
        for (entry, path) in file_targets {
            targets_by_id.insert(entry.id, path);
        }
        let total_files = targets_by_id.len() as u64;
        let total_bytes: u64 = self
            .entries
            .iter()
            .filter(|e| targets_by_id.contains_key(&e.id))
            .fold(0u64, |acc, e| acc.saturating_add(e.size));
        let bomb_guard = BombGuard::new(options.bomb_limits);
        let packed_size = self.source.len() as u64;
        let mut files_extracted = 0u64;
        let mut bytes_written = 0u64;
        let mut skipped = 0u64;

        let reader = open_stream_reader_verifiable(self.format, self.source.clone())?;
        let mut tar = TarArchive::new(reader);
        let iter = tar
            .entries()
            .map_err(|e| ZiprError::CorruptHeader(format!("TAR header error: {e}")))?;
        for (i, item) in iter.enumerate() {
            if options.cancel_flag.load(Ordering::Relaxed) {
                return Err(ZiprError::Cancelled);
            }
            let entry = item.map_err(|e| ZiprError::CorruptHeader(format!("TAR entry: {e}")))?;
            let id = i as u64;
            let Some(target_ref) = targets_by_id.remove(&id) else {
                continue;
            };
            if self.is_special.get(i).copied().unwrap_or(false) {
                skipped += 1;
                continue;
            }
            let vfs = &self.entries[i];
            let written_opt = stream_to_target_with_guard(
                entry,
                &target_ref,
                &vfs.path,
                vfs.permissions,
                vfs.modified_unix,
                packed_size,
                Some(vfs.size),
                Some(vfs.size),
                None,
                options,
                &bomb_guard,
            )?;
            match written_opt {
                Some(w) => {
                    bytes_written = bytes_written.saturating_add(w);
                    files_extracted += 1;
                    if let Some(tx) = progress
                        && (files_extracted.is_multiple_of(64) || files_extracted == total_files)
                    {
                        let _ = tx.try_send(ProgressUpdate {
                            completed_files: files_extracted,
                            total_files,
                            processed_bytes: bytes_written,
                            total_bytes,
                            current_entry: vfs.path.clone(),
                        });
                    }
                }
                None => skipped += 1,
            }
            if targets_by_id.is_empty() {
                break;
            }
        }
        tar.into_inner()
            .finish_and_verify()
            .map_err(|e| ZiprError::CorruptHeader(format!("stream integrity check failed: {e}")))?;

        restore_dir_mtimes(self.entries(), options);
        Ok(ExtractSummary {
            files_extracted,
            dirs_created,
            bytes_written,
            skipped,
            elapsed_ms: start.elapsed().as_millis() as u64,
        })
    }
}

/// Single-pass streaming extractor for compound compressed-TAR archives (`.tar.gz`, `.tgz`,
/// `.tar.xz`, `.txz`, `.tar.zst`, `.tzst`, `.tar.bz2`, `.tbz2`, `.tar.lz4`, `.tar.lzma`, `.tar.br`).
///
/// Reads the stream exactly ONCE (eliminating `CompoundTarContainer::try_open`'s pre-scan),
/// pipelines decompression on a bounded worker thread for streams >= 2 MiB, and enforces full
/// symlink-safe directory creation, `BombGuard`, `ConflictPolicy`, `--strip-components`,
/// permissions, mtimes, and partial-file cleanup. Returns `Ok(None)` when the decompressed
/// stream does not start with a valid POSIX/GNU tar header.
pub fn extract_compound_tar_streaming(
    format: FormatId,
    source: &ArchiveSource,
    options: &ExtractOptions,
    progress: Option<&flume::Sender<ProgressUpdate>>,
) -> Result<Option<ExtractSummary>> {
    if !matches!(
        format,
        FormatId::Gzip
            | FormatId::Xz
            | FormatId::Lzma
            | FormatId::Bzip2
            | FormatId::Zstd
            | FormatId::Brotli
            | FormatId::Lz4
    ) {
        return Ok(None);
    }

    let start = Instant::now();
    let mut reader = match open_stream_reader_verifiable(format, source.clone()) {
        Ok(r) => r,
        Err(_) => return Ok(None),
    };
    let mut sniff = [0u8; 512];
    let mut read_total = 0usize;
    while read_total < 512 {
        match reader.read(&mut sniff[read_total..]) {
            Ok(0) => break,
            Ok(n) => read_total += n,
            Err(_) => return Ok(None),
        }
    }
    if !looks_like_tar_header(&sniff[..read_total]) {
        return Ok(None);
    }

    let dest_check: PathBuf = options.dest_dir.components().collect();
    let dest_to_verify = if dest_check.as_os_str().is_empty() {
        options.dest_dir.as_path()
    } else {
        dest_check.as_path()
    };
    if !dest_to_verify.as_os_str().is_empty() {
        match fs::symlink_metadata(dest_to_verify) {
            Ok(_) => verify_existing_dir_not_symlink(dest_to_verify)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(ZiprError::Io(e)),
        }
    }
    fs::create_dir_all(&options.dest_dir)?;
    verify_existing_dir_not_symlink(dest_to_verify)?;
    let prefixed = PrefixedReader {
        prefix: sniff,
        pos: 0,
        len: read_total,
        inner: reader,
    };
    let mut tar = TarArchive::new(prefixed);
    let iter = tar
        .entries()
        .map_err(|e| ZiprError::CorruptHeader(format!("TAR header error: {e}")))?;

    let mut verified_dirs: HashSet<PathBuf> = HashSet::new();
    verified_dirs.insert(options.dest_dir.clone());
    let mut dir_mtimes: Vec<(usize, PathBuf, i64)> = Vec::new();
    let mut dirs_created = 0u64;
    let mut files_extracted = 0u64;
    let mut bytes_written = 0u64;
    let mut skipped = 0u64;
    let bomb_guard = BombGuard::new(options.bomb_limits);
    let packed_size = source.len() as u64;

    let ensure_safe_dir = |dir: &Path,
                           verified: &mut HashSet<PathBuf>,
                           created: &mut u64|
     -> Result<()> {
        if dir == options.dest_dir {
            if !verified.contains(dir) {
                verify_existing_dir_not_symlink(dest_to_verify)?;
                verified.insert(dir.to_path_buf());
            }
            return Ok(());
        }
        if verified.contains(dir) {
            return Ok(());
        }
        let rel = dir
            .strip_prefix(&options.dest_dir)
            .map_err(|_| ZiprError::PathTraversal(dir.to_path_buf()))?;
        let mut cur = options.dest_dir.clone();
        for comp in rel.components() {
            match comp {
                std::path::Component::Normal(seg) => cur.push(seg),
                std::path::Component::CurDir => continue,
                _ => return Err(ZiprError::PathTraversal(dir.to_path_buf())),
            }
            if verified.contains(&cur) {
                continue;
            }
            match fs::create_dir(&cur) {
                Ok(()) => {
                    *created += 1;
                    verified.insert(cur.clone());
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    verify_existing_dir_not_symlink(&cur)?;
                    verified.insert(cur.clone());
                }
                Err(e) => return Err(ZiprError::Io(e)),
            }
        }
        Ok(())
    };

    for (i, item) in iter.enumerate() {
        if options.cancel_flag.load(Ordering::Relaxed) {
            return Err(ZiprError::Cancelled);
        }
        let entry = item.map_err(|e| ZiprError::CorruptHeader(format!("TAR entry: {e}")))?;
        let et = entry.header().entry_type();
        let is_dir = et.is_dir();
        let is_special = et.is_hard_link()
            || et.is_fifo()
            || et.is_block_special()
            || et.is_character_special();
        if et.is_symlink() || is_special {
            skipped += 1;
            continue;
        }
        let raw_path = entry
            .path()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| format!("entry_{i}"));
        if raw_path.is_empty() {
            continue;
        }
        if !is_clean_rel_vfs(&raw_path) {
            let _ = sanitize_extract_path(&options.dest_dir, &raw_path)?;
        }
        let norm = normalize_vfs_path(&raw_path);
        let eff_path = if options.strip_components > 0 {
            let Some(stripped) = strip_vfs_components(&norm, options.strip_components) else {
                continue;
            };
            stripped
        } else {
            norm
        };
        if eff_path.is_empty() {
            continue;
        }
        let target_ref = if is_clean_rel_vfs(&eff_path) {
            options.dest_dir.join(&eff_path)
        } else {
            sanitize_extract_path(&options.dest_dir, &eff_path)?
        };
        if is_dir {
            ensure_safe_dir(&target_ref, &mut verified_dirs, &mut dirs_created)?;
            if let Ok(mtime) = entry.header().mtime() {
                let depth = eff_path.bytes().filter(|&b| b == b'/').count();
                dir_mtimes.push((depth, target_ref, mtime as i64));
            }
            continue;
        }
        if let Some(parent) = target_ref.parent() {
            ensure_safe_dir(parent, &mut verified_dirs, &mut dirs_created)?;
        }
        let size = entry.size();
        let permissions = entry.header().mode().ok();
        let modified_unix = entry.header().mtime().ok().map(|m| m as i64);
        let written_opt = stream_to_target_with_guard(
            entry,
            &target_ref,
            &eff_path,
            permissions,
            modified_unix,
            packed_size,
            Some(size),
            Some(size),
            None,
            options,
            &bomb_guard,
        )?;
        match written_opt {
            Some(w) => {
                bytes_written = bytes_written.saturating_add(w);
                files_extracted += 1;
                if let Some(tx) = progress
                    && files_extracted.is_multiple_of(64)
                {
                    let _ = tx.try_send(ProgressUpdate {
                        completed_files: files_extracted,
                        total_files: files_extracted,
                        processed_bytes: bytes_written,
                        total_bytes: bytes_written,
                        current_entry: eff_path,
                    });
                }
            }
            None => skipped += 1,
        }
    }
    tar.into_inner()
        .inner
        .finish_and_verify()
        .map_err(|e| ZiprError::CorruptHeader(format!("stream integrity check failed: {e}")))?;

    dir_mtimes.sort_unstable_by(|a, b| b.0.cmp(&a.0));
    for (_, dpath, mtime) in dir_mtimes {
        let Ok(meta) = fs::symlink_metadata(&dpath) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        #[cfg(unix)]
        if let Ok(f) = fs::File::open(&dpath) {
            set_file_mtime_safe(&f, Some(mtime));
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
            const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
            if let Ok(f) = fs::OpenOptions::new()
                .access_mode(FILE_WRITE_ATTRIBUTES)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                .open(&dpath)
            {
                set_file_mtime_safe(&f, Some(mtime));
            }
        }
    }

    Ok(Some(ExtractSummary {
        files_extracted,
        dirs_created,
        bytes_written,
        skipped,
        elapsed_ms: start.elapsed().as_millis() as u64,
    }))
}

#[cfg(test)]
mod streaming_write_tests {
    use super::*;
    use zipr_core::BombLimits;

    #[test]
    fn write_entry_to_streams_accurately_and_blocks_bombs() {
        let payload = vec![b'Z'; 400_000]; // highly compressible ~400 KiB

        // 1. Deflate ZIP
        let mut zip_buf = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut zip_buf);
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            zw.start_file("bomb.txt", opts).unwrap();
            zw.write_all(&payload).unwrap();
            zw.finish().unwrap();
        }
        let zip = ZipContainer::open(ArchiveSource::from_bytes("t.zip", zip_buf.into_inner()))
            .unwrap();
        let mut out = Vec::new();
        let n = zip
            .write_entry_to(0, None, &BombLimits::default(), None, &mut out)
            .unwrap();
        assert_eq!(n, payload.len() as u64);
        assert_eq!(out, payload);

        // Enforce byte limit before emitting unbounded bytes
        let mut limited_out = Vec::new();
        let byte_cap = BombLimits {
            max_total_bytes: Some(100_000),
            ..Default::default()
        };
        let err = zip
            .write_entry_to(0, None, &byte_cap, None, &mut limited_out)
            .unwrap_err();
        assert!(err.to_string().contains("bomb limit"), "{err}");
        assert!(limited_out.len() <= 100_000);

        // Enforce ratio limit before emitting unbounded bytes
        let mut ratio_out = Vec::new();
        let ratio_cap = BombLimits {
            max_compression_ratio: Some(2.0),
            ratio_check_min_bytes: 16 * 1024,
            ..Default::default()
        };
        let err = zip
            .write_entry_to(0, None, &ratio_cap, None, &mut ratio_out)
            .unwrap_err();
        assert!(err.to_string().contains("bomb"), "{err}");
        assert!(ratio_out.len() < payload.len());

        // 2. TAR
        let mut tar_buf = Vec::new();
        {
            let mut tb = tar::Builder::new(&mut tar_buf);
            let mut h = tar::Header::new_gnu();
            h.set_size(payload.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            tb.append_data(&mut h, "raw.bin", &payload[..]).unwrap();
            tb.finish().unwrap();
        }
        let tarc = TarContainer::open(ArchiveSource::from_bytes("t.tar", tar_buf.clone())).unwrap();
        let mut tar_out = Vec::new();
        assert_eq!(
            tarc.write_entry_to(0, None, &BombLimits::default(), None, &mut tar_out)
                .unwrap(),
            payload.len() as u64
        );
        assert_eq!(tar_out, payload);

        // 3. Single-stream GZIP + Compound TAR.GZ
        let mut gz_enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz_enc.write_all(&tar_buf).unwrap();
        let tgz_bytes = gz_enc.finish().unwrap();

        let single = SingleStreamContainer::open(
            FormatId::Gzip,
            ArchiveSource::from_bytes("t.tar.gz", tgz_bytes.clone()),
        )
        .unwrap();
        let mut single_out = Vec::new();
        assert_eq!(
            single
                .write_entry_to(0, None, &BombLimits::default(), None, &mut single_out)
                .unwrap(),
            tar_buf.len() as u64
        );
        assert_eq!(single_out, tar_buf);

        let compound = CompoundTarContainer::try_open(
            FormatId::Gzip,
            ArchiveSource::from_bytes("t.tar.gz", tgz_bytes),
        )
        .unwrap()
        .unwrap();
        let mut comp_out = Vec::new();
        assert_eq!(
            compound
                .write_entry_to(0, None, &BombLimits::default(), None, &mut comp_out)
                .unwrap(),
            payload.len() as u64
        );
        assert_eq!(comp_out, payload);
    }

    #[test]
    fn zip_verify_all_with_limits_enforces_bomb_limits_and_allows_disabled() {
        let payload = vec![b'Z'; 400_000];
        let mut zip_buf = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut zip_buf);
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            zw.start_file("bomb.txt", opts).unwrap();
            zw.write_all(&payload).unwrap();
            zw.finish().unwrap();
        }
        let zip = ZipContainer::open(ArchiveSource::from_bytes("t.zip", zip_buf.into_inner()))
            .unwrap();

        let ratio_cap = BombLimits {
            max_compression_ratio: Some(2.0),
            ratio_check_min_bytes: 16 * 1024,
            ..Default::default()
        };
        let err = zip.verify_all_with_limits(None, &ratio_cap).unwrap_err();
        assert!(err.to_string().contains("decompression bomb"), "{err}");

        let byte_cap = BombLimits {
            max_total_bytes: Some(128 * 1024),
            max_compression_ratio: None,
            ..Default::default()
        };
        assert!(
            zip.verify_all_with_limits(None, &byte_cap)
                .unwrap_err()
                .to_string()
                .contains("bomb limit")
        );

        let unlimited = BombLimits {
            max_compression_ratio: None,
            ..Default::default()
        };
        assert_eq!(
            zip.verify_all_with_limits(None, &unlimited).unwrap(),
            (1, payload.len() as u64)
        );
        assert_eq!(zip.verify_all(None).unwrap(), (1, payload.len() as u64));
    }

    #[test]
    fn pipelined_gzip_single_member_crc_offload_and_multimember_continuation() {
        // Build a deterministic incompressible payload > 2 MiB so compressed size >= 2 MiB
        // and open_pipelined_stream_reader activates the RFC 1952 raw-inflate fast path.
        let mut s = 0xCAFE_BABE_DEAD_BEEFu64;
        let mut make_bytes = |n: usize| -> Vec<u8> {
            let mut v = vec![0u8; n];
            for b in &mut v {
                s = s.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                *b = (s >> 33) as u8;
            }
            v
        };
        let p1 = make_bytes(2 * 1024 * 1024 + 12345);
        let p2 = make_bytes(128 * 1024 + 77);

        let gz1 = zipr_codecs::compress_gzip(&p1, 1).unwrap();
        assert!(gz1.len() >= 2 * 1024 * 1024, "compressed fixture must trigger pipelined path");

        // 1) Valid single-member gzip decodes identically.
        let mut r = open_pipelined_stream_reader(
            FormatId::Gzip,
            ArchiveSource::from_bytes("single.gz", gz1.clone()),
        )
        .unwrap();
        let mut out = Vec::new();
        r.read_to_end(&mut out).unwrap();
        assert_eq!(out, p1);

        // 2) Bitflip in single-member CRC32 trailer MUST fail loudly.
        let mut bad = gz1.clone();
        let last = bad.len() - 6;
        bad[last] ^= 0xFF;
        let mut r_bad = open_pipelined_stream_reader(
            FormatId::Gzip,
            ArchiveSource::from_bytes("corrupt.gz", bad),
        )
        .unwrap();
        let mut out_bad = Vec::new();
        assert!(r_bad.read_to_end(&mut out_bad).is_err());

        // 3) Concatenated multi-member gzip decodes member 1 + member 2 seamlessly.
        let gz2 = zipr_codecs::compress_gzip(&p2, 1).unwrap();
        let mut multi = gz1;
        multi.extend_from_slice(&gz2);
        let mut r_multi = open_pipelined_stream_reader(
            FormatId::Gzip,
            ArchiveSource::from_bytes("multi.gz", multi),
        )
        .unwrap();
        let mut out_multi = Vec::new();
        r_multi.read_to_end(&mut out_multi).unwrap();
        assert_eq!(out_multi.len(), p1.len() + p2.len());
        assert_eq!(&out_multi[..p1.len()], &p1[..]);
        assert_eq!(&out_multi[p1.len()..], &p2[..]);
    }

    #[test]
    fn pipelined_gzip_mapped_input_advising_preserves_decoded_bytes() {
        let mut state = 0x91E1_0DA5_C79E_7B1Du64;
        let mut payload = vec![0u8; 8 * 1024 * 1024];
        for byte in &mut payload {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *byte = (state >> 33) as u8;
        }
        let compressed = zipr_codecs::compress_gzip(&payload, 1).unwrap();
        assert!(compressed.len() >= 2 * 1024 * 1024);

        let file = tempfile::NamedTempFile::new().unwrap();
        fs::write(file.path(), &compressed).unwrap();
        let source = ArchiveSource::open_file(file.path()).unwrap();
        let mut tracked = SourceTrackingReader::new(source.clone(), 0, source.as_bytes(), true);
        let mut copied = io::sink();
        io::copy(&mut tracked, &mut copied).unwrap();
        drop(tracked);

        let mut reader = open_pipelined_stream_reader(FormatId::Gzip, source).unwrap();
        let mut decoded = Vec::new();
        reader.read_to_end(&mut decoded).unwrap();
        assert_eq!(decoded, payload);
    }

    #[test]
    fn zip_ae2_and_ae1_encrypted_roundtrip() {
        let ae2_payload = b"hello aes2\n";
        let ae1_payload = b"hello ae1 payload that exceeds twenty bytes!";
        let mut buf = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut buf);
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated)
                .with_aes_encryption(zip::AesMode::Aes256, "secret");
            zw.start_file("ae2.txt", opts).unwrap();
            zw.write_all(ae2_payload).unwrap();
            zw.start_file("ae1.txt", opts).unwrap();
            zw.write_all(ae1_payload).unwrap();
            zw.finish().unwrap();
        }
        let raw_zip = buf.into_inner();
        let zip = ZipContainer::open(ArchiveSource::from_bytes("aes.zip", raw_zip.clone()))
            .unwrap();
        assert_eq!(zip.entries()[0].crc32, None, "AE-2 must ignore CRC32");
        assert!(
            zip.entries()[1].crc32.is_some_and(|c| c != 0),
            "AE-1 must preserve non-zero CRC32"
        );
        assert_eq!(
            zip.verify_all(Some("secret")).unwrap(),
            (2, (ae2_payload.len() + ae1_payload.len()) as u64)
        );
        assert!(zip.verify_all(Some("wrong")).is_err());

        let out_ok = tempfile::tempdir().unwrap();
        let mut opts_ok = ExtractOptions::new(out_ok.path());
        opts_ok.password = Some("secret".into());
        opts_ok.conflict = zipr_core::ConflictPolicy::Overwrite;
        let summary = zip.extract_to(&opts_ok, None).unwrap();
        assert_eq!(summary.files_extracted, 2);
        assert_eq!(fs::read(out_ok.path().join("ae2.txt")).unwrap(), ae2_payload);
        assert_eq!(fs::read(out_ok.path().join("ae1.txt")).unwrap(), ae1_payload);

        let out_bad = tempfile::tempdir().unwrap();
        let mut opts_bad = ExtractOptions::new(out_bad.path());
        opts_bad.password = Some("wrong".into());
        assert!(zip.extract_to(&opts_bad, None).is_err());

        // Tampering AE-1's central-directory CRC must still be rejected.
        let mut tampered = raw_zip;
        let mut pos = 0usize;
        let mut patched = false;
        while let Some(rel) = tampered[pos..].windows(4).position(|w| w == b"PK\x01\x02") {
            let cd = pos + rel;
            if cd + 46 <= tampered.len() {
                let name_len =
                    u16::from_le_bytes([tampered[cd + 28], tampered[cd + 29]]) as usize;
                let name_start = cd + 46;
                if name_start + name_len <= tampered.len()
                    && &tampered[name_start..name_start + name_len] == b"ae1.txt"
                {
                    tampered[cd + 16] ^= 0xFF;
                    patched = true;
                    break;
                }
            }
            pos = cd + 4;
        }
        assert!(patched);
        let tampered_zip =
            ZipContainer::open(ArchiveSource::from_bytes("ae1_bad.zip", tampered)).unwrap();
        assert!(tampered_zip.verify_all(Some("secret")).is_err());

        // zipR's own streaming writer always emits WinZip AE-2 (even for > 20 byte files).
        let src_dir = tempfile::tempdir().unwrap();
        let src_file = src_dir.path().join("msg.txt");
        let large_ae2 = b"zipr ae2 streaming payload > 20 bytes! ".repeat(4);
        fs::write(&src_file, &large_ae2).unwrap();
        let packed_path = src_dir.path().join("zipr_ae2.zip");
        crate::zip_writer::write_zip_streaming_with_password(
            &packed_path,
            &[crate::zip_writer::ZipPackSource {
                source_path: src_file,
                vfs_path: "msg.txt".into(),
                is_dir: false,
                size: large_ae2.len() as u64,
                modified_unix: None,
                permissions: Some(0o644),
            }],
            6,
            Some("secret"),
        )
        .unwrap();
        let zipr_ae2 = ZipContainer::open(ArchiveSource::open_file(&packed_path).unwrap()).unwrap();
        assert_eq!(zipr_ae2.entries()[0].crc32, None);
        assert_eq!(
            zipr_ae2.verify_all(Some("secret")).unwrap(),
            (1, large_ae2.len() as u64)
        );
        assert!(zipr_ae2.verify_all(Some("wrong")).is_err());
        let out_zipr = tempfile::tempdir().unwrap();
        let mut opts_zipr = ExtractOptions::new(out_zipr.path());
        opts_zipr.password = Some("secret".into());
        opts_zipr.conflict = zipr_core::ConflictPolicy::Overwrite;
        zipr_ae2.extract_to(&opts_zipr, None).unwrap();
        assert_eq!(fs::read(out_zipr.path().join("msg.txt")).unwrap(), large_ae2);
    }

    #[test]
    fn compound_tar_gz_rejects_corrupted_trailer_and_payload_small_and_large() {
        let marker = b"ZIPR_PAYLOAD_MARKER_94";
        for payload_len in [4 * 1024usize, 2 * 1024 * 1024 + 64 * 1024] {
            let mut payload = vec![b'A'; payload_len];
            payload[..marker.len()].copy_from_slice(marker);

            let mut tar_buf = Vec::new();
            {
                let mut tb = tar::Builder::new(&mut tar_buf);
                let mut h = tar::Header::new_gnu();
                h.set_size(payload.len() as u64);
                h.set_mode(0o644);
                h.set_cksum();
                tb.append_data(&mut h, "data.bin", &payload[..]).unwrap();
                tb.finish().unwrap();
            }
            // Stored deflate blocks guarantee the marker byte sits verbatim in the stream,
            // so flipping it preserves valid Deflate/TAR framing and tests gzip CRC32 enforcement.
            let mut gz_enc =
                flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::none());
            gz_enc.write_all(&tar_buf).unwrap();
            let tgz = gz_enc.finish().unwrap();
            if payload_len < 2 * 1024 * 1024 {
                assert!(tgz.len() < 2 * 1024 * 1024);
            } else {
                assert!(tgz.len() >= 2 * 1024 * 1024);
            }

            let valid_src = ArchiveSource::from_bytes("ok.tar.gz", tgz.clone());
            let valid_c = CompoundTarContainer::try_open(FormatId::Gzip, valid_src.clone())
                .unwrap()
                .unwrap();
            assert_eq!(valid_c.verify_all(None).unwrap(), (1, payload.len() as u64));
            let ok_dir = tempfile::tempdir().unwrap();
            let summary = extract_compound_tar_streaming(
                FormatId::Gzip,
                &valid_src,
                &ExtractOptions::new(ok_dir.path()),
                None,
            )
            .unwrap()
            .unwrap();
            assert_eq!(summary.files_extracted, 1);
            assert_eq!(fs::read(ok_dir.path().join("data.bin")).unwrap(), payload);

            // 1. Corrupt gzip trailer CRC32 low byte.
            let mut bad_trailer = tgz.clone();
            let crc_off = bad_trailer.len() - 8;
            bad_trailer[crc_off] ^= 0xFF;
            let bad_tr_src = ArchiveSource::from_bytes("bad_trailer.tar.gz", bad_trailer);
            let bad_tr_c = CompoundTarContainer::try_open(FormatId::Gzip, bad_tr_src.clone())
                .unwrap()
                .unwrap();
            assert!(bad_tr_c.verify_all(None).is_err());
            let bad_tr_dir = tempfile::tempdir().unwrap();
            assert!(
                extract_compound_tar_streaming(
                    FormatId::Gzip,
                    &bad_tr_src,
                    &ExtractOptions::new(bad_tr_dir.path()),
                    None,
                )
                .is_err()
            );
            let bad_tr_dir2 = tempfile::tempdir().unwrap();
            assert!(bad_tr_c.extract_to(&ExtractOptions::new(bad_tr_dir2.path()), None).is_err());

            // 2. Corrupt payload byte inside the stored deflate block.
            let mut bad_payload = tgz;
            let marker_off = bad_payload
                .windows(marker.len())
                .position(|w| w == marker)
                .expect("marker in stored deflate block");
            bad_payload[marker_off] ^= 0xFF;
            let bad_pl_src = ArchiveSource::from_bytes("bad_payload.tar.gz", bad_payload);
            let bad_pl_c = CompoundTarContainer::try_open(FormatId::Gzip, bad_pl_src.clone())
                .unwrap()
                .unwrap();
            assert!(bad_pl_c.verify_all(None).is_err());
            let bad_pl_dir = tempfile::tempdir().unwrap();
            assert!(
                extract_compound_tar_streaming(
                    FormatId::Gzip,
                    &bad_pl_src,
                    &ExtractOptions::new(bad_pl_dir.path()),
                    None,
                )
                .is_err()
            );
        }
    }

    #[test]
    fn parse_pax_block_accepts_linkpath_and_sparse_and_rejects_bad_framing() {
        fn pax_rec(kv: &str) -> String {
            let mut len = kv.len() + 3;
            loop {
                let s = format!("{len} {kv}\n");
                if s.len() == len {
                    return s;
                }
                len = s.len();
            }
        }

        let block = format!(
            "{}{}{}{}{}{}",
            pax_rec("path=dir/file.txt"),
            pax_rec("size=1234"),
            pax_rec("linkpath=a/b/c/symlink_target"),
            pax_rec("GNU.sparse.major=1"),
            pax_rec("GNU.sparse.minor=0"),
            pax_rec("GNU.sparse.realsize=9999"),
        );
        let mut p = None;
        let mut s = None;
        assert_eq!(parse_pax_block(block.as_bytes(), &mut p, &mut s), Some(()));
        assert_eq!(p.as_deref(), Some("dir/file.txt"));
        assert_eq!(s, Some(1234));
        assert_eq!(
            parse_pax_block_inner(block.as_bytes(), &mut None, &mut None),
            Some(true)
        );

        let link_only = pax_rec("linkpath=long/target");
        assert_eq!(
            parse_pax_block_inner(link_only.as_bytes(), &mut None, &mut None),
            Some(false)
        );

        for bad in [
            b"20 path=abc\n".as_slice(),
            b"11 path=abc".as_slice(),
            b"10 noequals\n".as_slice(),
            b"7 =val\n".as_slice(),
            b"09 path=a\n".as_slice(),
            b"+5 a=\n".as_slice(),
            b"4 a\n".as_slice(),
            b"5 \n".as_slice(),
            b"00005 ".as_slice(),
        ] {
            assert_eq!(parse_pax_block(bad, &mut None, &mut None), None, "accepted {bad:?}");
        }
    }

    #[test]
    fn sevenz_empty_entries_respect_bomb_guard_and_skip_policy() {
        let mut sz_buf = Cursor::new(Vec::new());
        {
            let mut writer = sevenz_rust2::ArchiveWriter::new(&mut sz_buf).unwrap();
            for name in ["e1.txt", "e2.txt", "e3.txt"] {
                let entry = sevenz_rust2::ArchiveEntry::new_file(name);
                writer.push_archive_entry(entry, None::<io::Empty>).unwrap();
            }
            writer.finish().unwrap();
        }
        let sz = SevenZContainer::open(
            ArchiveSource::from_bytes("empty.7z", sz_buf.into_inner()),
            None,
        )
        .unwrap();

        let out_limit = tempfile::tempdir().unwrap();
        let mut opts = ExtractOptions::new(out_limit.path());
        opts.conflict = zipr_core::ConflictPolicy::Overwrite;
        opts.bomb_limits = BombLimits {
            max_total_files: Some(1),
            ..Default::default()
        };
        let err = sz.extract_to(&opts, None).unwrap_err();
        assert!(err.to_string().contains("file count"), "{err}");
        assert!(out_limit.path().join("e1.txt").exists());
        assert!(
            !out_limit.path().join("e2.txt").exists(),
            "rejected empty file must be cleaned up"
        );

        let out_skip = tempfile::tempdir().unwrap();
        fs::write(out_skip.path().join("e1.txt"), b"keep1").unwrap();
        fs::write(out_skip.path().join("e2.txt"), b"keep2").unwrap();
        let mut skip_opts = ExtractOptions::new(out_skip.path());
        skip_opts.conflict = zipr_core::ConflictPolicy::Skip;
        skip_opts.bomb_limits = BombLimits {
            max_total_files: Some(1),
            ..Default::default()
        };
        let summary = sz.extract_to(&skip_opts, None).unwrap();
        assert_eq!(summary.files_extracted, 1);
        assert_eq!(summary.skipped, 2);
        assert_eq!(fs::read(out_skip.path().join("e1.txt")).unwrap(), b"keep1");
        assert_eq!(fs::read(out_skip.path().join("e2.txt")).unwrap(), b"keep2");
        assert!(out_skip.path().join("e3.txt").exists());
    }

    #[test]
    fn zip_verify_and_extract_reject_declared_size_mismatch() {
        fn build_patched_deflate_zip(payload: &[u8], patched_size: u32) -> Vec<u8> {
            let mut zip_buf = Cursor::new(Vec::new());
            {
                let mut zw = zip::ZipWriter::new(&mut zip_buf);
                let opts = zip::write::SimpleFileOptions::default()
                    .compression_method(zip::CompressionMethod::Deflated);
                zw.start_file("payload.bin", opts).unwrap();
                zw.write_all(payload).unwrap();
                zw.finish().unwrap();
            }
            let mut raw = zip_buf.into_inner();
            let lfh = raw
                .windows(4)
                .position(|w| w == b"PK\x03\x04")
                .expect("LFH signature");
            let cd = raw
                .windows(4)
                .position(|w| w == b"PK\x01\x02")
                .expect("CD signature");
            raw[lfh + 22..lfh + 26].copy_from_slice(&patched_size.to_le_bytes());
            raw[cd + 24..cd + 28].copy_from_slice(&patched_size.to_le_bytes());
            raw
        }

        let no_ratio = BombLimits {
            max_compression_ratio: None,
            ..Default::default()
        };

        // Small Deflate (<= 2 MiB): declared larger and declared 0.
        let small = b"zipr size check payload ".repeat(10);
        let bad_small = build_patched_deflate_zip(&small, (small.len() + 100) as u32);
        let zip_small =
            ZipContainer::open(ArchiveSource::from_bytes("bad_small.zip", bad_small)).unwrap();
        let err = zip_small.verify_all(None).unwrap_err();
        assert!(err.to_string().contains("size mismatch"), "{err}");
        let out_small = tempfile::tempdir().unwrap();
        let err = zip_small
            .extract_to(&ExtractOptions::new(out_small.path()), None)
            .unwrap_err();
        assert!(err.to_string().contains("size mismatch"), "{err}");

        let bad_zero = build_patched_deflate_zip(&small, 0);
        let zip_zero =
            ZipContainer::open(ArchiveSource::from_bytes("bad_zero.zip", bad_zero)).unwrap();
        assert!(zip_zero.verify_all(None).is_err());
        let out_zero = tempfile::tempdir().unwrap();
        assert!(
            zip_zero
                .extract_to(&ExtractOptions::new(out_zero.path()), None)
                .is_err()
        );

        // Large Deflate (> 2 MiB): declared larger.
        let large = vec![b'Q'; 2 * 1024 * 1024 + 64];
        let bad_large = build_patched_deflate_zip(&large, (large.len() + 100) as u32);
        let zip_large =
            ZipContainer::open(ArchiveSource::from_bytes("bad_large.zip", bad_large)).unwrap();
        let err = zip_large
            .verify_all_with_limits(None, &no_ratio)
            .unwrap_err();
        assert!(err.to_string().contains("size mismatch"), "{err}");
        let out_large = tempfile::tempdir().unwrap();
        let mut opts_large = ExtractOptions::new(out_large.path());
        opts_large.bomb_limits = no_ratio;
        let err = zip_large.extract_to(&opts_large, None).unwrap_err();
        assert!(err.to_string().contains("size mismatch"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn compound_tar_streaming_rejects_symlink_dest_dir() {
        use std::os::unix::fs::symlink;

        let mut tar_buf = Vec::new();
        {
            let mut tb = tar::Builder::new(&mut tar_buf);
            let payload = b"escaped payload";
            let mut h = tar::Header::new_gnu();
            h.set_size(payload.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            tb.append_data(&mut h, "escape.txt", &payload[..]).unwrap();
            tb.finish().unwrap();
        }
        let mut gz_enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz_enc.write_all(&tar_buf).unwrap();
        let tgz = gz_enc.finish().unwrap();
        let src = ArchiveSource::from_bytes("evil.tar.gz", tgz);

        let tmp = tempfile::tempdir().unwrap();
        let outside = tmp.path().join("outside");
        fs::create_dir(&outside).unwrap();

        let dest_link = tmp.path().join("dest_link");
        symlink(&outside, &dest_link).unwrap();
        let err = extract_compound_tar_streaming(
            FormatId::Gzip,
            &src,
            &ExtractOptions::new(&dest_link),
            None,
        )
        .unwrap_err();
        assert!(matches!(err, ZiprError::PathTraversal(_)), "{err}");
        assert!(!outside.join("escape.txt").exists());

        let dest_link_slash = PathBuf::from(format!("{}/", dest_link.display()));
        let err = extract_compound_tar_streaming(
            FormatId::Gzip,
            &src,
            &ExtractOptions::new(&dest_link_slash),
            None,
        )
        .unwrap_err();
        assert!(matches!(err, ZiprError::PathTraversal(_)), "{err}");
        assert!(!outside.join("escape.txt").exists());

        let missing_outside = tmp.path().join("missing_outside");
        let dangling_link = tmp.path().join("dangling_link");
        symlink(&missing_outside, &dangling_link).unwrap();
        let err = extract_compound_tar_streaming(
            FormatId::Gzip,
            &src,
            &ExtractOptions::new(&dangling_link),
            None,
        )
        .unwrap_err();
        assert!(matches!(err, ZiprError::PathTraversal(_)), "{err}");
        assert!(!missing_outside.exists());
    }

    #[test]
    fn sevenz_verify_all_with_limits_enforces_bomb_guard_and_size_checks() {
        let payload = vec![b'Z'; 400_000];
        let mut sz_buf = Cursor::new(Vec::new());
        {
            let mut writer = sevenz_rust2::ArchiveWriter::new(&mut sz_buf).unwrap();
            let mut entry = sevenz_rust2::ArchiveEntry::new_file("bomb.txt");
            entry.size = payload.len() as u64;
            writer
                .push_archive_entry(entry, Some(Cursor::new(payload.clone())))
                .unwrap();
            writer.finish().unwrap();
        }
        let sz = SevenZContainer::open(
            ArchiveSource::from_bytes("bomb.7z", sz_buf.into_inner()),
            None,
        )
        .unwrap();

        let ratio_cap = BombLimits {
            max_compression_ratio: Some(2.0),
            ratio_check_min_bytes: 16 * 1024,
            ..Default::default()
        };
        let err = sz.verify_all_with_limits(None, &ratio_cap).unwrap_err();
        assert!(err.to_string().contains("decompression bomb"), "{err}");

        let byte_cap = BombLimits {
            max_total_bytes: Some(128 * 1024),
            max_compression_ratio: None,
            ..Default::default()
        };
        let err = sz.verify_all_with_limits(None, &byte_cap).unwrap_err();
        assert!(err.to_string().contains("bomb limit"), "{err}");

        let file_cap = BombLimits {
            max_total_files: Some(0),
            max_compression_ratio: None,
            ..Default::default()
        };
        let err = sz.verify_all_with_limits(None, &file_cap).unwrap_err();
        assert!(err.to_string().contains("file count"), "{err}");

        let unlimited = BombLimits {
            max_compression_ratio: None,
            ..Default::default()
        };
        assert_eq!(
            sz.verify_all_with_limits(None, &unlimited).unwrap(),
            (1, payload.len() as u64)
        );
        assert_eq!(sz.verify_all(None).unwrap(), (1, payload.len() as u64));
    }

    #[test]
    fn sevenz_rejects_unblocked_nonzero_and_truncated_entries_without_crc() {
        // 1. Unblocked entry claiming non-zero size (and bogus CRC on 0-byte unblocked entry).
        let mut empty_buf = Cursor::new(Vec::new());
        {
            let mut writer = sevenz_rust2::ArchiveWriter::new(&mut empty_buf).unwrap();
            let entry = sevenz_rust2::ArchiveEntry::new_file("ghost.bin");
            writer.push_archive_entry(entry, None::<io::Empty>).unwrap();
            writer.finish().unwrap();
        }
        let mut sz_ghost = SevenZContainer::open(
            ArchiveSource::from_bytes("ghost.7z", empty_buf.into_inner()),
            None,
        )
        .unwrap();
        sz_ghost.entries[0].size = 42;
        Arc::get_mut(&mut sz_ghost.archive).unwrap().files[0].size = 42;
        assert!(
            sz_ghost
                .verify_all(None)
                .unwrap_err()
                .to_string()
                .contains("no backing data stream")
        );
        let out_ghost = tempfile::tempdir().unwrap();
        let err = sz_ghost
            .extract_to(&ExtractOptions::new(out_ghost.path()), None)
            .unwrap_err();
        assert!(err.to_string().contains("no backing data stream"), "{err}");
        assert!(!out_ghost.path().join("ghost.bin").exists());

        sz_ghost.entries[0].size = 0;
        Arc::get_mut(&mut sz_ghost.archive).unwrap().files[0].size = 0;
        sz_ghost.entries[0].crc32 = Some(0xDEAD_BEEF);
        Arc::get_mut(&mut sz_ghost.archive).unwrap().files[0].has_crc = true;
        Arc::get_mut(&mut sz_ghost.archive).unwrap().files[0].crc = 0xDEAD_BEEF;
        assert!(matches!(
            sz_ghost.verify_all(None),
            Err(ZiprError::ChecksumMismatch { .. })
        ));
        let out_bad_crc = tempfile::tempdir().unwrap();
        assert!(matches!(
            sz_ghost.extract_to(&ExtractOptions::new(out_bad_crc.path()), None),
            Err(ZiprError::ChecksumMismatch { .. })
        ));
        assert!(!out_bad_crc.path().join("ghost.bin").exists());

        // 2. Blocked entry without CRC whose declared size exceeds decoded stream length.
        let payload = b"0123456789abcdef".repeat(8);
        let mut sz_buf = Cursor::new(Vec::new());
        {
            let mut writer = sevenz_rust2::ArchiveWriter::new(&mut sz_buf).unwrap();
            let mut entry = sevenz_rust2::ArchiveEntry::new_file("data.bin");
            entry.size = payload.len() as u64;
            writer
                .push_archive_entry(entry, Some(Cursor::new(payload.clone())))
                .unwrap();
            writer.finish().unwrap();
        }
        let mut sz_trunc = SevenZContainer::open(
            ArchiveSource::from_bytes("trunc.7z", sz_buf.into_inner()),
            None,
        )
        .unwrap();
        let inflated_size = payload.len() as u64 + 64;
        sz_trunc.entries[0].size = inflated_size;
        sz_trunc.entries[0].crc32 = None;
        {
            let arch = Arc::get_mut(&mut sz_trunc.archive).unwrap();
            arch.files[0].size = inflated_size;
            arch.files[0].has_crc = false;
        }
        let err = sz_trunc.verify_all(None).unwrap_err();
        assert!(
            err.to_string().contains("shorter than declared size"),
            "{err}"
        );
        let out_trunc = tempfile::tempdir().unwrap();
        let err = sz_trunc
            .extract_to(&ExtractOptions::new(out_trunc.path()), None)
            .unwrap_err();
        assert!(
            err.to_string().contains("shorter than declared size"),
            "{err}"
        );
        assert!(
            !out_trunc.path().join("data.bin").exists(),
            "truncated 7z entry must be deleted"
        );

        // 3. Blocked entry whose VFS declared size exceeds the decoded stream length.
        Arc::get_mut(&mut sz_trunc.archive).unwrap().files[0].size = payload.len() as u64;
        let out_vfs_mismatch = tempfile::tempdir().unwrap();
        let err = sz_trunc
            .extract_to(&ExtractOptions::new(out_vfs_mismatch.path()), None)
            .unwrap_err();
        assert!(err.to_string().contains("size mismatch"), "{err}");
        assert!(
            !out_vfs_mismatch.path().join("data.bin").exists(),
            "size-mismatched 7z entry must be deleted"
        );

        // 4. Streamless entry inside a block declaring non-zero size (bypasses DeclaredSizeReader).
        sz_trunc.entries[0].size = 42;
        {
            let arch = Arc::get_mut(&mut sz_trunc.archive).unwrap();
            arch.files[0].has_stream = false;
            arch.files[0].size = 42;
        }
        let err = sz_trunc.verify_all(None).unwrap_err();
        assert!(err.to_string().contains("size mismatch"), "{err}");
        let out_streamless = tempfile::tempdir().unwrap();
        let err = sz_trunc
            .extract_to(&ExtractOptions::new(out_streamless.path()), None)
            .unwrap_err();
        assert!(err.to_string().contains("size mismatch"), "{err}");
        assert!(
            !out_streamless.path().join("data.bin").exists(),
            "streamless size-mismatched 7z entry must be deleted"
        );
    }

    #[test]
    fn sevenz_decode_block_entries_enforces_cumulative_cap() {
        let p1 = vec![b'A'; 80];
        let p2 = vec![b'B'; 80];
        let mut sz_buf = Cursor::new(Vec::new());
        {
            let mut writer = sevenz_rust2::ArchiveWriter::new(&mut sz_buf).unwrap();
            let mut e1 = sevenz_rust2::ArchiveEntry::new_file("a.bin");
            e1.size = p1.len() as u64;
            let mut e2 = sevenz_rust2::ArchiveEntry::new_file("b.bin");
            e2.size = p2.len() as u64;
            writer
                .push_archive_entries(
                    vec![e1, e2],
                    vec![
                        sevenz_rust2::SourceReader::new(Cursor::new(p1.clone())),
                        sevenz_rust2::SourceReader::new(Cursor::new(p2.clone())),
                    ],
                )
                .unwrap();
            writer.finish().unwrap();
        }
        let sz = SevenZContainer::open(
            ArchiveSource::from_bytes("solid.7z", sz_buf.into_inner()),
            None,
        )
        .unwrap();

        let ok = sz.decode_block_entries_capped(0, None, p1.len() + p2.len()).unwrap();
        assert_eq!(ok.len(), 2);
        assert_eq!(ok[0], ("a.bin".into(), p1));
        assert_eq!(ok[1], ("b.bin".into(), p2));

        let err_cum = sz.decode_block_entries_capped(0, None, 100).unwrap_err();
        assert!(err_cum.to_string().contains("safety limit"), "{err_cum}");

        let err_single = sz.decode_block_entries_capped(0, None, 50).unwrap_err();
        assert!(err_single.to_string().contains("safety limit"), "{err_single}");
    }

    #[test]
    fn pipelined_stream_reader_rejects_premature_worker_disconnect() {
        let (tx, rx) = flume::bounded::<Result<StreamChunk>>(1);
        drop(tx);
        let mut reader = PipelinedStreamReader {
            rx,
            pool_tx: None,
            cur: Vec::new(),
            pos: 0,
            done: false,
            crc_check: None,
            join: None,
        };
        let mut buf = [0u8; 16];
        let err = reader.read(&mut buf).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }
}
