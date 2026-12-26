use std::collections::HashMap;
use std::fs;
use std::io::{BufWriter, Read, Write};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use lru::LruCache;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use zipr_codecs::{
    ZIPR_V2_ARGON2_M_COST_KIB, ZIPR_V2_ARGON2_P_COST, ZIPR_V2_ARGON2_T_COST, ZiprV2Subkeys,
    ZstdBulkCompressor, ZstdBulkDecompressor, blake3_hash, compress_bytes, compress_lz4_block_into, compress_zstd_into,
    compress_zstd_into_with_dict, decrypt_xchacha20, decrypt_xchacha20_aad, decompress_bytes, decompress_lz4_into,
    decompress_zstd_into_with_dict, derive_key_argon2id, derive_key_argon2id_params,
    derive_zipr_v2_subkeys, encrypt_xchacha20_aad, fill_csprng,
};
use zipr_core::vfs::{create_atomic_temp_file, open_target_for_policy_atomic};
use zipr_core::{
    ArchiveContainer, ArchiveSource, BombGuard, BombLimits, CodecId, DropCacheBufWriter,
    ExtractOptions, ExtractSummary, FormatId, OutputCacheFlusher, ProgressUpdate, Result, VfsEntry,
    ZiprError, advise_file_dontneed, has_duplicate_target_paths, is_tight_memory_budget,
    prepare_extract_targets, restore_dir_mtimes, set_file_mtime_safe, should_drop_source_cache,
};
#[cfg(unix)]
use zipr_core::set_file_permissions_safe;

pub const ZIPR_HEADER_MAGIC: &[u8; 6] = b"ZIPR\x01\x00";
pub const ZIPR_FOOTER_MAGIC: &[u8; 6] = b"RPIZ\x01\x00";
/// `.zipr` v2 header magic: authenticated encryption, keyed integrity MACs, hidden entry count.
pub const ZIPR_HEADER_MAGIC_V2: &[u8; 6] = b"ZIPR\x02\x00";
pub const ZIPR_FOOTER_MAGIC_V2: &[u8; 6] = b"RPIZ\x02\x00";
pub const HEADER_SIZE: usize = 64;
pub const FOOTER_SIZE: usize = 64;

const FLAG_ENCRYPTED: u8 = 0x01;
const FLAG_BINARY_DIR: u8 = 0x02;
const FLAG_ZSTD_DICT: u8 = 0x04;
/// Maximum Zstd dictionary size the writer will store inside a `.zipr` archive.
const MAX_ZSTD_DICT_BYTES: usize = 128 * 1024;
/// Maximum dictionary size accepted when decoding untrusted archives (bounded memory).
const MAX_ZSTD_DICT_DECODE_BYTES: usize = 256 * 1024;
/// Hard ceiling on decompressed `.zipr` central directory (`ZDIR` or legacy JSON) size (64 MiB).
const MAX_ZIPR_DIR_BYTES: usize = 64 * 1024 * 1024;
/// Hard ceiling on any single `.zipr` chunk's uncompressed length (64 MiB).
const MAX_ZIPR_CHUNK_RAW_LEN: usize = 64 * 1024 * 1024;
/// Smallest trained dictionary and smallest sample pool capable of producing one.
const ZSTD_DICT_MIN_BYTES: usize = 16 * 1024;
const ZSTD_DICT_MAX_TRAINED_BYTES: usize = 64 * 1024;
/// Chunks above this raw size always use the plain codec path (no dictionary overhead).
const ZSTD_DICT_MAX_CHUNK_RAW: usize = 64 * 1024;
/// Per-sample cap and bounded training pool caps.
const ZSTD_DICT_SAMPLE_MAX_BYTES: usize = 16 * 1024;
const ZSTD_DICT_POOL_MAX_BYTES: usize = 2 * 1024 * 1024;
const ZSTD_DICT_POOL_TIGHT_BYTES: usize = 1024 * 1024;
const ZSTD_DICT_MAX_SAMPLES: usize = 4096;
/// Net-win gate: dictionary must save at least 4 KiB after paying for itself and 3% of baseline.
const ZSTD_DICT_MIN_NET_SAVE_BYTES: u64 = 4 * 1024;

#[derive(Debug, Clone)]
pub struct ZiprPackOptions {
    pub codec: CodecId,
    pub level: u32,
    pub chunk_size: usize,
    pub deduplicate: bool,
    /// Train and apply a bounded Zstd dictionary for small `.zipr` files (default true).
    pub use_zstd_dict: bool,
    pub password: Option<String>,
    /// Argon2id memory cost in KiB for v2 archives (default 64 MiB, above the OWASP 19 MiB floor).
    pub kdf_m_cost_kib: u32,
    /// Argon2id iteration count for v2 archives.
    pub kdf_t_cost: u32,
    /// Argon2id parallelism for v2 archives.
    pub kdf_p_cost: u32,
}

impl Default for ZiprPackOptions {
    fn default() -> Self {
        Self {
            codec: CodecId::Zstd,
            level: 3,
            chunk_size: 1024 * 1024, // 1 MiB parallel chunks
            deduplicate: true,
            use_zstd_dict: true,
            password: None,
            kdf_m_cost_kib: ZIPR_V2_ARGON2_M_COST_KIB,
            kdf_t_cost: ZIPR_V2_ARGON2_T_COST,
            kdf_p_cost: ZIPR_V2_ARGON2_P_COST,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ZiprChunkDesc {
    blake3: [u8; 32],
    offset: u64,
    packed_len: u32,
    raw_len: u32,
    codec: CodecId,
    encrypted: bool,
    nonce: [u8; 24],
    #[serde(default)]
    uses_dict: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ZiprEntryMeta {
    id: u64,
    path: String,
    is_dir: bool,
    size: u64,
    modified_unix: Option<i64>,
    permissions: Option<u32>,
    file_blake3: [u8; 32],
    chunk_indices: Vec<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ZiprDirectory {
    chunks: Vec<ZiprChunkDesc>,
    entries: Vec<ZiprEntryMeta>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    zstd_dict: Option<Vec<u8>>,
}

pub struct ZiprInputFile {
    pub vfs_path: String,
    pub is_dir: bool,
    pub modified_unix: Option<i64>,
    pub permissions: Option<u32>,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct ZiprPackStats {
    pub files: usize,
    pub unique_chunks: usize,
    pub deduplicated_chunks: usize,
    pub raw_bytes: u64,
    pub packed_bytes: u64,
}

#[inline]
fn codec_to_u8(c: CodecId) -> u8 {
    match c {
        CodecId::Store => 0,
        CodecId::Deflate => 1,
        CodecId::Deflate64 => 2,
        CodecId::Zstd => 3,
        CodecId::Lzma => 4,
        CodecId::Lzma2 => 5,
        CodecId::Bzip2 => 6,
        CodecId::Brotli => 7,
        CodecId::Lz4 => 8,
        _ => 255,
    }
}

#[inline]
fn codec_from_u8(b: u8) -> CodecId {
    match b {
        0 => CodecId::Store,
        1 => CodecId::Deflate,
        2 => CodecId::Deflate64,
        3 => CodecId::Zstd,
        4 => CodecId::Lzma,
        5 => CodecId::Lzma2,
        6 => CodecId::Bzip2,
        7 => CodecId::Brotli,
        8 => CodecId::Lz4,
        _ => CodecId::Unknown,
    }
}

/// Builds a reusable Zstd compressor with a prepared dictionary context when one
/// is supplied. The dictionary is validated during training/open, so fallback to a
/// plain context only happens if an invalid dictionary somehow reaches encoding.
fn make_zstd_compressor(level: u32, dictionary: Option<&[u8]>) -> ZstdBulkCompressor {
    match dictionary {
        Some(dict) => {
            ZstdBulkCompressor::with_dictionary(level, dict).unwrap_or_else(|_| ZstdBulkCompressor::new(level))
        }
        None => ZstdBulkCompressor::new(level),
    }
}

/// Compresses one small-file chunk with Zstd, comparing plain and dictionary-assisted
/// output when eligible. Large chunks (above 64 KiB) always use the plain path so
/// seek latency and CPU overhead stay unchanged for already-compressible big data.
/// Returns `(chosen_codec, uses_dict, Some(compressed))` when compression wins, or
/// `(Store, false, None)` when storing raw bytes is smaller.
fn compress_zstd_chunk_best(
    comp: &mut ZstdBulkCompressor,
    input: &[u8],
    allow_dict: bool,
    plain_scratch: &mut Vec<u8>,
    dict_scratch: &mut Vec<u8>,
) -> Result<(CodecId, bool, Option<Vec<u8>>)> {
    compress_zstd_into(comp, input, plain_scratch)?;
    let mut best_plain = true;
    let mut best_len = plain_scratch.len();
    if allow_dict
        && input.len() <= ZSTD_DICT_MAX_CHUNK_RAW
        && input.len() > 0
        && comp.has_dictionary()
    {
        compress_zstd_into_with_dict(comp, input, dict_scratch, true)?;
        if dict_scratch.len() < best_len {
            best_len = dict_scratch.len();
            best_plain = false;
        }
    }
    if best_len < input.len() {
        let src = if best_plain { plain_scratch } else { dict_scratch };
        Ok((CodecId::Zstd, !best_plain, Some(src.clone())))
    } else {
        Ok((CodecId::Store, false, None))
    }
}

/// Deterministic similarity sort key for small-file dictionary samples:
/// extension, basename, then size so similar content is adjacent during training.
fn sample_sort_key(path: &str, size: u64) -> (String, String, u64, String) {
    let p = Path::new(path);
    let ext = p
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let base = p
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    (ext, base, size, path.to_ascii_lowercase())
}

/// Trains a bounded Zstd dictionary from already-collected sample slices and applies
/// the net-win gate: gross savings must pay for the stored dictionary bytes plus at
/// least 4 KiB, and must be >=3% of baseline compressed bytes.
fn select_zstd_dictionary(samples: &[&[u8]], level: u32) -> Option<Vec<u8>> {
    if samples.len() < 8 {
        return None;
    }
    let sample_bytes: usize = samples.iter().map(|s| s.len()).sum();
    let max_by_ratio = sample_bytes / 10;
    if max_by_ratio < ZSTD_DICT_MIN_BYTES {
        return None;
    }
    let max_dict = max_by_ratio
        .min(ZSTD_DICT_MAX_TRAINED_BYTES)
        .min(MAX_ZSTD_DICT_BYTES);
    let dict = zstd::dict::from_samples(&samples, max_dict).ok()?;
    if dict.is_empty() || dict.len() > MAX_ZSTD_DICT_BYTES {
        return None;
    }

    let mut plain_comp = ZstdBulkCompressor::new(level);
    let mut dict_comp = ZstdBulkCompressor::with_dictionary(level, &dict).ok()?;
    let mut plain_buf = Vec::new();
    let mut dict_buf = Vec::new();
    let mut plain_total = 0u64;
    let mut dict_total = 0u64;
    for &sample in samples {
        if sample.is_empty() {
            continue;
        }
        compress_zstd_into(&mut plain_comp, sample, &mut plain_buf).ok()?;
        compress_zstd_into_with_dict(&mut dict_comp, sample, &mut dict_buf, true).ok()?;
        plain_total = plain_total.saturating_add(plain_buf.len() as u64);
        dict_total = dict_total.saturating_add(dict_buf.len() as u64);
    }
    if plain_total == 0 || dict_total >= plain_total {
        return None;
    }
    let saved = plain_total - dict_total;
    if saved < (dict.len() as u64).saturating_add(ZSTD_DICT_MIN_NET_SAVE_BYTES) {
        return None;
    }
    if saved.saturating_mul(100) < plain_total.saturating_mul(3) {
        return None;
    }
    Some(dict)
}

/// Bounded pre-pass for the in-memory writer: collects sorted, <=16 KiB samples
/// from files that are eligible for dictionary compression (<=64 KiB raw).
fn train_zstd_dict_from_inputs(
    inputs: &[ZiprInputFile],
    level: u32,
    tight: bool,
) -> Option<Vec<u8>> {
    let pool_cap = if tight {
        ZSTD_DICT_POOL_TIGHT_BYTES
    } else {
        ZSTD_DICT_POOL_MAX_BYTES
    };
    let mut cands: Vec<(usize, (String, String, u64, String), usize)> = inputs
        .iter()
        .enumerate()
        .filter(|(_, inp)| {
            !inp.is_dir && !inp.data.is_empty() && inp.data.len() <= ZSTD_DICT_MAX_CHUNK_RAW
        })
        .map(|(i, inp)| {
            let take = inp.data.len().min(ZSTD_DICT_SAMPLE_MAX_BYTES);
            (i, sample_sort_key(&inp.vfs_path, inp.data.len() as u64), take)
        })
        .collect();
    cands.sort_by(|a, b| a.1.cmp(&b.1));
    let mut samples: Vec<&[u8]> = Vec::new();
    let mut pool_bytes = 0usize;
    for (idx, _, take) in cands {
        if samples.len() >= ZSTD_DICT_MAX_SAMPLES || pool_bytes + take > pool_cap {
            break;
        }
        samples.push(&inputs[idx].data[..take]);
        pool_bytes += take;
    }
    select_zstd_dictionary(&samples, level)
}

/// Bounded streaming writer pre-pass: reads up to 16 KiB from each sorted small-file
/// candidate under a hard sample-pool cap before the archive header is written.
fn train_zstd_dict_from_sources(
    sources: &[ZiprPackSource],
    level: u32,
    tight: bool,
) -> Option<Vec<u8>> {
    let pool_cap = if tight {
        ZSTD_DICT_POOL_TIGHT_BYTES
    } else {
        ZSTD_DICT_POOL_MAX_BYTES
    };
    struct SrcCand {
        source_idx: usize,
        key: (String, String, u64, String),
        take_len: usize,
    }
    let mut cands: Vec<SrcCand> = Vec::new();
    for (source_idx, src) in sources.iter().enumerate() {
        if src.is_dir {
            continue;
        }
        let size = src
            .size_hint
            .or_else(|| fs::metadata(&src.source_path).ok().map(|m| m.len()));
        let Some(size) = size else { continue };
        if size == 0 || size > ZSTD_DICT_MAX_CHUNK_RAW as u64 {
            continue;
        }
        cands.push(SrcCand {
            source_idx,
            key: sample_sort_key(&src.vfs_path, size),
            take_len: (size as usize).min(ZSTD_DICT_SAMPLE_MAX_BYTES),
        });
    }
    cands.sort_by(|a, b| a.key.cmp(&b.key));
    let mut owned_samples: Vec<Vec<u8>> = Vec::new();
    let mut pool_bytes = 0usize;
    for cand in cands {
        if owned_samples.len() >= ZSTD_DICT_MAX_SAMPLES || pool_bytes + cand.take_len > pool_cap {
            break;
        }
        let Ok(file) = fs::File::open(&sources[cand.source_idx].source_path) else {
            continue;
        };
        let mut buf = Vec::with_capacity(cand.take_len);
        if file.take(cand.take_len as u64).read_to_end(&mut buf).is_err() || buf.is_empty() {
            continue;
        }
        pool_bytes += buf.len();
        owned_samples.push(buf);
    }
    let sample_refs: Vec<&[u8]> = owned_samples.iter().map(Vec::as_slice).collect();
    select_zstd_dictionary(&sample_refs, level)
}

fn encode_binary_dir(dir: &ZiprDirectory) -> Result<Vec<u8>> {
    let chunk_cnt = u32::try_from(dir.chunks.len())
        .map_err(|_| ZiprError::CorruptHeader("zipR chunk count exceeds u32::MAX".into()))?;
    let entry_cnt = u32::try_from(dir.entries.len())
        .map_err(|_| ZiprError::CorruptHeader("zipR entry count exceeds u32::MAX".into()))?;
    let est = 16 + dir.chunks.len().saturating_mul(72) + dir.entries.len().saturating_mul(96);
    let mut buf = Vec::with_capacity(est);
    buf.extend_from_slice(b"ZDIR");
    buf.extend_from_slice(&chunk_cnt.to_le_bytes());
    buf.extend_from_slice(&entry_cnt.to_le_bytes());

    for c in &dir.chunks {
        buf.extend_from_slice(&c.blake3);
        buf.extend_from_slice(&c.offset.to_le_bytes());
        buf.extend_from_slice(&c.packed_len.to_le_bytes());
        buf.extend_from_slice(&c.raw_len.to_le_bytes());
        buf.push(codec_to_u8(c.codec) | if c.uses_dict { 0x80 } else { 0 });
        buf.push(u8::from(c.encrypted));
        buf.extend_from_slice(&c.nonce);
    }

    if let Some(dict) = dir.zstd_dict.as_deref() {
        if dict.is_empty() || dict.len() > MAX_ZSTD_DICT_BYTES {
            return Err(ZiprError::CorruptHeader(
                "zipR Zstd dictionary length out of bounds".into(),
            ));
        }
        let dict_len = u32::try_from(dict.len())
            .map_err(|_| ZiprError::CorruptHeader("zipR Zstd dictionary too large".into()))?;
        buf.extend_from_slice(&dict_len.to_le_bytes());
        buf.extend_from_slice(dict);
    }

    for e in &dir.entries {
        buf.extend_from_slice(&e.id.to_le_bytes());
        let path_bytes = e.path.as_bytes();
        let path_len = u32::try_from(path_bytes.len())
            .map_err(|_| ZiprError::CorruptHeader("zipR path length exceeds u32::MAX".into()))?;
        buf.extend_from_slice(&path_len.to_le_bytes());
        buf.extend_from_slice(path_bytes);
        buf.push(u8::from(e.is_dir));
        buf.extend_from_slice(&e.size.to_le_bytes());
        match e.modified_unix {
            Some(ts) => {
                buf.push(1);
                buf.extend_from_slice(&ts.to_le_bytes());
            }
            None => buf.push(0),
        }
        match e.permissions {
            Some(mode) => {
                buf.push(1);
                buf.extend_from_slice(&mode.to_le_bytes());
            }
            None => buf.push(0),
        }
        buf.extend_from_slice(&e.file_blake3);
        let cidx_len = u32::try_from(e.chunk_indices.len())
            .map_err(|_| ZiprError::CorruptHeader("zipR entry chunk count exceeds u32::MAX".into()))?;
        buf.extend_from_slice(&cidx_len.to_le_bytes());
        for &idx in &e.chunk_indices {
            buf.extend_from_slice(&idx.to_le_bytes());
        }
    }
    Ok(buf)
}

fn decode_binary_dir(raw: &[u8]) -> Result<ZiprDirectory> {
    decode_binary_dir_with_dict(raw, false)
}

fn decode_binary_dir_with_dict(raw: &[u8], has_dict: bool) -> Result<ZiprDirectory> {
    struct CursorSlice<'a>(&'a [u8]);
    impl<'a> CursorSlice<'a> {
        #[inline]
        fn take(&mut self, n: usize) -> Result<&'a [u8]> {
            if self.0.len() < n {
                return Err(ZiprError::CorruptHeader(
                    "truncated binary zipR central directory".into(),
                ));
            }
            let (head, tail) = self.0.split_at(n);
            self.0 = tail;
            Ok(head)
        }
        #[inline]
        fn u8(&mut self) -> Result<u8> {
            Ok(self.take(1)?[0])
        }
        #[inline]
        fn u32(&mut self) -> Result<u32> {
            Ok(u32::from_le_bytes(self.take(4)?.try_into().expect("4")))
        }
        #[inline]
        fn u64(&mut self) -> Result<u64> {
            Ok(u64::from_le_bytes(self.take(8)?.try_into().expect("8")))
        }
        #[inline]
        fn i64(&mut self) -> Result<i64> {
            Ok(i64::from_le_bytes(self.take(8)?.try_into().expect("8")))
        }
    }

    let mut cur = CursorSlice(raw);
    if cur.take(4)? != b"ZDIR" {
        return Err(ZiprError::CorruptHeader("bad ZDIR magic".into()));
    }
    let chunk_count = cur.u32()? as usize;
    let entry_count = cur.u32()? as usize;
    // Minimum encoded byte size per record prevents untrusted header OOM allocations:
    // chunk: 32 (blake3) + 8 (offset) + 4 + 4 + 1 + 1 + 24 (nonce) = 74 bytes
    // entry: 8 + 4 + 1 + 8 + 1 + 1 + 32 + 4 = 59 bytes
    if chunk_count > cur.0.len() / 74 || entry_count > cur.0.len() / 59 {
        return Err(ZiprError::CorruptHeader(
            "zipR directory counts exceed buffer size".into(),
        ));
    }

    let mut chunks = Vec::with_capacity(chunk_count);
    for _ in 0..chunk_count {
        let mut blake3 = [0u8; 32];
        blake3.copy_from_slice(cur.take(32)?);
        let offset = cur.u64()?;
        let packed_len = cur.u32()?;
        let raw_len = cur.u32()?;
        let raw_codec = cur.u8()?;
        let uses_dict = raw_codec & 0x80 != 0;
        let codec = codec_from_u8(raw_codec & 0x7f);
        let encrypted = cur.u8()? != 0;
        let mut nonce = [0u8; 24];
        nonce.copy_from_slice(cur.take(24)?);
        chunks.push(ZiprChunkDesc {
            blake3,
            offset,
            packed_len,
            raw_len,
            codec,
            encrypted,
            nonce,
            uses_dict,
        });
    }

    let zstd_dict = if has_dict {
        let dict_len = cur.u32()? as usize;
        if dict_len == 0 || dict_len > MAX_ZSTD_DICT_DECODE_BYTES {
            return Err(ZiprError::CorruptHeader(
                "zipR Zstd dictionary length out of bounds".into(),
            ));
        }
        if dict_len > cur.0.len() {
            return Err(ZiprError::CorruptHeader(
                "truncated zipR Zstd dictionary".into(),
            ));
        }
        Some(cur.take(dict_len)?.to_vec())
    } else {
        None
    };

    let mut entries = Vec::with_capacity(entry_count);
    for _ in 0..entry_count {
        let id = cur.u64()?;
        let path_len = cur.u32()? as usize;
        let path_bytes = cur.take(path_len)?;
        let path = String::from_utf8_lossy(path_bytes).into_owned();
        let is_dir = cur.u8()? != 0;
        let size = cur.u64()?;
        let modified_unix = if cur.u8()? != 0 { Some(cur.i64()?) } else { None };
        let permissions = if cur.u8()? != 0 { Some(cur.u32()?) } else { None };
        let mut file_blake3 = [0u8; 32];
        file_blake3.copy_from_slice(cur.take(32)?);
        let cidx_len = cur.u32()? as usize;
        if cidx_len > cur.0.len() / 4 {
            return Err(ZiprError::CorruptHeader(
                "zipR entry chunk_indices exceed buffer size".into(),
            ));
        }
        let mut chunk_indices = Vec::with_capacity(cidx_len);
        for _ in 0..cidx_len {
            let cidx = cur.u32()?;
            if (cidx as usize) >= chunks.len() {
                return Err(ZiprError::CorruptHeader(
                    "zipR entry references out-of-bounds chunk index".into(),
                ));
            }
            chunk_indices.push(cidx);
        }
        entries.push(ZiprEntryMeta {
            id,
            path,
            is_dir,
            size,
            modified_unix,
            permissions,
            file_blake3,
            chunk_indices,
        });
    }

    if !cur.0.is_empty() {
        return Err(ZiprError::CorruptHeader(
            "unexpected trailing bytes in zipR binary directory".into(),
        ));
    }

    Ok(ZiprDirectory {
        chunks,
        entries,
        zstd_dict,
    })
}

#[inline]
fn bomb_chunk_limit(limits: &BombLimits) -> usize {
    limits.max_total_bytes.map_or(MAX_ZIPR_CHUNK_RAW_LEN, |m| {
        MAX_ZIPR_CHUNK_RAW_LEN.min(usize::try_from(m).unwrap_or(usize::MAX))
    })
}

/// Enforces `max_compression_ratio` immediately (even below `ratio_check_min_bytes`)
/// whenever a chunk's declared uncompressed size exceeds its entry's declared size.
/// Legitimate `.zipr` archives always satisfy `desc.raw_len <= entry_size`.
#[inline]
fn check_oversized_chunk_ratio(
    limits: &BombLimits,
    chunk_idx: u32,
    desc: &ZiprChunkDesc,
    entry_size: u64,
) -> Result<()> {
    let Some(max_ratio) = limits.max_compression_ratio else {
        return Ok(());
    };
    if (desc.raw_len as u64) <= entry_size {
        return Ok(());
    }
    let ratio = (desc.raw_len as f64) / (desc.packed_len.max(1) as f64);
    if ratio > max_ratio {
        return Err(ZiprError::CorruptHeader(format!(
            "decompression bomb detected on 'chunk#{chunk_idx}': expansion ratio {ratio:.1}x exceeds limit {max_ratio:.1}x ({} bytes from {} compressed bytes; pass --max-ratio 0 to disable for trusted archives)",
            desc.raw_len, desc.packed_len
        )));
    }
    Ok(())
}

/// Bounded streaming Zstd decompression for `.zipr` central directories (`ZDIR` / legacy JSON).
/// Rejects frames whose declared or actual uncompressed size exceeds [`MAX_ZIPR_DIR_BYTES`].
fn decompress_dir_zstd(input: &[u8]) -> Result<Vec<u8>> {
    if let Some(declared) = zstd::zstd_safe::get_frame_content_size(input)
        .ok()
        .flatten()
        && declared > MAX_ZIPR_DIR_BYTES as u64
    {
        return Err(ZiprError::CorruptHeader(format!(
            "zipR central directory declared size ({declared} bytes) exceeds safety limit ({MAX_ZIPR_DIR_BYTES} bytes)"
        )));
    }
    let mut dec = zstd::stream::read::Decoder::new(input).map_err(|e| ZiprError::Codec {
        codec: "Zstd".into(),
        message: e.to_string(),
    })?;
    let init_cap = input.len().saturating_mul(4).clamp(4096, 1024 * 1024);
    let mut out = Vec::with_capacity(init_cap);
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = match dec.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(ZiprError::Codec {
                    codec: "Zstd".into(),
                    message: e.to_string(),
                });
            }
        };
        if out.len().saturating_add(n) > MAX_ZIPR_DIR_BYTES {
            out.clear();
            return Err(ZiprError::CorruptHeader(format!(
                "zipR central directory exceeds safety limit ({MAX_ZIPR_DIR_BYTES} bytes)"
            )));
        }
        let needed = out.len() + n;
        if needed > out.capacity() {
            let extra_min = needed - out.capacity();
            let room = MAX_ZIPR_DIR_BYTES.saturating_sub(out.capacity());
            let extra = out
                .capacity()
                .max(64 * 1024)
                .max(extra_min)
                .min(room.max(extra_min));
            out.reserve_exact(extra);
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

fn validate_directory(dir: &ZiprDirectory, data_end: u64) -> Result<()> {
    if let Some(dict) = dir.zstd_dict.as_deref() {
        if dict.is_empty() || dict.len() > MAX_ZSTD_DICT_DECODE_BYTES {
            return Err(ZiprError::CorruptHeader(
                "zipR Zstd dictionary length out of bounds".into(),
            ));
        }
        ZstdBulkDecompressor::with_dictionary(dict).map_err(|_| {
            ZiprError::CorruptHeader("zipR archive contains a malformed Zstd dictionary".into())
        })?;
    }
    for (idx, c) in dir.chunks.iter().enumerate() {
        if c.codec == CodecId::Unknown {
            return Err(ZiprError::CorruptHeader(format!(
                "zipR chunk #{idx} uses unknown codec"
            )));
        }
        if (c.raw_len as usize) > MAX_ZIPR_CHUNK_RAW_LEN {
            return Err(ZiprError::CorruptHeader(format!(
                "zipR chunk #{idx} raw_len {} exceeds maximum allowed chunk size ({MAX_ZIPR_CHUNK_RAW_LEN} bytes)",
                c.raw_len
            )));
        }
        if c.codec == CodecId::Store
            && ((!c.encrypted && c.packed_len != c.raw_len)
                || (c.encrypted && u64::from(c.packed_len) != u64::from(c.raw_len) + 16))
        {
            return Err(ZiprError::CorruptHeader(format!(
                "zipR Store chunk #{idx} packed_len {} does not match raw_len {}",
                c.packed_len, c.raw_len
            )));
        }
        if c.uses_dict && (c.codec != CodecId::Zstd || dir.zstd_dict.is_none()) {
            return Err(ZiprError::CorruptHeader(format!(
                "zipR chunk #{idx} references a missing Zstd dictionary"
            )));
        }
        if c.offset < HEADER_SIZE as u64 {
            return Err(ZiprError::CorruptHeader(format!(
                "zipR chunk #{idx} offset overlaps header"
            )));
        }
        if c.offset
            .checked_add(c.packed_len as u64)
            .is_none_or(|end| end > data_end)
        {
            return Err(ZiprError::CorruptHeader(format!(
                "zipR chunk #{idx} extends past data region"
            )));
        }
    }
    for (idx, e) in dir.entries.iter().enumerate() {
        if e.id != idx as u64 {
            return Err(ZiprError::CorruptHeader(format!(
                "zipR entry id {} does not match sequential index {idx}",
                e.id
            )));
        }
        for &cidx in &e.chunk_indices {
            if (cidx as usize) >= dir.chunks.len() {
                return Err(ZiprError::CorruptHeader(format!(
                    "zipR entry #{idx} references out-of-bounds chunk {cidx}"
                )));
            }
        }
    }
    Ok(())
}

/// Per-archive `.zipr` v2 encryption context: CSPRNG salt, directory nonce and domain-separated
/// subkeys derived from the Argon2id master key.
struct ZiprV2Crypto {
    salt: [u8; 16],
    dir_nonce: [u8; 24],
    subkeys: ZiprV2Subkeys,
}

impl ZiprV2Crypto {
    /// Plans encryption for an archive. Returns `Ok(None)` for unencrypted (v1) containers.
    fn plan(opts: &ZiprPackOptions) -> Result<Option<Self>> {
        let Some(pw) = opts.password.as_deref() else {
            return Ok(None);
        };
        let mut salt = [0u8; 16];
        fill_csprng(&mut salt)?;
        let mut dir_nonce = [0u8; 24];
        fill_csprng(&mut dir_nonce)?;
        let master_key = derive_key_argon2id_params(
            pw,
            &salt,
            opts.kdf_m_cost_kib,
            opts.kdf_t_cost,
            opts.kdf_p_cost,
        )?;
        Ok(Some(Self {
            salt,
            dir_nonce,
            subkeys: derive_zipr_v2_subkeys(&master_key),
        }))
    }
}

/// Integrity-digest strategy: plain BLAKE3 for v1, keyed BLAKE3 for v2 so encrypted archives never
/// store plaintext content hashes (which would allow offline confirmation of known files).
#[derive(Clone, Copy)]
enum ZiprDigest<'a> {
    Plain,
    Keyed(&'a [u8; 32]),
}

impl ZiprDigest<'_> {
    #[inline]
    fn hash(self, data: &[u8]) -> [u8; 32] {
        match self {
            Self::Plain => blake3_hash(data),
            Self::Keyed(key) => *blake3::keyed_hash(key, data).as_bytes(),
        }
    }

    #[inline]
    fn hasher(self) -> blake3::Hasher {
        match self {
            Self::Plain => blake3::Hasher::new(),
            Self::Keyed(key) => blake3::Hasher::new_keyed(key),
        }
    }
}

/// Associated data binding a v2 chunk ciphertext to its archive salt, index, raw length, codec and
/// encryption flag, so chunks cannot be swapped, reordered or re-framed across archives.
fn build_v2_chunk_aad(
    salt: &[u8; 16],
    chunk_idx: u32,
    raw_len: u32,
    codec: CodecId,
    encrypted: bool,
) -> [u8; 26] {
    let mut aad = [0u8; 26];
    aad[0..16].copy_from_slice(salt);
    aad[16..20].copy_from_slice(&chunk_idx.to_le_bytes());
    aad[20..24].copy_from_slice(&raw_len.to_le_bytes());
    aad[24] = codec_to_u8(codec);
    aad[25] = u8::from(encrypted);
    aad
}

/// Builds the 64-byte fixed header. The v2 header also carries the Argon2id parameters and the
/// directory nonce, and is itself the AAD of the encrypted directory.
fn build_zipr_header(
    crypto: Option<&ZiprV2Crypto>,
    opts: &ZiprPackOptions,
    has_zstd_dict: bool,
) -> [u8; HEADER_SIZE] {
    let mut header = [0u8; HEADER_SIZE];
    match crypto {
        Some(c) => {
            header[0..6].copy_from_slice(ZIPR_HEADER_MAGIC_V2);
            header[6] = FLAG_BINARY_DIR | FLAG_ENCRYPTED;
            header[8..24].copy_from_slice(&c.salt);
            header[24..28].copy_from_slice(&opts.kdf_m_cost_kib.to_le_bytes());
            header[28..32].copy_from_slice(&opts.kdf_t_cost.to_le_bytes());
            header[32..36].copy_from_slice(&opts.kdf_p_cost.to_le_bytes());
            header[36..60].copy_from_slice(&c.dir_nonce);
        }
        None => {
            header[0..6].copy_from_slice(ZIPR_HEADER_MAGIC);
            header[6] = FLAG_BINARY_DIR;
        }
    }
    if has_zstd_dict {
        header[6] |= FLAG_ZSTD_DICT;
    }
    header
}

/// Write a `.zipr` container in parallel with chunk deduplication, BLAKE3 Merkle chunk hashes,
/// O(1) tail-indexed compact directory, and optional Argon2id + XChaCha20-Poly1305 encryption.
pub fn write_zipr_archive(
    dest: &Path,
    inputs: &[ZiprInputFile],
    opts: &ZiprPackOptions,
) -> Result<ZiprPackStats> {
    let (bytes, stats) = encode_zipr_bytes_with_stats(inputs, opts)?;
    let (file, dest_guard, _) = create_atomic_temp_file(dest, None)?;
    let mut writer = BufWriter::with_capacity(1024 * 1024, file);
    writer.write_all(&bytes)?;
    let file = writer.into_inner().map_err(|e| e.into_error())?;
    dest_guard.commit(file, true)?;
    Ok(stats)
}

pub fn encode_zipr_bytes(inputs: &[ZiprInputFile], opts: &ZiprPackOptions) -> Result<Vec<u8>> {
    let (bytes, _) = encode_zipr_bytes_with_stats(inputs, opts)?;
    Ok(bytes)
}

pub fn encode_zipr_bytes_with_stats(
    inputs: &[ZiprInputFile],
    opts: &ZiprPackOptions,
) -> Result<(Vec<u8>, ZiprPackStats)> {
    let chunk_size = opts.chunk_size.clamp(4096, MAX_ZIPR_CHUNK_RAW_LEN);
    let crypto = ZiprV2Crypto::plan(opts)?;
    let digest = match crypto.as_ref() {
        Some(c) => ZiprDigest::Keyed(&c.subkeys.dedup_key),
        None => ZiprDigest::Plain,
    };
    let zstd_dict = if opts.codec == CodecId::Zstd && opts.use_zstd_dict {
        train_zstd_dict_from_inputs(inputs, opts.level, is_tight_memory_budget())
    } else {
        None
    };

    // Parallel BLAKE3 hashing of all files & chunks across Rayon threads;
    // single-chunk files avoid redundant double-hashing.
    struct FilePrehash<'a> {
        file_hash: [u8; 32],
        chunks: Vec<(&'a [u8], [u8; 32])>,
    }

    let prehashed: Vec<FilePrehash<'_>> = inputs
        .par_iter()
        .map(|inp| {
            if inp.is_dir || inp.data.is_empty() {
                FilePrehash {
                    file_hash: digest.hash(&[]),
                    chunks: Vec::new(),
                }
            } else if inp.data.len() <= chunk_size {
                let h = digest.hash(&inp.data);
                FilePrehash {
                    file_hash: h,
                    chunks: vec![(&inp.data[..], h)],
                }
            } else {
                let file_hash = digest.hash(&inp.data);
                let chunks = inp
                    .data
                    .chunks(chunk_size)
                    .map(|slice| (slice, digest.hash(slice)))
                    .collect();
                FilePrehash { file_hash, chunks }
            }
        })
        .collect();

    // Deduplicate raw chunks by BLAKE3 digest in linear time before compression.
    let mut dedup_map: HashMap<[u8; 32], usize> = HashMap::with_capacity(prehashed.len());
    let mut unique_slices: Vec<(&[u8], [u8; 32])> = Vec::with_capacity(prehashed.len());
    let mut file_chunk_refs: Vec<Vec<u32>> = vec![Vec::new(); inputs.len()];
    let mut total_chunks = 0usize;

    for (file_idx, item) in prehashed.iter().enumerate() {
        let mut refs = Vec::with_capacity(item.chunks.len());
        for &(slice, hash) in &item.chunks {
            total_chunks += 1;
            let uid = if opts.deduplicate {
                if let Some(&existing) = dedup_map.get(&hash) {
                    existing
                } else {
                    let idx = unique_slices.len();
                    dedup_map.insert(hash, idx);
                    unique_slices.push((slice, hash));
                    idx
                }
            } else {
                let idx = unique_slices.len();
                unique_slices.push((slice, hash));
                idx
            };
            refs.push(uid as u32);
        }
        file_chunk_refs[file_idx] = refs;
    }

    // Compress & optionally encrypt all unique chunks in parallel using Rayon with thread-local ZSTD_CCtx reuse.
    let packed_chunks: Vec<(ZiprChunkDesc, Vec<u8>)> = unique_slices
        .par_iter()
        .enumerate()
        .map_init(
            || {
                (
                    make_zstd_compressor(opts.level, zstd_dict.as_deref()),
                    Vec::<u8>::with_capacity(opts.chunk_size.min(256 * 1024)),
                    Vec::<u8>::with_capacity(opts.chunk_size.min(64 * 1024)),
                )
            },
            |(zstd_comp, comp_scratch, dict_scratch), (idx, (slice, hash))| -> Result<(ZiprChunkDesc, Vec<u8>)> {
                let (chosen_codec, uses_dict, payload) = if opts.codec == CodecId::Zstd {
                    let (codec, uses_dict, maybe) = compress_zstd_chunk_best(
                        zstd_comp,
                        slice,
                        zstd_dict.is_some(),
                        comp_scratch,
                        dict_scratch,
                    )?;
                    (codec, uses_dict, maybe.unwrap_or_else(|| slice.to_vec()))
                } else if opts.codec == CodecId::Lz4 {
                    compress_lz4_block_into(slice, comp_scratch)?;
                    if comp_scratch.len() < slice.len() {
                        (CodecId::Lz4, false, comp_scratch.clone())
                    } else {
                        (CodecId::Store, false, slice.to_vec())
                    }
                } else {
                    let compressed = compress_bytes(opts.codec, slice, opts.level)?;
                    if compressed.len() < slice.len() {
                        (opts.codec, false, compressed)
                    } else {
                        (CodecId::Store, false, slice.to_vec())
                    }
                };

                let raw_len = u32::try_from(slice.len())
                    .map_err(|_| ZiprError::CorruptHeader("zipR chunk raw_len overflow".into()))?;
                let chunk_idx = u32::try_from(idx)
                    .map_err(|_| ZiprError::CorruptHeader("zipR chunk count exceeds u32::MAX".into()))?;

                let mut nonce = [0u8; 24];
                let (final_bytes, encrypted) = if let Some(c) = crypto.as_ref() {
                    fill_csprng(&mut nonce)?;
                    let aad = build_v2_chunk_aad(&c.salt, chunk_idx, raw_len, chosen_codec, true);
                    (
                        encrypt_xchacha20_aad(&c.subkeys.chunk_key, &nonce, &payload, &aad)?,
                        true,
                    )
                } else {
                    (payload, false)
                };

                let packed_len = u32::try_from(final_bytes.len())
                    .map_err(|_| ZiprError::CorruptHeader("zipR chunk packed_len overflow".into()))?;
                Ok((
                    ZiprChunkDesc {
                        blake3: *hash,
                        offset: 0,
                        packed_len,
                        raw_len,
                        codec: chosen_codec,
                        encrypted,
                        nonce,
                        uses_dict,
                    },
                    final_bytes,
                ))
            },
        )
        .collect::<Result<Vec<_>>>()?;

    let unique_chunks_count = packed_chunks.len();
    let total_payload_len: usize = packed_chunks.iter().map(|(_, b)| b.len()).sum();
    let mut out = Vec::with_capacity(HEADER_SIZE + total_payload_len + 8192);

    // 64-byte fixed header (the v2 header doubles as the directory AEAD AAD)
    let header = build_zipr_header(crypto.as_ref(), opts, zstd_dict.is_some());
    out.extend_from_slice(&header);

    let mut chunk_descs = Vec::with_capacity(packed_chunks.len());
    for (mut desc, payload) in packed_chunks {
        desc.offset = out.len() as u64;
        out.extend_from_slice(&payload);
        chunk_descs.push(desc);
    }

    let mut file_count = 0usize;
    let mut raw_bytes = 0u64;
    let entries: Vec<ZiprEntryMeta> = inputs
        .iter()
        .enumerate()
        .map(|(idx, inp)| {
            let sz = if inp.is_dir { 0 } else { inp.data.len() as u64 };
            if !inp.is_dir {
                file_count += 1;
                raw_bytes += sz;
            }
            ZiprEntryMeta {
                id: idx as u64,
                path: zipr_core::normalize_vfs_path(&inp.vfs_path),
                is_dir: inp.is_dir,
                size: sz,
                modified_unix: inp.modified_unix,
                permissions: inp.permissions,
                file_blake3: prehashed[idx].file_hash,
                chunk_indices: std::mem::take(&mut file_chunk_refs[idx]),
            }
        })
        .collect();

    let dir = ZiprDirectory {
        chunks: chunk_descs,
        entries,
        zstd_dict,
    };
    let dir_bin = encode_binary_dir(&dir)?;
    let zdir_level = if dir_bin.len() <= 2 * 1024 * 1024 { 9 } else { 3 };
    let packed_dir = compress_bytes(CodecId::Zstd, &dir_bin, zdir_level)?;

    // v2 encrypts the directory and hides the entry count from the plaintext footer.
    let (dir_bytes, footer_magic, footer_entry_count) = match crypto.as_ref() {
        Some(c) => (
            encrypt_xchacha20_aad(&c.subkeys.dir_key, &c.dir_nonce, &packed_dir, &header)?,
            ZIPR_FOOTER_MAGIC_V2,
            0u64,
        ),
        None => (packed_dir, ZIPR_FOOTER_MAGIC, dir.entries.len() as u64),
    };
    let dir_blake3 = blake3_hash(&dir_bytes);

    let dir_offset = out.len() as u64;
    let dir_len = dir_bytes.len() as u64;
    out.extend_from_slice(&dir_bytes);

    // 64-byte fixed footer at tail for O(1) seekless tail mount
    let mut footer = [0u8; FOOTER_SIZE];
    footer[0..6].copy_from_slice(footer_magic);
    footer[8..16].copy_from_slice(&dir_offset.to_le_bytes());
    footer[16..24].copy_from_slice(&dir_len.to_le_bytes());
    footer[24..32].copy_from_slice(&footer_entry_count.to_le_bytes());
    footer[32..64].copy_from_slice(&dir_blake3);
    out.extend_from_slice(&footer);

    let stats = ZiprPackStats {
        files: file_count,
        unique_chunks: unique_chunks_count,
        deduplicated_chunks: total_chunks.saturating_sub(unique_chunks_count),
        raw_bytes,
        packed_bytes: out.len() as u64,
    };
    Ok((out, stats))
}

/// On-disk source entry for streaming `.zipr` archive creation.
pub struct ZiprPackSource {
    pub source_path: PathBuf,
    pub vfs_path: String,
    pub is_dir: bool,
    pub modified_unix: Option<i64>,
    pub permissions: Option<u32>,
    pub size_hint: Option<u64>,
}

struct PendingChunk {
    start: usize,
    len: usize,
    entry_idx: usize,
}

#[allow(clippy::too_many_arguments)]
fn flush_chunk_batch(
    writer: &mut DropCacheBufWriter,
    pos: &mut u64,
    batch_bytes: &[u8],
    pending: &mut Vec<PendingChunk>,
    chunk_map: &mut HashMap<[u8; 32], u32>,
    chunk_descs: &mut Vec<ZiprChunkDesc>,
    entries: &mut [ZiprEntryMeta],
    opts: &ZiprPackOptions,
    crypto: Option<&ZiprV2Crypto>,
    digest: ZiprDigest<'_>,
) -> Result<()> {
    if pending.is_empty() {
        return Ok(());
    }

    let results: Vec<Result<([u8; 32], Option<Vec<u8>>, CodecId)>> = pending
        .par_iter()
        .map_init(
            || {
                (
                    ZstdBulkCompressor::new(opts.level),
                    Vec::<u8>::with_capacity(opts.chunk_size.min(256 * 1024)),
                )
            },
            |(zstd_comp, comp_scratch), p| -> Result<([u8; 32], Option<Vec<u8>>, CodecId)> {
                let slice = &batch_bytes[p.start..p.start + p.len];
                let hash = digest.hash(slice);
                let (chosen_codec, payload) = if opts.codec == CodecId::Store {
                    (CodecId::Store, None)
                } else if opts.codec == CodecId::Zstd {
                    compress_zstd_into(zstd_comp, slice, comp_scratch)?;
                    if comp_scratch.len() < slice.len() {
                        (CodecId::Zstd, Some(comp_scratch.clone()))
                    } else {
                        (CodecId::Store, None)
                    }
                } else if opts.codec == CodecId::Lz4 {
                    compress_lz4_block_into(slice, comp_scratch)?;
                    if comp_scratch.len() < slice.len() {
                        (CodecId::Lz4, Some(comp_scratch.clone()))
                    } else {
                        (CodecId::Store, None)
                    }
                } else {
                    let compressed = compress_bytes(opts.codec, slice, opts.level)?;
                    if compressed.len() < slice.len() {
                        (opts.codec, Some(compressed))
                    } else {
                        (CodecId::Store, None)
                    }
                };
                Ok((hash, payload, chosen_codec))
            },
        )
        .collect();

    for (p, result) in pending.iter().zip(results) {
        let (hash, payload, chosen_codec) = result?;
        let existing = if opts.deduplicate {
            chunk_map.get(&hash).copied()
        } else {
            None
        };
        let uid = if let Some(existing) = existing {
            existing
        } else {
            let idx = u32::try_from(chunk_descs.len())
                .map_err(|_| ZiprError::CorruptHeader("zipR chunk count exceeds u32::MAX".into()))?;
            let raw_len = u32::try_from(p.len)
                .map_err(|_| ZiprError::CorruptHeader("zipR chunk raw_len overflow".into()))?;
            let raw_slice = payload
                .as_deref()
                .unwrap_or(&batch_bytes[p.start..p.start + p.len]);
            let mut nonce = [0u8; 24];
            let (enc_buf, encrypted): (Option<Vec<u8>>, bool) = if let Some(c) = crypto {
                fill_csprng(&mut nonce)?;
                let aad = build_v2_chunk_aad(&c.salt, idx, raw_len, chosen_codec, true);
                (
                    Some(encrypt_xchacha20_aad(&c.subkeys.chunk_key, &nonce, raw_slice, &aad)?),
                    true,
                )
            } else {
                (None, false)
            };
            let final_slice = enc_buf.as_deref().unwrap_or(raw_slice);
            let packed_len = u32::try_from(final_slice.len())
                .map_err(|_| ZiprError::CorruptHeader("zipR chunk packed_len overflow".into()))?;
            let desc = ZiprChunkDesc {
                blake3: hash,
                offset: *pos,
                packed_len,
                raw_len,
                codec: chosen_codec,
                encrypted,
                nonce,
                uses_dict: false,
            };
            writer.write_all(final_slice)?;
            *pos += final_slice.len() as u64;
            chunk_descs.push(desc);
            if opts.deduplicate {
                chunk_map.insert(hash, idx);
            }
            idx
        };
        entries[p.entry_idx].chunk_indices.push(uid);
    }

    pending.clear();
    Ok(())
}

/// Write a `.zipr` container from on-disk sources with bounded memory use.
///
/// Files are read and compressed in bounded batches instead of materializing every input
/// and the whole output archive in memory, so multi-gigabyte folders can be packed on
/// low-memory machines.
pub fn write_zipr_archive_streaming(
    dest: &Path,
    sources: &[ZiprPackSource],
    opts: &ZiprPackOptions,
) -> Result<ZiprPackStats> {
    let tight_mem = is_tight_memory_budget();
    let batch_target_bytes: usize = if tight_mem {
        4 * 1024 * 1024
    } else {
        32 * 1024 * 1024
    };
    let chunk_size = opts.chunk_size.clamp(4096, MAX_ZIPR_CHUNK_RAW_LEN);
    let crypto = ZiprV2Crypto::plan(opts)?;
    let digest = match crypto.as_ref() {
        Some(c) => ZiprDigest::Keyed(&c.subkeys.dedup_key),
        None => ZiprDigest::Plain,
    };
    let zstd_dict = if opts.codec == CodecId::Zstd && opts.use_zstd_dict {
        train_zstd_dict_from_sources(sources, opts.level, tight_mem)
    } else {
        None
    };

    // Stage into a sibling temp file and atomically rename only after complete success.
    // `dest_guard` is declared before `writer` so errors close the handle before unlinking.
    let (file, dest_guard, _) = create_atomic_temp_file(dest, None)?;
    let mut writer = DropCacheBufWriter::new(BufWriter::with_capacity(
        if tight_mem { 256 * 1024 } else { 1024 * 1024 },
        file,
    ));

    let header = build_zipr_header(crypto.as_ref(), opts, zstd_dict.is_some());
    writer.write_all(&header)?;
    let mut pos: u64 = HEADER_SIZE as u64;

    let mut chunk_map: HashMap<[u8; 32], u32> = HashMap::new();
    let mut chunk_descs: Vec<ZiprChunkDesc> = Vec::new();
    let mut entries: Vec<ZiprEntryMeta> = Vec::with_capacity(sources.len());
    let mut batch_bytes: Vec<u8> = vec![0u8; batch_target_bytes + chunk_size];
    let mut batch_filled: usize = 0;
    let mut pending: Vec<PendingChunk> = Vec::new();

    let mut total_chunks = 0usize;
    let mut raw_bytes = 0u64;
    let mut file_count = 0usize;

    struct SmallPackItem {
        entry_idx: usize,
        source_idx: usize,
        file_len: usize,
    }
    let mut small_batch: Vec<SmallPackItem> = Vec::new();
    let mut small_batch_bytes: usize = 0;
    let empty_hash = digest.hash(&[]);

    #[allow(clippy::too_many_arguments)]
    fn flush_small_file_batch(
        writer: &mut DropCacheBufWriter,
        pos: &mut u64,
        small_batch: &mut Vec<SmallPackItem>,
        sources: &[ZiprPackSource],
        chunk_map: &mut HashMap<[u8; 32], u32>,
        chunk_descs: &mut Vec<ZiprChunkDesc>,
        entries: &mut [ZiprEntryMeta],
        opts: &ZiprPackOptions,
        crypto: Option<&ZiprV2Crypto>,
        digest: ZiprDigest<'_>,
        chunk_size: usize,
        empty_hash: [u8; 32],
        zstd_dict: Option<&[u8]>,
    ) -> Result<(u64, usize)> {
        if small_batch.is_empty() {
            return Ok((0, 0));
        }
        let results: Vec<Result<(u64, [u8; 32], Option<(Vec<u8>, CodecId, bool)>)>> = small_batch
            .par_iter()
            .map_init(
                || {
                    (
                        make_zstd_compressor(opts.level, zstd_dict),
                        Vec::<u8>::with_capacity(chunk_size.min(64 * 1024)),
                        Vec::<u8>::with_capacity(chunk_size.min(64 * 1024)),
                        Vec::<u8>::with_capacity(chunk_size.min(64 * 1024)),
                    )
                },
                |(zstd_comp, read_buf, comp_scratch, dict_scratch), item| -> Result<(u64, [u8; 32], Option<(Vec<u8>, CodecId, bool)>)> {
                    read_buf.clear();
                    let mut f = fs::File::open(&sources[item.source_idx].source_path)?;
                    if item.file_len > 0 {
                        let target = item.file_len.saturating_add(1);
                        read_buf.resize(target, 0);
                        let mut got = 0usize;
                        loop {
                            match f.read(&mut read_buf[got..]) {
                                Ok(0) => {
                                    read_buf.truncate(got);
                                    break;
                                }
                                Ok(n) => {
                                    got += n;
                                    if got == read_buf.len() {
                                        f.read_to_end(read_buf)?;
                                        break;
                                    }
                                }
                                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                                Err(e) => return Err(e.into()),
                            }
                        }
                    } else {
                        f.read_to_end(read_buf)?;
                    }
                    if read_buf.is_empty() {
                        return Ok((0, empty_hash, None));
                    }
                    let size = read_buf.len() as u64;
                    let hash = digest.hash(read_buf);
                    if read_buf.len() > chunk_size {
                        // File grew past chunk_size after metadata; return sentinel payload None + size > chunk_size
                        return Ok((size, hash, None));
                    }
                    let (chosen_codec, uses_dict, payload) = if opts.codec == CodecId::Zstd {
                        let (codec, uses_dict, maybe) = compress_zstd_chunk_best(
                            zstd_comp,
                            read_buf,
                            zstd_dict.is_some(),
                            comp_scratch,
                            dict_scratch,
                        )?;
                        (codec, uses_dict, maybe.unwrap_or_else(|| read_buf.clone()))
                    } else if opts.codec == CodecId::Lz4 {
                        compress_lz4_block_into(read_buf, comp_scratch)?;
                        if comp_scratch.len() < read_buf.len() {
                            (CodecId::Lz4, false, comp_scratch.to_vec())
                        } else {
                            (CodecId::Store, false, read_buf.clone())
                        }
                    } else {
                        let compressed = compress_bytes(opts.codec, read_buf, opts.level)?;
                        if compressed.len() < read_buf.len() {
                            (opts.codec, false, compressed)
                        } else {
                            (CodecId::Store, false, read_buf.clone())
                        }
                    };
                    Ok((size, hash, Some((payload, chosen_codec, uses_dict))))
                },
            )
            .collect();

        let mut added_raw = 0u64;
        let mut added_chunks = 0usize;
        for (item, result) in small_batch.iter().zip(results) {
            let (size, hash, maybe_chunk) = result?;
            if size == 0 {
                entries[item.entry_idx].size = 0;
                entries[item.entry_idx].file_blake3 = empty_hash;
                continue;
            }
            if let Some((payload, chosen_codec, uses_dict)) = maybe_chunk {
                added_raw += size;
                added_chunks += 1;
                let existing = if opts.deduplicate {
                    chunk_map.get(&hash).copied()
                } else {
                    None
                };
                let uid = if let Some(existing) = existing {
                    existing
                } else {
                    let idx = u32::try_from(chunk_descs.len()).map_err(|_| {
                        ZiprError::CorruptHeader("zipR chunk count exceeds u32::MAX".into())
                    })?;
                    let raw_len = u32::try_from(size).map_err(|_| {
                        ZiprError::CorruptHeader("zipR chunk raw_len overflow".into())
                    })?;
                    let mut nonce = [0u8; 24];
                    let (final_bytes, encrypted): (Vec<u8>, bool) = if let Some(c) = crypto {
                        fill_csprng(&mut nonce)?;
                        let aad = build_v2_chunk_aad(&c.salt, idx, raw_len, chosen_codec, true);
                        (
                            encrypt_xchacha20_aad(&c.subkeys.chunk_key, &nonce, &payload, &aad)?,
                            true,
                        )
                    } else {
                        (payload, false)
                    };
                    let packed_len = u32::try_from(final_bytes.len()).map_err(|_| {
                        ZiprError::CorruptHeader("zipR chunk packed_len overflow".into())
                    })?;
                    let desc = ZiprChunkDesc {
                        blake3: hash,
                        offset: *pos,
                        packed_len,
                        raw_len,
                        codec: chosen_codec,
                        encrypted,
                        nonce,
                        uses_dict,
                    };
                    writer.write_all(&final_bytes)?;
                    *pos += final_bytes.len() as u64;
                    chunk_descs.push(desc);
                    if opts.deduplicate {
                        chunk_map.insert(hash, idx);
                    }
                    idx
                };
                entries[item.entry_idx].size = size;
                entries[item.entry_idx].file_blake3 = hash;
                entries[item.entry_idx].chunk_indices.push(uid);
            } else {
                // Rare race where file grew past chunk_size between metadata and read.
                let mut input = fs::File::open(&sources[item.source_idx].source_path)?;
                let mut file_hasher = digest.hasher();
                let mut grown_size: u64 = 0;
                let mut tmp_buf = Vec::new();
                let mut tmp_pending = Vec::new();
                loop {
                    let start = tmp_buf.len();
                    tmp_buf.resize(start + chunk_size, 0);
                    let mut got = 0usize;
                    while got < chunk_size {
                        match input.read(&mut tmp_buf[start + got..start + chunk_size]) {
                            Ok(0) => break,
                            Ok(n) => got += n,
                            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                            Err(e) => return Err(e.into()),
                        }
                    }
                    tmp_buf.truncate(start + got);
                    if got == 0 {
                        break;
                    }
                    file_hasher.update(&tmp_buf[start..start + got]);
                    grown_size += got as u64;
                    tmp_pending.push(PendingChunk {
                        start,
                        len: got,
                        entry_idx: item.entry_idx,
                    });
                    added_chunks += 1;
                }
                flush_chunk_batch(
                    writer,
                    pos,
                    &mut tmp_buf,
                    &mut tmp_pending,
                    chunk_map,
                    chunk_descs,
                    entries,
                    opts,
                    crypto,
                    digest,
                )?;
                added_raw += grown_size;
                entries[item.entry_idx].size = grown_size;
                entries[item.entry_idx].file_blake3 = file_hasher.finalize().into();
            }
        }
        small_batch.clear();
        Ok((added_raw, added_chunks))
    }

    for (source_idx, src) in sources.iter().enumerate() {
        let entry_idx = entries.len();
        if src.is_dir {
            entries.push(ZiprEntryMeta {
                id: entry_idx as u64,
                path: zipr_core::normalize_vfs_path(&src.vfs_path),
                is_dir: true,
                size: 0,
                modified_unix: src.modified_unix,
                permissions: src.permissions,
                file_blake3: empty_hash,
                chunk_indices: Vec::new(),
            });
            continue;
        }

        file_count += 1;
        entries.push(ZiprEntryMeta {
            id: entry_idx as u64,
            path: zipr_core::normalize_vfs_path(&src.vfs_path),
            is_dir: false,
            size: 0,
            modified_unix: src.modified_unix,
            permissions: src.permissions,
            file_blake3: [0u8; 32],
            chunk_indices: Vec::new(),
        });

        let hinted_len = src.size_hint.or_else(|| fs::metadata(&src.source_path).map(|m| m.len()).ok());
        if let Some(len) = hinted_len
            && len <= chunk_size as u64
        {
            let file_len = len as usize;
            small_batch.push(SmallPackItem {
                entry_idx,
                source_idx,
                file_len,
            });
            small_batch_bytes = small_batch_bytes.saturating_add(file_len);
            if small_batch_bytes >= batch_target_bytes {
                let (r, c) = flush_small_file_batch(
                    &mut writer,
                    &mut pos,
                    &mut small_batch,
                    sources,
                    &mut chunk_map,
                    &mut chunk_descs,
                    &mut entries,
                    opts,
                    crypto.as_ref(),
                    digest,
                    chunk_size,
                    empty_hash,
                    zstd_dict.as_deref(),
                )?;
                raw_bytes += r;
                total_chunks += c;
                small_batch_bytes = 0;
            }
            continue;
        }

        // Preserve exact entry order before switching to large-file chunk streaming.
        let (r, c) = flush_small_file_batch(
            &mut writer,
            &mut pos,
            &mut small_batch,
            sources,
            &mut chunk_map,
            &mut chunk_descs,
            &mut entries,
            opts,
            crypto.as_ref(),
            digest,
            chunk_size,
            empty_hash,
            zstd_dict.as_deref(),
        )?;
        raw_bytes += r;
        total_chunks += c;
        small_batch_bytes = 0;

        let mut input = fs::File::open(&src.source_path)?;
        let mut file_hasher = digest.hasher();
        let mut size: u64 = 0;
        let mut advised_up_to: u64 = 0;
        let advise_window: u64 = if tight_mem {
            4 * 1024 * 1024
        } else {
            16 * 1024 * 1024
        };
        loop {
            let to_read = hinted_len
                .map(|l| l.saturating_sub(size).min(chunk_size as u64) as usize)
                .filter(|&n| n > 0)
                .unwrap_or(chunk_size);
            let start = batch_filled;
            if start + to_read > batch_bytes.len() {
                batch_bytes.resize(start + to_read, 0);
            }
            let mut got = 0usize;
            while got < to_read {
                match input.read(&mut batch_bytes[start + got..start + to_read]) {
                    Ok(0) => break,
                    Ok(n) => got += n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e.into()),
                }
            }
            if got == 0 {
                break;
            }
            batch_filled += got;
            file_hasher.update(&batch_bytes[start..start + got]);
            size += got as u64;
            raw_bytes += got as u64;
            if size.saturating_sub(advised_up_to) >= advise_window {
                advise_file_dontneed(&input, advised_up_to, size - advised_up_to);
                advised_up_to = size;
            }
            pending.push(PendingChunk {
                start,
                len: got,
                entry_idx,
            });
            total_chunks += 1;
            if batch_filled >= batch_target_bytes {
                flush_chunk_batch(
                    &mut writer,
                    &mut pos,
                    &batch_bytes,
                    &mut pending,
                    &mut chunk_map,
                    &mut chunk_descs,
                    &mut entries,
                    opts,
                    crypto.as_ref(),
                    digest,
                )?;
                batch_filled = 0;
            }
        }
        if size > advised_up_to && size >= advise_window {
            advise_file_dontneed(&input, advised_up_to, size - advised_up_to);
        }
        entries[entry_idx].size = size;
        entries[entry_idx].file_blake3 = file_hasher.finalize().into();
    }

    let (r, c) = flush_small_file_batch(
        &mut writer,
        &mut pos,
        &mut small_batch,
        sources,
        &mut chunk_map,
        &mut chunk_descs,
        &mut entries,
        opts,
        crypto.as_ref(),
        digest,
        chunk_size,
        empty_hash,
        zstd_dict.as_deref(),
    )?;
    raw_bytes += r;
    total_chunks += c;

    flush_chunk_batch(
        &mut writer,
        &mut pos,
        &batch_bytes,
        &mut pending,
        &mut chunk_map,
        &mut chunk_descs,
        &mut entries,
        opts,
        crypto.as_ref(),
        digest,
    )?;

    let unique_chunks = chunk_descs.len();
    let dir = ZiprDirectory {
        chunks: chunk_descs,
        entries,
        zstd_dict,
    };
    let dir_bin = encode_binary_dir(&dir)?;
    let zdir_level = if dir_bin.len() <= 2 * 1024 * 1024 { 9 } else { 3 };
    let packed_dir = compress_bytes(CodecId::Zstd, &dir_bin, zdir_level)?;

    // v2 encrypts the directory and hides the entry count from the plaintext footer.
    let (dir_bytes, footer_magic, footer_entry_count) = match crypto.as_ref() {
        Some(c) => (
            encrypt_xchacha20_aad(&c.subkeys.dir_key, &c.dir_nonce, &packed_dir, &header)?,
            ZIPR_FOOTER_MAGIC_V2,
            0u64,
        ),
        None => (packed_dir, ZIPR_FOOTER_MAGIC, dir.entries.len() as u64),
    };
    let dir_blake3 = blake3_hash(&dir_bytes);

    let dir_offset = pos;
    writer.write_all(&dir_bytes)?;
    pos += dir_bytes.len() as u64;

    let mut footer = [0u8; FOOTER_SIZE];
    footer[0..6].copy_from_slice(footer_magic);
    footer[8..16].copy_from_slice(&dir_offset.to_le_bytes());
    footer[16..24].copy_from_slice(&(dir_bytes.len() as u64).to_le_bytes());
    footer[24..32].copy_from_slice(&footer_entry_count.to_le_bytes());
    footer[32..64].copy_from_slice(&dir_blake3);
    writer.write_all(&footer)?;
    pos += FOOTER_SIZE as u64;
    let file = writer.finish()?;
    dest_guard.commit(file, true)?;

    Ok(ZiprPackStats {
        files: file_count,
        unique_chunks,
        deduplicated_chunks: total_chunks.saturating_sub(unique_chunks),
        raw_bytes,
        packed_bytes: pos,
    })
}

/// Cached legacy (v1) key material: `(blake3(password), derived key)`.
/// The plaintext password is never retained in memory.
type V1KeyCache = Mutex<Option<([u8; 32], zeroize::Zeroizing<[u8; 32]>)>>;

pub struct ZiprContainer {
    source: ArchiveSource,
    dir: ZiprDirectory,
    entries: Vec<VfsEntry>,
    salt: [u8; 16],
    chunk_cache: Mutex<LruCache<u32, Arc<Vec<u8>>>>,
    is_v2: bool,
    v2_subkeys: Option<ZiprV2Subkeys>,
    v1_cached_key: V1KeyCache,
}

impl ZiprContainer {
    /// Zero-allocation fast path for reading or previewing a single entry by path or basename.
    /// Verifies container magic, header/footer bounds, `ZDIR` BLAKE3 digest, and the target
    /// entry's chunk/file MAC while skipping allocations for all other directory entries.
    pub fn read_single_entry_fast(
        source: &ArchiveSource,
        target_path: &str,
        password: Option<&str>,
        max_bytes: Option<usize>,
    ) -> Result<Option<(VfsEntry, Vec<u8>)>> {
        let bytes = source.as_bytes();
        if bytes.len() < HEADER_SIZE + FOOTER_SIZE {
            return Err(ZiprError::CorruptHeader("zipR file too small".into()));
        }
        let is_v2 = &bytes[0..6] == ZIPR_HEADER_MAGIC_V2;
        if !is_v2 && &bytes[0..6] != ZIPR_HEADER_MAGIC {
            return Err(ZiprError::CorruptHeader("missing ZIPR header magic".into()));
        }
        let flags = bytes[6];
        let footer_start = bytes.len() - FOOTER_SIZE;
        let footer = &bytes[footer_start..];
        let expected_footer_magic = if is_v2 {
            ZIPR_FOOTER_MAGIC_V2
        } else {
            ZIPR_FOOTER_MAGIC
        };
        if &footer[0..6] != expected_footer_magic {
            return Err(ZiprError::CorruptHeader("missing RPIZ tail footer".into()));
        }

        let mut salt = [0u8; 16];
        salt.copy_from_slice(&bytes[8..24]);

        let dir_offset_u64 = u64::from_le_bytes(footer[8..16].try_into().expect("8 bytes"));
        let dir_len_u64 = u64::from_le_bytes(footer[16..24].try_into().expect("8 bytes"));
        let dir_offset = usize::try_from(dir_offset_u64)
            .map_err(|_| ZiprError::CorruptHeader("zipR directory offset overflow".into()))?;
        let dir_len = usize::try_from(dir_len_u64)
            .map_err(|_| ZiprError::CorruptHeader("zipR directory length overflow".into()))?;
        let expected_hash: [u8; 32] = footer[32..64].try_into().expect("32 bytes");

        if dir_offset < HEADER_SIZE
            || dir_offset
                .checked_add(dir_len)
                .is_none_or(|end| end > footer_start)
        {
            return Err(ZiprError::CorruptHeader(
                "zipR directory offset out of bounds".into(),
            ));
        }

        let enc_dir = &bytes[dir_offset..dir_offset + dir_len];
        if blake3_hash(enc_dir) != expected_hash {
            return Err(ZiprError::ChecksumMismatch {
                entry: "<zipr-directory>".into(),
                expected: "blake3-ok".into(),
                actual: "corrupt".into(),
            });
        }

        // Fall back for legacy JSON directory archives.
        if flags & FLAG_BINARY_DIR == 0 {
            let c = Self::open_with_password(source.clone(), password)?;
            let Some(found) = c
                .entries()
                .iter()
                .find(|e| e.path == target_path || e.name == target_path)
            else {
                return Ok(None);
            };
            let data = c.read_entry_bytes(found.id, password, max_bytes)?;
            return Ok(Some((found.clone(), data)));
        }

        let mut v2_subkeys = None;
        let decrypted_dir;
        let packed_dir: &[u8] = if is_v2 && flags & FLAG_ENCRYPTED != 0 {
            let pw = password.ok_or(ZiprError::PasswordRequired)?;
            let m_cost_kib = u32::from_le_bytes(bytes[24..28].try_into().expect("4 bytes"));
            let t_cost = u32::from_le_bytes(bytes[28..32].try_into().expect("4 bytes"));
            let p_cost = u32::from_le_bytes(bytes[32..36].try_into().expect("4 bytes"));
            let mut dir_nonce = [0u8; 24];
            dir_nonce.copy_from_slice(&bytes[36..60]);

            let master_key = derive_key_argon2id_params(pw, &salt, m_cost_kib, t_cost, p_cost)?;
            let subkeys = derive_zipr_v2_subkeys(&master_key);
            decrypted_dir = decrypt_xchacha20_aad(
                &subkeys.dir_key,
                &dir_nonce,
                enc_dir,
                &bytes[..HEADER_SIZE],
            )
            .map_err(|_| ZiprError::InvalidPassword)?;
            v2_subkeys = Some(subkeys);
            &decrypted_dir
        } else {
            enc_dir
        };

        let raw_dir = decompress_dir_zstd(packed_dir)?;
        if raw_dir.len() < 12 || &raw_dir[0..4] != b"ZDIR" {
            return Err(ZiprError::CorruptHeader("bad ZDIR magic".into()));
        }
        let chunk_count = u32::from_le_bytes(raw_dir[4..8].try_into().expect("4")) as usize;
        let entry_count = u32::from_le_bytes(raw_dir[8..12].try_into().expect("4")) as usize;
        let after_hdr = raw_dir.len() - 12;
        if chunk_count > after_hdr / 74 || entry_count > after_hdr / 59 {
            return Err(ZiprError::CorruptHeader(
                "zipR directory counts exceed buffer size".into(),
            ));
        }

        const CHUNK_REC_SIZE: usize = 74;
        let chunks_base = 12usize;
        let chunks_end = chunks_base
            .checked_add(chunk_count * CHUNK_REC_SIZE)
            .filter(|&e| e <= raw_dir.len())
            .ok_or_else(|| ZiprError::CorruptHeader("zipR chunk table truncated".into()))?;
        let mut entries_start = chunks_end;
        let zstd_dict: Option<&[u8]> = if flags & FLAG_ZSTD_DICT != 0 {
            let dict_start = chunks_end
                .checked_add(4)
                .filter(|&e| e <= raw_dir.len())
                .ok_or_else(|| ZiprError::CorruptHeader("zipR Zstd dictionary header truncated".into()))?;
            let dict_len =
                u32::from_le_bytes(raw_dir[chunks_end..dict_start].try_into().expect("4")) as usize;
            if dict_len == 0 || dict_len > MAX_ZSTD_DICT_DECODE_BYTES {
                return Err(ZiprError::CorruptHeader(
                    "zipR Zstd dictionary length out of bounds".into(),
                ));
            }
            let dict_end = dict_start
                .checked_add(dict_len)
                .filter(|&e| e <= raw_dir.len())
                .ok_or_else(|| ZiprError::CorruptHeader("truncated zipR Zstd dictionary".into()))?;
            entries_start = dict_end;
            Some(&raw_dir[dict_start..dict_end])
        } else {
            None
        };
        let mut zstd_dec = match zstd_dict {
            Some(dict) => ZstdBulkDecompressor::with_dictionary(dict).map_err(|_| {
                ZiprError::CorruptHeader("zipR archive contains a malformed Zstd dictionary".into())
            })?,
            None => ZstdBulkDecompressor::new(),
        };
        let target_bytes = target_path.as_bytes();

        struct MatchedEntry<'a> {
            id: u64,
            path_bytes: &'a [u8],
            is_dir: bool,
            size: u64,
            modified_unix: Option<i64>,
            permissions: Option<u32>,
            file_blake3: [u8; 32],
            cidx_bytes: &'a [u8],
        }

        let mut pos = entries_start;
        let mut matched: Option<MatchedEntry<'_>> = None;
        for _ in 0..entry_count {
            if pos + 12 > raw_dir.len() {
                return Err(ZiprError::CorruptHeader(
                    "truncated binary zipR central directory".into(),
                ));
            }
            let id = u64::from_le_bytes(raw_dir[pos..pos + 8].try_into().expect("8"));
            let path_len = u32::from_le_bytes(raw_dir[pos + 8..pos + 12].try_into().expect("4")) as usize;
            pos += 12;
            let path_end = pos
                .checked_add(path_len)
                .filter(|&e| e <= raw_dir.len())
                .ok_or_else(|| ZiprError::CorruptHeader("truncated binary zipR path".into()))?;
            let path_bytes = &raw_dir[pos..path_end];
            pos = path_end;

            if pos + 10 > raw_dir.len() {
                return Err(ZiprError::CorruptHeader("truncated binary zipR entry".into()));
            }
            let is_dir = raw_dir[pos] != 0;
            pos += 1;
            let size = u64::from_le_bytes(raw_dir[pos..pos + 8].try_into().expect("8"));
            pos += 8;
            let has_mtime = raw_dir[pos] != 0;
            pos += 1;
            let modified_unix = if has_mtime {
                if pos + 8 > raw_dir.len() {
                    return Err(ZiprError::CorruptHeader("truncated binary zipR mtime".into()));
                }
                let ts = i64::from_le_bytes(raw_dir[pos..pos + 8].try_into().expect("8"));
                pos += 8;
                Some(ts)
            } else {
                None
            };
            if pos + 1 > raw_dir.len() {
                return Err(ZiprError::CorruptHeader("truncated binary zipR perms".into()));
            }
            let has_perms = raw_dir[pos] != 0;
            pos += 1;
            let permissions = if has_perms {
                if pos + 4 > raw_dir.len() {
                    return Err(ZiprError::CorruptHeader("truncated binary zipR perms".into()));
                }
                let m = u32::from_le_bytes(raw_dir[pos..pos + 4].try_into().expect("4"));
                pos += 4;
                Some(m)
            } else {
                None
            };
            if pos + 36 > raw_dir.len() {
                return Err(ZiprError::CorruptHeader("truncated binary zipR hash".into()));
            }
            let mut file_blake3 = [0u8; 32];
            file_blake3.copy_from_slice(&raw_dir[pos..pos + 32]);
            pos += 32;
            let cidx_len = u32::from_le_bytes(raw_dir[pos..pos + 4].try_into().expect("4")) as usize;
            pos += 4;
            let cidx_byte_len = cidx_len
                .checked_mul(4)
                .filter(|&l| pos.saturating_add(l) <= raw_dir.len())
                .ok_or_else(|| {
                    ZiprError::CorruptHeader("zipR entry chunk_indices exceed buffer size".into())
                })?;
            let cidx_bytes = &raw_dir[pos..pos + cidx_byte_len];
            pos += cidx_byte_len;

            if matched.is_none() {
                let exact = path_bytes == target_bytes;
                let base_match = if exact {
                    true
                } else {
                    let base = match path_bytes.iter().rposition(|&b| b == b'/') {
                        Some(slash) => &path_bytes[slash + 1..],
                        None => path_bytes,
                    };
                    base == target_bytes
                };
                if base_match {
                    matched = Some(MatchedEntry {
                        id,
                        path_bytes,
                        is_dir,
                        size,
                        modified_unix,
                        permissions,
                        file_blake3,
                        cidx_bytes,
                    });
                    break;
                }
            }
        }

        let Some(m) = matched else {
            return Ok(None);
        };
        let path_str = String::from_utf8_lossy(m.path_bytes).into_owned();
        let mut entry = VfsEntry::from_raw_path(m.id, &path_str, m.is_dir);
        entry.size = m.size;
        entry.modified_unix = m.modified_unix;
        entry.permissions = m.permissions;
        entry.blake3 = if m.is_dir || v2_subkeys.is_some() {
            None
        } else {
            Some(m.file_blake3)
        };
        if m.is_dir {
            return Ok(Some((entry, Vec::new())));
        }

        let read_chunk_desc = |cidx: u32| -> Result<ZiprChunkDesc> {
            if (cidx as usize) >= chunk_count {
                return Err(ZiprError::CorruptHeader(
                    "zipR entry references out-of-bounds chunk index".into(),
                ));
            }
            let off = chunks_base + (cidx as usize) * CHUNK_REC_SIZE;
            let rec = &raw_dir[off..off + CHUNK_REC_SIZE];
            let mut blake3 = [0u8; 32];
            blake3.copy_from_slice(&rec[0..32]);
            let offset = u64::from_le_bytes(rec[32..40].try_into().expect("8"));
            let packed_len = u32::from_le_bytes(rec[40..44].try_into().expect("4"));
            let raw_len = u32::from_le_bytes(rec[44..48].try_into().expect("4"));
            let raw_codec = rec[48];
            let uses_dict = raw_codec & 0x80 != 0;
            let codec = codec_from_u8(raw_codec & 0x7f);
            if codec == CodecId::Unknown {
                return Err(ZiprError::CorruptHeader(format!(
                    "zipR chunk #{cidx} uses unknown codec"
                )));
            }
            if (raw_len as usize) > MAX_ZIPR_CHUNK_RAW_LEN {
                return Err(ZiprError::CorruptHeader(format!(
                    "zipR chunk #{cidx} raw_len {raw_len} exceeds maximum allowed chunk size ({MAX_ZIPR_CHUNK_RAW_LEN} bytes)"
                )));
            }
            if uses_dict && (codec != CodecId::Zstd || zstd_dict.is_none()) {
                return Err(ZiprError::CorruptHeader(format!(
                    "zipR chunk #{cidx} references a missing Zstd dictionary"
                )));
            }
            let encrypted = rec[49] != 0;
            if codec == CodecId::Store
                && ((!encrypted && packed_len != raw_len)
                    || (encrypted && u64::from(packed_len) != u64::from(raw_len) + 16))
            {
                return Err(ZiprError::CorruptHeader(format!(
                    "zipR Store chunk #{cidx} packed_len {packed_len} does not match raw_len {raw_len}"
                )));
            }
            let mut nonce = [0u8; 24];
            nonce.copy_from_slice(&rec[50..74]);
            if offset < HEADER_SIZE as u64
                || offset
                    .checked_add(packed_len as u64)
                    .is_none_or(|e| e > dir_offset_u64)
            {
                return Err(ZiprError::CorruptHeader(format!(
                    "zipR chunk #{cidx} extends past data region"
                )));
            }
            Ok(ZiprChunkDesc {
                blake3,
                offset,
                packed_len,
                raw_len,
                codec,
                encrypted,
                nonce,
                uses_dict,
            })
        };

        let cidx_count = m.cidx_bytes.len() / 4;
        let mut packed_sum = 0u64;
        let mut any_enc = false;
        let mut first_codec = CodecId::Store;
        let mut descs = Vec::with_capacity(cidx_count);
        for (i, chunk_le) in m.cidx_bytes.chunks_exact(4).enumerate() {
            let cidx = u32::from_le_bytes(chunk_le.try_into().expect("4"));
            let desc = read_chunk_desc(cidx)?;
            packed_sum = packed_sum.saturating_add(desc.packed_len as u64);
            any_enc |= desc.encrypted;
            if i == 0 {
                first_codec = desc.codec;
            }
            descs.push((cidx, desc));
        }
        // Logical sum of referenced chunk lengths (may over-count shared deduped chunks
        // and omit ZDIR/dictionary overhead; ArchiveContainer::archive_size reports bytes on disk).
        entry.packed_size = packed_sum;
        entry.encrypted = any_enc;
        entry.codec = first_codec;

        let v1_key = if any_enc && v2_subkeys.is_none() {
            let pw = password.ok_or(ZiprError::PasswordRequired)?;
            Some(derive_key_argon2id(pw, &salt)?)
        } else {
            None
        };

        let meta_size = usize::try_from(m.size)
            .map_err(|_| ZiprError::CorruptHeader("zipR entry size exceeds address space".into()))?;
        let limit = max_bytes.unwrap_or(meta_size).min(meta_size);
        let total_avail = descs
            .iter()
            .fold(0u64, |acc, (_, d)| acc.saturating_add(d.raw_len as u64));
        if total_avail < limit as u64 {
            return Err(ZiprError::CorruptHeader(format!(
                "zipR entry '{}' truncated: expected {} bytes, got {}",
                entry.path, limit, total_avail
            )));
        }
        let bomb_guard = BombGuard::new(BombLimits::default());
        let bomb_limits = bomb_guard.limits();
        let mut out = Vec::with_capacity(limit.min(64 * 1024 * 1024));
        let mut scratch = Vec::new();
        let verify_full = limit == meta_size;
        let single_chunk_exact = descs.len() == 1 && descs[0].1.raw_len as u64 == m.size;
        let mut file_hasher = if verify_full && !single_chunk_exact {
            Some(match v2_subkeys.as_ref() {
                Some(sk) if is_v2 => blake3::Hasher::new_keyed(&sk.dedup_key),
                _ => blake3::Hasher::new(),
            })
        } else {
            None
        };

        for (cidx, desc) in &descs {
            if out.len() >= limit {
                break;
            }
            check_oversized_chunk_ratio(&bomb_limits, *cidx, desc, m.size)?;
            if bomb_limits.max_compression_ratio.is_some()
                && (desc.raw_len as u64) >= bomb_limits.ratio_check_min_bytes
            {
                bomb_guard.check_ratio(
                    &format!("chunk#{cidx}"),
                    desc.raw_len as u64,
                    desc.packed_len as u64,
                )?;
            }
            let start = usize::try_from(desc.offset)
                .map_err(|_| ZiprError::CorruptHeader("zipR chunk offset overflow".into()))?;
            let end = start
                .checked_add(desc.packed_len as usize)
                .ok_or_else(|| ZiprError::CorruptHeader("zipR chunk offset overflow".into()))?;
            if end > bytes.len() {
                return Err(ZiprError::CorruptHeader("zipR chunk truncated".into()));
            }
            let raw_slice = &bytes[start..end];
            if desc.encrypted {
                let decrypted = if let Some(subkeys) = v2_subkeys.as_ref() {
                    let aad = build_v2_chunk_aad(&salt, *cidx, desc.raw_len, desc.codec, true);
                    decrypt_xchacha20_aad(&subkeys.chunk_key, &desc.nonce, raw_slice, &aad).map_err(
                        |_| ZiprError::ChecksumMismatch {
                            entry: format!("<zipr-chunk-{cidx}>"),
                            expected: "aead-tag-ok".into(),
                            actual: "tampered".into(),
                        },
                    )?
                } else {
                    let k = v1_key.as_ref().ok_or(ZiprError::PasswordRequired)?;
                    decrypt_xchacha20(k, &desc.nonce, raw_slice)?
                };
                match desc.codec {
                    CodecId::Zstd => decompress_zstd_into_with_dict(
                        &mut zstd_dec,
                        &decrypted,
                        Some(desc.raw_len as usize),
                        desc.uses_dict,
                        &mut scratch,
                    )?,
                    CodecId::Lz4 => {
                        decompress_lz4_into(&decrypted, Some(desc.raw_len as usize), &mut scratch)?
                    }
                    CodecId::Store => {
                        if decrypted.len() > MAX_ZIPR_CHUNK_RAW_LEN {
                            return Err(ZiprError::CorruptHeader(format!(
                                "zipR chunk #{cidx} exceeds maximum allowed chunk size ({MAX_ZIPR_CHUNK_RAW_LEN} bytes)"
                            )));
                        }
                        scratch.clear();
                        scratch.extend_from_slice(&decrypted);
                    }
                    other => {
                        scratch = decompress_bytes(other, &decrypted, Some(desc.raw_len as usize))?
                    }
                }
            } else {
                match desc.codec {
                    CodecId::Zstd => decompress_zstd_into_with_dict(
                        &mut zstd_dec,
                        raw_slice,
                        Some(desc.raw_len as usize),
                        desc.uses_dict,
                        &mut scratch,
                    )?,
                    CodecId::Lz4 => {
                        decompress_lz4_into(raw_slice, Some(desc.raw_len as usize), &mut scratch)?
                    }
                    CodecId::Store => {
                        if raw_slice.len() > MAX_ZIPR_CHUNK_RAW_LEN {
                            return Err(ZiprError::CorruptHeader(format!(
                                "zipR chunk #{cidx} exceeds maximum allowed chunk size ({MAX_ZIPR_CHUNK_RAW_LEN} bytes)"
                            )));
                        }
                        scratch.clear();
                        scratch.extend_from_slice(raw_slice);
                    }
                    other => {
                        scratch = decompress_bytes(other, raw_slice, Some(desc.raw_len as usize))?
                    }
                }
            }

            if scratch.len() > MAX_ZIPR_CHUNK_RAW_LEN {
                scratch.clear();
                return Err(ZiprError::CorruptHeader(format!(
                    "zipR chunk #{cidx} exceeds maximum allowed chunk size ({MAX_ZIPR_CHUNK_RAW_LEN} bytes)"
                )));
            }
            let mac = match v2_subkeys.as_ref() {
                Some(sk) if is_v2 => *blake3::keyed_hash(&sk.dedup_key, &scratch).as_bytes(),
                _ => blake3_hash(&scratch),
            };
            if mac != desc.blake3 {
                return Err(ZiprError::ChecksumMismatch {
                    entry: format!("chunk#{cidx}"),
                    expected: "blake3".into(),
                    actual: "mismatch".into(),
                });
            }
            if scratch.len() != desc.raw_len as usize {
                scratch.clear();
                return Err(ZiprError::CorruptHeader(format!(
                    "zipR chunk #{cidx} length mismatch: declared {} bytes, got {}",
                    desc.raw_len,
                    scratch.len()
                )));
            }

            let remaining = limit - out.len();
            let take = remaining.min(scratch.len());
            if let Some(h) = file_hasher.as_mut() {
                h.update(&scratch[..take]);
            }
            out.extend_from_slice(&scratch[..take]);
        }

        if out.len() != limit {
            return Err(ZiprError::CorruptHeader(format!(
                "zipR entry '{}' truncated: expected {} bytes, got {}",
                entry.path,
                limit,
                out.len()
            )));
        }
        if verify_full {
            if single_chunk_exact {
                if descs[0].1.blake3 != m.file_blake3 {
                    return Err(ZiprError::ChecksumMismatch {
                        entry: entry.path.clone(),
                        expected: if is_v2 { "blake3-keyed" } else { "blake3" }.into(),
                        actual: "mismatch".into(),
                    });
                }
            } else if let Some(h) = file_hasher
                && *h.finalize().as_bytes() != m.file_blake3
            {
                return Err(ZiprError::ChecksumMismatch {
                    entry: entry.path.clone(),
                    expected: if is_v2 { "blake3-keyed" } else { "blake3" }.into(),
                    actual: "mismatch".into(),
                });
            }
        }

        Ok(Some((entry, out)))
    }

    pub fn open(source: ArchiveSource) -> Result<Self> {
        Self::open_with_password(source, None)
    }

    /// Mounts a `.zipr` container. Encrypted v2 archives derive their subkeys and decrypt the
    /// central directory here, so `password` is verified before any entry metadata is exposed.
    pub fn open_with_password(source: ArchiveSource, password: Option<&str>) -> Result<Self> {
        let bytes = source.as_bytes();
        if bytes.len() < HEADER_SIZE + FOOTER_SIZE {
            return Err(ZiprError::CorruptHeader("zipR file too small".into()));
        }
        let is_v2 = &bytes[0..6] == ZIPR_HEADER_MAGIC_V2;
        if !is_v2 && &bytes[0..6] != ZIPR_HEADER_MAGIC {
            return Err(ZiprError::CorruptHeader("missing ZIPR header magic".into()));
        }
        let flags = bytes[6];
        let footer_start = bytes.len() - FOOTER_SIZE;
        let footer = &bytes[footer_start..];
        let expected_footer_magic = if is_v2 {
            ZIPR_FOOTER_MAGIC_V2
        } else {
            ZIPR_FOOTER_MAGIC
        };
        if &footer[0..6] != expected_footer_magic {
            return Err(ZiprError::CorruptHeader(
                if is_v2 {
                    "missing RPIZ v2 tail footer"
                } else {
                    "missing RPIZ tail footer"
                }
                .into(),
            ));
        }

        let mut salt = [0u8; 16];
        salt.copy_from_slice(&bytes[8..24]);

        let dir_offset_u64 = u64::from_le_bytes(footer[8..16].try_into().expect("8 bytes"));
        let dir_len_u64 = u64::from_le_bytes(footer[16..24].try_into().expect("8 bytes"));
        let dir_offset = usize::try_from(dir_offset_u64)
            .map_err(|_| ZiprError::CorruptHeader("zipR directory offset overflow".into()))?;
        let dir_len = usize::try_from(dir_len_u64)
            .map_err(|_| ZiprError::CorruptHeader("zipR directory length overflow".into()))?;
        let expected_hash: [u8; 32] = footer[32..64].try_into().expect("32 bytes");

        if dir_offset < HEADER_SIZE
            || dir_offset
                .checked_add(dir_len)
                .is_none_or(|end| end > footer_start)
        {
            return Err(ZiprError::CorruptHeader(
                "zipR directory offset out of bounds".into(),
            ));
        }

        let enc_dir = &bytes[dir_offset..dir_offset + dir_len];
        // Cheap corruption check before spending any Argon2id work.
        if blake3_hash(enc_dir) != expected_hash {
            return Err(ZiprError::ChecksumMismatch {
                entry: "<zipr-directory>".into(),
                expected: "blake3-ok".into(),
                actual: "corrupt".into(),
            });
        }

        let mut v2_subkeys = None;
        let raw_dir = if is_v2 && flags & FLAG_ENCRYPTED != 0 {
            let pw = password.ok_or(ZiprError::PasswordRequired)?;
            let m_cost_kib = u32::from_le_bytes(bytes[24..28].try_into().expect("4 bytes"));
            let t_cost = u32::from_le_bytes(bytes[28..32].try_into().expect("4 bytes"));
            let p_cost = u32::from_le_bytes(bytes[32..36].try_into().expect("4 bytes"));
            let mut dir_nonce = [0u8; 24];
            dir_nonce.copy_from_slice(&bytes[36..60]);

            let master_key = derive_key_argon2id_params(pw, &salt, m_cost_kib, t_cost, p_cost)?;
            let subkeys = derive_zipr_v2_subkeys(&master_key);
            // The whole 64-byte header is the directory AAD, so header tampering also fails here.
            let decrypted = decrypt_xchacha20_aad(
                &subkeys.dir_key,
                &dir_nonce,
                enc_dir,
                &bytes[..HEADER_SIZE],
            )
            .map_err(|_| ZiprError::InvalidPassword)?;
            v2_subkeys = Some(subkeys);
            decompress_dir_zstd(&decrypted)?
        } else {
            decompress_dir_zstd(enc_dir)?
        };

        let dir: ZiprDirectory = if flags & FLAG_BINARY_DIR != 0 {
            if flags & FLAG_ZSTD_DICT != 0 {
                decode_binary_dir_with_dict(&raw_dir, true)?
            } else {
                decode_binary_dir(&raw_dir)?
            }
        } else {
            serde_json::from_slice(&raw_dir).map_err(|e| {
                ZiprError::CorruptHeader(format!("invalid zipR central directory JSON: {e}"))
            })?
        };
        validate_directory(&dir, dir_offset_u64)?;

        let entries = dir
            .entries
            .iter()
            .map(|meta| {
                let mut e = VfsEntry::from_raw_path(meta.id, &meta.path, meta.is_dir);
                e.size = meta.size;
                e.modified_unix = meta.modified_unix;
                e.permissions = meta.permissions;
                // v2 stores keyed MACs, not plaintext BLAKE3 digests, so generic unkeyed
                // verification must not compare them. They are checked internally instead.
                e.blake3 = if meta.is_dir || v2_subkeys.is_some() {
                    None
                } else {
                    Some(meta.file_blake3)
                };
                let mut packed_sum = 0u64;
                let mut any_enc = false;
                let mut first_codec = CodecId::Store;
                for (i, &cidx) in meta.chunk_indices.iter().enumerate() {
                    if let Some(ch) = dir.chunks.get(cidx as usize) {
                        packed_sum = packed_sum.saturating_add(ch.packed_len as u64);
                        any_enc |= ch.encrypted;
                        if i == 0 {
                            first_codec = ch.codec;
                        }
                    }
                }
                // Logical sum of referenced chunk lengths (may over-count shared deduped chunks
                // and omit ZDIR/dictionary overhead; ArchiveContainer::archive_size reports bytes on disk).
                e.packed_size = packed_sum;
                e.encrypted = any_enc;
                e.codec = first_codec;
                e
            })
            .collect();

        Ok(Self {
            source,
            dir,
            entries,
            salt,
            chunk_cache: Mutex::new(LruCache::new(NonZeroUsize::new(64).expect("non-zero"))),
            is_v2,
            v2_subkeys,
            v1_cached_key: Mutex::new(None),
        })
    }

    /// Legacy v1 key resolution. Only the BLAKE3 digest of the password is cached.
    fn resolve_v1_key(&self, password: Option<&str>) -> Result<Option<[u8; 32]>> {
        let Some(pw) = password else {
            return Ok(None);
        };
        let pw_hash = blake3_hash(pw.as_bytes());
        if let Ok(guard) = self.v1_cached_key.lock()
            && let Some((cached_hash, key)) = guard.as_ref()
            && *cached_hash == pw_hash
        {
            return Ok(Some(**key));
        }
        let key = derive_key_argon2id(pw, &self.salt)?;
        if let Ok(mut guard) = self.v1_cached_key.lock() {
            *guard = Some((pw_hash, zeroize::Zeroizing::new(key)));
        }
        Ok(Some(key))
    }

    /// Starts an integrity hasher matching the archive version (keyed BLAKE3 for v2).
    fn file_hasher(&self) -> blake3::Hasher {
        match self.v2_subkeys.as_ref() {
            Some(subkeys) if self.is_v2 => blake3::Hasher::new_keyed(&subkeys.dedup_key),
            _ => blake3::Hasher::new(),
        }
    }

    /// Computes the stored chunk/file MAC for `data` (keyed for v2, plain BLAKE3 for v1).
    fn content_mac(&self, data: &[u8]) -> [u8; 32] {
        match self.v2_subkeys.as_ref() {
            Some(subkeys) if self.is_v2 => *blake3::keyed_hash(&subkeys.dedup_key, data).as_bytes(),
            _ => blake3_hash(data),
        }
    }

    /// Builds a worker-local Zstd decompressor with the archive dictionary context
    /// prepared once if present. The dictionary was validated when the archive opened.
    #[inline]
    fn new_zstd_decompressor(&self) -> ZstdBulkDecompressor {
        match self.dir.zstd_dict.as_deref() {
            Some(dict) => ZstdBulkDecompressor::with_dictionary(dict)
                .unwrap_or_else(|_| ZstdBulkDecompressor::new()),
            None => ZstdBulkDecompressor::new(),
        }
    }

    fn decode_chunk_into(
        &self,
        chunk_idx: u32,
        v1_key: Option<&[u8; 32]>,
        verify: bool,
        max_raw_len: usize,
        zstd_dec: &mut ZstdBulkDecompressor,
        out: &mut Vec<u8>,
    ) -> Result<()> {
        let desc = self
            .dir
            .chunks
            .get(chunk_idx as usize)
            .ok_or_else(|| ZiprError::CorruptHeader(format!("missing zipR chunk {chunk_idx}")))?;

        if (desc.raw_len as usize) > MAX_ZIPR_CHUNK_RAW_LEN {
            return Err(ZiprError::CorruptHeader(format!(
                "zipR chunk #{chunk_idx} raw_len {} exceeds maximum allowed chunk size ({MAX_ZIPR_CHUNK_RAW_LEN} bytes)",
                desc.raw_len
            )));
        }
        if (desc.raw_len as usize) > max_raw_len {
            return Err(ZiprError::CorruptHeader(format!(
                "extraction bomb limit exceeded: zipR chunk #{chunk_idx} raw_len {} > max {max_raw_len}",
                desc.raw_len
            )));
        }

        let bytes = self.source.as_bytes();
        let start = usize::try_from(desc.offset)
            .map_err(|_| ZiprError::CorruptHeader("zipR chunk offset overflow".into()))?;
        let end = start
            .checked_add(desc.packed_len as usize)
            .ok_or_else(|| ZiprError::CorruptHeader("zipR chunk offset overflow".into()))?;
        if end > bytes.len() {
            return Err(ZiprError::CorruptHeader("zipR chunk truncated".into()));
        }
        let raw_slice = &bytes[start..end];

        if desc.encrypted {
            let decrypted = if let Some(subkeys) = self.v2_subkeys.as_ref() {
                let aad =
                    build_v2_chunk_aad(&self.salt, chunk_idx, desc.raw_len, desc.codec, true);
                // The directory AEAD already authenticated the password, so a chunk tag failure
                // means the payload was tampered with rather than a wrong password.
                decrypt_xchacha20_aad(&subkeys.chunk_key, &desc.nonce, raw_slice, &aad).map_err(
                    |_| ZiprError::ChecksumMismatch {
                        entry: format!("<zipr-chunk-{chunk_idx}>"),
                        expected: "aead-tag-ok".into(),
                        actual: "tampered".into(),
                    },
                )?
            } else {
                let k = v1_key.ok_or(ZiprError::PasswordRequired)?;
                decrypt_xchacha20(k, &desc.nonce, raw_slice)?
            };
            match desc.codec {
                CodecId::Zstd => {
                    decompress_zstd_into_with_dict(
                        zstd_dec,
                        &decrypted,
                        Some(desc.raw_len as usize),
                        desc.uses_dict,
                        out,
                    )?;
                }
                CodecId::Lz4 => {
                    decompress_lz4_into(&decrypted, Some(desc.raw_len as usize), out)?;
                }
                CodecId::Store => {
                    if decrypted.len() > max_raw_len {
                        out.clear();
                        return Err(ZiprError::CorruptHeader(format!(
                            "extraction bomb limit exceeded: zipR chunk #{chunk_idx} decoded {} bytes > max {max_raw_len}",
                            decrypted.len()
                        )));
                    }
                    out.clear();
                    out.extend_from_slice(&decrypted);
                }
                other => {
                    *out = decompress_bytes(other, &decrypted, Some(desc.raw_len as usize))?;
                }
            }
        } else if desc.codec == CodecId::Zstd {
            decompress_zstd_into_with_dict(
                zstd_dec,
                raw_slice,
                Some(desc.raw_len as usize),
                desc.uses_dict,
                out,
            )?;
        } else if desc.codec == CodecId::Lz4 {
            decompress_lz4_into(raw_slice, Some(desc.raw_len as usize), out)?;
        } else if desc.codec == CodecId::Store {
            if raw_slice.len() > max_raw_len {
                out.clear();
                return Err(ZiprError::CorruptHeader(format!(
                    "extraction bomb limit exceeded: zipR chunk #{chunk_idx} decoded {} bytes > max {max_raw_len}",
                    raw_slice.len()
                )));
            }
            out.clear();
            out.extend_from_slice(raw_slice);
        } else {
            *out = decompress_bytes(desc.codec, raw_slice, Some(desc.raw_len as usize))?;
        }

        if out.len() > max_raw_len {
            out.clear();
            return Err(ZiprError::CorruptHeader(format!(
                "extraction bomb limit exceeded: zipR chunk #{chunk_idx} decoded {} bytes > max {max_raw_len}",
                out.len()
            )));
        }
        if verify && self.content_mac(out) != desc.blake3 {
            return Err(ZiprError::ChecksumMismatch {
                entry: format!("chunk#{chunk_idx}"),
                expected: "blake3".into(),
                actual: "mismatch".into(),
            });
        }
        if out.len() != desc.raw_len as usize {
            out.clear();
            return Err(ZiprError::CorruptHeader(format!(
                "zipR chunk #{chunk_idx} length mismatch: declared {} bytes, got {}",
                desc.raw_len,
                out.len()
            )));
        }
        Ok(())
    }

    fn decode_chunk_with(
        &self,
        chunk_idx: u32,
        v1_key: Option<&[u8; 32]>,
        verify: bool,
        zstd_dec: &mut ZstdBulkDecompressor,
    ) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.decode_chunk_into(
            chunk_idx,
            v1_key,
            verify,
            MAX_ZIPR_CHUNK_RAW_LEN,
            zstd_dec,
            &mut out,
        )?;
        Ok(out)
    }

    fn decode_chunk_uncached(
        &self,
        chunk_idx: u32,
        v1_key: Option<&[u8; 32]>,
        verify: bool,
    ) -> Result<Vec<u8>> {
        let mut zstd_dec = self.new_zstd_decompressor();
        self.decode_chunk_with(chunk_idx, v1_key, verify, &mut zstd_dec)
    }

    fn decode_chunk(&self, chunk_idx: u32, v1_key: Option<&[u8; 32]>) -> Result<Arc<Vec<u8>>> {
        if let Ok(mut guard) = self.chunk_cache.lock()
            && let Some(hit) = guard.get(&chunk_idx)
        {
            return Ok(hit.clone());
        }

        let decoded = self.decode_chunk_uncached(chunk_idx, v1_key, true)?;
        let arc = Arc::new(decoded);
        if let Ok(mut guard) = self.chunk_cache.lock() {
            guard.put(chunk_idx, arc.clone());
        }
        Ok(arc)
    }

    /// Sums compressed bytes of unique chunks referenced by `meta`.
    /// Prevents intra-file deduplication from masking high expansion ratios.
    fn entry_unique_packed_size(&self, meta: &ZiprEntryMeta) -> u64 {
        if meta.chunk_indices.len() <= 1 {
            return meta
                .chunk_indices
                .first()
                .and_then(|&cidx| self.dir.chunks.get(cidx as usize))
                .map_or(0, |ch| ch.packed_len as u64);
        }
        let mut indices = meta.chunk_indices.clone();
        indices.sort_unstable();
        indices.dedup();
        indices
            .into_iter()
            .filter_map(|cidx| self.dir.chunks.get(cidx as usize))
            .fold(0u64, |acc, ch| acc.saturating_add(ch.packed_len as u64))
    }
}

impl ArchiveContainer for ZiprContainer {
    fn format(&self) -> FormatId {
        FormatId::Zipr
    }

    fn source_name(&self) -> &str {
        self.source.name()
    }

    fn entries(&self) -> &[VfsEntry] {
        &self.entries
    }

    fn archive_size(&self) -> Option<u64> {
        Some(self.source.len() as u64)
    }

    /// Parallel zero-disk integrity check enforcing `BombLimits::default()`, verifying every
    /// unique chunk's AEAD tag and BLAKE3 MAC once, plus every entry's chunk references,
    /// length, and file MAC while releasing mmap pages on large archives.
    fn verify_all(&self, password: Option<&str>) -> Result<(u64, u64)> {
        self.verify_all_with_limits(password, &BombLimits::default())
    }

    /// Parallel zero-disk integrity check enforcing `limits` (`BombGuard`) and releasing
    /// processed mmap pages via `advise_dontneed` on large archives.
    fn verify_all_with_limits(
        &self,
        password: Option<&str>,
        limits: &BombLimits,
    ) -> Result<(u64, u64)> {
        let needs_key = self.dir.chunks.iter().any(|c| c.encrypted);
        let v1_key = if needs_key && self.v2_subkeys.is_none() {
            let k = self.resolve_v1_key(password)?;
            if k.is_none() {
                return Err(ZiprError::PasswordRequired);
            }
            k
        } else {
            None
        };

        let bomb_guard = BombGuard::new(*limits);
        let chunk_max_raw = bomb_chunk_limit(limits);
        // Pre-check entry chunk references, lengths, and BombLimits before decoding any chunk
        // so bomb archives fail immediately without spending CPU or memory.
        for meta in &self.dir.entries {
            if meta.is_dir {
                continue;
            }
            let mut total_avail = 0u64;
            for &cidx in &meta.chunk_indices {
                let desc = self
                    .dir
                    .chunks
                    .get(cidx as usize)
                    .ok_or_else(|| ZiprError::EntryNotFound(meta.path.clone()))?;
                if (desc.raw_len as usize) > chunk_max_raw {
                    return Err(ZiprError::CorruptHeader(format!(
                        "extraction bomb limit exceeded: zipR chunk #{cidx} raw_len {} > max {chunk_max_raw}",
                        desc.raw_len
                    )));
                }
                check_oversized_chunk_ratio(limits, cidx, desc, meta.size)?;
                total_avail = total_avail.saturating_add(desc.raw_len as u64);
            }
            if total_avail < meta.size {
                return Err(ZiprError::CorruptHeader(format!(
                    "zipR entry '{}' truncated: expected {} bytes, got {}",
                    meta.path, meta.size, total_avail
                )));
            }
            bomb_guard.record_file()?;
            bomb_guard.record_bytes(meta.size)?;
            if limits.max_compression_ratio.is_some()
                && meta.size >= limits.ratio_check_min_bytes
            {
                let unique_packed = self.entry_unique_packed_size(meta);
                bomb_guard.check_ratio(&meta.path, meta.size, unique_packed)?;
            }
        }

        let drop_archive = should_drop_source_cache(self.source.len(), self.source.len());

        // 1) Verify every unique chunk once in parallel (authenticates AEAD tag + chunk BLAKE3).
        (0..self.dir.chunks.len()).into_par_iter().try_for_each_init(
            || (self.new_zstd_decompressor(), Vec::new()),
            |(zstd_dec, scratch), cidx| -> Result<()> {
                let desc = &self.dir.chunks[cidx];
                if limits.max_compression_ratio.is_some()
                    && (desc.raw_len as u64) >= limits.ratio_check_min_bytes
                {
                    bomb_guard.check_ratio(
                        &format!("chunk#{cidx}"),
                        desc.raw_len as u64,
                        desc.packed_len as u64,
                    )?;
                }
                self.decode_chunk_into(
                    cidx as u32,
                    v1_key.as_ref(),
                    true,
                    chunk_max_raw,
                    zstd_dec,
                    scratch,
                )?;
                if drop_archive
                    && let Ok(off) = usize::try_from(desc.offset)
                {
                    self.source.advise_dontneed(off, desc.packed_len as usize);
                }
                Ok(())
            },
        )?;

        // 2) Verify empty, single-chunk (exact or prefix), and multi-chunk file-level BLAKE3 MACs.
        let verified_files = AtomicU64::new(0);
        let verified_bytes = AtomicU64::new(0);
        self.dir.entries.par_iter().try_for_each_init(
            || (self.new_zstd_decompressor(), Vec::new()),
            |(zstd_dec, scratch), meta| -> Result<()> {
                if meta.is_dir {
                    return Ok(());
                }
                if meta.chunk_indices.is_empty() {
                    if self.content_mac(&[]) != meta.file_blake3 {
                        return Err(ZiprError::ChecksumMismatch {
                            entry: meta.path.clone(),
                            expected: if self.is_v2 { "blake3-keyed" } else { "blake3" }.into(),
                            actual: "mismatch".into(),
                        });
                    }
                } else if meta.chunk_indices.len() == 1
                    && self.dir.chunks[meta.chunk_indices[0] as usize].raw_len as u64 == meta.size
                {
                    let desc = &self.dir.chunks[meta.chunk_indices[0] as usize];
                    if desc.blake3 != meta.file_blake3 {
                        return Err(ZiprError::ChecksumMismatch {
                            entry: meta.path.clone(),
                            expected: if self.is_v2 { "blake3-keyed" } else { "blake3" }.into(),
                            actual: "mismatch".into(),
                        });
                    }
                } else {
                    let mut rem = meta.size;
                    let mut hasher = self.file_hasher();
                    for &cidx in &meta.chunk_indices {
                        if rem == 0 {
                            break;
                        }
                        self.decode_chunk_into(
                            cidx,
                            v1_key.as_ref(),
                            false,
                            chunk_max_raw,
                            zstd_dec,
                            scratch,
                        )?;
                        let take = rem.min(scratch.len() as u64) as usize;
                        hasher.update(&scratch[..take]);
                        rem -= take as u64;
                        if drop_archive
                            && let Some(desc) = self.dir.chunks.get(cidx as usize)
                            && let Ok(off) = usize::try_from(desc.offset)
                        {
                            self.source.advise_dontneed(off, desc.packed_len as usize);
                        }
                    }
                    if rem > 0 {
                        return Err(ZiprError::CorruptHeader(format!(
                            "zipR entry '{}' truncated: expected {} bytes, got {}",
                            meta.path,
                            meta.size,
                            meta.size - rem
                        )));
                    }
                    if *hasher.finalize().as_bytes() != meta.file_blake3 {
                        return Err(ZiprError::ChecksumMismatch {
                            entry: meta.path.clone(),
                            expected: if self.is_v2 { "blake3-keyed" } else { "blake3" }.into(),
                            actual: "mismatch".into(),
                        });
                    }
                }
                verified_files.fetch_add(1, Ordering::Relaxed);
                verified_bytes.fetch_add(meta.size, Ordering::Relaxed);
                Ok(())
            },
        )?;

        Ok((
            verified_files.load(Ordering::Relaxed),
            verified_bytes.load(Ordering::Relaxed),
        ))
    }

    fn read_entry_bytes(
        &self,
        entry_id: u64,
        password: Option<&str>,
        max_bytes: Option<usize>,
    ) -> Result<Vec<u8>> {
        let meta = self
            .dir
            .entries
            .get(entry_id as usize)
            .ok_or_else(|| ZiprError::EntryNotFound(entry_id.to_string()))?;
        if meta.is_dir {
            return Ok(Vec::new());
        }

        let needs_key = meta.chunk_indices.iter().any(|&idx| {
            self.dir
                .chunks
                .get(idx as usize)
                .is_some_and(|c| c.encrypted)
        });
        let v1_key = if needs_key && self.v2_subkeys.is_none() {
            let k = self.resolve_v1_key(password)?;
            if k.is_none() {
                return Err(ZiprError::PasswordRequired);
            }
            k
        } else {
            None
        };

        let meta_size = usize::try_from(meta.size)
            .map_err(|_| ZiprError::CorruptHeader("zipR entry size exceeds address space".into()))?;
        let limit = max_bytes.unwrap_or(meta_size).min(meta_size);
        let mut total_avail = 0u64;
        for &cidx in &meta.chunk_indices {
            let desc = self
                .dir
                .chunks
                .get(cidx as usize)
                .ok_or_else(|| ZiprError::EntryNotFound(meta.path.clone()))?;
            total_avail = total_avail.saturating_add(desc.raw_len as u64);
        }
        if total_avail < limit as u64 {
            return Err(ZiprError::CorruptHeader(format!(
                "zipR entry '{}' truncated: expected {} bytes, got {}",
                meta.path, limit, total_avail
            )));
        }
        let verify_full = limit == meta_size;
        let mut out = Vec::with_capacity(limit.min(64 * 1024 * 1024));
        let mut file_hasher = if verify_full {
            Some(self.file_hasher())
        } else {
            None
        };
        for &cidx in &meta.chunk_indices {
            if out.len() >= limit {
                break;
            }
            let chunk = self.decode_chunk(cidx, v1_key.as_ref())?;
            let remaining = limit - out.len();
            let take = remaining.min(chunk.len());
            if let Some(h) = file_hasher.as_mut() {
                h.update(&chunk[..take]);
            }
            out.extend_from_slice(&chunk[..take]);
        }
        if out.len() != limit {
            return Err(ZiprError::CorruptHeader(format!(
                "zipR entry '{}' truncated: expected {} bytes, got {}",
                meta.path,
                limit,
                out.len()
            )));
        }
        if let Some(h) = file_hasher
            && *h.finalize().as_bytes() != meta.file_blake3
        {
            return Err(ZiprError::ChecksumMismatch {
                entry: meta.path.clone(),
                expected: if self.is_v2 { "blake3-keyed" } else { "blake3" }.into(),
                actual: "mismatch".into(),
            });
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
        let meta = self
            .dir
            .entries
            .get(entry_id as usize)
            .ok_or_else(|| ZiprError::EntryNotFound(entry_id.to_string()))?;
        if meta.is_dir {
            return Ok(0);
        }
        let default_cancel = AtomicBool::new(false);
        let cancel = cancel_flag.unwrap_or(&default_cancel);
        if cancel.load(Ordering::Relaxed) {
            return Err(ZiprError::Cancelled);
        }
        let needs_key = meta.chunk_indices.iter().any(|&idx| {
            self.dir
                .chunks
                .get(idx as usize)
                .is_some_and(|c| c.encrypted)
        });
        let v1_key = if needs_key && self.v2_subkeys.is_none() {
            let k = self.resolve_v1_key(password)?;
            if k.is_none() {
                return Err(ZiprError::PasswordRequired);
            }
            k
        } else {
            None
        };

        let guard = BombGuard::new(*limits);
        let chunk_max_raw = bomb_chunk_limit(limits);
        guard.record_file()?;
        let mut total_avail = 0u64;
        for &cidx in &meta.chunk_indices {
            let desc = self
                .dir
                .chunks
                .get(cidx as usize)
                .ok_or_else(|| ZiprError::EntryNotFound(meta.path.clone()))?;
            total_avail = total_avail.saturating_add(desc.raw_len as u64);
        }
        if total_avail < meta.size {
            return Err(ZiprError::CorruptHeader(format!(
                "zipR entry '{}' truncated: expected {} bytes, got {}",
                meta.path, meta.size, total_avail
            )));
        }
        let packed_size = if limits.max_compression_ratio.is_some()
            && meta.size >= limits.ratio_check_min_bytes
        {
            self.entry_unique_packed_size(meta)
        } else {
            0
        };
        let large_archive = should_drop_source_cache(self.source.len(), meta.size as usize);
        let mut zstd_dec = self.new_zstd_decompressor();
        let mut scratch = Vec::new();
        let mut file_hasher = self.file_hasher();
        let mut written = 0u64;

        for &cidx in &meta.chunk_indices {
            if cancel.load(Ordering::Relaxed) {
                return Err(ZiprError::Cancelled);
            }
            if written >= meta.size {
                break;
            }
            if let Some(desc) = self.dir.chunks.get(cidx as usize) {
                if (desc.raw_len as usize) > chunk_max_raw {
                    return Err(ZiprError::CorruptHeader(format!(
                        "extraction bomb limit exceeded: zipR chunk #{cidx} raw_len {} > max {chunk_max_raw}",
                        desc.raw_len
                    )));
                }
                check_oversized_chunk_ratio(limits, cidx, desc, meta.size)?;
                if limits.max_compression_ratio.is_some()
                    && (desc.raw_len as u64) >= limits.ratio_check_min_bytes
                {
                    guard.check_ratio(
                        &format!("chunk#{cidx}"),
                        desc.raw_len as u64,
                        desc.packed_len as u64,
                    )?;
                }
            }
            self.decode_chunk_into(
                cidx,
                v1_key.as_ref(),
                true,
                chunk_max_raw,
                &mut zstd_dec,
                &mut scratch,
            )?;
            let remaining = meta.size - written;
            let take = remaining.min(scratch.len() as u64) as usize;
            let slice = &scratch[..take];
            let next_total = written.saturating_add(take as u64);
            guard.record_bytes(take as u64)?;
            guard.check_ratio(&meta.path, next_total, packed_size)?;
            file_hasher.update(slice);
            out.write_all(slice)?;
            written = next_total;
            if large_archive
                && let Some(desc) = self.dir.chunks.get(cidx as usize)
                && let Ok(off) = usize::try_from(desc.offset)
            {
                self.source.advise_dontneed(off, desc.packed_len as usize);
            }
        }
        if written != meta.size {
            return Err(ZiprError::CorruptHeader(format!(
                "zipR entry '{}' truncated: expected {} bytes, got {}",
                meta.path, meta.size, written
            )));
        }
        if *file_hasher.finalize().as_bytes() != meta.file_blake3 {
            return Err(ZiprError::ChecksumMismatch {
                entry: meta.path.clone(),
                expected: if self.is_v2 {
                    "blake3-keyed"
                } else {
                    "blake3"
                }
                .into(),
                actual: "mismatch".into(),
            });
        }
        Ok(written)
    }

    /// Zero-contention parallel `.zipr` extraction:
    /// 1) Decodes & BLAKE3-verifies every unique chunk ONCE across Rayon cores.
    /// 2) Writes deduplicated files across Rayon cores directly from decoded chunks with zero locks.
    fn extract_to(
        &self,
        options: &ExtractOptions,
        progress: Option<&flume::Sender<ProgressUpdate>>,
    ) -> Result<ExtractSummary> {
        let start = Instant::now();
        let (file_targets, dirs_created) = prepare_extract_targets(self.entries(), options)?;

        // Check encryption key requirement.
        let mut needs_key = false;
        for (entry, _) in &file_targets {
            if let Some(meta) = self.dir.entries.get(entry.id as usize) {
                for &cidx in &meta.chunk_indices {
                    if self
                        .dir
                        .chunks
                        .get(cidx as usize)
                        .is_some_and(|c| c.encrypted)
                    {
                        needs_key = true;
                        break;
                    }
                }
                if needs_key {
                    break;
                }
            }
        }

        let v1_key = if needs_key && self.v2_subkeys.is_none() {
            let k = self.resolve_v1_key(options.password.as_deref())?;
            if k.is_none() {
                return Err(ZiprError::PasswordRequired);
            }
            k
        } else {
            None
        };

        let total_files = file_targets.len() as u64;
        let total_bytes: u64 = file_targets
            .iter()
            .fold(0u64, |acc, (e, _)| acc.saturating_add(e.size));
        let completed_files = AtomicU64::new(0);
        let processed_bytes = AtomicU64::new(0);
        let skipped = AtomicU64::new(0);
        let files_extracted = AtomicU64::new(0);
        let bomb_guard = BombGuard::new(options.bomb_limits);
        let chunk_max_raw = bomb_chunk_limit(&options.bomb_limits);

        // Pre-decode chunks referenced by >1 file ONCE in parallel (bounded to 32 MiB so low-RAM
        // devices stay flat), eliminating redundant decompression + BLAKE3 hashing on deduped archives.
        const SHARED_CHUNK_CACHE_BUDGET: u64 = 32 * 1024 * 1024;
        let num_chunks = self.dir.chunks.len();
        let mut refcounts = vec![0u32; num_chunks];
        for (entry, _) in &file_targets {
            if let Some(meta) = self.dir.entries.get(entry.id as usize) {
                for &cidx in &meta.chunk_indices {
                    if let Some(rc) = refcounts.get_mut(cidx as usize) {
                        *rc = rc.saturating_add(1);
                    }
                }
            }
        }
        let mut shared_ids: Vec<u32> = Vec::new();
        let mut cache_budget_used = 0u64;
        for (cidx, &rc) in refcounts.iter().enumerate() {
            if rc > 1 {
                let raw_len = self.dir.chunks[cidx].raw_len as u64;
                if cache_budget_used.saturating_add(raw_len) <= SHARED_CHUNK_CACHE_BUDGET {
                    shared_ids.push(cidx as u32);
                    cache_budget_used = cache_budget_used.saturating_add(raw_len);
                }
            }
        }
        let mut shared_decoded: Vec<Option<Vec<u8>>> = vec![None; num_chunks];
        if !shared_ids.is_empty() {
            let decoded_pairs: Vec<Result<(u32, Vec<u8>)>> = shared_ids
                .par_iter()
                .map_init(
                    || self.new_zstd_decompressor(),
                    |zstd_dec, &cidx| {
                        let desc = &self.dir.chunks[cidx as usize];
                        if options.bomb_limits.max_compression_ratio.is_some()
                            && (desc.raw_len as u64) >= options.bomb_limits.ratio_check_min_bytes
                        {
                            bomb_guard.check_ratio(
                                &format!("chunk#{cidx}"),
                                desc.raw_len as u64,
                                desc.packed_len as u64,
                            )?;
                        }
                        let raw_cap = desc.raw_len as usize;
                        let mut buf = Vec::with_capacity(raw_cap.min(256 * 1024));
                        self.decode_chunk_into(
                            cidx,
                            v1_key.as_ref(),
                            options.verify_checksums,
                            chunk_max_raw,
                            zstd_dec,
                            &mut buf,
                        )?;
                        Ok((cidx, buf))
                    },
                )
                .collect();
            for pair in decoded_pairs {
                let (cidx, buf) = pair?;
                shared_decoded[cidx as usize] = Some(buf);
            }
        }
        let shared_ref = &shared_decoded;

        // Unique chunks decode directly into per-worker reusable scratch buffers (O(1) RAM);
        // shared chunks read straight from the lock-free `shared_ref` table above.
        let write_one = |zstd_dec: &mut ZstdBulkDecompressor,
                         dec_scratch: &mut Vec<u8>,
                         entry: &VfsEntry,
                         target_ref: &Path|
         -> Result<()> {
            if options.cancel_flag.load(Ordering::Relaxed) {
                return Err(ZiprError::Cancelled);
            }
            let meta = self
                .dir
                .entries
                .get(entry.id as usize)
                .ok_or_else(|| ZiprError::EntryNotFound(entry.path.clone()))?;

            let guard_limits = bomb_guard.limits();
            let mut total_avail = 0u64;
            for &cidx in &meta.chunk_indices {
                let desc = self
                    .dir
                    .chunks
                    .get(cidx as usize)
                    .ok_or_else(|| ZiprError::EntryNotFound(entry.path.clone()))?;
                if total_avail < meta.size {
                    if (desc.raw_len as usize) > chunk_max_raw {
                        return Err(ZiprError::CorruptHeader(format!(
                            "extraction bomb limit exceeded: zipR chunk #{cidx} raw_len {} > max {chunk_max_raw}",
                            desc.raw_len
                        )));
                    }
                    check_oversized_chunk_ratio(&guard_limits, cidx, desc, meta.size)?;
                    if guard_limits.max_compression_ratio.is_some()
                        && (desc.raw_len as u64) >= guard_limits.ratio_check_min_bytes
                    {
                        bomb_guard.check_ratio(
                            &format!("chunk#{cidx}"),
                            desc.raw_len as u64,
                            desc.packed_len as u64,
                        )?;
                    }
                }
                total_avail = total_avail.saturating_add(desc.raw_len as u64);
            }
            if options.verify_checksums && total_avail < meta.size {
                return Err(ZiprError::CorruptHeader(format!(
                    "zipR entry '{}' truncated: expected {} bytes, got {}",
                    entry.path, meta.size, total_avail
                )));
            }

            let req_mode = if options.preserve_permissions {
                entry.permissions
            } else {
                None
            };
            // Pre-check expansion ratio before opening any destination file so bomb entries leave 0 files.
            if guard_limits.max_compression_ratio.is_some()
                && meta.size >= guard_limits.ratio_check_min_bytes
            {
                let unique_packed = self.entry_unique_packed_size(meta);
                bomb_guard.check_ratio(&entry.path, meta.size, unique_packed)?;
            }
            let Some(opened) =
                open_target_for_policy_atomic(target_ref, options.conflict, req_mode)?
            else {
                skipped.fetch_add(1, Ordering::Relaxed);
                return Ok(());
            };
            // Declare `temp_guard` before `f` so unwinding closes the file handle
            // before unlinking any staged temp file (required on Windows).
            let temp_guard = opened.temp_guard;
            let mut f = opened.file;
            let opened_path = opened.path;
            #[cfg(unix)]
            let needs_fchmod = opened.needs_fchmod;
            let created_new = opened.created_new;

            let single_chunk_exact = meta.chunk_indices.len() == 1
                && self
                    .dir
                    .chunks
                    .get(meta.chunk_indices[0] as usize)
                    .is_some_and(|d| d.raw_len as u64 == meta.size);

            let mut rem = meta.size;
            let mut written_total = 0u64;
            let stream_result: Result<()> = (|| {
                bomb_guard.record_file()?;

                if single_chunk_exact {
                    let cidx = meta.chunk_indices[0];
                    let desc = &self.dir.chunks[cidx as usize];
                    if options.verify_checksums && desc.blake3 != meta.file_blake3 {
                        return Err(ZiprError::ChecksumMismatch {
                            entry: entry.path.clone(),
                            expected: if self.is_v2 { "blake3-keyed" } else { "blake3" }.into(),
                            actual: "mismatch".into(),
                        });
                    }
                    let slice: &[u8] = if let Some(cached) = shared_ref[cidx as usize].as_deref() {
                        cached
                    } else if !desc.encrypted && desc.codec == CodecId::Store {
                        let bytes = self.source.as_bytes();
                        let start = usize::try_from(desc.offset)
                            .map_err(|_| ZiprError::CorruptHeader("zipR chunk offset overflow".into()))?;
                        let end = start
                            .checked_add(desc.packed_len as usize)
                            .ok_or_else(|| ZiprError::CorruptHeader("zipR chunk offset overflow".into()))?;
                        if end > bytes.len() {
                            return Err(ZiprError::CorruptHeader("zipR chunk truncated".into()));
                        }
                        let raw_slice = &bytes[start..end];
                        if raw_slice.len() > chunk_max_raw || raw_slice.len() != desc.raw_len as usize {
                            return Err(ZiprError::CorruptHeader(format!(
                                "zipR Store chunk #{cidx} length {} invalid for declared raw_len {} (limit {chunk_max_raw})",
                                raw_slice.len(),
                                desc.raw_len
                            )));
                        }
                        if options.verify_checksums && self.content_mac(raw_slice) != desc.blake3 {
                            return Err(ZiprError::ChecksumMismatch {
                                entry: format!("chunk#{cidx}"),
                                expected: "blake3".into(),
                                actual: "mismatch".into(),
                            });
                        }
                        raw_slice
                    } else {
                        // decode_chunk_into already verifies desc.blake3 == content_mac(dec_scratch),
                        // so checking desc.blake3 == meta.file_blake3 avoids double-hashing every byte.
                        self.decode_chunk_into(
                            cidx,
                            v1_key.as_ref(),
                            options.verify_checksums,
                            chunk_max_raw,
                            zstd_dec,
                            dec_scratch,
                        )?;
                        dec_scratch.as_slice()
                    };
                    let take = rem.min(slice.len() as u64) as usize;
                    if options.verify_checksums && take as u64 != meta.size {
                        return Err(ZiprError::CorruptHeader(format!(
                            "zipR entry '{}' truncated: expected {} bytes, got {}",
                            entry.path, meta.size, take
                        )));
                    }
                    bomb_guard.record_bytes(take as u64)?;
                    let mut out_flusher = OutputCacheFlusher::new();
                    if take as u64 >= out_flusher.threshold() {
                        let step = out_flusher.window() as usize;
                        let mut pos = 0usize;
                        while pos < take {
                            let end = (pos + step).min(take);
                            f.write_all(&slice[pos..end])?;
                            out_flusher.record_write(&f, (end - pos) as u64);
                            pos = end;
                        }
                        out_flusher.finish(&f);
                    } else {
                        f.write_all(&slice[..take])?;
                    }
                    written_total = take as u64;
                } else {
                    let mut hasher = if options.verify_checksums {
                        Some(self.file_hasher())
                    } else {
                        None
                    };
                    let large_archive = should_drop_source_cache(self.source.len(), meta.size as usize);
                    let mut out_flusher = OutputCacheFlusher::new();
                    let use_parallel =
                        meta.chunk_indices.len() >= 4 && rayon::current_num_threads() > 1;
                    if use_parallel {
                        let win = (rayon::current_num_threads() * 4).clamp(8, 32);
                        let bytes = self.source.as_bytes();
                        for batch in meta.chunk_indices.chunks(win) {
                            if rem == 0 {
                                break;
                            }
                            if options.cancel_flag.load(Ordering::Relaxed) {
                                return Err(ZiprError::Cancelled);
                            }
                            // Decode compressed/encrypted chunks in parallel while leaving
                            // cached and unencrypted Store chunks zero-copy.
                            let decoded: Vec<Result<Option<Vec<u8>>>> = batch
                                .par_iter()
                                .map_init(
                                    || self.new_zstd_decompressor(),
                                    |local_zstd, &cidx| -> Result<Option<Vec<u8>>> {
                                        let desc = self.dir.chunks.get(cidx as usize).ok_or_else(|| {
                                            ZiprError::CorruptHeader(format!(
                                                "zipR chunk index {cidx} out of bounds"
                                            ))
                                        })?;
                                        if shared_ref[cidx as usize].is_some()
                                            || (!desc.encrypted && desc.codec == CodecId::Store)
                                        {
                                            return Ok(None);
                                        }
                                        let mut out = Vec::new();
                                        // Single-pass integrity: `meta.file_blake3` authenticates
                                        // the full entry stream once in order below (v2 AEAD tag
                                        // is still checked inside decrypt_xchacha20_aad).
                                        self.decode_chunk_into(
                                            cidx,
                                            v1_key.as_ref(),
                                            false,
                                            chunk_max_raw,
                                            local_zstd,
                                            &mut out,
                                        )?;
                                        Ok(Some(out))
                                    },
                                )
                                .collect();
                            for (&cidx, item) in batch.iter().zip(decoded) {
                                if rem == 0 {
                                    break;
                                }
                                let maybe_buf = item?;
                                let desc = &self.dir.chunks[cidx as usize];
                                let mut release_range: Option<(usize, usize)> = None;
                                let chunk_slice: &[u8] = if let Some(ref buf) = maybe_buf {
                                    if large_archive {
                                        release_range =
                                            Some((desc.offset as usize, desc.packed_len as usize));
                                    }
                                    buf.as_slice()
                                } else if let Some(cached) = shared_ref[cidx as usize].as_deref() {
                                    cached
                                } else {
                                    let start = usize::try_from(desc.offset).map_err(|_| {
                                        ZiprError::CorruptHeader("zipR chunk offset overflow".into())
                                    })?;
                                    let end = start.checked_add(desc.packed_len as usize).ok_or_else(|| {
                                        ZiprError::CorruptHeader("zipR chunk offset overflow".into())
                                    })?;
                                    if end > bytes.len() {
                                        return Err(ZiprError::CorruptHeader(
                                            "zipR chunk truncated".into(),
                                        ));
                                    }
                                    let slice = &bytes[start..end];
                                    if slice.len() > chunk_max_raw || slice.len() != desc.raw_len as usize {
                                        return Err(ZiprError::CorruptHeader(format!(
                                            "zipR Store chunk #{cidx} length {} invalid for declared raw_len {} (limit {chunk_max_raw})",
                                            slice.len(),
                                            desc.raw_len
                                        )));
                                    }
                                    if large_archive {
                                        release_range = Some((start, desc.packed_len as usize));
                                    }
                                    slice
                                };
                                let take = rem.min(chunk_slice.len() as u64) as usize;
                                if let Some(h) = hasher.as_mut() {
                                    h.update(&chunk_slice[..take]);
                                }
                                bomb_guard.record_bytes(take as u64)?;
                                f.write_all(&chunk_slice[..take])?;
                                out_flusher.record_write(&f, take as u64);
                                if let Some((off, len)) = release_range {
                                    self.source.advise_dontneed(off, len);
                                }
                                rem -= take as u64;
                                written_total += take as u64;
                            }
                        }
                    } else {
                        let bytes = self.source.as_bytes();
                        for &cidx in &meta.chunk_indices {
                            if rem == 0 {
                                break;
                            }
                            if options.cancel_flag.load(Ordering::Relaxed) {
                                return Err(ZiprError::Cancelled);
                            }
                            let desc = self.dir.chunks.get(cidx as usize).ok_or_else(|| {
                                ZiprError::CorruptHeader(format!(
                                    "zipR chunk index {cidx} out of bounds"
                                ))
                            })?;
                            let mut release_range: Option<(usize, usize)> = None;
                            let chunk_slice: &[u8] = if let Some(cached) = shared_ref[cidx as usize].as_deref() {
                                cached
                            } else if !desc.encrypted && desc.codec == CodecId::Store {
                                let start = usize::try_from(desc.offset).map_err(|_| {
                                    ZiprError::CorruptHeader("zipR chunk offset overflow".into())
                                })?;
                                let end = start.checked_add(desc.packed_len as usize).ok_or_else(|| {
                                    ZiprError::CorruptHeader("zipR chunk offset overflow".into())
                                })?;
                                if end > bytes.len() {
                                    return Err(ZiprError::CorruptHeader(
                                        "zipR chunk truncated".into(),
                                    ));
                                }
                                let slice = &bytes[start..end];
                                if slice.len() > chunk_max_raw || slice.len() != desc.raw_len as usize {
                                    return Err(ZiprError::CorruptHeader(format!(
                                        "zipR Store chunk #{cidx} length {} invalid for declared raw_len {} (limit {chunk_max_raw})",
                                        slice.len(),
                                        desc.raw_len
                                    )));
                                }
                                if large_archive {
                                    release_range = Some((start, desc.packed_len as usize));
                                }
                                slice
                            } else {
                                self.decode_chunk_into(
                                    cidx,
                                    v1_key.as_ref(),
                                    false,
                                    chunk_max_raw,
                                    zstd_dec,
                                    dec_scratch,
                                )?;
                                if large_archive {
                                    release_range =
                                        Some((desc.offset as usize, desc.packed_len as usize));
                                }
                                dec_scratch.as_slice()
                            };
                            let take = rem.min(chunk_slice.len() as u64) as usize;
                            if let Some(h) = hasher.as_mut() {
                                h.update(&chunk_slice[..take]);
                            }
                            bomb_guard.record_bytes(take as u64)?;
                            f.write_all(&chunk_slice[..take])?;
                            out_flusher.record_write(&f, take as u64);
                            if let Some((off, len)) = release_range {
                                self.source.advise_dontneed(off, len);
                            }
                            rem -= take as u64;
                            written_total += take as u64;
                        }
                    }

                    out_flusher.finish(&f);

                    if options.verify_checksums {
                        if rem > 0 {
                            return Err(ZiprError::CorruptHeader(format!(
                                "zipR entry '{}' truncated: expected {} bytes, got {}",
                                entry.path,
                                meta.size,
                                meta.size - rem
                            )));
                        }
                        if let Some(h) = hasher
                            && *h.finalize().as_bytes() != meta.file_blake3
                        {
                            return Err(ZiprError::ChecksumMismatch {
                                entry: entry.path.clone(),
                                expected: if self.is_v2 { "blake3-keyed" } else { "blake3" }.into(),
                                actual: "mismatch".into(),
                            });
                        }
                    }
                }
                Ok(())
            })();

            if let Err(error) = stream_result {
                drop(f);
                if created_new {
                    let _ = fs::remove_file(&opened_path);
                }
                return Err(error);
            }

            #[cfg(unix)]
            if needs_fchmod
                && let Some(mode) = req_mode
            {
                set_file_permissions_safe(&f, mode);
            }
            set_file_mtime_safe(&f, entry.modified_unix);
            if let Some(guard) = temp_guard {
                guard.commit(f, false)?;
            }

            let done_b = processed_bytes.fetch_add(written_total, Ordering::Relaxed) + written_total;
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

        if has_duplicate_target_paths(&file_targets) {
            let mut zstd_dec = self.new_zstd_decompressor();
            let mut dec_scratch = Vec::with_capacity(256 * 1024);
            for (entry, target_ref) in &file_targets {
                write_one(&mut zstd_dec, &mut dec_scratch, entry, target_ref)?;
            }
        } else {
            file_targets
                .par_iter()
                .map_init(
                    || (self.new_zstd_decompressor(), Vec::with_capacity(256 * 1024)),
                    |(zstd_dec, dec_scratch), (entry, target_ref)| {
                        write_one(zstd_dec, dec_scratch, entry, target_ref)
                    },
                )
                .collect::<Result<Vec<()>>>()?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use zipr_core::ConflictPolicy;

    fn fast_kdf_opts(password: &str) -> ZiprPackOptions {
        ZiprPackOptions {
            password: Some(password.to_string()),
            kdf_m_cost_kib: 4096,
            kdf_t_cost: 1,
            kdf_p_cost: 1,
            ..Default::default()
        }
    }

    fn unique_temp_dir(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "zipr_fmt_{tag}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    #[test]
    fn roundtrip_dedup_and_encrypted_zipr() {
        let shared = b"identical deduplicated chunk payload! ".repeat(500);
        let inputs = vec![
            ZiprInputFile {
                vfs_path: "a/one.txt".into(),
                is_dir: false,
                modified_unix: Some(1_700_000_000),
                permissions: Some(0o644),
                data: shared.clone(),
            },
            ZiprInputFile {
                vfs_path: "b/two.txt".into(),
                is_dir: false,
                modified_unix: Some(1_700_000_000),
                permissions: Some(0o644),
                data: shared.clone(),
            },
            ZiprInputFile {
                vfs_path: "dir".into(),
                is_dir: true,
                modified_unix: None,
                permissions: Some(0o755),
                data: Vec::new(),
            },
        ];

        let opts = fast_kdf_opts("zipR-secret!");
        let encoded = encode_zipr_bytes(&inputs, &opts).unwrap();

        assert!(matches!(
            ZiprContainer::open_with_password(
                ArchiveSource::from_bytes("test.zipr", encoded.clone()),
                None
            ),
            Err(ZiprError::PasswordRequired)
        ));
        assert!(matches!(
            ZiprContainer::open_with_password(
                ArchiveSource::from_bytes("test.zipr", encoded.clone()),
                Some("wrong")
            ),
            Err(ZiprError::InvalidPassword)
        ));
        let container = ZiprContainer::open_with_password(
            ArchiveSource::from_bytes("test.zipr", encoded),
            Some("zipR-secret!"),
        )
        .unwrap();

        assert_eq!(container.dir.chunks.len(), 1, "dedup should keep 1 unique chunk");
        let dec = container.read_entry_bytes(1, None, None).unwrap();
        assert_eq!(dec, shared);
    }

    #[test]
    fn zipr_v2_encrypted_hides_directory_filenames_and_plaintext_hashes() {
        let secret_name = "top_secret_filename.txt";
        let secret_data = b"classified payload".to_vec();
        let password = "correct horse battery staple";
        let inputs = vec![ZiprInputFile {
            vfs_path: secret_name.into(),
            is_dir: false,
            modified_unix: None,
            permissions: Some(0o644),
            data: secret_data.clone(),
        }];
        let opts = fast_kdf_opts(password);

        let encoded = encode_zipr_bytes(&inputs, &opts).unwrap();
        assert_eq!(&encoded[0..6], ZIPR_HEADER_MAGIC_V2);
        assert_eq!(
            &encoded[encoded.len() - 64..encoded.len() - 58],
            ZIPR_FOOTER_MAGIC_V2
        );
        assert!(
            !encoded
                .windows(secret_name.len())
                .any(|w| w == secret_name.as_bytes()),
            "encrypted archive must not leak entry paths"
        );
        assert!(
            !encoded
                .windows(32)
                .any(|w| w == blake3_hash(&secret_data)),
            "encrypted archive must not leak plaintext BLAKE3 digests"
        );

        assert!(matches!(
            ZiprContainer::open_with_password(
                ArchiveSource::from_bytes("secret.zipr", encoded.clone()),
                None
            ),
            Err(ZiprError::PasswordRequired)
        ));
        assert!(matches!(
            ZiprContainer::open_with_password(
                ArchiveSource::from_bytes("secret.zipr", encoded.clone()),
                Some("wrong")
            ),
            Err(ZiprError::InvalidPassword)
        ));

        let container = ZiprContainer::open_with_password(
            ArchiveSource::from_bytes("secret.zipr", encoded),
            Some(password),
        )
        .unwrap();
        assert_eq!(
            container.read_entry_bytes(0, None, None).unwrap(),
            secret_data
        );
        assert!(
            container.entries()[0].blake3.is_none(),
            "v2 keyed MACs must not be surfaced as plaintext BLAKE3"
        );

        // The streaming on-disk writer must give the same guarantees.
        let tmp = unique_temp_dir("v2_hides");
        fs::create_dir_all(&tmp).unwrap();
        let src = tmp.join(secret_name);
        fs::write(&src, &secret_data).unwrap();
        let dest = tmp.join("secret.zipr");
        write_zipr_archive_streaming(
            &dest,
            &[ZiprPackSource {
                source_path: src,
                vfs_path: secret_name.into(),
                is_dir: false,
                modified_unix: None,
                permissions: Some(0o644),
                size_hint: None,
            }],
            &opts,
        )
        .unwrap();
        let streamed = fs::read(&dest).unwrap();
        assert_eq!(&streamed[0..6], ZIPR_HEADER_MAGIC_V2);
        assert!(
            !streamed
                .windows(secret_name.len())
                .any(|w| w == secret_name.as_bytes()),
            "streamed encrypted archive must not leak entry paths"
        );
        assert!(
            !streamed
                .windows(32)
                .any(|w| w == blake3_hash(&secret_data)),
            "streamed encrypted archive must not leak plaintext BLAKE3 digests"
        );
        let streamed_container = ZiprContainer::open_with_password(
            ArchiveSource::from_bytes("secret.zipr", streamed),
            Some(password),
        )
        .unwrap();
        assert_eq!(
            streamed_container.read_entry_bytes(0, None, None).unwrap(),
            secret_data
        );
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn zipr_v2_nonces_are_unique_and_non_deterministic() {
        let inputs = vec![ZiprInputFile {
            vfs_path: "payload.bin".into(),
            is_dir: false,
            modified_unix: None,
            permissions: None,
            data: b"same payload twice".repeat(64),
        }];
        let opts = fast_kdf_opts("deterministic? never");
        let a = encode_zipr_bytes(&inputs, &opts).unwrap();
        let b = encode_zipr_bytes(&inputs, &opts).unwrap();

        assert_ne!(a, b);
        assert_ne!(a[8..24], b[8..24], "salts must differ per archive");
        assert_ne!(
            a[36..60],
            b[36..60],
            "directory nonces must differ per archive"
        );

        let dir_offset_a =
            u64::from_le_bytes(a[a.len() - 56..a.len() - 48].try_into().unwrap()) as usize;
        let dir_offset_b =
            u64::from_le_bytes(b[b.len() - 56..b.len() - 48].try_into().unwrap()) as usize;
        assert_eq!(
            a[HEADER_SIZE..dir_offset_a].len(),
            b[HEADER_SIZE..dir_offset_b].len()
        );
        assert_ne!(
            a[HEADER_SIZE..dir_offset_a],
            b[HEADER_SIZE..dir_offset_b],
            "chunk ciphertexts must differ even for identical plaintext"
        );
    }

    #[test]
    fn zipr_v2_header_aad_and_chunk_tamper_rejected() {
        let inputs = vec![ZiprInputFile {
            vfs_path: "secret.bin".into(),
            is_dir: false,
            modified_unix: None,
            permissions: None,
            data: b"classified payload".to_vec(),
        }];
        let password = "tamper-me-not";
        let encoded = encode_zipr_bytes(&inputs, &fast_kdf_opts(password)).unwrap();

        // Reserved header byte is covered by the directory AEAD AAD.
        let mut header_tampered = encoded.clone();
        header_tampered[7] ^= 0xFF;
        assert!(matches!(
            ZiprContainer::open_with_password(
                ArchiveSource::from_bytes("h.zipr", header_tampered),
                Some(password)
            ),
            Err(ZiprError::InvalidPassword)
        ));

        // A tampered chunk payload must NOT be reported as a bad password.
        let mut chunk_tampered = encoded;
        chunk_tampered[HEADER_SIZE + 2] ^= 0xFF;
        let container = ZiprContainer::open_with_password(
            ArchiveSource::from_bytes("c.zipr", chunk_tampered),
            Some(password),
        )
        .unwrap();
        let err = container.read_entry_bytes(0, None, None).unwrap_err();
        assert!(
            matches!(err, ZiprError::ChecksumMismatch { .. }),
            "chunk tamper must surface as ChecksumMismatch, got {err:?}"
        );
    }

    #[test]
    fn zipr_v2_default_kdf_meets_owasp() {
        let defaults = ZiprPackOptions::default();
        assert!(
            defaults.kdf_m_cost_kib >= 65_536,
            "Argon2id memory cost must exceed the OWASP 19 MiB floor"
        );
        assert!(defaults.kdf_t_cost >= 3);
        assert!(defaults.kdf_p_cost >= 1);
    }

    #[test]
    fn zipr_edge_cases_empty_multichunk_unicode_conflict_and_corruption() {
        let base_tmp = std::env::temp_dir().join(format!(
            "zipr_fmt_edge_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&base_tmp);
        fs::create_dir_all(&base_tmp).unwrap();
        let multi_chunk: Vec<u8> = (0..(2 * 1024 * 1024 + 777))
            .map(|i| ((i * 31) ^ (i >> 5)) as u8)
            .collect();
        let inputs = vec![
            ZiprInputFile {
                vfs_path: "empty.bin".into(),
                is_dir: false,
                modified_unix: None,
                permissions: Some(0o644),
                data: Vec::new(),
            },
            ZiprInputFile {
                vfs_path: "empty_dir".into(),
                is_dir: true,
                modified_unix: None,
                permissions: Some(0o755),
                data: Vec::new(),
            },
            ZiprInputFile {
                vfs_path: "日本語/café_🚀.txt".into(),
                is_dir: false,
                modified_unix: None,
                permissions: Some(0o644),
                data: b"unicode-payload".to_vec(),
            },
            ZiprInputFile {
                vfs_path: "big/span.bin".into(),
                is_dir: false,
                modified_unix: None,
                permissions: Some(0o644),
                data: multi_chunk.clone(),
            },
        ];

        let encoded = encode_zipr_bytes(&inputs, &ZiprPackOptions::default()).unwrap();
        let c = ZiprContainer::open(ArchiveSource::from_bytes("edge.zipr", encoded.clone())).unwrap();
        assert_eq!(c.read_entry_bytes(0, None, None).unwrap(), b"");
        assert_eq!(c.read_entry_bytes(2, None, None).unwrap(), b"unicode-payload");
        assert_eq!(c.read_entry_bytes(3, None, None).unwrap(), multi_chunk);

        let out = base_tmp.join("out");
        let sum = c.extract_to(&ExtractOptions::new(&out), None).unwrap();
        assert_eq!(sum.files_extracted, 3);
        assert!(out.join("empty_dir").is_dir());
        assert_eq!(fs::read(out.join("empty.bin")).unwrap(), b"");
        assert_eq!(fs::read(out.join("日本語/café_🚀.txt")).unwrap(), b"unicode-payload");
        assert_eq!(fs::read(out.join("big/span.bin")).unwrap(), multi_chunk);

        // Verify ConflictPolicy::Skip preserves sentinel and ConflictPolicy::Rename keeps both
        fs::write(out.join("日本語/café_🚀.txt"), b"keep-existing").unwrap();
        let mut skip_opts = ExtractOptions::new(&out);
        skip_opts.conflict = ConflictPolicy::Skip;
        let skip_sum = c.extract_to(&skip_opts, None).unwrap();
        assert_eq!(skip_sum.skipped, 3);
        assert_eq!(
            fs::read(out.join("日本語/café_🚀.txt")).unwrap(),
            b"keep-existing"
        );

        let mut ren_opts = ExtractOptions::new(&out);
        ren_opts.conflict = ConflictPolicy::Rename;
        c.extract_to(&ren_opts, None).unwrap();
        assert!(out.join("日本語/café_🚀 (1).txt").exists());

        // Single-bit flip in chunk payload must be caught by BLAKE3 verification
        let mut corrupt = encoded;
        corrupt[HEADER_SIZE + 12] ^= 0x5A;
        let c_bad = ZiprContainer::open(ArchiveSource::from_bytes("bad.zipr", corrupt)).unwrap();
        assert!(c_bad.extract_to(&ExtractOptions::new(base_tmp.join("bad")), None).is_err());

        // Malicious ZDIR with u32::MAX chunk_count / entry_count / cidx_len must cleanly return Err without OOM
        let mut zdir_boom = Vec::from(&b"ZDIR"[..]);
        zdir_boom.extend_from_slice(&u32::MAX.to_le_bytes());
        zdir_boom.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(decode_binary_dir(&zdir_boom).is_err());

        // Valid 0-chunk/1-entry ZDIR claiming u32::MAX chunk_indices must fail cleanly
        let mut zdir_cidx_boom = Vec::from(&b"ZDIR"[..]);
        zdir_cidx_boom.extend_from_slice(&0u32.to_le_bytes());
        zdir_cidx_boom.extend_from_slice(&1u32.to_le_bytes());
        zdir_cidx_boom.extend_from_slice(&0u64.to_le_bytes()); // id
        zdir_cidx_boom.extend_from_slice(&1u32.to_le_bytes()); // path_len
        zdir_cidx_boom.push(b'a');
        zdir_cidx_boom.push(0); // is_dir
        zdir_cidx_boom.extend_from_slice(&0u64.to_le_bytes()); // size
        zdir_cidx_boom.push(0); // mtime none
        zdir_cidx_boom.push(0); // perms none
        zdir_cidx_boom.extend_from_slice(&[0u8; 32]); // blake3
        zdir_cidx_boom.extend_from_slice(&u32::MAX.to_le_bytes()); // malicious cidx_len
        assert!(decode_binary_dir(&zdir_cidx_boom).is_err());

        let _ = fs::remove_dir_all(&base_tmp);
    }

    #[test]
    fn write_entry_to_streams_and_enforces_bomb_limits() {
        let payload = b"streaming-zipr-entry-payload-".repeat(20_000); // ~580 KiB
        let encoded = encode_zipr_bytes(
            &[ZiprInputFile {
                vfs_path: "big.bin".into(),
                is_dir: false,
                modified_unix: None,
                permissions: None,
                data: payload.clone(),
            }],
            &ZiprPackOptions {
                chunk_size: 128 * 1024,
                ..Default::default()
            },
        )
        .unwrap();
        let c = ZiprContainer::open(ArchiveSource::from_bytes("s.zipr", encoded)).unwrap();

        let mut out = Vec::new();
        let written = c
            .write_entry_to(0, None, &zipr_core::BombLimits::default(), None, &mut out)
            .unwrap();
        assert_eq!(written, payload.len() as u64);
        assert_eq!(out, payload);

        let mut capped_out = Vec::new();
        let limits = zipr_core::BombLimits {
            max_total_bytes: Some(256 * 1024),
            ..Default::default()
        };
        let err = c
            .write_entry_to(0, None, &limits, None, &mut capped_out)
            .unwrap_err();
        assert!(err.to_string().contains("bomb limit"), "unexpected err: {err}");
        assert!(capped_out.len() <= 256 * 1024);
    }

    #[test]
    fn read_single_entry_fast_matches_full_open_v1_v2_and_detects_tamper() {
        let multi_chunk: Vec<u8> = (0..(300 * 1024usize))
            .map(|i| ((i * 37) ^ (i >> 3)) as u8)
            .collect();
        let inputs = vec![
            ZiprInputFile {
                vfs_path: "a/empty.bin".into(),
                is_dir: false,
                modified_unix: None,
                permissions: Some(0o644),
                data: Vec::new(),
            },
            ZiprInputFile {
                vfs_path: "dir_only".into(),
                is_dir: true,
                modified_unix: None,
                permissions: Some(0o755),
                data: Vec::new(),
            },
            ZiprInputFile {
                vfs_path: "pkg/nested/café.txt".into(),
                is_dir: false,
                modified_unix: Some(1_700_000_000),
                permissions: Some(0o640),
                data: b"fast-tail-seek-unicode-payload".to_vec(),
            },
            ZiprInputFile {
                vfs_path: "tail/multi.bin".into(),
                is_dir: false,
                modified_unix: None,
                permissions: Some(0o644),
                data: multi_chunk.clone(),
            },
        ];

        // 1) Unencrypted v1
        let v1_bytes = encode_zipr_bytes(
            &inputs,
            &ZiprPackOptions {
                chunk_size: 128 * 1024,
                ..Default::default()
            },
        )
        .unwrap();
        let v1_src = ArchiveSource::from_bytes("v1.zipr", v1_bytes.clone());
        let (e_exact, d_exact) =
            ZiprContainer::read_single_entry_fast(&v1_src, "tail/multi.bin", None, None)
                .unwrap()
                .unwrap();
        assert_eq!(e_exact.path, "tail/multi.bin");
        assert_eq!(d_exact, multi_chunk);

        let (e_base, d_base) =
            ZiprContainer::read_single_entry_fast(&v1_src, "café.txt", None, None)
                .unwrap()
                .unwrap();
        assert_eq!(e_base.path, "pkg/nested/café.txt");
        assert_eq!(d_base, b"fast-tail-seek-unicode-payload");

        let (_, d_trunc) =
            ZiprContainer::read_single_entry_fast(&v1_src, "tail/multi.bin", None, Some(1024))
                .unwrap()
                .unwrap();
        assert_eq!(d_trunc, &multi_chunk[..1024]);

        assert!(
            ZiprContainer::read_single_entry_fast(&v1_src, "does/not/exist.txt", None, None)
                .unwrap()
                .is_none()
        );

        let (e_empty, d_empty) =
            ZiprContainer::read_single_entry_fast(&v1_src, "a/empty.bin", None, None)
                .unwrap()
                .unwrap();
        assert_eq!(e_empty.size, 0);
        assert!(d_empty.is_empty());

        // Tampered chunk must fail verification loudly
        let full_c = ZiprContainer::open(ArchiveSource::from_bytes("v1.zipr", v1_bytes.clone())).unwrap();
        let last_chunk_meta = full_c.dir.chunks.last().unwrap();
        let flip_off = (last_chunk_meta.offset as usize) + (last_chunk_meta.packed_len as usize) / 2;
        let mut bad_chunk = v1_bytes;
        bad_chunk[flip_off] ^= 0xFF;
        let bad_src = ArchiveSource::from_bytes("bad.zipr", bad_chunk);
        assert!(matches!(
            ZiprContainer::read_single_entry_fast(&bad_src, "tail/multi.bin", None, None),
            Err(ZiprError::ChecksumMismatch { .. } | ZiprError::Codec { .. })
        ));

        // 2) Encrypted v2
        let pw = "fast-path-v2-pw";
        let v2_bytes = encode_zipr_bytes(
            &inputs,
            &ZiprPackOptions {
                chunk_size: 128 * 1024,
                password: Some(pw.to_string()),
                kdf_m_cost_kib: 4096,
                kdf_t_cost: 1,
                kdf_p_cost: 1,
                ..Default::default()
            },
        )
        .unwrap();
        let v2_src = ArchiveSource::from_bytes("v2.zipr", v2_bytes);
        assert!(matches!(
            ZiprContainer::read_single_entry_fast(&v2_src, "tail/multi.bin", None, None),
            Err(ZiprError::PasswordRequired)
        ));
        let (_, d_v2) =
            ZiprContainer::read_single_entry_fast(&v2_src, "tail/multi.bin", Some(pw), None)
                .unwrap()
                .unwrap();
        assert_eq!(d_v2, multi_chunk);
    }

    #[test]
    fn verify_all_enforces_bomb_limits_and_unique_packed_ratio() {
        let base_tmp = unique_temp_dir("verify_bomb");
        fs::create_dir_all(&base_tmp).unwrap();

        // 1) Highly compressible single-file archive (1 MiB of zeros, 64 KiB chunks).
        let zero_payload = vec![0u8; 1024 * 1024];
        let zero_bytes = encode_zipr_bytes(
            &[ZiprInputFile {
                vfs_path: "zeros.log".into(),
                is_dir: false,
                modified_unix: None,
                permissions: None,
                data: zero_payload.clone(),
            }],
            &ZiprPackOptions {
                chunk_size: 64 * 1024,
                ..Default::default()
            },
        )
        .unwrap();
        let zero_c =
            ZiprContainer::open(ArchiveSource::from_bytes("zeros.zipr", zero_bytes.clone()))
                .unwrap();

        let strict_limits = BombLimits {
            max_compression_ratio: Some(250.0),
            ratio_check_min_bytes: 256 * 1024,
            ..Default::default()
        };
        let err = zero_c
            .verify_all_with_limits(None, &strict_limits)
            .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("decompression bomb"), "unexpected err: {msg}");
        assert!(msg.contains("--max-ratio 0"), "missing hint: {msg}");

        let mut ext_opts = ExtractOptions::new(base_tmp.join("out_zero"));
        ext_opts.bomb_limits = strict_limits;
        let ext_err = zero_c.extract_to(&ext_opts, None).unwrap_err();
        assert!(
            ext_err.to_string().contains("decompression bomb"),
            "extract_to mismatch: {ext_err}"
        );

        let unlimited = BombLimits {
            max_compression_ratio: None,
            ..Default::default()
        };
        assert_eq!(
            zero_c.verify_all_with_limits(None, &unlimited).unwrap(),
            (1, zero_payload.len() as u64)
        );

        let byte_cap = BombLimits {
            max_total_bytes: Some(256 * 1024),
            max_compression_ratio: None,
            ..Default::default()
        };
        assert!(
            zero_c
                .verify_all_with_limits(None, &byte_cap)
                .unwrap_err()
                .to_string()
                .contains("bomb limit")
        );

        // 2) Intra-file incompressible dedup bomb: 16 identical pseudo-random 64 KiB blocks.
        let mut state = 0x2545_F491_4F6C_DD1Du64;
        let mut block = vec![0u8; 64 * 1024];
        for b in &mut block {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            *b = (state.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 56) as u8;
        }
        let mut dedup_payload = Vec::with_capacity(block.len() * 16);
        for _ in 0..16 {
            dedup_payload.extend_from_slice(&block);
        }
        let dedup_bytes = encode_zipr_bytes(
            &[ZiprInputFile {
                vfs_path: "dedup_bomb.bin".into(),
                is_dir: false,
                modified_unix: None,
                permissions: None,
                data: dedup_payload.clone(),
            }],
            &ZiprPackOptions {
                chunk_size: 64 * 1024,
                deduplicate: true,
                ..Default::default()
            },
        )
        .unwrap();
        let dedup_c =
            ZiprContainer::open(ArchiveSource::from_bytes("dedup.zipr", dedup_bytes.clone()))
                .unwrap();
        assert_eq!(dedup_c.dir.chunks.len(), 1);
        assert!(dedup_c.entries()[0].packed_size > 15 * 64 * 1024);
        assert!(dedup_c.entry_unique_packed_size(&dedup_c.dir.entries[0]) < 70 * 1024);

        let dedup_limits = BombLimits {
            max_compression_ratio: Some(10.0),
            ratio_check_min_bytes: 256 * 1024,
            ..Default::default()
        };
        assert!(
            dedup_c
                .verify_all_with_limits(None, &dedup_limits)
                .unwrap_err()
                .to_string()
                .contains("decompression bomb")
        );
        let mut dedup_ext = ExtractOptions::new(base_tmp.join("out_dedup"));
        dedup_ext.bomb_limits = dedup_limits;
        assert!(
            dedup_c
                .extract_to(&dedup_ext, None)
                .unwrap_err()
                .to_string()
                .contains("decompression bomb")
        );
        assert_eq!(
            dedup_c.verify_all_with_limits(None, &unlimited).unwrap(),
            (1, dedup_payload.len() as u64)
        );

        let _ = fs::remove_dir_all(&base_tmp);
    }

    #[test]
    fn archive_size_and_stats_total_packed_match_container_bytes() {
        // 1) Deduped single file: stats().total_packed must not over-report shared chunk refs.
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut block = vec![0u8; 64 * 1024];
        for b in &mut block {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            *b = (state.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 56) as u8;
        }
        let mut repeated = Vec::with_capacity(block.len() * 8);
        for _ in 0..8 {
            repeated.extend_from_slice(&block);
        }
        let dedup_bytes = encode_zipr_bytes(
            &[ZiprInputFile {
                vfs_path: "rep.bin".into(),
                is_dir: false,
                modified_unix: None,
                permissions: None,
                data: repeated,
            }],
            &ZiprPackOptions {
                chunk_size: 64 * 1024,
                deduplicate: true,
                ..Default::default()
            },
        )
        .unwrap();
        let dedup_c =
            ZiprContainer::open(ArchiveSource::from_bytes("rep.zipr", dedup_bytes.clone()))
                .unwrap();
        assert_eq!(dedup_c.archive_size(), Some(dedup_bytes.len() as u64));
        assert_eq!(dedup_c.stats().total_packed, dedup_bytes.len() as u64);
        assert!(dedup_c.stats().total_packed < dedup_c.entries()[0].packed_size);

        // 2) Many small files (with Zstd dictionary overhead when trained): must include ZDIR/dict bytes.
        let many_inputs: Vec<ZiprInputFile> = (0..120)
            .map(|i| ZiprInputFile {
                vfs_path: format!("logs/service_{i:03}.jsonl"),
                is_dir: false,
                modified_unix: None,
                permissions: None,
                data: format!(
                    "{{\"ts\":\"2026-01-01T00:00:{:02}Z\",\"service\":\"telemetry-ingest\",\"level\":\"info\",\"req_id\":\"{:08x}\",\"status\":200,\"msg\":\"accepted event batch\"}}\n",
                    i % 60,
                    (i as u32).wrapping_mul(2654435761u32)
                )
                .repeat(24)
                .into_bytes(),
            })
            .collect();
        let dict_bytes = encode_zipr_bytes(
            &many_inputs,
            &ZiprPackOptions {
                codec: CodecId::Zstd,
                use_zstd_dict: true,
                ..Default::default()
            },
        )
        .unwrap();
        let dict_c =
            ZiprContainer::open(ArchiveSource::from_bytes("logs.zipr", dict_bytes.clone()))
                .unwrap();
        let entry_packed_sum: u64 = dict_c
            .entries()
            .iter()
            .filter(|e| !e.is_dir)
            .fold(0u64, |acc, e| acc.saturating_add(e.packed_size));
        assert_eq!(dict_c.archive_size(), Some(dict_bytes.len() as u64));
        assert_eq!(dict_c.stats().total_packed, dict_bytes.len() as u64);
        assert!(dict_c.stats().total_packed > entry_packed_sum);

        // 3) Empty archive edge case.
        let empty_bytes = encode_zipr_bytes(&[], &ZiprPackOptions::default()).unwrap();
        let empty_c =
            ZiprContainer::open(ArchiveSource::from_bytes("empty.zipr", empty_bytes.clone()))
                .unwrap();
        assert_eq!(empty_c.archive_size(), Some(empty_bytes.len() as u64));
        assert_eq!(empty_c.stats().total_packed, empty_bytes.len() as u64);
        assert_eq!(empty_c.verify_all(None).unwrap(), (0, 0));
    }

    fn build_raw_v1_zipr(packed_dir: &[u8], payload: &[u8], entry_count: u64) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(HEADER_SIZE + payload.len() + packed_dir.len() + FOOTER_SIZE);
        let mut header = [0u8; HEADER_SIZE];
        header[0..6].copy_from_slice(ZIPR_HEADER_MAGIC);
        header[6] = FLAG_BINARY_DIR;
        out.extend_from_slice(&header);
        out.extend_from_slice(payload);
        let dir_offset = out.len() as u64;
        let dir_len = packed_dir.len() as u64;
        let dir_hash = blake3_hash(packed_dir);
        out.extend_from_slice(packed_dir);
        let mut footer = [0u8; FOOTER_SIZE];
        footer[0..6].copy_from_slice(ZIPR_FOOTER_MAGIC);
        footer[8..16].copy_from_slice(&dir_offset.to_le_bytes());
        footer[16..24].copy_from_slice(&dir_len.to_le_bytes());
        footer[24..32].copy_from_slice(&entry_count.to_le_bytes());
        footer[32..64].copy_from_slice(&dir_hash);
        out.extend_from_slice(&footer);
        out
    }

    fn build_custom_v1_zipr(dir: &ZiprDirectory, payload: &[u8]) -> Vec<u8> {
        let dir_bin = encode_binary_dir(dir).unwrap();
        let packed_dir = compress_bytes(CodecId::Zstd, &dir_bin, 3).unwrap();
        build_raw_v1_zipr(&packed_dir, payload, dir.entries.len() as u64)
    }

    fn zstd_zeros(len: usize) -> Vec<u8> {
        let mut enc = zstd::stream::write::Encoder::new(Vec::new(), 1).unwrap();
        let zeros = vec![0u8; 64 * 1024];
        let mut rem = len;
        while rem > 0 {
            let take = rem.min(zeros.len());
            enc.write_all(&zeros[..take]).unwrap();
            rem -= take;
        }
        enc.finish().unwrap()
    }

    fn assert_no_temp_files(dir: &Path) {
        for item in fs::read_dir(dir).unwrap() {
            let name = item.unwrap().file_name();
            assert!(
                !name.to_string_lossy().starts_with(".zipr-tmp-"),
                "stray temp file left behind: {name:?}"
            );
        }
    }

    #[test]
    fn dir_zstd_bomb_rejected_on_open_and_fast_read() {
        let packed_dir = zstd_zeros(MAX_ZIPR_DIR_BYTES + 1024 * 1024);
        let archive = build_raw_v1_zipr(&packed_dir, &[], 0);
        let src = ArchiveSource::from_bytes("dirbomb.zipr", archive);

        let err_open = match ZiprContainer::open(src.clone()) {
            Ok(_) => panic!("expected dir bomb open to fail"),
            Err(e) => e,
        };
        assert!(
            matches!(err_open, ZiprError::CorruptHeader(_)),
            "expected CorruptHeader on open, got {err_open:?}"
        );

        let err_fast = ZiprContainer::read_single_entry_fast(&src, "a", None, None).unwrap_err();
        assert!(
            matches!(err_fast, ZiprError::CorruptHeader(_)),
            "expected CorruptHeader on fast read, got {err_fast:?}"
        );
    }

    #[test]
    fn chunk_raw_len_bomb_rejected_before_decode() {
        let tmp = unique_temp_dir("chunk_raw_len_bomb");
        fs::create_dir_all(&tmp).unwrap();

        // 1) raw_len above MAX_ZIPR_CHUNK_RAW_LEN is rejected on open and fast read.
        let tiny_zstd = compress_bytes(CodecId::Zstd, &[0u8; 64], 3).unwrap();
        let oversized_dir = ZiprDirectory {
            chunks: vec![ZiprChunkDesc {
                blake3: [0u8; 32],
                offset: HEADER_SIZE as u64,
                packed_len: tiny_zstd.len() as u32,
                raw_len: (MAX_ZIPR_CHUNK_RAW_LEN + 1024) as u32,
                codec: CodecId::Zstd,
                encrypted: false,
                nonce: [0u8; 24],
                uses_dict: false,
            }],
            entries: vec![ZiprEntryMeta {
                id: 0,
                path: "a".into(),
                is_dir: false,
                size: 1,
                modified_unix: None,
                permissions: None,
                file_blake3: blake3_hash(&[0u8]),
                chunk_indices: vec![0],
            }],
            zstd_dict: None,
        };
        let oversized_src = ArchiveSource::from_bytes(
            "oversized.zipr",
            build_custom_v1_zipr(&oversized_dir, &tiny_zstd),
        );
        assert!(matches!(
            ZiprContainer::open(oversized_src.clone()),
            Err(ZiprError::CorruptHeader(_))
        ));
        assert!(matches!(
            ZiprContainer::read_single_entry_fast(&oversized_src, "a", None, Some(8)),
            Err(ZiprError::CorruptHeader(_))
        ));

        // 2) Sub-cap raw_len (16 MiB) for a 1-byte entry is rejected under --max-bytes 1.
        let bomb_raw = 16 * 1024 * 1024usize;
        let bomb_packed = zstd_zeros(bomb_raw);
        let mut h = blake3::Hasher::new();
        let zeros = vec![0u8; 64 * 1024];
        let mut rem = bomb_raw;
        while rem > 0 {
            let take = rem.min(zeros.len());
            h.update(&zeros[..take]);
            rem -= take;
        }
        let bomb_dir = ZiprDirectory {
            chunks: vec![ZiprChunkDesc {
                blake3: *h.finalize().as_bytes(),
                offset: HEADER_SIZE as u64,
                packed_len: bomb_packed.len() as u32,
                raw_len: bomb_raw as u32,
                codec: CodecId::Zstd,
                encrypted: false,
                nonce: [0u8; 24],
                uses_dict: false,
            }],
            entries: vec![ZiprEntryMeta {
                id: 0,
                path: "a".into(),
                is_dir: false,
                size: 1,
                modified_unix: None,
                permissions: None,
                file_blake3: blake3_hash(&[0u8]),
                chunk_indices: vec![0],
            }],
            zstd_dict: None,
        };
        let c = ZiprContainer::open(ArchiveSource::from_bytes(
            "chunkbomb.zipr",
            build_custom_v1_zipr(&bomb_dir, &bomb_packed),
        ))
        .unwrap();
        let strict = BombLimits {
            max_total_bytes: Some(1),
            max_compression_ratio: Some(250.0),
            ..Default::default()
        };
        assert!(
            c.verify_all_with_limits(None, &strict)
                .unwrap_err()
                .to_string()
                .contains("bomb limit")
        );
        let mut streamed = Vec::new();
        assert!(
            c.write_entry_to(0, None, &strict, None, &mut streamed)
                .unwrap_err()
                .to_string()
                .contains("bomb limit")
        );
        assert!(streamed.is_empty());

        let out_dir = tmp.join("out");
        let mut ext_opts = ExtractOptions::new(&out_dir);
        ext_opts.bomb_limits = strict;
        assert!(
            c.extract_to(&ext_opts, None)
                .unwrap_err()
                .to_string()
                .contains("bomb limit")
        );
        assert!(!out_dir.join("a").exists());

        // Also rejected when only max_compression_ratio is set (no max_total_bytes).
        let ratio_only = BombLimits {
            max_total_bytes: None,
            max_compression_ratio: Some(250.0),
            ..Default::default()
        };
        assert!(
            c.verify_all_with_limits(None, &ratio_only)
                .unwrap_err()
                .to_string()
                .contains("decompression bomb")
        );
        let mut ratio_streamed = Vec::new();
        assert!(
            c.write_entry_to(0, None, &ratio_only, None, &mut ratio_streamed)
                .unwrap_err()
                .to_string()
                .contains("decompression bomb")
        );
        let mut ratio_ext = ExtractOptions::new(&out_dir);
        ratio_ext.bomb_limits = ratio_only;
        assert!(
            c.extract_to(&ratio_ext, None)
                .unwrap_err()
                .to_string()
                .contains("decompression bomb")
        );
        let chunkbomb_src = ArchiveSource::from_bytes(
            "chunkbomb_fast.zipr",
            build_custom_v1_zipr(&bomb_dir, &bomb_packed),
        );
        assert!(
            ZiprContainer::read_single_entry_fast(&chunkbomb_src, "a", None, Some(8))
                .unwrap_err()
                .to_string()
                .contains("decompression bomb")
        );
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn integrity_and_truncation_enforced_across_all_readers() {
        let tmp = unique_temp_dir("integrity_all");
        fs::create_dir_all(&tmp).unwrap();

        // 1) integrity.zipr: chunk "AAAA" (raw_len=4), entry size=2, wrong file_blake3=blake3("BB").
        let int_dir = ZiprDirectory {
            chunks: vec![ZiprChunkDesc {
                blake3: blake3_hash(b"AAAA"),
                offset: HEADER_SIZE as u64,
                packed_len: 4,
                raw_len: 4,
                codec: CodecId::Store,
                encrypted: false,
                nonce: [0u8; 24],
                uses_dict: false,
            }],
            entries: vec![ZiprEntryMeta {
                id: 0,
                path: "a".into(),
                is_dir: false,
                size: 2,
                modified_unix: None,
                permissions: None,
                file_blake3: blake3_hash(b"BB"),
                chunk_indices: vec![0],
            }],
            zstd_dict: None,
        };
        let int_src =
            ArchiveSource::from_bytes("integrity.zipr", build_custom_v1_zipr(&int_dir, b"AAAA"));
        let int_c = ZiprContainer::open(int_src.clone()).unwrap();
        assert!(matches!(
            int_c.verify_all(None),
            Err(ZiprError::ChecksumMismatch { .. })
        ));
        assert!(matches!(
            int_c.extract_to(&ExtractOptions::new(tmp.join("int")), None),
            Err(ZiprError::ChecksumMismatch { .. })
        ));
        let mut out = Vec::new();
        assert!(matches!(
            int_c.write_entry_to(0, None, &BombLimits::default(), None, &mut out),
            Err(ZiprError::ChecksumMismatch { .. })
        ));
        assert!(matches!(
            int_c.read_entry_bytes(0, None, None),
            Err(ZiprError::ChecksumMismatch { .. })
        ));
        assert!(matches!(
            int_c.read_entry_bytes(0, None, Some(8)),
            Err(ZiprError::ChecksumMismatch { .. })
        ));
        assert!(matches!(
            ZiprContainer::read_single_entry_fast(&int_src, "a", None, Some(8)),
            Err(ZiprError::ChecksumMismatch { .. })
        ));

        // 2) Prefix hash match (file_blake3=blake3("AA")) succeeds across all readers.
        let mut ok_dir = int_dir;
        ok_dir.entries[0].file_blake3 = blake3_hash(b"AA");
        let ok_src =
            ArchiveSource::from_bytes("integrity_ok.zipr", build_custom_v1_zipr(&ok_dir, b"AAAA"));
        let ok_c = ZiprContainer::open(ok_src.clone()).unwrap();
        assert_eq!(ok_c.verify_all(None).unwrap(), (1, 2));
        assert_eq!(ok_c.read_entry_bytes(0, None, Some(8)).unwrap(), b"AA");
        let (_, fast_ok) = ZiprContainer::read_single_entry_fast(&ok_src, "a", None, Some(8))
            .unwrap()
            .unwrap();
        assert_eq!(fast_ok, b"AA");
        let mut ok_stream = Vec::new();
        assert_eq!(
            ok_c.write_entry_to(0, None, &BombLimits::default(), None, &mut ok_stream)
                .unwrap(),
            2
        );
        assert_eq!(ok_stream, b"AA");

        // 3) truncated.zipr: chunk "AA" (raw_len=2), entry declares size=5.
        let trunc_dir = ZiprDirectory {
            chunks: vec![ZiprChunkDesc {
                blake3: blake3_hash(b"AA"),
                offset: HEADER_SIZE as u64,
                packed_len: 2,
                raw_len: 2,
                codec: CodecId::Store,
                encrypted: false,
                nonce: [0u8; 24],
                uses_dict: false,
            }],
            entries: vec![ZiprEntryMeta {
                id: 0,
                path: "a".into(),
                is_dir: false,
                size: 5,
                modified_unix: None,
                permissions: None,
                file_blake3: blake3_hash(b"AAAAA"),
                chunk_indices: vec![0],
            }],
            zstd_dict: None,
        };
        let trunc_src =
            ArchiveSource::from_bytes("truncated.zipr", build_custom_v1_zipr(&trunc_dir, b"AA"));
        let trunc_c = ZiprContainer::open(trunc_src.clone()).unwrap();
        assert!(matches!(
            trunc_c.verify_all(None),
            Err(ZiprError::CorruptHeader(_))
        ));
        assert!(matches!(
            trunc_c.extract_to(&ExtractOptions::new(tmp.join("trunc")), None),
            Err(ZiprError::CorruptHeader(_))
        ));
        let mut trunc_out = Vec::new();
        assert!(matches!(
            trunc_c.write_entry_to(0, None, &BombLimits::default(), None, &mut trunc_out),
            Err(ZiprError::CorruptHeader(_))
        ));
        assert!(trunc_out.is_empty());
        assert!(matches!(
            trunc_c.read_entry_bytes(0, None, Some(99)),
            Err(ZiprError::CorruptHeader(_))
        ));
        assert!(matches!(
            ZiprContainer::read_single_entry_fast(&trunc_src, "a", None, Some(99)),
            Err(ZiprError::CorruptHeader(_))
        ));

        // 4) Empty entry with forged file_blake3 must fail across all readers.
        let empty_dir = ZiprDirectory {
            chunks: Vec::new(),
            entries: vec![ZiprEntryMeta {
                id: 0,
                path: "e".into(),
                is_dir: false,
                size: 0,
                modified_unix: None,
                permissions: None,
                file_blake3: [0xAA; 32],
                chunk_indices: Vec::new(),
            }],
            zstd_dict: None,
        };
        let empty_src =
            ArchiveSource::from_bytes("bad_empty.zipr", build_custom_v1_zipr(&empty_dir, &[]));
        let empty_c = ZiprContainer::open(empty_src.clone()).unwrap();
        assert!(matches!(
            empty_c.verify_all(None),
            Err(ZiprError::ChecksumMismatch { .. })
        ));
        assert!(matches!(
            empty_c.extract_to(&ExtractOptions::new(tmp.join("empty")), None),
            Err(ZiprError::ChecksumMismatch { .. })
        ));
        let mut empty_out = Vec::new();
        assert!(matches!(
            empty_c.write_entry_to(0, None, &BombLimits::default(), None, &mut empty_out),
            Err(ZiprError::ChecksumMismatch { .. })
        ));
        assert!(matches!(
            empty_c.read_entry_bytes(0, None, None),
            Err(ZiprError::ChecksumMismatch { .. })
        ));
        assert!(matches!(
            ZiprContainer::read_single_entry_fast(&empty_src, "e", None, None),
            Err(ZiprError::ChecksumMismatch { .. })
        ));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn atomic_writers_preserve_existing_dest_on_error() {
        let tmp = unique_temp_dir("atomic_writer");
        fs::create_dir_all(&tmp).unwrap();
        let src_ok = tmp.join("a.bin");
        fs::write(&src_ok, vec![0x42u8; 200_000]).unwrap();
        let src_missing = tmp.join("does_not_exist.bin");
        let dest = tmp.join("existing.zipr");
        let sentinel = b"old archive contents must survive\n";
        fs::write(&dest, sentinel).unwrap();

        assert!(
            write_zipr_archive_streaming(
                &dest,
                &[
                    ZiprPackSource {
                        source_path: src_ok,
                        vfs_path: "a.bin".into(),
                        is_dir: false,
                        modified_unix: None,
                        permissions: None,
                        size_hint: None,
                    },
                    ZiprPackSource {
                        source_path: src_missing,
                        vfs_path: "missing.bin".into(),
                        is_dir: false,
                        modified_unix: None,
                        permissions: None,
                        size_hint: None,
                    },
                ],
                &ZiprPackOptions::default(),
            )
            .is_err()
        );
        assert_eq!(fs::read(&dest).unwrap(), sentinel);
        assert_no_temp_files(&tmp);

        // Failing write_zipr_archive must also leave existing dest untouched.
        let bad_opts = ZiprPackOptions {
            password: Some("pw".into()),
            kdf_m_cost_kib: 512 * 1024,
            ..Default::default()
        };
        assert!(
            write_zipr_archive(
                &dest,
                &[ZiprInputFile {
                    vfs_path: "x.txt".into(),
                    is_dir: false,
                    modified_unix: None,
                    permissions: None,
                    data: b"new".to_vec(),
                }],
                &bad_opts,
            )
            .is_err()
        );
        assert_eq!(fs::read(&dest).unwrap(), sentinel);
        assert_no_temp_files(&tmp);

        // Valid write_zipr_archive atomically replaces dest and leaves no temp file.
        write_zipr_archive(
            &dest,
            &[ZiprInputFile {
                vfs_path: "x.txt".into(),
                is_dir: false,
                modified_unix: None,
                permissions: None,
                data: b"new archive payload".to_vec(),
            }],
            &ZiprPackOptions::default(),
        )
        .unwrap();
        let c = ZiprContainer::open(ArchiveSource::from_bytes("existing.zipr", fs::read(&dest).unwrap()))
            .unwrap();
        assert_eq!(c.read_entry_bytes(0, None, None).unwrap(), b"new archive payload");
        assert_no_temp_files(&tmp);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn extract_overwrite_preserves_existing_target_on_chunk_mac_failure() {
        let tmp = unique_temp_dir("atomic_overwrite");
        let out_dir = tmp.join("out");
        fs::create_dir_all(&out_dir).unwrap();
        let target = out_dir.join("a.txt");
        let original = b"PRECIOUS ORIGINAL DATA";
        fs::write(&target, original).unwrap();

        // desc.blake3 == meta.file_blake3 passes preliminary check; payload fails chunk MAC.
        let bad_dir = ZiprDirectory {
            chunks: vec![ZiprChunkDesc {
                blake3: blake3_hash(b"hello"),
                offset: HEADER_SIZE as u64,
                packed_len: 5,
                raw_len: 5,
                codec: CodecId::Store,
                encrypted: false,
                nonce: [0u8; 24],
                uses_dict: false,
            }],
            entries: vec![ZiprEntryMeta {
                id: 0,
                path: "a.txt".into(),
                is_dir: false,
                size: 5,
                modified_unix: None,
                permissions: None,
                file_blake3: blake3_hash(b"hello"),
                chunk_indices: vec![0],
            }],
            zstd_dict: None,
        };
        let bad_c = ZiprContainer::open(ArchiveSource::from_bytes(
            "overwrite.zipr",
            build_custom_v1_zipr(&bad_dir, b"heXlo"),
        ))
        .unwrap();
        let mut opts = ExtractOptions::new(&out_dir);
        opts.conflict = ConflictPolicy::Overwrite;
        assert!(matches!(
            bad_c.extract_to(&opts, None),
            Err(ZiprError::ChecksumMismatch { .. })
        ));
        assert_eq!(fs::read(&target).unwrap(), original);
        assert_no_temp_files(&out_dir);

        // Valid overwrite atomically replaces target and leaves no temp file.
        let ok_bytes = encode_zipr_bytes(
            &[ZiprInputFile {
                vfs_path: "a.txt".into(),
                is_dir: false,
                modified_unix: None,
                permissions: None,
                data: b"hello".to_vec(),
            }],
            &ZiprPackOptions::default(),
        )
        .unwrap();
        let ok_c = ZiprContainer::open(ArchiveSource::from_bytes("ok.zipr", ok_bytes)).unwrap();
        ok_c.extract_to(&opts, None).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"hello");
        assert_no_temp_files(&out_dir);

        let _ = fs::remove_dir_all(&tmp);
    }
}
