use std::io::{Read, Write};
use std::time::Instant;

use bzip2::Compression as BzLevel;
use bzip2::read::BzDecoder;
use bzip2::write::BzEncoder;
use flate2::{
    Compression as FlateLevel, Compress, Decompress, FlushCompress, FlushDecompress, Status,
    read::{DeflateDecoder, MultiGzDecoder, ZlibDecoder},
    write::{DeflateEncoder, GzEncoder},
};
use lzma_rust2::{Lzma2Reader, LzmaOptions, LzmaReader, LzmaWriter, XzOptions, XzReader, XzWriter};
use zipr_core::{CodecId, Result, ZiprError};

/// Maximum single upfront speculative allocation from untrusted header metadata (64 MiB).
pub const MAX_PREALLOC_CAP: usize = 64 * 1024 * 1024;
/// Hard ceiling on uncompressed stream output per entry/blob to block zip/codec bombs (2 GiB).
pub const MAX_DECOMPRESS_LIMIT: usize = 2 * 1024 * 1024 * 1024;

#[inline]
pub fn bounded_prealloc(input_len: usize, expected: Option<usize>) -> usize {
    let ratio_cap = input_len.saturating_mul(256).max(4096);
    match expected {
        Some(exp) => exp.min(ratio_cap).min(MAX_PREALLOC_CAP),
        None => input_len.saturating_mul(3).clamp(256, MAX_PREALLOC_CAP),
    }
}

#[inline]
fn read_to_end_bounded<R: Read>(reader: R, out: &mut Vec<u8>, codec: &str, limit: usize) -> Result<()> {
    let capped = limit.min(MAX_DECOMPRESS_LIMIT);
    let mut limited = reader.take((capped as u64).saturating_add(1));
    limited.read_to_end(out)?;
    if out.len() > capped {
        out.clear();
        return Err(ZiprError::Codec {
            codec: codec.into(),
            message: format!("decompressed output exceeds safety limit ({capped} bytes)"),
        });
    }
    Ok(())
}

/// Zero-allocation raw Deflate decompression into a caller-owned reusable scratch buffer.
/// Starts from `bounded_prealloc` so untrusted tiny inputs cannot trigger OOM preallocation,
/// while keeping the reusable `zlib-rs` context active even when genuine compression ratios
/// exceed 256:1 (e.g., repetitive logs, JSON, or nested archive shards).
/// Enforces exact output length when `expected_size` is `Some(exp)`.
#[inline]
pub fn decompress_raw_deflate_into(
    input: &[u8],
    expected_size: Option<usize>,
    dec: &mut Decompress,
    out: &mut Vec<u8>,
) -> Result<()> {
    decompress_raw_deflate_inner(input, expected_size, true, dec, out)
}

#[inline]
fn decompress_raw_deflate_inner(
    input: &[u8],
    expected_size: Option<usize>,
    exact: bool,
    dec: &mut Decompress,
    out: &mut Vec<u8>,
) -> Result<()> {
    out.clear();
    if expected_size == Some(0) {
        return Ok(());
    }
    let prealloc = bounded_prealloc(input.len(), expected_size);
    if out.capacity() < prealloc {
        out.reserve(prealloc - out.capacity());
    }
    if let Some(cap) = expected_size {
        let limit = cap.saturating_add(1024).min(MAX_DECOMPRESS_LIMIT);
        let growth_cap = cap.min(MAX_DECOMPRESS_LIMIT);
        dec.reset(false);
        let mut in_off = 0usize;
        let mut last_status;
        let mut used_pad = false;
        loop {
            let prev_in = dec.total_in();
            let prev_out = out.len();
            let status = dec
                .decompress_vec(&input[in_off..], out, FlushDecompress::Finish)
                .map_err(|e| ZiprError::Codec {
                    codec: "Deflate(zlib-rs)".into(),
                    message: e.to_string(),
                })?;
            last_status = status;
            let consumed = dec.total_in().saturating_sub(prev_in) as usize;
            let produced = out.len().saturating_sub(prev_out);
            in_off = in_off.saturating_add(consumed);
            if matches!(status, Status::StreamEnd) {
                if exact && out.len() != cap {
                    let got = out.len();
                    out.clear();
                    return Err(ZiprError::Codec {
                        codec: "Deflate(zlib-rs)".into(),
                        message: format!(
                            "decompressed size mismatch: expected {cap} bytes, got {got}"
                        ),
                    });
                }
                return Ok(());
            }
            if matches!(status, Status::Ok) && out.len() < limit && (consumed > 0 || produced > 0) {
                if out.len() == out.capacity() && out.len() < growth_cap {
                    let extra = out.capacity().max(4096).min(growth_cap - out.len());
                    out.reserve(extra);
                }
                continue;
            }
            if matches!(status, Status::BufError) && out.len() < growth_cap {
                if out.len() == out.capacity() {
                    let extra = out.capacity().max(4096).min(growth_cap - out.len());
                    out.reserve(extra);
                    continue;
                }
                if !used_pad {
                    used_pad = true;
                    out.reserve(growth_cap.saturating_sub(out.len()).clamp(64, 65536));
                    continue;
                }
            }
            break;
        }
        // Only fall back when output outgrew speculative cap; otherwise surface truncation.
        if out.len() < cap {
            let got = out.len();
            let out_cap = out.capacity();
            out.clear();
            return Err(ZiprError::Codec {
                codec: "Deflate(zlib-rs)".into(),
                message: format!(
                    "truncated or corrupt Deflate stream (status={last_status:?}, got={got}/{cap}, cap={out_cap}, in={in_off}/{})",
                    input.len()
                ),
            });
        }
        out.clear();
    }

    let limit = expected_size
        .map(|s| s.saturating_add(1024).min(MAX_DECOMPRESS_LIMIT))
        .unwrap_or(MAX_DECOMPRESS_LIMIT);
    let reader = DeflateDecoder::new(input);
    read_to_end_bounded(reader, out, "Deflate(zlib-rs)", limit)?;
    if exact
        && let Some(exp) = expected_size
        && out.len() != exp
    {
        let got = out.len();
        out.clear();
        return Err(ZiprError::Codec {
            codec: "Deflate(zlib-rs)".into(),
            message: format!("decompressed size mismatch: expected {exp} bytes, got {got}"),
        });
    }
    Ok(())
}

/// Fast raw Deflate decompression backed by SIMD `zlib-rs` (via `flate2`), pre-allocating
/// safely using `bounded_prealloc` so untrusted sizes cannot trigger OOM.
/// Treats `expected_size` as an upper-bound hint so callers with loose caps (e.g. QCOW2
/// compressed clusters) can zero-pad or validate length themselves.
#[inline]
pub fn decompress_raw_deflate(input: &[u8], expected_size: Option<usize>) -> Result<Vec<u8>> {
    if expected_size == Some(0) {
        return Ok(Vec::new());
    }
    let cap = bounded_prealloc(input.len(), expected_size);
    let mut out = Vec::with_capacity(cap);
    let mut dec = Decompress::new(false);
    decompress_raw_deflate_inner(input, expected_size, false, &mut dec, &mut out)?;
    Ok(out)
}

/// Reusable raw Deflate compression using a caller-owned `flate2::Compress` context.
#[inline]
pub fn compress_raw_deflate_into(
    input: &[u8],
    comp: &mut Compress,
    out: &mut Vec<u8>,
) -> Result<()> {
    out.clear();
    if input.is_empty() {
        out.extend_from_slice(&[0x03, 0x00]);
        return Ok(());
    }
    comp.reset();
    let est = input.len() / 2 + 64;
    if out.capacity() < est {
        out.reserve(est - out.capacity());
    }
    let mut in_off = 0usize;
    loop {
        let prev_in = comp.total_in();
        let prev_out = out.len();
        let status = comp
            .compress_vec(&input[in_off..], out, FlushCompress::Finish)
            .map_err(|e| ZiprError::Codec {
                codec: "Deflate(zlib-rs)".into(),
                message: e.to_string(),
            })?;
        let consumed = comp.total_in().saturating_sub(prev_in) as usize;
        in_off = in_off.saturating_add(consumed);
        if matches!(status, Status::StreamEnd) {
            break;
        }
        if out.capacity() == out.len() {
            out.reserve(input.len().saturating_sub(in_off).max(1024));
        } else if consumed == 0 && out.len() == prev_out {
            return Err(ZiprError::Codec {
                codec: "Deflate(zlib-rs)".into(),
                message: "Deflate compressor made no forward progress".into(),
            });
        }
    }
    Ok(())
}

/// Fast raw Deflate compression backed by `zlib-rs` for parallel ZIP packing.
#[inline]
pub fn compress_raw_deflate(input: &[u8], level: u32) -> Result<Vec<u8>> {
    if input.is_empty() {
        // Valid empty raw Deflate block (BFINAL=1, BTYPE=00 stored empty block: 0x03, 0x00)
        return Ok(vec![0x03, 0x00]);
    }
    let mut comp = Compress::new(FlateLevel::new(level.clamp(1, 9)), false);
    let mut out = Vec::with_capacity(input.len() / 2 + 64);
    compress_raw_deflate_into(input, &mut comp, &mut out)?;
    Ok(out)
}

/// Reusable Zstd compressor context wrapper so multi-core chunk encoding avoids
/// allocating a new `ZSTD_CCtx` or re-zeroing destination buffers per chunk.
/// Optionally holds a second prepared context loaded with a trained dictionary,
/// so dictionary preparation happens once per worker rather than per chunk.
pub struct ZstdBulkCompressor {
    inner: Option<zstd::bulk::Compressor<'static>>,
    dict_inner: Option<zstd::bulk::Compressor<'static>>,
    dictionary: Option<Vec<u8>>,
    level: u32,
    scratch: Vec<u8>,
}

impl ZstdBulkCompressor {
    pub fn new(level: u32) -> Self {
        let lvl = (level as i32).clamp(1, 22);
        Self {
            inner: zstd::bulk::Compressor::new(lvl).ok(),
            dict_inner: None,
            dictionary: None,
            level,
            scratch: Vec::new(),
        }
    }

    /// Builds a reusable compressor with a prepared dictionary context (and an
    /// ordinary context for non-dictionary chunks so both can share one worker).
    pub fn with_dictionary(level: u32, dictionary: &[u8]) -> Result<Self> {
        let lvl = (level as i32).clamp(1, 22);
        let dict_comp = zstd::bulk::Compressor::with_dictionary(lvl, dictionary).map_err(|e| {
            ZiprError::Codec {
                codec: "Zstd".into(),
                message: format!("invalid Zstd dictionary: {e}"),
            }
        })?;
        Ok(Self {
            inner: zstd::bulk::Compressor::new(lvl).ok(),
            dict_inner: Some(dict_comp),
            dictionary: Some(dictionary.to_vec()),
            level,
            scratch: Vec::new(),
        })
    }

    #[inline]
    pub fn has_dictionary(&self) -> bool {
        self.dict_inner.is_some()
    }
}

/// Reusable Zstd decompressor context wrapper so parallel extraction avoids
/// allocating a new `ZSTD_DCtx` or re-zeroing destination buffers per chunk.
pub struct ZstdBulkDecompressor {
    inner: Option<zstd::bulk::Decompressor<'static>>,
    dict_inner: Option<zstd::bulk::Decompressor<'static>>,
    dictionary: Option<Vec<u8>>,
}

impl Default for ZstdBulkDecompressor {
    fn default() -> Self {
        Self::new()
    }
}

impl ZstdBulkDecompressor {
    pub fn new() -> Self {
        Self {
            inner: zstd::bulk::Decompressor::new().ok(),
            dict_inner: None,
            dictionary: None,
        }
    }

    /// Builds a reusable decompressor with a prepared dictionary context. The
    /// dictionary is loaded once per worker/container operation, keeping chunk
    /// decode O(1) even for small-file dictionary archives.
    pub fn with_dictionary(dictionary: &[u8]) -> Result<Self> {
        let dict_dec =
            zstd::bulk::Decompressor::with_dictionary(dictionary).map_err(|e| {
                ZiprError::Codec {
                    codec: "Zstd".into(),
                    message: format!("invalid Zstd dictionary: {e}"),
                }
            })?;
        Ok(Self {
            inner: zstd::bulk::Decompressor::new().ok(),
            dict_inner: Some(dict_dec),
            dictionary: Some(dictionary.to_vec()),
        })
    }
}

/// Reusable Zstd compression backed by caller-owned `ZstdBulkCompressor`.
/// Compresses without a dictionary; use [`compress_zstd_into_with_dict`] for
/// chunks flagged as dictionary-compressed.
#[inline]
pub fn compress_zstd_into(
    comp: &mut ZstdBulkCompressor,
    input: &[u8],
    out: &mut Vec<u8>,
) -> Result<()> {
    compress_zstd_into_with_dict(comp, input, out, false)
}

/// Reusable Zstd compression with an optional prepared dictionary context.
#[inline]
pub fn compress_zstd_into_with_dict(
    comp: &mut ZstdBulkCompressor,
    input: &[u8],
    out: &mut Vec<u8>,
    use_dict: bool,
) -> Result<()> {
    let bound = input.len().saturating_add(input.len() >> 7).saturating_add(512);
    if comp.scratch.len() < bound {
        comp.scratch.resize(bound, 0);
    }
    if use_dict {
        if let Some(c) = comp.dict_inner.as_mut()
            && let Ok(written) = c.compress_to_buffer(input, &mut comp.scratch[..bound])
        {
            out.clear();
            out.extend_from_slice(&comp.scratch[..written]);
            return Ok(());
        }
        let lvl = (comp.level as i32).clamp(1, 22);
        let dictionary = comp.dictionary.as_deref().ok_or_else(|| ZiprError::Codec {
            codec: "Zstd".into(),
            message: "missing Zstd dictionary on compressor".into(),
        })?;
        let mut enc = zstd::stream::write::Encoder::with_dictionary(Vec::new(), lvl, dictionary)
            .map_err(|e| ZiprError::Codec {
                codec: "Zstd".into(),
                message: e.to_string(),
            })?;
        enc.write_all(input)?;
        let encoded = enc.finish().map_err(|e| ZiprError::Codec {
            codec: "Zstd".into(),
            message: e.to_string(),
        })?;
        out.clear();
        out.extend_from_slice(&encoded);
        return Ok(());
    }
    if let Some(c) = comp.inner.as_mut()
        && let Ok(written) = c.compress_to_buffer(input, &mut comp.scratch[..bound])
    {
        out.clear();
        out.extend_from_slice(&comp.scratch[..written]);
        return Ok(());
    }
    let lvl = (comp.level as i32).clamp(1, 22);
    *out = zstd::stream::encode_all(input, lvl).map_err(|e| ZiprError::Codec {
        codec: "Zstd".into(),
        message: e.to_string(),
    })?;
    Ok(())
}

/// Non-frame magic prefix for raw LZ4 blocks stored inside `.zipr` chunks.
/// Standard LZ4 frames start with `0x04 0x22 0x4D 0x18`, so decoders remain 100%
/// backwards compatible with legacy `.zipr` archives and `.tar.lz4` streams.
pub const ZIPR_LZ4_BLOCK_MAGIC: &[u8; 4] = b"ZRL4";

/// Fast LZ4 raw-block compression into a caller-owned reusable buffer, prefixed
/// with `ZIPR_LZ4_BLOCK_MAGIC`. Eliminates frame headers, linked-block history buffers,
/// and redundant XXH32 hashing for `.zipr` chunks (already authenticated by BLAKE3).
#[inline]
pub fn compress_lz4_block_into(input: &[u8], out: &mut Vec<u8>) -> Result<()> {
    let max_len = lz4_flex::block::get_maximum_output_size(input.len());
    let needed = 4usize.checked_add(max_len).ok_or_else(|| ZiprError::Codec {
        codec: "LZ4".into(),
        message: "input too large for LZ4 block compression".into(),
    })?;
    if out.len() < needed {
        out.resize(needed, 0);
    }
    out[..4].copy_from_slice(ZIPR_LZ4_BLOCK_MAGIC);
    let written = lz4_flex::block::compress_into(input, &mut out[4..needed]).map_err(|e| {
        ZiprError::Codec {
            codec: "LZ4".into(),
            message: e.to_string(),
        }
    })?;
    out.truncate(4 + written);
    Ok(())
}

/// Fast bounded LZ4 decompression directly into a caller-owned reusable buffer.
/// Uses single-call `lz4_flex::block::decompress_into` for `ZIPR_LZ4_BLOCK_MAGIC`
/// chunks and falls back cleanly to `lz4_flex::frame::FrameDecoder` for standard
/// LZ4 frames while strictly enforcing `MAX_DECOMPRESS_LIMIT` and `expected_size`.
#[inline]
pub fn decompress_lz4_into(
    input: &[u8],
    expected_size: Option<usize>,
    out: &mut Vec<u8>,
) -> Result<()> {
    if expected_size == Some(0) {
        out.clear();
        return Ok(());
    }
    if let Some(block_input) = input.strip_prefix(ZIPR_LZ4_BLOCK_MAGIC) {
        let exp = expected_size.ok_or_else(|| ZiprError::Codec {
            codec: "LZ4".into(),
            message: "raw LZ4 block requires known uncompressed length".into(),
        })?;
        if exp > MAX_DECOMPRESS_LIMIT {
            return Err(ZiprError::Codec {
                codec: "LZ4".into(),
                message: format!("decompressed output exceeds safety limit ({MAX_DECOMPRESS_LIMIT} bytes)"),
            });
        }
        let max_plausible = block_input
            .len()
            .saturating_mul(256)
            .saturating_add(4096)
            .min(MAX_DECOMPRESS_LIMIT);
        if exp > max_plausible {
            return Err(ZiprError::Codec {
                codec: "LZ4".into(),
                message: format!(
                    "claimed ZRL4 block size ({exp} bytes) exceeds plausible bound ({max_plausible} bytes from {} compressed bytes)",
                    block_input.len()
                ),
            });
        }
        if out.len() < exp {
            out.resize(exp, 0);
        }
        let written = lz4_flex::block::decompress_into(block_input, &mut out[..exp]).map_err(|e| {
            ZiprError::Codec {
                codec: "LZ4".into(),
                message: e.to_string(),
            }
        })?;
        if written != exp {
            out.clear();
            return Err(ZiprError::Codec {
                codec: "LZ4".into(),
                message: format!(
                    "ZRL4 block decompressed size mismatch: expected {exp} bytes, got {written}"
                ),
            });
        }
        out.truncate(written);
        return Ok(());
    }
    let limit = expected_size
        .map(|s| s.saturating_add(1024).min(MAX_DECOMPRESS_LIMIT))
        .unwrap_or(MAX_DECOMPRESS_LIMIT);
    let prealloc = bounded_prealloc(input.len(), expected_size);
    let initial_cap = match expected_size {
        Some(exp) if exp <= 2 * 1024 * 1024 => exp.min(prealloc.max(out.capacity().min(2 * 1024 * 1024))),
        _ => prealloc,
    };
    let mut dec = lz4_flex::frame::FrameDecoder::new(input);
    let mut pos = 0usize;
    let mut target = initial_cap.clamp(64 * 1024, limit.saturating_add(1).max(64 * 1024));
    if out.len() < target {
        out.resize(target, 0);
    }
    loop {
        if pos == out.len() {
            if pos > limit {
                out.clear();
                return Err(ZiprError::Codec {
                    codec: "LZ4".into(),
                    message: format!("decompressed output exceeds safety limit ({limit} bytes)"),
                });
            }
            let next = target.saturating_mul(2).min(limit.saturating_add(1));
            target = if next <= pos { pos.saturating_add(1) } else { next };
            out.resize(target, 0);
        }
        match dec.read(&mut out[pos..]) {
            Ok(0) => {
                if let Some(exp) = expected_size
                    && pos != exp
                {
                    out.clear();
                    return Err(ZiprError::Codec {
                        codec: "LZ4".into(),
                        message: format!(
                            "LZ4 frame decompressed size mismatch: expected {exp} bytes, got {pos}"
                        ),
                    });
                }
                out.truncate(pos);
                return Ok(());
            }
            Ok(n) => {
                pos += n;
                if pos > limit {
                    out.clear();
                    return Err(ZiprError::Codec {
                        codec: "LZ4".into(),
                        message: format!("decompressed output exceeds safety limit ({limit} bytes)"),
                    });
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                out.clear();
                return Err(ZiprError::Codec {
                    codec: "LZ4".into(),
                    message: e.to_string(),
                });
            }
        }
    }
}

/// Reusable Zstd decompression backed by caller-owned `ZstdBulkDecompressor`.
/// Decompresses directly into `out` (zero scratch-to-out memcpy) and safely retries with a
/// bounded cap up to 2 MiB when a legitimate frame compresses beyond 256:1.
#[inline]
pub fn decompress_zstd_into(
    dec: &mut ZstdBulkDecompressor,
    input: &[u8],
    expected_size: Option<usize>,
    out: &mut Vec<u8>,
) -> Result<()> {
    decompress_zstd_into_with_dict(dec, input, expected_size, false, out)
}

/// Reusable Zstd decompression with optional Zstd dictionary support. When
/// `use_dict` is true the prepared dictionary context initialized once on `dec`
/// is used for both the fast bulk path and the bounded streaming fallback.
#[inline]
pub fn decompress_zstd_into_with_dict(
    dec: &mut ZstdBulkDecompressor,
    input: &[u8],
    expected_size: Option<usize>,
    use_dict: bool,
    out: &mut Vec<u8>,
) -> Result<()> {
    if expected_size == Some(0) {
        out.clear();
        return Ok(());
    }
    if use_dict && dec.dictionary.is_none() {
        return Err(ZiprError::Codec {
            codec: "Zstd".into(),
            message: "chunk requires a Zstd dictionary but archive has none".into(),
        });
    }
    const MAX_FAST_ZSTD_BUF: usize = 2 * 1024 * 1024;
    let effective_expected = expected_size.or_else(|| {
        zstd::zstd_safe::get_frame_content_size(input)
            .ok()
            .flatten()
            .and_then(|s| usize::try_from(s).ok())
            .filter(|&s| s <= MAX_PREALLOC_CAP)
    });
    let prealloc = bounded_prealloc(input.len(), effective_expected);
    if let Some(cap) = effective_expected
        && cap <= MAX_FAST_ZSTD_BUF
    {
        let active = if use_dict {
            dec.dict_inner.as_mut()
        } else {
            dec.inner.as_mut()
        };
        if let Some(d) = active {
            let mut try_cap = cap.min(prealloc.max(out.capacity().min(MAX_FAST_ZSTD_BUF)));
            loop {
                if out.len() < try_cap {
                    out.resize(try_cap, 0);
                }
                match d.decompress_to_buffer(input, &mut out[..try_cap]) {
                    Ok(written) => {
                        out.truncate(written);
                        return Ok(());
                    }
                    Err(e) if try_cap < cap && e.to_string().contains("too small") => {
                        try_cap = (try_cap.saturating_mul(4)).min(cap);
                        continue;
                    }
                    Err(_) => break,
                }
            }
        }
    }
    out.clear();
    let limit = expected_size
        .map(|s| s.saturating_add(1024).min(MAX_DECOMPRESS_LIMIT))
        .unwrap_or(MAX_DECOMPRESS_LIMIT);
    let decoder = if use_dict {
        let dictionary = dec.dictionary.as_deref().ok_or_else(|| ZiprError::Codec {
            codec: "Zstd".into(),
            message: "chunk requires a Zstd dictionary but archive has none".into(),
        })?;
        zstd::stream::read::Decoder::with_dictionary(std::io::BufReader::new(input), dictionary)
    } else {
        zstd::stream::read::Decoder::new(input)
    }
    .map_err(|e| ZiprError::Codec {
        codec: "Zstd".into(),
        message: e.to_string(),
    })?;
    read_to_end_bounded(decoder, out, "Zstd", limit)
}

/// Reusable Zstd compression backed by caller-owned `zstd::bulk::Compressor` (`ZSTD_CCtx`).
#[inline]
pub fn compress_zstd_with(
    comp: &mut zstd::bulk::Compressor<'_>,
    input: &[u8],
    level: u32,
) -> Result<Vec<u8>> {
    let bound = input.len().saturating_add(input.len() >> 7).saturating_add(512);
    let mut out = vec![0u8; bound];
    match comp.compress_to_buffer(input, &mut out) {
        Ok(written) => {
            out.truncate(written);
            Ok(out)
        }
        Err(_) => {
            let lvl = (level as i32).clamp(1, 22);
            zstd::stream::encode_all(input, lvl).map_err(|e| ZiprError::Codec {
                codec: "Zstd".into(),
                message: e.to_string(),
            })
        }
    }
}

/// Reusable Zstd decompression backed by caller-owned `zstd::bulk::Decompressor` (`ZSTD_DCtx`).
#[inline]
pub fn decompress_zstd_with(
    dec: &mut zstd::bulk::Decompressor<'_>,
    input: &[u8],
    expected_size: Option<usize>,
) -> Result<Vec<u8>> {
    if expected_size == Some(0) {
        return Ok(Vec::new());
    }
    const MAX_FAST_ZSTD_BUF: usize = 2 * 1024 * 1024;
    let prealloc = bounded_prealloc(input.len(), expected_size);
    if let Some(cap) = expected_size
        && cap <= MAX_FAST_ZSTD_BUF
    {
        let mut try_cap = cap.min(prealloc);
        let mut out = vec![0u8; try_cap];
        loop {
            match dec.decompress_to_buffer(input, &mut out[..try_cap]) {
                Ok(written) => {
                    out.truncate(written);
                    return Ok(out);
                }
                Err(e) if try_cap < cap && e.to_string().contains("too small") => {
                    try_cap = (try_cap.saturating_mul(4)).min(cap);
                    out.resize(try_cap, 0);
                    continue;
                }
                Err(_) => break,
            }
        }
    }
    let mut out = Vec::with_capacity(prealloc);
    let limit = expected_size
        .map(|s| s.saturating_add(1024).min(MAX_DECOMPRESS_LIMIT))
        .unwrap_or(MAX_DECOMPRESS_LIMIT);
    let decoder = zstd::stream::read::Decoder::new(input).map_err(|e| ZiprError::Codec {
        codec: "Zstd".into(),
        message: e.to_string(),
    })?;
    read_to_end_bounded(decoder, &mut out, "Zstd", limit)?;
    Ok(out)
}

pub fn compress_bytes(codec: CodecId, input: &[u8], level: u32) -> Result<Vec<u8>> {
    match codec {
        CodecId::Store => Ok(input.to_vec()),
        CodecId::Zstd => {
            let mut comp = ZstdBulkCompressor::new(level);
            let mut out = Vec::new();
            compress_zstd_into(&mut comp, input, &mut out)?;
            Ok(out)
        }
        CodecId::Deflate => {
            let mut enc = DeflateEncoder::new(
                Vec::with_capacity(input.len() / 2 + 64),
                FlateLevel::new(level.clamp(1, 9)),
            );
            enc.write_all(input)?;
            Ok(enc.finish()?)
        }
        CodecId::Bzip2 => {
            let mut enc = BzEncoder::new(Vec::new(), BzLevel::new(level.clamp(1, 9)));
            enc.write_all(input)?;
            Ok(enc.finish()?)
        }
        CodecId::Lz4 => {
            let mut enc = lz4_flex::frame::FrameEncoder::new(Vec::new());
            enc.write_all(input)?;
            enc.finish().map_err(|e| ZiprError::Codec {
                codec: "LZ4".into(),
                message: e.to_string(),
            })
        }
        CodecId::Brotli => {
            let mut out = Vec::new();
            {
                let mut enc =
                    brotli::CompressorWriter::new(&mut out, 131_072, level.clamp(1, 11), 22);
                enc.write_all(input)?;
            }
            Ok(out)
        }
        CodecId::Lzma => {
            let opts = LzmaOptions::with_preset(level.clamp(0, 9));
            let mut enc = LzmaWriter::new_use_header(Vec::new(), &opts, Some(input.len() as u64))
                .map_err(|e| ZiprError::Codec {
                    codec: "LZMA".into(),
                    message: e.to_string(),
                })?;
            enc.write_all(input)?;
            enc.finish().map_err(|e| ZiprError::Codec {
                codec: "LZMA".into(),
                message: e.to_string(),
            })
        }
        CodecId::Lzma2 => {
            let mut opts = XzOptions::with_preset(level.clamp(0, 9));
            opts.set_check_sum_type(lzma_rust2::CheckType::Crc64);
            let mut enc = XzWriter::new(Vec::new(), opts).map_err(|e| ZiprError::Codec {
                codec: "XZ/LZMA2".into(),
                message: e.to_string(),
            })?;
            enc.write_all(input)?;
            enc.finish().map_err(|e| ZiprError::Codec {
                codec: "XZ/LZMA2".into(),
                message: e.to_string(),
            })
        }
        other => Err(ZiprError::Codec {
            codec: other.label().into(),
            message: "compression not supported for this codec".into(),
        }),
    }
}

/// Decompress exactly one Zstd frame, ignoring any trailing padding bytes after the frame ends.
/// Useful for container formats (such as QCOW2 v3) that store only a sector-rounded upper bound.
pub fn decompress_zstd_single_frame(
    input: &[u8],
    expected_size: Option<usize>,
) -> Result<Vec<u8>> {
    let cap = bounded_prealloc(input.len(), expected_size);
    let limit = expected_size
        .map(|s| s.saturating_add(1024).min(MAX_DECOMPRESS_LIMIT))
        .unwrap_or(MAX_DECOMPRESS_LIMIT);
    let mut out = Vec::with_capacity(cap);
    let dec = zstd::stream::read::Decoder::new(input)
        .map_err(|e| ZiprError::Codec {
            codec: "Zstd".into(),
            message: e.to_string(),
        })?
        .single_frame();
    read_to_end_bounded(dec, &mut out, "Zstd", limit)?;
    Ok(out)
}

pub fn decompress_bytes(
    codec: CodecId,
    input: &[u8],
    expected_size: Option<usize>,
) -> Result<Vec<u8>> {
    let cap = bounded_prealloc(input.len(), expected_size);
    let limit = expected_size
        .map(|s| s.saturating_add(1024).min(MAX_DECOMPRESS_LIMIT))
        .unwrap_or(MAX_DECOMPRESS_LIMIT);
    match codec {
        CodecId::Store => Ok(input.to_vec()),
        CodecId::Zstd => {
            let mut dec = ZstdBulkDecompressor::new();
            let mut out = Vec::new();
            decompress_zstd_into(&mut dec, input, expected_size, &mut out)?;
            Ok(out)
        }
        CodecId::Deflate => decompress_raw_deflate(input, expected_size),
        CodecId::Bzip2 => {
            let mut out = Vec::with_capacity(cap);
            let dec = BzDecoder::new(input);
            read_to_end_bounded(dec, &mut out, "Bzip2", limit)?;
            Ok(out)
        }
        CodecId::Lz4 => {
            let mut out = Vec::with_capacity(cap);
            decompress_lz4_into(input, expected_size, &mut out)?;
            Ok(out)
        }
        CodecId::Brotli => {
            let mut out = Vec::with_capacity(cap);
            let dec = brotli::Decompressor::new(input, 131_072);
            read_to_end_bounded(dec, &mut out, "Brotli", limit)?;
            Ok(out)
        }
        CodecId::Lzma => {
            let mut out = Vec::with_capacity(cap);
            let dec = LzmaReader::new_mem_limit(input, 256 * 1024 * 1024, None).map_err(|e| {
                ZiprError::Codec {
                    codec: "LZMA".into(),
                    message: e.to_string(),
                }
            })?;
            read_to_end_bounded(dec, &mut out, "LZMA", limit)?;
            Ok(out)
        }
        CodecId::Lzma2 => {
            let mut out = Vec::with_capacity(cap);
            let dec = XzReader::new(input, true);
            read_to_end_bounded(dec, &mut out, "XZ/LZMA2", limit)?;
            Ok(out)
        }
        CodecId::Lzw => crate::filters::decode_unix_compress_z(input),
        other => Err(ZiprError::Codec {
            codec: other.label().into(),
            message: "decompression requires container context".into(),
        }),
    }
}

pub fn decompress_raw_lzma2(input: &[u8], dict_size: u32) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let dec = Lzma2Reader::new(input, dict_size.clamp(4096, 128 * 1024 * 1024), None);
    read_to_end_bounded(dec, &mut out, "LZMA2", MAX_DECOMPRESS_LIMIT)?;
    Ok(out)
}

pub fn compress_gzip(input: &[u8], level: u32) -> Result<Vec<u8>> {
    let mut enc = GzEncoder::new(Vec::new(), FlateLevel::new(level.clamp(1, 9)));
    enc.write_all(input)?;
    Ok(enc.finish()?)
}

pub fn parse_rfc1952_header(input: &[u8]) -> Option<usize> {
    if input.len() < 18 || input[0] != 0x1f || input[1] != 0x8b || input[2] != 0x08 {
        return None;
    }
    let flg = input[3];
    if flg & 0xe0 != 0 {
        return None;
    }
    let mut pos = 10usize;
    if flg & 0x04 != 0 {
        if pos + 2 > input.len() {
            return None;
        }
        let xlen = u16::from_le_bytes([input[pos], input[pos + 1]]) as usize;
        pos = pos.checked_add(2 + xlen)?;
    }
    if flg & 0x08 != 0 {
        let nul = input.get(pos..)?.iter().position(|&b| b == 0)?;
        pos += nul + 1;
    }
    if flg & 0x10 != 0 {
        let nul = input.get(pos..)?.iter().position(|&b| b == 0)?;
        pos += nul + 1;
    }
    if flg & 0x02 != 0 {
        let crc_end = pos.checked_add(2)?;
        if crc_end > input.len() {
            return None;
        }
        let expected = u16::from_le_bytes([input[pos], input[pos + 1]]);
        let actual = (crate::crypto::crc32_hash(&input[..pos]) & 0xFFFF) as u16;
        if actual != expected {
            return None;
        }
        pos = crc_end;
    }
    if pos + 8 > input.len() {
        return None;
    }
    Some(pos)
}

pub fn decompress_gzip(input: &[u8]) -> Result<Vec<u8>> {
    if let Some(deflate_start) = parse_rfc1952_header(input) {
        let trailer = &input[input.len() - 8..];
        let expected_crc = u32::from_le_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
        let expected_isize =
            u32::from_le_bytes([trailer[4], trailer[5], trailer[6], trailer[7]]) as usize;
        let compressed = &input[deflate_start..input.len() - 8];
        let prealloc = bounded_prealloc(compressed.len(), Some(expected_isize));
        if expected_isize <= prealloc {
            let mut out = Vec::with_capacity(prealloc);
            let mut dec = Decompress::new(false);
            if let Ok(Status::StreamEnd) =
                dec.decompress_vec(compressed, &mut out, FlushDecompress::Finish)
            {
                let consumed_all = dec.total_in() as usize == compressed.len();
                let matches_len = (out.len() as u32) == (expected_isize as u32);
                if consumed_all && matches_len {
                    let actual_crc = crate::crypto::crc32_hash(&out);
                    if actual_crc != expected_crc {
                        return Err(ZiprError::Codec {
                            codec: "Gzip".into(),
                            message: "gzip CRC32 mismatch".into(),
                        });
                    }
                    return Ok(out);
                }
            }
        }
    }
    let mut out = Vec::with_capacity(bounded_prealloc(input.len(), None));
    let dec = MultiGzDecoder::new(input);
    read_to_end_bounded(dec, &mut out, "Gzip", MAX_DECOMPRESS_LIMIT)?;
    Ok(out)
}

pub fn decompress_zlib(input: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(bounded_prealloc(input.len(), None));
    let dec = ZlibDecoder::new(input);
    read_to_end_bounded(dec, &mut out, "Zlib", MAX_DECOMPRESS_LIMIT)?;
    Ok(out)
}

/// Bounded zlib decompression enforcing `expected_size` as a hard upper ceiling.
pub fn decompress_zlib_bounded(input: &[u8], expected_size: usize) -> Result<Vec<u8>> {
    if expected_size == 0 {
        return Ok(Vec::new());
    }
    let cap = bounded_prealloc(input.len(), Some(expected_size));
    let mut out = Vec::with_capacity(cap);
    let dec = ZlibDecoder::new(input);
    read_to_end_bounded(dec, &mut out, "Zlib", expected_size)?;
    Ok(out)
}

/// Bounded BZip2 decompression helper.
pub fn decompress_bzip2(input: &[u8], expected_size: Option<usize>) -> Result<Vec<u8>> {
    decompress_bytes(CodecId::Bzip2, input, expected_size)
}

/// Bounded XZ/LZMA2 container decompression helper.
pub fn decompress_xz(input: &[u8], expected_size: Option<usize>) -> Result<Vec<u8>> {
    decompress_bytes(CodecId::Lzma2, input, expected_size)
}

/// Bounded raw LZMA1 stream decompression helper.
pub fn decompress_lzma(input: &[u8], expected_size: Option<usize>) -> Result<Vec<u8>> {
    decompress_bytes(CodecId::Lzma, input, expected_size)
}

#[derive(Debug, Clone)]
pub struct CodecBenchRow {
    pub codec: CodecId,
    pub compress_mb_s: f64,
    pub decompress_mb_s: f64,
    pub ratio: f64,
    pub compressed_bytes: usize,
}

/// Real in-process throughput benchmark across codecs (never mocked).
pub fn run_live_benchmark(sample_bytes: usize) -> Result<Vec<CodecBenchRow>> {
    let pattern = b"fn zipr_engine_fast_path(chunk: &[u8]) -> [u8; 32] { blake3::hash(chunk).into() }\n";
    let mut payload = Vec::with_capacity(sample_bytes);
    while payload.len() < sample_bytes {
        let take = (sample_bytes - payload.len()).min(pattern.len());
        payload.extend_from_slice(&pattern[..take]);
    }
    let mb = payload.len() as f64 / (1024.0 * 1024.0);

    let targets = [
        (CodecId::Lz4, 1),
        (CodecId::Zstd, 3),
        (CodecId::Deflate, 6),
        (CodecId::Brotli, 4),
        (CodecId::Bzip2, 6),
        (CodecId::Lzma2, 3),
    ];

    let mut rows = Vec::with_capacity(targets.len());
    let mut zstd_comp = ZstdBulkCompressor::new(3);
    let mut zstd_dec = ZstdBulkDecompressor::new();
    let mut deflate_comp = Compress::new(FlateLevel::new(6), false);
    let mut deflate_dec = Decompress::new(false);
    for (codec, level) in targets {
        let (packed, comp_sec, unpacked_len, dec_sec) = match codec {
            CodecId::Zstd => {
                let bound = zstd::zstd_safe::compress_bound(payload.len());
                let mut packed = vec![0u8; bound];
                let t0 = Instant::now();
                let cwritten = match zstd_comp.inner.as_mut() {
                    Some(c) => c
                        .compress_to_buffer(&payload, &mut packed)
                        .map_err(|e| ZiprError::Codec {
                            codec: "Zstd".into(),
                            message: e.to_string(),
                        })?,
                    None => {
                        let tmp = compress_bytes(codec, &payload, level)?;
                        let n = tmp.len();
                        packed[..n].copy_from_slice(&tmp);
                        n
                    }
                };
                let cs = t0.elapsed().as_secs_f64().max(1e-6);
                packed.truncate(cwritten);

                let mut unpacked = vec![0u8; payload.len()];
                let t1 = Instant::now();
                let written = match zstd_dec.inner.as_mut() {
                    Some(d) => d
                        .decompress_to_buffer(&packed, &mut unpacked)
                        .map_err(|e| ZiprError::Codec {
                            codec: "Zstd".into(),
                            message: e.to_string(),
                        })?,
                    None => {
                        let tmp = decompress_bytes(codec, &packed, Some(payload.len()))?;
                        let n = tmp.len();
                        unpacked[..n].copy_from_slice(&tmp);
                        n
                    }
                };
                let ds = t1.elapsed().as_secs_f64().max(1e-6);
                (packed, cs, written, ds)
            }
            CodecId::Deflate => {
                let mut packed = Vec::with_capacity(payload.len() / 2 + 64);
                let t0 = Instant::now();
                compress_raw_deflate_into(&payload, &mut deflate_comp, &mut packed)?;
                let cs = t0.elapsed().as_secs_f64().max(1e-6);

                let mut unpacked = Vec::with_capacity(payload.len());
                let t1 = Instant::now();
                decompress_raw_deflate_into(
                    &packed,
                    Some(payload.len()),
                    &mut deflate_dec,
                    &mut unpacked,
                )?;
                let ds = t1.elapsed().as_secs_f64().max(1e-6);
                (packed, cs, unpacked.len(), ds)
            }
            _ => {
                let t0 = Instant::now();
                let packed = compress_bytes(codec, &payload, level)?;
                let cs = t0.elapsed().as_secs_f64().max(1e-6);

                let t1 = Instant::now();
                let unpacked = decompress_bytes(codec, &packed, Some(payload.len()))?;
                let ds = t1.elapsed().as_secs_f64().max(1e-6);
                (packed, cs, unpacked.len(), ds)
            }
        };
        debug_assert_eq!(unpacked_len, payload.len());

        rows.push(CodecBenchRow {
            codec,
            compress_mb_s: mb / comp_sec,
            decompress_mb_s: mb / dec_sec,
            ratio: packed.len() as f64 / payload.len().max(1) as f64,
            compressed_bytes: packed.len(),
        });
    }
    Ok(rows)
}

#[cfg(test)]
mod security_tests {
    use super::*;

    #[test]
    fn lz4_into_reuses_buffer_and_enforces_limit() {
        let mut payload = Vec::with_capacity(8 * 1024 * 1024);
        let mut i = 0u64;
        while payload.len() < 8 * 1024 * 1024 {
            let line = format!(
                r#"{{"k":"val_{}","num":{},"msg":"hello world zipR benchmark {}"}}"#,
                i % 997,
                i,
                i % 53
            );
            payload.extend_from_slice(line.as_bytes());
            payload.push(b'\n');
            i += 1;
        }
        payload.truncate(8 * 1024 * 1024);

        // 1. Standard LZ4 frame backward compatibility + limit enforcement.
        let packed_frame = compress_bytes(CodecId::Lz4, &payload, 1).unwrap();
        let mut out = Vec::with_capacity(1024 * 1024);
        decompress_lz4_into(&packed_frame, Some(payload.len()), &mut out).unwrap();
        assert_eq!(out, payload);
        assert!(decompress_lz4_into(&packed_frame, Some(1024), &mut out).is_err());

        // 2. Fast ZRL4 raw-block path + limit enforcement.
        let mut packed_block = Vec::new();
        compress_lz4_block_into(&payload, &mut packed_block).unwrap();
        assert!(packed_block.starts_with(ZIPR_LZ4_BLOCK_MAGIC));
        decompress_lz4_into(&packed_block, Some(payload.len()), &mut out).unwrap();
        assert_eq!(out, payload);
        assert!(decompress_lz4_into(&packed_block, Some(1024), &mut out).is_err());
        assert!(decompress_lz4_into(&packed_block, None, &mut out).is_err());
    }

    #[test]
    fn high_ratio_streams_decode_via_reusable_contexts() {
        let payload = vec![b'A'; 128 * 1024];
        assert!(payload.len() > 64 * 1024);

        let packed_deflate = compress_bytes(CodecId::Deflate, &payload, 6).unwrap();
        assert!(payload.len() > packed_deflate.len() * 256, "deflate ratio too low: {} / {}", payload.len(), packed_deflate.len());
        let mut def_dec = Decompress::new(false);
        let mut out = Vec::new();
        decompress_raw_deflate_into(&packed_deflate, Some(payload.len()), &mut def_dec, &mut out)
            .unwrap();
        assert_eq!(out, payload);

        let packed_zstd = compress_bytes(CodecId::Zstd, &payload, 3).unwrap();
        assert!(payload.len() > packed_zstd.len() * 256, "zstd ratio too low: {} / {}", payload.len(), packed_zstd.len());
        let mut zstd_dec = ZstdBulkDecompressor::new();
        let mut zout = Vec::new();
        decompress_zstd_into(&mut zstd_dec, &packed_zstd, Some(payload.len()), &mut zout).unwrap();
        assert_eq!(zout, payload);
        // Second call reuses capacity & context cleanly.
        decompress_zstd_into(&mut zstd_dec, &packed_zstd, Some(payload.len()), &mut zout).unwrap();
        assert_eq!(zout, payload);
    }

    #[test]
    fn bounded_prealloc_blocks_tiny_input_oom_headers() {
        assert!(bounded_prealloc(16, Some(u32::MAX as usize)) <= 4096);
        assert!(bounded_prealloc(0, Some(usize::MAX)) <= 4096);
        assert!(bounded_prealloc(1024 * 1024, Some(usize::MAX)) <= MAX_PREALLOC_CAP);
    }

    #[test]
    fn reject_oversized_or_corrupt_streams_without_panics() {
        let payload = b"zipR bomb cap check payload".repeat(20);
        let packed_deflate = compress_bytes(CodecId::Deflate, &payload, 6).unwrap();
        let packed_zstd = compress_bytes(CodecId::Zstd, &payload, 3).unwrap();

        // Inflated expected_size hint must not OOM; genuine data still decodes cleanly
        assert_eq!(
            decompress_raw_deflate(&packed_deflate, Some(u32::MAX as usize)).unwrap(),
            payload
        );
        assert_eq!(
            decompress_bytes(CodecId::Zstd, &packed_zstd, Some(u32::MAX as usize)).unwrap(),
            payload
        );

        // Exceeding explicit bounded limit must return Err(Codec)
        let mut big = Vec::new();
        let dec = DeflateDecoder::new(&packed_deflate[..]);
        assert!(read_to_end_bounded(dec, &mut big, "Deflate", 16).is_err());

        // Truncated Deflate stream must NEVER be accepted as Ok
        let truncated = &packed_deflate[..packed_deflate.len().saturating_sub(2)];
        assert!(decompress_raw_deflate(truncated, Some(payload.len())).is_err());
    }

    #[test]
    fn multistream_xz_decodes_all_concatenated_streams() {
        let a = compress_bytes(CodecId::Lzma2, b"stream-one-", 1).unwrap();
        let b = compress_bytes(CodecId::Lzma2, b"stream-two", 1).unwrap();
        let mut combined = Vec::with_capacity(a.len() + b.len());
        combined.extend_from_slice(&a);
        combined.extend_from_slice(&b);
        let decoded = decompress_bytes(CodecId::Lzma2, &combined, None).unwrap();
        assert_eq!(decoded, b"stream-one-stream-two");
    }

    #[test]
    fn gzip_fhcrc_validation_rejects_bad_header_crc_in_fast_path() {
        let mut gz = compress_gzip(b"hello fhcrc", 6).unwrap();
        // Set FHCRC bit and append wrong 2-byte CRC16 right after the 10-byte header
        gz[3] |= 0x02;
        gz.insert(10, 0xDE);
        gz.insert(11, 0xAD);
        assert!(parse_rfc1952_header(&gz).is_none());
        // Fix CRC16 and verify fast path accepts it
        let crc16 = (crate::crypto::crc32_hash(&gz[..10]) & 0xFFFF) as u16;
        let bytes = crc16.to_le_bytes();
        gz[10] = bytes[0];
        gz[11] = bytes[1];
        assert_eq!(parse_rfc1952_header(&gz), Some(12));
        assert_eq!(decompress_gzip(&gz).unwrap(), b"hello fhcrc");
    }

    #[test]
    fn zrl4_rejects_impossible_claimed_size_before_allocating() {
        let mut payload = Vec::from(ZIPR_LZ4_BLOCK_MAGIC);
        payload.extend_from_slice(&[0x00, 0x01, 0x02, 0x03]);
        let mut out = Vec::new();
        let err = decompress_lz4_into(&payload, Some(1024 * 1024), &mut out).unwrap_err();
        assert!(err.to_string().contains("plausible bound"), "{err}");
        assert_eq!(out.capacity(), 0, "buffer must not be allocated on rejected ZRL4");
    }

    #[test]
    fn decompress_raw_deflate_into_rejects_size_mismatch() {
        let payload = b"zipR deflate exact size check!".repeat(60);
        let packed = compress_bytes(CodecId::Deflate, &payload, 6).unwrap();
        let mut dec = Decompress::new(false);
        let mut out = Vec::new();

        decompress_raw_deflate_into(&packed, Some(payload.len()), &mut dec, &mut out).unwrap();
        assert_eq!(out, payload);

        let err = decompress_raw_deflate_into(&packed, Some(payload.len() + 10), &mut dec, &mut out)
            .unwrap_err();
        assert!(err.to_string().contains("size mismatch"), "{err}");
        assert!(out.is_empty());

        let mut fresh = Vec::new();
        let err =
            decompress_raw_deflate_into(&packed, Some(payload.len() - 5), &mut dec, &mut fresh)
                .unwrap_err();
        assert!(err.to_string().contains("size mismatch"), "{err}");
        assert!(fresh.is_empty());
    }

    #[test]
    fn decompress_lz4_into_rejects_size_mismatch() {
        let payload = b"zipR lz4 exact size check payload!".repeat(40);
        let mut out = Vec::new();

        let mut packed_block = Vec::new();
        compress_lz4_block_into(&payload, &mut packed_block).unwrap();
        decompress_lz4_into(&packed_block, Some(payload.len()), &mut out).unwrap();
        assert_eq!(out, payload);
        let err = decompress_lz4_into(&packed_block, Some(payload.len() + 10), &mut out)
            .unwrap_err();
        assert!(err.to_string().contains("size mismatch"), "{err}");
        assert!(out.is_empty());

        let packed_frame = compress_bytes(CodecId::Lz4, &payload, 1).unwrap();
        decompress_lz4_into(&packed_frame, Some(payload.len()), &mut out).unwrap();
        assert_eq!(out, payload);
        let err = decompress_lz4_into(&packed_frame, Some(payload.len() + 10), &mut out)
            .unwrap_err();
        assert!(err.to_string().contains("size mismatch"), "{err}");
        assert!(out.is_empty());
        let err = decompress_lz4_into(&packed_frame, Some(payload.len() - 5), &mut out)
            .unwrap_err();
        assert!(err.to_string().contains("size mismatch"), "{err}");
        assert!(out.is_empty());
    }
}
