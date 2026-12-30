//! Clean-room Microsoft Windows Imaging (WIM: `MSWIM\0\0\0`) parser & extractor.
//!
//! Supports lookup/offset table parsing (`RESHDR_DISK`), metadata resource decompression,
//! UTF-16LE `DIRENTRY` traversal with cycle detection and symlink safety, chunked streaming
//! extraction (Store, XPRESS-Huffman, LZX), and incremental SHA-1 verification.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{self, BufWriter, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use zipr_codecs::{
    StreamingDigest, decompress_lzms, decompress_lzx, decompress_xpress_huffman, hex_lower,
};
use zipr_core::{
    ArchiveContainer, ArchiveSource, BombGuard, BombLimits, CodecId, DropCacheBufWriter,
    ExtractOptions, ExtractSummary, FormatId, ProgressUpdate, Result, VfsEntry, ZiprError,
    open_target_for_policy_checked, prepare_extract_targets, set_file_mtime_safe,
    set_file_permissions_safe,
};

const WIM_MAGIC: &[u8; 8] = b"MSWIM\0\0\0";
const WIM_PIPED_MAGIC: &[u8; 8] = b"WLPWM\0\0\0";
const WIM_HEADER_MIN_LEN: usize = 208;
#[cfg(test)]
const RESHDR_SIZE: usize = 24;
const RESHDR_DISK_SIZE: usize = 50;
const DIRENTRY_MIN_LEN: usize = 102;

const FLAG_COMPRESSION: u32 = 0x0000_0002;
const FLAG_COMPRESS_XPRESS: u32 = 0x0002_0000;
const FLAG_COMPRESS_LZX: u32 = 0x0004_0000;
const FLAG_COMPRESS_LZMS: u32 = 0x0008_0000;

const RESHDR_FLAG_FREE: u8 = 0x01;
const RESHDR_FLAG_METADATA: u8 = 0x02;
const RESHDR_FLAG_COMPRESSED: u8 = 0x04;
const RESHDR_FLAG_SOLID: u8 = 0x10;

const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

const DEFAULT_CHUNK_SIZE: u32 = 32_768;
const MAX_CHUNK_SIZE: u32 = 1024 * 1024;
const MAX_LOOKUP_RECORDS: usize = 500_000;
const MAX_ENTRIES: usize = 250_000;
const MAX_DIR_DEPTH: usize = 128;
const MAX_METADATA_BYTES: u64 = 128 * 1024 * 1024;
const MAX_TOTAL_METADATA_BYTES: u64 = 256 * 1024 * 1024;
const INITIAL_META_VEC_CAP: u64 = 64 * 1024;
const MAX_IN_MEMORY_BYTES: usize = 256 * 1024 * 1024;
const STREAM_SCRATCH_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WimCompression {
    None,
    Xpress,
    Lzx,
    Lzms,
}

impl WimCompression {
    fn codec_id(self) -> CodecId {
        match self {
            Self::None => CodecId::Store,
            Self::Xpress => CodecId::Xpress,
            Self::Lzx => CodecId::Lzx,
            Self::Lzms => CodecId::Lzms,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct ResHdr {
    flags: u8,
    compressed_size: u64,
    offset: u64,
    original_size: u64,
}

#[derive(Debug, Clone)]
struct WimFileSpec {
    hash: [u8; 20],
    expected_size: u64,
}

/// Streaming read-only container for Microsoft WIM (`MSWIM\0\0\0`) images.
pub struct WimContainer {
    source: ArchiveSource,
    compression: WimCompression,
    chunk_size: u32,
    blobs: HashMap<[u8; 20], ResHdr>,
    entries: Vec<VfsEntry>,
    specs: Vec<Option<WimFileSpec>>,
}

impl WimContainer {
    pub fn open(source: ArchiveSource) -> Result<Self> {
        let bytes = source.as_bytes();
        let (compression, chunk_size, blobs, entries, specs) = parse_wim(bytes)?;
        Ok(Self {
            source,
            compression,
            chunk_size,
            blobs,
            entries,
            specs,
        })
    }

    fn stream_resource(
        &self,
        res: &ResHdr,
        expected_hash: Option<[u8; 20]>,
        entry_name: &str,
        out: &mut dyn Write,
        verify_hash: bool,
        max_output: Option<usize>,
        guard: &BombGuard,
        cancel: &AtomicBool,
    ) -> Result<u64> {
        stream_wim_resource_inner(
            self.source.as_bytes(),
            self.compression,
            self.chunk_size,
            res,
            expected_hash,
            entry_name,
            out,
            verify_hash,
            max_output,
            guard,
            cancel,
        )
    }

    fn stream_entry(
        &self,
        idx: usize,
        out: &mut dyn Write,
        verify_hash: bool,
        max_output: Option<usize>,
        guard: &BombGuard,
        cancel: &AtomicBool,
    ) -> Result<u64> {
        let entry = &self.entries[idx];
        let Some(spec) = self.specs.get(idx).and_then(|o| o.as_ref()) else {
            return Ok(0);
        };
        if spec.expected_size == 0 && spec.hash == [0u8; 20] {
            return Ok(0);
        }
        let res = self.blobs.get(&spec.hash).ok_or_else(|| {
            ZiprError::CorruptHeader(format!(
                "WIM entry '{}' references missing blob SHA-1 {}",
                entry.path,
                hex_lower(&spec.hash)
            ))
        })?;
        self.stream_resource(
            res,
            Some(spec.hash),
            &entry.path,
            out,
            verify_hash,
            max_output,
            guard,
            cancel,
        )
    }
}

impl ArchiveContainer for WimContainer {
    fn format(&self) -> FormatId {
        FormatId::Wim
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
        let idx = usize::try_from(entry_id)
            .map_err(|_| ZiprError::EntryNotFound(entry_id.to_string()))?;
        let entry = self
            .entries
            .get(idx)
            .ok_or_else(|| ZiprError::EntryNotFound(entry_id.to_string()))?;
        if entry.is_dir || entry.is_symlink {
            return Ok(Vec::new());
        }
        let cap_u64 = max_bytes.map_or(entry.size, |m| entry.size.min(m as u64));
        if cap_u64 > MAX_IN_MEMORY_BYTES as u64 {
            return Err(ZiprError::Codec {
                codec: "WIM".into(),
                message: format!(
                    "WIM entry ({cap_u64} bytes) exceeds {} MiB in-memory limit; use extract_to",
                    MAX_IN_MEMORY_BYTES / (1024 * 1024)
                ),
            });
        }

        struct LimitedVec {
            buf: Vec<u8>,
            cap: usize,
        }
        impl Write for LimitedVec {
            fn write(&mut self, data: &[u8]) -> io::Result<usize> {
                let rem = self.cap.saturating_sub(self.buf.len());
                let take = rem.min(data.len());
                if take > 0 {
                    self.buf.extend_from_slice(&data[..take]);
                }
                Ok(data.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let verify = max_bytes.is_none();
        let mut sink = LimitedVec {
            buf: Vec::with_capacity((cap_u64 as usize).min(1024 * 1024)),
            cap: cap_u64 as usize,
        };
        let guard = BombGuard::new(BombLimits::default());
        let cancel = AtomicBool::new(false);
        self.stream_entry(idx, &mut sink, verify, max_bytes, &guard, &cancel)?;
        Ok(sink.buf)
    }

    fn write_entry_to(
        &self,
        entry_id: u64,
        _password: Option<&str>,
        limits: &BombLimits,
        cancel_flag: Option<&AtomicBool>,
        out: &mut dyn Write,
    ) -> Result<u64> {
        let idx = usize::try_from(entry_id)
            .map_err(|_| ZiprError::EntryNotFound(entry_id.to_string()))?;
        let entry = self
            .entries
            .get(idx)
            .ok_or_else(|| ZiprError::EntryNotFound(entry_id.to_string()))?;
        if entry.is_dir || entry.is_symlink {
            return Ok(0);
        }
        let default_cancel = AtomicBool::new(false);
        let cancel = cancel_flag.unwrap_or(&default_cancel);
        if cancel.load(Ordering::Relaxed) {
            return Err(ZiprError::Cancelled);
        }
        let guard = BombGuard::new(*limits);
        guard.record_file()?;
        self.stream_entry(idx, out, true, None, &guard, cancel)
    }

    fn verify_all(&self, _password: Option<&str>) -> Result<(u64, u64)> {
        let guard = BombGuard::new(BombLimits::default());
        let cancel = AtomicBool::new(false);
        let mut files = 0u64;
        let mut total = 0u64;
        for (idx, entry) in self.entries.iter().enumerate() {
            if entry.is_dir || entry.is_symlink {
                continue;
            }
            guard.record_file()?;
            let n = self.stream_entry(idx, &mut io::sink(), true, None, &guard, &cancel)?;
            files += 1;
            total = total.checked_add(n).ok_or_else(|| ZiprError::Codec {
                codec: "WIM".into(),
                message: "verification byte count overflow".into(),
            })?;
        }
        Ok((files, total))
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
        let mut completed_files = 0u64;
        let mut processed_bytes = 0u64;
        let mut skipped = 0u64;
        let mut files_extracted = 0u64;
        let bomb_guard = BombGuard::new(options.bomb_limits);

        for (entry, target_ref) in &file_targets {
            if options.cancel_flag.load(Ordering::Relaxed) {
                return Err(ZiprError::Cancelled);
            }
            let idx = usize::try_from(entry.id)
                .map_err(|_| ZiprError::EntryNotFound(entry.id.to_string()))?;
            let req_mode = if options.preserve_permissions {
                entry.permissions
            } else {
                None
            };
            #[cfg_attr(not(unix), allow(unused_variables))]
            let Some(opened) =
                open_target_for_policy_checked(target_ref, options.conflict, req_mode)?
            else {
                skipped += 1;
                continue;
            };
            let created_new = opened.created_new;
            let opened_path = opened.path;
            #[cfg(unix)]
            let needs_fchmod = opened.needs_fchmod;
            let mut writer =
                DropCacheBufWriter::new(BufWriter::with_capacity(1024 * 1024, opened.file));

            let res = (|| -> Result<u64> {
                bomb_guard.record_file()?;
                self.stream_entry(
                    idx,
                    &mut writer,
                    options.verify_checksums,
                    None,
                    &bomb_guard,
                    &options.cancel_flag,
                )
            })();

            let written = match res {
                Ok(n) => n,
                Err(err) => {
                    drop(writer);
                    if created_new {
                        let _ = fs::remove_file(&opened_path);
                    }
                    return Err(err);
                }
            };

            let target_file = match writer.finish() {
                Ok(f) => f,
                Err(io_err) => {
                    if created_new {
                        let _ = fs::remove_file(&opened_path);
                    }
                    return Err(ZiprError::Io(io_err));
                }
            };
            #[cfg(unix)]
            if needs_fchmod
                && let Some(mode) = req_mode
            {
                set_file_permissions_safe(&target_file, mode);
            }
            set_file_mtime_safe(&target_file, entry.modified_unix);

            processed_bytes = processed_bytes.saturating_add(written);
            completed_files += 1;
            files_extracted += 1;
            if let Some(tx) = progress {
                let _ = tx.try_send(ProgressUpdate {
                    completed_files,
                    total_files,
                    processed_bytes,
                    total_bytes,
                    current_entry: entry.path.clone(),
                });
            }
        }

        Ok(ExtractSummary {
            files_extracted,
            dirs_created,
            bytes_written: processed_bytes,
            skipped,
            elapsed_ms: start.elapsed().as_millis() as u64,
        })
    }
}

fn read_u16_le(b: &[u8], off: usize) -> Result<u16> {
    let end = off
        .checked_add(2)
        .ok_or_else(|| ZiprError::CorruptHeader("WIM offset overflow".into()))?;
    let s = b
        .get(off..end)
        .ok_or_else(|| ZiprError::CorruptHeader("truncated WIM u16".into()))?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(b: &[u8], off: usize) -> Result<u32> {
    let end = off
        .checked_add(4)
        .ok_or_else(|| ZiprError::CorruptHeader("WIM offset overflow".into()))?;
    let s = b
        .get(off..end)
        .ok_or_else(|| ZiprError::CorruptHeader("truncated WIM u32".into()))?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_le(b: &[u8], off: usize) -> Result<u64> {
    let end = off
        .checked_add(8)
        .ok_or_else(|| ZiprError::CorruptHeader("WIM offset overflow".into()))?;
    let s = b
        .get(off..end)
        .ok_or_else(|| ZiprError::CorruptHeader("truncated WIM u64".into()))?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn parse_reshdr(b: &[u8], off: usize) -> Result<ResHdr> {
    let size_and_flags = read_u64_le(b, off)?;
    let offset = read_u64_le(b, off + 8)?;
    let original_size = read_u64_le(b, off + 16)?;
    Ok(ResHdr {
        flags: (size_and_flags >> 56) as u8,
        compressed_size: size_and_flags & 0x00FF_FFFF_FFFF_FFFF,
        offset,
        original_size,
    })
}

fn filetime_to_unix(ft: u64) -> Option<i64> {
    // Windows FILETIME: 100-ns ticks since 1601-01-01 UTC.
    const EPOCH_DIFF_SECS: u64 = 11_644_473_600;
    let secs = ft / 10_000_000;
    if secs < EPOCH_DIFF_SECS {
        None
    } else {
        i64::try_from(secs - EPOCH_DIFF_SECS).ok()
    }
}

#[allow(clippy::too_many_arguments)]
fn stream_wim_resource(
    bytes: &[u8],
    compression: WimCompression,
    chunk_size: u32,
    res: &ResHdr,
    expected_hash: Option<[u8; 20]>,
    entry_name: &str,
    out: &mut dyn Write,
    verify_hash: bool,
    guard: &BombGuard,
    cancel: &AtomicBool,
) -> Result<u64> {
    stream_wim_resource_inner(
        bytes,
        compression,
        chunk_size,
        res,
        expected_hash,
        entry_name,
        out,
        verify_hash,
        None,
        guard,
        cancel,
    )
}

#[allow(clippy::too_many_arguments)]
fn stream_wim_resource_inner(
    bytes: &[u8],
    compression: WimCompression,
    chunk_size: u32,
    res: &ResHdr,
    expected_hash: Option<[u8; 20]>,
    entry_name: &str,
    out: &mut dyn Write,
    verify_hash: bool,
    max_output: Option<usize>,
    guard: &BombGuard,
    cancel: &AtomicBool,
) -> Result<u64> {
    if cancel.load(Ordering::Relaxed) {
        return Err(ZiprError::Cancelled);
    }
    if !verify_hash && max_output == Some(0) {
        return Ok(0);
    }
    if (res.flags & RESHDR_FLAG_SOLID) != 0 {
        let start = usize::try_from(res.offset)
            .map_err(|_| ZiprError::CorruptHeader("WIM solid resource offset overflow".into()))?;
        let end = start
            .checked_add(
                usize::try_from(res.compressed_size).map_err(|_| {
                    ZiprError::CorruptHeader("WIM solid resource size overflow".into())
                })?,
            )
            .ok_or_else(|| ZiprError::CorruptHeader("WIM solid resource end overflow".into()))?;
        let raw = bytes
            .get(start..end)
            .ok_or_else(|| ZiprError::CorruptHeader("WIM solid resource payload truncated".into()))?;

        // ESD chunked solid blocks (`u64 uncomp, u64 comp, u32 chunk_size, table, chunks`)
        // stream directly to `out` chunk-by-chunk with no full-payload buffer.
        if raw.len() >= 20 {
            let hdr_uncomp = read_u64_le(raw, 0)?;
            let hdr_comp = read_u64_le(raw, 8)?;
            let hdr_cs = read_u32_le(raw, 16)?;
            if hdr_uncomp == res.original_size
                && hdr_uncomp > 0
                && hdr_cs.is_power_of_two()
                && (512..=MAX_CHUNK_SIZE).contains(&hdr_cs)
                && hdr_comp <= (raw.len() - 20) as u64
            {
                let inner_res = ResHdr {
                    flags: RESHDR_FLAG_COMPRESSED,
                    compressed_size: (raw.len() - 20) as u64,
                    offset: (start + 20) as u64,
                    original_size: hdr_uncomp,
                };
                return stream_wim_resource_inner(
                    bytes,
                    WimCompression::Lzms,
                    hdr_cs,
                    &inner_res,
                    expected_hash,
                    entry_name,
                    out,
                    verify_hash,
                    max_output,
                    guard,
                    cancel,
                );
            }
        }

        // Direct single-stream LZMS solid resource: enforce in-memory, total-byte, and
        // compression-ratio guards BEFORE calling `decompress_lzms`.
        let mut hasher = verify_hash.then(StreamingDigest::sha1);
        let mut written = 0u64;
        let packed = res.compressed_size.max(1);
        let target_u64 = res.original_size;
        if target_u64 > MAX_IN_MEMORY_BYTES as u64 {
            return Err(ZiprError::Codec {
                codec: "WIM/LZMS".into(),
                message: format!(
                    "non-chunked WIM solid LZMS resource ({target_u64} bytes) exceeds {} MiB in-memory limit",
                    MAX_IN_MEMORY_BYTES / (1024 * 1024)
                ),
            });
        }
        if let Some(max_total) = guard.limits().max_total_bytes
            && target_u64 > max_total
        {
            return Err(ZiprError::CorruptHeader(format!(
                "extraction bomb limit exceeded: entry '{entry_name}' size {target_u64} > max {max_total}"
            )));
        }
        guard.check_ratio(entry_name, target_u64, packed)?;
        let target = usize::try_from(target_u64)
            .map_err(|_| ZiprError::CorruptHeader("WIM solid size overflow".into()))?;
        let decoded_solid = decompress_lzms(raw, target)?;

        for slice in decoded_solid.chunks(STREAM_SCRATCH_BYTES) {
            if cancel.load(Ordering::Relaxed) {
                return Err(ZiprError::Cancelled);
            }
            let slice = if !verify_hash
                && let Some(cap) = max_output
            {
                let rem = (cap as u64).saturating_sub(written);
                if rem == 0 {
                    break;
                }
                &slice[..slice.len().min(rem as usize)]
            } else {
                slice
            };
            let n = slice.len() as u64;
            written = written.saturating_add(n);
            guard.record_bytes(n)?;
            guard.check_ratio(entry_name, written, packed)?;
            if let Some(ref mut h) = hasher {
                h.update(slice);
            }
            out.write_all(slice)?;
        }

        if let (Some(h), Some(expected)) = (hasher, expected_hash) {
            let actual_hex = h.finalize_hex();
            let expected_hex = hex_lower(&expected);
            if actual_hex != expected_hex {
                return Err(ZiprError::ChecksumMismatch {
                    entry: entry_name.to_string(),
                    expected: expected_hex,
                    actual: actual_hex,
                });
            }
        }
        return Ok(written);
    }

    let start = usize::try_from(res.offset)
        .map_err(|_| ZiprError::CorruptHeader("WIM resource offset overflow".into()))?;
    let end = start
        .checked_add(
            usize::try_from(res.compressed_size)
                .map_err(|_| ZiprError::CorruptHeader("WIM resource size overflow".into()))?,
        )
        .ok_or_else(|| ZiprError::CorruptHeader("WIM resource end overflow".into()))?;
    let raw = bytes
        .get(start..end)
        .ok_or_else(|| ZiprError::CorruptHeader("WIM resource payload truncated".into()))?;

    let mut hasher = verify_hash.then(StreamingDigest::sha1);
    let mut written = 0u64;
    let packed = res.compressed_size.max(1);

    let is_compressed = (res.flags & RESHDR_FLAG_COMPRESSED) != 0 && res.original_size > 0;
    if !is_compressed || compression == WimCompression::None {
        if res.original_size > 0 && (raw.len() as u64) < res.original_size {
            return Err(ZiprError::CorruptHeader(
                "uncompressed WIM resource shorter than original_size".into(),
            ));
        }
        let payload = if res.original_size > 0 {
            let orig_len = usize::try_from(res.original_size).map_err(|_| {
                ZiprError::CorruptHeader("WIM resource original_size overflow".into())
            })?;
            &raw[..orig_len]
        } else {
            &[]
        };
        for slice in payload.chunks(STREAM_SCRATCH_BYTES) {
            if cancel.load(Ordering::Relaxed) {
                return Err(ZiprError::Cancelled);
            }
            let slice = if !verify_hash
                && let Some(cap) = max_output
            {
                let rem = (cap as u64).saturating_sub(written);
                if rem == 0 {
                    break;
                }
                &slice[..slice.len().min(rem as usize)]
            } else {
                slice
            };
            let n = slice.len() as u64;
            written = written.saturating_add(n);
            guard.record_bytes(n)?;
            guard.check_ratio(entry_name, written, packed)?;
            if let Some(ref mut h) = hasher {
                h.update(slice);
            }
            out.write_all(slice)?;
        }
    } else {
        let cs = (chunk_size as u64).max(1);
        let num_chunks = res.original_size.div_ceil(cs);
        let entry_sz = if res.original_size >= (1u64 << 32) {
            8usize
        } else {
            4usize
        };
        let table_entries = num_chunks.saturating_sub(1);
        let table_len = usize::try_from(table_entries)
            .ok()
            .and_then(|n| n.checked_mul(entry_sz))
            .filter(|&l| l <= raw.len())
            .ok_or_else(|| ZiprError::CorruptHeader("WIM chunk offset table out of bounds".into()))?;
        let chunk_data = &raw[table_len..];

        let read_chunk_rel = |idx: u64| -> Result<usize> {
            if idx == 0 {
                return Ok(0);
            }
            if idx == num_chunks {
                return Ok(chunk_data.len());
            }
            let off = ((idx - 1) as usize) * entry_sz;
            let v = if entry_sz == 8 {
                read_u64_le(raw, off)?
            } else {
                u64::from(read_u32_le(raw, off)?)
            };
            usize::try_from(v)
                .map_err(|_| ZiprError::CorruptHeader("WIM chunk offset overflow".into()))
        };

        let lzx_bits = (chunk_size.trailing_zeros() as u8).clamp(15, 21);
        let mut remaining = res.original_size;

        for ci in 0..num_chunks {
            if !verify_hash
                && let Some(cap) = max_output
                && written >= cap as u64
            {
                break;
            }
            if cancel.load(Ordering::Relaxed) {
                return Err(ZiprError::Cancelled);
            }
            let c_start = read_chunk_rel(ci)?;
            let c_end = read_chunk_rel(ci + 1)?;
            if c_end < c_start || c_end > chunk_data.len() {
                return Err(ZiprError::CorruptHeader("WIM chunk bounds invalid".into()));
            }
            let chunk_in = &chunk_data[c_start..c_end];
            let chunk_uncomp = remaining.min(cs) as usize;

            let decoded_owned;
            let chunk_out: &[u8] = if chunk_in.len() == chunk_uncomp {
                chunk_in
            } else {
                decoded_owned = match compression {
                    WimCompression::Xpress => decompress_xpress_huffman(chunk_in, chunk_uncomp)?,
                    WimCompression::Lzx => decompress_lzx(chunk_in, lzx_bits, chunk_uncomp)?,
                    WimCompression::None => chunk_in.to_vec(),
                    WimCompression::Lzms => decompress_lzms(chunk_in, chunk_uncomp)?,
                };
                &decoded_owned
            };

            let emit = if !verify_hash
                && let Some(cap) = max_output
            {
                let rem = (cap as u64).saturating_sub(written);
                &chunk_out[..chunk_out.len().min(rem as usize)]
            } else {
                chunk_out
            };

            let n = emit.len() as u64;
            written = written.saturating_add(n);
            guard.record_bytes(n)?;
            guard.check_ratio(entry_name, written, packed)?;
            if let Some(ref mut h) = hasher {
                h.update(emit);
            }
            out.write_all(emit)?;
            remaining = remaining.saturating_sub(chunk_uncomp as u64);
        }
    }

    if let (Some(h), Some(expected)) = (hasher, expected_hash) {
        let actual_hex = h.finalize_hex();
        let expected_hex = hex_lower(&expected);
        if actual_hex != expected_hex {
            return Err(ZiprError::ChecksumMismatch {
                entry: entry_name.to_string(),
                expected: expected_hex,
                actual: actual_hex,
            });
        }
    }

    Ok(written)
}

#[allow(clippy::type_complexity)]
fn parse_wim(
    bytes: &[u8],
) -> Result<(
    WimCompression,
    u32,
    HashMap<[u8; 20], ResHdr>,
    Vec<VfsEntry>,
    Vec<Option<WimFileSpec>>,
)> {
    if bytes.starts_with(WIM_PIPED_MAGIC) {
        return Err(ZiprError::UnsupportedFormat(
            "piped WIM (WLPWM) format is not yet supported".into(),
        ));
    }
    if bytes.len() < WIM_HEADER_MIN_LEN || &bytes[0..8] != WIM_MAGIC {
        return Err(ZiprError::CorruptHeader("missing MSWIM header".into()));
    }
    let cb_size = read_u32_le(bytes, 8)? as usize;
    if cb_size < WIM_HEADER_MIN_LEN {
        return Err(ZiprError::CorruptHeader("WIM header size smaller than 208 bytes".into()));
    }
    let flags = read_u32_le(bytes, 16)?;
    let raw_chunk_size = read_u32_le(bytes, 20)?;
    let image_count = read_u32_le(bytes, 44)? as usize;
    if image_count > 1024 {
        return Err(ZiprError::CorruptHeader("WIM image count exceeds safety limit".into()));
    }

    let compression = if (flags & FLAG_COMPRESS_LZMS) != 0 {
        WimCompression::Lzms
    } else if (flags & FLAG_COMPRESS_LZX) != 0 {
        WimCompression::Lzx
    } else if (flags & FLAG_COMPRESS_XPRESS) != 0 {
        WimCompression::Xpress
    } else if (flags & FLAG_COMPRESSION) != 0 {
        WimCompression::Xpress
    } else {
        WimCompression::None
    };

    let chunk_size = if raw_chunk_size == 0 {
        DEFAULT_CHUNK_SIZE
    } else if raw_chunk_size.is_power_of_two() && (512..=MAX_CHUNK_SIZE).contains(&raw_chunk_size) {
        raw_chunk_size
    } else {
        return Err(ZiprError::CorruptHeader(format!(
            "invalid WIM chunk_size {raw_chunk_size}"
        )));
    };

    let offset_table_hdr = parse_reshdr(bytes, 48)?;
    let lookup_bytes = if offset_table_hdr.original_size > 0 {
        if offset_table_hdr.original_size > MAX_METADATA_BYTES {
            return Err(ZiprError::CorruptHeader(
                "WIM lookup table exceeds safety limit".into(),
            ));
        }
        let mut buf =
            Vec::with_capacity(offset_table_hdr.original_size.min(INITIAL_META_VEC_CAP) as usize);
        let guard = BombGuard::new(BombLimits {
            max_total_bytes: Some(MAX_METADATA_BYTES),
            ..Default::default()
        });
        let cancel = AtomicBool::new(false);
        stream_wim_resource(
            bytes,
            compression,
            chunk_size,
            &offset_table_hdr,
            None,
            "lookup_table",
            &mut buf,
            false,
            &guard,
            &cancel,
        )?;
        buf
    } else {
        Vec::new()
    };

    if lookup_bytes.len() % RESHDR_DISK_SIZE != 0 {
        return Err(ZiprError::CorruptHeader(
            "WIM lookup table size is not a multiple of 50 bytes".into(),
        ));
    }
    let rec_count = lookup_bytes.len() / RESHDR_DISK_SIZE;
    if rec_count > MAX_LOOKUP_RECORDS {
        return Err(ZiprError::CorruptHeader(
            "WIM lookup table exceeds maximum record count".into(),
        ));
    }

    let mut blobs: HashMap<[u8; 20], ResHdr> = HashMap::with_capacity(rec_count);
    let mut metadata_resources: Vec<ResHdr> = Vec::new();
    for i in 0..rec_count {
        let base = i * RESHDR_DISK_SIZE;
        let rh = parse_reshdr(&lookup_bytes, base)?;
        if (rh.flags & RESHDR_FLAG_FREE) != 0 {
            continue;
        }
        let mut hash = [0u8; 20];
        hash.copy_from_slice(&lookup_bytes[base + 30..base + 50]);
        if (rh.flags & RESHDR_FLAG_METADATA) != 0 {
            metadata_resources.push(rh);
        } else {
            blobs.insert(hash, rh);
        }
    }

    let mut total_meta_bytes = 0u64;
    for meta_rh in &metadata_resources {
        if meta_rh.original_size > MAX_METADATA_BYTES {
            return Err(ZiprError::CorruptHeader(
                "WIM image metadata resource exceeds safety limit".into(),
            ));
        }
        total_meta_bytes = total_meta_bytes
            .checked_add(meta_rh.original_size)
            .ok_or_else(|| {
                ZiprError::CorruptHeader("WIM cumulative metadata size overflow".into())
            })?;
        if total_meta_bytes > MAX_TOTAL_METADATA_BYTES {
            return Err(ZiprError::CorruptHeader(
                "WIM cumulative image metadata exceeds safety limit".into(),
            ));
        }
    }

    let mut entries = Vec::new();
    let mut specs = Vec::new();
    let multi_image = metadata_resources.len() > 1 || image_count > 1;
    let guard = BombGuard::new(BombLimits {
        max_total_bytes: Some(MAX_TOTAL_METADATA_BYTES),
        ..Default::default()
    });
    let cancel = AtomicBool::new(false);

    for (img_idx, meta_rh) in metadata_resources.iter().enumerate() {
        let mut meta =
            Vec::with_capacity(meta_rh.original_size.min(INITIAL_META_VEC_CAP) as usize);
        stream_wim_resource(
            bytes,
            compression,
            chunk_size,
            meta_rh,
            None,
            "metadata",
            &mut meta,
            false,
            &guard,
            &cancel,
        )?;
        if meta.len() < 8 {
            continue;
        }
        let sec_total = read_u32_le(&meta, 0)? as usize;
        let root_off = if sec_total == 0 {
            8usize
        } else {
            sec_total
                .checked_add(7)
                .map(|v| v & !7)
                .ok_or_else(|| ZiprError::CorruptHeader("WIM security block overflow".into()))?
        };
        let prefix = if multi_image {
            format!("image_{}", img_idx + 1)
        } else {
            String::new()
        };
        let mut visited_subdirs = HashSet::new();
        walk_direntry_list(
            &meta,
            root_off,
            &prefix,
            0,
            compression,
            &blobs,
            &mut visited_subdirs,
            &mut entries,
            &mut specs,
        )?;
    }

    Ok((compression, chunk_size, blobs, entries, specs))
}

#[allow(clippy::too_many_arguments)]
fn walk_direntry_list(
    meta: &[u8],
    start_off: usize,
    parent_path: &str,
    depth: usize,
    compression: WimCompression,
    blobs: &HashMap<[u8; 20], ResHdr>,
    visited_subdirs: &mut HashSet<u64>,
    entries: &mut Vec<VfsEntry>,
    specs: &mut Vec<Option<WimFileSpec>>,
) -> Result<()> {
    if depth > MAX_DIR_DEPTH {
        return Err(ZiprError::CorruptHeader(
            "WIM directory nesting depth exceeds safety limit".into(),
        ));
    }
    if start_off >= meta.len() || !visited_subdirs.insert(start_off as u64) {
        return Ok(());
    }

    let mut pos = start_off;
    while pos + 8 <= meta.len() {
        let len = read_u64_le(meta, pos)?;
        if len == 0 {
            break;
        }
        if len < DIRENTRY_MIN_LEN as u64 {
            return Err(ZiprError::CorruptHeader(format!(
                "WIM DIRENTRY length ({len}) smaller than {DIRENTRY_MIN_LEN}"
            )));
        }
        let end = pos
            .checked_add(usize::try_from(len).map_err(|_| {
                ZiprError::CorruptHeader("WIM DIRENTRY length overflow".into())
            })?)
            .filter(|&e| e <= meta.len())
            .ok_or_else(|| ZiprError::CorruptHeader("WIM DIRENTRY truncated".into()))?;

        if entries.len() >= MAX_ENTRIES {
            return Err(ZiprError::CorruptHeader(
                "WIM entry count exceeds safety limit".into(),
            ));
        }

        let d = &meta[pos..end];
        let attrs = read_u32_le(d, 8)?;
        let subdir_off = read_u64_le(d, 16)?;
        let last_write_ft = read_u64_le(d, 56)?;
        let mut hash = [0u8; 20];
        hash.copy_from_slice(&d[64..84]);
        let name_nbytes = read_u16_le(d, 100)? as usize;
        let name_end = DIRENTRY_MIN_LEN
            .checked_add(name_nbytes)
            .filter(|&e| e <= d.len() && name_nbytes.is_multiple_of(2))
            .ok_or_else(|| ZiprError::CorruptHeader("WIM DIRENTRY filename out of bounds".into()))?;
        let name_utf16: Vec<u16> = d[DIRENTRY_MIN_LEN..name_end]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let name = String::from_utf16_lossy(&name_utf16)
            .trim_end_matches('\0')
            .to_string();

        let is_dir = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
        let is_reparse = (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;

        let full_path = if name.is_empty() {
            parent_path.to_string()
        } else if parent_path.is_empty() {
            name.clone()
        } else {
            format!("{parent_path}/{name}")
        };

        // Skip emitting the synthetic empty root directory itself.
        if !full_path.is_empty() {
            let mut entry = VfsEntry::from_raw_path(entries.len() as u64, &full_path, is_dir);
            entry.modified_unix = filetime_to_unix(last_write_ft);
            if is_reparse {
                // Never materialize arbitrary WIM reparse points/symlinks onto disk.
                entry.is_symlink = true;
                entry.symlink_target = Some("<reparse>".into());
                entries.push(entry);
                specs.push(None);
            } else if is_dir {
                entries.push(entry);
                specs.push(None);
            } else {
                let (size, packed_size, codec) = if let Some(rh) = blobs.get(&hash) {
                    let c = if (rh.flags & RESHDR_FLAG_SOLID) != 0 {
                        CodecId::Lzms
                    } else if (rh.flags & RESHDR_FLAG_COMPRESSED) != 0 {
                        compression.codec_id()
                    } else {
                        CodecId::Store
                    };
                    (rh.original_size, rh.compressed_size.max(1), c)
                } else {
                    (0, 0, CodecId::Store)
                };
                entry.size = size;
                entry.packed_size = packed_size;
                entry.codec = codec;
                entries.push(entry);
                specs.push(Some(WimFileSpec {
                    hash,
                    expected_size: size,
                }));
            }
        }

        if is_dir && !is_reparse && subdir_off > 0 {
            let sub_u = usize::try_from(subdir_off)
                .map_err(|_| ZiprError::CorruptHeader("WIM subdir offset overflow".into()))?;
            walk_direntry_list(
                meta,
                sub_u,
                &full_path,
                depth + 1,
                compression,
                blobs,
                visited_subdirs,
                entries,
                specs,
            )?;
        }

        pos = end;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use zipr_codecs::sha1_hash;
    use zipr_core::ConflictPolicy;

    fn encode_utf16le(s: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(s.len() * 2);
        for cu in s.encode_utf16() {
            out.extend_from_slice(&cu.to_le_bytes());
        }
        out
    }

    fn make_reshdr(flags: u8, comp_size: u64, offset: u64, orig_size: u64) -> [u8; RESHDR_SIZE] {
        let mut out = [0u8; RESHDR_SIZE];
        let saf = (u64::from(flags) << 56) | (comp_size & 0x00FF_FFFF_FFFF_FFFF);
        out[0..8].copy_from_slice(&saf.to_le_bytes());
        out[8..16].copy_from_slice(&offset.to_le_bytes());
        out[16..24].copy_from_slice(&orig_size.to_le_bytes());
        out
    }

    fn make_direntry(name: &str, attrs: u32, subdir_off: u64, hash: [u8; 20]) -> Vec<u8> {
        let name_utf16 = encode_utf16le(name);
        let name_pad = if name_utf16.is_empty() { 0 } else { 2 };
        let raw_len = DIRENTRY_MIN_LEN + name_utf16.len() + name_pad;
        let aligned_len = (raw_len + 7) & !7;
        let mut out = vec![0u8; aligned_len];
        out[0..8].copy_from_slice(&(aligned_len as u64).to_le_bytes());
        out[8..12].copy_from_slice(&attrs.to_le_bytes());
        out[16..24].copy_from_slice(&subdir_off.to_le_bytes());
        out[64..84].copy_from_slice(&hash);
        out[100..102].copy_from_slice(&(name_utf16.len() as u16).to_le_bytes());
        out[DIRENTRY_MIN_LEN..DIRENTRY_MIN_LEN + name_utf16.len()].copy_from_slice(&name_utf16);
        out
    }

    fn canonical_codes(lengths: &[u8]) -> Vec<(u32, u8)> {
        let mut counts = [0u32; 17];
        let mut max_len = 0usize;
        for &l in lengths {
            if l > 0 {
                counts[l as usize] += 1;
                max_len = max_len.max(l as usize);
            }
        }
        let mut next = [0u32; 17];
        let mut code = 0u32;
        for l in 1..=max_len {
            code = (code + counts[l - 1]) << 1;
            next[l] = code;
        }
        lengths
            .iter()
            .map(|&l| {
                if l == 0 {
                    (0, 0)
                } else {
                    let c = next[l as usize];
                    next[l as usize] += 1;
                    (c, l)
                }
            })
            .collect()
    }

    fn encode_xpress_huffman_literals_only(data: &[u8]) -> Vec<u8> {
        let mut lens = [0u8; 512];
        let mut present = Vec::new();
        for &b in data {
            if lens[b as usize] == 0 {
                lens[b as usize] = 1;
                present.push(b as usize);
            }
        }
        let bit_len = (present.len().next_power_of_two().trailing_zeros() as u8).max(1);
        for s in present {
            lens[s] = bit_len;
        }
        let codes = canonical_codes(&lens);
        let mut out = vec![0u8; 256];
        for i in 0..256 {
            out[i] = (lens[2 * i] & 0x0F) | (lens[2 * i + 1] << 4);
        }
        let mut buf = 0u32;
        let mut bits = 0u32;
        for &b in data {
            let (c, l) = codes[b as usize];
            buf = (buf << l) | c;
            bits += l as u32;
            while bits >= 16 {
                let shift = bits - 16;
                out.extend_from_slice(&(((buf >> shift) & 0xFFFF) as u16).to_le_bytes());
                bits -= 16;
                buf = if bits == 0 {
                    0
                } else {
                    buf & ((1u32 << bits) - 1)
                };
            }
        }
        if bits > 0 {
            buf <<= 16 - bits;
            out.extend_from_slice(&((buf & 0xFFFF) as u16).to_le_bytes());
        }
        out
    }

    fn encode_lzx_uncompressed_chunk(payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut buf = 0u32;
        let mut bits = 0u32;
        fn push(out: &mut Vec<u8>, buf: &mut u32, bits: &mut u32, val: u32, n: u32) {
            *buf = (*buf << n) | (val & ((1u32 << n) - 1));
            *bits += n;
            while *bits >= 16 {
                let shift = *bits - 16;
                out.extend_from_slice(&(((*buf >> shift) & 0xFFFF) as u16).to_le_bytes());
                *bits -= 16;
                *buf = if *bits == 0 {
                    0
                } else {
                    *buf & ((1u32 << *bits) - 1)
                };
            }
        }
        push(&mut out, &mut buf, &mut bits, 0, 1); // no E8
        push(&mut out, &mut buf, &mut bits, 3, 3); // uncompressed
        let blen = payload.len() as u32;
        push(&mut out, &mut buf, &mut bits, blen >> 8, 16);
        push(&mut out, &mut buf, &mut bits, blen & 0xFF, 8);
        if bits == 0 {
            out.extend_from_slice(&0u16.to_le_bytes());
        } else {
            let pad = 16 - bits;
            push(&mut out, &mut buf, &mut bits, 0, pad);
        }
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(payload);
        if (payload.len() & 1) != 0 {
            out.push(0);
        }
        out
    }

    fn build_synthetic_wim(
        flags: u32,
        blobs: &[(&[u8], u8, [u8; 20], u64)], // (stored_bytes, res_flags, sha1, orig_size)
        meta_plain: &[u8],
    ) -> Vec<u8> {
        let mut out = vec![0u8; WIM_HEADER_MIN_LEN];
        let mut lookup = Vec::new();

        for &(stored, rflags, hash, orig_size) in blobs {
            let off = out.len() as u64;
            out.extend_from_slice(stored);
            lookup.extend_from_slice(&make_reshdr(rflags, stored.len() as u64, off, orig_size));
            lookup.extend_from_slice(&1u16.to_le_bytes()); // part_number
            lookup.extend_from_slice(&1u32.to_le_bytes()); // ref_count
            lookup.extend_from_slice(&hash);
        }

        let meta_off = out.len() as u64;
        out.extend_from_slice(meta_plain);
        let meta_hash = sha1_hash(meta_plain);
        lookup.extend_from_slice(&make_reshdr(
            RESHDR_FLAG_METADATA,
            meta_plain.len() as u64,
            meta_off,
            meta_plain.len() as u64,
        ));
        lookup.extend_from_slice(&1u16.to_le_bytes());
        lookup.extend_from_slice(&1u32.to_le_bytes());
        lookup.extend_from_slice(&meta_hash);

        let lookup_off = out.len() as u64;
        out.extend_from_slice(&lookup);

        out[0..8].copy_from_slice(WIM_MAGIC);
        out[8..12].copy_from_slice(&(WIM_HEADER_MIN_LEN as u32).to_le_bytes());
        out[12..16].copy_from_slice(&0x0001_0D00u32.to_le_bytes());
        out[16..20].copy_from_slice(&flags.to_le_bytes());
        out[20..24].copy_from_slice(&DEFAULT_CHUNK_SIZE.to_le_bytes());
        out[40..42].copy_from_slice(&1u16.to_le_bytes());
        out[42..44].copy_from_slice(&1u16.to_le_bytes());
        out[44..48].copy_from_slice(&1u32.to_le_bytes());
        out[48..72].copy_from_slice(&make_reshdr(0, lookup.len() as u64, lookup_off, lookup.len() as u64));
        out
    }

    #[test]
    fn wim_extracts_nested_dirs_xpress_and_lzx_and_verifies_sha1() {
        // Build metadata: root dir -> subdir "docs" + raw file "readme.txt"
        // Use XPRESS-Huffman file (only 4 unique symbols so 2-bit codes actually shrink it!).
        let xpress_plain = b"ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB".repeat(12);
        let xpress_packed = encode_xpress_huffman_literals_only(&xpress_plain);
        assert!(xpress_packed.len() < xpress_plain.len());
        let xpress_hash = sha1_hash(&xpress_plain);

        let raw_plain = b"plain WIM blob".to_vec();
        let raw_hash = sha1_hash(&raw_plain);

        // Build security block (8 zero bytes) + root DIRENTRY + subdir DIRENTRYs
        let mut meta = vec![0u8; 8];
        let root_pos = meta.len();
        let docs_entry_len = make_direntry("docs", FILE_ATTRIBUTE_DIRECTORY, 0, [0u8; 20]).len();
        let readme_entry = make_direntry("readme.txt", 0, 0, raw_hash);
        let root_placeholder = make_direntry("", FILE_ATTRIBUTE_DIRECTORY, 0, [0u8; 20]);
        let subdir_pos = (root_pos + root_placeholder.len() + 8) as u64;
        let docs_pos = (subdir_pos as usize + docs_entry_len + readme_entry.len() + 8) as u64;

        meta.extend_from_slice(&make_direntry("", FILE_ATTRIBUTE_DIRECTORY, subdir_pos, [0u8; 20]));
        meta.extend_from_slice(&[0u8; 8]); // end of root list
        meta.extend_from_slice(&make_direntry("docs", FILE_ATTRIBUTE_DIRECTORY, docs_pos, [0u8; 20]));
        meta.extend_from_slice(&readme_entry);
        meta.extend_from_slice(&[0u8; 8]); // end of subdir list
        meta.extend_from_slice(&make_direntry("note.bin", 0, 0, xpress_hash));
        meta.extend_from_slice(&[0u8; 8]); // end of docs list

        let wim = build_synthetic_wim(
            FLAG_COMPRESSION | FLAG_COMPRESS_XPRESS,
            &[
                (&raw_plain, 0, raw_hash, raw_plain.len() as u64),
                (
                    &xpress_packed,
                    RESHDR_FLAG_COMPRESSED,
                    xpress_hash,
                    xpress_plain.len() as u64,
                ),
            ],
            &meta,
        );

        let c = WimContainer::open(ArchiveSource::from_bytes("test.wim", wim)).unwrap();
        assert_eq!(c.entries().len(), 3); // docs dir, docs/note.bin (DFS), readme.txt
        let note_id = c
            .entries()
            .iter()
            .find(|e| e.path == "docs/note.bin")
            .unwrap()
            .id;
        let readme_id = c
            .entries()
            .iter()
            .find(|e| e.path == "readme.txt")
            .unwrap()
            .id;
        assert_eq!(c.read_entry_bytes(readme_id, None, None).unwrap(), raw_plain);
        assert_eq!(c.read_entry_bytes(note_id, None, None).unwrap(), xpress_plain);
        let mut streamed_note = Vec::new();
        assert_eq!(
            c.write_entry_to(
                note_id,
                None,
                &BombLimits::default(),
                None,
                &mut streamed_note
            )
            .unwrap(),
            xpress_plain.len() as u64
        );
        assert_eq!(streamed_note, xpress_plain);
        assert_eq!(
            c.verify_all(None).unwrap(),
            (2, (raw_plain.len() + xpress_plain.len()) as u64)
        );

        let tmp = tempfile::tempdir().unwrap();
        let mut opts = ExtractOptions::new(tmp.path().join("out"));
        opts.conflict = ConflictPolicy::Overwrite;
        let sum = c.extract_to(&opts, None).unwrap();
        assert_eq!(sum.files_extracted, 2);
        assert_eq!(fs::read(opts.dest_dir.join("readme.txt")).unwrap(), raw_plain);
        assert_eq!(
            fs::read(opts.dest_dir.join("docs/note.bin")).unwrap(),
            xpress_plain
        );

        // LZX WIM container test
        let lzx_plain = b"LZX compressed WIM resource payload!".to_vec();
        let lzx_packed = encode_lzx_uncompressed_chunk(&lzx_plain);
        let lzx_hash = sha1_hash(&lzx_plain);
        let mut meta_lzx = vec![0u8; 8];
        meta_lzx.extend_from_slice(&make_direntry("lzx.txt", 0, 0, lzx_hash));
        meta_lzx.extend_from_slice(&[0u8; 8]);
        let wim_lzx = build_synthetic_wim(
            FLAG_COMPRESSION | FLAG_COMPRESS_LZX,
            &[(
                &lzx_packed,
                RESHDR_FLAG_COMPRESSED,
                lzx_hash,
                lzx_plain.len() as u64,
            )],
            &meta_lzx,
        );
        let c_lzx = WimContainer::open(ArchiveSource::from_bytes("lzx.wim", wim_lzx)).unwrap();
        assert_eq!(c_lzx.read_entry_bytes(0, None, None).unwrap(), lzx_plain);
        assert_eq!(c_lzx.verify_all(None).unwrap(), (1, lzx_plain.len() as u64));
    }

    #[test]
    fn wim_detects_corrupt_sha1_and_rejects_lzms_solid_cleanly() {
        let plain = b"tamper-check".to_vec();
        let bad_hash = [0xABu8; 20];
        let mut meta = vec![0u8; 8];
        meta.extend_from_slice(&make_direntry("file.bin", 0, 0, bad_hash));
        meta.extend_from_slice(&[0u8; 8]);
        let wim = build_synthetic_wim(0, &[(&plain, 0, bad_hash, plain.len() as u64)], &meta);
        let c = WimContainer::open(ArchiveSource::from_bytes("bad.wim", wim)).unwrap();
        assert!(matches!(c.verify_all(None), Err(ZiprError::ChecksumMismatch { .. })));

        // Corrupt solid/LZMS resource must return an explicit LZMS error (no panic).
        let lzms_hash = sha1_hash(b"solid");
        let mut meta_lzms = vec![0u8; 8];
        meta_lzms.extend_from_slice(&make_direntry("solid.bin", 0, 0, lzms_hash));
        meta_lzms.extend_from_slice(&[0u8; 8]);
        let wim_lzms = build_synthetic_wim(
            FLAG_COMPRESSION | FLAG_COMPRESS_LZMS,
            &[(b"bad!", RESHDR_FLAG_SOLID, lzms_hash, 512)],
            &meta_lzms,
        );
        let c_lzms = WimContainer::open(ArchiveSource::from_bytes("esd.wim", wim_lzms)).unwrap();
        assert!(matches!(
            c_lzms.verify_all(None),
            Err(ZiprError::Codec { ref codec, .. }) if codec.contains("LZMS")
        ));
    }

    #[test]
    fn wim_solid_guards_fire_before_full_lzms_decode() {
        // 1 GiB non-chunked solid LZMS resource is rejected by the in-memory cap before decode.
        let huge_hash = sha1_hash(b"huge");
        let mut meta_huge = vec![0u8; 8];
        meta_huge.extend_from_slice(&make_direntry("huge.bin", 0, 0, huge_hash));
        meta_huge.extend_from_slice(&[0u8; 8]);
        let wim_huge = build_synthetic_wim(
            FLAG_COMPRESSION | FLAG_COMPRESS_LZMS,
            &[(b"bad!", RESHDR_FLAG_SOLID, huge_hash, 1024 * 1024 * 1024)],
            &meta_huge,
        );
        let c_huge = WimContainer::open(ArchiveSource::from_bytes("huge.wim", wim_huge)).unwrap();
        assert!(matches!(
            c_huge.verify_all(None),
            Err(ZiprError::Codec { ref codec, .. }) if codec.contains("LZMS")
        ));

        // 40 MiB non-chunked solid LZMS resource from 4 bytes is rejected before decompress_lzms.
        let bomb_hash = sha1_hash(b"bomb");
        let mut meta_bomb = vec![0u8; 8];
        meta_bomb.extend_from_slice(&make_direntry("bomb.bin", 0, 0, bomb_hash));
        meta_bomb.extend_from_slice(&[0u8; 8]);
        let wim_bomb = build_synthetic_wim(
            FLAG_COMPRESSION | FLAG_COMPRESS_LZMS,
            &[(b"bad!", RESHDR_FLAG_SOLID, bomb_hash, 40 * 1024 * 1024)],
            &meta_bomb,
        );
        let c_bomb = WimContainer::open(ArchiveSource::from_bytes("bomb.wim", wim_bomb)).unwrap();
        assert!(matches!(
            c_bomb.verify_all(None),
            Err(ZiprError::CorruptHeader(ref m)) if m.contains("decompression bomb")
        ));
        assert!(matches!(
            c_bomb.read_entry_bytes(0, None, Some(16)),
            Err(ZiprError::CorruptHeader(ref m)) if m.contains("decompression bomb")
        ));
        let tight = BombLimits {
            max_total_bytes: Some(1024),
            ..Default::default()
        };
        assert!(matches!(
            c_bomb.write_entry_to(0, None, &tight, None, &mut io::sink()),
            Err(ZiprError::CorruptHeader(ref m)) if m.contains("max 1024")
        ));

        // ESD chunked solid header with out-of-bounds offset table fails directly in streaming path.
        let esd_orig = 40 * 1024 * 1024u64;
        let mut esd_raw = Vec::new();
        esd_raw.extend_from_slice(&esd_orig.to_le_bytes());
        esd_raw.extend_from_slice(&4u64.to_le_bytes());
        esd_raw.extend_from_slice(&32_768u32.to_le_bytes());
        esd_raw.extend_from_slice(b"tiny");
        let esd_hash = sha1_hash(&esd_raw);
        let mut meta_esd = vec![0u8; 8];
        meta_esd.extend_from_slice(&make_direntry("esd.bin", 0, 0, esd_hash));
        meta_esd.extend_from_slice(&[0u8; 8]);
        let wim_esd = build_synthetic_wim(
            FLAG_COMPRESSION | FLAG_COMPRESS_LZMS,
            &[(&esd_raw, RESHDR_FLAG_SOLID, esd_hash, esd_orig)],
            &meta_esd,
        );
        let c_esd = WimContainer::open(ArchiveSource::from_bytes("chunked.esd", wim_esd)).unwrap();
        assert!(matches!(
            c_esd.verify_all(None),
            Err(ZiprError::CorruptHeader(_))
        ));
    }

    #[test]
    fn wim_open_guards_metadata_ratio_and_cumulative_bytes() {
        // Lookup table solid LZMS bomb must be caught by ratio guard before decompress_lzms.
        let mut wim_lut = vec![0u8; WIM_HEADER_MIN_LEN];
        wim_lut.extend_from_slice(b"bad!");
        wim_lut[0..8].copy_from_slice(WIM_MAGIC);
        wim_lut[8..12].copy_from_slice(&(WIM_HEADER_MIN_LEN as u32).to_le_bytes());
        wim_lut[12..16].copy_from_slice(&0x0001_0D00u32.to_le_bytes());
        wim_lut[16..20].copy_from_slice(&(FLAG_COMPRESSION | FLAG_COMPRESS_LZMS).to_le_bytes());
        wim_lut[40..42].copy_from_slice(&1u16.to_le_bytes());
        wim_lut[42..44].copy_from_slice(&1u16.to_le_bytes());
        wim_lut[44..48].copy_from_slice(&1u32.to_le_bytes());
        wim_lut[48..72].copy_from_slice(&make_reshdr(
            RESHDR_FLAG_SOLID,
            4,
            WIM_HEADER_MIN_LEN as u64,
            40 * 1024 * 1024,
        ));
        assert!(matches!(
            WimContainer::open(ArchiveSource::from_bytes("lut_bomb.wim", wim_lut)),
            Err(ZiprError::CorruptHeader(ref m)) if m.contains("decompression bomb")
        ));

        // Metadata solid LZMS bomb must also be caught by ratio guard before decompress_lzms.
        let mut wim_meta = vec![0u8; WIM_HEADER_MIN_LEN];
        wim_meta.extend_from_slice(b"bad!");
        let mut lookup_meta = Vec::new();
        lookup_meta.extend_from_slice(&make_reshdr(
            RESHDR_FLAG_METADATA | RESHDR_FLAG_SOLID,
            4,
            WIM_HEADER_MIN_LEN as u64,
            40 * 1024 * 1024,
        ));
        lookup_meta.extend_from_slice(&1u16.to_le_bytes());
        lookup_meta.extend_from_slice(&1u32.to_le_bytes());
        lookup_meta.extend_from_slice(&[0u8; 20]);
        let lookup_meta_off = wim_meta.len() as u64;
        wim_meta.extend_from_slice(&lookup_meta);
        wim_meta[0..8].copy_from_slice(WIM_MAGIC);
        wim_meta[8..12].copy_from_slice(&(WIM_HEADER_MIN_LEN as u32).to_le_bytes());
        wim_meta[12..16].copy_from_slice(&0x0001_0D00u32.to_le_bytes());
        wim_meta[16..20].copy_from_slice(&(FLAG_COMPRESSION | FLAG_COMPRESS_LZMS).to_le_bytes());
        wim_meta[40..42].copy_from_slice(&1u16.to_le_bytes());
        wim_meta[42..44].copy_from_slice(&1u16.to_le_bytes());
        wim_meta[44..48].copy_from_slice(&1u32.to_le_bytes());
        wim_meta[48..72].copy_from_slice(&make_reshdr(
            0,
            lookup_meta.len() as u64,
            lookup_meta_off,
            lookup_meta.len() as u64,
        ));
        assert!(matches!(
            WimContainer::open(ArchiveSource::from_bytes("meta_bomb.wim", wim_meta)),
            Err(ZiprError::CorruptHeader(ref m)) if m.contains("decompression bomb")
        ));

        // Repeated metadata resources exceeding cumulative cap must be rejected at open time.
        let mut wim_cum = vec![0u8; WIM_HEADER_MIN_LEN];
        wim_cum.extend_from_slice(b"meta");
        let mut lookup_cum = Vec::new();
        for _ in 0..3 {
            lookup_cum.extend_from_slice(&make_reshdr(
                RESHDR_FLAG_METADATA,
                4,
                WIM_HEADER_MIN_LEN as u64,
                100 * 1024 * 1024,
            ));
            lookup_cum.extend_from_slice(&1u16.to_le_bytes());
            lookup_cum.extend_from_slice(&1u32.to_le_bytes());
            lookup_cum.extend_from_slice(&[0u8; 20]);
        }
        let lookup_cum_off = wim_cum.len() as u64;
        wim_cum.extend_from_slice(&lookup_cum);
        wim_cum[0..8].copy_from_slice(WIM_MAGIC);
        wim_cum[8..12].copy_from_slice(&(WIM_HEADER_MIN_LEN as u32).to_le_bytes());
        wim_cum[12..16].copy_from_slice(&0x0001_0D00u32.to_le_bytes());
        wim_cum[40..42].copy_from_slice(&1u16.to_le_bytes());
        wim_cum[42..44].copy_from_slice(&1u16.to_le_bytes());
        wim_cum[44..48].copy_from_slice(&3u32.to_le_bytes());
        wim_cum[48..72].copy_from_slice(&make_reshdr(
            0,
            lookup_cum.len() as u64,
            lookup_cum_off,
            lookup_cum.len() as u64,
        ));
        assert!(matches!(
            WimContainer::open(ArchiveSource::from_bytes("cum_meta.wim", wim_cum)),
            Err(ZiprError::CorruptHeader(ref m)) if m.contains("cumulative")
        ));
    }

    #[test]
    fn wim_zero_length_entry_emits_empty_and_rejects_overflow_entry_id() {
        let raw = b"should-not-emit";
        let empty_hash = sha1_hash(b"");
        let mut meta = vec![0u8; 8];
        meta.extend_from_slice(&make_direntry("empty.bin", 0, 0, empty_hash));
        meta.extend_from_slice(&[0u8; 8]);
        let wim = build_synthetic_wim(0, &[(raw, 0, empty_hash, 0)], &meta);
        let c = WimContainer::open(ArchiveSource::from_bytes("zero.wim", wim)).unwrap();
        assert_eq!(c.entries()[0].size, 0);
        assert!(c.read_entry_bytes(0, None, None).unwrap().is_empty());
        let mut streamed = Vec::new();
        assert_eq!(
            c.write_entry_to(0, None, &BombLimits::default(), None, &mut streamed)
                .unwrap(),
            0
        );
        assert!(streamed.is_empty());
        assert_eq!(c.verify_all(None).unwrap(), (1, 0));

        let tmp = tempfile::tempdir().unwrap();
        let mut opts = ExtractOptions::new(tmp.path().join("zero_out"));
        opts.conflict = ConflictPolicy::Overwrite;
        let sum = c.extract_to(&opts, None).unwrap();
        assert_eq!(sum.files_extracted, 1);
        assert_eq!(sum.bytes_written, 0);
        assert!(fs::read(opts.dest_dir.join("empty.bin")).unwrap().is_empty());

        // Non-empty hash on a zero-length resource must fail verification instead of hashing raw bytes.
        let raw_hash = sha1_hash(raw);
        let mut meta_bad = vec![0u8; 8];
        meta_bad.extend_from_slice(&make_direntry("bad_zero.bin", 0, 0, raw_hash));
        meta_bad.extend_from_slice(&[0u8; 8]);
        let wim_bad = build_synthetic_wim(0, &[(raw, 0, raw_hash, 0)], &meta_bad);
        let c_bad = WimContainer::open(ArchiveSource::from_bytes("bad_zero.wim", wim_bad)).unwrap();
        assert!(matches!(
            c_bad.verify_all(None),
            Err(ZiprError::ChecksumMismatch { .. })
        ));

        assert!(matches!(
            c.read_entry_bytes(u64::MAX, None, None),
            Err(ZiprError::EntryNotFound(_))
        ));
        assert!(matches!(
            c.write_entry_to(u64::MAX, None, &BombLimits::default(), None, &mut io::sink()),
            Err(ZiprError::EntryNotFound(_))
        ));
    }
}
