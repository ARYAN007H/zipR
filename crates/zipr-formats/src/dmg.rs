//! Clean-room Apple DMG (UDIF `koly` + XML plist + `mish` blkx chunk stream) parser.
//!
//! Zero external XML/base64/DMG crates. Supports ZeroFill, Ignore, Raw, ADC, Zlib,
//! Bzip2, LZFSE/LZVN, and LZMA/XZ chunks.

use std::fs;
use std::io::{self, BufWriter, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use bzip2::read::BzDecoder;
use flate2::read::ZlibDecoder;
use lzma_rust2::{LzmaReader, XzReader};
use zipr_codecs::decompress_lzfse;
use zipr_core::{
    ArchiveContainer, ArchiveSource, BombGuard, BombLimits, CodecId, DropCacheBufWriter,
    ExtractOptions, ExtractSummary, FormatId, ProgressUpdate, Result, VfsEntry, ZiprError,
    open_target_for_policy_checked, prepare_extract_targets, set_file_mtime_safe,
    set_file_permissions_safe,
};

const KOLY_SIZE: usize = 512;
const MISH_MAGIC: u32 = 0x6D69_7368;
const MISH_HEADER_SIZE: usize = 204;
const BLKX_CHUNK_SIZE: usize = 40;
const SECTOR_SIZE: u64 = 512;
const MAX_XML_BYTES: u64 = 64 * 1024 * 1024;
const MAX_MISH_BYTES: usize = 64 * 1024 * 1024;
const MAX_PARTITIONS: usize = 1024;
const MAX_CHUNKS_PER_PART: usize = 262_144;
const MAX_PARTITION_BYTES: u64 = 64 * 1024 * 1024 * 1024;
const MAX_IN_MEMORY_BYTES: usize = 256 * 1024 * 1024;
const STREAM_SCRATCH_BYTES: usize = 1024 * 1024;
const STREAM_DECODE_CHUNK_BYTES: usize = 64 * 1024;
const ADC_HISTORY_LEN: usize = 65_536;
const MAX_XML_DEPTH: usize = 32;

const CHUNK_ZERO_FILL: u32 = 0x0000_0000;
const CHUNK_RAW: u32 = 0x0000_0001;
const CHUNK_IGNORE: u32 = 0x0000_0002;
const CHUNK_COMMENT: u32 = 0x7FFF_FFFE;
const CHUNK_ADC: u32 = 0x8000_0004;
const CHUNK_ZLIB: u32 = 0x8000_0005;
const CHUNK_BZIP2: u32 = 0x8000_0006;
const CHUNK_LZFSE: u32 = 0x8000_0007;
const CHUNK_LZMA: u32 = 0x8000_0008;
const CHUNK_TERMINATOR: u32 = 0xFFFF_FFFF;

#[derive(Debug, Clone)]
struct BlkxChunk {
    entry_type: u32,
    sector_count: u64,
    compressed_offset: u64,
    compressed_length: u64,
}

#[derive(Debug, Clone)]
struct DmgPartition {
    data_base_offset: u64,
    total_bytes: u64,
    chunks: Vec<BlkxChunk>,
}

/// Streaming read-only container for Apple UDIF `.dmg` disk images.
pub struct DmgContainer {
    source: ArchiveSource,
    entries: Vec<VfsEntry>,
    partitions: Vec<DmgPartition>,
}

impl DmgContainer {
    pub fn open(source: ArchiveSource) -> Result<Self> {
        let bytes = source.as_bytes();
        let (entries, partitions) = parse_dmg(bytes)?;
        Ok(Self {
            source,
            entries,
            partitions,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn stream_partition(
        &self,
        part: &DmgPartition,
        entry_name: &str,
        packed_size: u64,
        max_output: Option<u64>,
        out: &mut dyn Write,
        zero_buf: &[u8],
        guard: &BombGuard,
        cancel: &AtomicBool,
    ) -> Result<u64> {
        let bytes = self.source.as_bytes();
        let mut written = 0u64;

        for chunk in &part.chunks {
            if cancel.load(Ordering::Relaxed) {
                return Err(ZiprError::Cancelled);
            }
            if let Some(cap) = max_output
                && written >= cap
            {
                break;
            }
            match chunk.entry_type {
                CHUNK_TERMINATOR => break,
                CHUNK_COMMENT => continue,
                CHUNK_ZERO_FILL | CHUNK_IGNORE => {
                    let mut rem = chunk.sector_count.checked_mul(SECTOR_SIZE).ok_or_else(|| {
                        ZiprError::CorruptHeader("DMG zero-fill chunk size overflow".into())
                    })?;
                    if let Some(cap) = max_output {
                        rem = rem.min(cap.saturating_sub(written));
                    }
                    while rem > 0 {
                        if cancel.load(Ordering::Relaxed) {
                            return Err(ZiprError::Cancelled);
                        }
                        let take = usize::try_from(rem).unwrap_or(usize::MAX).min(zero_buf.len());
                        let n = take as u64;
                        written = written.saturating_add(n);
                        guard.record_bytes(n)?;
                        guard.check_ratio(entry_name, written, packed_size)?;
                        out.write_all(&zero_buf[..take])?;
                        rem -= n;
                    }
                }
                CHUNK_RAW => {
                    let slice = slice_chunk(bytes, part.data_base_offset, chunk)?;
                    let expected = chunk.sector_count.checked_mul(SECTOR_SIZE).ok_or_else(|| {
                        ZiprError::CorruptHeader("DMG raw chunk size overflow".into())
                    })?;
                    if expected > 0 && (slice.len() as u64) < expected {
                        return Err(ZiprError::CorruptHeader(format!(
                            "DMG raw chunk truncated: expected {expected} bytes, got {}",
                            slice.len()
                        )));
                    }
                    let payload = if expected > 0 {
                        let exp_usize = usize::try_from(expected).map_err(|_| {
                            ZiprError::CorruptHeader("DMG raw chunk size overflow".into())
                        })?;
                        &slice[..exp_usize]
                    } else {
                        &[]
                    };
                    let payload = match max_output {
                        Some(cap) => {
                            let need =
                                usize::try_from(cap.saturating_sub(written)).unwrap_or(usize::MAX);
                            &payload[..payload.len().min(need)]
                        }
                        None => payload,
                    };
                    write_slice_guarded(out, payload, entry_name, packed_size, &mut written, guard, cancel)?;
                }
                CHUNK_ADC => {
                    let slice = slice_chunk(bytes, part.data_base_offset, chunk)?;
                    let expected = chunk_expected_len(chunk.sector_count, "DMG/ADC")?;
                    decode_adc_guarded(
                        slice,
                        expected,
                        max_output,
                        out,
                        entry_name,
                        packed_size,
                        &mut written,
                        guard,
                        cancel,
                    )?;
                }
                CHUNK_ZLIB => {
                    let slice = slice_chunk(bytes, part.data_base_offset, chunk)?;
                    let expected = chunk_expected_len(chunk.sector_count, "DMG/Zlib")?;
                    if expected == 0 {
                        continue;
                    }
                    stream_reader_guarded(
                        ZlibDecoder::new(slice),
                        "DMG/Zlib",
                        expected,
                        max_output,
                        out,
                        entry_name,
                        packed_size,
                        &mut written,
                        guard,
                        cancel,
                    )?;
                }
                CHUNK_BZIP2 => {
                    let slice = slice_chunk(bytes, part.data_base_offset, chunk)?;
                    let expected = chunk_expected_len(chunk.sector_count, "DMG/Bzip2")?;
                    if expected == 0 {
                        continue;
                    }
                    stream_reader_guarded(
                        BzDecoder::new(slice),
                        "DMG/Bzip2",
                        expected,
                        max_output,
                        out,
                        entry_name,
                        packed_size,
                        &mut written,
                        guard,
                        cancel,
                    )?;
                }
                CHUNK_LZMA => {
                    let slice = slice_chunk(bytes, part.data_base_offset, chunk)?;
                    let expected = chunk_expected_len(chunk.sector_count, "DMG/LZMA")?;
                    if expected == 0 {
                        continue;
                    }
                    if slice.starts_with(b"\xFD7zXZ\x00") {
                        stream_reader_guarded(
                            XzReader::new(slice, true),
                            "DMG/XZ",
                            expected,
                            max_output,
                            out,
                            entry_name,
                            packed_size,
                            &mut written,
                            guard,
                            cancel,
                        )?;
                    } else {
                        let dec =
                            LzmaReader::new_mem_limit(slice, MAX_IN_MEMORY_BYTES as u32, None)
                                .map_err(|e| ZiprError::Codec {
                                    codec: "DMG/LZMA".into(),
                                    message: e.to_string(),
                                })?;
                        stream_reader_guarded(
                            dec,
                            "DMG/LZMA",
                            expected,
                            max_output,
                            out,
                            entry_name,
                            packed_size,
                            &mut written,
                            guard,
                            cancel,
                        )?;
                    }
                }
                CHUNK_LZFSE => {
                    let slice = slice_chunk(bytes, part.data_base_offset, chunk)?;
                    let expected = chunk_expected_len(chunk.sector_count, "DMG/LZFSE")?;
                    if expected == 0 {
                        continue;
                    }
                    precheck_chunk_guard(
                        expected,
                        slice.len(),
                        entry_name,
                        packed_size,
                        written,
                        guard,
                    )?;
                    let decoded = decompress_lzfse(slice, expected)?;
                    let payload = match max_output {
                        Some(cap) => {
                            let need =
                                usize::try_from(cap.saturating_sub(written)).unwrap_or(usize::MAX);
                            &decoded[..decoded.len().min(need)]
                        }
                        None => &decoded[..],
                    };
                    write_slice_guarded(out, payload, entry_name, packed_size, &mut written, guard, cancel)?;
                }
                other => {
                    return Err(ZiprError::UnsupportedFormat(format!(
                        "unsupported DMG blkx chunk type 0x{other:08X}"
                    )));
                }
            }
        }

        Ok(written)
    }
}

impl ArchiveContainer for DmgContainer {
    fn format(&self) -> FormatId {
        FormatId::Dmg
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
        let part = self
            .partitions
            .get(idx)
            .ok_or_else(|| ZiprError::EntryNotFound(entry_id.to_string()))?;
        let entry = self
            .entries
            .get(idx)
            .ok_or_else(|| ZiprError::EntryNotFound(entry_id.to_string()))?;
        let cap_u64 = max_bytes.map_or(part.total_bytes, |m| part.total_bytes.min(m as u64));
        if cap_u64 > MAX_IN_MEMORY_BYTES as u64 {
            return Err(ZiprError::Codec {
                codec: "DMG".into(),
                message: format!(
                    "DMG partition ({cap_u64} bytes) exceeds {} MiB in-memory limit; use extract_to",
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

        let cap_usize = usize::try_from(cap_u64).map_err(|_| ZiprError::Codec {
            codec: "DMG".into(),
            message: "DMG entry buffer size overflow".into(),
        })?;
        let stream_cap =
            max_bytes.and_then(|m| ((m as u64) < part.total_bytes).then_some(m as u64));
        let mut sink = LimitedVec {
            buf: Vec::with_capacity(cap_usize.min(1024 * 1024)),
            cap: cap_usize,
        };
        let zero_buf = vec![0u8; STREAM_SCRATCH_BYTES.min(cap_usize.max(4096))];
        let guard = BombGuard::new(BombLimits {
            max_compression_ratio: None,
            ..Default::default()
        });
        let cancel = AtomicBool::new(false);
        self.stream_partition(
            part,
            &entry.path,
            entry.packed_size,
            stream_cap,
            &mut sink,
            &zero_buf,
            &guard,
            &cancel,
        )?;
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
        let part = self
            .partitions
            .get(idx)
            .ok_or_else(|| ZiprError::EntryNotFound(entry_id.to_string()))?;
        let entry = self
            .entries
            .get(idx)
            .ok_or_else(|| ZiprError::EntryNotFound(entry_id.to_string()))?;
        let default_cancel = AtomicBool::new(false);
        let cancel = cancel_flag.unwrap_or(&default_cancel);
        if cancel.load(Ordering::Relaxed) {
            return Err(ZiprError::Cancelled);
        }
        let guard = BombGuard::new(*limits);
        guard.record_file()?;
        let zero_buf = vec![0u8; STREAM_SCRATCH_BYTES];
        self.stream_partition(
            part,
            &entry.path,
            entry.packed_size,
            None,
            out,
            &zero_buf,
            &guard,
            cancel,
        )
    }

    fn verify_all(&self, _password: Option<&str>) -> Result<(u64, u64)> {
        let guard = BombGuard::new(BombLimits::default());
        let cancel = AtomicBool::new(false);
        let zero_buf = vec![0u8; STREAM_SCRATCH_BYTES];
        let mut files = 0u64;
        let mut total = 0u64;
        for (idx, entry) in self.entries.iter().enumerate() {
            if entry.is_dir || entry.is_symlink {
                continue;
            }
            if let Some(part) = self.partitions.get(idx) {
                guard.record_file()?;
                let n = self.stream_partition(
                    part,
                    &entry.path,
                    entry.packed_size,
                    None,
                    &mut io::sink(),
                    &zero_buf,
                    &guard,
                    &cancel,
                )?;
                files += 1;
                total = total.checked_add(n).ok_or_else(|| ZiprError::Codec {
                    codec: "DMG".into(),
                    message: "verification byte count overflow".into(),
                })?;
            }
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
        let zero_buf = vec![0u8; STREAM_SCRATCH_BYTES];

        for (entry, target_ref) in &file_targets {
            if options.cancel_flag.load(Ordering::Relaxed) {
                return Err(ZiprError::Cancelled);
            }
            let idx = usize::try_from(entry.id)
                .map_err(|_| ZiprError::EntryNotFound(entry.id.to_string()))?;
            let part = self
                .partitions
                .get(idx)
                .ok_or_else(|| ZiprError::EntryNotFound(entry.id.to_string()))?;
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
                self.stream_partition(
                    part,
                    &entry.path,
                    entry.packed_size,
                    None,
                    &mut writer,
                    &zero_buf,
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

fn chunk_expected_len(sector_count: u64, codec: &str) -> Result<usize> {
    let bytes = sector_count
        .checked_mul(SECTOR_SIZE)
        .ok_or_else(|| ZiprError::CorruptHeader(format!("{codec} chunk size overflow")))?;
    if bytes > MAX_IN_MEMORY_BYTES as u64 {
        return Err(ZiprError::Codec {
            codec: codec.into(),
            message: format!("DMG chunk uncompressed size ({bytes} bytes) exceeds safety limit"),
        });
    }
    usize::try_from(bytes)
        .map_err(|_| ZiprError::CorruptHeader(format!("{codec} chunk size overflow")))
}

fn precheck_chunk_guard(
    expected: usize,
    chunk_comp_len: usize,
    entry_name: &str,
    packed_size: u64,
    written: u64,
    guard: &BombGuard,
) -> Result<()> {
    let limits = guard.limits();
    let projected = written.saturating_add(expected as u64);
    if let Some(max_total) = limits.max_total_bytes
        && projected > max_total
    {
        return Err(ZiprError::CorruptHeader(format!(
            "extraction bomb limit exceeded: total bytes {projected} > max {max_total}"
        )));
    }
    guard.check_ratio(entry_name, projected, packed_size.max(chunk_comp_len as u64))
}

#[allow(clippy::too_many_arguments)]
fn stream_reader_guarded<R: Read>(
    mut reader: R,
    codec: &str,
    expected_len: usize,
    max_output: Option<u64>,
    out: &mut dyn Write,
    entry_name: &str,
    packed_size: u64,
    written: &mut u64,
    guard: &BombGuard,
    cancel: &AtomicBool,
) -> Result<()> {
    if expected_len == 0 {
        return Ok(());
    }
    let check_overflow = match max_output {
        Some(cap) => cap.saturating_sub(*written) > expected_len as u64,
        None => true,
    };
    let chunk_limit = match max_output {
        Some(cap) => {
            let need = usize::try_from(cap.saturating_sub(*written)).unwrap_or(usize::MAX);
            expected_len.min(need)
        }
        None => expected_len,
    };
    if chunk_limit == 0 {
        return Ok(());
    }

    let buf_len = chunk_limit.min(STREAM_DECODE_CHUNK_BYTES).max(1);
    let mut buf = vec![0u8; buf_len];
    let mut produced = 0usize;

    while produced < chunk_limit {
        if cancel.load(Ordering::Relaxed) {
            return Err(ZiprError::Cancelled);
        }
        let want = (chunk_limit - produced).min(buf.len());
        let n = match reader.read(&mut buf[..want]) {
            Ok(0) => return Ok(()),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(ZiprError::Codec {
                    codec: codec.into(),
                    message: e.to_string(),
                });
            }
        };
        let n_u64 = n as u64;
        *written = written.saturating_add(n_u64);
        guard.record_bytes(n_u64)?;
        guard.check_ratio(entry_name, *written, packed_size)?;
        out.write_all(&buf[..n])?;
        produced += n;
    }

    if check_overflow {
        let mut probe = [0u8; 1];
        loop {
            if cancel.load(Ordering::Relaxed) {
                return Err(ZiprError::Cancelled);
            }
            match reader.read(&mut probe) {
                Ok(0) => break,
                Ok(_) => {
                    return Err(ZiprError::Codec {
                        codec: codec.into(),
                        message: format!(
                            "decompressed output exceeds safety limit ({expected_len} bytes)"
                        ),
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    return Err(ZiprError::Codec {
                        codec: codec.into(),
                        message: e.to_string(),
                    });
                }
            }
        }
    }

    Ok(())
}

fn slice_chunk<'a>(bytes: &'a [u8], base: u64, chunk: &BlkxChunk) -> Result<&'a [u8]> {
    let start_u64 = base
        .checked_add(chunk.compressed_offset)
        .ok_or_else(|| ZiprError::CorruptHeader("DMG chunk offset overflow".into()))?;
    let end_u64 = start_u64
        .checked_add(chunk.compressed_length)
        .ok_or_else(|| ZiprError::CorruptHeader("DMG chunk end overflow".into()))?;
    let start = usize::try_from(start_u64)
        .map_err(|_| ZiprError::CorruptHeader("DMG chunk offset out of range".into()))?;
    let end = usize::try_from(end_u64)
        .map_err(|_| ZiprError::CorruptHeader("DMG chunk end out of range".into()))?;
    bytes
        .get(start..end)
        .ok_or_else(|| ZiprError::CorruptHeader("DMG chunk payload truncated".into()))
}

fn write_slice_guarded(
    out: &mut dyn Write,
    data: &[u8],
    entry_name: &str,
    packed_size: u64,
    written: &mut u64,
    guard: &BombGuard,
    cancel: &AtomicBool,
) -> Result<()> {
    for slice in data.chunks(STREAM_SCRATCH_BYTES) {
        if cancel.load(Ordering::Relaxed) {
            return Err(ZiprError::Cancelled);
        }
        let n = slice.len() as u64;
        *written = written.saturating_add(n);
        guard.record_bytes(n)?;
        guard.check_ratio(entry_name, *written, packed_size)?;
        out.write_all(slice)?;
    }
    Ok(())
}

/// Clean-room Apple Data Compression (ADC) decoder for DMG chunk type `0x80000004`.
#[cfg(test)]
fn decode_adc(input: &[u8], expected_len: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(expected_len.min(input.len().saturating_mul(16).max(4096)));
    let guard = BombGuard::new(BombLimits {
        max_compression_ratio: None,
        ..Default::default()
    });
    let cancel = AtomicBool::new(false);
    let mut written = 0u64;
    decode_adc_guarded(
        input,
        expected_len,
        None,
        &mut out,
        "DMG/ADC",
        input.len() as u64,
        &mut written,
        &guard,
        &cancel,
    )?;
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn decode_adc_guarded(
    input: &[u8],
    expected_len: usize,
    max_output: Option<u64>,
    out: &mut dyn Write,
    entry_name: &str,
    packed_size: u64,
    written: &mut u64,
    guard: &BombGuard,
    cancel: &AtomicBool,
) -> Result<()> {
    if expected_len == 0 {
        return Ok(());
    }
    let (emit_limit, stop_early) = match max_output {
        Some(cap) => {
            let need = usize::try_from(cap.saturating_sub(*written)).unwrap_or(usize::MAX);
            if need < expected_len {
                (need, true)
            } else {
                (expected_len, false)
            }
        }
        None => (expected_len, false),
    };
    if emit_limit == 0 {
        return Ok(());
    }

    let mut window = Vec::with_capacity(
        emit_limit
            .min(input.len().saturating_mul(16).max(4096))
            .min(ADC_HISTORY_LEN * 2),
    );
    let mut flush_pos = 0usize;
    let mut total_produced = 0usize;
    let mut total_emitted = 0usize;
    let mut pos = 0usize;

    let flush_window = |window: &mut Vec<u8>,
                        flush_pos: &mut usize,
                        total_emitted: &mut usize,
                        force: bool,
                        out: &mut dyn Write,
                        written: &mut u64|
     -> Result<()> {
        let pending = window.len().saturating_sub(*flush_pos);
        if pending == 0 || (!force && pending < STREAM_DECODE_CHUNK_BYTES) {
            return Ok(());
        }
        let remain = emit_limit.saturating_sub(*total_emitted);
        let take = pending.min(remain);
        if take > 0 {
            if cancel.load(Ordering::Relaxed) {
                return Err(ZiprError::Cancelled);
            }
            let n_u64 = take as u64;
            *written = written.saturating_add(n_u64);
            guard.record_bytes(n_u64)?;
            guard.check_ratio(entry_name, *written, packed_size)?;
            out.write_all(&window[*flush_pos..*flush_pos + take])?;
            *total_emitted += take;
        }
        *flush_pos += pending;
        if window.len() > ADC_HISTORY_LEN * 2 && *flush_pos > ADC_HISTORY_LEN {
            let drop_n = (*flush_pos).min(window.len() - ADC_HISTORY_LEN);
            window.drain(..drop_n);
            *flush_pos -= drop_n;
        }
        Ok(())
    };

    while pos < input.len() && total_emitted < emit_limit {
        if cancel.load(Ordering::Relaxed) {
            return Err(ZiprError::Cancelled);
        }
        let tag = input[pos];
        pos += 1;

        if (tag & 0x80) != 0 {
            // Literal run: 1..=128 bytes
            let count = (tag & 0x7F) as usize + 1;
            let end = pos
                .checked_add(count)
                .ok_or_else(|| ZiprError::Codec {
                    codec: "DMG/ADC".into(),
                    message: "ADC literal offset overflow".into(),
                })?;
            let lit = input.get(pos..end).ok_or_else(|| ZiprError::Codec {
                codec: "DMG/ADC".into(),
                message: "truncated ADC literal run".into(),
            })?;
            if total_produced.saturating_add(count) > expected_len {
                return Err(ZiprError::Codec {
                    codec: "DMG/ADC".into(),
                    message: "ADC output exceeds expected chunk size".into(),
                });
            }
            window.extend_from_slice(lit);
            total_produced += count;
            pos = end;
        } else {
            let (count, offset) = if (tag & 0x40) != 0 {
                // 3-byte match: count 4..=67, 16-bit BE distance + 1
                let hi = *input.get(pos).ok_or_else(|| ZiprError::Codec {
                    codec: "DMG/ADC".into(),
                    message: "truncated ADC 3-byte match".into(),
                })? as usize;
                let lo = *input.get(pos + 1).ok_or_else(|| ZiprError::Codec {
                    codec: "DMG/ADC".into(),
                    message: "truncated ADC 3-byte match".into(),
                })? as usize;
                pos += 2;
                ((tag & 0x3F) as usize + 4, ((hi << 8) | lo) + 1)
            } else {
                // 2-byte match: count 3..=18, 10-bit BE distance + 1
                let lo = *input.get(pos).ok_or_else(|| ZiprError::Codec {
                    codec: "DMG/ADC".into(),
                    message: "truncated ADC 2-byte match".into(),
                })? as usize;
                pos += 1;
                (
                    ((tag & 0x3C) >> 2) as usize + 3,
                    (((tag & 0x03) as usize) << 8 | lo) + 1,
                )
            };

            if offset == 0 || offset > window.len() {
                return Err(ZiprError::Codec {
                    codec: "DMG/ADC".into(),
                    message: format!(
                        "ADC match offset {offset} out of range (len={total_produced})"
                    ),
                });
            }
            if total_produced.saturating_add(count) > expected_len {
                return Err(ZiprError::Codec {
                    codec: "DMG/ADC".into(),
                    message: "ADC output exceeds expected chunk size".into(),
                });
            }
            let mut src = window.len() - offset;
            for _ in 0..count {
                let b = window[src];
                window.push(b);
                src += 1;
            }
            total_produced += count;
        }

        let hit_limit = stop_early && total_produced >= emit_limit;
        flush_window(
            &mut window,
            &mut flush_pos,
            &mut total_emitted,
            hit_limit,
            out,
            written,
        )?;
    }

    flush_window(
        &mut window,
        &mut flush_pos,
        &mut total_emitted,
        true,
        out,
        written,
    )?;

    if (!stop_early && total_produced != expected_len)
        || (stop_early && total_emitted < emit_limit)
    {
        return Err(ZiprError::Codec {
            codec: "DMG/ADC".into(),
            message: format!(
                "ADC output length mismatch: expected {expected_len} bytes, got {total_produced}"
            ),
        });
    }

    Ok(())
}

fn read_u32_be(b: &[u8], off: usize) -> Result<u32> {
    let end = off
        .checked_add(4)
        .ok_or_else(|| ZiprError::CorruptHeader("DMG offset overflow".into()))?;
    let s = b
        .get(off..end)
        .ok_or_else(|| ZiprError::CorruptHeader("truncated DMG u32".into()))?;
    Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_be(b: &[u8], off: usize) -> Result<u64> {
    let end = off
        .checked_add(8)
        .ok_or_else(|| ZiprError::CorruptHeader("DMG offset overflow".into()))?;
    let s = b
        .get(off..end)
        .ok_or_else(|| ZiprError::CorruptHeader("truncated DMG u64".into()))?;
    Ok(u64::from_be_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn parse_dmg(bytes: &[u8]) -> Result<(Vec<VfsEntry>, Vec<DmgPartition>)> {
    if bytes.len() < KOLY_SIZE {
        return Err(ZiprError::CorruptHeader("DMG file smaller than 512-byte koly trailer".into()));
    }
    let koly_off = bytes.len() - KOLY_SIZE;
    let koly = &bytes[koly_off..];
    if &koly[0..4] != b"koly" {
        return Err(ZiprError::CorruptHeader("missing UDIF koly trailer".into()));
    }
    let version = read_u32_be(koly, 4)?;
    let header_size = read_u32_be(koly, 8)?;
    if version != 4 || header_size != KOLY_SIZE as u32 {
        return Err(ZiprError::CorruptHeader(format!(
            "unsupported UDIF koly header (version={version}, header_size={header_size})"
        )));
    }
    let data_fork_offset = read_u64_be(koly, 24)?;
    let xml_offset = read_u64_be(koly, 216)?;
    let xml_length = read_u64_be(koly, 224)?;
    if xml_length == 0 || xml_length > MAX_XML_BYTES {
        return Err(ZiprError::CorruptHeader(format!(
            "DMG XML plist length ({xml_length} bytes) out of bounds"
        )));
    }
    let xml_end = xml_offset
        .checked_add(xml_length)
        .ok_or_else(|| ZiprError::CorruptHeader("DMG XML offset overflow".into()))?;
    if xml_end > koly_off as u64 {
        return Err(ZiprError::CorruptHeader(
            "DMG XML plist extends past koly trailer".into(),
        ));
    }
    let xml_start = usize::try_from(xml_offset)
        .map_err(|_| ZiprError::CorruptHeader("DMG XML offset overflow".into()))?;
    let xml_end_idx = usize::try_from(xml_end)
        .map_err(|_| ZiprError::CorruptHeader("DMG XML end overflow".into()))?;
    let xml_str = std::str::from_utf8(&bytes[xml_start..xml_end_idx])
        .map_err(|_| ZiprError::CorruptHeader("DMG XML plist is not valid UTF-8".into()))?;

    let raw_parts = parse_blkx_plist(xml_str)?;
    if raw_parts.is_empty() {
        return Err(ZiprError::CorruptHeader(
            "DMG plist contains no blkx partition entries".into(),
        ));
    }

    let mut entries = Vec::with_capacity(raw_parts.len());
    let mut partitions = Vec::with_capacity(raw_parts.len());
    for (idx, (raw_name, b64_data)) in raw_parts.into_iter().enumerate() {
        let mish_bytes = decode_base64(&b64_data, MAX_MISH_BYTES)?;
        let part = parse_mish(&mish_bytes, data_fork_offset)?;
        let safe_name = sanitize_partition_name(&raw_name);
        let path = format!("partition_{idx:02}_{safe_name}.img");
        let packed_sum: u64 = part
            .chunks
            .iter()
            .filter(|c| !matches!(c.entry_type, CHUNK_ZERO_FILL | CHUNK_IGNORE | CHUNK_COMMENT | CHUNK_TERMINATOR))
            .fold(0u64, |acc, c| acc.saturating_add(c.compressed_length));
        let codec = detect_partition_codec(&part.chunks);
        let mut entry = VfsEntry::from_raw_path(idx as u64, &path, false);
        entry.size = part.total_bytes;
        entry.packed_size = packed_sum.max(1);
        entry.codec = codec;
        entries.push(entry);
        partitions.push(part);
    }

    Ok((entries, partitions))
}

fn detect_partition_codec(chunks: &[BlkxChunk]) -> CodecId {
    for c in chunks {
        match c.entry_type {
            CHUNK_ZLIB => return CodecId::Deflate,
            CHUNK_BZIP2 => return CodecId::Bzip2,
            CHUNK_LZMA => return CodecId::Lzma,
            CHUNK_ADC => return CodecId::Unknown,
            CHUNK_LZFSE => return CodecId::Unknown,
            _ => {}
        }
    }
    CodecId::Store
}

fn sanitize_partition_name(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(64));
    for ch in raw.chars().take(64) {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch);
        } else if ch == ' ' || ch == '.' || ch == '/' || ch == '\\' || ch == ':' {
            if !out.ends_with('_') {
                out.push('_');
            }
        }
    }
    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() {
        "data".to_string()
    } else {
        trimmed.to_string()
    }
}

fn parse_mish(mish: &[u8], data_fork_offset: u64) -> Result<DmgPartition> {
    if mish.len() < MISH_HEADER_SIZE {
        return Err(ZiprError::CorruptHeader("DMG mish block shorter than 204 bytes".into()));
    }
    if read_u32_be(mish, 0)? != MISH_MAGIC {
        return Err(ZiprError::CorruptHeader("invalid DMG mish signature".into()));
    }
    let mish_data_offset = read_u64_be(mish, 24)?;
    let chunk_count = read_u32_be(mish, 200)? as usize;
    if chunk_count > MAX_CHUNKS_PER_PART {
        return Err(ZiprError::CorruptHeader(format!(
            "DMG mish chunk count ({chunk_count}) exceeds limit ({MAX_CHUNKS_PER_PART})"
        )));
    }
    let table_len = chunk_count
        .checked_mul(BLKX_CHUNK_SIZE)
        .ok_or_else(|| ZiprError::CorruptHeader("DMG mish chunk table overflow".into()))?;
    let table_end = MISH_HEADER_SIZE
        .checked_add(table_len)
        .ok_or_else(|| ZiprError::CorruptHeader("DMG mish end overflow".into()))?;
    if table_end > mish.len() {
        return Err(ZiprError::CorruptHeader("DMG mish chunk table truncated".into()));
    }

    let data_base_offset = data_fork_offset
        .checked_add(mish_data_offset)
        .ok_or_else(|| ZiprError::CorruptHeader("DMG data base offset overflow".into()))?;

    let mut chunks = Vec::with_capacity(chunk_count);
    let mut total_sectors = 0u64;
    for i in 0..chunk_count {
        let off = MISH_HEADER_SIZE + i * BLKX_CHUNK_SIZE;
        let entry_type = read_u32_be(mish, off)?;
        let sector_count = read_u64_be(mish, off + 16)?;
        let compressed_offset = read_u64_be(mish, off + 24)?;
        let compressed_length = read_u64_be(mish, off + 32)?;
        if entry_type == CHUNK_TERMINATOR {
            break;
        }
        if entry_type != CHUNK_COMMENT {
            total_sectors = total_sectors
                .checked_add(sector_count)
                .ok_or_else(|| ZiprError::CorruptHeader("DMG total sector count overflow".into()))?;
        }
        chunks.push(BlkxChunk {
            entry_type,
            sector_count,
            compressed_offset,
            compressed_length,
        });
    }

    let total_bytes = total_sectors
        .checked_mul(SECTOR_SIZE)
        .ok_or_else(|| ZiprError::CorruptHeader("DMG partition byte size overflow".into()))?;
    if total_bytes > MAX_PARTITION_BYTES {
        return Err(ZiprError::CorruptHeader(format!(
            "DMG partition size ({total_bytes} bytes) exceeds {} GiB safety limit",
            MAX_PARTITION_BYTES / (1024 * 1024 * 1024)
        )));
    }

    Ok(DmgPartition {
        data_base_offset,
        total_bytes,
        chunks,
    })
}

/// Non-recursive, fuzz-safe XML plist extractor for `resource-fork -> blkx -> array -> dict`.
/// Returns `(name, base64_data)` pairs.
fn parse_blkx_plist(xml: &str) -> Result<Vec<(String, String)>> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Frame {
        Root,
        ResourceFork,
        BlkxArray,
        BlkxItem,
        OtherDict,
        OtherArray,
    }

    let mut stack = vec![Frame::Root];
    let mut last_key = String::new();
    let mut cur_name: Option<String> = None;
    let mut cur_data: Option<String> = None;
    let mut out = Vec::new();
    let mut pos = 0usize;
    let bytes = xml.as_bytes();

    while pos < bytes.len() {
        let Some(lt_rel) = bytes[pos..].iter().position(|&b| b == b'<') else {
            break;
        };
        let lt = pos + lt_rel;
        if lt + 1 >= bytes.len() {
            break;
        }
        // Skip comments, processing instructions, DOCTYPE declarations.
        if bytes[lt..].starts_with(b"<!--") {
            let Some(end) = find_subslice(&bytes[lt + 4..], b"-->") else {
                break;
            };
            pos = lt + 4 + end + 3;
            continue;
        }
        if bytes[lt..].starts_with(b"<?") {
            let Some(end) = find_subslice(&bytes[lt + 2..], b"?>") else {
                break;
            };
            pos = lt + 2 + end + 2;
            continue;
        }
        if bytes[lt..].starts_with(b"<!") {
            let Some(gt) = bytes[lt + 2..].iter().position(|&b| b == b'>') else {
                break;
            };
            pos = lt + 2 + gt + 1;
            continue;
        }

        let Some(gt_rel) = bytes[lt + 1..].iter().position(|&b| b == b'>') else {
            return Err(ZiprError::CorruptHeader("unterminated XML tag in DMG plist".into()));
        };
        let gt = lt + 1 + gt_rel;
        let raw_tag = xml[lt + 1..gt].trim();
        pos = gt + 1;

        if let Some(name) = raw_tag.strip_prefix('/') {
            let tag = name.trim();
            if matches!(tag, "dict" | "array") && stack.len() > 1 {
                let popped = stack.pop().unwrap_or(Frame::Root);
                if popped == Frame::BlkxItem
                    && let Some(data) = cur_data.take()
                {
                    if out.len() >= MAX_PARTITIONS {
                        return Err(ZiprError::CorruptHeader(
                            "DMG exceeds maximum partition count".into(),
                        ));
                    }
                    let nm = cur_name
                        .take()
                        .unwrap_or_else(|| format!("part{}_raw", out.len()));
                    out.push((nm, data));
                } else if popped == Frame::BlkxItem {
                    cur_name = None;
                }
            }
            continue;
        }

        let self_closing = raw_tag.ends_with('/');
        let tag_clean = raw_tag
            .trim_end_matches('/')
            .split_whitespace()
            .next()
            .unwrap_or("");

        match tag_clean {
            "dict" => {
                if self_closing {
                    last_key.clear();
                    continue;
                }
                if stack.len() >= MAX_XML_DEPTH {
                    return Err(ZiprError::CorruptHeader(
                        "DMG XML plist nesting depth exceeded".into(),
                    ));
                }
                let parent = *stack.last().unwrap_or(&Frame::Root);
                let next = if parent == Frame::Root && last_key == "resource-fork" {
                    Frame::ResourceFork
                } else if parent == Frame::BlkxArray {
                    cur_name = None;
                    cur_data = None;
                    Frame::BlkxItem
                } else if parent == Frame::Root && stack.len() == 1 {
                    Frame::Root
                } else {
                    Frame::OtherDict
                };
                last_key.clear();
                stack.push(next);
            }
            "array" => {
                if self_closing {
                    last_key.clear();
                    continue;
                }
                if stack.len() >= MAX_XML_DEPTH {
                    return Err(ZiprError::CorruptHeader(
                        "DMG XML plist nesting depth exceeded".into(),
                    ));
                }
                let parent = *stack.last().unwrap_or(&Frame::Root);
                let next = if parent == Frame::ResourceFork && last_key == "blkx" {
                    Frame::BlkxArray
                } else {
                    Frame::OtherArray
                };
                last_key.clear();
                stack.push(next);
            }
            "key" => {
                if self_closing {
                    last_key.clear();
                    continue;
                }
                let (text, next_pos) = read_element_text(xml, pos, "</key>")?;
                pos = next_pos;
                last_key = decode_xml_entities(text.trim());
            }
            "string" => {
                if self_closing {
                    last_key.clear();
                    continue;
                }
                let (text, next_pos) = read_element_text(xml, pos, "</string>")?;
                pos = next_pos;
                if *stack.last().unwrap_or(&Frame::Root) == Frame::BlkxItem
                    && (last_key == "Name" || (last_key == "CFName" && cur_name.is_none()))
                {
                    cur_name = Some(decode_xml_entities(text.trim()));
                }
                last_key.clear();
            }
            "data" => {
                if self_closing {
                    last_key.clear();
                    continue;
                }
                let (text, next_pos) = read_element_text(xml, pos, "</data>")?;
                pos = next_pos;
                if *stack.last().unwrap_or(&Frame::Root) == Frame::BlkxItem && last_key == "Data" {
                    cur_data = Some(text.to_string());
                }
                last_key.clear();
            }
            _ => {
                if !self_closing {
                    last_key.clear();
                }
            }
        }
    }

    Ok(out)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn read_element_text<'a>(xml: &'a str, start: usize, close_tag: &str) -> Result<(&'a str, usize)> {
    let rest = &xml[start..];
    let rel = rest
        .find(close_tag)
        .ok_or_else(|| ZiprError::CorruptHeader(format!("missing closing tag {close_tag}")))?;
    Ok((&rest[..rel], start + rel + close_tag.len()))
}

fn decode_xml_entities(input: &str) -> String {
    if !input.contains('&') {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        if let Some(semi) = after.find(';') {
            match &after[..semi] {
                "amp" => out.push('&'),
                "lt" => out.push('<'),
                "gt" => out.push('>'),
                "quot" => out.push('"'),
                "apos" => out.push('\''),
                other => {
                    out.push('&');
                    out.push_str(other);
                    out.push(';');
                }
            }
            rest = &after[semi + 1..];
        } else {
            out.push('&');
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

/// Clean-room RFC 4648 base64 decoder ignoring ASCII whitespace.
fn decode_base64(input: &str, max_bytes: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity((input.len() / 4 * 3).min(max_bytes));
    let mut quad = [0u8; 4];
    let mut qlen = 0usize;
    let mut pad = 0usize;
    let mut saw_padding = false;

    for b in input.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if saw_padding {
            return Err(ZiprError::CorruptHeader(
                "invalid base64 padding in DMG plist".into(),
            ));
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => {
                pad += 1;
                0
            }
            _ => {
                return Err(ZiprError::CorruptHeader(format!(
                    "invalid base64 character 0x{b:02X} in DMG plist"
                )));
            }
        };
        if b != b'=' && pad > 0 {
            return Err(ZiprError::CorruptHeader(
                "invalid base64 padding in DMG plist".into(),
            ));
        }
        quad[qlen] = val;
        qlen += 1;
        if qlen == 4 {
            if pad > 2 {
                return Err(ZiprError::CorruptHeader(
                    "invalid base64 padding in DMG plist".into(),
                ));
            }
            let emit = 3 - pad;
            if out.len().saturating_add(emit) > max_bytes {
                return Err(ZiprError::CorruptHeader(
                    "decoded DMG mish block exceeds safety limit".into(),
                ));
            }
            out.push((quad[0] << 2) | (quad[1] >> 4));
            if pad < 2 {
                out.push((quad[1] << 4) | (quad[2] >> 2));
            }
            if pad == 0 {
                out.push((quad[2] << 6) | quad[3]);
            }
            if pad > 0 {
                saw_padding = true;
            }
            qlen = 0;
            pad = 0;
        }
    }

    if qlen != 0 {
        return Err(ZiprError::CorruptHeader(
            "truncated base64 quantum in DMG plist".into(),
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::ZlibEncoder;
    use std::sync::Arc;
    use zipr_core::ConflictPolicy;

    fn encode_base64(data: &[u8]) -> String {
        const ALPHA: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
        for chunk in data.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
            let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
            let v = (b0 << 16) | (b1 << 8) | b2;
            out.push(ALPHA[((v >> 18) & 0x3F) as usize] as char);
            out.push(ALPHA[((v >> 12) & 0x3F) as usize] as char);
            out.push(if chunk.len() > 1 {
                ALPHA[((v >> 6) & 0x3F) as usize] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                ALPHA[(v & 0x3F) as usize] as char
            } else {
                '='
            });
        }
        out
    }

    fn build_mish(chunks: &[(u32, u64, u64, u64)]) -> Vec<u8> {
        let mut mish = vec![0u8; MISH_HEADER_SIZE + chunks.len() * BLKX_CHUNK_SIZE];
        mish[0..4].copy_from_slice(&MISH_MAGIC.to_be_bytes());
        mish[4..8].copy_from_slice(&1u32.to_be_bytes());
        let total_sectors: u64 = chunks
            .iter()
            .filter(|c| !matches!(c.0, CHUNK_COMMENT | CHUNK_TERMINATOR))
            .map(|c| c.1)
            .sum();
        mish[16..24].copy_from_slice(&total_sectors.to_be_bytes());
        mish[200..204].copy_from_slice(&(chunks.len() as u32).to_be_bytes());
        for (i, &(ty, scnt, off, len)) in chunks.iter().enumerate() {
            let base = MISH_HEADER_SIZE + i * BLKX_CHUNK_SIZE;
            mish[base..base + 4].copy_from_slice(&ty.to_be_bytes());
            mish[base + 16..base + 24].copy_from_slice(&scnt.to_be_bytes());
            mish[base + 24..base + 32].copy_from_slice(&off.to_be_bytes());
            mish[base + 32..base + 40].copy_from_slice(&len.to_be_bytes());
        }
        mish
    }

    fn build_synthetic_dmg(name: &str, data_fork: &[u8], chunks: &[(u32, u64, u64, u64)]) -> Vec<u8> {
        let mish = build_mish(chunks);
        let b64 = encode_base64(&mish);
        let xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
            <plist version=\"1.0\"><dict><key>resource-fork</key><dict>\
            <key>blkx</key><array><dict><key>Name</key><string>{name}</string>\
            <key>Data</key><data>{b64}</data></dict></array></dict></dict></plist>"
        );
        let xml_bytes = xml.as_bytes();
        let mut out = Vec::with_capacity(data_fork.len() + xml_bytes.len() + KOLY_SIZE);
        out.extend_from_slice(data_fork);
        let xml_offset = out.len() as u64;
        out.extend_from_slice(xml_bytes);
        let mut koly = [0u8; KOLY_SIZE];
        koly[0..4].copy_from_slice(b"koly");
        koly[4..8].copy_from_slice(&4u32.to_be_bytes());
        koly[8..12].copy_from_slice(&(KOLY_SIZE as u32).to_be_bytes());
        koly[32..40].copy_from_slice(&(data_fork.len() as u64).to_be_bytes());
        koly[216..224].copy_from_slice(&xml_offset.to_be_bytes());
        koly[224..232].copy_from_slice(&(xml_bytes.len() as u64).to_be_bytes());
        out.extend_from_slice(&koly);
        out
    }

    #[test]
    fn dmg_decodes_zero_raw_adc_and_zlib_chunks_and_verifies() {
        let mut data_fork = Vec::new();
        // Sector 0: ZeroFill (512 bytes)
        // Sector 1: Raw (512 bytes of 0xAA)
        let raw_off = data_fork.len() as u64;
        let raw_sector = vec![0xAAu8; 512];
        data_fork.extend_from_slice(&raw_sector);

        // Sector 2: ADC (4 literal bytes "WXYZ" + 2-byte match off=4 len=12, repeated => 512 bytes)
        let adc_off = data_fork.len() as u64;
        let mut adc_payload = vec![0x83, b'W', b'X', b'Y', b'Z']; // 4 literals
        let mut adc_produced = 4usize;
        while adc_produced < 512 {
            let take = (512 - adc_produced).min(67);
            if take >= 4 {
                // 3-byte match: tag 0x40 | (take - 4), offset 4 -> encoded BE u16 = 3
                adc_payload.push(0x40 | ((take - 4) as u8));
                adc_payload.extend_from_slice(&3u16.to_be_bytes());
                adc_produced += take;
            } else {
                adc_payload.push(0x80 | ((take - 1) as u8));
                adc_payload.extend_from_slice(&b"WXYZ"[..take]);
                adc_produced += take;
            }
        }
        data_fork.extend_from_slice(&adc_payload);
        let adc_len = adc_payload.len() as u64;
        let expected_adc: Vec<u8> = b"WXYZ".iter().copied().cycle().take(512).collect();

        // Sector 3: Zlib (512 bytes repeating pattern)
        let zlib_off = data_fork.len() as u64;
        let zlib_plain: Vec<u8> = (0..512).map(|i| (i * 7 + 3) as u8).collect();
        let mut z = ZlibEncoder::new(Vec::new(), Compression::default());
        z.write_all(&zlib_plain).unwrap();
        let zlib_packed = z.finish().unwrap();
        data_fork.extend_from_slice(&zlib_packed);

        let chunks = [
            (CHUNK_ZERO_FILL, 1, 0, 0),
            (CHUNK_RAW, 1, raw_off, 512),
            (CHUNK_ADC, 1, adc_off, adc_len),
            (CHUNK_ZLIB, 1, zlib_off, zlib_packed.len() as u64),
            (CHUNK_TERMINATOR, 0, 0, 0),
        ];

        let dmg = build_synthetic_dmg("Apple_HFS", &data_fork, &chunks);
        let c = DmgContainer::open(ArchiveSource::from_bytes("test.dmg", dmg)).unwrap();
        assert_eq!(c.entries().len(), 1);
        assert_eq!(c.entries()[0].path, "partition_00_Apple_HFS.img");
        assert_eq!(c.entries()[0].size, 2048);

        let full = c.read_entry_bytes(0, None, None).unwrap();
        assert_eq!(full.len(), 2048);
        assert!(full[0..512].iter().all(|&b| b == 0));
        assert_eq!(&full[512..1024], &raw_sector[..]);
        assert_eq!(&full[1024..1536], &expected_adc[..]);
        assert_eq!(&full[1536..2048], &zlib_plain[..]);

        let mut streamed = Vec::new();
        assert_eq!(
            c.write_entry_to(0, None, &BombLimits::default(), None, &mut streamed)
                .unwrap(),
            2048
        );
        assert_eq!(streamed, full);
        assert_eq!(c.verify_all(None).unwrap(), (1, 2048));

        // extract_to + BombGuard + cancel_flag
        let tmp = tempfile::tempdir().unwrap();
        let mut opts = ExtractOptions::new(tmp.path().join("ok"));
        opts.conflict = ConflictPolicy::Overwrite;
        assert_eq!(c.extract_to(&opts, None).unwrap().bytes_written, 2048);
        assert_eq!(
            fs::read(opts.dest_dir.join("partition_00_Apple_HFS.img")).unwrap(),
            full
        );

        let mut b_opts = ExtractOptions::new(tmp.path().join("bomb"));
        b_opts.bomb_limits = BombLimits {
            max_total_bytes: Some(1024),
            ..Default::default()
        };
        assert!(c.extract_to(&b_opts, None).is_err());
        assert!(!b_opts.dest_dir.join("partition_00_Apple_HFS.img").exists());

        let mut c_opts = ExtractOptions::new(tmp.path().join("cancel"));
        c_opts.cancel_flag = Arc::new(AtomicBool::new(true));
        assert!(matches!(c.extract_to(&c_opts, None), Err(ZiprError::Cancelled)));
    }

    #[test]
    fn dmg_lzfse_lzvn_extracts_and_rejects_corrupt_streams() {
        // Build a valid 512-byte LZFSE stream using an LZVN block (`bvxn`) + `bvx$`.
        // 16 literal bytes "APPLE_LZFSE_DMG!" + repeated match of distance 16 to reach 512 bytes.
        let pattern = b"APPLE_LZFSE_DMG!";
        let mut lzvn = Vec::new();
        lzvn.push(0xE0); // lrg_l: 0 + 16 = 16
        lzvn.push(0);
        lzvn.extend_from_slice(pattern);
        // Set prev_d = 16 via sml_d (L=0, M=10, D=16) -> op = (7 << 3) | 0 = 0x38, b1 = 16
        lzvn.push(0x38);
        lzvn.push(16);
        let mut produced = 16 + 10;
        while produced < 512 {
            let take = (512 - produced).min(271);
            if take >= 16 {
                lzvn.push(0xF0);
                lzvn.push((take - 16) as u8);
            } else {
                lzvn.push(0xF0 | (take as u8));
            }
            produced += take;
        }
        lzvn.push(0x06); // eos

        let mut lzfse_stream = Vec::new();
        lzfse_stream.extend_from_slice(b"bvxn");
        lzfse_stream.extend_from_slice(&512u32.to_le_bytes());
        lzfse_stream.extend_from_slice(&(lzvn.len() as u32).to_le_bytes());
        lzfse_stream.extend_from_slice(&lzvn);
        lzfse_stream.extend_from_slice(b"bvx$");

        let expected: Vec<u8> = pattern.iter().copied().cycle().take(512).collect();
        let chunks = [
            (CHUNK_LZFSE, 1, 0, lzfse_stream.len() as u64),
            (CHUNK_TERMINATOR, 0, 0, 0),
        ];
        let dmg = build_synthetic_dmg("LZFSE_Vol", &lzfse_stream, &chunks);
        let c = DmgContainer::open(ArchiveSource::from_bytes("lzfse.dmg", dmg)).unwrap();
        assert_eq!(c.read_entry_bytes(0, None, None).unwrap(), expected);
        assert_eq!(c.verify_all(None).unwrap(), (1, 512));

        // Corrupt LZFSE payload must return explicit LZFSE codec error.
        let bad_chunks = [(CHUNK_LZFSE, 1, 0, 16), (CHUNK_TERMINATOR, 0, 0, 0)];
        let bad_dmg = build_synthetic_dmg("LZFSE_Bad", &[0u8; 16], &bad_chunks);
        let c_bad = DmgContainer::open(ArchiveSource::from_bytes("bad_lzfse.dmg", bad_dmg)).unwrap();
        let err = c_bad.verify_all(None).unwrap_err();
        assert!(
            matches!(err, ZiprError::Codec { ref codec, .. } if codec.contains("LZFSE")),
            "expected explicit LZFSE codec error, got {err:?}"
        );

        // Corrupt koly trailer must fail cleanly.
        assert!(DmgContainer::open(ArchiveSource::from_bytes("bad.dmg", vec![0u8; 512])).is_err());
    }

    #[test]
    fn dmg_rejects_short_adc_chunk_output() {
        assert!(decode_adc(&[], 0).unwrap().is_empty());
        assert_eq!(
            decode_adc(&[0x83, b'A', b'B', b'C', b'D'], 4).unwrap(),
            b"ABCD"
        );
        assert!(matches!(
            decode_adc(&[], 512),
            Err(ZiprError::Codec { ref codec, .. }) if codec == "DMG/ADC"
        ));
        assert!(matches!(
            decode_adc(&[0x83, b'A', b'B', b'C', b'D'], 512),
            Err(ZiprError::Codec { ref codec, .. }) if codec == "DMG/ADC"
        ));

        // End-to-end: short ADC chunk inside a DMG must fail verify_all and read_entry_bytes.
        let short_adc = [0x83u8, b'A', b'B', b'C', b'D'];
        let chunks = [
            (CHUNK_ADC, 1, 0, short_adc.len() as u64),
            (CHUNK_TERMINATOR, 0, 0, 0),
        ];
        let dmg = build_synthetic_dmg("ADC_Short", &short_adc, &chunks);
        let c = DmgContainer::open(ArchiveSource::from_bytes("short_adc.dmg", dmg)).unwrap();
        assert!(matches!(
            c.verify_all(None),
            Err(ZiprError::Codec { ref codec, .. }) if codec == "DMG/ADC"
        ));
        assert!(matches!(
            c.read_entry_bytes(0, None, None),
            Err(ZiprError::Codec { ref codec, .. }) if codec == "DMG/ADC"
        ));
    }

    #[test]
    fn dmg_decode_base64_rejects_invalid_padding() {
        assert_eq!(decode_base64("", 16).unwrap(), b"");
        assert_eq!(decode_base64("YQ==", 16).unwrap(), b"a");
        assert_eq!(decode_base64("YWI=", 16).unwrap(), b"ab");
        assert_eq!(decode_base64("YWJj", 16).unwrap(), b"abc");
        assert_eq!(decode_base64("YWJj\nYQ==\n", 16).unwrap(), b"abca");

        for bad in ["A===", "====", "=AAA", "AA=A", "YQ==AAAA", "YQ==   =", "YQ="] {
            assert!(
                matches!(decode_base64(bad, 16), Err(ZiprError::CorruptHeader(_))),
                "expected CorruptHeader for base64 {bad:?}"
            );
        }
    }

    #[test]
    fn dmg_raw_zero_sector_chunk_emits_no_bytes() {
        let mut data_fork = vec![0xCCu8; 16];
        data_fork.extend_from_slice(&vec![0x55u8; 512]);
        let chunks = [
            (CHUNK_RAW, 0, 0, 16),
            (CHUNK_RAW, 1, 16, 512),
            (CHUNK_TERMINATOR, 0, 0, 0),
        ];
        let dmg = build_synthetic_dmg("ZeroRaw", &data_fork, &chunks);
        let c = DmgContainer::open(ArchiveSource::from_bytes("zeroraw.dmg", dmg)).unwrap();
        assert_eq!(c.entries()[0].size, 512);
        assert_eq!(c.read_entry_bytes(0, None, None).unwrap(), vec![0x55u8; 512]);
        assert_eq!(c.verify_all(None).unwrap(), (1, 512));
    }

    #[test]
    fn dmg_streams_all_codecs_guards_bombs_and_truncates_preview() {
        let plain: Vec<u8> = (0..512).map(|i| (i * 13 + 7) as u8).collect();
        let z_packed = {
            let mut z = ZlibEncoder::new(Vec::new(), Compression::default());
            z.write_all(&plain).unwrap();
            z.finish().unwrap()
        };
        let bz_packed = zipr_codecs::compress_bytes(CodecId::Bzip2, &plain, 6).unwrap();
        let lzma_packed = zipr_codecs::compress_bytes(CodecId::Lzma, &plain, 3).unwrap();
        let xz_packed = zipr_codecs::compress_bytes(CodecId::Lzma2, &plain, 3).unwrap();

        let mut data_fork = Vec::new();
        let z_off = data_fork.len() as u64;
        data_fork.extend_from_slice(&z_packed);
        let bz_off = data_fork.len() as u64;
        data_fork.extend_from_slice(&bz_packed);
        let lzma_off = data_fork.len() as u64;
        data_fork.extend_from_slice(&lzma_packed);
        let xz_off = data_fork.len() as u64;
        data_fork.extend_from_slice(&xz_packed);
        let mut expected_all = Vec::with_capacity(512 * 4);
        for _ in 0..4 {
            expected_all.extend_from_slice(&plain);
        }

        let chunks = [
            (CHUNK_ZLIB, 1, z_off, z_packed.len() as u64),
            (CHUNK_BZIP2, 1, bz_off, bz_packed.len() as u64),
            (CHUNK_LZMA, 1, lzma_off, lzma_packed.len() as u64),
            (CHUNK_LZMA, 1, xz_off, xz_packed.len() as u64),
            (CHUNK_TERMINATOR, 0, 0, 0),
        ];
        let dmg = build_synthetic_dmg("AllCodecs", &data_fork, &chunks);
        let c = DmgContainer::open(ArchiveSource::from_bytes("all.dmg", dmg)).unwrap();
        assert_eq!(c.read_entry_bytes(0, None, None).unwrap(), expected_all);
        assert_eq!(c.verify_all(None).unwrap(), (1, 2048));

        // Preview stops early before decoding a trailing corrupt chunk.
        let mut preview_fork = z_packed.clone();
        let mut adc_prefix = vec![0x8F]; // 16 literal bytes
        adc_prefix.extend_from_slice(b"0123456789ABCDEF");
        adc_prefix.push(0x85); // truncated literal run at tail
        let adc_off = preview_fork.len() as u64;
        preview_fork.extend_from_slice(&adc_prefix);
        let bad_off = preview_fork.len() as u64;
        preview_fork.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        let preview_chunks = [
            (CHUNK_ZLIB, 1, 0, z_packed.len() as u64),
            (CHUNK_ADC, 1, adc_off, adc_prefix.len() as u64),
            (CHUNK_ZLIB, 1, bad_off, 4),
            (CHUNK_TERMINATOR, 0, 0, 0),
        ];
        let p_dmg = build_synthetic_dmg("Preview", &preview_fork, &preview_chunks);
        let pc = DmgContainer::open(ArchiveSource::from_bytes("preview.dmg", p_dmg)).unwrap();
        assert_eq!(pc.read_entry_bytes(0, None, Some(16)).unwrap(), &plain[..16]);
        let mut mid = plain.clone();
        mid.extend_from_slice(b"0123456789ABCDEF");
        assert_eq!(pc.read_entry_bytes(0, None, Some(528)).unwrap(), mid);
        assert!(pc.verify_all(None).is_err());

        // Single-chunk streaming Zlib bomb stops when BombGuard byte limit trips.
        let bomb_plain = vec![0u8; 256 * 1024];
        let mut z = ZlibEncoder::new(Vec::new(), Compression::default());
        z.write_all(&bomb_plain).unwrap();
        let z_bomb = z.finish().unwrap();
        let bomb_chunks = [
            (CHUNK_ZLIB, 512, 0, z_bomb.len() as u64),
            (CHUNK_TERMINATOR, 0, 0, 0),
        ];
        let z_dmg = build_synthetic_dmg("ZBomb", &z_bomb, &bomb_chunks);
        let zc = DmgContainer::open(ArchiveSource::from_bytes("zbomb.dmg", z_dmg)).unwrap();
        let limit = BombLimits {
            max_total_bytes: Some(1024),
            max_compression_ratio: None,
            ..Default::default()
        };
        let err = zc
            .write_entry_to(0, None, &limit, None, &mut io::sink())
            .unwrap_err();
        assert!(
            matches!(err, ZiprError::CorruptHeader(ref msg) if msg.contains("bomb limit exceeded")),
            "expected streaming Zlib bomb limit error, got {err:?}"
        );

        // Non-streaming LZFSE chunk claiming 64 MiB from 16 garbage bytes must fail pre-guard.
        let lzfse_chunks = [(CHUNK_LZFSE, 131_072, 0, 16), (CHUNK_TERMINATOR, 0, 0, 0)];
        let l_dmg = build_synthetic_dmg("LzfseBomb", &[0xFFu8; 16], &lzfse_chunks);
        let lc = DmgContainer::open(ArchiveSource::from_bytes("lbomb.dmg", l_dmg)).unwrap();
        let err = lc.verify_all(None).unwrap_err();
        assert!(
            matches!(err, ZiprError::CorruptHeader(ref msg) if msg.contains("decompression bomb")),
            "expected pre-guard LZFSE ratio rejection before codec decode, got {err:?}"
        );

        // High entry_id (> u32::MAX) must return EntryNotFound without 32-bit wraparound.
        let bad_id = u64::from(u32::MAX) + 1;
        assert!(matches!(
            c.read_entry_bytes(bad_id, None, None),
            Err(ZiprError::EntryNotFound(_))
        ));
        assert!(matches!(
            c.write_entry_to(bad_id, None, &BombLimits::default(), None, &mut io::sink()),
            Err(ZiprError::EntryNotFound(_))
        ));
    }
}
