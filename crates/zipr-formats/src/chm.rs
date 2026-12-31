//! Clean-room Microsoft Compiled HTML Help (CHM: `ITSF` / `ITSP` / `PMGL` + `LZXC`) parser.
//!
//! Supports both Section 0 (raw uncompressed) and Section 1 (`MSCompressed` LZXC with
//! `ResetTable` random-access framing and active reset-interval caching for O(N) extraction).

use std::collections::HashSet;
use std::fs;
use std::io::{self, BufWriter, Write};
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use zipr_codecs::LzxDecoder;
use zipr_core::{
    ArchiveContainer, ArchiveSource, BombGuard, BombLimits, CodecId, DropCacheBufWriter,
    ExtractOptions, ExtractSummary, FormatId, ProgressUpdate, Result, VfsEntry, ZiprError,
    open_target_for_policy_checked, prepare_extract_targets, set_file_mtime_safe,
    set_file_permissions_safe,
};

const ITSF_MAGIC: &[u8; 4] = b"ITSF";
const ITSP_MAGIC: &[u8; 4] = b"ITSP";
const PMGL_MAGIC: &[u8; 4] = b"PMGL";
const LZXC_MAGIC: &[u8; 4] = b"LZXC";

const ITSF_V2_MIN_LEN: usize = 0x58;
const ITSF_V3_MIN_LEN: usize = 0x60;
const ITSP_MIN_LEN: usize = 0x54;
const PMGL_HEADER_LEN: usize = 0x14;
const MAX_CHUNKS: usize = 65_536;
const MAX_ENTRIES: usize = 250_000;
const MAX_RESET_ENTRIES: usize = 262_144;
const MAX_UNCOMPRESSED_SECTION_BYTES: u64 = 16 * 1024 * 1024 * 1024;
const MAX_IN_MEMORY_BYTES: usize = 256 * 1024 * 1024;
const STREAM_SCRATCH_BYTES: usize = 1024 * 1024;
const LZX_FRAME_SIZE: usize = 32_768;

const CTRL_DATA_PATH: &str = "::DataSpace/Storage/MSCompressed/ControlData";
const CONTENT_PATH: &str = "::DataSpace/Storage/MSCompressed/Content";
const SPAN_INFO_PATH: &str = "::DataSpace/Storage/MSCompressed/SpanInfo";
const RESET_TABLE_PATH: &str =
    "::DataSpace/Storage/MSCompressed/Transform/{7FC28940-9D31-11D0-9B27-00A0C91E9C7C}/InstanceData/ResetTable";

#[derive(Debug, Clone)]
struct ChmSpan {
    section: u64,
    offset: u64,
    length: u64,
}

#[derive(Debug, Clone)]
struct MsCompressedInfo {
    window_bits: u8,
    reset_interval: usize,
    content_offset: u64,
    content_length: u64,
    uncompressed_len: u64,
    block_len: u64,
    reset_offsets: Vec<u64>,
}

/// Streaming read-only container for Microsoft CHM (`ITSF`/`ITSP` + LZXC) archives.
pub struct ChmContainer {
    source: ArchiveSource,
    data_offset: u64,
    entries: Vec<VfsEntry>,
    spans: Vec<ChmSpan>,
    compressed: Option<MsCompressedInfo>,
    /// Active reset-interval cache: `(reset_frame_index, decompressed_bytes)`.
    frame_cache: Arc<Mutex<Option<(usize, Arc<Vec<u8>>)>>>,
}

impl ChmContainer {
    pub fn open(source: ArchiveSource) -> Result<Self> {
        let bytes = source.as_bytes();
        let (data_offset, entries, spans, compressed) = parse_chm(bytes)?;
        Ok(Self {
            source,
            data_offset,
            entries,
            spans,
            compressed,
            frame_cache: Arc::new(Mutex::new(None)),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn decode_reset_frame(
        &self,
        info: &MsCompressedInfo,
        frame_idx: usize,
        min_needed: usize,
        allow_full_cache: bool,
        entry_name: &str,
        packed_size: u64,
        written: u64,
        guard: &BombGuard,
    ) -> Result<Arc<Vec<u8>>> {
        if let Ok(guard_lock) = self.frame_cache.lock()
            && let Some((cached_idx, ref data)) = *guard_lock
            && cached_idx == frame_idx
        {
            return Ok(Arc::clone(data));
        }

        let bytes = self.source.as_bytes();
        let content_start = self
            .data_offset
            .checked_add(info.content_offset)
            .ok_or_else(|| {
                ZiprError::CorruptHeader("CHM compressed content offset overflow".into())
            })?;
        let content_end = content_start
            .checked_add(info.content_length)
            .ok_or_else(|| {
                ZiprError::CorruptHeader("CHM compressed content end overflow".into())
            })?;
        let content_start_idx = usize::try_from(content_start).map_err(|_| {
            ZiprError::CorruptHeader("CHM compressed content offset overflow".into())
        })?;
        let content_end_idx = usize::try_from(content_end).map_err(|_| {
            ZiprError::CorruptHeader("CHM compressed content end overflow".into())
        })?;
        let content = bytes
            .get(content_start_idx..content_end_idx)
            .ok_or_else(|| ZiprError::CorruptHeader("CHM compressed content truncated".into()))?;

        let frame_comp_start = usize::try_from(*info.reset_offsets.get(frame_idx).ok_or_else(
            || ZiprError::CorruptHeader(format!("CHM reset frame {frame_idx} out of bounds")),
        )?)
        .map_err(|_| ZiprError::CorruptHeader("CHM reset frame start overflow".into()))?;
        let frame_comp_end = match frame_idx
            .checked_add(1)
            .and_then(|i| info.reset_offsets.get(i))
        {
            Some(&v) => usize::try_from(v)
                .map_err(|_| ZiprError::CorruptHeader("CHM reset frame end overflow".into()))?,
            None => content.len(),
        };
        let frame_in = content
            .get(frame_comp_start..frame_comp_end)
            .ok_or_else(|| ZiprError::CorruptHeader("CHM reset frame slice out of bounds".into()))?;

        let logical_start = (frame_idx as u64)
            .checked_mul(info.block_len)
            .ok_or_else(|| ZiprError::CorruptHeader("CHM logical frame offset overflow".into()))?;
        let remaining_uncomp = info.uncompressed_len.saturating_sub(logical_start);
        let full_expected_u64 = remaining_uncomp.min(info.block_len);
        let full_expected_len = usize::try_from(full_expected_u64).unwrap_or(usize::MAX);

        // Align partial decodes up to an LZX 32 KiB frame boundary so LZ77 matches and Intel E8
        // call translation are never split across decode boundaries.
        let aligned_needed = min_needed
            .div_ceil(LZX_FRAME_SIZE)
            .saturating_mul(LZX_FRAME_SIZE)
            .min(full_expected_len);

        let limits = guard.limits();
        let frame_comp_len = frame_in.len().max(1) as u64;
        let check_target_allowed = |target: usize| -> Result<()> {
            if target > MAX_IN_MEMORY_BYTES {
                return Err(ZiprError::Codec {
                    codec: "CHM/LZXC".into(),
                    message: format!("CHM reset frame ({target} bytes) exceeds safety limit"),
                });
            }
            let target_u64 = target as u64;
            if let Some(max_total) = limits.max_total_bytes
                && written.saturating_add(target_u64) > max_total
            {
                return Err(ZiprError::CorruptHeader(format!(
                    "extraction bomb limit exceeded: total bytes {} > max {max_total}",
                    written.saturating_add(target_u64)
                )));
            }
            guard.check_ratio(entry_name, target_u64, frame_comp_len)?;
            guard.check_ratio(
                entry_name,
                written.saturating_add(target_u64),
                packed_size.max(frame_comp_len),
            )?;
            Ok(())
        };

        let decode_len = if allow_full_cache
            && full_expected_len <= MAX_IN_MEMORY_BYTES
            && check_target_allowed(full_expected_len).is_ok()
        {
            full_expected_len
        } else {
            check_target_allowed(aligned_needed)?;
            aligned_needed
        };

        let mut dec = LzxDecoder::new(info.window_bits, Some(info.reset_interval))?;
        let decoded = Arc::new(dec.decompress(frame_in, decode_len)?);
        if decode_len == full_expected_len
            && let Ok(mut guard_lock) = self.frame_cache.lock()
        {
            *guard_lock = Some((frame_idx, Arc::clone(&decoded)));
        }
        Ok(decoded)
    }

    #[allow(clippy::too_many_arguments)]
    fn stream_span(
        &self,
        span: &ChmSpan,
        entry_name: &str,
        packed_size: u64,
        max_output: Option<u64>,
        out: &mut dyn Write,
        guard: &BombGuard,
        cancel: &AtomicBool,
    ) -> Result<u64> {
        if cancel.load(Ordering::Relaxed) {
            return Err(ZiprError::Cancelled);
        }
        let target_len = max_output.map_or(span.length, |m| span.length.min(m));
        if target_len == 0 {
            return Ok(0);
        }

        let mut written = 0u64;
        match span.section {
            0 => {
                let bytes = self.source.as_bytes();
                let start_u64 = self
                    .data_offset
                    .checked_add(span.offset)
                    .ok_or_else(|| ZiprError::CorruptHeader("CHM section 0 offset overflow".into()))?;
                let end_u64 = start_u64
                    .checked_add(span.length)
                    .ok_or_else(|| ZiprError::CorruptHeader("CHM section 0 end overflow".into()))?;
                let start = usize::try_from(start_u64)
                    .map_err(|_| ZiprError::CorruptHeader("CHM section 0 offset overflow".into()))?;
                let end = usize::try_from(end_u64)
                    .map_err(|_| ZiprError::CorruptHeader("CHM section 0 end overflow".into()))?;
                let full_slice = bytes
                    .get(start..end)
                    .ok_or_else(|| ZiprError::CorruptHeader("CHM section 0 entry truncated".into()))?;
                let take_len = usize::try_from(target_len).unwrap_or(full_slice.len()).min(full_slice.len());
                for chunk in full_slice[..take_len].chunks(STREAM_SCRATCH_BYTES) {
                    if cancel.load(Ordering::Relaxed) {
                        return Err(ZiprError::Cancelled);
                    }
                    let n = chunk.len() as u64;
                    written = written.saturating_add(n);
                    guard.record_bytes(n)?;
                    guard.check_ratio(entry_name, written, packed_size)?;
                    out.write_all(chunk)?;
                }
            }
            1 => {
                let info = self.compressed.as_ref().ok_or_else(|| {
                    ZiprError::CorruptHeader(
                        "CHM references Section 1 (MSCompressed) without valid ControlData/ResetTable"
                            .into(),
                    )
                })?;
                if info.block_len == 0 {
                    return Err(ZiprError::CorruptHeader("CHM ResetTable block_len is zero".into()));
                }
                let end_off = span
                    .offset
                    .checked_add(span.length)
                    .ok_or_else(|| ZiprError::CorruptHeader("CHM compressed range overflow".into()))?;
                if end_off > info.uncompressed_len {
                    return Err(ZiprError::CorruptHeader(
                        "CHM Section 1 entry extends past MSCompressed SpanInfo/ResetTable length"
                            .into(),
                    ));
                }

                let allow_full_cache = max_output.is_none();
                let mut cur = span.offset;
                let mut left = target_len;
                while left > 0 {
                    if cancel.load(Ordering::Relaxed) {
                        return Err(ZiprError::Cancelled);
                    }
                    let frame_idx = usize::try_from(cur / info.block_len)
                        .map_err(|_| ZiprError::CorruptHeader("CHM reset frame index overflow".into()))?;
                    let intra = usize::try_from(cur % info.block_len).map_err(|_| {
                        ZiprError::CorruptHeader("CHM reset frame intra offset overflow".into())
                    })?;
                    let frame_left = info.block_len.saturating_sub(intra as u64);
                    let need = usize::try_from(left.min(frame_left)).unwrap_or(usize::MAX);
                    let min_needed = intra.checked_add(need).ok_or_else(|| {
                        ZiprError::CorruptHeader("CHM frame read offset overflow".into())
                    })?;
                    let frame = self.decode_reset_frame(
                        info,
                        frame_idx,
                        min_needed,
                        allow_full_cache,
                        entry_name,
                        packed_size,
                        written,
                        guard,
                    )?;
                    if intra >= frame.len() {
                        return Err(ZiprError::CorruptHeader(
                            "CHM decoded LZXC frame shorter than entry offset".into(),
                        ));
                    }
                    let take = usize::try_from(left).unwrap_or(usize::MAX).min(frame.len() - intra);
                    let slice = &frame[intra..intra + take];
                    for chunk in slice.chunks(STREAM_SCRATCH_BYTES) {
                        if cancel.load(Ordering::Relaxed) {
                            return Err(ZiprError::Cancelled);
                        }
                        let n = chunk.len() as u64;
                        written = written.saturating_add(n);
                        guard.record_bytes(n)?;
                        guard.check_ratio(entry_name, written, packed_size)?;
                        out.write_all(chunk)?;
                    }
                    cur = cur.saturating_add(take as u64);
                    left = left.saturating_sub(take as u64);
                }
            }
            other => {
                return Err(ZiprError::UnsupportedFormat(format!(
                    "unsupported CHM content section {other}"
                )));
            }
        }
        Ok(written)
    }
}

impl ArchiveContainer for ChmContainer {
    fn format(&self) -> FormatId {
        FormatId::Chm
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
        let span = self
            .spans
            .get(idx)
            .ok_or_else(|| ZiprError::EntryNotFound(entry_id.to_string()))?;
        let entry = self
            .entries
            .get(idx)
            .ok_or_else(|| ZiprError::EntryNotFound(entry_id.to_string()))?;
        if entry.is_dir {
            return Ok(Vec::new());
        }
        let cap_u64 = max_bytes.map_or(span.length, |m| span.length.min(m as u64));
        if cap_u64 > MAX_IN_MEMORY_BYTES as u64 {
            return Err(ZiprError::Codec {
                codec: "CHM".into(),
                message: format!(
                    "CHM entry ({cap_u64} bytes) exceeds {} MiB in-memory limit; use extract_to",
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
            codec: "CHM".into(),
            message: "CHM entry buffer size overflow".into(),
        })?;
        let stream_cap = max_bytes.and_then(|m| ((m as u64) < span.length).then_some(m as u64));
        let mut sink = LimitedVec {
            buf: Vec::with_capacity(cap_usize.min(1024 * 1024)),
            cap: cap_usize,
        };
        let guard = BombGuard::new(BombLimits {
            max_compression_ratio: None,
            ..Default::default()
        });
        let cancel = AtomicBool::new(false);
        self.stream_span(
            span,
            &entry.path,
            entry.packed_size,
            stream_cap,
            &mut sink,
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
        let span = self
            .spans
            .get(idx)
            .ok_or_else(|| ZiprError::EntryNotFound(entry_id.to_string()))?;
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
        let guard = BombGuard::new(*limits);
        guard.record_file()?;
        self.stream_span(span, &entry.path, entry.packed_size, None, out, &guard, cancel)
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
            if let Some(span) = self.spans.get(idx) {
                guard.record_file()?;
                let n = self.stream_span(
                    span,
                    &entry.path,
                    entry.packed_size,
                    None,
                    &mut io::sink(),
                    &guard,
                    &cancel,
                )?;
                files += 1;
                total = total.checked_add(n).ok_or_else(|| ZiprError::Codec {
                    codec: "CHM".into(),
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

        for (entry, target_ref) in &file_targets {
            if options.cancel_flag.load(Ordering::Relaxed) {
                return Err(ZiprError::Cancelled);
            }
            let idx = usize::try_from(entry.id)
                .map_err(|_| ZiprError::EntryNotFound(entry.id.to_string()))?;
            let span = self
                .spans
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
                self.stream_span(
                    span,
                    &entry.path,
                    entry.packed_size,
                    None,
                    &mut writer,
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

fn read_u32_le(b: &[u8], off: usize) -> Result<u32> {
    let end = off
        .checked_add(4)
        .ok_or_else(|| ZiprError::CorruptHeader("CHM offset overflow".into()))?;
    let s = b
        .get(off..end)
        .ok_or_else(|| ZiprError::CorruptHeader("truncated CHM u32".into()))?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_i32_le(b: &[u8], off: usize) -> Result<i32> {
    Ok(read_u32_le(b, off)? as i32)
}

fn read_u64_le(b: &[u8], off: usize) -> Result<u64> {
    let end = off
        .checked_add(8)
        .ok_or_else(|| ZiprError::CorruptHeader("CHM offset overflow".into()))?;
    let s = b
        .get(off..end)
        .ok_or_else(|| ZiprError::CorruptHeader("truncated CHM u64".into()))?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn read_encint(data: &[u8], pos: &mut usize) -> Result<u64> {
    let mut val = 0u64;
    for _ in 0..10 {
        let b = *data
            .get(*pos)
            .ok_or_else(|| ZiprError::CorruptHeader("truncated CHM encint".into()))?;
        *pos += 1;
        if val > (u64::MAX >> 7) {
            return Err(ZiprError::CorruptHeader("CHM encint overflow".into()));
        }
        val = (val << 7) | u64::from(b & 0x7F);
        if (b & 0x80) == 0 {
            return Ok(val);
        }
    }
    Err(ZiprError::CorruptHeader("CHM encint exceeds 10 bytes".into()))
}

fn parse_chm(bytes: &[u8]) -> Result<(u64, Vec<VfsEntry>, Vec<ChmSpan>, Option<MsCompressedInfo>)> {
    if bytes.len() < ITSF_V2_MIN_LEN || &bytes[0..4] != ITSF_MAGIC {
        return Err(ZiprError::CorruptHeader("missing CHM ITSF header".into()));
    }
    let version = read_u32_le(bytes, 4)?;
    if version != 2 && version != 3 {
        return Err(ZiprError::UnsupportedFormat(format!(
            "unsupported CHM ITSF version {version}"
        )));
    }
    if version == 3 && bytes.len() < ITSF_V3_MIN_LEN {
        return Err(ZiprError::CorruptHeader("truncated CHM ITSF v3 header".into()));
    }
    let dir_offset = read_u64_le(bytes, 0x48)?;
    let dir_len = read_u64_le(bytes, 0x50)?;
    let dir_end = dir_offset
        .checked_add(dir_len)
        .ok_or_else(|| ZiprError::CorruptHeader("CHM directory offset overflow".into()))?;
    if dir_end > bytes.len() as u64 {
        return Err(ZiprError::CorruptHeader("CHM directory extends past EOF".into()));
    }
    let data_offset = if version == 3 {
        read_u64_le(bytes, 0x58)?
    } else {
        dir_end
    };
    if data_offset > bytes.len() as u64 {
        return Err(ZiprError::CorruptHeader("CHM data_offset past EOF".into()));
    }

    let dir_start = usize::try_from(dir_offset)
        .map_err(|_| ZiprError::CorruptHeader("CHM directory offset overflow".into()))?;
    let dir_end_idx = usize::try_from(dir_end)
        .map_err(|_| ZiprError::CorruptHeader("CHM directory end overflow".into()))?;
    let dir = &bytes[dir_start..dir_end_idx];
    if dir.len() < ITSP_MIN_LEN || &dir[0..4] != ITSP_MAGIC {
        return Err(ZiprError::CorruptHeader("missing CHM ITSP directory header".into()));
    }
    let itsp_hdr_len = read_u32_le(dir, 8)? as usize;
    let chunk_size = read_u32_le(dir, 0x10)? as usize;
    let first_pmgl = read_u32_le(dir, 0x20)?;
    let num_chunks = read_u32_le(dir, 0x2C)? as usize;

    if itsp_hdr_len < ITSP_MIN_LEN || itsp_hdr_len > dir.len() {
        return Err(ZiprError::CorruptHeader("invalid CHM ITSP header length".into()));
    }
    if chunk_size < 512 || chunk_size > 1024 * 1024 {
        return Err(ZiprError::CorruptHeader(format!(
            "invalid CHM directory chunk_size {chunk_size}"
        )));
    }
    if num_chunks > MAX_CHUNKS {
        return Err(ZiprError::CorruptHeader(format!(
            "CHM directory chunk count ({num_chunks}) exceeds limit ({MAX_CHUNKS})"
        )));
    }

    let chunks_base = itsp_hdr_len;
    let mut ctrl_span: Option<ChmSpan> = None;
    let mut content_span: Option<ChmSpan> = None;
    let mut span_info_span: Option<ChmSpan> = None;
    let mut reset_table_span: Option<ChmSpan> = None;

    let mut entries = Vec::new();
    let mut spans = Vec::new();
    let mut visited = HashSet::new();
    let mut cur_chunk_i = first_pmgl as i32;

    while cur_chunk_i >= 0 {
        let cur_chunk = cur_chunk_i as u32;
        if !visited.insert(cur_chunk) {
            return Err(ZiprError::CorruptHeader(format!(
                "CHM PMGL directory cycle detected at chunk {cur_chunk}"
            )));
        }
        if visited.len() > num_chunks.max(1) {
            return Err(ZiprError::CorruptHeader(format!(
                "CHM PMGL directory chain exceeds declared chunk count ({num_chunks})"
            )));
        }
        let chunk_idx = usize::try_from(cur_chunk)
            .map_err(|_| ZiprError::CorruptHeader("CHM PMGL chunk index overflow".into()))?;
        let c_off = chunks_base
            .checked_add(chunk_idx.checked_mul(chunk_size).ok_or_else(|| {
                ZiprError::CorruptHeader("CHM PMGL chunk offset overflow".into())
            })?)
            .ok_or_else(|| ZiprError::CorruptHeader("CHM PMGL offset overflow".into()))?;
        let c_end = c_off
            .checked_add(chunk_size)
            .ok_or_else(|| ZiprError::CorruptHeader("CHM PMGL chunk end overflow".into()))?;
        let chunk = dir
            .get(c_off..c_end)
            .ok_or_else(|| ZiprError::CorruptHeader("CHM PMGL chunk truncated".into()))?;
        if &chunk[0..4] != PMGL_MAGIC {
            return Err(ZiprError::CorruptHeader("invalid CHM PMGL chunk magic".into()));
        }
        let free_space = read_u32_le(chunk, 4)? as usize;
        let next_chunk = read_i32_le(chunk, 0x10)?;
        let entries_end = chunk_size
            .checked_sub(free_space)
            .filter(|&e| e >= PMGL_HEADER_LEN)
            .ok_or_else(|| ZiprError::CorruptHeader("invalid CHM PMGL free_space".into()))?;

        let mut pos = PMGL_HEADER_LEN;
        while pos < entries_end {
            if entries.len() >= MAX_ENTRIES {
                return Err(ZiprError::CorruptHeader("CHM entry count exceeds safety limit".into()));
            }
            let name_len = usize::try_from(read_encint(chunk, &mut pos)?).map_err(|_| {
                ZiprError::CorruptHeader("CHM entry name length overflow".into())
            })?;
            let name_end = pos
                .checked_add(name_len)
                .filter(|&e| e <= entries_end)
                .ok_or_else(|| ZiprError::CorruptHeader("CHM entry name out of bounds".into()))?;
            let raw_name = String::from_utf8_lossy(&chunk[pos..name_end]).into_owned();
            pos = name_end;
            let section = read_encint(chunk, &mut pos)?;
            let offset = read_encint(chunk, &mut pos)?;
            let length = read_encint(chunk, &mut pos)?;
            if pos > entries_end {
                return Err(ZiprError::CorruptHeader("CHM PMGL entry crosses chunk end".into()));
            }

            let span = ChmSpan {
                section,
                offset,
                length,
            };
            match raw_name.as_str() {
                CTRL_DATA_PATH => ctrl_span = Some(span),
                CONTENT_PATH => content_span = Some(span),
                SPAN_INFO_PATH => span_info_span = Some(span),
                RESET_TABLE_PATH => reset_table_span = Some(span),
                _ => {
                    // Skip internal CHM metadata namespaces (`::...`, `/#...`, `/$...`).
                    if raw_name.starts_with("::")
                        || raw_name.starts_with("/#")
                        || raw_name.starts_with("/$")
                        || raw_name == "/"
                        || raw_name.is_empty()
                    {
                        continue;
                    }
                    let is_dir = raw_name.ends_with('/');
                    let cleaned = raw_name.trim_start_matches('/');
                    let mut entry = VfsEntry::from_raw_path(entries.len() as u64, cleaned, is_dir);
                    entry.size = if is_dir { 0 } else { length };
                    entry.packed_size = if section == 0 { length } else { length.max(1) };
                    entry.codec = if section == 1 {
                        CodecId::Lzx
                    } else {
                        CodecId::Store
                    };
                    entry.data_offset = offset;
                    entry.data_len = length;
                    entries.push(entry);
                    spans.push(span);
                }
            }
        }

        cur_chunk_i = next_chunk;
    }

    let compressed = if let (Some(ctrl), Some(content), Some(reset)) =
        (ctrl_span, content_span, reset_table_span)
    {
        Some(parse_mscompressed(
            bytes,
            data_offset,
            &ctrl,
            &content,
            span_info_span.as_ref(),
            &reset,
        )?)
    } else {
        None
    };

    // Update Section 1 packed_size hint for BombGuard ratio calculation against compressed stream size.
    if let Some(ref info) = compressed {
        for (entry, span) in entries.iter_mut().zip(spans.iter()) {
            if span.section == 1 && info.uncompressed_len > 0 {
                let est = ((entry.size as u128 * info.content_length as u128)
                    / info.uncompressed_len as u128) as u64;
                entry.packed_size = est.max(1);
            }
        }
    }

    Ok((data_offset, entries, spans, compressed))
}

fn parse_mscompressed(
    bytes: &[u8],
    data_offset: u64,
    ctrl: &ChmSpan,
    content: &ChmSpan,
    span_info: Option<&ChmSpan>,
    reset: &ChmSpan,
) -> Result<MsCompressedInfo> {
    let slice_sec0 = |sp: &ChmSpan, label: &str| -> Result<&[u8]> {
        let start = data_offset
            .checked_add(sp.offset)
            .ok_or_else(|| ZiprError::CorruptHeader(format!("CHM {label} offset overflow")))?;
        let end = start
            .checked_add(sp.length)
            .ok_or_else(|| ZiprError::CorruptHeader(format!("CHM {label} end overflow")))?;
        let start_idx = usize::try_from(start)
            .map_err(|_| ZiprError::CorruptHeader(format!("CHM {label} offset overflow")))?;
        let end_idx = usize::try_from(end)
            .map_err(|_| ZiprError::CorruptHeader(format!("CHM {label} end overflow")))?;
        bytes
            .get(start_idx..end_idx)
            .ok_or_else(|| ZiprError::CorruptHeader(format!("CHM {label} truncated")))
    };

    let cd = slice_sec0(ctrl, "ControlData")?;
    if cd.len() < 24 || &cd[4..8] != LZXC_MAGIC {
        return Err(ZiprError::CorruptHeader("invalid CHM LZXC ControlData".into()));
    }
    let cd_ver = read_u32_le(cd, 8)?;
    let raw_reset = read_u32_le(cd, 12)? as usize;
    let raw_window = read_u32_le(cd, 16)? as usize;
    let (reset_interval, window_size) = match cd_ver {
        1 => (raw_reset, raw_window),
        2 => (
            raw_reset.checked_mul(0x8000).ok_or_else(|| {
                ZiprError::CorruptHeader("CHM LZXC reset_interval overflow".into())
            })?,
            raw_window.checked_mul(0x8000).ok_or_else(|| {
                ZiprError::CorruptHeader("CHM LZXC window_size overflow".into())
            })?,
        ),
        other => {
            return Err(ZiprError::UnsupportedFormat(format!(
                "unsupported CHM LZXC ControlData version {other}"
            )));
        }
    };
    if !window_size.is_power_of_two() || !(32_768..=2 * 1024 * 1024).contains(&window_size) {
        return Err(ZiprError::CorruptHeader(format!(
            "invalid CHM LZXC window_size {window_size}"
        )));
    }
    let window_bits = window_size.trailing_zeros() as u8;

    let rt = slice_sec0(reset, "ResetTable")?;
    if rt.len() < 40 {
        return Err(ZiprError::CorruptHeader("CHM ResetTable shorter than 40 bytes".into()));
    }
    let num_entries = read_u32_le(rt, 4)? as usize;
    let entry_size = read_u32_le(rt, 8)? as usize;
    let table_off = read_u32_le(rt, 12)? as usize;
    let rt_uncomp_len = read_u64_le(rt, 16)?;
    let block_len = read_u64_le(rt, 32)?;

    if num_entries > MAX_RESET_ENTRIES || entry_size != 8 {
        return Err(ZiprError::CorruptHeader(
            "invalid CHM ResetTable entry count or entry_size".into(),
        ));
    }
    let table_bytes = num_entries
        .checked_mul(entry_size)
        .ok_or_else(|| ZiprError::CorruptHeader("CHM ResetTable size overflow".into()))?;
    let table_end = table_off
        .checked_add(table_bytes)
        .filter(|&e| e <= rt.len())
        .ok_or_else(|| ZiprError::CorruptHeader("CHM ResetTable entries truncated".into()))?;

    let mut reset_offsets = Vec::with_capacity(num_entries);
    for off in (table_off..table_end).step_by(8) {
        reset_offsets.push(read_u64_le(rt, off)?);
    }

    let uncompressed_len = if let Some(si) = span_info {
        let sb = slice_sec0(si, "SpanInfo")?;
        if sb.len() >= 8 {
            read_u64_le(sb, 0)?
        } else {
            rt_uncomp_len
        }
    } else {
        rt_uncomp_len
    };
    if uncompressed_len > MAX_UNCOMPRESSED_SECTION_BYTES {
        return Err(ZiprError::CorruptHeader(
            "CHM MSCompressed uncompressed length exceeds safety limit".into(),
        ));
    }

    Ok(MsCompressedInfo {
        window_bits,
        reset_interval: reset_interval.max(1),
        content_offset: content.offset,
        content_length: content.length,
        uncompressed_len,
        block_len,
        reset_offsets,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use zipr_core::ConflictPolicy;

    fn write_encint(out: &mut Vec<u8>, mut v: u64) {
        let mut buf = [0u8; 10];
        let mut idx = 0usize;
        buf[idx] = (v & 0x7F) as u8;
        idx += 1;
        v >>= 7;
        while v > 0 {
            buf[idx] = 0x80 | ((v & 0x7F) as u8);
            idx += 1;
            v >>= 7;
        }
        for i in (0..idx).rev() {
            out.push(buf[i]);
        }
    }

    fn encode_lzx_uncompressed_frame(payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut buf = 0u32;
        let mut bits = 0u32;
        fn push_bits(out: &mut Vec<u8>, buf: &mut u32, bits: &mut u32, val: u32, n: u32) {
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
        push_bits(&mut out, &mut buf, &mut bits, 0, 1); // no intel E8
        push_bits(&mut out, &mut buf, &mut bits, 3, 3); // BLOCKTYPE_UNCOMPRESSED
        let blen = payload.len() as u32;
        push_bits(&mut out, &mut buf, &mut bits, blen >> 8, 16);
        push_bits(&mut out, &mut buf, &mut bits, blen & 0xFF, 8);
        if bits == 0 {
            out.extend_from_slice(&0u16.to_le_bytes());
        } else {
            let pad = 16 - bits;
            push_bits(&mut out, &mut buf, &mut bits, 0, pad);
        }
        out.extend_from_slice(&1u32.to_le_bytes()); // R0
        out.extend_from_slice(&1u32.to_le_bytes()); // R1
        out.extend_from_slice(&1u32.to_le_bytes()); // R2
        out.extend_from_slice(payload);
        if (payload.len() & 1) != 0 {
            out.push(0);
        }
        out
    }

    fn build_synthetic_chm(version: u32, entries: &[(&str, u64, u64, u64)], sec0_data: &[u8]) -> Vec<u8> {
        let chunk_size = 4096usize;
        let mut pmgl = vec![0u8; chunk_size];
        let mut body = Vec::new();
        for &(name, section, off, len) in entries {
            write_encint(&mut body, name.len() as u64);
            body.extend_from_slice(name.as_bytes());
            write_encint(&mut body, section);
            write_encint(&mut body, off);
            write_encint(&mut body, len);
        }
        let free_space = chunk_size - PMGL_HEADER_LEN - body.len();
        pmgl[0..4].copy_from_slice(PMGL_MAGIC);
        pmgl[4..8].copy_from_slice(&(free_space as u32).to_le_bytes());
        pmgl[0x0C..0x10].copy_from_slice(&(-1i32).to_le_bytes());
        pmgl[0x10..0x14].copy_from_slice(&(-1i32).to_le_bytes());
        pmgl[PMGL_HEADER_LEN..PMGL_HEADER_LEN + body.len()].copy_from_slice(&body);

        let mut itsp = vec![0u8; ITSP_MIN_LEN];
        itsp[0..4].copy_from_slice(ITSP_MAGIC);
        itsp[4..8].copy_from_slice(&1u32.to_le_bytes());
        itsp[8..12].copy_from_slice(&(ITSP_MIN_LEN as u32).to_le_bytes());
        itsp[0x10..0x14].copy_from_slice(&(chunk_size as u32).to_le_bytes());
        itsp[0x14..0x18].copy_from_slice(&2u32.to_le_bytes());
        itsp[0x1C..0x20].copy_from_slice(&(-1i32).to_le_bytes());
        itsp[0x20..0x24].copy_from_slice(&0u32.to_le_bytes()); // first_pmgl
        itsp[0x24..0x28].copy_from_slice(&0u32.to_le_bytes()); // last_pmgl
        itsp[0x2C..0x30].copy_from_slice(&1u32.to_le_bytes()); // num_chunks

        let hdr_len = if version == 3 { ITSF_V3_MIN_LEN } else { ITSF_V2_MIN_LEN };
        let dir_offset = hdr_len as u64;
        let dir_len = (itsp.len() + pmgl.len()) as u64;
        let data_offset = dir_offset + dir_len;

        let mut out = vec![0u8; hdr_len];
        out[0..4].copy_from_slice(ITSF_MAGIC);
        out[4..8].copy_from_slice(&version.to_le_bytes());
        out[8..12].copy_from_slice(&(hdr_len as u32).to_le_bytes());
        out[0x48..0x50].copy_from_slice(&dir_offset.to_le_bytes());
        out[0x50..0x58].copy_from_slice(&dir_len.to_le_bytes());
        if version == 3 {
            out[0x58..0x60].copy_from_slice(&data_offset.to_le_bytes());
        }
        out.extend_from_slice(&itsp);
        out.extend_from_slice(&pmgl);
        out.extend_from_slice(sec0_data);
        out
    }

    #[test]
    fn chm_extracts_section0_and_section1_lzxc_and_verifies() {
        let raw_file = b"Raw section 0 CHM content!".to_vec();
        let comp_file1 = b"Hello from MSCompressed CHM LZXC stream! ".repeat(20);
        let comp_file2 = b"Second file sharing the same LZXC reset frame.".to_vec();
        let mut uncomp_sec1 = Vec::new();
        uncomp_sec1.extend_from_slice(&comp_file1);
        uncomp_sec1.extend_from_slice(&comp_file2);
        let lzx_content = encode_lzx_uncompressed_frame(&uncomp_sec1);

        // ControlData (ver 2: 1 * 32 KiB reset, 1 * 32 KiB window)
        let mut ctrl = Vec::new();
        ctrl.extend_from_slice(&6u32.to_le_bytes());
        ctrl.extend_from_slice(LZXC_MAGIC);
        ctrl.extend_from_slice(&2u32.to_le_bytes()); // ver 2
        ctrl.extend_from_slice(&1u32.to_le_bytes()); // reset_interval = 32 KiB
        ctrl.extend_from_slice(&1u32.to_le_bytes()); // window_size = 32 KiB
        ctrl.extend_from_slice(&0u32.to_le_bytes()); // cache_size

        // ResetTable (1 entry at offset 0)
        let mut rt = Vec::new();
        rt.extend_from_slice(&2u32.to_le_bytes()); // ver
        rt.extend_from_slice(&1u32.to_le_bytes()); // num_entries
        rt.extend_from_slice(&8u32.to_le_bytes()); // entry_size
        rt.extend_from_slice(&40u32.to_le_bytes()); // table_offset
        rt.extend_from_slice(&(uncomp_sec1.len() as u64).to_le_bytes());
        rt.extend_from_slice(&(lzx_content.len() as u64).to_le_bytes());
        rt.extend_from_slice(&32_768u64.to_le_bytes());
        rt.extend_from_slice(&0u64.to_le_bytes());

        let span_info = (uncomp_sec1.len() as u64).to_le_bytes().to_vec();

        // Pack Section 0 blobs
        let mut sec0 = Vec::new();
        let raw_off = sec0.len() as u64;
        sec0.extend_from_slice(&raw_file);
        let ctrl_off = sec0.len() as u64;
        sec0.extend_from_slice(&ctrl);
        let rt_off = sec0.len() as u64;
        sec0.extend_from_slice(&rt);
        let si_off = sec0.len() as u64;
        sec0.extend_from_slice(&span_info);
        let content_off = sec0.len() as u64;
        sec0.extend_from_slice(&lzx_content);

        let dir_entries = [
            (CTRL_DATA_PATH, 0, ctrl_off, ctrl.len() as u64),
            (RESET_TABLE_PATH, 0, rt_off, rt.len() as u64),
            (SPAN_INFO_PATH, 0, si_off, span_info.len() as u64),
            (CONTENT_PATH, 0, content_off, lzx_content.len() as u64),
            ("/raw.txt", 0, raw_off, raw_file.len() as u64),
            ("/docs/index.html", 1, 0, comp_file1.len() as u64),
            (
                "/docs/second.txt",
                1,
                comp_file1.len() as u64,
                comp_file2.len() as u64,
            ),
            ("/#SYSTEM", 0, 0, 0),
        ];

        let chm = build_synthetic_chm(3, &dir_entries, &sec0);
        let c = ChmContainer::open(ArchiveSource::from_bytes("help.chm", chm)).unwrap();
        assert_eq!(c.entries().len(), 3);
        assert_eq!(c.read_entry_bytes(0, None, None).unwrap(), raw_file);
        assert_eq!(c.read_entry_bytes(1, None, None).unwrap(), comp_file1);
        assert_eq!(c.read_entry_bytes(2, None, None).unwrap(), comp_file2);

        let mut streamed = Vec::new();
        assert_eq!(
            c.write_entry_to(1, None, &BombLimits::default(), None, &mut streamed)
                .unwrap(),
            comp_file1.len() as u64
        );
        assert_eq!(streamed, comp_file1);

        let expected_total = (raw_file.len() + comp_file1.len() + comp_file2.len()) as u64;
        assert_eq!(c.verify_all(None).unwrap(), (3, expected_total));

        let tmp = tempfile::tempdir().unwrap();
        let mut opts = ExtractOptions::new(tmp.path().join("out"));
        opts.conflict = ConflictPolicy::Overwrite;
        let sum = c.extract_to(&opts, None).unwrap();
        assert_eq!(sum.files_extracted, 3);
        assert_eq!(fs::read(opts.dest_dir.join("raw.txt")).unwrap(), raw_file);
        assert_eq!(
            fs::read(opts.dest_dir.join("docs/index.html")).unwrap(),
            comp_file1
        );
        assert_eq!(
            fs::read(opts.dest_dir.join("docs/second.txt")).unwrap(),
            comp_file2
        );
    }

    #[test]
    fn chm_rejects_path_traversal_and_supports_itsf_v2() {
        let chm_v2 = build_synthetic_chm(2, &[("/a.txt", 0, 0, 4)], b"test");
        let c = ChmContainer::open(ArchiveSource::from_bytes("v2.chm", chm_v2)).unwrap();
        assert_eq!(c.read_entry_bytes(0, None, None).unwrap(), b"test");

        let chm_evil = build_synthetic_chm(3, &[("/../evil.txt", 0, 0, 4)], b"boom");
        let c_evil = ChmContainer::open(ArchiveSource::from_bytes("evil.chm", chm_evil)).unwrap();
        let tmp = tempfile::tempdir().unwrap();
        assert!(c_evil.extract_to(&ExtractOptions::new(tmp.path()), None).is_err());
    }

    #[test]
    fn chm_read_encint_bounds_and_u64_max() {
        // Exact u64::MAX (10 bytes: 0x81, 8x 0xFF, 0x7F) must round-trip cleanly.
        let mut max_buf = Vec::new();
        write_encint(&mut max_buf, u64::MAX);
        assert_eq!(
            max_buf,
            vec![0x81, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F]
        );
        let mut pos = 0;
        assert_eq!(read_encint(&max_buf, &mut pos).unwrap(), u64::MAX);
        assert_eq!(pos, 10);

        // u64::MAX + 1 (10 bytes: 0x82, 8x 0x80, 0x00) must report overflow.
        let overflow_bytes = [0x82, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00];
        pos = 0;
        assert!(matches!(
            read_encint(&overflow_bytes, &mut pos),
            Err(ZiprError::CorruptHeader(ref msg)) if msg.contains("overflow")
        ));

        // 70-bit all-ones terminating 10-byte encint must also report overflow.
        let all_ones = [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F];
        pos = 0;
        assert!(matches!(
            read_encint(&all_ones, &mut pos),
            Err(ZiprError::CorruptHeader(ref msg)) if msg.contains("overflow")
        ));

        // Unterminated 10-byte encint (continuation bit set on 10th byte) must fail.
        let unterminated = [0x81, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x80];
        pos = 0;
        assert!(matches!(
            read_encint(&unterminated, &mut pos),
            Err(ZiprError::CorruptHeader(ref msg)) if msg.contains("10 bytes")
        ));

        // Truncated encint must fail.
        pos = 0;
        assert!(matches!(
            read_encint(&[0x81], &mut pos),
            Err(ZiprError::CorruptHeader(_))
        ));

        // End-to-end: PMGL entry with overflowing length encint must fail ChmContainer::open.
        let chunk_size = 4096usize;
        let mut pmgl = vec![0u8; chunk_size];
        let mut body = Vec::new();
        let name = "/a.txt";
        write_encint(&mut body, name.len() as u64);
        body.extend_from_slice(name.as_bytes());
        write_encint(&mut body, 0); // section
        write_encint(&mut body, 0); // offset
        body.extend_from_slice(&overflow_bytes); // length overflows u64
        let free_space = chunk_size - PMGL_HEADER_LEN - body.len();
        pmgl[0..4].copy_from_slice(PMGL_MAGIC);
        pmgl[4..8].copy_from_slice(&(free_space as u32).to_le_bytes());
        pmgl[0x0C..0x10].copy_from_slice(&(-1i32).to_le_bytes());
        pmgl[0x10..0x14].copy_from_slice(&(-1i32).to_le_bytes());
        pmgl[PMGL_HEADER_LEN..PMGL_HEADER_LEN + body.len()].copy_from_slice(&body);

        let mut itsp = vec![0u8; ITSP_MIN_LEN];
        itsp[0..4].copy_from_slice(ITSP_MAGIC);
        itsp[4..8].copy_from_slice(&1u32.to_le_bytes());
        itsp[8..12].copy_from_slice(&(ITSP_MIN_LEN as u32).to_le_bytes());
        itsp[0x10..0x14].copy_from_slice(&(chunk_size as u32).to_le_bytes());
        itsp[0x14..0x18].copy_from_slice(&2u32.to_le_bytes());
        itsp[0x1C..0x20].copy_from_slice(&(-1i32).to_le_bytes());
        itsp[0x20..0x24].copy_from_slice(&0u32.to_le_bytes());
        itsp[0x24..0x28].copy_from_slice(&0u32.to_le_bytes());
        itsp[0x2C..0x30].copy_from_slice(&1u32.to_le_bytes());

        let hdr_len = ITSF_V3_MIN_LEN;
        let dir_offset = hdr_len as u64;
        let dir_len = (itsp.len() + pmgl.len()) as u64;
        let data_offset = dir_offset + dir_len;

        let mut chm = vec![0u8; hdr_len];
        chm[0..4].copy_from_slice(ITSF_MAGIC);
        chm[4..8].copy_from_slice(&3u32.to_le_bytes());
        chm[8..12].copy_from_slice(&(hdr_len as u32).to_le_bytes());
        chm[0x48..0x50].copy_from_slice(&dir_offset.to_le_bytes());
        chm[0x50..0x58].copy_from_slice(&dir_len.to_le_bytes());
        chm[0x58..0x60].copy_from_slice(&data_offset.to_le_bytes());
        chm.extend_from_slice(&itsp);
        chm.extend_from_slice(&pmgl);

        let err = ChmContainer::open(ArchiveSource::from_bytes("encint_overflow.chm", chm))
            .err()
            .expect("overflowing encint must be rejected");
        assert!(
            matches!(err, ZiprError::CorruptHeader(ref msg) if msg.contains("overflow")),
            "expected CHM encint overflow error, got {err:?}"
        );
    }

    fn build_chm_with_mscompressed(
        block_len: u64,
        uncomp_len: u64,
        reset_offsets: &[u64],
        content: &[u8],
        entry_len: u64,
    ) -> Vec<u8> {
        let mut ctrl = Vec::new();
        ctrl.extend_from_slice(&6u32.to_le_bytes());
        ctrl.extend_from_slice(LZXC_MAGIC);
        ctrl.extend_from_slice(&2u32.to_le_bytes()); // ver 2
        ctrl.extend_from_slice(&2u32.to_le_bytes()); // 64 KiB reset interval
        ctrl.extend_from_slice(&2u32.to_le_bytes()); // 64 KiB window
        ctrl.extend_from_slice(&0u32.to_le_bytes());

        let mut rt = Vec::new();
        rt.extend_from_slice(&2u32.to_le_bytes());
        rt.extend_from_slice(&(reset_offsets.len() as u32).to_le_bytes());
        rt.extend_from_slice(&8u32.to_le_bytes());
        rt.extend_from_slice(&40u32.to_le_bytes());
        rt.extend_from_slice(&uncomp_len.to_le_bytes());
        rt.extend_from_slice(&(content.len() as u64).to_le_bytes());
        rt.extend_from_slice(&block_len.to_le_bytes());
        for &off in reset_offsets {
            rt.extend_from_slice(&off.to_le_bytes());
        }

        let span_info = uncomp_len.to_le_bytes().to_vec();
        let mut sec0 = Vec::new();
        let ctrl_off = sec0.len() as u64;
        sec0.extend_from_slice(&ctrl);
        let rt_off = sec0.len() as u64;
        sec0.extend_from_slice(&rt);
        let si_off = sec0.len() as u64;
        sec0.extend_from_slice(&span_info);
        let content_off = sec0.len() as u64;
        sec0.extend_from_slice(content);

        let dir_entries = [
            (CTRL_DATA_PATH, 0, ctrl_off, ctrl.len() as u64),
            (RESET_TABLE_PATH, 0, rt_off, rt.len() as u64),
            (SPAN_INFO_PATH, 0, si_off, span_info.len() as u64),
            (CONTENT_PATH, 0, content_off, content.len() as u64),
            ("/payload.bin", 1, 0, entry_len),
        ];
        build_synthetic_chm(3, &dir_entries, &sec0)
    }

    #[test]
    fn chm_rejects_pmgl_cycle_and_chunk_count_overflow() {
        let build_pmgl = |next_chunk: i32| -> Vec<u8> {
            let chunk_size = 4096usize;
            let mut pmgl = vec![0u8; chunk_size];
            let mut body = Vec::new();
            let name = "/a.txt";
            write_encint(&mut body, name.len() as u64);
            body.extend_from_slice(name.as_bytes());
            write_encint(&mut body, 0);
            write_encint(&mut body, 0);
            write_encint(&mut body, 4);
            let free_space = chunk_size - PMGL_HEADER_LEN - body.len();
            pmgl[0..4].copy_from_slice(PMGL_MAGIC);
            pmgl[4..8].copy_from_slice(&(free_space as u32).to_le_bytes());
            pmgl[0x0C..0x10].copy_from_slice(&(-1i32).to_le_bytes());
            pmgl[0x10..0x14].copy_from_slice(&next_chunk.to_le_bytes());
            pmgl[PMGL_HEADER_LEN..PMGL_HEADER_LEN + body.len()].copy_from_slice(&body);
            pmgl
        };

        let wrap_itsf = |num_chunks: u32, pmgl_bytes: &[u8]| -> Vec<u8> {
            let mut itsp = vec![0u8; ITSP_MIN_LEN];
            itsp[0..4].copy_from_slice(ITSP_MAGIC);
            itsp[4..8].copy_from_slice(&1u32.to_le_bytes());
            itsp[8..12].copy_from_slice(&(ITSP_MIN_LEN as u32).to_le_bytes());
            itsp[0x10..0x14].copy_from_slice(&4096u32.to_le_bytes());
            itsp[0x14..0x18].copy_from_slice(&2u32.to_le_bytes());
            itsp[0x1C..0x20].copy_from_slice(&(-1i32).to_le_bytes());
            itsp[0x20..0x24].copy_from_slice(&0u32.to_le_bytes());
            itsp[0x24..0x28].copy_from_slice(&0u32.to_le_bytes());
            itsp[0x2C..0x30].copy_from_slice(&num_chunks.to_le_bytes());

            let hdr_len = ITSF_V3_MIN_LEN;
            let dir_offset = hdr_len as u64;
            let dir_len = (itsp.len() + pmgl_bytes.len()) as u64;
            let data_offset = dir_offset + dir_len;

            let mut chm = vec![0u8; hdr_len];
            chm[0..4].copy_from_slice(ITSF_MAGIC);
            chm[4..8].copy_from_slice(&3u32.to_le_bytes());
            chm[8..12].copy_from_slice(&(hdr_len as u32).to_le_bytes());
            chm[0x48..0x50].copy_from_slice(&dir_offset.to_le_bytes());
            chm[0x50..0x58].copy_from_slice(&dir_len.to_le_bytes());
            chm[0x58..0x60].copy_from_slice(&data_offset.to_le_bytes());
            chm.extend_from_slice(&itsp);
            chm.extend_from_slice(pmgl_bytes);
            chm
        };

        // Self-cycle on chunk 0 must return CorruptHeader instead of silently breaking.
        let cycle_chm = wrap_itsf(1, &build_pmgl(0));
        let err = ChmContainer::open(ArchiveSource::from_bytes("cycle.chm", cycle_chm))
            .err()
            .expect("PMGL cycle must fail");
        assert!(
            matches!(err, ZiprError::CorruptHeader(ref msg) if msg.contains("cycle")),
            "expected cycle error, got {err:?}"
        );

        // Chain length exceeding declared num_chunks must return CorruptHeader.
        let mut two_chunks = build_pmgl(1);
        two_chunks.extend_from_slice(&build_pmgl(-1));
        let short_count_chm = wrap_itsf(1, &two_chunks);
        let err = ChmContainer::open(ArchiveSource::from_bytes("short_cnt.chm", short_count_chm))
            .err()
            .expect("PMGL chain exceeding num_chunks must fail");
        assert!(
            matches!(err, ZiprError::CorruptHeader(ref msg) if msg.contains("chunk count")),
            "expected chunk count error, got {err:?}"
        );
    }

    #[test]
    fn chm_pre_guard_rejects_bomb_and_truncates_preview_early() {
        // Single 64 KiB reset frame: first 32 KiB valid uncompressed, second 32 KiB corrupt.
        let first_half = vec![0xABu8; LZX_FRAME_SIZE];
        let mut content = encode_lzx_uncompressed_frame(&first_half);
        content.extend_from_slice(&[0xFFu8; 16]);
        let chm = build_chm_with_mscompressed(65_536, 65_536, &[0], &content, 65_536);
        let c = ChmContainer::open(ArchiveSource::from_bytes("partial.chm", chm)).unwrap();

        // Preview read stops after the first 32 KiB LZX frame and skips corrupt tail.
        assert_eq!(c.read_entry_bytes(0, None, Some(16)).unwrap(), vec![0xABu8; 16]);
        // Partial decode must not pollute cache; full verification still fails on corrupt tail.
        assert!(matches!(c.verify_all(None), Err(ZiprError::Codec { .. })));

        // Claimed 64 MiB frame from 16 garbage bytes must fail BombGuard before LzxDecoder runs.
        let bomb_size = 64 * 1024 * 1024u64;
        let bomb_chm = build_chm_with_mscompressed(bomb_size, bomb_size, &[0], &[0xFFu8; 16], bomb_size);
        let c_bomb = ChmContainer::open(ArchiveSource::from_bytes("bomb.chm", bomb_chm)).unwrap();
        let err = c_bomb.verify_all(None).unwrap_err();
        assert!(
            matches!(err, ZiprError::CorruptHeader(ref msg) if msg.contains("decompression bomb")),
            "expected pre-guard ratio rejection before codec decode, got {err:?}"
        );
        let limit = BombLimits {
            max_total_bytes: Some(1024),
            max_compression_ratio: None,
            ..Default::default()
        };
        let err = c_bomb
            .write_entry_to(0, None, &limit, None, &mut io::sink())
            .unwrap_err();
        assert!(
            matches!(err, ZiprError::CorruptHeader(ref msg) if msg.contains("bomb limit exceeded")),
            "expected pre-guard byte limit rejection before codec decode, got {err:?}"
        );
    }

    #[test]
    fn chm_rejects_high_entry_id_without_truncating() {
        let chm = build_synthetic_chm(2, &[("/a.txt", 0, 0, 4)], b"test");
        let c = ChmContainer::open(ArchiveSource::from_bytes("ids.chm", chm)).unwrap();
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
