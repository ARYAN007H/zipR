//! Clean-room read-only Nullsoft Scriptable Install System (NSIS) installer parser.
//!
//! Features:
//! - Bounded overlay scanner locating `\xEF\xBE\xAD\xDENullsoftInst` `firstheader`.
//! - Supports both solid and non-solid NSIS payloads across all 3 NSIS compression codecs:
//!   raw Deflate, Bzip2 (standard `BZh` and headerless `0x31 0x41 0x59` streams), and LZMA
//!   (5-byte properties + optional 1-byte x86 BCJ filter flag).
//! - Walks `BLOCK_ENTRIES` (`EW_CREATEDIR = 17`, `EW_EXTRACTFILE = 20`) resolving NSIS string
//!   table entries (`$INSTDIR`, `$PLUGINSDIR`, `$TEMP`, etc.) into safe relative VFS paths.
//! - Full `ArchiveContainer` parity: streaming `extract_to`, `write_entry_to`, bounded
//!   `read_entry_bytes` (256 MiB cap), and zero-disk `verify_all`.

use std::fs;
use std::io::{self, BufWriter, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use bzip2::read::BzDecoder;
use flate2::read::DeflateDecoder;
use lzma_rust2::LzmaReader;
use zipr_core::{
    ArchiveContainer, ArchiveSource, BombGuard, BombLimits, CodecId, DropCacheBufWriter,
    ExtractOptions, ExtractSummary, FormatId, ProgressUpdate, Result, VfsEntry, ZiprError,
    open_target_for_policy_checked, prepare_extract_targets, sanitize_extract_path,
};

use crate::detect::find_nsis_offset;

const MAX_HEADER_BYTES: usize = 64 * 1024 * 1024;
const MAX_IN_MEMORY_BYTES: usize = 256 * 1024 * 1024;
const MAX_ENTRIES: usize = 250_000;
const NSIS_ENTRY_SIZE: usize = 28;
const NSIS_BLOCKS_COUNT: usize = 8;
const BLOCK_ENTRIES: usize = 2;
const BLOCK_STRINGS: usize = 3;

const EW_CREATEDIR: i32 = 17;
const EW_EXTRACTFILE: i32 = 20;

const FLAG_COMPRESSED: u32 = 0x8000_0000;
const STREAM_CHUNK_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NsisCodec {
    Bzip2,
    Bzip2Headerless,
    Lzma {
        skip: usize,
        bcj: bool,
        props: u8,
        dict: u32,
    },
    Deflate,
}

impl NsisCodec {
    fn codec_id(self) -> CodecId {
        match self {
            Self::Bzip2 | Self::Bzip2Headerless => CodecId::Bzip2,
            Self::Lzma { .. } => CodecId::Lzma,
            Self::Deflate => CodecId::Deflate,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct NsisSolidInfo {
    payload_off: usize,
    payload_end: usize,
    codec_hint: NsisCodec,
}

#[derive(Debug, Clone)]
enum NsisFileLoc {
    /// Byte offset inside the decompressed solid stream (prefixed by `u32 LE` length).
    Solid { data_offset: usize },
    /// Byte offset inside the raw non-solid datablock (prefixed by `u32 LE` length|compressed).
    NonSolid { datablock_offset: usize },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutputCap {
    None,
    Truncate(usize),
    ErrorIfExceeds(usize),
}

/// Streaming read-only container for NSIS installer executables.
pub struct NsisContainer {
    source: ArchiveSource,
    entries: Vec<VfsEntry>,
    locs: Vec<Option<NsisFileLoc>>,
    solid: Option<NsisSolidInfo>,
    non_solid_base: usize,
    codec: CodecId,
}

impl NsisContainer {
    pub fn open(source: ArchiveSource) -> Result<Self> {
        let bytes = source.as_bytes();
        let (entries, locs, solid, non_solid_base, codec) = parse_nsis(bytes)?;
        Ok(Self {
            source,
            entries,
            locs,
            solid,
            non_solid_base,
            codec,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn stream_solid_entry(
        &self,
        solid: NsisSolidInfo,
        data_offset: usize,
        entry_name: &str,
        packed: u64,
        cap: OutputCap,
        out: &mut dyn Write,
        guard: &BombGuard,
        cancel: &AtomicBool,
    ) -> Result<u64> {
        if cap == OutputCap::Truncate(0) {
            return Ok(0);
        }
        let bytes = self.source.as_bytes();
        let raw = bytes
            .get(solid.payload_off..solid.payload_end)
            .ok_or_else(|| ZiprError::CorruptHeader("NSIS solid payload out of bounds".into()))?;
        let mut reader = open_nsis_reader(raw, solid.codec_hint)?;
        let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
        let mut total_decoded = 0u64;

        // Skip preceding bytes inside the solid stream without buffering the whole payload.
        let mut to_skip = data_offset as u64;
        while to_skip > 0 {
            if cancel.load(Ordering::Relaxed) {
                return Err(ZiprError::Cancelled);
            }
            let want = to_skip.min(buf.len() as u64) as usize;
            let n = match reader.read(&mut buf[..want]) {
                Ok(0) => {
                    return Err(ZiprError::CorruptHeader("NSIS solid entry truncated".into()));
                }
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    return Err(ZiprError::Codec {
                        codec: format!("NSIS/{:?}", solid.codec_hint.codec_id()),
                        message: e.to_string(),
                    });
                }
            };
            total_decoded = total_decoded.saturating_add(n as u64);
            guard.check_ratio(entry_name, total_decoded, packed)?;
            to_skip -= n as u64;
        }

        // Read 4-byte LE uncompressed entry length prefix.
        let mut len_buf = [0u8; 4];
        let mut len_pos = 0usize;
        while len_pos < 4 {
            if cancel.load(Ordering::Relaxed) {
                return Err(ZiprError::Cancelled);
            }
            let n = match reader.read(&mut len_buf[len_pos..]) {
                Ok(0) => {
                    return Err(ZiprError::CorruptHeader("NSIS solid entry truncated".into()));
                }
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    return Err(ZiprError::Codec {
                        codec: format!("NSIS/{:?}", solid.codec_hint.codec_id()),
                        message: e.to_string(),
                    });
                }
            };
            len_pos += n;
            total_decoded = total_decoded.saturating_add(n as u64);
            guard.check_ratio(entry_name, total_decoded, packed)?;
        }
        let entry_len = u32::from_le_bytes(len_buf) as u64;
        let target = match cap {
            OutputCap::None => entry_len,
            OutputCap::Truncate(limit) => entry_len.min(limit as u64),
            OutputCap::ErrorIfExceeds(limit) => {
                if entry_len > limit as u64 {
                    return Err(ZiprError::Codec {
                        codec: "NSIS".into(),
                        message: format!(
                            "NSIS entry ({entry_len} bytes) exceeds in-memory limit ({limit} bytes); use extract_to"
                        ),
                    });
                }
                entry_len
            }
        };

        let mut written = 0u64;
        while written < target {
            if cancel.load(Ordering::Relaxed) {
                return Err(ZiprError::Cancelled);
            }
            let want = (target - written).min(buf.len() as u64) as usize;
            let n = match reader.read(&mut buf[..want]) {
                Ok(0) => {
                    return Err(ZiprError::CorruptHeader("NSIS solid entry truncated".into()));
                }
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    return Err(ZiprError::Codec {
                        codec: format!("NSIS/{:?}", solid.codec_hint.codec_id()),
                        message: e.to_string(),
                    });
                }
            };
            let n_u64 = n as u64;
            written = written.saturating_add(n_u64);
            total_decoded = total_decoded.saturating_add(n_u64);
            guard.record_bytes(n_u64)?;
            guard.check_ratio(entry_name, total_decoded, packed)?;
            out.write_all(&buf[..n])?;
        }
        Ok(written)
    }

    fn stream_entry_bounded(
        &self,
        idx: usize,
        out: &mut dyn Write,
        cap: OutputCap,
        guard: &BombGuard,
        cancel: &AtomicBool,
    ) -> Result<u64> {
        let _ = self.codec;
        let entry = &self.entries[idx];
        let Some(loc) = self.locs.get(idx).and_then(|o| o.as_ref()) else {
            return Ok(0);
        };
        if cap == OutputCap::Truncate(0) {
            return Ok(0);
        }
        match loc {
            NsisFileLoc::Solid { data_offset } => {
                let solid = self.solid.ok_or_else(|| {
                    ZiprError::CorruptHeader("NSIS missing solid payload descriptor".into())
                })?;
                let packed = (solid.payload_end.saturating_sub(solid.payload_off)) as u64;
                self.stream_solid_entry(
                    solid,
                    *data_offset,
                    &entry.path,
                    packed,
                    cap,
                    out,
                    guard,
                    cancel,
                )
            }
            NsisFileLoc::NonSolid { datablock_offset } => {
                let bytes = self.source.as_bytes();
                let abs = self
                    .non_solid_base
                    .checked_add(*datablock_offset)
                    .ok_or_else(|| {
                        ZiprError::CorruptHeader("NSIS datablock offset overflow".into())
                    })?;
                let raw_hdr = read_u32_le(bytes, abs)?;
                let is_comp = (raw_hdr & FLAG_COMPRESSED) != 0;
                let comp_len = (raw_hdr & !FLAG_COMPRESSED) as usize;
                let start = abs
                    .checked_add(4)
                    .ok_or_else(|| ZiprError::CorruptHeader("NSIS entry start overflow".into()))?;
                let end = start
                    .checked_add(comp_len)
                    .ok_or_else(|| ZiprError::CorruptHeader("NSIS entry end overflow".into()))?;
                let raw = bytes.get(start..end).ok_or_else(|| {
                    ZiprError::CorruptHeader("NSIS datablock entry truncated".into())
                })?;
                if is_comp {
                    stream_non_solid_compressed(
                        raw,
                        &entry.path,
                        comp_len as u64,
                        cap,
                        out,
                        guard,
                        cancel,
                    )
                } else {
                    let slice = match cap {
                        OutputCap::None => raw,
                        OutputCap::Truncate(limit) => &raw[..raw.len().min(limit)],
                        OutputCap::ErrorIfExceeds(limit) => {
                            if raw.len() > limit {
                                return Err(ZiprError::Codec {
                                    codec: "NSIS".into(),
                                    message: format!(
                                        "NSIS entry ({} bytes) exceeds in-memory limit ({limit} bytes); use extract_to",
                                        raw.len()
                                    ),
                                });
                            }
                            raw
                        }
                    };
                    let mut written = 0u64;
                    for chunk in slice.chunks(STREAM_CHUNK_BYTES) {
                        if cancel.load(Ordering::Relaxed) {
                            return Err(ZiprError::Cancelled);
                        }
                        let n = chunk.len() as u64;
                        written = written.saturating_add(n);
                        guard.record_bytes(n)?;
                        guard.check_ratio(&entry.path, written, comp_len as u64)?;
                        out.write_all(chunk)?;
                    }
                    Ok(written)
                }
            }
        }
    }

    fn read_entry_bytes_with_limit(
        &self,
        entry_id: u64,
        max_bytes: Option<usize>,
        mem_limit: usize,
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
        let cap = match max_bytes {
            Some(req) if req <= mem_limit => OutputCap::Truncate(req),
            _ => OutputCap::ErrorIfExceeds(mem_limit),
        };
        let mut out = Vec::new();
        let guard = BombGuard::new(BombLimits::default());
        let cancel = AtomicBool::new(false);
        self.stream_entry_bounded(idx, &mut out, cap, &guard, &cancel)?;
        Ok(out)
    }

    fn stream_entry(
        &self,
        idx: usize,
        out: &mut dyn Write,
        guard: &BombGuard,
        cancel: &AtomicBool,
    ) -> Result<u64> {
        self.stream_entry_bounded(idx, out, OutputCap::None, guard, cancel)
    }
}

impl ArchiveContainer for NsisContainer {
    fn format(&self) -> FormatId {
        FormatId::Nsis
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
        self.read_entry_bytes_with_limit(entry_id, max_bytes, MAX_IN_MEMORY_BYTES)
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
        self.stream_entry(idx, out, &guard, cancel)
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
            let n = self.stream_entry(idx, &mut io::sink(), &guard, &cancel)?;
            files += 1;
            total = total.checked_add(n).ok_or_else(|| ZiprError::Codec {
                codec: "NSIS".into(),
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
            // Extra defense-in-depth path confinement check.
            let _ = sanitize_extract_path(&options.dest_dir, &entry.path)?;
            let idx = usize::try_from(entry.id)
                .map_err(|_| ZiprError::EntryNotFound(entry.id.to_string()))?;
            let Some(opened) = open_target_for_policy_checked(target_ref, options.conflict, None)?
            else {
                skipped += 1;
                continue;
            };
            let created_new = opened.created_new;
            let opened_path = opened.path;
            let mut writer =
                DropCacheBufWriter::new(BufWriter::with_capacity(STREAM_CHUNK_BYTES, opened.file));

            let res = (|| -> Result<u64> {
                bomb_guard.record_file()?;
                self.stream_entry(idx, &mut writer, &bomb_guard, &options.cancel_flag)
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

            if let Err(io_err) = writer.finish() {
                if created_new {
                    let _ = fs::remove_file(&opened_path);
                }
                return Err(ZiprError::Io(io_err));
            }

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

#[inline]
fn read_u32_le(b: &[u8], off: usize) -> Result<u32> {
    let s = b
        .get(off..off.checked_add(4).ok_or_else(|| ZiprError::CorruptHeader("NSIS offset overflow".into()))?)
        .ok_or_else(|| ZiprError::CorruptHeader("truncated NSIS u32".into()))?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
fn read_i32_le(b: &[u8], off: usize) -> Result<i32> {
    Ok(read_u32_le(b, off)? as i32)
}

/// Incremental x86 BCJ (E8/E9) filter matching `zipr_codecs::decode_bcj_x86`
/// (LZMA SDK `Bra86.c` `z7_BranchConvSt_X86`, `encoding = 0`) across chunks.
struct BcjX86Reader<R> {
    inner: R,
    ip: u32,
    mask: u32,
    buf: Vec<u8>,
    ready_pos: usize,
    ready_end: usize,
    eof: bool,
}

impl<R> BcjX86Reader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            ip: 0,
            mask: 0,
            buf: Vec::new(),
            ready_pos: 0,
            ready_end: 0,
            eof: false,
        }
    }

    fn process_buf(&mut self, is_eof: bool) -> usize {
        #[inline]
        fn need_conv_ms_byte(b: u8) -> bool {
            b.wrapping_add(1) & 0xFE == 0
        }
        #[inline]
        fn is_bcj_opcode(b: u8) -> bool {
            (b & 0xFE) == 0xE8
        }

        if self.buf.len() < 5 {
            if is_eof {
                self.ip = self.ip.wrapping_add(self.buf.len() as u32);
                self.mask = 0;
                return self.buf.len();
            }
            return 0;
        }

        let lim = self.buf.len() - 4;
        let pc = self.ip.wrapping_add(4);
        let mut mask = self.mask;
        let mut p: usize = 0;
        let mut saved_p: usize = 0;
        let mut saved_mask: u32 = mask;

        #[derive(Clone, Copy)]
        enum State {
            Start,
            CheckMask,
            MainLoop,
            Convert,
        }
        let mut state = State::Start;

        loop {
            match state {
                State::Start => {
                    if p >= lim {
                        break;
                    }
                    saved_p = p;
                    saved_mask = mask;
                    p += 4;
                    if is_bcj_opcode(self.buf[p - 4]) {
                        p -= 3;
                        state = State::CheckMask;
                    } else {
                        mask >>= 1;
                        if is_bcj_opcode(self.buf[p - 3]) {
                            p -= 2;
                            state = State::CheckMask;
                        } else {
                            mask >>= 1;
                            if is_bcj_opcode(self.buf[p - 2]) {
                                p -= 1;
                                state = State::CheckMask;
                            } else {
                                mask = 0;
                                if is_bcj_opcode(self.buf[p - 1]) {
                                    state = State::Convert;
                                } else {
                                    state = State::MainLoop;
                                }
                            }
                        }
                    }
                }
                State::CheckMask => {
                    if mask == 0 {
                        state = State::Convert;
                        continue;
                    }
                    if p > lim {
                        if !is_eof {
                            p = saved_p;
                            mask = saved_mask;
                        }
                        break;
                    }
                    if mask > 4 || mask == 3 {
                        mask = (mask >> 1) | 4;
                        state = State::Start;
                        continue;
                    }
                    mask >>= 1;
                    if need_conv_ms_byte(self.buf[p + mask as usize]) {
                        mask |= 4;
                        state = State::Start;
                        continue;
                    }
                    let mut v = u32::from_le_bytes([
                        self.buf[p],
                        self.buf[p + 1],
                        self.buf[p + 2],
                        self.buf[p + 3],
                    ]);
                    v = v.wrapping_add(1 << 24);
                    if (v & 0xFE00_0000) != 0 {
                        mask |= 4;
                        state = State::Start;
                        continue;
                    }
                    let c = pc.wrapping_add(p as u32);
                    v = v.wrapping_sub(c);
                    let shift = mask << 3;
                    if need_conv_ms_byte((v >> shift) as u8) {
                        v ^= (0x100u32 << shift).wrapping_sub(1);
                        v = v.wrapping_sub(c);
                    }
                    mask = 0;
                    v = (v & ((1 << 25) - 1)).wrapping_sub(1 << 24);
                    self.buf[p..p + 4].copy_from_slice(&v.to_le_bytes());
                    p += 4;
                    state = State::MainLoop;
                }
                State::MainLoop => {
                    if p >= lim {
                        break;
                    }
                    let mut found = false;
                    while p < lim {
                        saved_p = p;
                        saved_mask = 0;
                        p += 4;
                        if is_bcj_opcode(self.buf[p - 4]) {
                            p -= 3;
                            found = true;
                            break;
                        }
                        if is_bcj_opcode(self.buf[p - 3]) {
                            p -= 2;
                            found = true;
                            break;
                        }
                        if is_bcj_opcode(self.buf[p - 2]) {
                            p -= 1;
                            found = true;
                            break;
                        }
                        if is_bcj_opcode(self.buf[p - 1]) {
                            found = true;
                            break;
                        }
                    }
                    if !found {
                        break;
                    }
                    state = State::Convert;
                }
                State::Convert => {
                    if p > lim {
                        if !is_eof {
                            p = saved_p;
                            mask = saved_mask;
                        }
                        break;
                    }
                    let mut v = u32::from_le_bytes([
                        self.buf[p],
                        self.buf[p + 1],
                        self.buf[p + 2],
                        self.buf[p + 3],
                    ]);
                    v = v.wrapping_add(1 << 24);
                    if (v & 0xFE00_0000) != 0 {
                        mask |= 4;
                        state = State::Start;
                        continue;
                    }
                    let c = pc.wrapping_add(p as u32);
                    v = v.wrapping_sub(c);
                    v = (v & ((1 << 25) - 1)).wrapping_sub(1 << 24);
                    self.buf[p..p + 4].copy_from_slice(&v.to_le_bytes());
                    p += 4;
                    state = State::MainLoop;
                }
            }
        }

        if is_eof {
            self.ip = self.ip.wrapping_add(self.buf.len() as u32);
            self.mask = 0;
            self.buf.len()
        } else {
            self.ip = self.ip.wrapping_add(p as u32);
            self.mask = mask;
            p
        }
    }
}

impl<R: Read> Read for BcjX86Reader<R> {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        loop {
            if self.ready_pos < self.ready_end {
                let n = dst.len().min(self.ready_end - self.ready_pos);
                dst[..n].copy_from_slice(&self.buf[self.ready_pos..self.ready_pos + n]);
                self.ready_pos += n;
                return Ok(n);
            }
            if self.ready_end > 0 {
                self.buf.drain(..self.ready_end);
                self.ready_pos = 0;
                self.ready_end = 0;
            }
            if self.eof {
                return Ok(0);
            }
            while !self.eof && self.buf.len() < 8 {
                let want = dst.len().saturating_add(7).clamp(8, STREAM_CHUNK_BYTES);
                let start = self.buf.len();
                self.buf.resize(start + want, 0);
                match self.inner.read(&mut self.buf[start..]) {
                    Ok(0) => {
                        self.buf.truncate(start);
                        self.eof = true;
                    }
                    Ok(n) => {
                        self.buf.truncate(start + n);
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                        self.buf.truncate(start);
                        continue;
                    }
                    Err(e) => {
                        self.buf.truncate(start);
                        return Err(e);
                    }
                }
            }
            self.ready_end = self.process_buf(self.eof);
            if self.eof && self.ready_end == 0 {
                return Ok(0);
            }
        }
    }
}

fn candidate_nsis_codecs(input: &[u8]) -> Vec<NsisCodec> {
    // 1. Standard Bzip2 (`BZh1`..`BZh9`).
    if input.starts_with(b"BZh") && input.len() >= 4 && matches!(input[3], b'1'..=b'9') {
        return vec![NsisCodec::Bzip2];
    }
    let mut out = Vec::with_capacity(4);
    // 2. NSIS headerless Bzip2 block magic (`0x31 0x41 0x59 0x26 0x53 0x59` = "1AY&SY").
    if input.starts_with(b"\x31\x41\x59\x26\x53\x59") {
        out.push(NsisCodec::Bzip2Headerless);
    }
    // 3. Raw LZMA (optional 1-byte x86 BCJ filter flag + 5-byte LZMA properties + stream).
    for skip in [0usize, 1usize] {
        if input.len() >= skip + 6 {
            let props = input[skip];
            if props < 225 {
                let dict = u32::from_le_bytes([
                    input[skip + 1],
                    input[skip + 2],
                    input[skip + 3],
                    input[skip + 4],
                ]);
                if dict.is_power_of_two() && (4096..=64 * 1024 * 1024).contains(&dict) {
                    out.push(NsisCodec::Lzma {
                        skip,
                        bcj: skip == 1 && input[0] == 1,
                        props,
                        dict,
                    });
                }
            }
        }
    }
    // 4. Raw Deflate (RFC 1951).
    out.push(NsisCodec::Deflate);
    out
}

fn open_nsis_reader<'a>(input: &'a [u8], kind: NsisCodec) -> Result<Box<dyn Read + 'a>> {
    match kind {
        NsisCodec::Bzip2 => Ok(Box::new(BzDecoder::new(input))),
        NsisCodec::Bzip2Headerless => {
            let chained = io::Cursor::new(b"BZh9".as_slice()).chain(io::Cursor::new(input));
            Ok(Box::new(BzDecoder::new(chained)))
        }
        NsisCodec::Lzma {
            skip,
            bcj,
            props,
            dict,
        } => {
            let body = input
                .get(skip + 5..)
                .ok_or_else(|| ZiprError::CorruptHeader("truncated NSIS LZMA stream".into()))?;
            let dec = LzmaReader::new_with_props(body, u64::MAX, props, dict, None).map_err(
                |e| ZiprError::Codec {
                    codec: "NSIS/LZMA".into(),
                    message: e.to_string(),
                },
            )?;
            if bcj {
                Ok(Box::new(BcjX86Reader::new(dec)))
            } else {
                Ok(Box::new(dec))
            }
        }
        NsisCodec::Deflate => Ok(Box::new(DeflateDecoder::new(input))),
    }
}

enum PrefixReadError {
    Codec(String),
    Fatal(ZiprError),
}

fn read_prefix_guarded(
    mut reader: Box<dyn Read + '_>,
    max_bytes: usize,
    label: &str,
    packed: u64,
    guard: &BombGuard,
) -> std::result::Result<Vec<u8>, PrefixReadError> {
    let mut out = Vec::with_capacity(max_bytes.min(STREAM_CHUNK_BYTES));
    let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
    let mut total = 0u64;
    while total < max_bytes as u64 {
        let want = (max_bytes as u64 - total).min(buf.len() as u64) as usize;
        let n = match reader.read(&mut buf[..want]) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(PrefixReadError::Codec(e.to_string())),
        };
        total = total.saturating_add(n as u64);
        if let Err(err) = guard.check_ratio(label, total, packed) {
            return Err(PrefixReadError::Fatal(err));
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

/// Decode at most `max_bytes` from the front of a compressed NSIS stream (header probing).
fn decode_nsis_prefix(
    input: &[u8],
    max_bytes: usize,
    guard: &BombGuard,
) -> Result<(Vec<u8>, NsisCodec, CodecId)> {
    if input.is_empty() {
        return Err(ZiprError::CorruptHeader("empty NSIS compressed stream".into()));
    }
    let packed = (input.len() as u64).max(1);
    let mut last_err = None;
    for kind in candidate_nsis_codecs(input) {
        let label = format!("NSIS/{:?}", kind.codec_id());
        let reader = match open_nsis_reader(input, kind) {
            Ok(r) => r,
            Err(err) => {
                if matches!(kind, NsisCodec::Bzip2) {
                    return Err(err);
                }
                last_err = Some(err);
                continue;
            }
        };
        match read_prefix_guarded(reader, max_bytes, &label, packed, guard) {
            Ok(data) => {
                if matches!(kind, NsisCodec::Bzip2Headerless | NsisCodec::Lzma { .. })
                    && data.is_empty()
                {
                    last_err = Some(ZiprError::Codec {
                        codec: label,
                        message: "empty probe output".into(),
                    });
                    continue;
                }
                return Ok((data, kind, kind.codec_id()));
            }
            Err(PrefixReadError::Fatal(err)) => return Err(err),
            Err(PrefixReadError::Codec(msg)) => {
                let err = ZiprError::Codec {
                    codec: label,
                    message: msg,
                };
                if matches!(kind, NsisCodec::Bzip2Headerless | NsisCodec::Lzma { .. }) {
                    last_err = Some(err);
                    continue;
                }
                return Err(err);
            }
        }
    }
    Err(last_err.unwrap_or_else(|| {
        ZiprError::CorruptHeader("unable to decode NSIS compressed stream".into())
    }))
}

fn stream_non_solid_compressed(
    raw: &[u8],
    entry_name: &str,
    packed: u64,
    cap: OutputCap,
    out: &mut dyn Write,
    guard: &BombGuard,
    cancel: &AtomicBool,
) -> Result<u64> {
    if raw.is_empty() {
        return Err(ZiprError::CorruptHeader("empty NSIS compressed stream".into()));
    }
    if cap == OutputCap::Truncate(0) {
        return Ok(0);
    }
    let mut last_err = None;
    let mut buf = vec![0u8; STREAM_CHUNK_BYTES];

    for kind in candidate_nsis_codecs(raw) {
        let is_probe = matches!(kind, NsisCodec::Bzip2Headerless | NsisCodec::Lzma { .. });
        let mut reader = match open_nsis_reader(raw, kind) {
            Ok(r) => r,
            Err(err) => {
                if matches!(kind, NsisCodec::Bzip2) {
                    return Err(err);
                }
                last_err = Some(err);
                continue;
            }
        };
        let first_want = match cap {
            OutputCap::None => buf.len(),
            OutputCap::Truncate(limit) => limit.min(buf.len()),
            OutputCap::ErrorIfExceeds(limit) => {
                if limit == usize::MAX {
                    buf.len()
                } else {
                    (limit as u64).saturating_add(1).min(buf.len() as u64) as usize
                }
            }
        };
        if cancel.load(Ordering::Relaxed) {
            return Err(ZiprError::Cancelled);
        }
        // Probe the first chunk before writing to `out` so probe codecs can fall through cleanly.
        let first_res = loop {
            match reader.read(&mut buf[..first_want]) {
                Ok(n) => break Ok(n),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => break Err(e),
            }
        };
        let first_len = match first_res {
            Ok(0) if is_probe => {
                last_err = Some(ZiprError::Codec {
                    codec: format!("NSIS/{:?}", kind.codec_id()),
                    message: "empty probe output".into(),
                });
                continue;
            }
            Ok(n) => n,
            Err(e) => {
                let err = ZiprError::Codec {
                    codec: format!("NSIS/{:?}", kind.codec_id()),
                    message: e.to_string(),
                };
                if is_probe {
                    last_err = Some(err);
                    continue;
                }
                return Err(err);
            }
        };

        let mut written = 0u64;
        if first_len > 0 {
            let n = first_len as u64;
            written = written.saturating_add(n);
            if let OutputCap::ErrorIfExceeds(limit) = cap
                && written > limit as u64
            {
                return Err(ZiprError::Codec {
                    codec: "NSIS".into(),
                    message: format!(
                        "NSIS entry exceeds in-memory limit ({limit} bytes); use extract_to"
                    ),
                });
            }
            guard.record_bytes(n)?;
            guard.check_ratio(entry_name, written, packed)?;
            out.write_all(&buf[..first_len])?;
        } else {
            return Ok(0);
        }

        loop {
            if let OutputCap::Truncate(limit) = cap
                && written >= limit as u64
            {
                break;
            }
            if cancel.load(Ordering::Relaxed) {
                return Err(ZiprError::Cancelled);
            }
            let want = match cap {
                OutputCap::None => buf.len(),
                OutputCap::Truncate(limit) => {
                    (limit as u64).saturating_sub(written).min(buf.len() as u64) as usize
                }
                OutputCap::ErrorIfExceeds(limit) => {
                    if limit == usize::MAX {
                        buf.len()
                    } else {
                        (limit as u64)
                            .saturating_add(1)
                            .saturating_sub(written)
                            .min(buf.len() as u64) as usize
                    }
                }
            };
            let n = match reader.read(&mut buf[..want]) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    return Err(ZiprError::Codec {
                        codec: format!("NSIS/{:?}", kind.codec_id()),
                        message: e.to_string(),
                    });
                }
            };
            let n_u64 = n as u64;
            written = written.saturating_add(n_u64);
            if let OutputCap::ErrorIfExceeds(limit) = cap
                && written > limit as u64
            {
                return Err(ZiprError::Codec {
                    codec: "NSIS".into(),
                    message: format!(
                        "NSIS entry exceeds in-memory limit ({limit} bytes); use extract_to"
                    ),
                });
            }
            guard.record_bytes(n_u64)?;
            guard.check_ratio(entry_name, written, packed)?;
            out.write_all(&buf[..n])?;
        }
        return Ok(written);
    }

    Err(last_err.unwrap_or_else(|| {
        ZiprError::CorruptHeader("unable to decode NSIS compressed stream".into())
    }))
}

fn decode_nsis_string(str_block: &[u8], offset: i32) -> (String, bool) {
    if offset < 0 {
        return (String::new(), false);
    }
    let idx = offset as usize;
    if idx >= str_block.len() {
        return (String::new(), false);
    }
    let end = str_block[idx..]
        .iter()
        .position(|&b| b == 0)
        .map_or(str_block.len(), |p| idx + p);
    let raw = &str_block[idx..end];
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    let mut rooted = false;
    while i < raw.len() {
        let b = raw[i];
        match b {
            // NSIS special variable token prefixes (`NS_VAR_CODE = 0x03`, `NS_SHELL_CODE = 0x02`).
            0x01..=0x04 if i + 2 < raw.len() => {
                // Skip 2-byte variable reference token.
                let var_lo = raw[i + 1] as u16;
                let var_hi = raw[i + 2] as u16;
                let _var_id = var_lo | (var_hi << 8);
                i += 3;
                rooted = true;
                if i < raw.len() && (raw[i] == b'\\' || raw[i] == b'/') {
                    i += 1;
                }
            }
            b'\\' => {
                out.push('/');
                i += 1;
            }
            0x20..=0x7E => {
                out.push(b as char);
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }
    // Strip common NSIS variable prefixes into clean relative paths.
    let mut s = out.as_str();
    for prefix in ["$INSTDIR/", "$PLUGINSDIR/", "$TEMP/", "$OUTDIR/", "$EXEDIR/", "$SYSDIR/"] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest;
            rooted = true;
        }
    }
    if s.starts_with('/') {
        rooted = true;
    }
    (s.trim_start_matches('/').to_string(), rooted)
}

fn sanitize_nsis_rel_path(cur_dir: &str, raw_name: &str, rooted: bool) -> Option<String> {
    let joined = if rooted || raw_name.contains('/') || cur_dir.is_empty() {
        raw_name.to_string()
    } else {
        format!("{cur_dir}/{raw_name}")
    };
    let clean = joined.replace('\\', "/");
    // Reject traversal attempts (`..`) cleanly.
    if clean.split('/').any(|seg| seg == "..") || clean.is_empty() {
        return None;
    }
    let normalized: Vec<&str> = clean
        .split('/')
        .filter(|seg| !seg.is_empty() && *seg != ".")
        .collect();
    if normalized.is_empty() {
        None
    } else {
        Some(normalized.join("/"))
    }
}

#[allow(clippy::type_complexity)]
fn parse_nsis(
    bytes: &[u8],
) -> Result<(
    Vec<VfsEntry>,
    Vec<Option<NsisFileLoc>>,
    Option<NsisSolidInfo>,
    usize,
    CodecId,
)> {
    let fh_off = find_nsis_offset(bytes)
        .ok_or_else(|| ZiprError::CorruptHeader("missing NSIS NullsoftInst header".into()))?;
    let header_len = read_u32_le(bytes, fh_off + 20)? as usize;
    let following_len = read_u32_le(bytes, fh_off + 24)? as usize;
    if header_len < 68 || header_len > MAX_HEADER_BYTES {
        return Err(ZiprError::CorruptHeader(format!(
            "NSIS header length ({header_len}) out of bounds"
        )));
    }
    let payload_off = fh_off
        .checked_add(28)
        .ok_or_else(|| ZiprError::CorruptHeader("NSIS payload offset overflow".into()))?;
    let payload_end = fh_off
        .checked_add(following_len)
        .unwrap_or(bytes.len())
        .min(bytes.len());
    let payload = bytes
        .get(payload_off..payload_end)
        .ok_or_else(|| ZiprError::CorruptHeader("NSIS payload truncated".into()))?;
    if payload.len() < 4 {
        return Err(ZiprError::CorruptHeader("NSIS payload smaller than 4 bytes".into()));
    }

    let first_word = read_u32_le(payload, 0)?;
    let hdr_is_comp = (first_word & FLAG_COMPRESSED) != 0;
    let hdr_raw_len = (first_word & !FLAG_COMPRESSED) as usize;
    let header_guard = BombGuard::new(BombLimits::default());
    let solid_prefix_len = 4usize
        .checked_add(header_len)
        .ok_or_else(|| ZiprError::CorruptHeader("NSIS solid header length overflow".into()))?;

    // Try non-solid layout first when the 4-byte length prefix fits cleanly.
    let (header_bytes, solid_info, non_solid_base, codec) =
        if hdr_raw_len >= 4 && hdr_raw_len.saturating_add(4) <= payload.len() && (!hdr_is_comp || hdr_raw_len <= MAX_HEADER_BYTES) {
            let hdr_slice = &payload[4..4 + hdr_raw_len];
            let parsed_hdr = if hdr_is_comp {
                decode_nsis_prefix(hdr_slice, header_len, &header_guard)
                    .map(|(h, _kind, c)| (h, c))
            } else if hdr_slice.len() >= header_len {
                Ok((hdr_slice[..header_len].to_vec(), CodecId::Store))
            } else {
                Err(ZiprError::CorruptHeader("NSIS uncompressed header truncated".into()))
            };
            if let Ok((h, c)) = parsed_hdr
                && h.len() >= header_len
            {
                (h, None, payload_off + 4 + hdr_raw_len, c)
            } else {
                // Fall back to solid layout, decoding only the header prefix during open().
                let (prefix, solid_codec, c) =
                    decode_nsis_prefix(payload, solid_prefix_len, &header_guard)?;
                if prefix.len() < solid_prefix_len {
                    return Err(ZiprError::CorruptHeader("NSIS solid header truncated".into()));
                }
                let h = prefix[4..solid_prefix_len].to_vec();
                (
                    h,
                    Some(NsisSolidInfo {
                        payload_off,
                        payload_end,
                        codec_hint: solid_codec,
                    }),
                    0,
                    c,
                )
            }
        } else {
            // Solid NSIS stream: decode only the header prefix during open().
            let (prefix, solid_codec, c) =
                decode_nsis_prefix(payload, solid_prefix_len, &header_guard)?;
            if prefix.len() < solid_prefix_len {
                return Err(ZiprError::CorruptHeader("NSIS solid header truncated".into()));
            }
            let h = prefix[4..solid_prefix_len].to_vec();
            (
                h,
                Some(NsisSolidInfo {
                    payload_off,
                    payload_end,
                    codec_hint: solid_codec,
                }),
                0,
                c,
            )
        };

    // Parse NSIS block table (8 x (offset: u32, num: u32) starting at byte 4).
    let mut blocks = [(0usize, 0usize); NSIS_BLOCKS_COUNT];
    for (i, slot) in blocks.iter_mut().enumerate() {
        let bo = 4 + i * 8;
        if bo + 8 > header_bytes.len() {
            return Err(ZiprError::CorruptHeader("NSIS block table truncated".into()));
        }
        *slot = (
            read_u32_le(&header_bytes, bo)? as usize,
            read_u32_le(&header_bytes, bo + 4)? as usize,
        );
    }

    let (entries_off, entries_num) = blocks[BLOCK_ENTRIES];
    let (strings_off, _strings_num) = blocks[BLOCK_STRINGS];
    if entries_num > MAX_ENTRIES {
        return Err(ZiprError::CorruptHeader("NSIS entry count exceeds safety limit".into()));
    }
    let str_block = header_bytes
        .get(strings_off..)
        .ok_or_else(|| ZiprError::CorruptHeader("NSIS strings block out of bounds".into()))?;
    let solid_data_base = 4usize.saturating_add(header_len);

    let mut entries = Vec::new();
    let mut locs = Vec::new();
    let mut cur_dir = String::new();

    for i in 0..entries_num {
        let eo = i
            .checked_mul(NSIS_ENTRY_SIZE)
            .and_then(|off| entries_off.checked_add(off))
            .ok_or_else(|| ZiprError::CorruptHeader("NSIS instruction offset overflow".into()))?;
        let eo_end = eo
            .checked_add(NSIS_ENTRY_SIZE)
            .ok_or_else(|| ZiprError::CorruptHeader("NSIS instruction offset overflow".into()))?;
        if eo_end > header_bytes.len() {
            break;
        }
        let which = read_i32_le(&header_bytes, eo)?;
        let o0 = read_i32_le(&header_bytes, eo + 4)?;
        let o1 = read_i32_le(&header_bytes, eo + 8)?;
        let o2 = read_i32_le(&header_bytes, eo + 12)?;

        match which {
            EW_CREATEDIR => {
                let (raw, _rooted) = decode_nsis_string(str_block, o0);
                if let Some(dir_path) = sanitize_nsis_rel_path("", &raw, true) {
                    if o1 != 0 {
                        cur_dir = dir_path.clone();
                    }
                    let entry = VfsEntry::from_raw_path(entries.len() as u64, &dir_path, true);
                    entries.push(entry);
                    locs.push(None);
                }
            }
            EW_EXTRACTFILE => {
                let (raw, rooted) = decode_nsis_string(str_block, o1);
                let Some(rel_path) = sanitize_nsis_rel_path(&cur_dir, &raw, rooted) else {
                    continue;
                };
                if o2 < 0 {
                    continue;
                }
                let db_off = o2 as usize;
                let (size, packed_size, loc) = if let Some(solid) = solid_info {
                    let Some(abs) = solid_data_base.checked_add(db_off) else {
                        continue;
                    };
                    (
                        0u64,
                        (solid.payload_end.saturating_sub(solid.payload_off)) as u64,
                        NsisFileLoc::Solid { data_offset: abs },
                    )
                } else {
                    let Some(abs) = non_solid_base.checked_add(db_off) else {
                        continue;
                    };
                    let Some(abs_end) = abs.checked_add(4) else {
                        continue;
                    };
                    if abs_end > bytes.len() {
                        continue;
                    }
                    let raw_hdr = read_u32_le(bytes, abs)?;
                    let sz = (raw_hdr & !FLAG_COMPRESSED) as u64;
                    (
                        sz,
                        sz,
                        NsisFileLoc::NonSolid {
                            datablock_offset: db_off,
                        },
                    )
                };
                let mut entry = VfsEntry::from_raw_path(entries.len() as u64, &rel_path, false);
                entry.size = size;
                entry.packed_size = packed_size;
                entry.codec = codec;
                entries.push(entry);
                locs.push(Some(loc));
            }
            _ => {}
        }
    }

    Ok((entries, locs, solid_info, non_solid_base, codec))
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::DeflateEncoder;
    use zipr_core::ConflictPolicy;

    fn build_nsis_header(files: &[(&str, u32)], dirs: &[(&str, bool)]) -> Vec<u8> {
        let mut strings = vec![0u8]; // index 0 = empty string
        let mut push_str = |s: &str| -> i32 {
            let off = strings.len() as i32;
            strings.extend_from_slice(s.as_bytes());
            strings.push(0);
            off
        };

        let mut insns = Vec::new();
        for &(dir, update_out) in dirs {
            let idx = push_str(dir);
            let mut rec = [0u8; NSIS_ENTRY_SIZE];
            rec[0..4].copy_from_slice(&EW_CREATEDIR.to_le_bytes());
            rec[4..8].copy_from_slice(&idx.to_le_bytes());
            rec[8..12].copy_from_slice(&(i32::from(update_out)).to_le_bytes());
            insns.extend_from_slice(&rec);
        }
        for &(path, db_off) in files {
            let idx = push_str(path);
            let mut rec = [0u8; NSIS_ENTRY_SIZE];
            rec[0..4].copy_from_slice(&EW_EXTRACTFILE.to_le_bytes());
            rec[8..12].copy_from_slice(&idx.to_le_bytes());
            rec[12..16].copy_from_slice(&(db_off as i32).to_le_bytes());
            insns.extend_from_slice(&rec);
        }

        let entries_num = dirs.len() + files.len();
        let entries_off = 4 + NSIS_BLOCKS_COUNT * 8;
        let strings_off = entries_off + insns.len();
        let mut hdr = vec![0u8; strings_off + strings.len()];
        // BLOCK_ENTRIES
        hdr[4 + BLOCK_ENTRIES * 8..4 + BLOCK_ENTRIES * 8 + 4]
            .copy_from_slice(&(entries_off as u32).to_le_bytes());
        hdr[4 + BLOCK_ENTRIES * 8 + 4..4 + BLOCK_ENTRIES * 8 + 8]
            .copy_from_slice(&(entries_num as u32).to_le_bytes());
        // BLOCK_STRINGS
        hdr[4 + BLOCK_STRINGS * 8..4 + BLOCK_STRINGS * 8 + 4]
            .copy_from_slice(&(strings_off as u32).to_le_bytes());
        hdr[4 + BLOCK_STRINGS * 8 + 4..4 + BLOCK_STRINGS * 8 + 8]
            .copy_from_slice(&(strings.len() as u32).to_le_bytes());
        hdr[entries_off..entries_off + insns.len()].copy_from_slice(&insns);
        hdr[strings_off..strings_off + strings.len()].copy_from_slice(&strings);
        hdr
    }

    fn wrap_nsis_overlay(header_len: u32, payload: &[u8]) -> Vec<u8> {
        let mut exe = vec![0u8; 512];
        exe[0..2].copy_from_slice(b"MZ");
        exe.extend_from_slice(&0u32.to_le_bytes()); // flags
        exe.extend_from_slice(b"\xEF\xBE\xAD\xDENullsoftInst");
        exe.extend_from_slice(&header_len.to_le_bytes());
        exe.extend_from_slice(&((28 + payload.len()) as u32).to_le_bytes());
        exe.extend_from_slice(payload);
        exe
    }

    #[test]
    fn nsis_non_solid_deflate_and_raw_extracts_and_blocks_traversal() {
        let file1 = b"NSIS raw installer payload!";
        let file2 = b"NSIS deflate-compressed payload! ".repeat(20);
        let mut z = DeflateEncoder::new(Vec::new(), Compression::default());
        z.write_all(&file2).unwrap();
        let file2_comp = z.finish().unwrap();

        let mut db = Vec::new();
        let off1 = db.len() as u32;
        db.extend_from_slice(&(file1.len() as u32).to_le_bytes());
        db.extend_from_slice(file1);
        let off2 = db.len() as u32;
        db.extend_from_slice(&((file2_comp.len() as u32) | FLAG_COMPRESSED).to_le_bytes());
        db.extend_from_slice(&file2_comp);

        let hdr = build_nsis_header(
            &[
                ("$INSTDIR/app.txt", off1),
                ("data.bin", off2),
                ("../../etc/passwd", off1), // traversal must be skipped!
            ],
            &[("bin", true)],
        );
        let mut payload = Vec::new();
        payload.extend_from_slice(&(hdr.len() as u32).to_le_bytes());
        payload.extend_from_slice(&hdr);
        payload.extend_from_slice(&db);

        let exe = wrap_nsis_overlay(hdr.len() as u32, &payload);
        let c = NsisContainer::open(ArchiveSource::from_bytes("setup.exe", exe)).unwrap();
        assert!(
            c.entries().iter().all(|e| !e.path.contains("..")),
            "traversal entry must never appear in VFS"
        );
        let app = c.entries().iter().find(|e| e.path == "app.txt").unwrap();
        let data = c.entries().iter().find(|e| e.path == "bin/data.bin").unwrap();
        assert_eq!(c.read_entry_bytes(app.id, None, None).unwrap(), file1);
        assert_eq!(c.read_entry_bytes(data.id, None, None).unwrap(), file2);
        assert_eq!(
            c.verify_all(None).unwrap(),
            (2, (file1.len() + file2.len()) as u64)
        );

        let tmp = tempfile::tempdir().unwrap();
        let mut opts = ExtractOptions::new(tmp.path().join("out"));
        opts.conflict = ConflictPolicy::Overwrite;
        let sum = c.extract_to(&opts, None).unwrap();
        assert_eq!(sum.files_extracted, 2);
        assert_eq!(fs::read(opts.dest_dir.join("app.txt")).unwrap(), file1);
        assert_eq!(fs::read(opts.dest_dir.join("bin/data.bin")).unwrap(), file2);
    }

    #[test]
    fn nsis_solid_deflate_and_bzip2_extract_cleanly() {
        let payload_bytes = b"NSIS SOLID STREAM FILE CONTENT!".repeat(5);
        let hdr = build_nsis_header(&[("solid.txt", 0)], &[]);
        let mut raw_solid = Vec::new();
        raw_solid.extend_from_slice(&(hdr.len() as u32).to_le_bytes());
        raw_solid.extend_from_slice(&hdr);
        raw_solid.extend_from_slice(&(payload_bytes.len() as u32).to_le_bytes());
        raw_solid.extend_from_slice(&payload_bytes);

        // Deflate solid
        let mut def = DeflateEncoder::new(Vec::new(), Compression::default());
        def.write_all(&raw_solid).unwrap();
        let exe_def = wrap_nsis_overlay(hdr.len() as u32, &def.finish().unwrap());
        let c_def = NsisContainer::open(ArchiveSource::from_bytes("solid_def.exe", exe_def)).unwrap();
        assert_eq!(c_def.read_entry_bytes(0, None, None).unwrap(), payload_bytes);

        // Bzip2 solid
        let mut bz = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::default());
        bz.write_all(&raw_solid).unwrap();
        let exe_bz = wrap_nsis_overlay(hdr.len() as u32, &bz.finish().unwrap());
        let c_bz = NsisContainer::open(ArchiveSource::from_bytes("solid_bz.exe", exe_bz)).unwrap();
        assert_eq!(c_bz.read_entry_bytes(0, None, None).unwrap(), payload_bytes);
    }

    #[test]
    fn nsis_rejects_corrupt_overlay() {
        assert!(NsisContainer::open(ArchiveSource::from_bytes("bad.exe", vec![0u8; 1024])).is_err());
    }

    #[test]
    fn nsis_non_solid_and_solid_stream_enforce_guards_and_preview() {
        let bomb_len = 40 * 1024 * 1024usize;
        let bomb_raw = vec![0u8; bomb_len];

        // Non-solid deflate bomb: preview reads only 16 bytes, tight/ratio guards fire while streaming.
        let mut z = DeflateEncoder::new(Vec::new(), Compression::default());
        z.write_all(&bomb_raw).unwrap();
        let bomb_comp = z.finish().unwrap();

        let mut db = Vec::new();
        db.extend_from_slice(&((bomb_comp.len() as u32) | FLAG_COMPRESSED).to_le_bytes());
        db.extend_from_slice(&bomb_comp);
        let ns_hdr = build_nsis_header(&[("bomb.bin", 0)], &[]);
        let mut ns_payload = Vec::new();
        ns_payload.extend_from_slice(&(ns_hdr.len() as u32).to_le_bytes());
        ns_payload.extend_from_slice(&ns_hdr);
        ns_payload.extend_from_slice(&db);
        let ns_exe = wrap_nsis_overlay(ns_hdr.len() as u32, &ns_payload);

        let c_ns = NsisContainer::open(ArchiveSource::from_bytes("ns_bomb.exe", ns_exe)).unwrap();
        assert_eq!(c_ns.read_entry_bytes(0, None, Some(16)).unwrap(), vec![0u8; 16]);
        let tight = BombLimits {
            max_total_bytes: Some(1024),
            ..Default::default()
        };
        assert!(matches!(
            c_ns.write_entry_to(0, None, &tight, None, &mut io::sink()),
            Err(ZiprError::CorruptHeader(_))
        ));
        assert!(matches!(
            c_ns.verify_all(None),
            Err(ZiprError::CorruptHeader(ref m)) if m.contains("decompression bomb")
        ));
        let tmp = tempfile::tempdir().unwrap();
        let mut opts = ExtractOptions::new(tmp.path().join("ns_out"));
        opts.bomb_limits = tight;
        assert!(matches!(
            c_ns.extract_to(&opts, None),
            Err(ZiprError::CorruptHeader(_))
        ));
        assert!(!opts.dest_dir.join("bomb.bin").exists());

        // Solid deflate bomb: open() decodes only the header prefix, preview stops at 16 bytes,
        // and verify/write reject the bomb while streaming.
        let s_hdr = build_nsis_header(&[("solid_bomb.bin", 0)], &[]);
        let mut raw_solid = Vec::with_capacity(4 + s_hdr.len() + 4 + bomb_len);
        raw_solid.extend_from_slice(&(s_hdr.len() as u32).to_le_bytes());
        raw_solid.extend_from_slice(&s_hdr);
        raw_solid.extend_from_slice(&(bomb_len as u32).to_le_bytes());
        raw_solid.extend_from_slice(&bomb_raw);
        let mut sz = DeflateEncoder::new(Vec::new(), Compression::default());
        sz.write_all(&raw_solid).unwrap();
        let s_exe = wrap_nsis_overlay(s_hdr.len() as u32, &sz.finish().unwrap());

        let c_s = NsisContainer::open(ArchiveSource::from_bytes("s_bomb.exe", s_exe)).unwrap();
        assert_eq!(c_s.read_entry_bytes(0, None, Some(16)).unwrap(), vec![0u8; 16]);
        assert!(matches!(
            c_s.write_entry_to(0, None, &tight, None, &mut io::sink()),
            Err(ZiprError::CorruptHeader(_))
        ));
        assert!(matches!(
            c_s.verify_all(None),
            Err(ZiprError::CorruptHeader(ref m)) if m.contains("decompression bomb")
        ));

        // Solid entry claiming more bytes than remain in the solid stream must error.
        let t_hdr = build_nsis_header(&[("trunc.bin", 0)], &[]);
        let mut raw_trunc = Vec::new();
        raw_trunc.extend_from_slice(&(t_hdr.len() as u32).to_le_bytes());
        raw_trunc.extend_from_slice(&t_hdr);
        raw_trunc.extend_from_slice(&100u32.to_le_bytes());
        raw_trunc.extend_from_slice(b"short");
        let mut tz = DeflateEncoder::new(Vec::new(), Compression::default());
        tz.write_all(&raw_trunc).unwrap();
        let t_exe = wrap_nsis_overlay(t_hdr.len() as u32, &tz.finish().unwrap());
        let c_t = NsisContainer::open(ArchiveSource::from_bytes("trunc.exe", t_exe)).unwrap();
        assert!(matches!(
            c_t.read_entry_bytes(0, None, None),
            Err(ZiprError::CorruptHeader(ref m)) if m.contains("truncated")
        ));
    }

    #[test]
    fn bcj_x86_reader_matches_decode_bcj_x86_across_chunks() {
        let mut input = vec![0x90u8; 128];
        // Active E8/E9 chain plus an E8 after 107 NOP bytes, crossing the 7-byte chunk boundary.
        input[0] = 0xE8;
        input[1..5].copy_from_slice(&0x0000_0123u32.to_le_bytes());
        input[5] = 0xE9;
        input[6..10].copy_from_slice(&0xFFFF_FE10u32.to_le_bytes());
        input[10] = 0xE8;
        input[11..15].copy_from_slice(&0x0000_0042u32.to_le_bytes());
        input[122] = 0xE8;
        input[123..127].copy_from_slice(&0x0000_0042u32.to_le_bytes());

        let mut expected = input.clone();
        zipr_codecs::decode_bcj_x86(&mut expected, 0);
        assert_ne!(input, expected, "test input must trigger BCJ rewriting");

        let mut reader = BcjX86Reader::new(io::Cursor::new(input.as_slice()));
        let mut actual = Vec::new();
        let mut chunk = [0u8; 7];
        loop {
            let n = reader.read(&mut chunk).unwrap();
            if n == 0 {
                break;
            }
            actual.extend_from_slice(&chunk[..n]);
        }
        assert_eq!(actual, expected);
    }

    #[test]
    fn bcj_x86_reader_terminates_on_issue_108_and_splits_across_64k() {
        let cases: &[&[u8]] = &[
            &[0x90, 0xE8, 0x06, 0x00, 0x00, 0x00],
            &[0x90, 0x90, 0x90, 0xE8, 0x09, 0x00, 0x00, 0x00],
            &[0xE8, 0xE8, 0x3A, 0x12, 0x01, 0x00],
            &[0xE8, 0xE8, 0x05, 0x00, 0x01, 0x00],
            &[0xE8, 0xE8, 0x3A, 0x12, 0x00, 0x00],
        ];
        for &input in cases {
            let mut expected = input.to_vec();
            zipr_codecs::decode_bcj_x86(&mut expected, 0);
            for chunk_size in [1usize, 2, 3, 4, 5, 6, 7, 8, 64] {
                let mut reader = BcjX86Reader::new(io::Cursor::new(input));
                let mut actual = Vec::new();
                let mut chunk = vec![0u8; chunk_size];
                loop {
                    let n = reader.read(&mut chunk).unwrap();
                    if n == 0 {
                        break;
                    }
                    actual.extend_from_slice(&chunk[..n]);
                }
                assert_eq!(actual, expected, "chunk_size={chunk_size} input={input:?}");
            }
        }

        // Verify a 5-byte E8 sequence straddling a 64 KiB read boundary.
        let mut big = vec![0x90u8; 65_544];
        big[65_534] = 0xE8;
        big[65_535..65_539].copy_from_slice(&0x0001_0042u32.to_le_bytes());
        big[65_539] = 0xE8;
        big[65_540..65_544].copy_from_slice(&0x0001_0042u32.to_le_bytes());
        let mut expected_big = big.clone();
        zipr_codecs::decode_bcj_x86(&mut expected_big, 0);

        let mut reader = BcjX86Reader::new(io::Cursor::new(big.as_slice()));
        let mut actual_big = Vec::new();
        let mut chunk = vec![0u8; STREAM_CHUNK_BYTES];
        loop {
            let n = reader.read(&mut chunk).unwrap();
            if n == 0 {
                break;
            }
            actual_big.extend_from_slice(&chunk[..n]);
        }
        assert_eq!(actual_big, expected_big);
    }

    #[test]
    fn nsis_read_entry_bytes_errors_when_exceeding_memory_limit_and_allows_preview() {
        let raw_bytes = vec![b'R'; 32];
        let comp_plain = vec![b'C'; 32];
        let solid_plain = vec![b'S'; 32];

        let mut z = DeflateEncoder::new(Vec::new(), Compression::default());
        z.write_all(&comp_plain).unwrap();
        let comp_encoded = z.finish().unwrap();

        let mut db = Vec::new();
        let off_raw = db.len() as u32;
        db.extend_from_slice(&(raw_bytes.len() as u32).to_le_bytes());
        db.extend_from_slice(&raw_bytes);
        let off_comp = db.len() as u32;
        db.extend_from_slice(&((comp_encoded.len() as u32) | FLAG_COMPRESSED).to_le_bytes());
        db.extend_from_slice(&comp_encoded);

        let ns_hdr = build_nsis_header(
            &[
                ("raw.bin", off_raw),
                ("comp.bin", off_comp),
                ("oob.bin", i32::MAX as u32),
            ],
            &[],
        );
        let mut ns_payload = Vec::new();
        ns_payload.extend_from_slice(&(ns_hdr.len() as u32).to_le_bytes());
        ns_payload.extend_from_slice(&ns_hdr);
        ns_payload.extend_from_slice(&db);
        let ns_exe = wrap_nsis_overlay(ns_hdr.len() as u32, &ns_payload);
        let c_ns = NsisContainer::open(ArchiveSource::from_bytes("mem_ns.exe", ns_exe)).unwrap();
        assert_eq!(c_ns.entries().len(), 2);

        let s_hdr = build_nsis_header(&[("solid.bin", 0)], &[]);
        let mut raw_solid = Vec::new();
        raw_solid.extend_from_slice(&(s_hdr.len() as u32).to_le_bytes());
        raw_solid.extend_from_slice(&s_hdr);
        raw_solid.extend_from_slice(&(solid_plain.len() as u32).to_le_bytes());
        raw_solid.extend_from_slice(&solid_plain);
        let mut sz = DeflateEncoder::new(Vec::new(), Compression::default());
        sz.write_all(&raw_solid).unwrap();
        let s_exe = wrap_nsis_overlay(s_hdr.len() as u32, &sz.finish().unwrap());
        let c_s = NsisContainer::open(ArchiveSource::from_bytes("mem_s.exe", s_exe)).unwrap();

        for (container, id, expected) in [
            (&c_ns, 0u64, raw_bytes.as_slice()),
            (&c_ns, 1u64, comp_plain.as_slice()),
            (&c_s, 0u64, solid_plain.as_slice()),
        ] {
            assert!(matches!(
                container.read_entry_bytes_with_limit(id, None, 16),
                Err(ZiprError::Codec { ref codec, .. }) if codec == "NSIS"
            ));
            assert!(matches!(
                container.read_entry_bytes_with_limit(id, Some(32), 16),
                Err(ZiprError::Codec { ref codec, .. }) if codec == "NSIS"
            ));
            assert_eq!(
                container.read_entry_bytes_with_limit(id, Some(10), 16).unwrap(),
                &expected[..10]
            );
            assert!(
                container
                    .read_entry_bytes_with_limit(id, Some(0), 16)
                    .unwrap()
                    .is_empty()
            );
            assert_eq!(
                container.read_entry_bytes_with_limit(id, None, 32).unwrap(),
                expected
            );
            assert!(matches!(
                container.read_entry_bytes(u64::MAX, None, None),
                Err(ZiprError::EntryNotFound(_))
            ));
            assert!(matches!(
                container.write_entry_to(
                    u64::MAX,
                    None,
                    &BombLimits::default(),
                    None,
                    &mut io::sink()
                ),
                Err(ZiprError::EntryNotFound(_))
            ));
        }
    }

    #[test]
    fn nsis_rejects_truncated_non_solid_compressed_header() {
        let long_name = "a".repeat(120);
        let hdr = build_nsis_header(&[(&long_name, 0)], &[]);
        assert!(hdr.len() > 68);
        let mut z = DeflateEncoder::new(Vec::new(), Compression::default());
        z.write_all(&hdr).unwrap();
        let hdr_comp = z.finish().unwrap();

        let mut payload = Vec::new();
        payload.extend_from_slice(&((hdr_comp.len() as u32) | FLAG_COMPRESSED).to_le_bytes());
        payload.extend_from_slice(&hdr_comp);
        payload.extend_from_slice(&0u32.to_le_bytes());

        // Control: exact declared header_len opens cleanly.
        let ok_exe = wrap_nsis_overlay(hdr.len() as u32, &payload);
        assert!(NsisContainer::open(ArchiveSource::from_bytes("ok_hdr.exe", ok_exe)).is_ok());

        // Truncated: declared header_len exceeds decompressed header length (even though hdr.len() > 68).
        let bad_exe = wrap_nsis_overlay((hdr.len() + 64) as u32, &payload);
        assert!(NsisContainer::open(ArchiveSource::from_bytes("trunc_hdr.exe", bad_exe)).is_err());
    }
}
