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
use lzma_rust2::LzmaReader;
use zipr_codecs::decompress_raw_deflate;
use zipr_core::{
    ArchiveContainer, ArchiveSource, BombGuard, BombLimits, CodecId, DropCacheBufWriter,
    ExtractOptions, ExtractSummary, FormatId, ProgressUpdate, Result, VfsEntry, ZiprError,
    open_target_for_policy_checked, prepare_extract_targets, sanitize_extract_path,
};

use crate::detect::find_nsis_offset;

const MAX_HEADER_BYTES: usize = 64 * 1024 * 1024;
const MAX_SOLID_BYTES: usize = 256 * 1024 * 1024;
const MAX_IN_MEMORY_BYTES: usize = 256 * 1024 * 1024;
const MAX_ENTRIES: usize = 250_000;
const NSIS_ENTRY_SIZE: usize = 28;
const NSIS_BLOCKS_COUNT: usize = 8;
const BLOCK_ENTRIES: usize = 2;
const BLOCK_STRINGS: usize = 3;

const EW_CREATEDIR: i32 = 17;
const EW_EXTRACTFILE: i32 = 20;

const FLAG_COMPRESSED: u32 = 0x8000_0000;
const STREAM_CHUNK_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone)]
enum NsisFileLoc {
    /// Byte offset inside the decompressed solid stream (prefixed by `u32 LE` length).
    Solid { data_offset: usize },
    /// Byte offset inside the raw non-solid datablock (prefixed by `u32 LE` length|compressed).
    NonSolid { datablock_offset: usize },
}

/// Streaming read-only container for NSIS installer executables.
pub struct NsisContainer {
    source: ArchiveSource,
    entries: Vec<VfsEntry>,
    locs: Vec<Option<NsisFileLoc>>,
    solid_data: Option<Vec<u8>>,
    non_solid_base: usize,
    codec: CodecId,
}

impl NsisContainer {
    pub fn open(source: ArchiveSource) -> Result<Self> {
        let bytes = source.as_bytes();
        let (entries, locs, solid_data, non_solid_base, codec) = parse_nsis(bytes)?;
        Ok(Self {
            source,
            entries,
            locs,
            solid_data,
            non_solid_base,
            codec,
        })
    }

    fn read_entry_payload(&self, idx: usize) -> Result<Vec<u8>> {
        let Some(loc) = self.locs.get(idx).and_then(|o| o.as_ref()) else {
            return Ok(Vec::new());
        };
        match loc {
            NsisFileLoc::Solid { data_offset } => {
                let solid = self.solid_data.as_ref().ok_or_else(|| {
                    ZiprError::CorruptHeader("NSIS missing solid payload buffer".into())
                })?;
                let len = read_u32_le(solid, *data_offset)? as usize;
                let start = data_offset
                    .checked_add(4)
                    .ok_or_else(|| ZiprError::CorruptHeader("NSIS solid entry offset overflow".into()))?;
                let end = start
                    .checked_add(len)
                    .ok_or_else(|| ZiprError::CorruptHeader("NSIS solid entry end overflow".into()))?;
                let slice = solid
                    .get(start..end)
                    .ok_or_else(|| ZiprError::CorruptHeader("NSIS solid entry truncated".into()))?;
                Ok(slice.to_vec())
            }
            NsisFileLoc::NonSolid { datablock_offset } => {
                let bytes = self.source.as_bytes();
                let abs = self
                    .non_solid_base
                    .checked_add(*datablock_offset)
                    .ok_or_else(|| ZiprError::CorruptHeader("NSIS datablock offset overflow".into()))?;
                let raw_hdr = read_u32_le(bytes, abs)?;
                let is_comp = (raw_hdr & FLAG_COMPRESSED) != 0;
                let comp_len = (raw_hdr & !FLAG_COMPRESSED) as usize;
                let start = abs
                    .checked_add(4)
                    .ok_or_else(|| ZiprError::CorruptHeader("NSIS entry start overflow".into()))?;
                let end = start
                    .checked_add(comp_len)
                    .ok_or_else(|| ZiprError::CorruptHeader("NSIS entry end overflow".into()))?;
                let raw = bytes
                    .get(start..end)
                    .ok_or_else(|| ZiprError::CorruptHeader("NSIS datablock entry truncated".into()))?;
                if is_comp {
                    let (decoded, _) = decode_nsis_stream(raw, MAX_IN_MEMORY_BYTES)?;
                    Ok(decoded)
                } else {
                    Ok(raw.to_vec())
                }
            }
        }
    }

    fn stream_entry(
        &self,
        idx: usize,
        out: &mut dyn Write,
        guard: &BombGuard,
        cancel: &AtomicBool,
    ) -> Result<u64> {
        let entry = &self.entries[idx];
        let payload = self.read_entry_payload(idx)?;
        let packed = entry.packed_size.max(1);
        let mut written = 0u64;
        for chunk in payload.chunks(STREAM_CHUNK_BYTES) {
            if cancel.load(Ordering::Relaxed) {
                return Err(ZiprError::Cancelled);
            }
            let n = chunk.len() as u64;
            written = written.saturating_add(n);
            guard.record_bytes(n)?;
            guard.check_ratio(&entry.path, written, packed)?;
            out.write_all(chunk)?;
        }
        let _ = self.codec;
        Ok(written)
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
        let idx = entry_id as usize;
        let entry = self
            .entries
            .get(idx)
            .ok_or_else(|| ZiprError::EntryNotFound(entry_id.to_string()))?;
        if entry.is_dir || entry.is_symlink {
            return Ok(Vec::new());
        }
        let mut data = self.read_entry_payload(idx)?;
        let cap = max_bytes.unwrap_or(MAX_IN_MEMORY_BYTES).min(MAX_IN_MEMORY_BYTES);
        if data.len() > cap {
            data.truncate(cap);
        }
        Ok(data)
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
            let idx = entry.id as usize;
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

fn read_bounded<R: Read>(mut reader: R, max_bytes: usize, codec: &str) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut limited = (&mut reader).take((max_bytes as u64).saturating_add(1));
    limited
        .read_to_end(&mut out)
        .map_err(|e| ZiprError::Codec {
            codec: codec.into(),
            message: e.to_string(),
        })?;
    if out.len() > max_bytes {
        return Err(ZiprError::Codec {
            codec: codec.into(),
            message: format!("NSIS {codec} output exceeds safety limit ({max_bytes} bytes)"),
        });
    }
    Ok(out)
}

/// Try decoding a compressed NSIS stream using LZMA, Bzip2 (standard or headerless), or Deflate.
fn decode_nsis_stream(input: &[u8], max_bytes: usize) -> Result<(Vec<u8>, CodecId)> {
    if input.is_empty() {
        return Err(ZiprError::CorruptHeader("empty NSIS compressed stream".into()));
    }

    // 1. Standard Bzip2 (`BZh1`..`BZh9`).
    if input.starts_with(b"BZh") && input.len() >= 4 && matches!(input[3], b'1'..=b'9') {
        let dec = BzDecoder::new(input);
        let data = read_bounded(dec, max_bytes, "NSIS/Bzip2")?;
        return Ok((data, CodecId::Bzip2));
    }

    // 2. NSIS headerless Bzip2 block magic (`0x31 0x41 0x59 0x26 0x53 0x59` = "1AY&SY").
    if input.starts_with(b"\x31\x41\x59\x26\x53\x59") {
        let mut wrapped = Vec::with_capacity(input.len() + 4);
        wrapped.extend_from_slice(b"BZh9");
        wrapped.extend_from_slice(input);
        let dec = BzDecoder::new(wrapped.as_slice());
        if let Ok(data) = read_bounded(dec, max_bytes, "NSIS/Bzip2") {
            return Ok((data, CodecId::Bzip2));
        }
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
                    let body = &input[skip + 5..];
                    if let Ok(dec) = LzmaReader::new_with_props(body, u64::MAX, props, dict, None)
                        && let Ok(mut data) = read_bounded(dec, max_bytes, "NSIS/LZMA")
                        && !data.is_empty()
                    {
                        if skip == 1 && input[0] == 1 {
                            zipr_codecs::decode_bcj_x86(&mut data, 0);
                        }
                        return Ok((data, CodecId::Lzma));
                    }
                }
            }
        }
    }

    // 4. Raw Deflate (RFC 1951).
    let data = decompress_raw_deflate(input, Some(max_bytes))?;
    Ok((data, CodecId::Deflate))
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
    Option<Vec<u8>>,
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

    // Try non-solid layout first when the 4-byte length prefix fits cleanly.
    let (header_bytes, solid_data, non_solid_base, codec) =
        if hdr_raw_len >= 4 && hdr_raw_len.saturating_add(4) <= payload.len() && (!hdr_is_comp || hdr_raw_len <= MAX_HEADER_BYTES) {
            let hdr_slice = &payload[4..4 + hdr_raw_len];
            let parsed_hdr = if hdr_is_comp {
                decode_nsis_stream(hdr_slice, header_len.max(MAX_HEADER_BYTES))
            } else if hdr_slice.len() >= header_len {
                Ok((hdr_slice[..header_len].to_vec(), CodecId::Store))
            } else {
                Err(ZiprError::CorruptHeader("NSIS uncompressed header truncated".into()))
            };
            if let Ok((h, c)) = parsed_hdr
                && h.len() >= 68
            {
                (h, None, payload_off + 4 + hdr_raw_len, c)
            } else {
                // Fall back to solid stream decoding across entire overlay payload.
                let (solid, c) = decode_nsis_stream(payload, MAX_SOLID_BYTES)?;
                if solid.len() < 4 + header_len {
                    return Err(ZiprError::CorruptHeader("NSIS solid header truncated".into()));
                }
                let h = solid[4..4 + header_len].to_vec();
                (h, Some(solid), 0, c)
            }
        } else {
            // Solid NSIS stream.
            let (solid, c) = decode_nsis_stream(payload, MAX_SOLID_BYTES)?;
            if solid.len() < 4 + header_len {
                return Err(ZiprError::CorruptHeader("NSIS solid header truncated".into()));
            }
            let h = solid[4..4 + header_len].to_vec();
            (h, Some(solid), 0, c)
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
        let eo = entries_off
            .checked_add(i * NSIS_ENTRY_SIZE)
            .ok_or_else(|| ZiprError::CorruptHeader("NSIS instruction offset overflow".into()))?;
        if eo + NSIS_ENTRY_SIZE > header_bytes.len() {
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
                let (size, packed_size, loc) = if let Some(ref solid) = solid_data {
                    let abs = solid_data_base.saturating_add(db_off);
                    if abs + 4 > solid.len() {
                        continue;
                    }
                    let sz = read_u32_le(solid, abs)? as u64;
                    (sz, sz, NsisFileLoc::Solid { data_offset: abs })
                } else {
                    let abs = non_solid_base.saturating_add(db_off);
                    if abs + 4 > bytes.len() {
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

    Ok((entries, locs, solid_data, non_solid_base, codec))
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
}
