//! Clean-room streaming parsers for Android Dynamic Partitions (LP `super`),
//! Android Verified Boot (`AVB0` vbmeta), and UEFI Firmware Volumes (`_FVH`).

use std::collections::HashSet;
use std::fs;
use std::io::{self, BufWriter, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use lzma_rust2::LzmaReader;
use zipr_codecs::sha256_hash;
use zipr_core::{
    ArchiveContainer, ArchiveSource, BombGuard, BombLimits, CodecId, DropCacheBufWriter,
    ExtractOptions, ExtractSummary, FormatId, ProgressUpdate, Result, VfsEntry, ZiprError,
    open_target_for_policy_checked, prepare_extract_targets, sanitize_extract_path,
    set_file_mtime_safe,
};

const MAX_IN_MEMORY_BYTES: usize = 256 * 1024 * 1024;
const STREAM_ZERO_BUF_BYTES: usize = 256 * 1024;

struct LimitedVec {
    buf: Vec<u8>,
    cap: usize,
}

impl Write for LimitedVec {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let rem = self.cap.saturating_sub(self.buf.len());
        let take = data.len().min(rem);
        self.buf.extend_from_slice(&data[..take]);
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

fn hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn sanitize_segment(raw: &str, fallback: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('.');
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        fallback.to_string()
    } else {
        trimmed.to_string()
    }
}

fn validate_rel_path(rel_path: &str) -> Result<()> {
    sanitize_extract_path(Path::new("/__zipr_fw_root__"), rel_path)?;
    Ok(())
}

// ============================================================================
// Android Dynamic Partitions (liblp `super`)
// ============================================================================

const LP_GEOMETRY_MAGIC: u32 = 0x616C_4467;
const LP_HEADER_MAGIC: u32 = 0x414C_5030;
const LP_GEOMETRY_STRUCT_SIZE: u32 = 52;
const LP_HEADER_MIN_SIZE: usize = 128;
const LP_MAJOR_VERSION: u16 = 10;
const LP_SECTOR_SIZE: u64 = 512;
const LP_MAX_VIRTUAL_SIZE: u64 = 64 * 1024 * 1024 * 1024;
const LP_TARGET_LINEAR: u32 = 0;
const LP_TARGET_ZERO: u32 = 1;
const LP_MAX_PARTITIONS: u32 = 4096;
const LP_MAX_EXTENTS: u32 = 65_536;
const LP_MAX_TOTAL_EXTENT_REFS: usize = LP_MAX_EXTENTS as usize;

#[derive(Debug, Clone, Copy)]
struct LpTableDesc {
    offset: usize,
    num_entries: u32,
    entry_size: usize,
}

#[derive(Debug, Clone, Copy)]
enum LpExtent {
    Linear { byte_offset: u64, byte_len: u64 },
    Zero { byte_len: u64 },
}

#[derive(Debug, Clone)]
struct LpPartitionData {
    virtual_size: u64,
    extents: Vec<LpExtent>,
}

fn unique_range_bytes(mut ranges: Vec<(u64, u64)>) -> u64 {
    if ranges.is_empty() {
        return 0;
    }
    ranges.sort_unstable();
    let mut total = 0u64;
    let mut cur_start = ranges[0].0;
    let mut cur_end = ranges[0].1;
    for (s, e) in ranges.into_iter().skip(1) {
        if s <= cur_end {
            cur_end = cur_end.max(e);
        } else {
            total = total.saturating_add(cur_end.saturating_sub(cur_start));
            cur_start = s;
            cur_end = e;
        }
    }
    total.saturating_add(cur_end.saturating_sub(cur_start))
}

fn parse_lp_table_desc(buf: &[u8], tables_size: usize) -> Result<LpTableDesc> {
    let offset = usize::try_from(u32::from_le_bytes(buf[0..4].try_into().expect("4")))
        .map_err(|_| ZiprError::CorruptHeader("LP table offset overflow".into()))?;
    let num_entries = u32::from_le_bytes(buf[4..8].try_into().expect("4"));
    let entry_size = usize::try_from(u32::from_le_bytes(buf[8..12].try_into().expect("4")))
        .map_err(|_| ZiprError::CorruptHeader("LP table entry size overflow".into()))?;
    let span = (num_entries as usize)
        .checked_mul(entry_size)
        .ok_or_else(|| ZiprError::CorruptHeader("LP table span overflow".into()))?;
    let end = offset
        .checked_add(span)
        .ok_or_else(|| ZiprError::CorruptHeader("LP table end overflow".into()))?;
    if end > tables_size {
        return Err(ZiprError::CorruptHeader(
            "LP table descriptor extends beyond tables_size".into(),
        ));
    }
    Ok(LpTableDesc {
        offset,
        num_entries,
        entry_size,
    })
}

fn find_lp_geometry(bytes: &[u8]) -> Option<usize> {
    for off in [4096usize, 0usize] {
        if off + 52 <= bytes.len() {
            let magic = u32::from_le_bytes(bytes[off..off + 4].try_into().expect("4"));
            let struct_size = u32::from_le_bytes(bytes[off + 4..off + 8].try_into().expect("4"));
            if magic == LP_GEOMETRY_MAGIC && struct_size == LP_GEOMETRY_STRUCT_SIZE {
                return Some(off);
            }
        }
    }
    None
}

fn find_lp_header(bytes: &[u8]) -> Option<usize> {
    for off in [12288usize, 8192usize, 4096usize, 0usize] {
        if off + LP_HEADER_MIN_SIZE <= bytes.len() {
            let magic = u32::from_le_bytes(bytes[off..off + 4].try_into().expect("4"));
            if magic == LP_HEADER_MAGIC {
                return Some(off);
            }
        }
    }
    None
}

fn parse_lp(bytes: &[u8]) -> Result<(Vec<VfsEntry>, Vec<LpPartitionData>)> {
    if let Some(geom_off) = find_lp_geometry(bytes) {
        let geom = &bytes[geom_off..geom_off + 52];
        let meta_max = u32::from_le_bytes(geom[40..44].try_into().expect("4"));
        let slot_count = u32::from_le_bytes(geom[44..48].try_into().expect("4"));
        let lbs = u32::from_le_bytes(geom[48..52].try_into().expect("4"));
        if meta_max == 0 || slot_count == 0 || lbs == 0 || !lbs.is_power_of_two() {
            return Err(ZiprError::CorruptHeader(
                "invalid LP metadata geometry fields".into(),
            ));
        }
        let geom_crc = &geom[8..40];
        if geom_crc.iter().any(|&b| b != 0) {
            let mut copy = [0u8; 52];
            copy.copy_from_slice(geom);
            copy[8..40].fill(0);
            if sha256_hash(&copy) != geom_crc {
                return Err(ZiprError::CorruptHeader(
                    "LP metadata geometry SHA-256 mismatch".into(),
                ));
            }
        }
    }

    let hdr_off = find_lp_header(bytes).ok_or_else(|| {
        ZiprError::CorruptHeader("LP metadata header magic (0x414C5030) not found".into())
    })?;
    let hdr = &bytes[hdr_off..hdr_off + LP_HEADER_MIN_SIZE];
    let major = u16::from_le_bytes([hdr[4], hdr[5]]);
    if major != LP_MAJOR_VERSION {
        return Err(ZiprError::UnsupportedFormat(format!(
            "unsupported LP metadata major version {major} (expected 10)"
        )));
    }
    let header_size = usize::try_from(u32::from_le_bytes(hdr[8..12].try_into().expect("4")))
        .map_err(|_| ZiprError::CorruptHeader("LP header_size overflow".into()))?;
    if header_size < LP_HEADER_MIN_SIZE {
        return Err(ZiprError::CorruptHeader(format!(
            "LP header_size {header_size} < {LP_HEADER_MIN_SIZE}"
        )));
    }
    let tables_base = hdr_off
        .checked_add(header_size)
        .ok_or_else(|| ZiprError::CorruptHeader("LP tables base overflow".into()))?;
    let tables_size = usize::try_from(u32::from_le_bytes(hdr[44..48].try_into().expect("4")))
        .map_err(|_| ZiprError::CorruptHeader("LP tables_size overflow".into()))?;
    let tables_end = tables_base
        .checked_add(tables_size)
        .ok_or_else(|| ZiprError::CorruptHeader("LP tables end overflow".into()))?;
    if tables_end > bytes.len() {
        return Err(ZiprError::CorruptHeader(
            "LP metadata tables extend beyond image".into(),
        ));
    }

    let hdr_checksum = &hdr[12..44];
    if hdr_checksum.iter().any(|&b| b != 0) {
        let mut copy = bytes[hdr_off..tables_base].to_vec();
        copy[12..44].fill(0);
        if sha256_hash(&copy) != hdr_checksum {
            return Err(ZiprError::CorruptHeader(
                "LP metadata header SHA-256 mismatch".into(),
            ));
        }
    }
    let tables = &bytes[tables_base..tables_end];
    let tables_checksum = &hdr[48..80];
    if tables_checksum.iter().any(|&b| b != 0) && sha256_hash(tables) != tables_checksum {
        return Err(ZiprError::CorruptHeader(
            "LP metadata tables SHA-256 mismatch".into(),
        ));
    }

    let part_desc = parse_lp_table_desc(&hdr[80..92], tables_size)?;
    let ext_desc = parse_lp_table_desc(&hdr[92..104], tables_size)?;
    let _group_desc = parse_lp_table_desc(&hdr[104..116], tables_size)?;

    if part_desc.num_entries > LP_MAX_PARTITIONS || ext_desc.num_entries > LP_MAX_EXTENTS {
        return Err(ZiprError::CorruptHeader(
            "LP partition/extent table exceeds safety limit".into(),
        ));
    }
    if part_desc.num_entries > 0 && part_desc.entry_size < 52 {
        return Err(ZiprError::CorruptHeader(
            "LP partition entry_size < 52".into(),
        ));
    }
    if ext_desc.num_entries > 0 && ext_desc.entry_size < 24 {
        return Err(ZiprError::CorruptHeader(
            "LP extent entry_size < 24".into(),
        ));
    }

    let mut entries = Vec::with_capacity(part_desc.num_entries as usize);
    let mut partitions = Vec::with_capacity(part_desc.num_entries as usize);
    let mut used_names = HashSet::new();
    let mut total_extent_refs = 0usize;

    for i in 0..part_desc.num_entries {
        let p_off = part_desc.offset + (i as usize) * part_desc.entry_size;
        let p = &tables[p_off..p_off + part_desc.entry_size];
        let raw_name = &p[0..36];
        let name_end = raw_name.iter().position(|&b| b == 0).unwrap_or(36);
        let raw_str = String::from_utf8_lossy(&raw_name[..name_end]);
        let base_name = sanitize_segment(&raw_str, &format!("partition_{i}"));
        let mut file_name = format!("{base_name}.img");
        let mut suffix = 1usize;
        while !used_names.insert(file_name.clone()) {
            file_name = format!("{base_name}_{suffix}.img");
            suffix += 1;
        }
        validate_rel_path(&file_name)?;

        let first_ext = u32::from_le_bytes(p[40..44].try_into().expect("4"));
        let num_ext = u32::from_le_bytes(p[44..48].try_into().expect("4"));
        let end_ext = first_ext
            .checked_add(num_ext)
            .ok_or_else(|| ZiprError::CorruptHeader("LP extent index overflow".into()))?;
        if end_ext > ext_desc.num_entries {
            return Err(ZiprError::CorruptHeader(format!(
                "LP partition {file_name} references out-of-bounds extents"
            )));
        }
        total_extent_refs = total_extent_refs
            .checked_add(num_ext as usize)
            .ok_or_else(|| ZiprError::CorruptHeader("LP extent reference count overflow".into()))?;
        if total_extent_refs > LP_MAX_TOTAL_EXTENT_REFS {
            return Err(ZiprError::CorruptHeader(format!(
                "LP total extent references exceed safety limit ({LP_MAX_TOTAL_EXTENT_REFS})"
            )));
        }

        let mut extents = Vec::with_capacity(num_ext as usize);
        let mut phys_ranges = Vec::new();
        let mut virtual_size = 0u64;
        for ei in first_ext..end_ext {
            let e_off = ext_desc.offset + (ei as usize) * ext_desc.entry_size;
            let e = &tables[e_off..e_off + ext_desc.entry_size];
            let num_sectors = u64::from_le_bytes(e[0..8].try_into().expect("8"));
            let target_type = u32::from_le_bytes(e[8..12].try_into().expect("4"));
            let target_data = u64::from_le_bytes(e[12..20].try_into().expect("8"));
            let byte_len = num_sectors
                .checked_mul(LP_SECTOR_SIZE)
                .ok_or_else(|| ZiprError::CorruptHeader("LP extent byte length overflow".into()))?;
            virtual_size = virtual_size
                .checked_add(byte_len)
                .ok_or_else(|| ZiprError::CorruptHeader("LP virtual size overflow".into()))?;
            if virtual_size > LP_MAX_VIRTUAL_SIZE {
                return Err(ZiprError::CorruptHeader(format!(
                    "LP partition {file_name} exceeds 64 GiB virtual size limit"
                )));
            }
            match target_type {
                LP_TARGET_LINEAR => {
                    let byte_offset = target_data
                        .checked_mul(LP_SECTOR_SIZE)
                        .ok_or_else(|| ZiprError::CorruptHeader("LP linear offset overflow".into()))?;
                    let ext_end = byte_offset
                        .checked_add(byte_len)
                        .ok_or_else(|| ZiprError::CorruptHeader("LP linear end overflow".into()))?;
                    if ext_end > bytes.len() as u64 {
                        return Err(ZiprError::CorruptHeader(format!(
                            "LP linear extent for {file_name} extends beyond image"
                        )));
                    }
                    if byte_len > 0 {
                        phys_ranges.push((byte_offset, ext_end));
                    }
                    extents.push(LpExtent::Linear {
                        byte_offset,
                        byte_len,
                    });
                }
                LP_TARGET_ZERO => {
                    extents.push(LpExtent::Zero { byte_len });
                }
                other => {
                    return Err(ZiprError::UnsupportedFormat(format!(
                        "unsupported LP extent target_type {other}"
                    )));
                }
            }
        }

        let id = entries.len() as u64;
        let mut entry = VfsEntry::from_raw_path(id, &file_name, false);
        entry.size = virtual_size;
        entry.packed_size = unique_range_bytes(phys_ranges);
        entry.codec = CodecId::Filesystem;
        entries.push(entry);
        partitions.push(LpPartitionData {
            virtual_size,
            extents,
        });
    }

    Ok((entries, partitions))
}

#[allow(clippy::too_many_arguments)]
fn stream_lp_partition<W: Write + ?Sized>(
    bytes: &[u8],
    part: &LpPartitionData,
    entry_name: &str,
    packed_size: u64,
    image_len: u64,
    max_bytes: Option<u64>,
    writer: &mut W,
    zero_buf: &[u8],
    bomb_guard: &BombGuard,
    archive_written: &mut u64,
    cancel_flag: &AtomicBool,
) -> Result<u64> {
    if cancel_flag.load(Ordering::Relaxed) {
        return Err(ZiprError::Cancelled);
    }
    if max_bytes == Some(0) {
        return Ok(0);
    }
    let mut written = 0u64;
    for ext in &part.extents {
        match *ext {
            LpExtent::Linear {
                byte_offset,
                byte_len,
            } => {
                if cancel_flag.load(Ordering::Relaxed) {
                    return Err(ZiprError::Cancelled);
                }
                let start = usize::try_from(byte_offset)
                    .map_err(|_| ZiprError::CorruptHeader("LP offset overflow".into()))?;
                let len = usize::try_from(byte_len)
                    .map_err(|_| ZiprError::CorruptHeader("LP len overflow".into()))?;
                let end = start
                    .checked_add(len)
                    .ok_or_else(|| ZiprError::CorruptHeader("LP range overflow".into()))?;
                if end > bytes.len() {
                    return Err(ZiprError::CorruptHeader("LP read out of bounds".into()));
                }
                let mut pos = start;
                while pos < end {
                    if cancel_flag.load(Ordering::Relaxed) {
                        return Err(ZiprError::Cancelled);
                    }
                    let mut take = (end - pos).min(STREAM_ZERO_BUF_BYTES);
                    if let Some(limit) = max_bytes {
                        let rem = limit.saturating_sub(written);
                        if rem == 0 {
                            return Ok(written);
                        }
                        take = (take as u64).min(rem) as usize;
                    }
                    written = written.saturating_add(take as u64);
                    *archive_written = archive_written.saturating_add(take as u64);
                    bomb_guard.record_bytes(take as u64)?;
                    bomb_guard.check_ratio(entry_name, written, packed_size)?;
                    bomb_guard.check_ratio(entry_name, *archive_written, image_len)?;
                    writer.write_all(&bytes[pos..pos + take])?;
                    pos += take;
                    if let Some(limit) = max_bytes
                        && written >= limit
                    {
                        return Ok(written);
                    }
                }
            }
            LpExtent::Zero { byte_len } => {
                let mut left = byte_len;
                while left > 0 {
                    if cancel_flag.load(Ordering::Relaxed) {
                        return Err(ZiprError::Cancelled);
                    }
                    let mut take = left.min(zero_buf.len() as u64);
                    if let Some(limit) = max_bytes {
                        let rem = limit.saturating_sub(written);
                        if rem == 0 {
                            return Ok(written);
                        }
                        take = take.min(rem);
                    }
                    let take = take as usize;
                    written = written.saturating_add(take as u64);
                    *archive_written = archive_written.saturating_add(take as u64);
                    bomb_guard.record_bytes(take as u64)?;
                    bomb_guard.check_ratio(entry_name, written, packed_size)?;
                    bomb_guard.check_ratio(entry_name, *archive_written, image_len)?;
                    writer.write_all(&zero_buf[..take])?;
                    left -= take as u64;
                    if let Some(limit) = max_bytes
                        && written >= limit
                    {
                        return Ok(written);
                    }
                }
            }
        }
    }
    Ok(written)
}

pub struct LpContainer {
    source: ArchiveSource,
    entries: Vec<VfsEntry>,
    partitions: Vec<LpPartitionData>,
}

impl LpContainer {
    pub fn open(source: ArchiveSource) -> Result<Self> {
        let (entries, partitions) = parse_lp(source.as_bytes())?;
        Ok(Self {
            source,
            entries,
            partitions,
        })
    }
}

impl ArchiveContainer for LpContainer {
    fn format(&self) -> FormatId {
        FormatId::Lp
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
        let part = self
            .partitions
            .get(idx)
            .ok_or_else(|| ZiprError::EntryNotFound(entry_id.to_string()))?;
        let cap_u64 = max_bytes.map_or(part.virtual_size, |m| part.virtual_size.min(m as u64));
        if cap_u64 > MAX_IN_MEMORY_BYTES as u64 {
            return Err(ZiprError::Codec {
                codec: "LP".into(),
                message: format!(
                    "entry exceeds {} MiB in-memory limit; use extract_to",
                    MAX_IN_MEMORY_BYTES / (1024 * 1024)
                ),
            });
        }
        if cap_u64 == 0 {
            return Ok(Vec::new());
        }
        let mut sink = LimitedVec {
            buf: Vec::with_capacity((cap_u64 as usize).min(64 * 1024)),
            cap: cap_u64 as usize,
        };
        let zero_buf = vec![0u8; STREAM_ZERO_BUF_BYTES];
        let guard = BombGuard::new(BombLimits::default());
        let cancel = AtomicBool::new(false);
        let src_bytes = self.source.as_bytes();
        let mut archive_written = 0u64;
        stream_lp_partition(
            src_bytes,
            part,
            &entry.path,
            entry.packed_size,
            src_bytes.len() as u64,
            max_bytes.map(|_| cap_u64),
            &mut sink,
            &zero_buf,
            &guard,
            &mut archive_written,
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
        let entry = self
            .entries
            .get(idx)
            .ok_or_else(|| ZiprError::EntryNotFound(entry_id.to_string()))?;
        let part = self
            .partitions
            .get(idx)
            .ok_or_else(|| ZiprError::EntryNotFound(entry_id.to_string()))?;
        let default_cancel = AtomicBool::new(false);
        let cancel = cancel_flag.unwrap_or(&default_cancel);
        let guard = BombGuard::new(*limits);
        guard.record_file()?;
        let zero_buf = vec![0u8; STREAM_ZERO_BUF_BYTES];
        let src_bytes = self.source.as_bytes();
        let mut archive_written = 0u64;
        stream_lp_partition(
            src_bytes,
            part,
            &entry.path,
            entry.packed_size,
            src_bytes.len() as u64,
            None,
            out,
            &zero_buf,
            &guard,
            &mut archive_written,
            cancel,
        )
    }

    fn verify_all(&self, _password: Option<&str>) -> Result<(u64, u64)> {
        let zero_buf = vec![0u8; STREAM_ZERO_BUF_BYTES];
        let guard = BombGuard::new(BombLimits::default());
        let cancel = AtomicBool::new(false);
        let src_bytes = self.source.as_bytes();
        let image_len = src_bytes.len() as u64;
        let mut files = 0u64;
        let mut bytes_total = 0u64;
        let mut archive_written = 0u64;
        for (idx, entry) in self.entries.iter().enumerate() {
            guard.record_file()?;
            let n = stream_lp_partition(
                src_bytes,
                &self.partitions[idx],
                &entry.path,
                entry.packed_size,
                image_len,
                None,
                &mut io::sink(),
                &zero_buf,
                &guard,
                &mut archive_written,
                &cancel,
            )?;
            files += 1;
            bytes_total = bytes_total.saturating_add(n);
        }
        Ok((files, bytes_total))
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
        let zero_buf = vec![0u8; STREAM_ZERO_BUF_BYTES];
        let src_bytes = self.source.as_bytes();
        let image_len = src_bytes.len() as u64;
        let mut archive_written = 0u64;

        for (entry, target_ref) in &file_targets {
            if options.cancel_flag.load(Ordering::Relaxed) {
                return Err(ZiprError::Cancelled);
            }
            let part = &self.partitions[entry.id as usize];
            #[cfg_attr(not(unix), allow(unused_variables))]
            let Some(opened) = open_target_for_policy_checked(target_ref, options.conflict, None)?
            else {
                skipped += 1;
                continue;
            };
            let created_new = opened.created_new;
            let opened_path = opened.path;
            let mut writer =
                DropCacheBufWriter::new(BufWriter::with_capacity(1024 * 1024, opened.file));

            let res = (|| -> Result<u64> {
                bomb_guard.record_file()?;
                stream_lp_partition(
                    src_bytes,
                    part,
                    &entry.path,
                    entry.packed_size,
                    image_len,
                    None,
                    &mut writer,
                    &zero_buf,
                    &bomb_guard,
                    &mut archive_written,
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

// ============================================================================
// Android Verified Boot (AVB0 `vbmeta`)
// ============================================================================

const AVB_HEADER_SIZE: usize = 256;
const AVB_MAX_DESCRIPTORS: usize = 4096;

#[derive(Debug, Clone)]
enum BlobBacking {
    Slice { offset: usize, len: usize },
    Owned(Vec<u8>),
}

impl BlobBacking {
    fn len(&self) -> usize {
        match self {
            Self::Slice { len, .. } => *len,
            Self::Owned(v) => v.len(),
        }
    }
    fn as_slice<'a>(&'a self, src: &'a [u8]) -> &'a [u8] {
        match self {
            Self::Slice { offset, len } => &src[*offset..*offset + *len],
            Self::Owned(v) => v.as_slice(),
        }
    }
}

fn read_be_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_be_bytes(buf[off..off + 4].try_into().expect("4"))
}

fn read_be_u64(buf: &[u8], off: usize) -> u64 {
    u64::from_be_bytes(buf[off..off + 8].try_into().expect("8"))
}

fn cstr_from_fixed(buf: &[u8]) -> String {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).into_owned()
}

fn parse_avb(bytes: &[u8]) -> Result<(Vec<VfsEntry>, Vec<BlobBacking>)> {
    if bytes.len() < AVB_HEADER_SIZE || &bytes[0..4] != b"AVB0" {
        return Err(ZiprError::CorruptHeader(
            "AVB vbmeta image missing or invalid AVB0 header".into(),
        ));
    }
    let maj = read_be_u32(bytes, 4);
    let min = read_be_u32(bytes, 8);
    let auth_size = read_be_u64(bytes, 12);
    let aux_size = read_be_u64(bytes, 20);
    let algo_type = read_be_u32(bytes, 28);
    let pk_off = read_be_u64(bytes, 64);
    let pk_size = read_be_u64(bytes, 72);
    let desc_off = read_be_u64(bytes, 96);
    let desc_size = read_be_u64(bytes, 104);
    let rollback_index = read_be_u64(bytes, 112);
    let flags = read_be_u32(bytes, 120);
    let rollback_loc = read_be_u32(bytes, 124);
    let release_string = cstr_from_fixed(&bytes[128..176]);

    let aux_base = (AVB_HEADER_SIZE as u64)
        .checked_add(auth_size)
        .ok_or_else(|| ZiprError::CorruptHeader("AVB aux offset overflow".into()))?;
    let aux_end = aux_base
        .checked_add(aux_size)
        .ok_or_else(|| ZiprError::CorruptHeader("AVB aux end overflow".into()))?;
    if aux_end > bytes.len() as u64 {
        return Err(ZiprError::CorruptHeader(
            "AVB auxiliary block extends beyond image".into(),
        ));
    }

    let mut entries = Vec::new();
    let mut blobs = Vec::new();
    let mut push_blob = |path: &str, blob: BlobBacking| -> Result<()> {
        validate_rel_path(path)?;
        let id = entries.len() as u64;
        let len = blob.len() as u64;
        let mut e = VfsEntry::from_raw_path(id, path, false);
        e.size = len;
        e.packed_size = len.max(1);
        e.codec = CodecId::Store;
        entries.push(e);
        blobs.push(blob);
        Ok(())
    };

    let header_json = format!(
        "{{\n  \"magic\": \"AVB0\",\n  \"required_libavb_version\": \"{maj}.{min}\",\n  \"algorithm_type\": {algo_type},\n  \"authentication_data_block_size\": {auth_size},\n  \"auxiliary_data_block_size\": {aux_size},\n  \"rollback_index\": {rollback_index},\n  \"rollback_index_location\": {rollback_loc},\n  \"flags\": {flags},\n  \"release_string\": \"{}\",\n  \"public_key_size\": {pk_size},\n  \"descriptors_size\": {desc_size}\n}}\n",
        json_escape(&release_string)
    );
    push_blob("vbmeta_header.json", BlobBacking::Owned(header_json.into_bytes()))?;

    if pk_size > 0 {
        let pk_end = pk_off
            .checked_add(pk_size)
            .ok_or_else(|| ZiprError::CorruptHeader("AVB public key overflow".into()))?;
        if pk_end > aux_size {
            return Err(ZiprError::CorruptHeader(
                "AVB public key extends beyond auxiliary block".into(),
            ));
        }
        let abs = usize::try_from(aux_base + pk_off)
            .map_err(|_| ZiprError::CorruptHeader("AVB public key offset overflow".into()))?;
        let len = usize::try_from(pk_size)
            .map_err(|_| ZiprError::CorruptHeader("AVB public key length overflow".into()))?;
        push_blob("public_key.bin", BlobBacking::Slice { offset: abs, len })?;
    }

    if desc_size > 0 {
        let d_end = desc_off
            .checked_add(desc_size)
            .ok_or_else(|| ZiprError::CorruptHeader("AVB descriptors overflow".into()))?;
        if d_end > aux_size {
            return Err(ZiprError::CorruptHeader(
                "AVB descriptors extend beyond auxiliary block".into(),
            ));
        }
        let mut pos = usize::try_from(aux_base + desc_off)
            .map_err(|_| ZiprError::CorruptHeader("AVB descriptors offset overflow".into()))?;
        let end = pos
            .checked_add(usize::try_from(desc_size).map_err(|_| {
                ZiprError::CorruptHeader("AVB descriptors length overflow".into())
            })?)
            .ok_or_else(|| ZiprError::CorruptHeader("AVB descriptors end overflow".into()))?;

        let mut idx = 0usize;
        while pos < end {
            if idx >= AVB_MAX_DESCRIPTORS {
                return Err(ZiprError::CorruptHeader(
                    "AVB descriptor count exceeded safety limit".into(),
                ));
            }
            if end - pos < 16 {
                return Err(ZiprError::CorruptHeader(
                    "AVB descriptor header truncated".into(),
                ));
            }
            let tag = read_be_u64(bytes, pos);
            let following = usize::try_from(read_be_u64(bytes, pos + 8))
                .map_err(|_| ZiprError::CorruptHeader("AVB descriptor size overflow".into()))?;
            if following == 0 && tag != 0 {
                // zero-length body still advances by 16
            }
            let aligned_following = (following
                .checked_add(7)
                .ok_or_else(|| ZiprError::CorruptHeader("AVB descriptor align overflow".into()))?)
                & !7;
            let total = 16usize
                .checked_add(aligned_following)
                .ok_or_else(|| ZiprError::CorruptHeader("AVB descriptor total overflow".into()))?;
            let desc_end = pos
                .checked_add(total)
                .ok_or_else(|| ZiprError::CorruptHeader("AVB descriptor end overflow".into()))?;
            if total == 0 || desc_end > end {
                return Err(ZiprError::CorruptHeader(
                    "AVB descriptor extends beyond descriptors block".into(),
                ));
            }
            let body_start = pos.checked_add(16).ok_or_else(|| {
                ZiprError::CorruptHeader("AVB descriptor body start overflow".into())
            })?;
            let body_end = body_start.checked_add(following).ok_or_else(|| {
                ZiprError::CorruptHeader("AVB descriptor body end overflow".into())
            })?;
            if body_end > desc_end {
                return Err(ZiprError::CorruptHeader(
                    "AVB descriptor body extends beyond descriptors block".into(),
                ));
            }
            let body = &bytes[body_start..body_end];

            match tag {
                0 => {
                    // Property descriptor
                    if body.len() >= 16 {
                        let key_len = usize::try_from(read_be_u64(body, 0)).unwrap_or(usize::MAX);
                        let val_len = usize::try_from(read_be_u64(body, 8)).unwrap_or(usize::MAX);
                        let k_start = 16usize;
                        let v_start = k_start.saturating_add(key_len).saturating_add(1);
                        let v_end = v_start.saturating_add(val_len);
                        if v_end <= body.len() {
                            let key = sanitize_segment(
                                &String::from_utf8_lossy(&body[k_start..k_start + key_len]),
                                &format!("prop_{idx}"),
                            );
                            push_blob(
                                &format!("properties/{key}"),
                                BlobBacking::Slice {
                                    offset: body_start + v_start,
                                    len: val_len,
                                },
                            )?;
                        }
                    }
                }
                1 => {
                    // Hashtree descriptor
                    if body.len() >= 164 {
                        let dm_ver = read_be_u32(body, 0);
                        let image_size = read_be_u64(body, 4);
                        let tree_off = read_be_u64(body, 12);
                        let tree_size = read_be_u64(body, 20);
                        let data_bs = read_be_u32(body, 28);
                        let hash_bs = read_be_u32(body, 32);
                        let fec_roots = read_be_u32(body, 36);
                        let fec_off = read_be_u64(body, 40);
                        let fec_size = read_be_u64(body, 48);
                        let hash_alg = cstr_from_fixed(&body[56..88]);
                        let part_len = read_be_u32(body, 88) as usize;
                        let salt_len = read_be_u32(body, 92) as usize;
                        let root_len = read_be_u32(body, 96) as usize;
                        let d_flags = read_be_u32(body, 100);
                        let tail = 164usize
                            .checked_add(part_len)
                            .and_then(|v| v.checked_add(salt_len))
                            .and_then(|v| v.checked_add(root_len))
                            .ok_or_else(|| ZiprError::CorruptHeader("AVB hashtree overflow".into()))?;
                        if tail <= body.len() {
                            let part_raw = String::from_utf8_lossy(&body[164..164 + part_len]);
                            let part = sanitize_segment(&part_raw, "part");
                            let salt = &body[164 + part_len..164 + part_len + salt_len];
                            let root = &body[164 + part_len + salt_len..tail];
                            let json = format!(
                                "{{\n  \"type\": \"hashtree\",\n  \"partition\": \"{}\",\n  \"dm_verity_version\": {dm_ver},\n  \"image_size\": {image_size},\n  \"tree_offset\": {tree_off},\n  \"tree_size\": {tree_size},\n  \"data_block_size\": {data_bs},\n  \"hash_block_size\": {hash_bs},\n  \"fec_num_roots\": {fec_roots},\n  \"fec_offset\": {fec_off},\n  \"fec_size\": {fec_size},\n  \"hash_algorithm\": \"{}\",\n  \"salt\": \"{}\",\n  \"root_digest\": \"{}\",\n  \"flags\": {d_flags}\n}}\n",
                                json_escape(&part_raw),
                                json_escape(&hash_alg),
                                hex_bytes(salt),
                                hex_bytes(root),
                            );
                            push_blob(
                                &format!("descriptors/hashtree_{idx}_{part}.json"),
                                BlobBacking::Owned(json.into_bytes()),
                            )?;
                        }
                    }
                }
                2 => {
                    // Hash descriptor
                    if body.len() >= 116 {
                        let image_size = read_be_u64(body, 0);
                        let hash_alg = cstr_from_fixed(&body[8..40]);
                        let part_len = read_be_u32(body, 40) as usize;
                        let salt_len = read_be_u32(body, 44) as usize;
                        let digest_len = read_be_u32(body, 48) as usize;
                        let d_flags = read_be_u32(body, 52);
                        let tail = 116usize
                            .checked_add(part_len)
                            .and_then(|v| v.checked_add(salt_len))
                            .and_then(|v| v.checked_add(digest_len))
                            .ok_or_else(|| ZiprError::CorruptHeader("AVB hash overflow".into()))?;
                        if tail <= body.len() {
                            let part_raw = String::from_utf8_lossy(&body[116..116 + part_len]);
                            let part = sanitize_segment(&part_raw, "part");
                            let salt = &body[116 + part_len..116 + part_len + salt_len];
                            let digest = &body[116 + part_len + salt_len..tail];
                            let json = format!(
                                "{{\n  \"type\": \"hash\",\n  \"partition\": \"{}\",\n  \"image_size\": {image_size},\n  \"hash_algorithm\": \"{}\",\n  \"salt\": \"{}\",\n  \"digest\": \"{}\",\n  \"flags\": {d_flags}\n}}\n",
                                json_escape(&part_raw),
                                json_escape(&hash_alg),
                                hex_bytes(salt),
                                hex_bytes(digest),
                            );
                            push_blob(
                                &format!("descriptors/hash_{idx}_{part}.json"),
                                BlobBacking::Owned(json.into_bytes()),
                            )?;
                        }
                    }
                }
                3 => {
                    // Kernel cmdline descriptor
                    if body.len() >= 8 {
                        let cmd_len = read_be_u32(body, 4) as usize;
                        if cmd_len <= body.len() - 8 {
                            push_blob(
                                &format!("descriptors/kernel_cmdline_{idx}.txt"),
                                BlobBacking::Slice {
                                    offset: body_start + 8,
                                    len: cmd_len,
                                },
                            )?;
                        }
                    }
                }
                4 => {
                    // Chain partition descriptor
                    if body.len() >= 76 {
                        let rb_loc = read_be_u32(body, 0);
                        let part_len = read_be_u32(body, 4) as usize;
                        let key_len = read_be_u32(body, 8) as usize;
                        let d_flags = read_be_u32(body, 12);
                        let tail = 76usize
                            .checked_add(part_len)
                            .and_then(|v| v.checked_add(key_len))
                            .ok_or_else(|| ZiprError::CorruptHeader("AVB chain overflow".into()))?;
                        if tail <= body.len() {
                            let part_raw = String::from_utf8_lossy(&body[76..76 + part_len]);
                            let part = sanitize_segment(&part_raw, "part");
                            push_blob(
                                &format!("descriptors/chain_{idx}_{part}.bin"),
                                BlobBacking::Slice {
                                    offset: body_start + 76 + part_len,
                                    len: key_len,
                                },
                            )?;
                            let json = format!(
                                "{{\n  \"type\": \"chain_partition\",\n  \"partition\": \"{}\",\n  \"rollback_index_location\": {rb_loc},\n  \"public_key_length\": {key_len},\n  \"flags\": {d_flags}\n}}\n",
                                json_escape(&part_raw),
                            );
                            push_blob(
                                &format!("descriptors/chain_{idx}_{part}.json"),
                                BlobBacking::Owned(json.into_bytes()),
                            )?;
                        }
                    }
                }
                _ => {}
            }

            pos = desc_end;
            idx += 1;
        }
    }

    Ok((entries, blobs))
}

fn blob_container_extract(
    src: &[u8],
    entries: &[VfsEntry],
    blobs: &[BlobBacking],
    options: &ExtractOptions,
    progress: Option<&flume::Sender<ProgressUpdate>>,
) -> Result<ExtractSummary> {
    let start = Instant::now();
    let (file_targets, dirs_created) = prepare_extract_targets(entries, options)?;
    let total_files = file_targets.len() as u64;
    let total_bytes: u64 = file_targets
        .iter()
        .fold(0u64, |acc, (e, _)| acc.saturating_add(e.size));
    let mut completed_files = 0u64;
    let mut processed_bytes = 0u64;
    let mut skipped = 0u64;
    let mut files_extracted = 0u64;
    let bomb_guard = BombGuard::new(options.bomb_limits);
    let image_len = src.len() as u64;
    let mut archive_written = 0u64;

    for (entry, target_ref) in &file_targets {
        if options.cancel_flag.load(Ordering::Relaxed) {
            return Err(ZiprError::Cancelled);
        }
        let data = blobs[entry.id as usize].as_slice(src);
        #[cfg_attr(not(unix), allow(unused_variables))]
        let Some(opened) = open_target_for_policy_checked(target_ref, options.conflict, None)?
        else {
            skipped += 1;
            continue;
        };
        let created_new = opened.created_new;
        let opened_path = opened.path;
        let mut writer =
            DropCacheBufWriter::new(BufWriter::with_capacity(256 * 1024, opened.file));

        let res = (|| -> Result<u64> {
            bomb_guard.record_file()?;
            let data_len = data.len() as u64;
            bomb_guard.record_bytes(data_len)?;
            archive_written = archive_written.saturating_add(data_len);
            bomb_guard.check_ratio(&entry.path, data_len, entry.packed_size)?;
            bomb_guard.check_ratio(&entry.path, archive_written, image_len)?;
            writer.write_all(data)?;
            Ok(data_len)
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

pub struct AvbContainer {
    source: ArchiveSource,
    entries: Vec<VfsEntry>,
    blobs: Vec<BlobBacking>,
}

impl AvbContainer {
    pub fn open(source: ArchiveSource) -> Result<Self> {
        let (entries, blobs) = parse_avb(source.as_bytes())?;
        Ok(Self {
            source,
            entries,
            blobs,
        })
    }
}

impl ArchiveContainer for AvbContainer {
    fn format(&self) -> FormatId {
        FormatId::Avb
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
        let blob = self
            .blobs
            .get(idx)
            .ok_or_else(|| ZiprError::EntryNotFound(entry_id.to_string()))?;
        let slice = blob.as_slice(self.source.as_bytes());
        let cap = max_bytes.map_or(slice.len(), |m| slice.len().min(m));
        if cap > MAX_IN_MEMORY_BYTES {
            return Err(ZiprError::Codec {
                codec: "AVB".into(),
                message: "entry exceeds 256 MiB in-memory limit".into(),
            });
        }
        Ok(slice[..cap].to_vec())
    }

    fn write_entry_to(
        &self,
        entry_id: u64,
        _password: Option<&str>,
        limits: &BombLimits,
        cancel_flag: Option<&AtomicBool>,
        out: &mut dyn Write,
    ) -> Result<u64> {
        if cancel_flag.is_some_and(|f| f.load(Ordering::Relaxed)) {
            return Err(ZiprError::Cancelled);
        }
        let idx = usize::try_from(entry_id)
            .map_err(|_| ZiprError::EntryNotFound(entry_id.to_string()))?;
        let entry = self
            .entries
            .get(idx)
            .ok_or_else(|| ZiprError::EntryNotFound(entry_id.to_string()))?;
        let slice = self.blobs[idx].as_slice(self.source.as_bytes());
        let guard = BombGuard::new(*limits);
        guard.record_file()?;
        guard.record_bytes(slice.len() as u64)?;
        guard.check_ratio(&entry.path, slice.len() as u64, entry.packed_size)?;
        out.write_all(slice)?;
        Ok(slice.len() as u64)
    }

    fn verify_all(&self, _password: Option<&str>) -> Result<(u64, u64)> {
        let mut total = 0u64;
        for b in &self.blobs {
            let s = b.as_slice(self.source.as_bytes());
            total = total.saturating_add(s.len() as u64);
        }
        Ok((self.blobs.len() as u64, total))
    }

    fn extract_to(
        &self,
        options: &ExtractOptions,
        progress: Option<&flume::Sender<ProgressUpdate>>,
    ) -> Result<ExtractSummary> {
        blob_container_extract(
            self.source.as_bytes(),
            &self.entries,
            &self.blobs,
            options,
            progress,
        )
    }
}

// ============================================================================
// UEFI Firmware Volume (`_FVH`)
// ============================================================================

const EFI_FVB2_ERASE_POLARITY: u32 = 0x0800;
const FFS_ATTRIB_LARGE_FILE: u8 = 0x01;
const FFS_FILETYPE_RAW: u8 = 0x01;
const FFS_FILETYPE_FFS_PAD: u8 = 0xF0;
const UEFI_MAX_SECTION_DEPTH: usize = 8;
const UEFI_MAX_DECOMP_BYTES: u64 = 64 * 1024 * 1024;
const UEFI_MAX_ENTRIES: usize = 50_000;

/// Standard EDK2 LZMA GUID-defined section GUID: `EE4E5898-3914-4259-9D6E-DC7BD79403CF`.
const EFI_LZMA_GUID: [u8; 16] = [
    0x98, 0x58, 0x4E, 0xEE, 0x14, 0x39, 0x59, 0x42, 0x9D, 0x6E, 0xDC, 0x7B, 0xD7, 0x94, 0x03, 0xCF,
];

fn format_efi_guid(g: &[u8]) -> String {
    let d1 = u32::from_le_bytes(g[0..4].try_into().expect("4"));
    let d2 = u16::from_le_bytes(g[4..6].try_into().expect("2"));
    let d3 = u16::from_le_bytes(g[6..8].try_into().expect("2"));
    format!(
        "{d1:08x}-{d2:04x}-{d3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]
    )
}

fn decode_utf16le_z(buf: &[u8]) -> String {
    let units: Vec<u16> = buf
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&u| u != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

struct ParsedUefiSection {
    ext: &'static str,
    codec: CodecId,
    data: BlobBacking,
}

fn decompress_uefi_lzma(compressed: &[u8], remaining_budget: &mut u64) -> Result<Vec<u8>> {
    if compressed.len() < 13 {
        return Err(ZiprError::CorruptHeader(
            "UEFI LZMA section truncated".into(),
        ));
    }
    if *remaining_budget == 0 {
        return Err(ZiprError::CorruptHeader(
            "UEFI LZMA sections exceed 64 MiB cumulative safety cap".into(),
        ));
    }
    let mut reader = LzmaReader::new_mem_limit(compressed, 128 * 1024 * 1024, None)
        .map_err(|e| ZiprError::Codec {
            codec: "UEFI-LZMA".into(),
            message: e.to_string(),
        })?;
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = reader.read(&mut buf).map_err(|e| ZiprError::Codec {
            codec: "UEFI-LZMA".into(),
            message: e.to_string(),
        })?;
        if n == 0 {
            break;
        }
        let n_u64 = n as u64;
        if n_u64 > *remaining_budget {
            return Err(ZiprError::CorruptHeader(
                "UEFI LZMA sections exceed 64 MiB cumulative safety cap".into(),
            ));
        }
        *remaining_budget -= n_u64;
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

fn parse_uefi_sections(
    slice: &[u8],
    base_offset: Option<usize>,
    depth: usize,
    remaining_budget: &mut u64,
    ui_name: &mut Option<String>,
    out: &mut Vec<ParsedUefiSection>,
) -> Result<()> {
    if depth > UEFI_MAX_SECTION_DEPTH {
        return Err(ZiprError::CorruptHeader(
            "UEFI section nesting exceeded max depth 8".into(),
        ));
    }
    let mut pos = 0usize;
    while pos + 4 <= slice.len() {
        pos = (pos + 3) & !3;
        if pos + 4 > slice.len() {
            break;
        }
        let sec_size_24 = u32::from_le_bytes([slice[pos], slice[pos + 1], slice[pos + 2], 0]) as usize;
        let sec_type = slice[pos + 3];
        let (sec_size, hdr_len) = if sec_size_24 == 0x00FF_FFFF {
            if pos + 8 > slice.len() {
                return Err(ZiprError::CorruptHeader(
                    "UEFI extended section header truncated".into(),
                ));
            }
            let sz = u32::from_le_bytes(slice[pos + 4..pos + 8].try_into().expect("4")) as usize;
            (sz, 8usize)
        } else {
            (sec_size_24, 4usize)
        };
        if sec_size < hdr_len {
            return Err(ZiprError::CorruptHeader(
                "UEFI section size smaller than header".into(),
            ));
        }
        let sec_end = pos
            .checked_add(sec_size)
            .ok_or_else(|| ZiprError::CorruptHeader("UEFI section end overflow".into()))?;
        if sec_end > slice.len() {
            return Err(ZiprError::CorruptHeader(
                "UEFI section extends beyond file".into(),
            ));
        }
        let payload = &slice[pos + hdr_len..sec_end];
        let make_blob = |sub_off: usize, sub_len: usize| -> BlobBacking {
            if let Some(base) = base_offset {
                BlobBacking::Slice {
                    offset: base + pos + hdr_len + sub_off,
                    len: sub_len,
                }
            } else {
                BlobBacking::Owned(payload[sub_off..sub_off + sub_len].to_vec())
            }
        };

        match sec_type {
            0x15 => {
                // UserInterface UTF-16LE string
                let name = decode_utf16le_z(payload);
                if !name.is_empty() {
                    *ui_name = Some(name);
                }
            }
            0x14 => {
                // Version section (2-byte build number + UTF-16LE version string)
                let text = if payload.len() >= 2 {
                    let build = u16::from_le_bytes([payload[0], payload[1]]);
                    let s = decode_utf16le_z(&payload[2..]);
                    format!("build={build} {s}\n")
                } else {
                    String::new()
                };
                out.push(ParsedUefiSection {
                    ext: "ver.txt",
                    codec: CodecId::Store,
                    data: BlobBacking::Owned(text.into_bytes()),
                });
            }
            0x10 => out.push(ParsedUefiSection {
                ext: "efi",
                codec: CodecId::Store,
                data: make_blob(0, payload.len()),
            }),
            0x12 => out.push(ParsedUefiSection {
                ext: "te",
                codec: CodecId::Store,
                data: make_blob(0, payload.len()),
            }),
            0x17 => out.push(ParsedUefiSection {
                ext: "depex",
                codec: CodecId::Store,
                data: make_blob(0, payload.len()),
            }),
            0x19 => out.push(ParsedUefiSection {
                ext: "bin",
                codec: CodecId::Store,
                data: make_blob(0, payload.len()),
            }),
            0x01 => {
                // Compression section: u32 uncompressed_len + u8 comp_type
                if payload.len() >= 5 {
                    let comp_type = payload[4];
                    let comp_data = &payload[5..];
                    if comp_type == 0 {
                        parse_uefi_sections(
                            comp_data,
                            base_offset.map(|b| b + pos + hdr_len + 5),
                            depth + 1,
                            remaining_budget,
                            ui_name,
                            out,
                        )?;
                    } else if comp_type == 2 {
                        let dec = decompress_uefi_lzma(comp_data, remaining_budget)?;
                        parse_uefi_sections(&dec, None, depth + 1, remaining_budget, ui_name, out)?;
                    } else {
                        out.push(ParsedUefiSection {
                            ext: "comp.bin",
                            codec: CodecId::Unknown,
                            data: make_blob(5, comp_data.len()),
                        });
                    }
                }
            }
            0x02 => {
                // GUID-defined section
                if payload.len() >= 20 {
                    let guid = &payload[0..16];
                    let data_off = u16::from_le_bytes([payload[16], payload[17]]) as usize;
                    let rel_off = data_off.saturating_sub(hdr_len);
                    if rel_off <= payload.len() {
                        let inner = &payload[rel_off..];
                        if guid == EFI_LZMA_GUID {
                            let dec = decompress_uefi_lzma(inner, remaining_budget)?;
                            parse_uefi_sections(
                                &dec,
                                None,
                                depth + 1,
                                remaining_budget,
                                ui_name,
                                out,
                            )?;
                        } else {
                            out.push(ParsedUefiSection {
                                ext: "guid.bin",
                                codec: CodecId::Store,
                                data: make_blob(rel_off, inner.len()),
                            });
                        }
                    }
                }
            }
            _ => {
                if !payload.is_empty() {
                    out.push(ParsedUefiSection {
                        ext: "bin",
                        codec: CodecId::Store,
                        data: make_blob(0, payload.len()),
                    });
                }
            }
        }
        pos = sec_end;
    }
    Ok(())
}

fn unique_uefi_folder(used_folders: &mut HashSet<String>, base_folder: &str) -> String {
    if used_folders.insert(base_folder.to_string()) {
        return base_folder.to_string();
    }
    let mut dup = 1usize;
    loop {
        let candidate = format!("{base_folder}_{dup}");
        if used_folders.insert(candidate.clone()) {
            return candidate;
        }
        dup += 1;
    }
}

fn parse_uefi_fv(bytes: &[u8]) -> Result<(Vec<VfsEntry>, Vec<BlobBacking>)> {
    if bytes.len() < 48 || &bytes[40..44] != b"_FVH" {
        return Err(ZiprError::CorruptHeader(
            "UEFI Firmware Volume missing _FVH signature at offset 40".into(),
        ));
    }
    let fv_length = usize::try_from(u64::from_le_bytes(bytes[32..40].try_into().expect("8")))
        .map_err(|_| ZiprError::CorruptHeader("UEFI fv_length overflow".into()))?;
    if fv_length < 56 || fv_length > bytes.len() {
        return Err(ZiprError::CorruptHeader(format!(
            "invalid UEFI fv_length {fv_length} (image len {})",
            bytes.len()
        )));
    }
    let attributes = u32::from_le_bytes(bytes[44..48].try_into().expect("4"));
    let header_length = u16::from_le_bytes([bytes[48], bytes[49]]) as usize;
    if header_length < 48 || header_length % 2 != 0 || header_length > fv_length {
        return Err(ZiprError::CorruptHeader(format!(
            "invalid UEFI header_length {header_length}"
        )));
    }
    let mut sum16 = 0u16;
    for chunk in bytes[0..header_length].chunks_exact(2) {
        sum16 = sum16.wrapping_add(u16::from_le_bytes([chunk[0], chunk[1]]));
    }
    if sum16 != 0 {
        return Err(ZiprError::CorruptHeader(format!(
            "UEFI FV header checksum mismatch (sum=0x{sum16:04x}, expected 0)"
        )));
    }

    let ext_hdr_off = u16::from_le_bytes([bytes[52], bytes[53]]) as usize;
    let mut pos = header_length;
    if ext_hdr_off != 0 {
        if ext_hdr_off + 20 > fv_length {
            return Err(ZiprError::CorruptHeader(
                "UEFI FV extended header out of bounds".into(),
            ));
        }
        let ext_size = u32::from_le_bytes(
            bytes[ext_hdr_off + 16..ext_hdr_off + 20]
                .try_into()
                .expect("4"),
        ) as usize;
        let ext_end = ext_hdr_off
            .checked_add(ext_size)
            .ok_or_else(|| ZiprError::CorruptHeader("UEFI ext header overflow".into()))?;
        if ext_end > fv_length {
            return Err(ZiprError::CorruptHeader(
                "UEFI FV extended header exceeds fv_length".into(),
            ));
        }
        pos = ext_end;
    }

    let erase_byte = if (attributes & EFI_FVB2_ERASE_POLARITY) != 0 {
        0xFFu8
    } else {
        0x00u8
    };

    let mut entries = Vec::new();
    let mut blobs = Vec::new();
    let mut used_folders = HashSet::new();
    let mut decomp_budget = UEFI_MAX_DECOMP_BYTES;

    while pos + 24 <= fv_length {
        pos = (pos + 7) & !7;
        if pos + 24 > fv_length {
            break;
        }
        let hdr = &bytes[pos..pos + 24];
        if hdr.iter().all(|&b| b == erase_byte) {
            break;
        }
        let mut hsum = 0u8;
        for (i, &b) in hdr.iter().enumerate() {
            if i != 17 && i != 23 {
                hsum = hsum.wrapping_add(b);
            }
        }
        if hsum != 0 {
            return Err(ZiprError::CorruptHeader(format!(
                "UEFI FFS header checksum mismatch at offset {pos}"
            )));
        }

        let guid_str = format_efi_guid(&hdr[0..16]);
        let file_type = hdr[18];
        let ffs_attribs = hdr[19];
        let (file_size, data_off) = if (ffs_attribs & FFS_ATTRIB_LARGE_FILE) != 0 {
            if pos + 32 > fv_length {
                return Err(ZiprError::CorruptHeader(
                    "UEFI large FFS file header truncated".into(),
                ));
            }
            let sz = usize::try_from(u64::from_le_bytes(
                bytes[pos + 24..pos + 32].try_into().expect("8"),
            ))
            .map_err(|_| ZiprError::CorruptHeader("UEFI large FFS size overflow".into()))?;
            (sz, 32usize)
        } else {
            let sz = u32::from_le_bytes([hdr[20], hdr[21], hdr[22], 0]) as usize;
            (sz, 24usize)
        };
        if file_size < data_off {
            return Err(ZiprError::CorruptHeader(
                "UEFI FFS file size smaller than header".into(),
            ));
        }
        let file_end = pos
            .checked_add(file_size)
            .ok_or_else(|| ZiprError::CorruptHeader("UEFI FFS end overflow".into()))?;
        if file_end > fv_length {
            return Err(ZiprError::CorruptHeader(
                "UEFI FFS file extends beyond FV".into(),
            ));
        }

        if file_type != FFS_FILETYPE_FFS_PAD {
            let body_start = pos + data_off;
            let body = &bytes[body_start..file_end];
            if file_type == FFS_FILETYPE_RAW {
                if entries.len() >= UEFI_MAX_ENTRIES {
                    return Err(ZiprError::CorruptHeader(
                        "UEFI entry count exceeded safety limit".into(),
                    ));
                }
                let base_folder = sanitize_segment(&guid_str, "raw");
                let folder = unique_uefi_folder(&mut used_folders, &base_folder);
                let path = format!("{folder}/raw.bin");
                validate_rel_path(&path)?;
                let id = entries.len() as u64;
                let mut e = VfsEntry::from_raw_path(id, &path, false);
                e.size = body.len() as u64;
                e.packed_size = (body.len() as u64).max(1);
                e.codec = CodecId::Store;
                entries.push(e);
                blobs.push(BlobBacking::Slice {
                    offset: body_start,
                    len: body.len(),
                });
            } else {
                let mut ui_name = None;
                let mut sections = Vec::new();
                parse_uefi_sections(
                    body,
                    Some(body_start),
                    0,
                    &mut decomp_budget,
                    &mut ui_name,
                    &mut sections,
                )?;
                let base_folder = ui_name
                    .as_deref()
                    .map(|n| sanitize_segment(n, &guid_str))
                    .unwrap_or_else(|| sanitize_segment(&guid_str, "ffs"));
                let folder = unique_uefi_folder(&mut used_folders, &base_folder);
                for (si, sec) in sections.into_iter().enumerate() {
                    if entries.len() >= UEFI_MAX_ENTRIES {
                        return Err(ZiprError::CorruptHeader(
                            "UEFI entry count exceeded safety limit".into(),
                        ));
                    }
                    let path = format!("{folder}/{si}.{}", sec.ext);
                    validate_rel_path(&path)?;
                    let id = entries.len() as u64;
                    let len = sec.data.len() as u64;
                    let mut e = VfsEntry::from_raw_path(id, &path, false);
                    e.size = len;
                    e.packed_size = len.max(1);
                    e.codec = sec.codec;
                    entries.push(e);
                    blobs.push(sec.data);
                }
            }
        }

        pos = file_end;
    }

    Ok((entries, blobs))
}

pub struct UefiContainer {
    source: ArchiveSource,
    entries: Vec<VfsEntry>,
    blobs: Vec<BlobBacking>,
}

impl UefiContainer {
    pub fn open(source: ArchiveSource) -> Result<Self> {
        let (entries, blobs) = parse_uefi_fv(source.as_bytes())?;
        Ok(Self {
            source,
            entries,
            blobs,
        })
    }
}

impl ArchiveContainer for UefiContainer {
    fn format(&self) -> FormatId {
        FormatId::Uefi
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
        let blob = self
            .blobs
            .get(idx)
            .ok_or_else(|| ZiprError::EntryNotFound(entry_id.to_string()))?;
        let slice = blob.as_slice(self.source.as_bytes());
        let cap = max_bytes.map_or(slice.len(), |m| slice.len().min(m));
        if cap > MAX_IN_MEMORY_BYTES {
            return Err(ZiprError::Codec {
                codec: "UEFI".into(),
                message: "entry exceeds 256 MiB in-memory limit".into(),
            });
        }
        Ok(slice[..cap].to_vec())
    }

    fn write_entry_to(
        &self,
        entry_id: u64,
        _password: Option<&str>,
        limits: &BombLimits,
        cancel_flag: Option<&AtomicBool>,
        out: &mut dyn Write,
    ) -> Result<u64> {
        if cancel_flag.is_some_and(|f| f.load(Ordering::Relaxed)) {
            return Err(ZiprError::Cancelled);
        }
        let idx = usize::try_from(entry_id)
            .map_err(|_| ZiprError::EntryNotFound(entry_id.to_string()))?;
        let entry = self
            .entries
            .get(idx)
            .ok_or_else(|| ZiprError::EntryNotFound(entry_id.to_string()))?;
        let slice = self.blobs[idx].as_slice(self.source.as_bytes());
        let guard = BombGuard::new(*limits);
        guard.record_file()?;
        guard.record_bytes(slice.len() as u64)?;
        guard.check_ratio(&entry.path, slice.len() as u64, entry.packed_size)?;
        out.write_all(slice)?;
        Ok(slice.len() as u64)
    }

    fn verify_all(&self, _password: Option<&str>) -> Result<(u64, u64)> {
        let mut total = 0u64;
        for b in &self.blobs {
            let s = b.as_slice(self.source.as_bytes());
            total = total.saturating_add(s.len() as u64);
        }
        Ok((self.blobs.len() as u64, total))
    }

    fn extract_to(
        &self,
        options: &ExtractOptions,
        progress: Option<&flume::Sender<ProgressUpdate>>,
    ) -> Result<ExtractSummary> {
        blob_container_extract(
            self.source.as_bytes(),
            &self.entries,
            &self.blobs,
            options,
            progress,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_sample_lp() -> Vec<u8> {
        let mut img = vec![0u8; 32 * 1024];
        // Geometry at 4096
        let mut geom = [0u8; 52];
        geom[0..4].copy_from_slice(&LP_GEOMETRY_MAGIC.to_le_bytes());
        geom[4..8].copy_from_slice(&LP_GEOMETRY_STRUCT_SIZE.to_le_bytes());
        geom[40..44].copy_from_slice(&65536u32.to_le_bytes());
        geom[44..48].copy_from_slice(&2u32.to_le_bytes());
        geom[48..52].copy_from_slice(&4096u32.to_le_bytes());
        let g_hash = sha256_hash(&geom);
        geom[8..40].copy_from_slice(&g_hash);
        img[4096..4096 + 52].copy_from_slice(&geom);

        // Tables: 1 partition (52B), 2 extents (48B)
        let mut tables = vec![0u8; 52 + 48];
        tables[0..6].copy_from_slice(b"system");
        tables[40..44].copy_from_slice(&0u32.to_le_bytes()); // first_extent
        tables[44..48].copy_from_slice(&2u32.to_le_bytes()); // num_extents
        // Extent 0: LINEAR 2 sectors from sector 40 (offset 20480)
        tables[52..60].copy_from_slice(&2u64.to_le_bytes());
        tables[60..64].copy_from_slice(&LP_TARGET_LINEAR.to_le_bytes());
        tables[64..72].copy_from_slice(&40u64.to_le_bytes());
        // Extent 1: ZERO 1 sector
        tables[76..84].copy_from_slice(&1u64.to_le_bytes());
        tables[84..88].copy_from_slice(&LP_TARGET_ZERO.to_le_bytes());
        img[20480..20480 + 1024].fill(0xAB);

        let mut hdr = [0u8; 128];
        hdr[0..4].copy_from_slice(&LP_HEADER_MAGIC.to_le_bytes());
        hdr[4..6].copy_from_slice(&LP_MAJOR_VERSION.to_le_bytes());
        hdr[8..12].copy_from_slice(&128u32.to_le_bytes());
        hdr[44..48].copy_from_slice(&(tables.len() as u32).to_le_bytes());
        hdr[48..80].copy_from_slice(&sha256_hash(&tables));
        // partitions desc
        hdr[80..84].copy_from_slice(&0u32.to_le_bytes());
        hdr[84..88].copy_from_slice(&1u32.to_le_bytes());
        hdr[88..92].copy_from_slice(&52u32.to_le_bytes());
        // extents desc
        hdr[92..96].copy_from_slice(&52u32.to_le_bytes());
        hdr[96..100].copy_from_slice(&2u32.to_le_bytes());
        hdr[100..104].copy_from_slice(&24u32.to_le_bytes());
        let h_hash = sha256_hash(&hdr);
        hdr[12..44].copy_from_slice(&h_hash);

        img[12288..12288 + 128].copy_from_slice(&hdr);
        img[12288 + 128..12288 + 128 + tables.len()].copy_from_slice(&tables);
        img
    }

    #[test]
    fn lp_roundtrip_extract_verify_and_huge_rejection() {
        let img = build_sample_lp();
        let c = LpContainer::open(ArchiveSource::from_bytes("super.img", img)).unwrap();
        assert_eq!(c.format(), FormatId::Lp);
        assert_eq!(c.entries().len(), 1);
        assert_eq!(c.entries()[0].path, "system.img");
        assert_eq!(c.entries()[0].size, 1536);
        assert_eq!(c.entries()[0].packed_size, 1024);

        let mut expected = vec![0xABu8; 1024];
        expected.extend_from_slice(&[0u8; 512]);
        assert_eq!(c.read_entry_bytes(0, None, None).unwrap(), expected);
        assert_eq!(c.read_entry_bytes(0, None, Some(1200)).unwrap(), expected[..1200]);
        assert!(c.read_entry_bytes(0, None, Some(0)).unwrap().is_empty());
        assert_eq!(c.verify_all(None).unwrap(), (1, 1536));

        let mut streamed = Vec::new();
        assert_eq!(
            c.write_entry_to(0, None, &BombLimits::default(), None, &mut streamed).unwrap(),
            1536
        );
        assert_eq!(streamed, expected);

        let tmp = tempfile::tempdir().unwrap();
        let sum = c.extract_to(&ExtractOptions::new(tmp.path()), None).unwrap();
        assert_eq!(sum.files_extracted, 1);
        assert_eq!(fs::read(tmp.path().join("system.img")).unwrap(), expected);

        // Corrupt checksum rejected
        let mut bad = build_sample_lp();
        bad[12288 + 12] ^= 0xFF;
        assert!(matches!(
            LpContainer::open(ArchiveSource::from_bytes("bad.img", bad)),
            Err(ZiprError::CorruptHeader(_))
        ));

        // Huge virtual size (> 64 GiB) rejected
        let mut huge = vec![0u8; 32 * 1024];
        let mut tables = vec![0u8; 52 + 24];
        tables[0..4].copy_from_slice(b"huge");
        tables[44..48].copy_from_slice(&1u32.to_le_bytes());
        let huge_sectors = (LP_MAX_VIRTUAL_SIZE / LP_SECTOR_SIZE) + 1;
        tables[52..60].copy_from_slice(&huge_sectors.to_le_bytes());
        tables[60..64].copy_from_slice(&LP_TARGET_ZERO.to_le_bytes());
        let mut hdr = [0u8; 128];
        hdr[0..4].copy_from_slice(&LP_HEADER_MAGIC.to_le_bytes());
        hdr[4..6].copy_from_slice(&LP_MAJOR_VERSION.to_le_bytes());
        hdr[8..12].copy_from_slice(&128u32.to_le_bytes());
        hdr[44..48].copy_from_slice(&(tables.len() as u32).to_le_bytes());
        hdr[48..80].copy_from_slice(&sha256_hash(&tables));
        hdr[80..84].copy_from_slice(&0u32.to_le_bytes());
        hdr[84..88].copy_from_slice(&1u32.to_le_bytes());
        hdr[88..92].copy_from_slice(&52u32.to_le_bytes());
        hdr[92..96].copy_from_slice(&52u32.to_le_bytes());
        hdr[96..100].copy_from_slice(&1u32.to_le_bytes());
        hdr[100..104].copy_from_slice(&24u32.to_le_bytes());
        let h_hash = sha256_hash(&hdr);
        hdr[12..44].copy_from_slice(&h_hash);
        huge[8192..8192 + 128].copy_from_slice(&hdr);
        huge[8192 + 128..8192 + 128 + tables.len()].copy_from_slice(&tables);
        assert!(matches!(
            LpContainer::open(ArchiveSource::from_bytes("huge.img", huge)),
            Err(ZiprError::CorruptHeader(_))
        ));
    }

    #[test]
    fn lp_zero_extent_triggers_bomb_guard() {
        let zero_size = 40 * 1024 * 1024u64;
        let zero_sectors = zero_size / LP_SECTOR_SIZE;
        let mut img = vec![0u8; 32 * 1024];
        let mut tables = vec![0u8; 52 + 24];
        tables[0..5].copy_from_slice(b"zeros");
        tables[44..48].copy_from_slice(&1u32.to_le_bytes());
        tables[52..60].copy_from_slice(&zero_sectors.to_le_bytes());
        tables[60..64].copy_from_slice(&LP_TARGET_ZERO.to_le_bytes());

        let mut hdr = [0u8; 128];
        hdr[0..4].copy_from_slice(&LP_HEADER_MAGIC.to_le_bytes());
        hdr[4..6].copy_from_slice(&LP_MAJOR_VERSION.to_le_bytes());
        hdr[8..12].copy_from_slice(&128u32.to_le_bytes());
        hdr[44..48].copy_from_slice(&(tables.len() as u32).to_le_bytes());
        hdr[48..80].copy_from_slice(&sha256_hash(&tables));
        hdr[80..84].copy_from_slice(&0u32.to_le_bytes());
        hdr[84..88].copy_from_slice(&1u32.to_le_bytes());
        hdr[88..92].copy_from_slice(&52u32.to_le_bytes());
        hdr[92..96].copy_from_slice(&52u32.to_le_bytes());
        hdr[96..100].copy_from_slice(&1u32.to_le_bytes());
        hdr[100..104].copy_from_slice(&24u32.to_le_bytes());
        let h_hash = sha256_hash(&hdr);
        hdr[12..44].copy_from_slice(&h_hash);

        img[8192..8192 + 128].copy_from_slice(&hdr);
        img[8192 + 128..8192 + 128 + tables.len()].copy_from_slice(&tables);

        let c = LpContainer::open(ArchiveSource::from_bytes("zeros.img", img)).unwrap();
        assert_eq!(c.entries()[0].size, zero_size);
        assert_eq!(c.entries()[0].packed_size, 0);
        assert!(matches!(
            c.verify_all(None),
            Err(ZiprError::CorruptHeader(ref m)) if m.contains("decompression bomb")
        ));
        assert!(matches!(
            c.read_entry_bytes(0, None, None),
            Err(ZiprError::CorruptHeader(ref m)) if m.contains("decompression bomb")
        ));
        // Preview reads stop early once `cap` bytes are captured instead of scanning all 40 MiB.
        assert_eq!(c.read_entry_bytes(0, None, Some(64)).unwrap(), vec![0u8; 64]);
        assert!(c.read_entry_bytes(0, None, Some(0)).unwrap().is_empty());
        assert!(matches!(
            c.write_entry_to(0, None, &BombLimits::default(), None, &mut io::sink()),
            Err(ZiprError::CorruptHeader(ref m)) if m.contains("decompression bomb")
        ));
        let tmp = tempfile::tempdir().unwrap();
        assert!(matches!(
            c.extract_to(&ExtractOptions::new(tmp.path()), None),
            Err(ZiprError::CorruptHeader(ref m)) if m.contains("decompression bomb")
        ));
        assert!(!tmp.path().join("zeros.img").exists());
    }

    fn push_avb_desc(out: &mut Vec<u8>, tag: u64, body: &[u8]) {
        out.extend_from_slice(&tag.to_be_bytes());
        out.extend_from_slice(&(body.len() as u64).to_be_bytes());
        out.extend_from_slice(body);
        while out.len() % 8 != 0 {
            out.push(0);
        }
    }

    #[test]
    fn avb_roundtrip_all_descriptors() {
        let mut aux = Vec::new();
        let pk = b"fake-rsa-pubkey-bytes";
        aux.extend_from_slice(pk);
        while aux.len() % 8 != 0 {
            aux.push(0);
        }
        let desc_off = aux.len() as u64;
        let mut descs = Vec::new();
        // Property
        let mut prop = Vec::new();
        prop.extend_from_slice(&6u64.to_be_bytes());
        prop.extend_from_slice(&5u64.to_be_bytes());
        prop.extend_from_slice(b"ro.ver\01.2.3\0");
        push_avb_desc(&mut descs, 0, &prop);
        // Hash descriptor
        let mut hash_d = vec![0u8; 116];
        hash_d[0..8].copy_from_slice(&4096u64.to_be_bytes());
        hash_d[8..14].copy_from_slice(b"sha256");
        hash_d[40..44].copy_from_slice(&4u32.to_be_bytes());
        hash_d[44..48].copy_from_slice(&2u32.to_be_bytes());
        hash_d[48..52].copy_from_slice(&2u32.to_be_bytes());
        hash_d.extend_from_slice(b"boot\x01\x02\xaa\xbb");
        push_avb_desc(&mut descs, 2, &hash_d);
        // Kernel cmdline
        let mut cmd = Vec::new();
        cmd.extend_from_slice(&0u32.to_be_bytes());
        cmd.extend_from_slice(&12u32.to_be_bytes());
        cmd.extend_from_slice(b"androidboot=");
        push_avb_desc(&mut descs, 3, &cmd);
        // Chain partition
        let mut chain = vec![0u8; 76];
        chain[0..4].copy_from_slice(&1u32.to_be_bytes());
        chain[4..8].copy_from_slice(&6u32.to_be_bytes());
        chain[8..12].copy_from_slice(&4u32.to_be_bytes());
        chain.extend_from_slice(b"vendorPK01");
        push_avb_desc(&mut descs, 4, &chain);
        aux.extend_from_slice(&descs);

        let mut img = vec![0u8; 256];
        img[0..4].copy_from_slice(b"AVB0");
        img[4..8].copy_from_slice(&1u32.to_be_bytes());
        img[8..12].copy_from_slice(&2u32.to_be_bytes());
        img[20..28].copy_from_slice(&(aux.len() as u64).to_be_bytes());
        img[64..72].copy_from_slice(&0u64.to_be_bytes());
        img[72..80].copy_from_slice(&(pk.len() as u64).to_be_bytes());
        img[96..104].copy_from_slice(&desc_off.to_be_bytes());
        img[104..112].copy_from_slice(&(descs.len() as u64).to_be_bytes());
        img[128..136].copy_from_slice(b"avbtool\0");
        img.extend_from_slice(&aux);

        let c = AvbContainer::open(ArchiveSource::from_bytes("vbmeta.img", img)).unwrap();
        assert_eq!(c.format(), FormatId::Avb);
        let prop_e = c.entries().iter().find(|e| e.path == "properties/ro.ver").unwrap();
        assert_eq!(c.read_entry_bytes(prop_e.id, None, None).unwrap(), b"1.2.3");
        let cmd_e = c.entries().iter().find(|e| e.path.ends_with(".txt")).unwrap();
        assert_eq!(c.read_entry_bytes(cmd_e.id, None, None).unwrap(), b"androidboot=");
        let chain_e = c.entries().iter().find(|e| e.path.ends_with("vendor.bin")).unwrap();
        assert_eq!(c.read_entry_bytes(chain_e.id, None, None).unwrap(), b"PK01");
        assert!(c.verify_all(None).unwrap().0 >= 6);

        let tmp = tempfile::tempdir().unwrap();
        let sum = c.extract_to(&ExtractOptions::new(tmp.path()), None).unwrap();
        assert_eq!(sum.files_extracted, c.entries().len() as u64);
        assert!(tmp.path().join("vbmeta_header.json").is_file());
    }

    fn make_section(sec_type: u8, payload: &[u8]) -> Vec<u8> {
        let total = 4 + payload.len();
        let mut s = Vec::with_capacity((total + 3) & !3);
        let sz_bytes = (total as u32).to_le_bytes();
        s.extend_from_slice(&sz_bytes[0..3]);
        s.push(sec_type);
        s.extend_from_slice(payload);
        while s.len() % 4 != 0 {
            s.push(0);
        }
        s
    }

    #[test]
    fn uefi_fv_roundtrip_and_checksum_rejection() {
        let mut ui_payload = Vec::new();
        for u in "TestDxe\0".encode_utf16() {
            ui_payload.extend_from_slice(&u.to_le_bytes());
        }
        let mut secs = Vec::new();
        secs.extend(make_section(0x15, &ui_payload));
        secs.extend(make_section(0x10, b"MZ-FAKE-EFI"));

        let ffs_len = 24 + secs.len();
        let mut ffs = vec![0u8; ffs_len];
        ffs[0..4].copy_from_slice(&0x12345678u32.to_le_bytes());
        ffs[18] = 0x07; // DXE driver
        let sz = (ffs_len as u32).to_le_bytes();
        ffs[20..23].copy_from_slice(&sz[0..3]);
        ffs[23] = 0xF8;
        ffs[24..].copy_from_slice(&secs);
        let mut hsum = 0u8;
        for (i, &b) in ffs[..24].iter().enumerate() {
            if i != 16 && i != 17 && i != 23 {
                hsum = hsum.wrapping_add(b);
            }
        }
        ffs[16] = hsum.wrapping_neg();

        let fv_hdr_len = 72usize;
        let fv_len = ((fv_hdr_len + ffs.len() + 7) & !7) + 32;
        let mut fv = vec![0xFFu8; fv_len];
        fv[0..32].fill(0);
        fv[32..40].copy_from_slice(&(fv_len as u64).to_le_bytes());
        fv[40..44].copy_from_slice(b"_FVH");
        fv[44..48].copy_from_slice(&EFI_FVB2_ERASE_POLARITY.to_le_bytes());
        fv[48..50].copy_from_slice(&(fv_hdr_len as u16).to_le_bytes());
        fv[50..fv_hdr_len].fill(0);
        let mut sum16 = 0u16;
        for c in fv[..fv_hdr_len].chunks_exact(2) {
            sum16 = sum16.wrapping_add(u16::from_le_bytes([c[0], c[1]]));
        }
        fv[50..52].copy_from_slice(&sum16.wrapping_neg().to_le_bytes());
        fv[fv_hdr_len..fv_hdr_len + ffs.len()].copy_from_slice(&ffs);

        let c = UefiContainer::open(ArchiveSource::from_bytes("bios.fd", fv.clone())).unwrap();
        assert_eq!(c.format(), FormatId::Uefi);
        assert_eq!(c.entries().len(), 1);
        assert_eq!(c.entries()[0].path, "TestDxe/0.efi");
        assert_eq!(c.read_entry_bytes(0, None, None).unwrap(), b"MZ-FAKE-EFI");
        assert_eq!(c.verify_all(None).unwrap(), (1, 11));

        let tmp = tempfile::tempdir().unwrap();
        assert_eq!(c.extract_to(&ExtractOptions::new(tmp.path()), None).unwrap().files_extracted, 1);
        assert_eq!(fs::read(tmp.path().join("TestDxe/0.efi")).unwrap(), b"MZ-FAKE-EFI");

        let mut bad = fv;
        bad[50] ^= 0xFF;
        assert!(matches!(
            UefiContainer::open(ArchiveSource::from_bytes("bad.fd", bad)),
            Err(ZiprError::CorruptHeader(_))
        ));
    }

    fn build_lp_header_image(tables: &[u8], part_count: u32, ext_count: u32, extra_data_len: usize) -> Vec<u8> {
        let mut img = vec![0u8; 12288 + 128 + tables.len() + extra_data_len];
        let mut hdr = [0u8; 128];
        hdr[0..4].copy_from_slice(&LP_HEADER_MAGIC.to_le_bytes());
        hdr[4..6].copy_from_slice(&LP_MAJOR_VERSION.to_le_bytes());
        hdr[8..12].copy_from_slice(&128u32.to_le_bytes());
        hdr[44..48].copy_from_slice(&(tables.len() as u32).to_le_bytes());
        hdr[48..80].copy_from_slice(&sha256_hash(tables));
        hdr[80..84].copy_from_slice(&0u32.to_le_bytes());
        hdr[84..88].copy_from_slice(&part_count.to_le_bytes());
        hdr[88..92].copy_from_slice(&52u32.to_le_bytes());
        hdr[92..96].copy_from_slice(&((part_count * 52).to_le_bytes()));
        hdr[96..100].copy_from_slice(&ext_count.to_le_bytes());
        hdr[100..104].copy_from_slice(&24u32.to_le_bytes());
        let h_hash = sha256_hash(&hdr);
        hdr[12..44].copy_from_slice(&h_hash);
        img[12288..12288 + 128].copy_from_slice(&hdr);
        img[12288 + 128..12288 + 128 + tables.len()].copy_from_slice(tables);
        img
    }

    #[test]
    fn lp_rejects_excessive_cumulative_extent_refs() {
        let part_count = 65u32;
        let ext_count = 1024u32;
        let mut tables = vec![0u8; (part_count as usize) * 52 + (ext_count as usize) * 24];
        for i in 0..part_count as usize {
            let off = i * 52;
            let name = format!("p{i}");
            tables[off..off + name.len()].copy_from_slice(name.as_bytes());
            tables[off + 40..off + 44].copy_from_slice(&0u32.to_le_bytes());
            tables[off + 44..off + 48].copy_from_slice(&ext_count.to_le_bytes());
        }
        // Leave all 1,024 extents as zero-length LP_TARGET_LINEAR entries.
        let img = build_lp_header_image(&tables, part_count, ext_count, 0);
        assert!(matches!(
            LpContainer::open(ArchiveSource::from_bytes("ext_oom.img", img)),
            Err(ZiprError::CorruptHeader(ref m)) if m.contains("extent references")
        ));
    }

    #[test]
    fn lp_cross_entry_ratio_bomb_rejected() {
        // Default BombLimits: 400 partitions sharing a 200 KiB linear extent in a ~233 KiB image
        // (~344x archive-wide ratio, even though each partition is 1.0x and < 32 MiB).
        let part_count = 400u32;
        let ext_len = 200 * 1024u64;
        let tables_len = (part_count as usize) * 52 + 24;
        let data_sector = (12288 + 128 + tables_len).div_ceil(LP_SECTOR_SIZE as usize) as u64;
        let data_byte_off = (data_sector * LP_SECTOR_SIZE) as usize;
        let extra = data_byte_off - (12288 + 128 + tables_len) + ext_len as usize;

        let mut tables = vec![0u8; tables_len];
        for i in 0..part_count as usize {
            let off = i * 52;
            let name = format!("p{i}");
            tables[off..off + name.len()].copy_from_slice(name.as_bytes());
            tables[off + 40..off + 44].copy_from_slice(&0u32.to_le_bytes());
            tables[off + 44..off + 48].copy_from_slice(&1u32.to_le_bytes());
        }
        let e_off = (part_count as usize) * 52;
        tables[e_off..e_off + 8].copy_from_slice(&(ext_len / LP_SECTOR_SIZE).to_le_bytes());
        tables[e_off + 8..e_off + 12].copy_from_slice(&LP_TARGET_LINEAR.to_le_bytes());
        tables[e_off + 12..e_off + 20].copy_from_slice(&data_sector.to_le_bytes());

        let img = build_lp_header_image(&tables, part_count, 1, extra);
        let c = LpContainer::open(ArchiveSource::from_bytes("shared.img", img)).unwrap();
        assert!(matches!(
            c.verify_all(None),
            Err(ZiprError::CorruptHeader(ref m)) if m.contains("decompression bomb")
        ));

        // Same check during extract_to with smaller limits (10 x 16 KiB = 160 KiB from ~29 KiB).
        let part_count = 10u32;
        let ext_len = 16 * 1024u64;
        let tables_len = (part_count as usize) * 52 + 24;
        let data_sector = (12288 + 128 + tables_len).div_ceil(LP_SECTOR_SIZE as usize) as u64;
        let data_byte_off = (data_sector * LP_SECTOR_SIZE) as usize;
        let extra = data_byte_off - (12288 + 128 + tables_len) + ext_len as usize;

        let mut tables = vec![0u8; tables_len];
        for i in 0..part_count as usize {
            let off = i * 52;
            let name = format!("p{i}");
            tables[off..off + name.len()].copy_from_slice(name.as_bytes());
            tables[off + 40..off + 44].copy_from_slice(&0u32.to_le_bytes());
            tables[off + 44..off + 48].copy_from_slice(&1u32.to_le_bytes());
        }
        let e_off = (part_count as usize) * 52;
        tables[e_off..e_off + 8].copy_from_slice(&(ext_len / LP_SECTOR_SIZE).to_le_bytes());
        tables[e_off + 8..e_off + 12].copy_from_slice(&LP_TARGET_LINEAR.to_le_bytes());
        tables[e_off + 12..e_off + 20].copy_from_slice(&data_sector.to_le_bytes());

        let img = build_lp_header_image(&tables, part_count, 1, extra);
        let c = LpContainer::open(ArchiveSource::from_bytes("shared_small.img", img)).unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let mut opts = ExtractOptions::new(tmp.path());
        opts.bomb_limits = BombLimits {
            max_compression_ratio: Some(4.0),
            ratio_check_min_bytes: 64 * 1024,
            ..BombLimits::default()
        };
        assert!(matches!(
            c.extract_to(&opts, None),
            Err(ZiprError::CorruptHeader(ref m)) if m.contains("decompression bomb")
        ));
    }

    #[test]
    fn avb_rejects_descriptor_following_overflow() {
        for following in [
            0xFFFF_FFFF_FFFF_FFE0u64,
            0xFFFF_FFFF_FFFF_FFF0u64,
            u64::MAX,
            20u64,
        ] {
            let mut descs = Vec::with_capacity(16);
            descs.extend_from_slice(&0u64.to_be_bytes());
            descs.extend_from_slice(&following.to_be_bytes());

            let mut img = vec![0u8; 256];
            img[0..4].copy_from_slice(b"AVB0");
            img[4..8].copy_from_slice(&1u32.to_be_bytes());
            img[20..28].copy_from_slice(&(descs.len() as u64).to_be_bytes());
            img[96..104].copy_from_slice(&0u64.to_be_bytes());
            img[104..112].copy_from_slice(&(descs.len() as u64).to_be_bytes());
            img.extend_from_slice(&descs);

            assert!(
                matches!(
                    AvbContainer::open(ArchiveSource::from_bytes("overflow.img", img)),
                    Err(ZiprError::CorruptHeader(_))
                ),
                "expected CorruptHeader for following={following:#x}"
            );
        }
    }

    fn make_ffs_file(guid: [u8; 16], file_type: u8, body: &[u8]) -> Vec<u8> {
        let ffs_len = 24 + body.len();
        let mut ffs = vec![0u8; ffs_len];
        ffs[0..16].copy_from_slice(&guid);
        ffs[18] = file_type;
        let sz = (ffs_len as u32).to_le_bytes();
        ffs[20..23].copy_from_slice(&sz[0..3]);
        ffs[23] = 0xF8;
        ffs[24..].copy_from_slice(body);
        let mut hsum = 0u8;
        for (i, &b) in ffs[..24].iter().enumerate() {
            if i != 16 && i != 17 && i != 23 {
                hsum = hsum.wrapping_add(b);
            }
        }
        ffs[16] = hsum.wrapping_neg();
        ffs
    }

    fn wrap_uefi_fv(ffs_files: &[Vec<u8>]) -> Vec<u8> {
        let fv_hdr_len = 72usize;
        let mut body_len = 0usize;
        for f in ffs_files {
            body_len = (body_len + 7) & !7;
            body_len += f.len();
        }
        let fv_len = ((fv_hdr_len + body_len + 7) & !7) + 32;
        let mut fv = vec![0xFFu8; fv_len];
        fv[0..32].fill(0);
        fv[32..40].copy_from_slice(&(fv_len as u64).to_le_bytes());
        fv[40..44].copy_from_slice(b"_FVH");
        fv[44..48].copy_from_slice(&EFI_FVB2_ERASE_POLARITY.to_le_bytes());
        fv[48..50].copy_from_slice(&(fv_hdr_len as u16).to_le_bytes());
        fv[50..fv_hdr_len].fill(0);
        let mut sum16 = 0u16;
        for c in fv[..fv_hdr_len].chunks_exact(2) {
            sum16 = sum16.wrapping_add(u16::from_le_bytes([c[0], c[1]]));
        }
        fv[50..52].copy_from_slice(&sum16.wrapping_neg().to_le_bytes());
        let mut off = fv_hdr_len;
        for f in ffs_files {
            off = (off + 7) & !7;
            fv[off..off + f.len()].copy_from_slice(f);
            off += f.len();
        }
        fv
    }

    #[test]
    fn uefi_raw_entry_limit_and_folder_dedup() {
        let dup_guid = [0x78, 0x56, 0x34, 0x12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let sec = make_section(0x10, b"MZ-DUP");
        let fv_dup = wrap_uefi_fv(&[
            make_ffs_file(dup_guid, FFS_FILETYPE_RAW, b"first"),
            make_ffs_file(dup_guid, FFS_FILETYPE_RAW, b"second"),
            make_ffs_file(dup_guid, 0x07, &sec),
        ]);
        let c = UefiContainer::open(ArchiveSource::from_bytes("dup.fd", fv_dup)).unwrap();
        let paths: Vec<&str> = c.entries().iter().map(|e| e.path.as_str()).collect();
        assert_eq!(
            paths,
            vec![
                "12345678-0000-0000-0000-000000000000/raw.bin",
                "12345678-0000-0000-0000-000000000000_1/raw.bin",
                "12345678-0000-0000-0000-000000000000_2/0.efi",
            ]
        );
        assert_eq!(c.read_entry_bytes(0, None, None).unwrap(), b"first");
        assert_eq!(c.read_entry_bytes(1, None, None).unwrap(), b"second");
        assert_eq!(c.read_entry_bytes(2, None, None).unwrap(), b"MZ-DUP");

        let raw_one = make_ffs_file(dup_guid, FFS_FILETYPE_RAW, &[]);
        let too_many: Vec<Vec<u8>> = std::iter::repeat_n(raw_one, UEFI_MAX_ENTRIES + 1).collect();
        let fv_too_many = wrap_uefi_fv(&too_many);
        assert!(matches!(
            UefiContainer::open(ArchiveSource::from_bytes("raw_many.fd", fv_too_many)),
            Err(ZiprError::CorruptHeader(ref m)) if m.contains("UEFI entry count exceeded")
        ));
    }

    #[test]
    fn uefi_cumulative_lzma_cap_enforced_across_ffs_files() {
        use lzma_rust2::{LzmaOptions, LzmaWriter};

        let raw_sec = make_section(0x19, &vec![0u8; 15 * 1024 * 1024]);
        let opts = LzmaOptions::with_preset(0);
        let mut enc = LzmaWriter::new_use_header(Vec::new(), &opts, Some(raw_sec.len() as u64)).unwrap();
        enc.write_all(&raw_sec).unwrap();
        let compressed = enc.finish().unwrap();

        let mut comp_payload = Vec::with_capacity(5 + compressed.len());
        comp_payload.extend_from_slice(&(raw_sec.len() as u32).to_le_bytes());
        comp_payload.push(2);
        comp_payload.extend_from_slice(&compressed);
        let comp_sec = make_section(0x01, &comp_payload);

        let mut guid_payload = Vec::with_capacity(20 + compressed.len());
        guid_payload.extend_from_slice(&EFI_LZMA_GUID);
        guid_payload.extend_from_slice(&24u16.to_le_bytes());
        guid_payload.extend_from_slice(&0u16.to_le_bytes());
        guid_payload.extend_from_slice(&compressed);
        let guid_sec = make_section(0x02, &guid_payload);

        let mut ffs_files = Vec::new();
        for i in 0..4u8 {
            let mut guid = [0u8; 16];
            guid[0] = i + 1;
            ffs_files.push(make_ffs_file(guid, 0x07, &comp_sec));
        }
        ffs_files.push(make_ffs_file([5u8; 16], 0x07, &guid_sec));

        let fv = wrap_uefi_fv(&ffs_files);
        assert!(matches!(
            UefiContainer::open(ArchiveSource::from_bytes("lzma_bomb.fd", fv)),
            Err(ZiprError::CorruptHeader(ref m)) if m.contains("64 MiB")
        ));
    }
}
