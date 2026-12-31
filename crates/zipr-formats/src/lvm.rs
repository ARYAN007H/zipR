//! Clean-room streaming Linux LVM2 physical/logical volume extraction parser.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{self, BufWriter, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use zipr_core::{
    ArchiveContainer, ArchiveSource, BombGuard, BombLimits, CodecId, DropCacheBufWriter,
    ExtractOptions, ExtractSummary, FormatId, ProgressUpdate, Result, VfsEntry, ZiprError,
    open_target_for_policy_checked, prepare_extract_targets, sanitize_extract_path,
    set_file_mtime_safe,
};

const LVM2_LABEL_SIG: &[u8; 8] = b"LABELONE";
const LVM2_TYPE_ID: &[u8; 8] = b"LVM2 001";
const LVM2_FMTT_MAGIC: &[u8; 16] = b" LVM2 x[5A%r0N*>";
const LVM2_INITIAL_CRC: u32 = 0xF597_A6CF;
const LVM2_SECTOR_SIZE: u64 = 512;
const LVM2_MAX_METADATA_BYTES: usize = 16 * 1024 * 1024;
const LVM2_MAX_VIRTUAL_SIZE: u64 = 64 * 1024 * 1024 * 1024;
const MAX_LVM_METADATA_DEPTH: usize = 16;
const MAX_LVM_LVS: usize = 4_096;
const MAX_LVM_STRIPES: usize = 1024;
const MAX_TOTAL_RUNS: usize = 262_144;
const MAX_IN_MEMORY_BYTES: usize = 256 * 1024 * 1024;
const STREAM_CHUNK_BYTES: usize = 256 * 1024;

/// LVM2 CRC-32 (`INITIAL_CRC = 0xF597A6CF`, reflected polynomial `0xEDB88320`, no final invert).
fn lvm2_crc32(data: &[u8]) -> u32 {
    let mut crc = LVM2_INITIAL_CRC;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    crc
}

#[derive(Debug, Clone)]
enum LvmValue {
    Str(String),
    Int(u64),
    Array(Vec<LvmValue>),
    Block(BTreeMap<String, LvmValue>),
}

impl LvmValue {
    fn as_block(&self) -> Option<&BTreeMap<String, LvmValue>> {
        match self {
            Self::Block(m) => Some(m),
            _ => None,
        }
    }
    fn as_int(&self) -> Option<u64> {
        match self {
            Self::Int(v) => Some(*v),
            _ => None,
        }
    }
    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }
    fn as_array(&self) -> Option<&[LvmValue]> {
        match self {
            Self::Array(a) => Some(a.as_slice()),
            _ => None,
        }
    }
}

struct LvmParser<'a> {
    src: &'a str,
    pos: usize,
}

impl<'a> LvmParser<'a> {
    fn new(src: &'a str) -> Self {
        Self { src, pos: 0 }
    }

    fn skip_ws_and_comments(&mut self) {
        let bytes = self.src.as_bytes();
        while self.pos < bytes.len() {
            match bytes[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' | b',' => self.pos += 1,
                b'#' => {
                    while self.pos < bytes.len() && bytes[self.pos] != b'\n' {
                        self.pos += 1;
                    }
                }
                _ => break,
            }
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws_and_comments();
        self.src.as_bytes().get(self.pos).copied()
    }

    fn parse_ident(&mut self) -> Result<String> {
        self.skip_ws_and_comments();
        let start = self.pos;
        let bytes = self.src.as_bytes();
        while self.pos < bytes.len()
            && (bytes[self.pos].is_ascii_alphanumeric()
                || matches!(bytes[self.pos], b'_' | b'-' | b'.' | b'+'))
        {
            self.pos += 1;
        }
        if self.pos == start {
            return Err(ZiprError::CorruptHeader(
                "LVM2 metadata expected identifier".into(),
            ));
        }
        Ok(self.src[start..self.pos].to_string())
    }

    fn parse_string(&mut self) -> Result<String> {
        self.skip_ws_and_comments();
        let bytes = self.src.as_bytes();
        if bytes.get(self.pos) != Some(&b'"') {
            return Err(ZiprError::CorruptHeader(
                "LVM2 metadata expected quoted string".into(),
            ));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < bytes.len() {
            let b = bytes[self.pos];
            self.pos += 1;
            if b == b'"' {
                return Ok(out);
            }
            if b == b'\\' && self.pos < bytes.len() {
                let esc = bytes[self.pos];
                self.pos += 1;
                out.push(esc as char);
            } else {
                out.push(b as char);
            }
        }
        Err(ZiprError::CorruptHeader(
            "LVM2 metadata unterminated string".into(),
        ))
    }

    fn parse_value(&mut self, depth: usize) -> Result<LvmValue> {
        if depth > MAX_LVM_METADATA_DEPTH {
            return Err(ZiprError::CorruptHeader(
                "LVM2 metadata nesting too deep".into(),
            ));
        }
        match self.peek() {
            Some(b'"') => Ok(LvmValue::Str(self.parse_string()?)),
            Some(b'{') => Ok(LvmValue::Block(self.parse_block(depth + 1)?)),
            Some(b'[') => {
                self.pos += 1;
                let mut items = Vec::new();
                while let Some(b) = self.peek() {
                    if b == b']' {
                        self.pos += 1;
                        return Ok(LvmValue::Array(items));
                    }
                    items.push(self.parse_value(depth + 1)?);
                }
                Err(ZiprError::CorruptHeader(
                    "LVM2 metadata unterminated array".into(),
                ))
            }
            Some(b) if b.is_ascii_digit() || b == b'-' => {
                let start = self.pos;
                let bytes = self.src.as_bytes();
                if bytes[self.pos] == b'-' {
                    self.pos += 1;
                }
                while self.pos < bytes.len() && bytes[self.pos].is_ascii_digit() {
                    self.pos += 1;
                }
                let num_str = &self.src[start..self.pos];
                let v = num_str.parse::<u64>().map_err(|_| {
                    ZiprError::CorruptHeader(format!(
                        "LVM2 metadata invalid unsigned integer '{num_str}'"
                    ))
                })?;
                Ok(LvmValue::Int(v))
            }
            _ => {
                let ident = self.parse_ident()?;
                Ok(LvmValue::Str(ident))
            }
        }
    }

    fn parse_block(&mut self, depth: usize) -> Result<BTreeMap<String, LvmValue>> {
        if depth > MAX_LVM_METADATA_DEPTH {
            return Err(ZiprError::CorruptHeader(
                "LVM2 metadata nesting too deep".into(),
            ));
        }
        if self.peek() != Some(b'{') {
            return Err(ZiprError::CorruptHeader(
                "LVM2 metadata expected '{'".into(),
            ));
        }
        self.pos += 1;
        let mut map = BTreeMap::new();
        while let Some(b) = self.peek() {
            if b == b'}' {
                self.pos += 1;
                return Ok(map);
            }
            let key = self.parse_ident()?;
            let val = match self.peek() {
                Some(b'=') => {
                    self.pos += 1;
                    self.parse_value(depth + 1)?
                }
                Some(b'{') => LvmValue::Block(self.parse_block(depth + 1)?),
                _ => {
                    return Err(ZiprError::CorruptHeader(
                        "LVM2 metadata expected '=' or '{'".into(),
                    ));
                }
            };
            map.insert(key, val);
        }
        Err(ZiprError::CorruptHeader(
            "LVM2 metadata unterminated block".into(),
        ))
    }

    fn parse_root(&mut self) -> Result<BTreeMap<String, LvmValue>> {
        let mut map = BTreeMap::new();
        while self.peek().is_some() {
            let key = self.parse_ident()?;
            let val = match self.peek() {
                Some(b'=') => {
                    self.pos += 1;
                    self.parse_value(0)?
                }
                Some(b'{') => LvmValue::Block(self.parse_block(0)?),
                _ => break,
            };
            map.insert(key, val);
        }
        Ok(map)
    }
}

#[derive(Debug, Clone)]
struct LvmSegmentRun {
    byte_offset: u64,
    byte_len: u64,
}

#[derive(Debug, Clone)]
enum LvmEntryBacking {
    Metadata(Vec<u8>),
    Volume {
        virtual_size: u64,
        runs: Vec<LvmSegmentRun>,
    },
}

fn sanitize_seg(raw: &str, fallback: &str) -> String {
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

fn read_lvm_metadata(bytes: &[u8]) -> Result<(Vec<u8>, u64)> {
    let mut label_off = None;
    for sec in 0..4usize {
        let off = sec * 512;
        if off + 512 > bytes.len() {
            break;
        }
        if &bytes[off..off + 8] == LVM2_LABEL_SIG {
            label_off = Some((sec as u64, off));
            break;
        }
    }
    let (sector_idx, off) = label_off.ok_or_else(|| {
        ZiprError::CorruptHeader("LVM2 LABELONE header not found in first 4 sectors".into())
    })?;
    let sec = &bytes[off..off + 512];
    let sector_xl = u64::from_le_bytes(sec[8..16].try_into().expect("8"));
    if sector_xl != sector_idx {
        return Err(ZiprError::CorruptHeader(format!(
            "LVM2 LABELONE sector mismatch: header says {sector_xl}, located at {sector_idx}"
        )));
    }
    let expected_crc = u32::from_le_bytes(sec[16..20].try_into().expect("4"));
    let actual_crc = lvm2_crc32(&sec[20..512]);
    if actual_crc != expected_crc {
        return Err(ZiprError::CorruptHeader(format!(
            "LVM2 LABELONE CRC-32 mismatch: expected 0x{expected_crc:08x}, got 0x{actual_crc:08x}"
        )));
    }
    if &sec[24..32] != LVM2_TYPE_ID {
        return Err(ZiprError::CorruptHeader(
            "LVM2 LABELONE type ID mismatch (expected \"LVM2 001\")".into(),
        ));
    }
    let pv_hdr_rel = usize::try_from(u32::from_le_bytes(sec[20..24].try_into().expect("4")))
        .map_err(|_| ZiprError::CorruptHeader("LVM2 pv_header offset overflow".into()))?;
    if pv_hdr_rel < 32 || pv_hdr_rel + 40 > 512 {
        return Err(ZiprError::CorruptHeader(
            "LVM2 pv_header offset out of bounds".into(),
        ));
    }

    // Parse data area descriptors and MDA descriptors
    let mut cur = pv_hdr_rel + 40;
    let mut default_data_start = 0u64;
    for i in 0..64 {
        if cur + 16 > 512 {
            return Err(ZiprError::CorruptHeader(
                "LVM2 pv_header data area list truncated".into(),
            ));
        }
        let d_off = u64::from_le_bytes(sec[cur..cur + 8].try_into().expect("8"));
        let d_sz = u64::from_le_bytes(sec[cur + 8..cur + 16].try_into().expect("8"));
        cur += 16;
        if d_off == 0 && d_sz == 0 {
            break;
        }
        if i == 0 {
            default_data_start = d_off;
        }
    }

    let mut mda_loc = None;
    for _ in 0..64 {
        if cur + 16 > 512 {
            break;
        }
        let m_off = u64::from_le_bytes(sec[cur..cur + 8].try_into().expect("8"));
        let m_sz = u64::from_le_bytes(sec[cur + 8..cur + 16].try_into().expect("8"));
        cur += 16;
        if m_off == 0 && m_sz == 0 {
            break;
        }
        if mda_loc.is_none() {
            mda_loc = Some((m_off, m_sz));
        }
    }
    let (mda_off_u64, mda_size_u64) = mda_loc.ok_or_else(|| {
        ZiprError::CorruptHeader("LVM2 PV header contains no Metadata Area (MDA)".into())
    })?;
    let mda_off = usize::try_from(mda_off_u64)
        .map_err(|_| ZiprError::CorruptHeader("LVM2 MDA offset overflow".into()))?;
    let mda_size = usize::try_from(mda_size_u64)
        .map_err(|_| ZiprError::CorruptHeader("LVM2 MDA size overflow".into()))?;
    let mda_end = mda_off
        .checked_add(mda_size)
        .ok_or_else(|| ZiprError::CorruptHeader("LVM2 MDA end overflow".into()))?;
    if mda_size < 512 || mda_end > bytes.len() {
        return Err(ZiprError::CorruptHeader(
            "LVM2 MDA extends beyond image".into(),
        ));
    }

    let mda = &bytes[mda_off..mda_off + 512];
    let mda_crc = u32::from_le_bytes(mda[0..4].try_into().expect("4"));
    if lvm2_crc32(&mda[4..512]) != mda_crc {
        return Err(ZiprError::CorruptHeader(
            "LVM2 MDA header CRC-32 mismatch".into(),
        ));
    }
    if &mda[4..20] != LVM2_FMTT_MAGIC {
        return Err(ZiprError::CorruptHeader(
            "LVM2 MDA magic mismatch (expected FMTT_MAGIC)".into(),
        ));
    }
    let version = u32::from_le_bytes(mda[20..24].try_into().expect("4"));
    if version != 1 {
        return Err(ZiprError::UnsupportedFormat(format!(
            "unsupported LVM2 MDA version {version} (expected 1)"
        )));
    }

    // First valid raw_locn at mda[40..]
    let r_off = u64::from_le_bytes(mda[40..48].try_into().expect("8"));
    let r_size = u64::from_le_bytes(mda[48..56].try_into().expect("8"));
    let r_crc = u32::from_le_bytes(mda[56..60].try_into().expect("4"));
    if r_off == 0 || r_size == 0 {
        return Err(ZiprError::CorruptHeader(
            "LVM2 MDA has no active raw_locn metadata entry".into(),
        ));
    }
    let meta_len = usize::try_from(r_size)
        .map_err(|_| ZiprError::CorruptHeader("LVM2 metadata length overflow".into()))?;
    if meta_len > LVM2_MAX_METADATA_BYTES {
        return Err(ZiprError::CorruptHeader(
            "LVM2 metadata exceeds 16 MiB safety limit".into(),
        ));
    }
    if mda_size <= 512 || (meta_len as u64) > (mda_size as u64 - 512) {
        return Err(ZiprError::CorruptHeader(
            "LVM2 metadata exceeds MDA circular buffer".into(),
        ));
    }
    let ring_start = mda_off + 512;
    let ring_len = mda_size - 512;
    let rel_start = usize::try_from(r_off)
        .map_err(|_| ZiprError::CorruptHeader("LVM2 metadata offset overflow".into()))?;
    if rel_start < 512 || rel_start >= mda_size {
        return Err(ZiprError::CorruptHeader(
            "LVM2 raw_locn offset outside MDA buffer".into(),
        ));
    }
    let ring_pos = rel_start - 512;
    let mut meta_buf = Vec::with_capacity(meta_len);
    let first = (ring_len - ring_pos).min(meta_len);
    meta_buf.extend_from_slice(&bytes[ring_start + ring_pos..ring_start + ring_pos + first]);
    if first < meta_len {
        meta_buf.extend_from_slice(&bytes[ring_start..ring_start + (meta_len - first)]);
    }
    if r_crc != 0 && lvm2_crc32(&meta_buf) != r_crc {
        return Err(ZiprError::CorruptHeader(
            "LVM2 metadata CRC-32 mismatch".into(),
        ));
    }
    // Strip trailing NUL padding if present
    while meta_buf.last() == Some(&0) {
        meta_buf.pop();
    }
    Ok((meta_buf, default_data_start))
}

fn parse_lvm(bytes: &[u8]) -> Result<(Vec<VfsEntry>, Vec<LvmEntryBacking>)> {
    let (meta_bytes, default_data_start) = read_lvm_metadata(bytes)?;
    let meta_text = String::from_utf8_lossy(&meta_bytes).into_owned();
    let root = LvmParser::new(&meta_text).parse_root()?;

    let mut entries = Vec::new();
    let mut backings = Vec::new();

    // Always expose raw metadata text
    let mut meta_entry = VfsEntry::from_raw_path(0, "lvm_metadata.txt", false);
    meta_entry.size = meta_bytes.len() as u64;
    meta_entry.packed_size = (meta_bytes.len() as u64).max(1);
    meta_entry.codec = CodecId::Store;
    entries.push(meta_entry);
    backings.push(LvmEntryBacking::Metadata(meta_bytes));

    let mut used_paths = HashSet::new();
    used_paths.insert("lvm_metadata.txt".to_string());
    let mut total_lvs = 0usize;
    let mut total_runs = 0usize;

    for (vg_raw, vg_val) in &root {
        let Some(vg) = vg_val.as_block() else {
            continue;
        };
        let Some(extent_size_val) = vg.get("extent_size") else {
            continue;
        };
        let extent_size_sec = extent_size_val.as_int().ok_or_else(|| {
            ZiprError::CorruptHeader(format!(
                "LVM2 VG '{vg_raw}' extent_size must be an integer"
            ))
        })?;
        if extent_size_sec == 0 {
            return Err(ZiprError::CorruptHeader(
                "LVM2 extent_size must be non-zero".into(),
            ));
        }
        let pe_bytes = extent_size_sec
            .checked_mul(LVM2_SECTOR_SIZE)
            .ok_or_else(|| ZiprError::CorruptHeader("LVM2 extent_size overflow".into()))?;

        let mut pv_starts: HashMap<String, u64> = HashMap::new();
        if let Some(pvs) = vg.get("physical_volumes").and_then(LvmValue::as_block) {
            for (pv_name, pv_val) in pvs {
                let pv_block = pv_val.as_block().ok_or_else(|| {
                    ZiprError::CorruptHeader(format!(
                        "LVM2 physical volume '{pv_name}' must be a block"
                    ))
                })?;
                let pe_start_bytes = match pv_block.get("pe_start") {
                    Some(v) => {
                        let pe_start_sec = v.as_int().ok_or_else(|| {
                            ZiprError::CorruptHeader(format!(
                                "LVM2 physical volume '{pv_name}' pe_start must be an integer"
                            ))
                        })?;
                        pe_start_sec.checked_mul(LVM2_SECTOR_SIZE).ok_or_else(|| {
                            ZiprError::CorruptHeader(format!(
                                "LVM2 physical volume '{pv_name}' pe_start overflow"
                            ))
                        })?
                    }
                    None => {
                        if default_data_start == 0 {
                            return Err(ZiprError::CorruptHeader(format!(
                                "LVM2 physical volume '{pv_name}' missing pe_start"
                            )));
                        }
                        default_data_start
                    }
                };
                pv_starts.insert(pv_name.clone(), pe_start_bytes);
            }
        }

        let Some(lvs) = vg.get("logical_volumes").and_then(LvmValue::as_block) else {
            continue;
        };
        let vg_name = sanitize_seg(vg_raw, "vg");

        for (lv_raw, lv_val) in lvs {
            total_lvs = total_lvs.saturating_add(1);
            if total_lvs > MAX_LVM_LVS {
                return Err(ZiprError::CorruptHeader(format!(
                    "LVM2 logical volume count exceeds limit ({MAX_LVM_LVS})"
                )));
            }
            let Some(lv) = lv_val.as_block() else {
                continue;
            };
            let mut segs = Vec::new();
            for (k, v) in lv {
                if k.starts_with("segment")
                    && let Some(seg) = v.as_block()
                {
                    if segs.len() >= MAX_TOTAL_RUNS {
                        return Err(ZiprError::CorruptHeader(format!(
                            "LVM2 segment count exceeds limit ({MAX_TOTAL_RUNS})"
                        )));
                    }
                    let start_ext = seg
                        .get("start_extent")
                        .and_then(LvmValue::as_int)
                        .ok_or_else(|| {
                            ZiprError::CorruptHeader("LVM2 segment missing start_extent".into())
                        })?;
                    let ext_count = seg
                        .get("extent_count")
                        .and_then(LvmValue::as_int)
                        .ok_or_else(|| {
                            ZiprError::CorruptHeader("LVM2 segment missing extent_count".into())
                        })?;
                    segs.push((start_ext, ext_count, seg));
                }
            }
            segs.sort_by_key(|(s, _, _)| *s);
            if segs.is_empty() {
                continue;
            }

            let mut runs = Vec::new();
            let mut expected_start = 0u64;
            let mut virtual_size = 0u64;
            let mut supported = true;

            for (start_ext, ext_count, seg) in segs {
                if start_ext != expected_start {
                    return Err(ZiprError::CorruptHeader(format!(
                        "LVM2 segment gap/overlap in LV {vg_raw}/{lv_raw}"
                    )));
                }
                expected_start = expected_start
                    .checked_add(ext_count)
                    .ok_or_else(|| ZiprError::CorruptHeader("LVM2 extent sum overflow".into()))?;
                let seg_bytes = ext_count
                    .checked_mul(pe_bytes)
                    .ok_or_else(|| ZiprError::CorruptHeader("LVM2 segment bytes overflow".into()))?;
                virtual_size = virtual_size
                    .checked_add(seg_bytes)
                    .ok_or_else(|| ZiprError::CorruptHeader("LVM2 LV size overflow".into()))?;
                if virtual_size > LVM2_MAX_VIRTUAL_SIZE {
                    return Err(ZiprError::CorruptHeader(format!(
                        "LVM2 LV {vg_raw}/{lv_raw} exceeds 64 GiB virtual size limit"
                    )));
                }

                let seg_type = match seg.get("type") {
                    Some(v) => v.as_str().ok_or_else(|| {
                        ZiprError::CorruptHeader(format!(
                            "LVM2 segment type in {vg_raw}/{lv_raw} must be a string"
                        ))
                    })?,
                    None => "striped",
                };
                if seg_type != "striped" {
                    supported = false;
                    break;
                }
                let stripe_count_u64 = match seg.get("stripe_count") {
                    Some(v) => v.as_int().ok_or_else(|| {
                        ZiprError::CorruptHeader(format!(
                            "LVM2 segment stripe_count in {vg_raw}/{lv_raw} must be an integer"
                        ))
                    })?,
                    None => 1,
                };
                if stripe_count_u64 == 0 {
                    supported = false;
                    break;
                }
                let stripe_count = usize::try_from(stripe_count_u64).map_err(|_| {
                    ZiprError::CorruptHeader(format!(
                        "LVM2 stripe_count {stripe_count_u64} overflow"
                    ))
                })?;
                if stripe_count > MAX_LVM_STRIPES {
                    return Err(ZiprError::CorruptHeader(format!(
                        "LVM2 stripe_count {stripe_count} exceeds limit ({MAX_LVM_STRIPES})"
                    )));
                }
                let expected_stripes_len = stripe_count.checked_mul(2).ok_or_else(|| {
                    ZiprError::CorruptHeader("LVM2 stripe_count overflow".into())
                })?;
                let stripes = seg
                    .get("stripes")
                    .ok_or_else(|| {
                        ZiprError::CorruptHeader(format!(
                            "LVM2 striped segment {vg_raw}/{lv_raw} missing stripes"
                        ))
                    })?
                    .as_array()
                    .ok_or_else(|| {
                        ZiprError::CorruptHeader(format!(
                            "LVM2 striped segment {vg_raw}/{lv_raw} stripes must be an array"
                        ))
                    })?;
                if stripes.len() != expected_stripes_len {
                    supported = false;
                    break;
                }

                if stripe_count == 1 {
                    let pv_name = stripes[0].as_str().ok_or_else(|| {
                        ZiprError::CorruptHeader(format!(
                            "LVM2 segment stripe PV name in {vg_raw}/{lv_raw} must be a string"
                        ))
                    })?;
                    if pv_name.is_empty() {
                        return Err(ZiprError::CorruptHeader(format!(
                            "LVM2 segment stripe PV name in {vg_raw}/{lv_raw} must not be empty"
                        )));
                    }
                    let start_pe = stripes[1].as_int().ok_or_else(|| {
                        ZiprError::CorruptHeader(format!(
                            "LVM2 segment stripe start_pe in {vg_raw}/{lv_raw} must be an integer"
                        ))
                    })?;
                    let Some(&pv_base) = pv_starts.get(pv_name) else {
                        supported = false;
                        break;
                    };
                    let byte_offset = pv_base
                        .checked_add(start_pe.checked_mul(pe_bytes).ok_or_else(|| {
                            ZiprError::CorruptHeader("LVM2 PE offset overflow".into())
                        })?)
                        .ok_or_else(|| {
                            ZiprError::CorruptHeader("LVM2 physical offset overflow".into())
                        })?;
                    let byte_end = byte_offset
                        .checked_add(seg_bytes)
                        .ok_or_else(|| {
                            ZiprError::CorruptHeader("LVM2 physical end overflow".into())
                        })?;
                    if byte_end > bytes.len() as u64 {
                        return Err(ZiprError::CorruptHeader(format!(
                            "LVM2 linear segment for {vg_raw}/{lv_raw} extends beyond image"
                        )));
                    }
                    total_runs = total_runs.checked_add(1).ok_or_else(|| {
                        ZiprError::CorruptHeader("LVM2 segment run count overflow".into())
                    })?;
                    if total_runs > MAX_TOTAL_RUNS {
                        return Err(ZiprError::CorruptHeader(format!(
                            "LVM2 segment run count exceeds limit ({MAX_TOTAL_RUNS})"
                        )));
                    }
                    runs.push(LvmSegmentRun {
                        byte_offset,
                        byte_len: seg_bytes,
                    });
                } else {
                    let stripe_size_sec = match seg.get("stripe_size") {
                        Some(v) => v.as_int().ok_or_else(|| {
                            ZiprError::CorruptHeader(format!(
                                "LVM2 segment stripe_size in {vg_raw}/{lv_raw} must be an integer"
                            ))
                        })?,
                        None => extent_size_sec,
                    };
                    let stripe_bytes = stripe_size_sec
                        .checked_mul(LVM2_SECTOR_SIZE)
                        .ok_or_else(|| {
                            ZiprError::CorruptHeader("LVM2 stripe_size overflow".into())
                        })?;
                    if stripe_bytes == 0 {
                        supported = false;
                        break;
                    }
                    let mut stripe_bases = Vec::with_capacity(stripe_count);
                    for si in 0..stripe_count {
                        let pv_name = stripes[si * 2].as_str().ok_or_else(|| {
                            ZiprError::CorruptHeader(format!(
                                "LVM2 segment stripe PV name in {vg_raw}/{lv_raw} must be a string"
                            ))
                        })?;
                        if pv_name.is_empty() {
                            return Err(ZiprError::CorruptHeader(format!(
                                "LVM2 segment stripe PV name in {vg_raw}/{lv_raw} must not be empty"
                            )));
                        }
                        let start_pe = stripes[si * 2 + 1].as_int().ok_or_else(|| {
                            ZiprError::CorruptHeader(format!(
                                "LVM2 segment stripe start_pe in {vg_raw}/{lv_raw} must be an integer"
                            ))
                        })?;
                        let Some(&pv_base) = pv_starts.get(pv_name) else {
                            supported = false;
                            break;
                        };
                        let base = pv_base
                            .checked_add(start_pe.checked_mul(pe_bytes).ok_or_else(|| {
                                ZiprError::CorruptHeader("LVM2 stripe PE overflow".into())
                            })?)
                            .ok_or_else(|| {
                                ZiprError::CorruptHeader("LVM2 stripe base overflow".into())
                            })?;
                        stripe_bases.push(base);
                    }
                    if !supported {
                        break;
                    }
                    let mut remaining = seg_bytes;
                    let mut chunk_idx = 0u64;
                    while remaining > 0 {
                        let si = usize::try_from(chunk_idx % stripe_count_u64).map_err(|_| {
                            ZiprError::CorruptHeader("LVM2 stripe index overflow".into())
                        })?;
                        let row = chunk_idx / stripe_count_u64;
                        let take = remaining.min(stripe_bytes);
                        let byte_offset = stripe_bases[si]
                            .checked_add(row.checked_mul(stripe_bytes).ok_or_else(|| {
                                ZiprError::CorruptHeader("LVM2 stripe row overflow".into())
                            })?)
                            .ok_or_else(|| {
                                ZiprError::CorruptHeader("LVM2 stripe off overflow".into())
                            })?;
                        let byte_end = byte_offset
                            .checked_add(take)
                            .ok_or_else(|| {
                                ZiprError::CorruptHeader("LVM2 stripe end overflow".into())
                            })?;
                        if byte_end > bytes.len() as u64 {
                            return Err(ZiprError::CorruptHeader(format!(
                                "LVM2 striped segment for {vg_raw}/{lv_raw} extends beyond image"
                            )));
                        }
                        total_runs = total_runs.checked_add(1).ok_or_else(|| {
                            ZiprError::CorruptHeader("LVM2 segment run count overflow".into())
                        })?;
                        if total_runs > MAX_TOTAL_RUNS {
                            return Err(ZiprError::CorruptHeader(format!(
                                "LVM2 segment run count exceeds limit ({MAX_TOTAL_RUNS})"
                            )));
                        }
                        runs.push(LvmSegmentRun {
                            byte_offset,
                            byte_len: take,
                        });
                        remaining -= take;
                        chunk_idx += 1;
                    }
                }
            }

            if !supported {
                continue;
            }
            let lv_name = sanitize_seg(lv_raw, "lv");
            let mut path = format!("{vg_name}/{lv_name}.img");
            let mut dup = 1usize;
            while !used_paths.insert(path.clone()) {
                path = format!("{vg_name}/{lv_name}_{dup}.img");
                dup += 1;
            }
            sanitize_extract_path(Path::new("/__zipr_lvm_root__"), &path)?;
            let id = entries.len() as u64;
            let mut e = VfsEntry::from_raw_path(id, &path, false);
            e.size = virtual_size;
            e.packed_size = virtual_size.max(1);
            e.codec = CodecId::Filesystem;
            entries.push(e);
            backings.push(LvmEntryBacking::Volume { virtual_size, runs });
        }
    }

    Ok((entries, backings))
}

#[allow(clippy::too_many_arguments)]
fn stream_lvm_entry<W: Write + ?Sized>(
    bytes: &[u8],
    backing: &LvmEntryBacking,
    entry_name: &str,
    packed_size: u64,
    writer: &mut W,
    bomb_guard: &BombGuard,
    cancel_flag: &AtomicBool,
) -> Result<u64> {
    match backing {
        LvmEntryBacking::Metadata(meta) => {
            if cancel_flag.load(Ordering::Relaxed) {
                return Err(ZiprError::Cancelled);
            }
            bomb_guard.record_bytes(meta.len() as u64)?;
            bomb_guard.check_ratio(entry_name, meta.len() as u64, packed_size)?;
            writer.write_all(meta)?;
            Ok(meta.len() as u64)
        }
        LvmEntryBacking::Volume { runs, .. } => {
            let mut written = 0u64;
            for run in runs {
                let start = usize::try_from(run.byte_offset)
                    .map_err(|_| ZiprError::CorruptHeader("LVM2 run offset overflow".into()))?;
                let len = usize::try_from(run.byte_len)
                    .map_err(|_| ZiprError::CorruptHeader("LVM2 run length overflow".into()))?;
                let end = start
                    .checked_add(len)
                    .ok_or_else(|| ZiprError::CorruptHeader("LVM2 run end overflow".into()))?;
                if end > bytes.len() {
                    return Err(ZiprError::CorruptHeader("LVM2 run out of bounds".into()));
                }
                let mut pos = start;
                while pos < end {
                    if cancel_flag.load(Ordering::Relaxed) {
                        return Err(ZiprError::Cancelled);
                    }
                    let take = (end - pos).min(STREAM_CHUNK_BYTES);
                    written = written.saturating_add(take as u64);
                    bomb_guard.record_bytes(take as u64)?;
                    bomb_guard.check_ratio(entry_name, written, packed_size)?;
                    writer.write_all(&bytes[pos..pos + take])?;
                    pos += take;
                }
            }
            Ok(written)
        }
    }
}

pub struct LvmContainer {
    source: ArchiveSource,
    entries: Vec<VfsEntry>,
    backings: Vec<LvmEntryBacking>,
}

impl LvmContainer {
    pub fn open(source: ArchiveSource) -> Result<Self> {
        let (entries, backings) = parse_lvm(source.as_bytes())?;
        Ok(Self {
            source,
            entries,
            backings,
        })
    }
}

impl ArchiveContainer for LvmContainer {
    fn format(&self) -> FormatId {
        FormatId::Lvm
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
        let backing = self
            .backings
            .get(idx)
            .ok_or_else(|| ZiprError::EntryNotFound(entry_id.to_string()))?;
        let size = match backing {
            LvmEntryBacking::Metadata(v) => v.len() as u64,
            LvmEntryBacking::Volume { virtual_size, .. } => *virtual_size,
        };
        let cap_u64 = max_bytes.map_or(size, |m| size.min(m as u64));
        if cap_u64 > MAX_IN_MEMORY_BYTES as u64 {
            return Err(ZiprError::Codec {
                codec: "LVM2".into(),
                message: "entry exceeds 256 MiB in-memory limit; use extract_to".into(),
            });
        }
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
        let mut sink = LimitedVec {
            buf: Vec::with_capacity((cap_u64 as usize).min(64 * 1024)),
            cap: cap_u64 as usize,
        };
        let guard = BombGuard::new(BombLimits::default());
        let cancel = AtomicBool::new(false);
        stream_lvm_entry(
            self.source.as_bytes(),
            backing,
            &entry.path,
            entry.packed_size,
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
        let entry = self
            .entries
            .get(idx)
            .ok_or_else(|| ZiprError::EntryNotFound(entry_id.to_string()))?;
        let backing = self
            .backings
            .get(idx)
            .ok_or_else(|| ZiprError::EntryNotFound(entry_id.to_string()))?;
        let default_cancel = AtomicBool::new(false);
        let cancel = cancel_flag.unwrap_or(&default_cancel);
        let guard = BombGuard::new(*limits);
        guard.record_file()?;
        stream_lvm_entry(
            self.source.as_bytes(),
            backing,
            &entry.path,
            entry.packed_size,
            out,
            &guard,
            cancel,
        )
    }

    fn verify_all(&self, _password: Option<&str>) -> Result<(u64, u64)> {
        let guard = BombGuard::new(BombLimits::default());
        let cancel = AtomicBool::new(false);
        let mut files = 0u64;
        let mut total = 0u64;
        for (idx, entry) in self.entries.iter().enumerate() {
            guard.record_file()?;
            let n = stream_lvm_entry(
                self.source.as_bytes(),
                &self.backings[idx],
                &entry.path,
                entry.packed_size,
                &mut io::sink(),
                &guard,
                &cancel,
            )?;
            files += 1;
            total = total.saturating_add(n);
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
            let backing = self
                .backings
                .get(idx)
                .ok_or_else(|| ZiprError::EntryNotFound(entry.id.to_string()))?;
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
                stream_lvm_entry(
                    self.source.as_bytes(),
                    backing,
                    &entry.path,
                    entry.packed_size,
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

#[cfg(test)]
mod tests {
    use super::*;

    fn build_sample_lvm() -> Vec<u8> {
        let mut img = vec![0u8; 32 * 1024];
        let mda_off = 4096usize;
        let mda_size = 8192usize;
        let pe_start_bytes = 16 * 1024usize; // sector 32
        // Write PE 0 (4096 bytes) and PE 1 (4096 bytes)
        img[pe_start_bytes..pe_start_bytes + 4096].fill(0x11);
        img[pe_start_bytes + 4096..pe_start_bytes + 8192].fill(0x22);

        let meta_text = b"vg0 {\n\
  extent_size = 8\n\
  physical_volumes {\n\
    pv0 {\n\
      pe_start = 32\n\
    }\n\
  }\n\
  logical_volumes {\n\
    root {\n\
      segment1 {\n\
        start_extent = 0\n\
        extent_count = 2\n\
        type = \"striped\"\n\
        stripe_count = 1\n\
        stripes = [ \"pv0\", 0 ]\n\
      }\n\
    }\n\
    striped_lv {\n\
      segment1 {\n\
        start_extent = 0\n\
        extent_count = 2\n\
        type = \"striped\"\n\
        stripe_count = 2\n\
        stripe_size = 4\n\
        stripes = [ \"pv0\", 0, \"pv0\", 1 ]\n\
      }\n\
    }\n\
  }\n\
}\n";

        // MDA header at 4096
        let mut mda = [0u8; 512];
        mda[4..20].copy_from_slice(LVM2_FMTT_MAGIC);
        mda[20..24].copy_from_slice(&1u32.to_le_bytes());
        mda[24..32].copy_from_slice(&(mda_off as u64).to_le_bytes());
        mda[32..40].copy_from_slice(&(mda_size as u64).to_le_bytes());
        mda[40..48].copy_from_slice(&512u64.to_le_bytes());
        mda[48..56].copy_from_slice(&(meta_text.len() as u64).to_le_bytes());
        mda[56..60].copy_from_slice(&lvm2_crc32(meta_text).to_le_bytes());
        let mda_crc = lvm2_crc32(&mda[4..512]);
        mda[0..4].copy_from_slice(&mda_crc.to_le_bytes());
        img[mda_off..mda_off + 512].copy_from_slice(&mda);
        img[mda_off + 512..mda_off + 512 + meta_text.len()].copy_from_slice(meta_text);

        // LABELONE at sector 1 (offset 512)
        let mut sec = [0u8; 512];
        sec[0..8].copy_from_slice(LVM2_LABEL_SIG);
        sec[8..16].copy_from_slice(&1u64.to_le_bytes());
        sec[20..24].copy_from_slice(&32u32.to_le_bytes());
        sec[24..32].copy_from_slice(LVM2_TYPE_ID);
        // pv_header at 32
        sec[32..64].copy_from_slice(b"12345678901234567890123456789012");
        sec[64..72].copy_from_slice(&(img.len() as u64).to_le_bytes());
        // data area 0 at 72
        sec[72..80].copy_from_slice(&(pe_start_bytes as u64).to_le_bytes());
        sec[80..88].copy_from_slice(&((img.len() - pe_start_bytes) as u64).to_le_bytes());
        // data area terminator at 88..104 (zeros)
        // mda 0 at 104
        sec[104..112].copy_from_slice(&(mda_off as u64).to_le_bytes());
        sec[112..120].copy_from_slice(&(mda_size as u64).to_le_bytes());
        let crc = lvm2_crc32(&sec[20..512]);
        sec[16..20].copy_from_slice(&crc.to_le_bytes());
        img[512..1024].copy_from_slice(&sec);
        img
    }

    #[test]
    fn lvm2_roundtrip_linear_striped_and_crc_rejection() {
        let img = build_sample_lvm();
        let c = LvmContainer::open(ArchiveSource::from_bytes("pv.lvm", img.clone())).unwrap();
        assert_eq!(c.format(), FormatId::Lvm);
        assert_eq!(c.entries().len(), 3);

        let root_e = c.entries().iter().find(|e| e.path == "vg0/root.img").unwrap();
        let mut expected_lin = vec![0x11u8; 4096];
        expected_lin.extend_from_slice(&[0x22u8; 4096]);
        assert_eq!(c.read_entry_bytes(root_e.id, None, None).unwrap(), expected_lin);

        let st_e = c.entries().iter().find(|e| e.path == "vg0/striped_lv.img").unwrap();
        let mut expected_st = Vec::new();
        expected_st.extend_from_slice(&[0x11u8; 2048]);
        expected_st.extend_from_slice(&[0x22u8; 2048]);
        expected_st.extend_from_slice(&[0x11u8; 2048]);
        expected_st.extend_from_slice(&[0x22u8; 2048]);
        assert_eq!(c.read_entry_bytes(st_e.id, None, None).unwrap(), expected_st);

        let mut streamed = Vec::new();
        assert_eq!(
            c.write_entry_to(root_e.id, None, &BombLimits::default(), None, &mut streamed).unwrap(),
            8192
        );
        assert_eq!(streamed, expected_lin);
        assert_eq!(c.verify_all(None).unwrap().0, 3);

        let tmp = tempfile::tempdir().unwrap();
        let sum = c.extract_to(&ExtractOptions::new(tmp.path()), None).unwrap();
        assert_eq!(sum.files_extracted, 3);
        assert_eq!(fs::read(tmp.path().join("vg0/root.img")).unwrap(), expected_lin);
        assert!(tmp.path().join("lvm_metadata.txt").is_file());

        let mut bad = img;
        bad[512 + 16] ^= 0xFF;
        assert!(matches!(
            LvmContainer::open(ArchiveSource::from_bytes("bad.lvm", bad)),
            Err(ZiprError::CorruptHeader(_))
        ));
    }

    #[test]
    fn lvm2_rejects_stripe_count_overflow_and_excessive_stripes() {
        fn build_lvm_with_metadata(meta_text: &[u8]) -> Vec<u8> {
            let mut img = vec![0u8; 32 * 1024];
            let mda_off = 4096usize;
            let mda_size = 8192usize;
            let pe_start_bytes = 16 * 1024usize;
            assert!(meta_text.len() <= mda_size - 512);

            let mut mda = [0u8; 512];
            mda[4..20].copy_from_slice(LVM2_FMTT_MAGIC);
            mda[20..24].copy_from_slice(&1u32.to_le_bytes());
            mda[24..32].copy_from_slice(&(mda_off as u64).to_le_bytes());
            mda[32..40].copy_from_slice(&(mda_size as u64).to_le_bytes());
            mda[40..48].copy_from_slice(&512u64.to_le_bytes());
            mda[48..56].copy_from_slice(&(meta_text.len() as u64).to_le_bytes());
            mda[56..60].copy_from_slice(&lvm2_crc32(meta_text).to_le_bytes());
            let mda_crc = lvm2_crc32(&mda[4..512]);
            mda[0..4].copy_from_slice(&mda_crc.to_le_bytes());
            img[mda_off..mda_off + 512].copy_from_slice(&mda);
            img[mda_off + 512..mda_off + 512 + meta_text.len()].copy_from_slice(meta_text);

            let mut sec = [0u8; 512];
            sec[0..8].copy_from_slice(LVM2_LABEL_SIG);
            sec[8..16].copy_from_slice(&1u64.to_le_bytes());
            sec[20..24].copy_from_slice(&32u32.to_le_bytes());
            sec[24..32].copy_from_slice(LVM2_TYPE_ID);
            sec[32..64].copy_from_slice(b"12345678901234567890123456789012");
            sec[64..72].copy_from_slice(&(img.len() as u64).to_le_bytes());
            sec[72..80].copy_from_slice(&(pe_start_bytes as u64).to_le_bytes());
            sec[80..88].copy_from_slice(&((img.len() - pe_start_bytes) as u64).to_le_bytes());
            sec[104..112].copy_from_slice(&(mda_off as u64).to_le_bytes());
            sec[112..120].copy_from_slice(&(mda_size as u64).to_le_bytes());
            let crc = lvm2_crc32(&sec[20..512]);
            sec[16..20].copy_from_slice(&crc.to_le_bytes());
            img[512..1024].copy_from_slice(&sec);
            img
        }

        // 0x8000_0000_0000_0000 * 2 wraps to 0 on 64-bit if unchecked.
        let overflow_meta = b"vg0 {\n\
  extent_size = 8\n\
  physical_volumes { pv0 { pe_start = 32 } }\n\
  logical_volumes {\n\
    bad {\n\
      segment1 {\n\
        start_extent = 0\n\
        extent_count = 1\n\
        type = \"striped\"\n\
        stripe_count = 9223372036854775808\n\
        stripes = []\n\
      }\n\
    }\n\
  }\n\
}\n";
        let overflow_img = build_lvm_with_metadata(overflow_meta);
        assert!(matches!(
            LvmContainer::open(ArchiveSource::from_bytes("overflow.lvm", overflow_img)),
            Err(ZiprError::CorruptHeader(_))
        ));

        // Exceeding MAX_LVM_STRIPES must fail cleanly without large allocation.
        let too_many_meta = b"vg0 {\n\
  extent_size = 8\n\
  physical_volumes { pv0 { pe_start = 32 } }\n\
  logical_volumes {\n\
    bad {\n\
      segment1 {\n\
        start_extent = 0\n\
        extent_count = 1\n\
        type = \"striped\"\n\
        stripe_count = 1025\n\
        stripes = []\n\
      }\n\
    }\n\
  }\n\
}\n";
        let too_many_img = build_lvm_with_metadata(too_many_meta);
        assert!(matches!(
            LvmContainer::open(ArchiveSource::from_bytes("too_many.lvm", too_many_img)),
            Err(ZiprError::CorruptHeader(_))
        ));

        // Mismatched stripes array length for valid stripe_count skips the LV cleanly.
        let mismatch_meta = b"vg0 {\n\
  extent_size = 8\n\
  physical_volumes { pv0 { pe_start = 32 } }\n\
  logical_volumes {\n\
    bad {\n\
      segment1 {\n\
        start_extent = 0\n\
        extent_count = 1\n\
        type = \"striped\"\n\
        stripe_count = 2\n\
        stripes = [ \"pv0\", 0 ]\n\
      }\n\
    }\n\
  }\n\
}\n";
        let mismatch_img = build_lvm_with_metadata(mismatch_meta);
        let c = LvmContainer::open(ArchiveSource::from_bytes("mismatch.lvm", mismatch_img))
            .unwrap();
        assert_eq!(c.entries().len(), 1);
    }

    fn build_lvm_with_custom_mda(
        meta_text: &[u8],
        mda_size: usize,
        pe_start_bytes: usize,
        data_bytes: usize,
    ) -> Vec<u8> {
        let mda_off = 4096usize;
        assert!(meta_text.len() <= mda_size - 512);
        assert!(pe_start_bytes >= mda_off + mda_size);
        let mut img = vec![0u8; pe_start_bytes + data_bytes];

        let mut mda = [0u8; 512];
        mda[4..20].copy_from_slice(LVM2_FMTT_MAGIC);
        mda[20..24].copy_from_slice(&1u32.to_le_bytes());
        mda[24..32].copy_from_slice(&(mda_off as u64).to_le_bytes());
        mda[32..40].copy_from_slice(&(mda_size as u64).to_le_bytes());
        mda[40..48].copy_from_slice(&512u64.to_le_bytes());
        mda[48..56].copy_from_slice(&(meta_text.len() as u64).to_le_bytes());
        mda[56..60].copy_from_slice(&lvm2_crc32(meta_text).to_le_bytes());
        let mda_crc = lvm2_crc32(&mda[4..512]);
        mda[0..4].copy_from_slice(&mda_crc.to_le_bytes());
        img[mda_off..mda_off + 512].copy_from_slice(&mda);
        img[mda_off + 512..mda_off + 512 + meta_text.len()].copy_from_slice(meta_text);

        let mut sec = [0u8; 512];
        sec[0..8].copy_from_slice(LVM2_LABEL_SIG);
        sec[8..16].copy_from_slice(&1u64.to_le_bytes());
        sec[20..24].copy_from_slice(&32u32.to_le_bytes());
        sec[24..32].copy_from_slice(LVM2_TYPE_ID);
        sec[32..64].copy_from_slice(b"12345678901234567890123456789012");
        sec[64..72].copy_from_slice(&(img.len() as u64).to_le_bytes());
        if pe_start_bytes > 0 {
            sec[72..80].copy_from_slice(&(pe_start_bytes as u64).to_le_bytes());
            sec[80..88].copy_from_slice(&(data_bytes as u64).to_le_bytes());
        }
        sec[104..112].copy_from_slice(&(mda_off as u64).to_le_bytes());
        sec[112..120].copy_from_slice(&(mda_size as u64).to_le_bytes());
        let crc = lvm2_crc32(&sec[20..512]);
        sec[16..20].copy_from_slice(&crc.to_le_bytes());
        img[512..1024].copy_from_slice(&sec);
        img
    }

    #[test]
    fn lvm2_rejects_deeply_nested_blocks() {
        let mut meta = String::with_capacity(600);
        for _ in 0..100 {
            meta.push_str("a{");
        }
        for _ in 0..100 {
            meta.push('}');
        }
        let img = build_lvm_with_custom_mda(meta.as_bytes(), 8192, 16 * 1024, 16 * 1024);
        let err = LvmContainer::open(ArchiveSource::from_bytes("deep.lvm", img))
            .err()
            .expect("deeply nested LVM2 blocks must fail");
        assert!(
            matches!(err, ZiprError::CorruptHeader(ref msg) if msg.contains("nesting too deep")),
            "expected nesting error, got {err:?}"
        );

        // Exact boundary: 17 nested blocks (depth 0..=16) succeeds; 18 (depth 17) fails.
        let mut ok_meta = String::new();
        for _ in 0..17 {
            ok_meta.push_str("a{");
        }
        for _ in 0..17 {
            ok_meta.push('}');
        }
        let ok_img = build_lvm_with_custom_mda(ok_meta.as_bytes(), 8192, 16 * 1024, 16 * 1024);
        assert!(LvmContainer::open(ArchiveSource::from_bytes("ok_depth.lvm", ok_img)).is_ok());

        let mut fail_meta = String::new();
        for _ in 0..18 {
            fail_meta.push_str("a{");
        }
        for _ in 0..18 {
            fail_meta.push('}');
        }
        let fail_img = build_lvm_with_custom_mda(fail_meta.as_bytes(), 8192, 16 * 1024, 16 * 1024);
        assert!(matches!(
            LvmContainer::open(ArchiveSource::from_bytes("fail_depth.lvm", fail_img)),
            Err(ZiprError::CorruptHeader(ref msg)) if msg.contains("nesting too deep")
        ));
    }

    #[test]
    fn lvm2_rejects_invalid_numbers_and_silent_fallbacks() {
        let cases = [
            // Negative integer
            "vg0 { extent_size = -8 }",
            // Overflowing unsigned integer
            "vg0 { extent_size = 99999999999999999999999999 }",
            // Non-integer pe_start
            "vg0 { extent_size = 8 physical_volumes { pv0 { pe_start = \"bad\" } } }",
            // Overflowing pe_start * 512
            "vg0 { extent_size = 8 physical_volumes { pv0 { pe_start = 18446744073709551615 } } }",
            // Non-integer start_pe in linear segment
            "vg0 { extent_size = 8 physical_volumes { pv0 { pe_start = 32 } } logical_volumes { lv0 { segment1 { start_extent = 0 extent_count = 1 type = \"striped\" stripe_count = 1 stripes = [ \"pv0\", \"zero\" ] } } } }",
            // Non-string pv_name in linear segment
            "vg0 { extent_size = 8 physical_volumes { pv0 { pe_start = 32 } } logical_volumes { lv0 { segment1 { start_extent = 0 extent_count = 1 type = \"striped\" stripe_count = 1 stripes = [ 0, 0 ] } } } }",
            // Non-integer start_pe in striped segment
            "vg0 { extent_size = 8 physical_volumes { pv0 { pe_start = 32 } } logical_volumes { lv0 { segment1 { start_extent = 0 extent_count = 1 type = \"striped\" stripe_count = 2 stripe_size = 4 stripes = [ \"pv0\", 0, \"pv0\", \"bad\" ] } } } }",
            // Non-string pv_name in striped segment
            "vg0 { extent_size = 8 physical_volumes { pv0 { pe_start = 32 } } logical_volumes { lv0 { segment1 { start_extent = 0 extent_count = 1 type = \"striped\" stripe_count = 2 stripe_size = 4 stripes = [ \"pv0\", 0, 42, 0 ] } } } }",
            // Missing stripes array on striped segment
            "vg0 { extent_size = 8 physical_volumes { pv0 { pe_start = 32 } } logical_volumes { lv0 { segment1 { start_extent = 0 extent_count = 1 type = \"striped\" stripe_count = 1 } } } }",
            // Non-integer stripe_count
            "vg0 { extent_size = 8 physical_volumes { pv0 { pe_start = 32 } } logical_volumes { lv0 { segment1 { start_extent = 0 extent_count = 1 type = \"striped\" stripe_count = \"one\" stripes = [ \"pv0\", 0 ] } } } }",
            // Non-integer stripe_size
            "vg0 { extent_size = 8 physical_volumes { pv0 { pe_start = 32 } } logical_volumes { lv0 { segment1 { start_extent = 0 extent_count = 1 type = \"striped\" stripe_count = 2 stripe_size = \"four\" stripes = [ \"pv0\", 0, \"pv0\", 1 ] } } } }",
        ];

        for (i, meta) in cases.iter().enumerate() {
            let img = build_lvm_with_custom_mda(meta.as_bytes(), 8192, 16 * 1024, 16 * 1024);
            let res = LvmContainer::open(ArchiveSource::from_bytes(format!("bad_{i}.lvm"), img));
            assert!(
                matches!(res, Err(ZiprError::CorruptHeader(_))),
                "case {i} must return CorruptHeader, got {:?}",
                res.err()
            );
        }

        // Missing pe_start with no PV header data area must fail instead of defaulting to 0.
        let mut no_data_img = build_lvm_with_custom_mda(
            b"vg0 { extent_size = 8 physical_volumes { pv0 {} } }",
            8192,
            16 * 1024,
            16 * 1024,
        );
        // Zero out data area 0 descriptor and recompute LABELONE CRC.
        no_data_img[512 + 72..512 + 88].fill(0);
        let crc = lvm2_crc32(&no_data_img[512 + 20..1024]);
        no_data_img[512 + 16..512 + 20].copy_from_slice(&crc.to_le_bytes());
        assert!(matches!(
            LvmContainer::open(ArchiveSource::from_bytes("no_pe_start.lvm", no_data_img)),
            Err(ZiprError::CorruptHeader(_))
        ));
    }

    #[test]
    fn lvm2_rejects_excessive_lvs_and_segment_runs() {
        let mut lv_meta = String::from(
            "vg0 {\nextent_size = 8\nphysical_volumes { pv0 { pe_start = 288 } }\nlogical_volumes {\n",
        );
        for i in 0..=MAX_LVM_LVS {
            lv_meta.push_str(&format!("l{i}{{}}\n"));
        }
        lv_meta.push_str("}\n}\n");
        let lv_img =
            build_lvm_with_custom_mda(lv_meta.as_bytes(), 128 * 1024, 144 * 1024, 16 * 1024);
        let err = LvmContainer::open(ArchiveSource::from_bytes("many_lvs.lvm", lv_img))
            .err()
            .expect("excessive LV count must fail");
        assert!(
            matches!(err, ZiprError::CorruptHeader(ref msg) if msg.contains("logical volume count")),
            "expected LV count error, got {err:?}"
        );

        // 1,025 segments * 256 runs/segment = 262,400 runs (> MAX_TOTAL_RUNS = 262,144).
        let pe_start_bytes = 256 * 1024 + 16 * 1024;
        let pe_start_sec = pe_start_bytes / 512;
        let mut run_meta = format!(
            "vg0 {{\nextent_size = 256\nphysical_volumes {{ pv0 {{ pe_start = {pe_start_sec} }} }}\nlogical_volumes {{\nlv0 {{\n"
        );
        for i in 0..1025 {
            run_meta.push_str(&format!(
                "segment{i} {{ start_extent = {i} extent_count = 1 type = \"striped\" stripe_count = 2 stripe_size = 1 stripes = [ \"pv0\", 0, \"pv0\", 0 ] }}\n"
            ));
        }
        run_meta.push_str("}\n}\n}\n");
        let run_img =
            build_lvm_with_custom_mda(run_meta.as_bytes(), 256 * 1024, pe_start_bytes, 64 * 1024);
        let err = LvmContainer::open(ArchiveSource::from_bytes("many_runs.lvm", run_img))
            .err()
            .expect("excessive segment run count must fail");
        assert!(
            matches!(err, ZiprError::CorruptHeader(ref msg) if msg.contains("segment run count")),
            "expected segment run count error, got {err:?}"
        );
    }
}
