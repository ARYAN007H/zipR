//! Clean-room streaming ECMA-167 UDF (Universal Disk Format) extraction parser.

use std::collections::HashSet;
use std::fs;
use std::io::{self, BufWriter, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use zipr_core::{
    ArchiveContainer, ArchiveSource, BombGuard, BombLimits, CodecId, DropCacheBufWriter,
    ExtractOptions, ExtractSummary, FormatId, ProgressUpdate, Result, VfsEntry, ZiprError,
    open_target_for_policy_checked, prepare_extract_targets, sanitize_extract_path,
    set_file_mtime_safe, set_file_permissions_safe,
};

const TAG_AVDP: u16 = 2;
const TAG_PARTITION_DESC: u16 = 5;
const TAG_LOGICAL_VOL_DESC: u16 = 6;
const TAG_TERMINATING_DESC: u16 = 8;
const TAG_FILE_SET_DESC: u16 = 256;
const TAG_FILE_ID_DESC: u16 = 257;
const TAG_ALLOC_EXTENT_DESC: u16 = 258;
const TAG_FILE_ENTRY: u16 = 261;
const TAG_EXT_FILE_ENTRY: u16 = 266;

const ICB_TYPE_DIR: u8 = 4;
const ICB_TYPE_FILE: u8 = 5;
const ICB_TYPE_SYMLINK: u8 = 12;

const AD_TYPE_SHORT: u16 = 0;
const AD_TYPE_LONG: u16 = 1;
const AD_TYPE_EXT: u16 = 2;
const AD_TYPE_INLINE: u16 = 3;

const FID_DELETED: u8 = 0x04;
const FID_PARENT: u8 = 0x08;

const UDF_MAX_DEPTH: usize = 64;
const UDF_MAX_ENTRIES: usize = 250_000;
const UDF_MAX_ALLOC_CHAIN: usize = 1024;
const UDF_MAX_SYMLINK_LEN: usize = 65_536;
const UDF_MAX_TOTAL_DIR_BYTES: usize = 64 * 1024 * 1024;
const UDF_MAX_TOTAL_SYMLINK_BYTES: usize = 8 * 1024 * 1024;
const MAX_IN_MEMORY_BYTES: usize = 256 * 1024 * 1024;
const STREAM_ZERO_BUF_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, Copy)]
struct PartitionInfo {
    number: u16,
    start_sector: u64,
    length_sectors: u64,
}

#[derive(Debug, Clone, Copy)]
struct LongAd {
    raw_len: u32,
    lbn: u32,
    part_ref: u16,
}

impl LongAd {
    fn from_bytes(buf: &[u8]) -> Self {
        Self {
            raw_len: u32::from_le_bytes(buf[0..4].try_into().expect("4")),
            lbn: u32::from_le_bytes(buf[4..8].try_into().expect("4")),
            part_ref: u16::from_le_bytes(buf[8..10].try_into().expect("2")),
        }
    }
    fn extent_len(self) -> u32 {
        self.raw_len & 0x3FFF_FFFF
    }
}

#[derive(Debug, Clone, Copy)]
struct UdfGeom {
    sector_size: usize,
    logical_block_size: usize,
    partition: PartitionInfo,
}

impl UdfGeom {
    fn block_offset(&self, part_ref: u16, lbn: u32) -> Result<usize> {
        if part_ref != 0 && part_ref != self.partition.number {
            return Err(ZiprError::UnsupportedFormat(format!(
                "UDF partition reference {part_ref} not found"
            )));
        }
        let part_base = self
            .partition
            .start_sector
            .checked_mul(self.sector_size as u64)
            .ok_or_else(|| ZiprError::CorruptHeader("UDF partition offset overflow".into()))?;
        let part_len = self
            .partition
            .length_sectors
            .checked_mul(self.sector_size as u64)
            .ok_or_else(|| ZiprError::CorruptHeader("UDF partition length overflow".into()))?;
        let rel = (lbn as u64)
            .checked_mul(self.logical_block_size as u64)
            .ok_or_else(|| ZiprError::CorruptHeader("UDF logical block offset overflow".into()))?;
        if part_len > 0 && rel >= part_len {
            return Err(ZiprError::CorruptHeader(format!(
                "UDF logical block {lbn} exceeds partition length"
            )));
        }
        let abs = part_base
            .checked_add(rel)
            .ok_or_else(|| ZiprError::CorruptHeader("UDF absolute offset overflow".into()))?;
        usize::try_from(abs)
            .map_err(|_| ZiprError::CorruptHeader("UDF offset exceeds address space".into()))
    }
}

#[derive(Debug, Clone)]
enum FileExtent {
    Inline(usize, usize),
    Mapped { offset: usize, len: usize },
    Sparse { len: u64 },
}

#[derive(Debug, Clone)]
struct UdfFileData {
    info_length: u64,
    extents: Vec<FileExtent>,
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

fn compute_udf_packed_size(data: &UdfFileData) -> u64 {
    let mut remaining = data.info_length;
    let mut phys_ranges = Vec::new();
    for ext in &data.extents {
        if remaining == 0 {
            break;
        }
        match *ext {
            FileExtent::Inline(off, len) | FileExtent::Mapped { offset: off, len } => {
                let take = remaining.min(len as u64);
                if take > 0 {
                    let start = off as u64;
                    phys_ranges.push((start, start.saturating_add(take)));
                }
                remaining -= take;
            }
            FileExtent::Sparse { len } => {
                remaining = remaining.saturating_sub(len.min(remaining));
            }
        }
    }
    unique_range_bytes(phys_ranges)
}

fn crc_itu_t(data: &[u8]) -> u16 {
    let mut crc = 0u16;
    for &b in data {
        crc ^= (b as u16) << 8;
        for _ in 0..8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

fn verify_tag(buf: &[u8], expected_tag_id: Option<u16>) -> Option<u16> {
    if buf.len() < 16 {
        return None;
    }
    let tag_id = u16::from_le_bytes([buf[0], buf[1]]);
    if let Some(exp) = expected_tag_id
        && tag_id != exp
    {
        return None;
    }
    let mut sum = 0u8;
    for (i, &b) in buf[..16].iter().enumerate() {
        if i != 4 {
            sum = sum.wrapping_add(b);
        }
    }
    if sum != buf[4] {
        return None;
    }
    let desc_crc = u16::from_le_bytes([buf[8], buf[9]]);
    let desc_crc_len = u16::from_le_bytes([buf[10], buf[11]]) as usize;
    if desc_crc_len > 0 {
        let end = 16usize.checked_add(desc_crc_len)?;
        if end > buf.len() {
            return None;
        }
        if crc_itu_t(&buf[16..end]) != desc_crc {
            return None;
        }
    }
    Some(tag_id)
}

fn decode_osta_cs0(raw: &[u8]) -> Result<String> {
    if raw.is_empty() {
        return Ok(String::new());
    }
    match raw[0] {
        8 => Ok(raw[1..].iter().map(|&b| b as char).collect()),
        16 => {
            let payload = &raw[1..];
            if payload.len() % 2 != 0 {
                return Err(ZiprError::CorruptHeader(
                    "UDF CS0 UTF-16BE string has odd byte length".into(),
                ));
            }
            let units: Vec<u16> = payload
                .chunks_exact(2)
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .collect();
            Ok(String::from_utf16_lossy(&units))
        }
        0 => Ok(String::new()),
        other => Err(ZiprError::CorruptHeader(format!(
            "unsupported UDF CS0 compression ID {other}"
        ))),
    }
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = m + if m > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn parse_udf_timestamp(buf: &[u8]) -> Option<i64> {
    if buf.len() < 12 {
        return None;
    }
    let year = i16::from_le_bytes([buf[2], buf[3]]) as i64;
    let month = buf[4] as i64;
    let day = buf[5] as i64;
    let hour = buf[6] as i64;
    let minute = buf[7] as i64;
    let second = buf[8] as i64;
    if !(1970..=2200).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let days = days_from_civil(year, month, day);
    let secs = days * 86_400 + hour * 3600 + minute * 60 + second;
    let type_and_tz = u16::from_le_bytes([buf[0], buf[1]]);
    let tz_raw = (type_and_tz & 0x0FFF) as i16;
    let tz_min = if tz_raw == -2047 || tz_raw == 2047 {
        0i64
    } else if (tz_raw & 0x0800) != 0 {
        (tz_raw | !0x0FFF) as i64
    } else {
        tz_raw as i64
    };
    Some(secs - tz_min.clamp(-720, 840) * 60)
}

fn detect_sector_size_and_avdp(bytes: &[u8]) -> Result<(usize, usize)> {
    for sector_size in [2048usize, 512usize, 4096usize] {
        let total_sectors = bytes.len() / sector_size;
        if total_sectors == 0 {
            continue;
        }
        let last = total_sectors - 1;
        let mut candidates = Vec::with_capacity(3);
        if total_sectors > 256 {
            candidates.push(256);
        }
        if last >= 256 && last - 256 != 256 {
            candidates.push(last - 256);
        }
        candidates.push(last);
        for sec in candidates {
            let off = match sec.checked_mul(sector_size) {
                Some(v) if v + sector_size <= bytes.len() => v,
                _ => continue,
            };
            if verify_tag(&bytes[off..off + sector_size], Some(TAG_AVDP)).is_some() {
                return Ok((sector_size, off));
            }
        }
    }
    Err(ZiprError::CorruptHeader(
        "UDF Anchor Volume Descriptor Pointer (Tag 2) not found".into(),
    ))
}

fn parse_mvds(bytes: &[u8], sector_size: usize, mvds_off: usize, mvds_len: usize) -> Result<(UdfGeom, LongAd)> {
    if mvds_len < sector_size {
        return Err(ZiprError::CorruptHeader(
            "UDF MVDS extent too small".into(),
        ));
    }
    let mvds_end = mvds_off
        .checked_add(mvds_len)
        .ok_or_else(|| ZiprError::CorruptHeader("UDF MVDS extent overflow".into()))?;
    if mvds_end > bytes.len() {
        return Err(ZiprError::CorruptHeader(
            "UDF MVDS extent extends beyond image".into(),
        ));
    }
    let mut partition: Option<PartitionInfo> = None;
    let mut logical_block_size: Option<usize> = None;
    let mut fsd_loc: Option<LongAd> = None;

    let mut pos = mvds_off;
    let mut visited_sectors = 0usize;
    while pos + sector_size <= mvds_end && visited_sectors < 1024 {
        visited_sectors += 1;
        let sec = &bytes[pos..pos + sector_size];
        let Some(tag_id) = verify_tag(sec, None) else {
            break;
        };
        match tag_id {
            TAG_TERMINATING_DESC => break,
            TAG_PARTITION_DESC => {
                if sec.len() >= 196 {
                    let number = u16::from_le_bytes(sec[22..24].try_into().expect("2"));
                    let start = u32::from_le_bytes(sec[188..192].try_into().expect("4")) as u64;
                    let length = u32::from_le_bytes(sec[192..196].try_into().expect("4")) as u64;
                    partition = Some(PartitionInfo {
                        number,
                        start_sector: start,
                        length_sectors: length,
                    });
                }
            }
            TAG_LOGICAL_VOL_DESC => {
                if sec.len() >= 264 {
                    let lbs = u32::from_le_bytes(sec[212..216].try_into().expect("4")) as usize;
                    if !(512..=32768).contains(&lbs) || !lbs.is_power_of_two() {
                        return Err(ZiprError::CorruptHeader(format!(
                            "invalid UDF logical block size {lbs}"
                        )));
                    }
                    logical_block_size = Some(lbs);
                    fsd_loc = Some(LongAd::from_bytes(&sec[248..264]));
                }
            }
            _ => {}
        }
        pos += sector_size;
    }

    let partition = partition.ok_or_else(|| {
        ZiprError::CorruptHeader("UDF Partition Descriptor (Tag 5) missing".into())
    })?;
    let logical_block_size = logical_block_size.ok_or_else(|| {
        ZiprError::CorruptHeader("UDF Logical Volume Descriptor (Tag 6) missing".into())
    })?;
    let fsd_loc = fsd_loc.ok_or_else(|| {
        ZiprError::CorruptHeader("UDF File Set Descriptor location missing".into())
    })?;

    Ok((
        UdfGeom {
            sector_size,
            logical_block_size,
            partition,
        },
        fsd_loc,
    ))
}

#[derive(Debug)]
struct ParsedFe {
    file_type: u8,
    permissions: u32,
    mtime: Option<i64>,
    data: UdfFileData,
}

fn parse_alloc_descs(
    bytes: &[u8],
    geom: &UdfGeom,
    ad_type: u16,
    initial_slice: &[u8],
    initial_abs_off: usize,
    default_part_ref: u16,
    info_length: u64,
) -> Result<Vec<FileExtent>> {
    if ad_type == AD_TYPE_INLINE {
        let len = info_length.min(initial_slice.len() as u64) as usize;
        return Ok(vec![FileExtent::Inline(initial_abs_off, len)]);
    }

    let mut extents = Vec::new();
    let mut visited_aed = HashSet::new();
    let mut cur_slice = initial_slice;
    let mut chain_hops = 0usize;

    'outer: loop {
        let mut pos = 0usize;
        let stride = match ad_type {
            AD_TYPE_SHORT => 8usize,
            AD_TYPE_LONG => 16usize,
            AD_TYPE_EXT => 20usize,
            other => {
                return Err(ZiprError::CorruptHeader(format!(
                    "invalid UDF allocation descriptor type {other}"
                )));
            }
        };
        while pos + stride <= cur_slice.len() {
            let ad = &cur_slice[pos..pos + stride];
            let (raw_len, lbn, part_ref) = match ad_type {
                AD_TYPE_SHORT => (
                    u32::from_le_bytes(ad[0..4].try_into().expect("4")),
                    u32::from_le_bytes(ad[4..8].try_into().expect("4")),
                    default_part_ref,
                ),
                AD_TYPE_LONG => (
                    u32::from_le_bytes(ad[0..4].try_into().expect("4")),
                    u32::from_le_bytes(ad[4..8].try_into().expect("4")),
                    u16::from_le_bytes(ad[8..10].try_into().expect("2")),
                ),
                AD_TYPE_EXT => (
                    u32::from_le_bytes(ad[0..4].try_into().expect("4")),
                    u32::from_le_bytes(ad[12..16].try_into().expect("4")),
                    u16::from_le_bytes(ad[16..18].try_into().expect("2")),
                ),
                _ => unreachable!(),
            };
            let ext_len = (raw_len & 0x3FFF_FFFF) as usize;
            let ext_type = (raw_len >> 30) as u8;
            if ext_len == 0 && ext_type == 0 {
                break 'outer;
            }
            match ext_type {
                0 => {
                    let off = geom.block_offset(part_ref, lbn)?;
                    let end = off
                        .checked_add(ext_len)
                        .ok_or_else(|| ZiprError::CorruptHeader("UDF extent overflow".into()))?;
                    if end > bytes.len() {
                        return Err(ZiprError::CorruptHeader(
                            "UDF extent extends beyond image".into(),
                        ));
                    }
                    extents.push(FileExtent::Mapped {
                        offset: off,
                        len: ext_len,
                    });
                }
                1 | 2 => {
                    extents.push(FileExtent::Sparse {
                        len: ext_len as u64,
                    });
                }
                3 => {
                    chain_hops += 1;
                    if chain_hops > UDF_MAX_ALLOC_CHAIN {
                        return Err(ZiprError::CorruptHeader(
                            "UDF Allocation Extent Descriptor chain limit exceeded".into(),
                        ));
                    }
                    if !visited_aed.insert((part_ref, lbn)) {
                        return Err(ZiprError::CorruptHeader(
                            "UDF Allocation Extent Descriptor cycle detected".into(),
                        ));
                    }
                    let aed_off = geom.block_offset(part_ref, lbn)?;
                    let aed_end = aed_off
                        .checked_add(ext_len)
                        .ok_or_else(|| ZiprError::CorruptHeader("UDF AED overflow".into()))?;
                    if aed_end > bytes.len() || ext_len < 24 {
                        return Err(ZiprError::CorruptHeader("UDF AED out of bounds".into()));
                    }
                    let aed = &bytes[aed_off..aed_end];
                    if verify_tag(aed, Some(TAG_ALLOC_EXTENT_DESC)).is_none() {
                        return Err(ZiprError::CorruptHeader(
                            "invalid UDF Allocation Extent Descriptor tag".into(),
                        ));
                    }
                    let ad_len = u32::from_le_bytes(aed[20..24].try_into().expect("4")) as usize;
                    let ad_end = 24usize
                        .checked_add(ad_len)
                        .ok_or_else(|| ZiprError::CorruptHeader("UDF AED len overflow".into()))?;
                    if ad_end > aed.len() {
                        return Err(ZiprError::CorruptHeader(
                            "UDF AED payload out of bounds".into(),
                        ));
                    }
                    cur_slice = &aed[24..ad_end];
                    continue 'outer;
                }
                _ => unreachable!(),
            }
            pos += stride;
        }
        break;
    }

    Ok(extents)
}

fn parse_file_entry(bytes: &[u8], geom: &UdfGeom, icb: LongAd) -> Result<ParsedFe> {
    let off = geom.block_offset(icb.part_ref, icb.lbn)?;
    let max_len = (icb.extent_len() as usize)
        .max(geom.logical_block_size)
        .min(bytes.len().saturating_sub(off));
    if max_len < 176 {
        return Err(ZiprError::CorruptHeader(
            "UDF File Entry truncated".into(),
        ));
    }
    let buf = &bytes[off..off + max_len];
    let tag_id = verify_tag(buf, None).ok_or_else(|| {
        ZiprError::CorruptHeader("UDF File Entry descriptor tag/CRC check failed".into())
    })?;
    let (mtime_off, ea_len_off, ad_len_off, ad_base) = match tag_id {
        TAG_FILE_ENTRY => (84usize, 168usize, 172usize, 176usize),
        TAG_EXT_FILE_ENTRY => {
            if buf.len() < 216 {
                return Err(ZiprError::CorruptHeader(
                    "UDF Extended File Entry truncated".into(),
                ));
            }
            (92usize, 208usize, 212usize, 216usize)
        }
        other => {
            return Err(ZiprError::CorruptHeader(format!(
                "expected UDF File Entry tag 261 or 266, got {other}"
            )));
        }
    };

    let file_type = buf[27];
    let icb_flags = u16::from_le_bytes([buf[34], buf[35]]);
    let ad_type = icb_flags & 0x07;
    let permissions = u32::from_le_bytes(buf[44..48].try_into().expect("4"));
    let info_length = u64::from_le_bytes(buf[56..64].try_into().expect("8"));
    let mtime = parse_udf_timestamp(&buf[mtime_off..mtime_off + 12]);
    let ea_len = u32::from_le_bytes(buf[ea_len_off..ea_len_off + 4].try_into().expect("4")) as usize;
    let ad_len = u32::from_le_bytes(buf[ad_len_off..ad_len_off + 4].try_into().expect("4")) as usize;
    let ad_start = ad_base
        .checked_add(ea_len)
        .ok_or_else(|| ZiprError::CorruptHeader("UDF allocation descriptor offset overflow".into()))?;
    let ad_end = ad_start
        .checked_add(ad_len)
        .ok_or_else(|| ZiprError::CorruptHeader("UDF allocation descriptor end overflow".into()))?;
    if ad_end > buf.len() {
        return Err(ZiprError::CorruptHeader(
            "UDF allocation descriptors extend beyond block".into(),
        ));
    }

    let extents = parse_alloc_descs(
        bytes,
        geom,
        ad_type,
        &buf[ad_start..ad_end],
        off + ad_start,
        icb.part_ref,
        info_length,
    )?;

    Ok(ParsedFe {
        file_type,
        permissions,
        mtime,
        data: UdfFileData {
            info_length,
            extents,
        },
    })
}

fn check_and_record_output(
    bomb_guard: &BombGuard,
    entry_name: &str,
    entry_packed: u64,
    archive_bytes: u64,
    chunk_len: u64,
    entry_written: &mut u64,
    archive_written: &mut Option<&mut u64>,
) -> Result<()> {
    *entry_written = entry_written.saturating_add(chunk_len);
    bomb_guard.record_bytes(chunk_len)?;
    bomb_guard.check_ratio(entry_name, *entry_written, entry_packed)?;
    if let Some(total) = archive_written.as_mut() {
        **total = total.saturating_add(chunk_len);
        bomb_guard.check_ratio(entry_name, **total, archive_bytes)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn stream_udf_data<W: Write + ?Sized>(
    bytes: &[u8],
    data: &UdfFileData,
    entry_name: &str,
    packed_size: u64,
    writer: &mut W,
    max_output: Option<u64>,
    mut archive_written: Option<&mut u64>,
    zero_buf: &[u8],
    bomb_guard: &BombGuard,
    cancel_flag: &AtomicBool,
) -> Result<u64> {
    let archive_bytes = bytes.len() as u64;
    let mut remaining = max_output.map_or(data.info_length, |lim| data.info_length.min(lim));
    let mut written = 0u64;
    for ext in &data.extents {
        if remaining == 0 {
            break;
        }
        match *ext {
            FileExtent::Inline(off, len) | FileExtent::Mapped { offset: off, len } => {
                if cancel_flag.load(Ordering::Relaxed) {
                    return Err(ZiprError::Cancelled);
                }
                let take = remaining.min(len as u64) as usize;
                let end = off
                    .checked_add(take)
                    .ok_or_else(|| ZiprError::CorruptHeader("UDF read overflow".into()))?;
                if end > bytes.len() {
                    return Err(ZiprError::CorruptHeader("UDF read out of bounds".into()));
                }
                check_and_record_output(
                    bomb_guard,
                    entry_name,
                    packed_size,
                    archive_bytes,
                    take as u64,
                    &mut written,
                    &mut archive_written,
                )?;
                writer.write_all(&bytes[off..end])?;
                remaining -= take as u64;
            }
            FileExtent::Sparse { len } => {
                let mut left = len.min(remaining);
                while left > 0 {
                    if cancel_flag.load(Ordering::Relaxed) {
                        return Err(ZiprError::Cancelled);
                    }
                    let take = left.min(zero_buf.len() as u64) as usize;
                    check_and_record_output(
                        bomb_guard,
                        entry_name,
                        packed_size,
                        archive_bytes,
                        take as u64,
                        &mut written,
                        &mut archive_written,
                    )?;
                    writer.write_all(&zero_buf[..take])?;
                    left -= take as u64;
                    remaining -= take as u64;
                }
            }
        }
    }
    if remaining > 0 {
        return Err(ZiprError::CorruptHeader(format!(
            "UDF entry '{entry_name}' extent map shorter than info_length ({written} < {})",
            data.info_length
        )));
    }
    Ok(written)
}

fn read_all_bounded(bytes: &[u8], data: &UdfFileData, cap: usize) -> Result<Vec<u8>> {
    if data.info_length > cap as u64 {
        return Err(ZiprError::CorruptHeader(format!(
            "UDF metadata/symlink size {} exceeds cap {cap}",
            data.info_length
        )));
    }
    let mut out = Vec::with_capacity((data.info_length as usize).min(64 * 1024));
    let zero_buf = [0u8; 4096];
    let guard = BombGuard::new(BombLimits::default());
    let cancel = AtomicBool::new(false);
    stream_udf_data(
        bytes,
        data,
        "udf_meta",
        compute_udf_packed_size(data),
        &mut out,
        None,
        None,
        &zero_buf,
        &guard,
        &cancel,
    )?;
    Ok(out)
}

fn parse_symlink_path_components(raw: &[u8]) -> Result<String> {
    let mut parts = Vec::new();
    let mut pos = 0usize;
    while pos + 4 <= raw.len() {
        let comp_type = raw[pos];
        let comp_len = raw[pos + 1] as usize;
        let end = pos
            .checked_add(4)
            .and_then(|v| v.checked_add(comp_len))
            .ok_or_else(|| ZiprError::CorruptHeader("UDF symlink component overflow".into()))?;
        if end > raw.len() {
            return Err(ZiprError::CorruptHeader(
                "UDF symlink path component truncated".into(),
            ));
        }
        match comp_type {
            1 | 2 => parts.push("/".to_string()),
            3 => parts.push("..".to_string()),
            4 => parts.push(".".to_string()),
            5 => parts.push(decode_osta_cs0(&raw[pos + 4..end])?),
            _ => {}
        }
        pos = end;
    }
    if parts.first().map(String::as_str) == Some("/") {
        Ok(format!("/{}", parts[1..].join("/")))
    } else {
        Ok(parts.join("/"))
    }
}

fn udf_perms_to_posix(perms: u32) -> u32 {
    let mut mode = 0u32;
    if (perms & 0x0001) != 0 { mode |= 0o004; } // OTHER R
    if (perms & 0x0002) != 0 { mode |= 0o002; } // OTHER W
    if (perms & 0x0004) != 0 { mode |= 0o001; } // OTHER X
    if (perms & 0x0020) != 0 { mode |= 0o040; } // GROUP R
    if (perms & 0x0040) != 0 { mode |= 0o020; } // GROUP W
    if (perms & 0x0080) != 0 { mode |= 0o010; } // GROUP X
    if (perms & 0x0400) != 0 { mode |= 0o400; } // USER R
    if (perms & 0x0800) != 0 { mode |= 0o200; } // USER W
    if (perms & 0x1000) != 0 { mode |= 0o100; } // USER X
    if mode == 0 { 0o644 } else { mode }
}

fn validate_child_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('\0')
        || name.contains('/')
        || name.contains('\\')
    {
        return Err(ZiprError::PathTraversal(
            format!("invalid UDF entry name: {name:?}").into(),
        ));
    }
    Ok(())
}

fn validate_entry_path(rel_path: &str) -> Result<()> {
    sanitize_extract_path(Path::new("/__zipr_udf_root__"), rel_path)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn walk_dir(
    bytes: &[u8],
    geom: &UdfGeom,
    dir_icb: LongAd,
    prefix: &str,
    depth: usize,
    visited_icbs: &mut HashSet<(u16, u32)>,
    total_dir_bytes: &mut usize,
    max_total_dir_bytes: usize,
    total_symlink_bytes: &mut usize,
    max_total_symlink_bytes: usize,
    entries: &mut Vec<VfsEntry>,
    files: &mut Vec<Option<UdfFileData>>,
) -> Result<()> {
    if depth > UDF_MAX_DEPTH {
        return Err(ZiprError::CorruptHeader(format!(
            "UDF directory nesting exceeded {UDF_MAX_DEPTH}"
        )));
    }
    if !visited_icbs.insert((dir_icb.part_ref, dir_icb.lbn)) {
        return Err(ZiprError::CorruptHeader(format!(
            "UDF directory cycle detected at ICB ({}, {})",
            dir_icb.part_ref, dir_icb.lbn
        )));
    }
    let dir_fe = parse_file_entry(bytes, geom, dir_icb)?;
    if dir_fe.file_type != ICB_TYPE_DIR {
        return Err(ZiprError::CorruptHeader(format!(
            "UDF directory ICB has unexpected file_type {}",
            dir_fe.file_type
        )));
    }
    let remaining_dir = max_total_dir_bytes.saturating_sub(*total_dir_bytes);
    if dir_fe.data.info_length > remaining_dir as u64 {
        return Err(ZiprError::CorruptHeader(format!(
            "UDF cumulative directory metadata bytes exceeded safety limit ({max_total_dir_bytes})"
        )));
    }
    let dir_bytes = read_all_bounded(bytes, &dir_fe.data, remaining_dir)?;
    *total_dir_bytes = total_dir_bytes.saturating_add(dir_bytes.len());

    let mut pos = 0usize;
    while pos + 38 <= dir_bytes.len() {
        let fid_buf = &dir_bytes[pos..];
        verify_tag(fid_buf, Some(TAG_FILE_ID_DESC)).ok_or_else(|| {
            ZiprError::CorruptHeader("invalid UDF File Identifier Descriptor (Tag 257)".into())
        })?;
        let characteristics = fid_buf[18];
        let file_id_len = fid_buf[19] as usize;
        let child_icb = LongAd::from_bytes(&fid_buf[20..36]);
        let impl_use_len = u16::from_le_bytes([fid_buf[36], fid_buf[37]]) as usize;
        let rec_unpadded = 38usize
            .checked_add(impl_use_len)
            .and_then(|v| v.checked_add(file_id_len))
            .ok_or_else(|| ZiprError::CorruptHeader("UDF FID length overflow".into()))?;
        let rec_len = (rec_unpadded
            .checked_add(3)
            .ok_or_else(|| ZiprError::CorruptHeader("UDF FID padding overflow".into()))?)
            & !3;
        if rec_len > fid_buf.len() {
            return Err(ZiprError::CorruptHeader(
                "UDF File Identifier Descriptor truncated".into(),
            ));
        }

        if (characteristics & (FID_PARENT | FID_DELETED)) == 0 && file_id_len > 0 {
            let name_start = 38 + impl_use_len;
            let name = decode_osta_cs0(&fid_buf[name_start..name_start + file_id_len])?;
            validate_child_name(&name)?;
            if entries.len() >= UDF_MAX_ENTRIES {
                return Err(ZiprError::CorruptHeader(format!(
                    "UDF entry count exceeded safety limit ({UDF_MAX_ENTRIES})"
                )));
            }
            let full_path = if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            };
            validate_entry_path(&full_path)?;

            let child_fe = parse_file_entry(bytes, geom, child_icb)?;
            let id = entries.len() as u64;
            let posix_mode = udf_perms_to_posix(child_fe.permissions);
            match child_fe.file_type {
                ICB_TYPE_DIR => {
                    let mut e = VfsEntry::from_raw_path(id, &full_path, true);
                    e.permissions = Some(posix_mode);
                    e.modified_unix = child_fe.mtime;
                    e.codec = CodecId::Filesystem;
                    entries.push(e);
                    files.push(None);
                    walk_dir(
                        bytes,
                        geom,
                        child_icb,
                        &full_path,
                        depth + 1,
                        visited_icbs,
                        total_dir_bytes,
                        max_total_dir_bytes,
                        total_symlink_bytes,
                        max_total_symlink_bytes,
                        entries,
                        files,
                    )?;
                }
                ICB_TYPE_FILE => {
                    let packed_size = compute_udf_packed_size(&child_fe.data);
                    let mut e = VfsEntry::from_raw_path(id, &full_path, false);
                    e.size = child_fe.data.info_length;
                    e.packed_size = packed_size;
                    e.permissions = Some(posix_mode);
                    e.modified_unix = child_fe.mtime;
                    e.codec = CodecId::Filesystem;
                    entries.push(e);
                    files.push(Some(child_fe.data));
                }
                ICB_TYPE_SYMLINK => {
                    if child_fe.data.info_length > UDF_MAX_SYMLINK_LEN as u64 {
                        return Err(ZiprError::CorruptHeader(format!(
                            "UDF metadata/symlink size {} exceeds cap {UDF_MAX_SYMLINK_LEN}",
                            child_fe.data.info_length
                        )));
                    }
                    let next_sym = total_symlink_bytes
                        .checked_add(child_fe.data.info_length as usize)
                        .ok_or_else(|| {
                            ZiprError::CorruptHeader("UDF cumulative symlink size overflow".into())
                        })?;
                    if next_sym > max_total_symlink_bytes {
                        return Err(ZiprError::CorruptHeader(format!(
                            "UDF cumulative symlink target bytes ({next_sym}) exceeded safety limit ({max_total_symlink_bytes})"
                        )));
                    }
                    *total_symlink_bytes = next_sym;
                    let raw_target = read_all_bounded(bytes, &child_fe.data, UDF_MAX_SYMLINK_LEN)?;
                    let target = parse_symlink_path_components(&raw_target)?;
                    let mut e = VfsEntry::from_raw_path(id, &full_path, false);
                    e.is_symlink = true;
                    e.symlink_target = Some(target);
                    e.size = child_fe.data.info_length;
                    e.permissions = Some(posix_mode);
                    e.modified_unix = child_fe.mtime;
                    e.codec = CodecId::Filesystem;
                    entries.push(e);
                    files.push(None);
                }
                _ => {}
            }
        }

        pos += rec_len;
    }

    Ok(())
}

pub struct UdfContainer {
    source: ArchiveSource,
    entries: Vec<VfsEntry>,
    files: Vec<Option<UdfFileData>>,
}

impl UdfContainer {
    pub fn open(source: ArchiveSource) -> Result<Self> {
        Self::open_with_budgets(source, UDF_MAX_TOTAL_DIR_BYTES, UDF_MAX_TOTAL_SYMLINK_BYTES)
    }

    fn open_with_budgets(
        source: ArchiveSource,
        max_total_dir_bytes: usize,
        max_total_symlink_bytes: usize,
    ) -> Result<Self> {
        let bytes = source.as_bytes();
        let (sector_size, avdp_off) = detect_sector_size_and_avdp(bytes)?;
        let avdp = &bytes[avdp_off..avdp_off + sector_size];
        let mvds_len = u32::from_le_bytes(avdp[16..20].try_into().expect("4")) as usize;
        let mvds_loc = u32::from_le_bytes(avdp[20..24].try_into().expect("4")) as usize;
        let mvds_off = mvds_loc
            .checked_mul(sector_size)
            .ok_or_else(|| ZiprError::CorruptHeader("UDF MVDS sector offset overflow".into()))?;
        let (geom, fsd_loc) = parse_mvds(bytes, sector_size, mvds_off, mvds_len)?;

        let fsd_off = geom.block_offset(fsd_loc.part_ref, fsd_loc.lbn)?;
        let fsd_len = (fsd_loc.extent_len() as usize)
            .max(geom.logical_block_size)
            .min(bytes.len().saturating_sub(fsd_off));
        if fsd_len < 416 {
            return Err(ZiprError::CorruptHeader(
                "UDF File Set Descriptor (Tag 256) truncated".into(),
            ));
        }
        let fsd = &bytes[fsd_off..fsd_off + fsd_len];
        verify_tag(fsd, Some(TAG_FILE_SET_DESC)).ok_or_else(|| {
            ZiprError::CorruptHeader("invalid UDF File Set Descriptor (Tag 256)".into())
        })?;
        let root_icb = LongAd::from_bytes(&fsd[400..416]);

        let mut visited_icbs = HashSet::new();
        let mut total_dir_bytes = 0usize;
        let mut total_symlink_bytes = 0usize;
        let mut entries = Vec::new();
        let mut files = Vec::new();
        walk_dir(
            bytes,
            &geom,
            root_icb,
            "",
            0,
            &mut visited_icbs,
            &mut total_dir_bytes,
            max_total_dir_bytes,
            &mut total_symlink_bytes,
            max_total_symlink_bytes,
            &mut entries,
            &mut files,
        )?;
        Ok(Self {
            source,
            entries,
            files,
        })
    }
}

impl ArchiveContainer for UdfContainer {
    fn format(&self) -> FormatId {
        FormatId::Udf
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
        let data = self
            .files
            .get(idx)
            .and_then(|o| o.as_ref())
            .ok_or_else(|| ZiprError::EntryNotFound(entry_id.to_string()))?;
        let cap_u64 = max_bytes.map_or(data.info_length, |m| data.info_length.min(m as u64));
        if cap_u64 > MAX_IN_MEMORY_BYTES as u64 {
            return Err(ZiprError::Codec {
                codec: "UDF".into(),
                message: format!(
                    "entry exceeds {} MiB in-memory limit; use extract_to",
                    MAX_IN_MEMORY_BYTES / (1024 * 1024)
                ),
            });
        }
        if cap_u64 == 0 {
            return Ok(Vec::new());
        }
        let mut buf = Vec::with_capacity((cap_u64 as usize).min(64 * 1024));
        let zero_len = STREAM_ZERO_BUF_BYTES.min((cap_u64 as usize).max(4096));
        let zero_buf = vec![0u8; zero_len];
        let guard = BombGuard::new(BombLimits::default());
        let cancel = AtomicBool::new(false);
        stream_udf_data(
            self.source.as_bytes(),
            data,
            &entry.path,
            entry.packed_size,
            &mut buf,
            Some(cap_u64),
            None,
            &zero_buf,
            &guard,
            &cancel,
        )?;
        Ok(buf)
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
        let data = self
            .files
            .get(idx)
            .and_then(|o| o.as_ref())
            .ok_or_else(|| ZiprError::EntryNotFound(entry_id.to_string()))?;
        let guard = BombGuard::new(*limits);
        guard.record_file()?;
        let zero_buf = vec![0u8; STREAM_ZERO_BUF_BYTES];
        stream_udf_data(
            self.source.as_bytes(),
            data,
            &entry.path,
            entry.packed_size,
            out,
            None,
            None,
            &zero_buf,
            &guard,
            cancel,
        )
    }

    fn verify_all(&self, _password: Option<&str>) -> Result<(u64, u64)> {
        let zero_buf = vec![0u8; STREAM_ZERO_BUF_BYTES];
        let guard = BombGuard::new(BombLimits::default());
        let cancel = AtomicBool::new(false);
        let mut files = 0u64;
        let mut total_bytes = 0u64;
        let mut archive_written = 0u64;
        for (idx, entry) in self.entries.iter().enumerate() {
            if entry.is_dir || entry.is_symlink {
                continue;
            }
            if let Some(data) = self.files.get(idx).and_then(|o| o.as_ref()) {
                guard.record_file()?;
                let n = stream_udf_data(
                    self.source.as_bytes(),
                    data,
                    &entry.path,
                    entry.packed_size,
                    &mut io::sink(),
                    None,
                    Some(&mut archive_written),
                    &zero_buf,
                    &guard,
                    &cancel,
                )?;
                files += 1;
                total_bytes = total_bytes.saturating_add(n);
            }
        }
        Ok((files, total_bytes))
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
        let mut archive_written = 0u64;
        let bomb_guard = BombGuard::new(options.bomb_limits);
        let zero_buf = vec![0u8; STREAM_ZERO_BUF_BYTES];

        for (entry, target_ref) in &file_targets {
            if options.cancel_flag.load(Ordering::Relaxed) {
                return Err(ZiprError::Cancelled);
            }
            let idx = usize::try_from(entry.id)
                .map_err(|_| ZiprError::EntryNotFound(entry.id.to_string()))?;
            let data = self
                .files
                .get(idx)
                .and_then(|o| o.as_ref())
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
                stream_udf_data(
                    self.source.as_bytes(),
                    data,
                    &entry.path,
                    entry.packed_size,
                    &mut writer,
                    None,
                    Some(&mut archive_written),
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
            if needs_fchmod && let Some(mode) = req_mode {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn stamp_tag(buf: &mut [u8], tag_id: u16, loc: u32, crc_len: usize) {
        buf[0..2].copy_from_slice(&tag_id.to_le_bytes());
        buf[2..4].copy_from_slice(&2u16.to_le_bytes());
        let crc = if crc_len > 0 {
            crc_itu_t(&buf[16..16 + crc_len])
        } else {
            0
        };
        buf[8..10].copy_from_slice(&crc.to_le_bytes());
        buf[10..12].copy_from_slice(&(crc_len as u16).to_le_bytes());
        buf[12..16].copy_from_slice(&loc.to_le_bytes());
        let mut sum = 0u8;
        for (i, &b) in buf[..16].iter().enumerate() {
            if i != 4 {
                sum = sum.wrapping_add(b);
            }
        }
        buf[4] = sum;
    }

    fn write_long_ad(buf: &mut [u8], raw_len: u32, lbn: u32, part: u16) {
        buf[0..4].copy_from_slice(&raw_len.to_le_bytes());
        buf[4..8].copy_from_slice(&lbn.to_le_bytes());
        buf[8..10].copy_from_slice(&part.to_le_bytes());
    }

    fn write_short_ad(buf: &mut [u8], raw_len: u32, lbn: u32) {
        buf[0..4].copy_from_slice(&raw_len.to_le_bytes());
        buf[4..8].copy_from_slice(&lbn.to_le_bytes());
    }

    fn cs0_latin1(s: &str) -> Vec<u8> {
        let mut v = vec![8u8];
        v.extend_from_slice(s.as_bytes());
        v
    }

    fn cs0_utf16be(s: &str) -> Vec<u8> {
        let mut v = vec![16u8];
        for u in s.encode_utf16() {
            v.extend_from_slice(&u.to_be_bytes());
        }
        v
    }

    fn make_fid(name_cs0: &[u8], characteristics: u8, icb_lbn: u32, loc: u32) -> Vec<u8> {
        let unpadded = 38 + name_cs0.len();
        let total = (unpadded + 3) & !3;
        let mut buf = vec![0u8; total];
        buf[18] = characteristics;
        buf[19] = name_cs0.len() as u8;
        write_long_ad(&mut buf[20..36], 2048, icb_lbn, 0);
        buf[38..38 + name_cs0.len()].copy_from_slice(name_cs0);
        stamp_tag(&mut buf, TAG_FILE_ID_DESC, loc, total - 16);
        buf
    }

    fn make_fe(file_type: u8, ad_type: u16, info_len: u64, ad_bytes: &[u8], loc: u32, extended: bool) -> Vec<u8> {
        let base = if extended { 216 } else { 176 };
        let mut buf = vec![0u8; 2048];
        buf[27] = file_type;
        buf[34..36].copy_from_slice(&ad_type.to_le_bytes());
        buf[44..48].copy_from_slice(&0x14A5u32.to_le_bytes());
        buf[56..64].copy_from_slice(&info_len.to_le_bytes());
        buf[base - 4..base].copy_from_slice(&(ad_bytes.len() as u32).to_le_bytes());
        buf[base..base + ad_bytes.len()].copy_from_slice(ad_bytes);
        stamp_tag(&mut buf, if extended { TAG_EXT_FILE_ENTRY } else { TAG_FILE_ENTRY }, loc, base + ad_bytes.len() - 16);
        buf
    }

    fn build_sample_udf() -> Vec<u8> {
        let sec = 2048usize;
        let part_start = 264usize;
        let mut img = vec![0u8; (part_start + 16) * sec];

        // Sector 17: NSR02 BEA/NSR marker for detect.rs
        img[0x8801..0x8806].copy_from_slice(b"NSR02");

        // AVDP at sector 256 -> MVDS at sector 32 len 4*2048
        let avdp = &mut img[256 * sec..257 * sec];
        avdp[16..20].copy_from_slice(&((4 * sec) as u32).to_le_bytes());
        avdp[20..24].copy_from_slice(&32u32.to_le_bytes());
        stamp_tag(avdp, TAG_AVDP, 256, 496);

        // MVDS sector 32: Partition Descriptor
        let pd = &mut img[32 * sec..33 * sec];
        pd[22..24].copy_from_slice(&0u16.to_le_bytes());
        pd[188..192].copy_from_slice(&(part_start as u32).to_le_bytes());
        pd[192..196].copy_from_slice(&16u32.to_le_bytes());
        stamp_tag(pd, TAG_PARTITION_DESC, 32, 496);

        // MVDS sector 33: Logical Volume Descriptor -> FSD at LBN 0
        let lvd = &mut img[33 * sec..34 * sec];
        lvd[212..216].copy_from_slice(&(sec as u32).to_le_bytes());
        write_long_ad(&mut lvd[248..264], sec as u32, 0, 0);
        stamp_tag(lvd, TAG_LOGICAL_VOL_DESC, 33, 496);

        // MVDS sector 34: Terminating Descriptor
        stamp_tag(&mut img[34 * sec..35 * sec], TAG_TERMINATING_DESC, 34, 0);

        // LBN 0: File Set Descriptor -> Root ICB at LBN 1
        let fsd = &mut img[part_start * sec..(part_start + 1) * sec];
        write_long_ad(&mut fsd[400..416], sec as u32, 1, 0);
        stamp_tag(fsd, TAG_FILE_SET_DESC, 0, 496);

        // Root directory FIDs (parent + inline.txt + sparse.bin + deleted + café.txt)
        let mut root_fids = Vec::new();
        root_fids.extend(make_fid(&[], FID_PARENT, 1, 1));
        root_fids.extend(make_fid(&cs0_latin1("inline.txt"), 0, 2, 1));
        root_fids.extend(make_fid(&cs0_utf16be("café.bin"), 0, 3, 1));
        root_fids.extend(make_fid(&cs0_latin1("gone.txt"), FID_DELETED, 99, 1));
        let root_fe = make_fe(ICB_TYPE_DIR, AD_TYPE_INLINE, root_fids.len() as u64, &root_fids, 1, true);
        img[(part_start + 1) * sec..(part_start + 2) * sec].copy_from_slice(&root_fe);

        // LBN 2: inline regular file
        let inline_data = b"hello udf inline!";
        let fe_inline = make_fe(ICB_TYPE_FILE, AD_TYPE_INLINE, inline_data.len() as u64, inline_data, 2, false);
        img[(part_start + 2) * sec..(part_start + 3) * sec].copy_from_slice(&fe_inline);

        // LBN 3: ShortAD file with data at LBN 4 (6 bytes) + sparse extent (10 bytes)
        let mut ads = [0u8; 16];
        write_short_ad(&mut ads[0..8], 6, 4);
        write_short_ad(&mut ads[8..16], (2u32 << 30) | 10, 0);
        let fe_sparse = make_fe(ICB_TYPE_FILE, AD_TYPE_SHORT, 16, &ads, 3, true);
        img[(part_start + 3) * sec..(part_start + 4) * sec].copy_from_slice(&fe_sparse);
        img[(part_start + 4) * sec..(part_start + 4) * sec + 6].copy_from_slice(b"ABCDEF");

        img
    }

    #[test]
    fn udf_roundtrip_extract_verify_and_write() {
        let img = build_sample_udf();
        let container = UdfContainer::open(ArchiveSource::from_bytes("disc.udf", img)).unwrap();
        assert_eq!(container.format(), FormatId::Udf);
        assert_eq!(container.entries().len(), 2);

        let e_inline = container.entries().iter().find(|e| e.path == "inline.txt").unwrap();
        assert_eq!(e_inline.packed_size, 17);
        assert_eq!(
            container.read_entry_bytes(e_inline.id, None, None).unwrap(),
            b"hello udf inline!"
        );

        let e_sparse = container.entries().iter().find(|e| e.path == "café.bin").unwrap();
        assert_eq!(e_sparse.size, 16);
        assert_eq!(e_sparse.packed_size, 6);
        let mut expected = b"ABCDEF".to_vec();
        expected.extend_from_slice(&[0u8; 10]);
        assert_eq!(
            container.read_entry_bytes(e_sparse.id, None, None).unwrap(),
            expected
        );

        let mut streamed = Vec::new();
        assert_eq!(
            container
                .write_entry_to(e_sparse.id, None, &BombLimits::default(), None, &mut streamed)
                .unwrap(),
            16
        );
        assert_eq!(streamed, expected);
        assert_eq!(container.verify_all(None).unwrap(), (2, 17 + 16));

        let tmp = tempfile::tempdir().unwrap();
        let sum = container.extract_to(&ExtractOptions::new(tmp.path()), None).unwrap();
        assert_eq!(sum.files_extracted, 2);
        assert_eq!(fs::read(tmp.path().join("inline.txt")).unwrap(), b"hello udf inline!");
        assert_eq!(fs::read(tmp.path().join("café.bin")).unwrap(), expected);
    }

    #[test]
    fn udf_rejects_corrupt_tag_and_cycle() {
        let mut bad = build_sample_udf();
        bad[256 * 2048 + 4] ^= 0x55;
        assert!(matches!(
            UdfContainer::open(ArchiveSource::from_bytes("bad.udf", bad)),
            Err(ZiprError::CorruptHeader(_))
        ));

        let mut cyc = build_sample_udf();
        let sec = 2048usize;
        let part_start = 264usize;
        let mut fids = Vec::new();
        fids.extend(make_fid(&cs0_latin1("self"), 0, 1, 1));
        let root_fe = make_fe(ICB_TYPE_DIR, AD_TYPE_INLINE, fids.len() as u64, &fids, 1, true);
        cyc[(part_start + 1) * sec..(part_start + 2) * sec].copy_from_slice(&root_fe);
        assert!(matches!(
            UdfContainer::open(ArchiveSource::from_bytes("cyc.udf", cyc)),
            Err(ZiprError::CorruptHeader(_))
        ));

        let mut trav = build_sample_udf();
        let mut trav_fids = Vec::new();
        trav_fids.extend(make_fid(&cs0_latin1("../evil"), 0, 2, 1));
        let trav_fe = make_fe(ICB_TYPE_DIR, AD_TYPE_INLINE, trav_fids.len() as u64, &trav_fids, 1, true);
        trav[(part_start + 1) * sec..(part_start + 2) * sec].copy_from_slice(&trav_fe);
        assert!(matches!(
            UdfContainer::open(ArchiveSource::from_bytes("trav.udf", trav)),
            Err(ZiprError::PathTraversal(_))
        ));
    }

    #[test]
    fn udf_rejects_short_extent_and_sparse_bomb() {
        let sec = 2048usize;
        let part_start = 264usize;

        // Short extent: info_length = 100 but only 6 bytes mapped.
        let mut short_img = build_sample_udf();
        let mut short_ads = [0u8; 8];
        write_short_ad(&mut short_ads[0..8], 6, 4);
        let fe_short = make_fe(ICB_TYPE_FILE, AD_TYPE_SHORT, 100, &short_ads, 3, true);
        short_img[(part_start + 3) * sec..(part_start + 4) * sec].copy_from_slice(&fe_short);
        let c_short = UdfContainer::open(ArchiveSource::from_bytes("short.udf", short_img)).unwrap();
        let e_short = c_short.entries().iter().find(|e| e.path == "café.bin").unwrap();
        assert!(matches!(
            c_short.read_entry_bytes(e_short.id, None, None),
            Err(ZiprError::CorruptHeader(ref m)) if m.contains("shorter than info_length")
        ));
        assert!(matches!(
            c_short.write_entry_to(e_short.id, None, &BombLimits::default(), None, &mut Vec::new()),
            Err(ZiprError::CorruptHeader(ref m)) if m.contains("shorter than info_length")
        ));
        assert!(matches!(
            c_short.verify_all(None),
            Err(ZiprError::CorruptHeader(ref m)) if m.contains("shorter than info_length")
        ));
        let tmp = tempfile::tempdir().unwrap();
        assert!(matches!(
            c_short.extract_to(&ExtractOptions::new(tmp.path()), None),
            Err(ZiprError::CorruptHeader(ref m)) if m.contains("shorter than info_length")
        ));
        assert!(!tmp.path().join("café.bin").exists());

        // Sparse bomb: 40 MiB sparse extent has packed_size = 0 and triggers BombGuard.
        let bomb_size = 40 * 1024 * 1024u64;
        let mut bomb_img = build_sample_udf();
        let mut bomb_ads = [0u8; 8];
        write_short_ad(&mut bomb_ads[0..8], (2u32 << 30) | (bomb_size as u32), 0);
        let fe_bomb = make_fe(ICB_TYPE_FILE, AD_TYPE_SHORT, bomb_size, &bomb_ads, 3, true);
        bomb_img[(part_start + 3) * sec..(part_start + 4) * sec].copy_from_slice(&fe_bomb);
        let c_bomb = UdfContainer::open(ArchiveSource::from_bytes("bomb.udf", bomb_img)).unwrap();
        let e_bomb = c_bomb.entries().iter().find(|e| e.path == "café.bin").unwrap();
        assert_eq!(e_bomb.size, bomb_size);
        assert_eq!(e_bomb.packed_size, 0);
        assert!(matches!(
            c_bomb.verify_all(None),
            Err(ZiprError::CorruptHeader(ref m)) if m.contains("decompression bomb")
        ));
        assert!(matches!(
            c_bomb.read_entry_bytes(e_bomb.id, None, None),
            Err(ZiprError::CorruptHeader(ref m)) if m.contains("decompression bomb")
        ));
    }

    #[test]
    fn udf_rejects_shared_directory_dag_and_metadata_caps() {
        let sec = 2048usize;
        let part_start = 264usize;

        // Diamond DAG: root -> d1 -> shared (LBN 5), root -> d2 -> shared (LBN 5).
        let mut dag = build_sample_udf();
        let mut root_fids = Vec::new();
        root_fids.extend(make_fid(&cs0_latin1("d1"), 0, 5, 1));
        root_fids.extend(make_fid(&cs0_latin1("d2"), 0, 5, 1));
        let root_fe = make_fe(
            ICB_TYPE_DIR,
            AD_TYPE_INLINE,
            root_fids.len() as u64,
            &root_fids,
            1,
            true,
        );
        dag[(part_start + 1) * sec..(part_start + 2) * sec].copy_from_slice(&root_fe);
        let shared_fids = make_fid(&cs0_latin1("leaf.txt"), 0, 2, 5);
        let shared_fe = make_fe(
            ICB_TYPE_DIR,
            AD_TYPE_INLINE,
            shared_fids.len() as u64,
            &shared_fids,
            5,
            true,
        );
        dag[(part_start + 5) * sec..(part_start + 6) * sec].copy_from_slice(&shared_fe);

        let err = UdfContainer::open(ArchiveSource::from_bytes("dag.udf", dag))
            .err()
            .expect("shared directory DAG must fail");
        assert!(err.to_string().contains("cycle"), "{err}");

        // Cumulative directory metadata bytes cap.
        let sample = build_sample_udf();
        let err = UdfContainer::open_with_budgets(
            ArchiveSource::from_bytes("dir_cap.udf", sample),
            16,
            UDF_MAX_TOTAL_SYMLINK_BYTES,
        )
        .err()
        .expect("cumulative dir byte cap must fail");
        assert!(err.to_string().contains("cumulative directory"), "{err}");

        // Cumulative symlink bytes cap.
        let mut sym_img = build_sample_udf();
        let mut sym_fids = Vec::new();
        sym_fids.extend(make_fid(&cs0_latin1("s1"), 0, 5, 1));
        sym_fids.extend(make_fid(&cs0_latin1("s2"), 0, 6, 1));
        let sym_root_fe = make_fe(
            ICB_TYPE_DIR,
            AD_TYPE_INLINE,
            sym_fids.len() as u64,
            &sym_fids,
            1,
            true,
        );
        sym_img[(part_start + 1) * sec..(part_start + 2) * sec].copy_from_slice(&sym_root_fe);
        let mut sym_comp = vec![5u8, 5u8, 0u8, 0u8];
        sym_comp.extend_from_slice(&cs0_latin1("test"));
        for lbn in [5u32, 6u32] {
            let fe_sym = make_fe(
                ICB_TYPE_SYMLINK,
                AD_TYPE_INLINE,
                sym_comp.len() as u64,
                &sym_comp,
                lbn,
                true,
            );
            sym_img[(part_start + lbn as usize) * sec..(part_start + lbn as usize + 1) * sec]
                .copy_from_slice(&fe_sym);
        }
        let err = UdfContainer::open_with_budgets(
            ArchiveSource::from_bytes("sym_cap.udf", sym_img),
            UDF_MAX_TOTAL_DIR_BYTES,
            sym_comp.len() + 1,
        )
        .err()
        .expect("cumulative symlink byte cap must fail");
        assert!(err.to_string().contains("cumulative symlink"), "{err}");
    }

    #[test]
    fn udf_verify_all_and_extract_block_shared_bomb() {
        let sec = 2048usize;
        let part_start = 264usize;
        let entry_size = 16 * 1024 * 1024u64;

        let mut img = build_sample_udf();
        let mut root_fids = Vec::new();
        for i in 0..10u32 {
            let name = format!("f{i}.bin");
            root_fids.extend(make_fid(&cs0_latin1(&name), 0, 3, 1));
        }
        let root_fe = make_fe(
            ICB_TYPE_DIR,
            AD_TYPE_INLINE,
            root_fids.len() as u64,
            &root_fids,
            1,
            true,
        );
        img[(part_start + 1) * sec..(part_start + 2) * sec].copy_from_slice(&root_fe);

        let mut bomb_ads = [0u8; 8];
        write_short_ad(&mut bomb_ads[0..8], (2u32 << 30) | (entry_size as u32), 0);
        let fe_bomb = make_fe(ICB_TYPE_FILE, AD_TYPE_SHORT, entry_size, &bomb_ads, 3, true);
        img[(part_start + 3) * sec..(part_start + 4) * sec].copy_from_slice(&fe_bomb);

        let c = UdfContainer::open(ArchiveSource::from_bytes("shared_bomb.udf", img)).unwrap();
        assert_eq!(c.entries().len(), 10);
        // Each entry is 16 MiB (< 32 MiB default ratio_check_min_bytes), while 10x16 MiB = 160 MiB
        // exceeds 250x the ~560 KiB source image.
        assert!(matches!(
            c.verify_all(None),
            Err(ZiprError::CorruptHeader(ref m)) if m.contains("decompression bomb")
        ));

        let tmp = tempfile::tempdir().unwrap();
        let mut opts = ExtractOptions::new(tmp.path().join("out"));
        opts.bomb_limits = BombLimits {
            max_compression_ratio: Some(10.0),
            ratio_check_min_bytes: 20 * 1024 * 1024,
            ..Default::default()
        };
        assert!(matches!(
            c.extract_to(&opts, None),
            Err(ZiprError::CorruptHeader(ref m)) if m.contains("decompression bomb")
        ));
        assert!(!opts.dest_dir.join("f9.bin").exists());
    }

    #[test]
    fn udf_read_entry_bytes_stops_early_at_cap() {
        let sec = 2048usize;
        let part_start = 264usize;

        let mut short_img = build_sample_udf();
        let mut short_ads = [0u8; 8];
        write_short_ad(&mut short_ads[0..8], 6, 4);
        let fe_short = make_fe(ICB_TYPE_FILE, AD_TYPE_SHORT, 100, &short_ads, 3, true);
        short_img[(part_start + 3) * sec..(part_start + 4) * sec].copy_from_slice(&fe_short);
        let c_short = UdfContainer::open(ArchiveSource::from_bytes("short.udf", short_img)).unwrap();
        let e_short = c_short.entries().iter().find(|e| e.path == "café.bin").unwrap();
        assert_eq!(
            c_short.read_entry_bytes(e_short.id, None, Some(0)).unwrap(),
            Vec::<u8>::new()
        );
        assert_eq!(
            c_short.read_entry_bytes(e_short.id, None, Some(4)).unwrap(),
            b"ABCD"
        );
        assert!(matches!(
            c_short.read_entry_bytes(e_short.id, None, Some(16)),
            Err(ZiprError::CorruptHeader(ref m)) if m.contains("shorter than info_length")
        ));
        assert!(matches!(
            c_short.read_entry_bytes(e_short.id, None, None),
            Err(ZiprError::CorruptHeader(ref m)) if m.contains("shorter than info_length")
        ));

        let bomb_size = 40 * 1024 * 1024u64;
        let mut bomb_img = build_sample_udf();
        let mut bomb_ads = [0u8; 8];
        write_short_ad(&mut bomb_ads[0..8], (2u32 << 30) | (bomb_size as u32), 0);
        let fe_bomb = make_fe(ICB_TYPE_FILE, AD_TYPE_SHORT, bomb_size, &bomb_ads, 3, true);
        bomb_img[(part_start + 3) * sec..(part_start + 4) * sec].copy_from_slice(&fe_bomb);
        let c_bomb = UdfContainer::open(ArchiveSource::from_bytes("bomb.udf", bomb_img)).unwrap();
        let e_bomb = c_bomb.entries().iter().find(|e| e.path == "café.bin").unwrap();
        assert_eq!(
            c_bomb.read_entry_bytes(e_bomb.id, None, Some(16)).unwrap(),
            vec![0u8; 16]
        );
        assert!(matches!(
            c_bomb.read_entry_bytes(u64::MAX, None, None),
            Err(ZiprError::EntryNotFound(_))
        ));
    }
}
