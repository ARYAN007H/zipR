use std::io::{BufWriter, Write};
use std::path::Path;

use flate2::{Compress, Compression as FlateLevel};
use rayon::prelude::*;
use zipr_codecs::{compress_raw_deflate_into, crc32_hash};
use zipr_core::{Result, ZiprError, open_or_replace_safe_file};
use zipr_format::ZiprInputFile;

const LOCAL_FILE_SIG: u32 = 0x0403_4B50;
const CENTRAL_FILE_SIG: u32 = 0x0201_4B50;
const EOCD_SIG: u32 = 0x0605_4B50;
const ZIP64_EOCD_SIG: u32 = 0x0606_4B50;
const ZIP64_LOCATOR_SIG: u32 = 0x0706_4B50;
const ZIP64_EXTRA_ID: u16 = 0x0001;

const METHOD_STORE: u16 = 0;
const METHOD_DEFLATE: u16 = 8;
const FLAG_UTF8: u16 = 1 << 11;

struct PreparedZipEntry {
    name_bytes: Vec<u8>,
    method: u16,
    crc32: u32,
    raw_size: u64,
    packed_bytes: Vec<u8>,
    external_attr: u32,
    dos_time: u16,
    dos_date: u16,
}

/// Converts a Unix timestamp (seconds since 1970-01-01 UTC) into DOS `(time, date)` fields,
/// clamping pre-1980 or out-of-range timestamps to the valid DOS epoch (1980-01-01 00:00:00).
fn unix_to_dos_datetime(unix_secs: Option<i64>) -> (u16, u16) {
    let secs = unix_secs.unwrap_or(1_704_067_200).max(315_532_800); // default 2024-01-01, min 1980-01-01
    let days = secs / 86_400;
    let sod = secs % 86_400;
    let hour = (sod / 3_600) as u16;
    let minute = ((sod % 3_600) / 60) as u16;
    let second = ((sod % 60) / 2) as u16;
    // Howard Hinnant civil_from_days algorithm (exact UTC Gregorian date).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u16;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u16;
    let year = (y + i64::from(month <= 2)).clamp(1980, 2107) as u16;
    let dos_time = (hour << 11) | (minute << 5) | second;
    let dos_date = ((year - 1980) << 9) | (month << 5) | day;
    (dos_time, dos_date)
}

/// Parallel PKZIP writer using Rayon + SIMD `zlib-rs` raw Deflate across all CPU cores.
/// Automatically falls back to STORE when Deflate does not shrink an entry, and writes
/// Zip64 records transparently whenever archive size/offset exceeds 4 GiB.
pub fn write_zip_parallel(dest: &Path, inputs: &[ZiprInputFile], level: u32) -> Result<u64> {
    let flate_level = FlateLevel::new(level.clamp(1, 9));
    let prepared: Vec<PreparedZipEntry> = inputs
        .par_iter()
        .map_init(
            || {
                (
                    Compress::new(flate_level, false),
                    Vec::<u8>::with_capacity(64 * 1024),
                )
            },
            |(comp, scratch), item| -> Result<PreparedZipEntry> {
                let mut path = zipr_core::normalize_vfs_path(&item.vfs_path);
                if item.is_dir {
                    if !path.ends_with('/') {
                        path.push('/');
                    }
                    let ext_attr = ((item.permissions.unwrap_or(0o755) & 0o777) << 16) | 0x10;
                    let (dos_time, dos_date) = unix_to_dos_datetime(item.modified_unix);
                    return Ok(PreparedZipEntry {
                        name_bytes: path.into_bytes(),
                        method: METHOD_STORE,
                        crc32: 0,
                        raw_size: 0,
                        packed_bytes: Vec::new(),
                        external_attr: ext_attr,
                        dos_time,
                        dos_date,
                    });
                }

                let raw = &item.data;
                let crc32 = crc32_hash(raw);
                let raw_size = raw.len() as u64;
                let (method, packed_bytes) = if raw.is_empty() {
                    (METHOD_STORE, Vec::new())
                } else {
                    compress_raw_deflate_into(raw, comp, scratch)?;
                    if scratch.len() < raw.len() {
                        (METHOD_DEFLATE, scratch.clone())
                    } else {
                        (METHOD_STORE, raw.to_vec())
                    }
                };
                let ext_attr = (item.permissions.unwrap_or(0o644) & 0o777) << 16;
                let (dos_time, dos_date) = unix_to_dos_datetime(item.modified_unix);

                Ok(PreparedZipEntry {
                    name_bytes: path.into_bytes(),
                    method,
                    crc32,
                    raw_size,
                    packed_bytes,
                    external_attr: ext_attr,
                    dos_time,
                    dos_date,
                })
            },
        )
        .collect::<Result<Vec<_>>>()?;

    let file = open_or_replace_safe_file(dest)?.ok_or_else(|| {
        ZiprError::PathTraversal(dest.to_path_buf())
    })?;
    let mut w = BufWriter::with_capacity(4 * 1024 * 1024, file);
    let mut offset: u64 = 0;

    struct CentralMeta<'a> {
        entry: &'a PreparedZipEntry,
        local_offset: u64,
    }
    let mut central = Vec::with_capacity(prepared.len());

    for entry in &prepared {
        if entry.name_bytes.len() > u16::MAX as usize {
            return Err(ZiprError::Codec {
                codec: "ZIP".into(),
                message: "entry path exceeds 64 KiB ZIP limit".into(),
            });
        }
        let packed_len = entry.packed_bytes.len() as u64;
        let need_zip64_local =
            entry.raw_size >= u32::MAX as u64 || packed_len >= u32::MAX as u64;
        let version_needed: u16 = if need_zip64_local { 45 } else { 20 };

        let extra_len: u16 = if need_zip64_local { 20 } else { 0 };
        let lfh_comp = if need_zip64_local {
            u32::MAX
        } else {
            packed_len as u32
        };
        let lfh_raw = if need_zip64_local {
            u32::MAX
        } else {
            entry.raw_size as u32
        };

        let local_offset = offset;
        central.push(CentralMeta {
            entry,
            local_offset,
        });

        let mut hdr = [0u8; 30];
        hdr[0..4].copy_from_slice(&LOCAL_FILE_SIG.to_le_bytes());
        hdr[4..6].copy_from_slice(&version_needed.to_le_bytes());
        hdr[6..8].copy_from_slice(&FLAG_UTF8.to_le_bytes());
        hdr[8..10].copy_from_slice(&entry.method.to_le_bytes());
        hdr[10..12].copy_from_slice(&entry.dos_time.to_le_bytes());
        hdr[12..14].copy_from_slice(&entry.dos_date.to_le_bytes());
        hdr[14..18].copy_from_slice(&entry.crc32.to_le_bytes());
        hdr[18..22].copy_from_slice(&lfh_comp.to_le_bytes());
        hdr[22..26].copy_from_slice(&lfh_raw.to_le_bytes());
        hdr[26..28].copy_from_slice(&(entry.name_bytes.len() as u16).to_le_bytes());
        hdr[28..30].copy_from_slice(&extra_len.to_le_bytes());
        w.write_all(&hdr)?;
        w.write_all(&entry.name_bytes)?;
        if need_zip64_local {
            let mut z64 = [0u8; 20];
            z64[0..2].copy_from_slice(&ZIP64_EXTRA_ID.to_le_bytes());
            z64[2..4].copy_from_slice(&16u16.to_le_bytes());
            z64[4..12].copy_from_slice(&entry.raw_size.to_le_bytes());
            z64[12..20].copy_from_slice(&packed_len.to_le_bytes());
            w.write_all(&z64)?;
        }
        if !entry.packed_bytes.is_empty() {
            w.write_all(&entry.packed_bytes)?;
        }

        offset += 30 + entry.name_bytes.len() as u64 + extra_len as u64 + packed_len;
    }

    let cd_offset = offset;
    let mut cd_buf = Vec::with_capacity(central.len() * 84);
    let version_made_by: u16 = (3 << 8) | 20;

    for meta in &central {
        let e = meta.entry;
        let packed_len = e.packed_bytes.len() as u64;
        let need_raw = e.raw_size >= u32::MAX as u64;
        let need_comp = packed_len >= u32::MAX as u64;
        let need_off = meta.local_offset >= u32::MAX as u64;
        let need_z64 = need_raw || need_comp || need_off;

        let z64_len =
            (usize::from(need_raw) + usize::from(need_comp) + usize::from(need_off)) * 8;
        let extra_len: u16 = if need_z64 { (4 + z64_len) as u16 } else { 0 };
        let version_needed: u16 = if need_z64 { 45 } else { 20 };

        let mut cdh = [0u8; 46];
        cdh[0..4].copy_from_slice(&CENTRAL_FILE_SIG.to_le_bytes());
        cdh[4..6].copy_from_slice(&version_made_by.to_le_bytes());
        cdh[6..8].copy_from_slice(&version_needed.to_le_bytes());
        cdh[8..10].copy_from_slice(&FLAG_UTF8.to_le_bytes());
        cdh[10..12].copy_from_slice(&e.method.to_le_bytes());
        cdh[12..14].copy_from_slice(&e.dos_time.to_le_bytes());
        cdh[14..16].copy_from_slice(&e.dos_date.to_le_bytes());
        cdh[16..20].copy_from_slice(&e.crc32.to_le_bytes());
        cdh[20..24]
            .copy_from_slice(&if need_comp { u32::MAX } else { packed_len as u32 }.to_le_bytes());
        cdh[24..28]
            .copy_from_slice(&if need_raw { u32::MAX } else { e.raw_size as u32 }.to_le_bytes());
        cdh[28..30].copy_from_slice(&(e.name_bytes.len() as u16).to_le_bytes());
        cdh[30..32].copy_from_slice(&extra_len.to_le_bytes());
        cdh[38..42].copy_from_slice(&e.external_attr.to_le_bytes());
        cdh[42..46].copy_from_slice(
            &if need_off {
                u32::MAX
            } else {
                meta.local_offset as u32
            }
            .to_le_bytes(),
        );
        cd_buf.extend_from_slice(&cdh);
        cd_buf.extend_from_slice(&e.name_bytes);
        if need_z64 {
            cd_buf.extend_from_slice(&ZIP64_EXTRA_ID.to_le_bytes());
            cd_buf.extend_from_slice(&(z64_len as u16).to_le_bytes());
            if need_raw {
                cd_buf.extend_from_slice(&e.raw_size.to_le_bytes());
            }
            if need_comp {
                cd_buf.extend_from_slice(&packed_len.to_le_bytes());
            }
            if need_off {
                cd_buf.extend_from_slice(&meta.local_offset.to_le_bytes());
            }
        }
    }
    let cd_size = cd_buf.len() as u64;
    w.write_all(&cd_buf)?;

    let total_entries = central.len() as u64;
    let need_z64_eocd =
        total_entries >= u16::MAX as u64 || cd_size >= u32::MAX as u64 || cd_offset >= u32::MAX as u64;

    let mut end_offset = cd_offset + cd_size;

    if need_z64_eocd {
        let z64_eocd_offset = end_offset;
        w.write_all(&ZIP64_EOCD_SIG.to_le_bytes())?;
        w.write_all(&44u64.to_le_bytes())?; // remaining size
        w.write_all(&((3u16 << 8) | 45u16).to_le_bytes())?;
        w.write_all(&45u16.to_le_bytes())?;
        w.write_all(&0u32.to_le_bytes())?;
        w.write_all(&0u32.to_le_bytes())?;
        w.write_all(&total_entries.to_le_bytes())?;
        w.write_all(&total_entries.to_le_bytes())?;
        w.write_all(&cd_size.to_le_bytes())?;
        w.write_all(&cd_offset.to_le_bytes())?;

        w.write_all(&ZIP64_LOCATOR_SIG.to_le_bytes())?;
        w.write_all(&0u32.to_le_bytes())?;
        w.write_all(&z64_eocd_offset.to_le_bytes())?;
        w.write_all(&1u32.to_le_bytes())?;

        end_offset += 56 + 20;
    }

    let eocd_count = total_entries.min(u16::MAX as u64) as u16;
    let eocd_cd_size = cd_size.min(u32::MAX as u64) as u32;
    let eocd_cd_offset = cd_offset.min(u32::MAX as u64) as u32;

    w.write_all(&EOCD_SIG.to_le_bytes())?;
    w.write_all(&0u16.to_le_bytes())?;
    w.write_all(&0u16.to_le_bytes())?;
    w.write_all(&eocd_count.to_le_bytes())?;
    w.write_all(&eocd_count.to_le_bytes())?;
    w.write_all(&eocd_cd_size.to_le_bytes())?;
    w.write_all(&eocd_cd_offset.to_le_bytes())?;
    w.write_all(&0u16.to_le_bytes())?; // comment len
    w.flush()?;

    Ok(end_offset + 22)
}
