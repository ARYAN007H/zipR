use std::fs::File;
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use flate2::{Compress, Compression as FlateLevel, FlushCompress, Status};
use rayon::prelude::*;
use zipr_codecs::{WinZipAes256Encryptor, compress_raw_deflate_into, crc32_hash};
use zipr_core::vfs::create_atomic_temp_file;
use zipr_core::{Result, ZiprError};
use zipr_format::ZiprInputFile;

const LOCAL_FILE_SIG: u32 = 0x0403_4B50;
const CENTRAL_FILE_SIG: u32 = 0x0201_4B50;
const EOCD_SIG: u32 = 0x0605_4B50;
const ZIP64_EOCD_SIG: u32 = 0x0606_4B50;
const ZIP64_LOCATOR_SIG: u32 = 0x0706_4B50;
const ZIP64_EXTRA_ID: u16 = 0x0001;
const WINZIP_AES_EXTRA_ID: u16 = 0x9901;

const METHOD_STORE: u16 = 0;
const METHOD_DEFLATE: u16 = 8;
const METHOD_AES: u16 = 99;
const FLAG_ENCRYPTED: u16 = 1 << 0;
const FLAG_UTF8: u16 = 1 << 11;
const AE2_VENDOR_VERSION: u16 = 2;
const AE2_STRENGTH_AES256: u8 = 3;

fn encode_ae2_extra(actual_method: u16) -> [u8; 11] {
    let mut out = [0u8; 11];
    out[0..2].copy_from_slice(&WINZIP_AES_EXTRA_ID.to_le_bytes());
    out[2..4].copy_from_slice(&7u16.to_le_bytes());
    out[4..6].copy_from_slice(&AE2_VENDOR_VERSION.to_le_bytes());
    out[6..8].copy_from_slice(b"AE");
    out[8] = AE2_STRENGTH_AES256;
    out[9..11].copy_from_slice(&actual_method.to_le_bytes());
    out
}

fn encrypt_zip_payload(password: &str, mut payload: Vec<u8>) -> Result<Vec<u8>> {
    let mut enc = WinZipAes256Encryptor::new(password)?;
    let mut out = Vec::with_capacity(16 + 2 + payload.len() + 10);
    out.extend_from_slice(enc.salt());
    out.extend_from_slice(enc.pw_verify());
    enc.encrypt_in_place(&mut payload);
    out.extend_from_slice(&payload);
    out.extend_from_slice(&enc.finalize_auth_tag());
    Ok(out)
}

fn write_maybe_encrypted<W: Write>(
    w: &mut W,
    aes: Option<&mut WinZipAes256Encryptor>,
    data: &mut [u8],
) -> Result<()> {
    if let Some(enc) = aes {
        enc.encrypt_in_place(data);
    }
    w.write_all(data)?;
    Ok(())
}

struct PreparedZipEntry {
    name_bytes: Vec<u8>,
    method: u16,
    aes_method: Option<u16>,
    crc32: u32,
    raw_size: u64,
    packed_bytes: Vec<u8>,
    external_attr: u32,
    dos_time: u16,
    dos_date: u16,
}

/// Lightweight central-directory metadata kept after an entry's payload has been streamed to disk.
struct CentralRecord {
    name_bytes: Vec<u8>,
    method: u16,
    aes_method: Option<u16>,
    crc32: u32,
    raw_size: u64,
    packed_size: u64,
    external_attr: u32,
    dos_time: u16,
    dos_date: u16,
    local_offset: u64,
}

/// On-disk source entry for bounded-memory parallel ZIP archive creation.
#[derive(Debug, Clone)]
pub struct ZipPackSource {
    pub source_path: PathBuf,
    pub vfs_path: String,
    pub is_dir: bool,
    pub size: u64,
    pub modified_unix: Option<i64>,
    pub permissions: Option<u32>,
}

struct CountingWriter<W> {
    inner: W,
    written: u64,
}

impl<W: Write> Write for CountingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.written += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

struct CountingEncryptingWriter<'a, W: Write> {
    inner: &'a mut W,
    aes: &'a mut WinZipAes256Encryptor,
    scratch: Vec<u8>,
    bytes_written: u64,
}

impl<'a, W: Write> CountingEncryptingWriter<'a, W> {
    fn new(inner: &'a mut W, aes: &'a mut WinZipAes256Encryptor) -> Self {
        Self {
            inner,
            aes,
            scratch: vec![0u8; 64 * 1024],
            bytes_written: 0,
        }
    }
}

impl<W: Write> Write for CountingEncryptingWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut written = 0usize;
        for chunk in buf.chunks(self.scratch.len()) {
            let n = chunk.len();
            self.scratch[..n].copy_from_slice(chunk);
            self.aes.encrypt_in_place(&mut self.scratch[..n]);
            self.inner.write_all(&self.scratch[..n])?;
            self.bytes_written = self.bytes_written.saturating_add(n as u64);
            written += n;
        }
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

const SMALL_FILE_THRESHOLD: u64 = 8 * 1024 * 1024;
const BATCH_TARGET_BYTES: usize = 32 * 1024 * 1024;
const TIGHT_BATCH_TARGET_BYTES: usize = 4 * 1024 * 1024;
const STREAM_BUF_SIZE: usize = 1024 * 1024;
const PARALLEL_DEFLATE_BLOCK_BYTES: usize = 1024 * 1024;
const TRIAL_DEFLATE_BYTES: usize = 64 * 1024;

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
                    let ext_attr = ((0o040000u32 | (item.permissions.unwrap_or(0o755) & 0o777)) << 16) | 0x10;
                    let (dos_time, dos_date) = unix_to_dos_datetime(item.modified_unix);
                    return Ok(PreparedZipEntry {
                        name_bytes: path.into_bytes(),
                        method: METHOD_STORE,
                        aes_method: None,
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
                let ext_attr = (0o100000u32 | (item.permissions.unwrap_or(0o644) & 0o777)) << 16;
                let (dos_time, dos_date) = unix_to_dos_datetime(item.modified_unix);

                Ok(PreparedZipEntry {
                    name_bytes: path.into_bytes(),
                    method,
                    aes_method: None,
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

    // Stage into a sibling temp file and atomically rename only after complete success.
    // `dest_guard` is declared before `w` so errors close the handle before unlinking.
    let (file, dest_guard, _) = create_atomic_temp_file(dest, None)?;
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
        let name_len_u16 = u16::try_from(entry.name_bytes.len()).map_err(|_| {
            ZiprError::CorruptHeader(format!(
                "ZIP entry name exceeds 65535 bytes: {}",
                entry.name_bytes.len()
            ))
        })?;
        hdr[26..28].copy_from_slice(&name_len_u16.to_le_bytes());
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
    let records: Vec<CentralRecord> = central
        .iter()
        .map(|meta| CentralRecord {
            name_bytes: meta.entry.name_bytes.clone(),
            method: meta.entry.method,
            aes_method: meta.entry.aes_method,
            crc32: meta.entry.crc32,
            raw_size: meta.entry.raw_size,
            packed_size: meta.entry.packed_bytes.len() as u64,
            external_attr: meta.entry.external_attr,
            dos_time: meta.entry.dos_time,
            dos_date: meta.entry.dos_date,
            local_offset: meta.local_offset,
        })
        .collect();
    let total = write_central_directory_and_eocd(&mut w, &records, cd_offset)?;
    let file = w.into_inner().map_err(|e| e.into_error())?;
    dest_guard.commit(file, true)?;
    Ok(total)
}

/// Writes the ZIP Central Directory, optional Zip64 EOCD + Locator, and EOCD.
/// Returns the total archive size in bytes.
fn write_central_directory_and_eocd<W: Write>(
    w: &mut W,
    central: &[CentralRecord],
    cd_offset: u64,
) -> Result<u64> {
    let mut cd_buf = Vec::with_capacity(central.len() * 84);
    let version_made_by: u16 = (3 << 8) | 20;

    for e in central {
        let packed_len = e.packed_size;
        let need_raw = e.raw_size >= u32::MAX as u64;
        let need_comp = packed_len >= u32::MAX as u64;
        let need_off = e.local_offset >= u32::MAX as u64;
        let need_z64 = need_raw || need_comp || need_off;

        let z64_len =
            (usize::from(need_raw) + usize::from(need_comp) + usize::from(need_off)) * 8;
        let aes_len: usize = if e.aes_method.is_some() { 11 } else { 0 };
        let extra_len: u16 = ((if need_z64 { 4 + z64_len } else { 0 }) + aes_len) as u16;
        let version_needed: u16 = if e.aes_method.is_some() {
            51
        } else if need_z64 {
            45
        } else {
            20
        };
        let flags: u16 = if e.aes_method.is_some() {
            FLAG_UTF8 | FLAG_ENCRYPTED
        } else {
            FLAG_UTF8
        };

        let mut cdh = [0u8; 46];
        cdh[0..4].copy_from_slice(&CENTRAL_FILE_SIG.to_le_bytes());
        cdh[4..6].copy_from_slice(&version_made_by.to_le_bytes());
        cdh[6..8].copy_from_slice(&version_needed.to_le_bytes());
        cdh[8..10].copy_from_slice(&flags.to_le_bytes());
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
                e.local_offset as u32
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
                cd_buf.extend_from_slice(&e.local_offset.to_le_bytes());
            }
        }
        if let Some(actual_method) = e.aes_method {
            cd_buf.extend_from_slice(&encode_ae2_extra(actual_method));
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

fn write_prepared_entry<W: Write>(
    w: &mut W,
    entry: PreparedZipEntry,
    offset: &mut u64,
    central: &mut Vec<CentralRecord>,
) -> Result<()> {
    if entry.name_bytes.len() > u16::MAX as usize {
        return Err(ZiprError::Codec {
            codec: "ZIP".into(),
            message: "entry path exceeds 64 KiB ZIP limit".into(),
        });
    }
    let packed_len = entry.packed_bytes.len() as u64;
    let need_zip64_local = entry.raw_size >= u32::MAX as u64 || packed_len >= u32::MAX as u64;
    let aes_len: u16 = if entry.aes_method.is_some() { 11 } else { 0 };
    let version_needed: u16 = if entry.aes_method.is_some() {
        51
    } else if need_zip64_local {
        45
    } else {
        20
    };
    let flags: u16 = if entry.aes_method.is_some() {
        FLAG_UTF8 | FLAG_ENCRYPTED
    } else {
        FLAG_UTF8
    };
    let extra_len: u16 = (if need_zip64_local { 20 } else { 0 }) + aes_len;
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

    let local_offset = *offset;
    let mut hdr = [0u8; 30];
    hdr[0..4].copy_from_slice(&LOCAL_FILE_SIG.to_le_bytes());
    hdr[4..6].copy_from_slice(&version_needed.to_le_bytes());
    hdr[6..8].copy_from_slice(&flags.to_le_bytes());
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
    if let Some(actual_method) = entry.aes_method {
        w.write_all(&encode_ae2_extra(actual_method))?;
    }
    if !entry.packed_bytes.is_empty() {
        w.write_all(&entry.packed_bytes)?;
    }

    *offset += 30 + entry.name_bytes.len() as u64 + extra_len as u64 + packed_len;
    central.push(CentralRecord {
        name_bytes: entry.name_bytes,
        method: entry.method,
        aes_method: entry.aes_method,
        crc32: entry.crc32,
        raw_size: entry.raw_size,
        packed_size: packed_len,
        external_attr: entry.external_attr,
        dos_time: entry.dos_time,
        dos_date: entry.dos_date,
        local_offset,
    });
    Ok(())
}

/// Reads up to `buf.len()` bytes from `file`, looping over short reads; returns < buf.len() only at EOF.
fn read_chunk(file: &mut File, buf: &mut [u8]) -> io::Result<usize> {
    let mut got = 0usize;
    while got < buf.len() {
        let n = file.read(&mut buf[got..])?;
        if n == 0 {
            break;
        }
        got += n;
    }
    Ok(got)
}

/// Reads + compresses a batch of small (<= 8 MiB) files in parallel using reusable
/// per-worker read/compress buffers (avoiding `fs::read`'s redundant `fstat` and per-file
/// heap clones), returning ready-to-write entries and recycling output buffers via `pool`.
fn prepare_small_batch(
    batch: &[&ZipPackSource],
    level: u32,
    password: Option<&str>,
    pool_rx: &flume::Receiver<Vec<u8>>,
) -> Result<Vec<PreparedZipEntry>> {
    let flate_level = FlateLevel::new(level.clamp(1, 9));
    batch
        .par_iter()
        .map_init(
            || {
                (
                    Compress::new(flate_level, false),
                    Vec::<u8>::with_capacity(64 * 1024),
                    Vec::<u8>::with_capacity(64 * 1024),
                )
            },
            |(comp, read_buf, scratch), src| -> Result<PreparedZipEntry> {
                read_buf.clear();
                let mut f = File::open(&src.source_path)?;
                let hinted = usize::try_from(src.size).unwrap_or(0);
                if hinted > 0 && hinted <= SMALL_FILE_THRESHOLD as usize {
                    read_buf.resize(hinted, 0);
                    let got = read_chunk(&mut f, read_buf)?;
                    read_buf.truncate(got);
                    if got == hinted {
                        // Fast check if file grew concurrently after metadata walk
                        let mut probe = [0u8; 1];
                        if f.read(&mut probe)? > 0 {
                            read_buf.push(probe[0]);
                            f.read_to_end(read_buf)?;
                        }
                    }
                } else {
                    f.read_to_end(read_buf)?;
                }
                let path = zipr_core::normalize_vfs_path(&src.vfs_path);
                let raw_size = read_buf.len() as u64;
                let (actual_method, payload) = if read_buf.is_empty() {
                    (METHOD_STORE, Vec::new())
                } else {
                    compress_raw_deflate_into(read_buf, comp, scratch)?;
                    if scratch.len() < read_buf.len() {
                        let mut out_buf = pool_rx.try_recv().unwrap_or_default();
                        out_buf.clear();
                        out_buf.extend_from_slice(scratch);
                        (METHOD_DEFLATE, out_buf)
                    } else {
                        let mut out_buf = pool_rx.try_recv().unwrap_or_default();
                        out_buf.clear();
                        out_buf.extend_from_slice(read_buf);
                        (METHOD_STORE, out_buf)
                    }
                };
                let (method, aes_method, crc32, packed_bytes) = if let Some(pw) = password {
                    let enc = encrypt_zip_payload(pw, payload)?;
                    (METHOD_AES, Some(actual_method), 0u32, enc)
                } else {
                    (actual_method, None, crc32_hash(read_buf), payload)
                };
                let ext_attr = (0o100000u32 | (src.permissions.unwrap_or(0o644) & 0o777)) << 16;
                let (dos_time, dos_date) = unix_to_dos_datetime(src.modified_unix);
                Ok(PreparedZipEntry {
                    name_bytes: path.into_bytes(),
                    method,
                    aes_method,
                    crc32,
                    raw_size,
                    packed_bytes,
                    external_attr: ext_attr,
                    dos_time,
                    dos_date,
                })
            },
        )
        .collect::<Result<Vec<_>>>()
}

/// Streams a large (> 8 MiB) on-disk file directly into the archive in 256 KiB chunks.
/// A trial Deflate over the first 64 KiB picks Deflate vs STORE; the Local File Header
/// always reserves a 20-byte Zip64 extra field which is patched in-place after streaming,
/// so files of any size (4 GiB, 20 GiB, ...) never require re-shifting archive bytes.

/// Compress one independent raw-Deflate block suitable for concatenation into a
/// single RFC 1951 stream. Non-final blocks flush with `FlushCompress::Sync` so the
/// next block starts byte-aligned; the final block terminates with `FlushCompress::Finish`.
fn compress_independent_deflate_block(
    block: &[u8],
    is_last: bool,
    comp: &mut Compress,
    out: &mut Vec<u8>,
) -> Result<()> {
    comp.reset();
    out.clear();
    out.reserve(block.len() + 64);
    let mut in_pos = 0usize;
    let flush = if is_last {
        FlushCompress::Finish
    } else {
        FlushCompress::Sync
    };
    loop {
        if out.len() == out.capacity() {
            out.reserve((block.len() - in_pos).max(64 * 1024) + 64);
        }
        let before_in = comp.total_in() as usize;
        let before_out = out.len();
        let status = comp
            .compress_vec(&block[in_pos..], out, flush)
            .map_err(|e| ZiprError::Codec {
                codec: "Deflate".into(),
                message: e.to_string(),
            })?;
        in_pos = comp.total_in() as usize;
        if is_last {
            if status == Status::StreamEnd {
                break;
            }
        } else if in_pos == block.len()
            && out.len() < out.capacity()
            && out.ends_with(&[0x00, 0x00, 0xff, 0xff])
        {
            break;
        }
        if in_pos == before_in && out.len() == before_out && out.len() < out.capacity() {
            break;
        }
    }
    Ok(())
}

/// Parallel bounded-memory raw Deflate encoder for large (> 8 MiB) files.
/// Splits input into 1 MiB independent blocks compressed in Rayon batches capped at
/// 4–16 MiB, combining per-block CRC32 digests in order via GF(2) `Hasher::combine`.
fn stream_large_file_deflate_parallel(
    file: &mut File,
    first_buf: &[u8],
    w: &mut BufWriter<File>,
    hasher: &mut crc32fast::Hasher,
    raw_size: &mut u64,
    level: u32,
    mut aes: Option<&mut WinZipAes256Encryptor>,
) -> Result<u64> {
    let flate_level = FlateLevel::new(level.clamp(1, 9));
    let batch_blocks = (rayon::current_num_threads() * 2).clamp(4, 16);
    let mut packed_total = 0u64;

    let mut next_block = first_buf.to_vec();
    let mut eof = first_buf.len() < STREAM_BUF_SIZE;
    if !eof {
        // Fill the initial block up to PARALLEL_DEFLATE_BLOCK_BYTES.
        let need = PARALLEL_DEFLATE_BLOCK_BYTES.saturating_sub(next_block.len());
        if need > 0 {
            let start = next_block.len();
            next_block.resize(start + need, 0);
            let n = read_chunk(file, &mut next_block[start..])?;
            next_block.truncate(start + n);
            if n < need {
                eof = true;
            }
        }
    }

    let mut batch: Vec<Vec<u8>> = Vec::with_capacity(batch_blocks);
    let mut spare_pool: Vec<Vec<u8>> = Vec::with_capacity(batch_blocks);
    // Reuse zlib-rs `Compress` contexts across ALL batches instead of allocating
    // `batch_blocks` hash tables per megabyte (cuts RSS from >300 MiB to ~20 MiB).
    let comp_pool: std::sync::Mutex<Vec<Compress>> =
        std::sync::Mutex::new(Vec::with_capacity(batch_blocks));
    let mut out_pool: Vec<Vec<u8>> = Vec::with_capacity(batch_blocks);

    loop {
        batch.clear();
        if !next_block.is_empty() {
            batch.push(std::mem::take(&mut next_block));
        }
        while !eof && batch.len() < batch_blocks {
            let mut blk = spare_pool
                .pop()
                .unwrap_or_else(|| vec![0u8; PARALLEL_DEFLATE_BLOCK_BYTES]);
            blk.resize(PARALLEL_DEFLATE_BLOCK_BYTES, 0);
            let n = read_chunk(file, &mut blk)?;
            if n == 0 {
                eof = true;
                spare_pool.push(blk);
                break;
            }
            blk.truncate(n);
            batch.push(blk);
            if n < PARALLEL_DEFLATE_BLOCK_BYTES {
                eof = true;
                break;
            }
        }
        if batch.is_empty() {
            break;
        }

        // Look ahead one block so we know with certainty whether the final block in `batch`
        // is truly the last block of the file (even if file size is an exact multiple of 1 MiB).
        if !eof {
            let mut look = spare_pool
                .pop()
                .unwrap_or_else(|| vec![0u8; PARALLEL_DEFLATE_BLOCK_BYTES]);
            look.resize(PARALLEL_DEFLATE_BLOCK_BYTES, 0);
            let n = read_chunk(file, &mut look)?;
            if n == 0 {
                eof = true;
                spare_pool.push(look);
            } else {
                look.truncate(n);
                next_block = look;
                if n < PARALLEL_DEFLATE_BLOCK_BYTES {
                    eof = true;
                }
            }
        }
        let batch_is_final = next_block.is_empty();
        let last_idx = batch.len() - 1;

        // Hand each block a reusable output Vec so nothing allocates inside Rayon.
        let mut jobs: Vec<(Vec<u8>, Vec<u8>)> = batch
            .drain(..)
            .map(|blk| {
                let out = out_pool
                    .pop()
                    .unwrap_or_else(|| Vec::with_capacity(PARALLEL_DEFLATE_BLOCK_BYTES / 2 + 64));
                (blk, out)
            })
            .collect();

        let encoded: Vec<Result<(crc32fast::Hasher, Vec<u8>, Vec<u8>)>> = jobs
            .par_iter_mut()
            .enumerate()
            .map(|(idx, (blk, out))| -> Result<(crc32fast::Hasher, Vec<u8>, Vec<u8>)> {
                let mut ch = crc32fast::Hasher::new();
                ch.update(blk);
                let mut comp = comp_pool
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .pop()
                    .unwrap_or_else(|| Compress::new(flate_level, false));
                let res = compress_independent_deflate_block(
                    blk,
                    batch_is_final && idx == last_idx,
                    &mut comp,
                    out,
                );
                comp_pool.lock().unwrap_or_else(|e| e.into_inner()).push(comp);
                res?;
                Ok((ch, std::mem::take(blk), std::mem::take(out)))
            })
            .collect();

        for item in encoded {
            let (ch, blk, mut out) = item?;
            hasher.combine(&ch);
            *raw_size += blk.len() as u64;
            write_maybe_encrypted(w, aes.as_deref_mut(), &mut out)?;
            packed_total += out.len() as u64;
            spare_pool.push(blk);
            out_pool.push(out);
        }
        if batch_is_final {
            break;
        }
    }
    Ok(packed_total)
}

fn stream_large_file(
    src: &ZipPackSource,
    w: &mut BufWriter<File>,
    offset: &mut u64,
    central: &mut Vec<CentralRecord>,
    level: u32,
    password: Option<&str>,
) -> Result<()> {
    let path = zipr_core::normalize_vfs_path(&src.vfs_path);
    let name_bytes = path.into_bytes();
    if name_bytes.len() > u16::MAX as usize {
        return Err(ZiprError::Codec {
            codec: "ZIP".into(),
            message: "entry path exceeds 64 KiB ZIP limit".into(),
        });
    }

    let mut file = File::open(&src.source_path)?;
    let mut first_buf = vec![0u8; STREAM_BUF_SIZE];
    let first_len = read_chunk(&mut file, &mut first_buf)?;

    let sample_len = first_len.min(TRIAL_DEFLATE_BYTES);
    let actual_method = if sample_len == 0 {
        METHOD_STORE
    } else {
        let mut trial_comp = Compress::new(FlateLevel::new(level.clamp(1, 9)), false);
        let mut trial_out = Vec::with_capacity(sample_len / 2 + 64);
        compress_raw_deflate_into(
            &first_buf[..sample_len],
            &mut trial_comp,
            &mut trial_out,
        )?;
        if trial_out.len() >= sample_len * 98 / 100 {
            METHOD_STORE
        } else {
            METHOD_DEFLATE
        }
    };

    let mut aes_enc = match password {
        Some(pw) => Some(WinZipAes256Encryptor::new(pw)?),
        None => None,
    };
    let is_aes = aes_enc.is_some();
    let method = if is_aes { METHOD_AES } else { actual_method };
    let aes_method = is_aes.then_some(actual_method);
    let version_needed: u16 = if is_aes { 51 } else { 45 };
    let flags: u16 = if is_aes {
        FLAG_UTF8 | FLAG_ENCRYPTED
    } else {
        FLAG_UTF8
    };
    let extra_len: u16 = if is_aes { 20 + 11 } else { 20 };

    let (dos_time, dos_date) = unix_to_dos_datetime(src.modified_unix);
    let ext_attr = (0o100000u32 | (src.permissions.unwrap_or(0o644) & 0o777)) << 16;
    let local_offset = *offset;

    let mut hdr = [0u8; 30];
    hdr[0..4].copy_from_slice(&LOCAL_FILE_SIG.to_le_bytes());
    hdr[4..6].copy_from_slice(&version_needed.to_le_bytes());
    hdr[6..8].copy_from_slice(&flags.to_le_bytes());
    hdr[8..10].copy_from_slice(&method.to_le_bytes());
    hdr[10..12].copy_from_slice(&dos_time.to_le_bytes());
    hdr[12..14].copy_from_slice(&dos_date.to_le_bytes());
    // crc32 placeholder 0 (kept 0 for WinZip AE-2; patched after streaming otherwise)
    hdr[18..22].copy_from_slice(&u32::MAX.to_le_bytes());
    hdr[22..26].copy_from_slice(&u32::MAX.to_le_bytes());
    hdr[26..28].copy_from_slice(&(name_bytes.len() as u16).to_le_bytes());
    hdr[28..30].copy_from_slice(&extra_len.to_le_bytes());
    w.write_all(&hdr)?;
    w.write_all(&name_bytes)?;
    let mut z64 = [0u8; 20];
    z64[0..2].copy_from_slice(&ZIP64_EXTRA_ID.to_le_bytes());
    z64[2..4].copy_from_slice(&16u16.to_le_bytes());
    w.write_all(&z64)?;
    if let Some(enc) = aes_enc.as_ref() {
        w.write_all(&encode_ae2_extra(actual_method))?;
        w.write_all(enc.salt())?;
        w.write_all(enc.pw_verify())?;
        *offset += 30 + name_bytes.len() as u64 + extra_len as u64 + 18;
    } else {
        *offset += 30 + name_bytes.len() as u64 + extra_len as u64;
    }

    let mut hasher = crc32fast::Hasher::new();
    let mut raw_size = 0u64;
    let payload_bytes = if actual_method == METHOD_STORE {
        if first_len > 0 {
            hasher.update(&first_buf[..first_len]);
            raw_size += first_len as u64;
            write_maybe_encrypted(w, aes_enc.as_mut(), &mut first_buf[..first_len])?;
        }
        if first_len == STREAM_BUF_SIZE {
            let mut chunk = vec![0u8; STREAM_BUF_SIZE];
            loop {
                let n = file.read(&mut chunk)?;
                if n == 0 {
                    break;
                }
                hasher.update(&chunk[..n]);
                raw_size += n as u64;
                write_maybe_encrypted(w, aes_enc.as_mut(), &mut chunk[..n])?;
            }
        }
        raw_size
    } else if rayon::current_num_threads() > 1 && first_len > 0 {
        stream_large_file_deflate_parallel(
            &mut file,
            &first_buf[..first_len],
            w,
            &mut hasher,
            &mut raw_size,
            level,
            aes_enc.as_mut(),
        )?
    } else if let Some(enc_ref) = aes_enc.as_mut() {
        let mut cw = CountingEncryptingWriter::new(&mut *w, enc_ref);
        {
            let mut enc =
                flate2::write::DeflateEncoder::new(&mut cw, FlateLevel::new(level.clamp(1, 9)));
            if first_len > 0 {
                hasher.update(&first_buf[..first_len]);
                raw_size += first_len as u64;
                enc.write_all(&first_buf[..first_len])?;
            }
            if first_len == STREAM_BUF_SIZE {
                let mut chunk = vec![0u8; STREAM_BUF_SIZE];
                loop {
                    let n = file.read(&mut chunk)?;
                    if n == 0 {
                        break;
                    }
                    hasher.update(&chunk[..n]);
                    raw_size += n as u64;
                    enc.write_all(&chunk[..n])?;
                }
            }
            enc.finish()?;
        }
        cw.bytes_written
    } else {
        let mut cw = CountingWriter { inner: &mut *w, written: 0 };
        {
            let mut enc =
                flate2::write::DeflateEncoder::new(&mut cw, FlateLevel::new(level.clamp(1, 9)));
            if first_len > 0 {
                hasher.update(&first_buf[..first_len]);
                raw_size += first_len as u64;
                enc.write_all(&first_buf[..first_len])?;
            }
            if first_len == STREAM_BUF_SIZE {
                let mut chunk = vec![0u8; STREAM_BUF_SIZE];
                loop {
                    let n = file.read(&mut chunk)?;
                    if n == 0 {
                        break;
                    }
                    hasher.update(&chunk[..n]);
                    raw_size += n as u64;
                    enc.write_all(&chunk[..n])?;
                }
            }
            enc.finish()?;
        }
        cw.written
    };

    let (crc32, packed_size) = if let Some(enc) = aes_enc {
        let tag = enc.finalize_auth_tag();
        w.write_all(&tag)?;
        *offset += payload_bytes + 10;
        (0u32, 16 + 2 + payload_bytes + 10)
    } else {
        *offset += payload_bytes;
        (hasher.finalize(), payload_bytes)
    };
    let end_offset = *offset;

    // Patch the CRC32 (for unencrypted entries) and Zip64 (raw_size, packed_size) fields in-place.
    w.flush()?;
    {
        let f = w.get_mut();
        if !is_aes {
            f.seek(SeekFrom::Start(local_offset + 14))?;
            f.write_all(&crc32.to_le_bytes())?;
        }
        let z64_payload_off = local_offset + 30 + name_bytes.len() as u64 + 4;
        f.seek(SeekFrom::Start(z64_payload_off))?;
        f.write_all(&raw_size.to_le_bytes())?;
        f.write_all(&packed_size.to_le_bytes())?;
        f.seek(SeekFrom::Start(end_offset))?;
    }

    central.push(CentralRecord {
        name_bytes,
        method,
        aes_method,
        crc32,
        raw_size,
        packed_size,
        external_attr: ext_attr,
        dos_time,
        dos_date,
        local_offset,
    });
    Ok(())
}

/// Bounded-memory parallel streaming ZIP writer: small/medium files (<= 8 MiB) are
/// read + Deflated in parallel Rayon batches capped at 32 MiB raw bytes, while large
/// files (> 8 MiB) are streamed directly from disk with in-place Zip64 header patching.
pub fn write_zip_streaming(dest: &Path, sources: &[ZipPackSource], level: u32) -> Result<u64> {
    write_zip_streaming_with_password(dest, sources, level, None)
}

/// Same as `write_zip_streaming`, encrypting every file entry with WinZip AE-2 (AES-256)
/// when `password` is `Some`. Directories remain unencrypted per WinZip/7-Zip convention.
pub fn write_zip_streaming_with_password(
    dest: &Path,
    sources: &[ZipPackSource],
    level: u32,
    password: Option<&str>,
) -> Result<u64> {
    if let Some(pw) = password
        && pw.is_empty()
    {
        return Err(ZiprError::Codec {
            codec: "ZIP-AES256".into(),
            message: "password cannot be empty for WinZip AES-256 encryption".into(),
        });
    }
    // Stage into a sibling temp file and atomically rename only after complete success.
    // `dest_guard` is declared before `w` so errors close the handle before unlinking.
    let (file, dest_guard, _) = create_atomic_temp_file(dest, None)?;
    let tight_mem = zipr_core::is_tight_memory_budget();
    let batch_target = if tight_mem {
        TIGHT_BATCH_TARGET_BYTES
    } else {
        BATCH_TARGET_BYTES
    };
    let mut w = BufWriter::with_capacity(if tight_mem { 256 * 1024 } else { 2 * 1024 * 1024 }, file);
    let mut offset: u64 = 0;
    let mut central: Vec<CentralRecord> = Vec::with_capacity(sources.len());
    let mut small_batch: Vec<&ZipPackSource> = Vec::new();
    let mut small_batch_bytes: usize = 0;

    enum WriterMsg {
        Batch(Vec<PreparedZipEntry>),
        Single(PreparedZipEntry),
    }

    let pool_cap = if tight_mem { 64 } else { 256 };
    let (pool_tx, pool_rx) = flume::bounded::<Vec<u8>>(pool_cap);

    let flush_pending_via_writer = |batch: &mut Vec<&ZipPackSource>,
                                    tx: &flume::Sender<WriterMsg>|
     -> Result<()> {
        if batch.is_empty() {
            return Ok(());
        }
        let prepared = prepare_small_batch(batch, level, password, &pool_rx)?;
        batch.clear();
        tx.send(WriterMsg::Batch(prepared))
            .map_err(|_| ZiprError::Io(io::Error::new(io::ErrorKind::BrokenPipe, "zip writer thread stopped")))
    };

    let write_entry_and_recycle = |w: &mut BufWriter<File>,
                                   offset: &mut u64,
                                   central: &mut Vec<CentralRecord>,
                                   mut entry: PreparedZipEntry,
                                   pool_tx: &flume::Sender<Vec<u8>>|
     -> Result<()> {
        let mut recycled = std::mem::take(&mut entry.packed_bytes);
        if entry.name_bytes.len() > u16::MAX as usize {
            return Err(ZiprError::Codec {
                codec: "ZIP".into(),
                message: "entry path exceeds 64 KiB ZIP limit".into(),
            });
        }
        let packed_len = recycled.len() as u64;
        let need_zip64_local = entry.raw_size >= u32::MAX as u64 || packed_len >= u32::MAX as u64;
        let aes_len: u16 = if entry.aes_method.is_some() { 11 } else { 0 };
        let version_needed: u16 = if entry.aes_method.is_some() {
            51
        } else if need_zip64_local {
            45
        } else {
            20
        };
        let flags: u16 = if entry.aes_method.is_some() {
            FLAG_UTF8 | FLAG_ENCRYPTED
        } else {
            FLAG_UTF8
        };
        let extra_len: u16 = (if need_zip64_local { 20 } else { 0 }) + aes_len;
        let lfh_comp = if need_zip64_local { u32::MAX } else { packed_len as u32 };
        let lfh_raw = if need_zip64_local { u32::MAX } else { entry.raw_size as u32 };

        let local_offset = *offset;
        let mut hdr = [0u8; 30];
        hdr[0..4].copy_from_slice(&LOCAL_FILE_SIG.to_le_bytes());
        hdr[4..6].copy_from_slice(&version_needed.to_le_bytes());
        hdr[6..8].copy_from_slice(&flags.to_le_bytes());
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
        if let Some(actual_method) = entry.aes_method {
            w.write_all(&encode_ae2_extra(actual_method))?;
        }
        if !recycled.is_empty() {
            w.write_all(&recycled)?;
            if recycled.capacity() <= 256 * 1024 {
                recycled.clear();
                let _ = pool_tx.try_send(recycled);
            }
        }
        *offset += 30 + entry.name_bytes.len() as u64 + extra_len as u64 + packed_len;
        central.push(CentralRecord {
            name_bytes: entry.name_bytes,
            method: entry.method,
            aes_method: entry.aes_method,
            crc32: entry.crc32,
            raw_size: entry.raw_size,
            packed_size: packed_len,
            external_attr: entry.external_attr,
            dos_time: entry.dos_time,
            dos_date: entry.dos_date,
            local_offset,
        });
        Ok(())
    };

    // Fast path when there are no large files: pipeline Rayon batch compression with a
    // dedicated sequential writer thread (bounded to 1-2 batches in flight for low RAM).
    let has_large_files = sources.iter().any(|s| !s.is_dir && s.size > SMALL_FILE_THRESHOLD);
    if !has_large_files {
        let mut writer_err: Option<ZiprError> = None;
        let mut prod_err: Option<ZiprError> = None;
        let (tx, rx) = flume::bounded::<WriterMsg>(2);
        let pool_tx_w = pool_tx.clone();
        std::thread::scope(|scope| {
            let w_ref = &mut w;
            let off_ref = &mut offset;
            let cd_ref = &mut central;
            let w_err_ref = &mut writer_err;
            scope.spawn(move || {
                while let Ok(msg) = rx.recv() {
                    if w_err_ref.is_some() {
                        continue;
                    }
                    let res = match msg {
                        WriterMsg::Batch(items) => {
                            let mut r = Ok(());
                            for item in items {
                                if let Err(e) =
                                    write_entry_and_recycle(w_ref, off_ref, cd_ref, item, &pool_tx_w)
                                {
                                    r = Err(e);
                                    break;
                                }
                            }
                            r
                        }
                        WriterMsg::Single(item) => {
                            write_entry_and_recycle(w_ref, off_ref, cd_ref, item, &pool_tx_w)
                        }
                    };
                    if let Err(e) = res {
                        *w_err_ref = Some(e);
                    }
                }
            });

            let res: Result<()> = (|| {
                for src in sources {
                    if src.is_dir {
                        flush_pending_via_writer(&mut small_batch, &tx)?;
                        small_batch_bytes = 0;
                        let mut path = zipr_core::normalize_vfs_path(&src.vfs_path);
                        if !path.ends_with('/') {
                            path.push('/');
                        }
                        let ext_attr =
                            ((0o040000u32 | (src.permissions.unwrap_or(0o755) & 0o777)) << 16)
                                | 0x10;
                        let (dos_time, dos_date) = unix_to_dos_datetime(src.modified_unix);
                        let entry = PreparedZipEntry {
                            name_bytes: path.into_bytes(),
                            method: METHOD_STORE,
                            aes_method: None,
                            crc32: 0,
                            raw_size: 0,
                            packed_bytes: Vec::new(),
                            external_attr: ext_attr,
                            dos_time,
                            dos_date,
                        };
                        tx.send(WriterMsg::Single(entry)).map_err(|_| {
                            ZiprError::Io(io::Error::new(
                                io::ErrorKind::BrokenPipe,
                                "zip writer thread stopped",
                            ))
                        })?;
                        continue;
                    }
                    let sz = usize::try_from(src.size).unwrap_or(usize::MAX);
                    if !small_batch.is_empty()
                        && small_batch_bytes.saturating_add(sz) > batch_target
                    {
                        flush_pending_via_writer(&mut small_batch, &tx)?;
                        small_batch_bytes = 0;
                    }
                    small_batch.push(src);
                    small_batch_bytes = small_batch_bytes.saturating_add(sz);
                }
                flush_pending_via_writer(&mut small_batch, &tx)?;
                Ok(())
            })();
            drop(tx);
            if let Err(e) = res {
                prod_err = Some(e);
            }
        });
        drop(pool_tx);
        if let Some(e) = writer_err.or(prod_err) {
            return Err(e);
        }
        let total = write_central_directory_and_eocd(&mut w, &central, offset)?;
        let file = w.into_inner().map_err(|e| e.into_error())?;
        dest_guard.commit(file, true)?;
        return Ok(total);
    }

    for src in sources {
        if src.is_dir {
            if !small_batch.is_empty() {
                let prepared = prepare_small_batch(&small_batch, level, password, &pool_rx)?;
                small_batch.clear();
                for entry in prepared {
                    write_entry_and_recycle(&mut w, &mut offset, &mut central, entry, &pool_tx)?;
                }
            }
            small_batch_bytes = 0;
            let mut path = zipr_core::normalize_vfs_path(&src.vfs_path);
            if !path.ends_with('/') {
                path.push('/');
            }
            let ext_attr = ((0o040000u32 | (src.permissions.unwrap_or(0o755) & 0o777)) << 16) | 0x10;
            let (dos_time, dos_date) = unix_to_dos_datetime(src.modified_unix);
            let entry = PreparedZipEntry {
                name_bytes: path.into_bytes(),
                method: METHOD_STORE,
                aes_method: None,
                crc32: 0,
                raw_size: 0,
                packed_bytes: Vec::new(),
                external_attr: ext_attr,
                dos_time,
                dos_date,
            };
            write_prepared_entry(&mut w, entry, &mut offset, &mut central)?;
            continue;
        }
        if src.size <= SMALL_FILE_THRESHOLD {
            let sz = usize::try_from(src.size).unwrap_or(usize::MAX);
            if !small_batch.is_empty()
                && small_batch_bytes.saturating_add(sz) > batch_target
            {
                let prepared = prepare_small_batch(&small_batch, level, password, &pool_rx)?;
                small_batch.clear();
                for entry in prepared {
                    write_entry_and_recycle(&mut w, &mut offset, &mut central, entry, &pool_tx)?;
                }
                small_batch_bytes = 0;
            }
            small_batch.push(src);
            small_batch_bytes = small_batch_bytes.saturating_add(sz);
        } else {
            if !small_batch.is_empty() {
                let prepared = prepare_small_batch(&small_batch, level, password, &pool_rx)?;
                small_batch.clear();
                for entry in prepared {
                    write_entry_and_recycle(&mut w, &mut offset, &mut central, entry, &pool_tx)?;
                }
            }
            small_batch_bytes = 0;
            stream_large_file(src, &mut w, &mut offset, &mut central, level, password)?;
        }
    }
    if !small_batch.is_empty() {
        let prepared = prepare_small_batch(&small_batch, level, password, &pool_rx)?;
        small_batch.clear();
        for entry in prepared {
            write_entry_and_recycle(&mut w, &mut offset, &mut central, entry, &pool_tx)?;
        }
    }
    let total = write_central_directory_and_eocd(&mut w, &central, offset)?;
    let file = w.into_inner().map_err(|e| e.into_error())?;
    dest_guard.commit(file, true)?;
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn parallel_large_deflate_roundtrips_via_standard_zip_reader() {
        let tmp = tempfile::tempdir().unwrap();
        let src_path = tmp.path().join("big.jsonl");
        let zip_path = tmp.path().join("big.zip");

        // Build a 10 MiB compressible file (exact > 8 MiB threshold + 10 independent blocks).
        let mut expected = Vec::with_capacity(10 * 1024 * 1024);
        let mut i = 0u64;
        while expected.len() < 10 * 1024 * 1024 {
            let line = format!(
                r#"{{"id":{},"path":"/api/items/{}","ok":true}}"#,
                i,
                i % 997
            );
            expected.extend_from_slice(line.as_bytes());
            expected.push(b'\n');
            i += 1;
        }
        expected.truncate(10 * 1024 * 1024);
        fs::write(&src_path, &expected).unwrap();

        write_zip_streaming(
            &zip_path,
            &[ZipPackSource {
                vfs_path: "big.jsonl".into(),
                source_path: src_path,
                is_dir: false,
                size: expected.len() as u64,
                modified_unix: None,
                permissions: Some(0o644),
            }],
            6,
        )
        .unwrap();

        let zf = File::open(&zip_path).unwrap();
        let mut arch = zip::ZipArchive::new(zf).unwrap();
        assert_eq!(arch.len(), 1);
        let mut entry = arch.by_index(0).unwrap();
        assert_eq!(entry.compression(), zip::CompressionMethod::Deflated);
        let mut got = Vec::with_capacity(expected.len());
        entry.read_to_end(&mut got).unwrap();
        assert_eq!(got, expected);
    }

    #[test]
    fn winzip_aes256_roundtrips_small_and_large_via_zip_crate() {
        let tmp = tempfile::tempdir().unwrap();
        let dir_path = tmp.path().join("docs");
        fs::create_dir_all(&dir_path).unwrap();
        let small_path = dir_path.join("secret.txt");
        let small_data = b"top-secret zip aes-256 payload! ".repeat(80);
        fs::write(&small_path, &small_data).unwrap();

        let big_path = tmp.path().join("big_secret.bin");
        let big_data: Vec<u8> = (0..(9 * 1024 * 1024usize))
            .map(|i| ((i * 31 + 17) & 0xFF) as u8)
            .collect();
        fs::write(&big_path, &big_data).unwrap();

        let zip_path = tmp.path().join("enc.zip");
        write_zip_streaming_with_password(
            &zip_path,
            &[
                ZipPackSource {
                    vfs_path: "docs".into(),
                    source_path: dir_path,
                    is_dir: true,
                    size: 0,
                    modified_unix: None,
                    permissions: Some(0o755),
                },
                ZipPackSource {
                    vfs_path: "docs/secret.txt".into(),
                    source_path: small_path,
                    is_dir: false,
                    size: small_data.len() as u64,
                    modified_unix: None,
                    permissions: Some(0o644),
                },
                ZipPackSource {
                    vfs_path: "big_secret.bin".into(),
                    source_path: big_path,
                    is_dir: false,
                    size: big_data.len() as u64,
                    modified_unix: None,
                    permissions: Some(0o644),
                },
            ],
            6,
            Some("correct-horse-battery-staple"),
        )
        .unwrap();

        let zf = File::open(&zip_path).unwrap();
        let mut arch = zip::ZipArchive::new(zf).unwrap();
        assert_eq!(arch.len(), 3);

        // Wrong password must fail
        assert!(
            arch.by_name_decrypt("docs/secret.txt", b"wrong-password")
                .is_err()
        );

        let mut s_entry = arch
            .by_name_decrypt("docs/secret.txt", b"correct-horse-battery-staple")
            .unwrap();
        let mut got_small = Vec::new();
        s_entry.read_to_end(&mut got_small).unwrap();
        assert_eq!(got_small, small_data);
        drop(s_entry);

        let mut b_entry = arch
            .by_name_decrypt("big_secret.bin", b"correct-horse-battery-staple")
            .unwrap();
        let mut got_big = Vec::with_capacity(big_data.len());
        b_entry.read_to_end(&mut got_big).unwrap();
        assert_eq!(got_big, big_data);
    }

    #[test]
    fn winzip_aes256_single_thread_streaming_deflate_roundtrips() {
        let tmp = tempfile::tempdir().unwrap();
        let big_path = tmp.path().join("big_compressible.txt");
        let mut big_data = Vec::with_capacity(9 * 1024 * 1024);
        while big_data.len() < 9 * 1024 * 1024 {
            big_data.extend_from_slice(
                b"zipR single-threaded streaming AES-256 deflate verification line!\n",
            );
        }
        big_data.truncate(9 * 1024 * 1024);
        fs::write(&big_path, &big_data).unwrap();

        let zip_path = tmp.path().join("enc_1t.zip");
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(1)
            .build()
            .unwrap();
        pool.install(|| {
            write_zip_streaming_with_password(
                &zip_path,
                &[ZipPackSource {
                    vfs_path: "big_compressible.txt".into(),
                    source_path: big_path,
                    is_dir: false,
                    size: big_data.len() as u64,
                    modified_unix: None,
                    permissions: Some(0o644),
                }],
                6,
                Some("single-thread-secret"),
            )
            .unwrap();
        });

        let zf = File::open(&zip_path).unwrap();
        let mut arch = zip::ZipArchive::new(zf).unwrap();
        assert_eq!(arch.len(), 1);
        let mut entry = arch
            .by_name_decrypt("big_compressible.txt", b"single-thread-secret")
            .unwrap();
        let mut got = Vec::with_capacity(big_data.len());
        entry.read_to_end(&mut got).unwrap();
        assert_eq!(got, big_data);
    }

    fn assert_no_atomic_temps(dir: &Path) {
        for entry in fs::read_dir(dir).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            assert!(
                !name.starts_with(".zipr-tmp-"),
                "leaked atomic temp file: {name}"
            );
        }
    }

    #[test]
    fn atomic_write_preserves_existing_dest_on_failure_and_replaces_on_success() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("archive.zip");
        let sentinel = b"original-sentinel-bytes";
        fs::write(&dest, sentinel).unwrap();

        // 1) write_zip_parallel fails mid-stream after writing entry 0 (entry 1 name > 64 KiB).
        let err = write_zip_parallel(
            &dest,
            &[
                ZiprInputFile {
                    vfs_path: "ok.txt".into(),
                    is_dir: false,
                    modified_unix: None,
                    permissions: Some(0o644),
                    data: b"hello".to_vec(),
                },
                ZiprInputFile {
                    vfs_path: "a".repeat(70_000),
                    is_dir: false,
                    modified_unix: None,
                    permissions: Some(0o644),
                    data: b"boom".to_vec(),
                },
            ],
            6,
        )
        .unwrap_err();
        assert!(matches!(err, ZiprError::Codec { .. }), "unexpected err: {err}");
        assert_eq!(fs::read(&dest).unwrap(), sentinel);
        assert_no_atomic_temps(tmp.path());

        let valid_dir = tmp.path().join("sub");
        fs::create_dir(&valid_dir).unwrap();
        let valid_file = valid_dir.join("ok.txt");
        fs::write(&valid_file, b"small-payload").unwrap();
        let missing = tmp.path().join("does-not-exist.bin");

        // 2) write_zip_streaming_with_password (!has_large_files path) fails after flushing batch.
        let err = write_zip_streaming_with_password(
            &dest,
            &[
                ZipPackSource {
                    source_path: valid_file.clone(),
                    vfs_path: "sub/ok.txt".into(),
                    is_dir: false,
                    size: 13,
                    modified_unix: None,
                    permissions: Some(0o644),
                },
                ZipPackSource {
                    source_path: valid_dir.clone(),
                    vfs_path: "sub".into(),
                    is_dir: true,
                    size: 0,
                    modified_unix: None,
                    permissions: Some(0o755),
                },
                ZipPackSource {
                    source_path: missing.clone(),
                    vfs_path: "missing.txt".into(),
                    is_dir: false,
                    size: 100,
                    modified_unix: None,
                    permissions: Some(0o644),
                },
            ],
            6,
            None,
        )
        .unwrap_err();
        assert!(matches!(err, ZiprError::Io(_)), "unexpected err: {err}");
        assert_eq!(fs::read(&dest).unwrap(), sentinel);
        assert_no_atomic_temps(tmp.path());

        // 3) write_zip_streaming_with_password (has_large_files path) fails in stream_large_file.
        let err = write_zip_streaming_with_password(
            &dest,
            &[
                ZipPackSource {
                    source_path: valid_file.clone(),
                    vfs_path: "sub/ok.txt".into(),
                    is_dir: false,
                    size: 13,
                    modified_unix: None,
                    permissions: Some(0o644),
                },
                ZipPackSource {
                    source_path: missing,
                    vfs_path: "big_missing.bin".into(),
                    is_dir: false,
                    size: SMALL_FILE_THRESHOLD + 1,
                    modified_unix: None,
                    permissions: Some(0o644),
                },
            ],
            6,
            None,
        )
        .unwrap_err();
        assert!(matches!(err, ZiprError::Io(_)), "unexpected err: {err}");
        assert_eq!(fs::read(&dest).unwrap(), sentinel);
        assert_no_atomic_temps(tmp.path());

        // 4) Successful overwrites replace dest atomically and leave no temp files.
        write_zip_parallel(
            &dest,
            &[ZiprInputFile {
                vfs_path: "replaced.txt".into(),
                is_dir: false,
                modified_unix: None,
                permissions: Some(0o644),
                data: b"parallel-ok".to_vec(),
            }],
            6,
        )
        .unwrap();
        assert_no_atomic_temps(tmp.path());
        {
            let mut arch = zip::ZipArchive::new(File::open(&dest).unwrap()).unwrap();
            let mut buf = Vec::new();
            arch.by_name("replaced.txt").unwrap().read_to_end(&mut buf).unwrap();
            assert_eq!(buf, b"parallel-ok");
        }

        write_zip_streaming(
            &dest,
            &[ZipPackSource {
                source_path: valid_file,
                vfs_path: "streamed.txt".into(),
                is_dir: false,
                size: 13,
                modified_unix: None,
                permissions: Some(0o644),
            }],
            6,
        )
        .unwrap();
        assert_no_atomic_temps(tmp.path());
        {
            let mut arch = zip::ZipArchive::new(File::open(&dest).unwrap()).unwrap();
            let mut buf = Vec::new();
            arch.by_name("streamed.txt").unwrap().read_to_end(&mut buf).unwrap();
            assert_eq!(buf, b"small-payload");
        }

        #[cfg(unix)]
        {
            let victim = tmp.path().join("victim.txt");
            fs::write(&victim, b"untouched").unwrap();
            let sym = tmp.path().join("link.zip");
            std::os::unix::fs::symlink(&victim, &sym).unwrap();
            assert!(matches!(
                write_zip_parallel(&sym, &[], 6),
                Err(ZiprError::PathTraversal(_))
            ));
            assert!(matches!(
                write_zip_streaming(&sym, &[], 6),
                Err(ZiprError::PathTraversal(_))
            ));
            assert_eq!(fs::read(&victim).unwrap(), b"untouched");
            assert_no_atomic_temps(tmp.path());
        }
    }
}
