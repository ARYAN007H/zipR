use std::collections::HashSet;
use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use flate2::{Decompress, FlushDecompress, Status};
use zipr_codecs::{decode_ms_szdd, decompress_bytes, decompress_zlib_bounded};
use zipr_core::{
    ArchiveContainer, ArchiveSource, BombGuard, BombLimits, CodecId, FormatId, FormatSupport,
    Result, VfsEntry, ZiprError, inspect_executable,
};

/// Maximum bytes allowed when materializing a raw/CFB installer entry completely into RAM via `read_entry_bytes`.
const MAX_INSTALLER_IN_MEMORY_BYTES: usize = 256 * 1024 * 1024;
/// Maximum uncompressed size allowed for MS-DOS SZDD files (decoded in full by `decode_ms_szdd`).
const MAX_SZDD_BYTES: usize = 64 * 1024 * 1024;
/// Skip full SZDD decompression when a caller requests a smaller `max_bytes` preview above this threshold.
const MAX_SZDD_PREVIEW_DECODE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum uncompressed body size allowed when opening SWF (`FWS`/`CWS`/`ZWS`) files.
const MAX_SWF_UNCOMPRESSED_BYTES: usize = 64 * 1024 * 1024;
/// Maximum zero-filled gap allowed between consecutive Intel HEX records.
const MAX_IHEX_GAP_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum total output span allowed for an Intel HEX image relative to its base address.
const MAX_IHEX_OUTPUT_BYTES: usize = 32 * 1024 * 1024;
/// Streaming chunk size for `InstallerContainer::write_entry_to`.
const INSTALLER_STREAM_CHUNK_BYTES: usize = 1024 * 1024;

fn stream_write_slice<W: Write + ?Sized>(
    writer: &mut W,
    data: &[u8],
    entry_name: &str,
    packed_size: u64,
    written: &mut u64,
    bomb_guard: &BombGuard,
    cancel_flag: &AtomicBool,
) -> Result<()> {
    for chunk in data.chunks(INSTALLER_STREAM_CHUNK_BYTES) {
        if cancel_flag.load(Ordering::Relaxed) {
            return Err(ZiprError::Cancelled);
        }
        let n = chunk.len() as u64;
        *written = written.saturating_add(n);
        bomb_guard.record_bytes(n)?;
        bomb_guard.check_ratio(entry_name, *written, packed_size)?;
        writer.write_all(chunk)?;
    }
    Ok(())
}

fn read_szdd_expected_len(bytes: &[u8]) -> Result<usize> {
    if bytes.len() < 14 || &bytes[0..8] != b"SZDD\x88\xF0\x27\x33" {
        return Err(ZiprError::CorruptHeader("missing SZDD header".into()));
    }
    if bytes[8] != b'A' {
        return Err(ZiprError::Codec {
            codec: "SZDD".into(),
            message: format!("unsupported SZDD mode 0x{:02x}", bytes[8]),
        });
    }
    let unp_len = u32::from_le_bytes(bytes[10..14].try_into().expect("4"));
    usize::try_from(unp_len).map_err(|_| ZiprError::Codec {
        codec: "SZDD".into(),
        message: "SZDD declared output size exceeds addressable memory".into(),
    })
}

#[derive(Debug, Clone)]
enum SpanKind {
    Raw {
        offset: usize,
        len: usize,
    },
    CabStore {
        /// Shared folder CFDATA table: (payload_offset, cb_data, cb_uncomp).
        chunks: Arc<[(usize, usize, usize)]>,
        uoff: usize,
        cb_file: usize,
    },
    CabMsZip {
        /// Shared folder CFDATA table: (payload_offset, cb_data, cb_uncomp).
        chunks: Arc<[(usize, usize, usize)]>,
        uoff: usize,
        cb_file: usize,
    },
    MsiFatChain {
        sectors: Vec<u32>,
        size: usize,
        sector_size: usize,
    },
    MsiMiniChain {
        mini_sectors: Vec<u32>,
        root_sectors: Arc<[u32]>,
        size: usize,
        sector_size: usize,
        mini_sector_size: usize,
    },
    SyntheticText(Vec<u8>),
    Szdd,
    Unsupported(String),
}

/// Wave 2 unified reader for Installer, Package, and Executable/Binary formats:
/// AR, DEB, CPIO, CAB, WIM, CHM, MSI/CFB, RPM, XAR, ARJ, LZH, MSLZ(SZDD),
/// ELF, PE/NSIS, Mach-O, MUB, IHEX, SWF, FLV.
pub struct InstallerContainer {
    format: FormatId,
    source: ArchiveSource,
    entries: Vec<VfsEntry>,
    spans: Vec<SpanKind>,
}

impl InstallerContainer {
    pub fn open(format: FormatId, source: ArchiveSource) -> Result<Self> {
        if format.support() == FormatSupport::IdentifyOnly {
            return Err(ZiprError::UnsupportedFormat(format!(
                "{} is currently identify-only; extraction is not yet implemented",
                format.descriptor().name
            )));
        }
        let bytes = source.as_bytes();
        let (entries, spans) = match format {
            FormatId::Ar | FormatId::Deb => parse_ar_or_deb(bytes)?,
            FormatId::Cpio => parse_cpio(bytes)?,
            FormatId::Cab => parse_cab(bytes)?,
            FormatId::Rpm => parse_rpm(bytes)?,
            FormatId::MsiCom => parse_cfb(bytes)?,
            FormatId::Arj => parse_arj(bytes)?,
            FormatId::Lzh => parse_lzh(bytes)?,
            FormatId::Mslz => parse_szdd(source.name(), bytes)?,
            FormatId::Ihex => parse_ihex(bytes)?,
            FormatId::Swf => parse_swf(bytes)?,
            FormatId::Flv => parse_flv(bytes)?,
            FormatId::Mub => parse_mub(bytes)?,
            FormatId::Elf | FormatId::Pe | FormatId::MachO => parse_executable_view(format, bytes)?,
            _ => return Err(ZiprError::UnsupportedFormat(format!("{format:?}"))),
        };
        debug_assert_eq!(entries.len(), spans.len());
        Ok(Self {
            format,
            source,
            entries,
            spans,
        })
    }
}

impl ArchiveContainer for InstallerContainer {
    fn format(&self) -> FormatId {
        self.format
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
        let span = self
            .spans
            .get(idx)
            .ok_or_else(|| ZiprError::EntryNotFound(entry_id.to_string()))?;
        if self.entries[idx].is_dir {
            return Ok(Vec::new());
        }
        let bytes = self.source.as_bytes();
        let mut out = match span {
            SpanKind::Raw { offset, len } => {
                let end = offset
                    .checked_add(*len)
                    .filter(|&e| e <= bytes.len())
                    .ok_or_else(|| ZiprError::CorruptHeader("span out of bounds".into()))?;
                let take = max_bytes.map_or(*len, |lim| (*len).min(lim));
                if take > MAX_INSTALLER_IN_MEMORY_BYTES {
                    return Err(ZiprError::Codec {
                        codec: "installer raw".into(),
                        message: format!(
                            "entry size ({take} bytes) exceeds {} MiB in-memory limit; use streaming extraction (write_entry_to)",
                            MAX_INSTALLER_IN_MEMORY_BYTES / (1024 * 1024)
                        ),
                    });
                }
                debug_assert!(*offset + take <= end);
                bytes[*offset..*offset + take].to_vec()
            }
            SpanKind::CabStore {
                chunks,
                uoff,
                cb_file,
            } => read_cab_store_entry(bytes, chunks, *uoff, *cb_file, max_bytes)?,
            SpanKind::CabMsZip {
                chunks,
                uoff,
                cb_file,
            } => read_cab_mszip_entry(bytes, chunks, *uoff, *cb_file, max_bytes)?,
            SpanKind::MsiFatChain {
                sectors,
                size,
                sector_size,
            } => {
                let target = max_bytes.map_or(*size, |lim| (*size).min(lim));
                if target > MAX_INSTALLER_IN_MEMORY_BYTES {
                    return Err(ZiprError::Codec {
                        codec: "MSI/CFB".into(),
                        message: format!(
                            "stream size ({target} bytes) exceeds {} MiB in-memory limit; use streaming extraction (write_entry_to)",
                            MAX_INSTALLER_IN_MEMORY_BYTES / (1024 * 1024)
                        ),
                    });
                }
                let mut acc = Vec::with_capacity(target.min(32 * 1024 * 1024));
                for &sec in sectors {
                    let rem = target.saturating_sub(acc.len());
                    if rem == 0 {
                        break;
                    }
                    let Some(off) = (sec as usize)
                        .checked_add(1)
                        .and_then(|s| s.checked_mul(*sector_size))
                    else {
                        break;
                    };
                    if off >= bytes.len() {
                        break;
                    }
                    let end = off.saturating_add(*sector_size).min(bytes.len());
                    let take = (end - off).min(rem);
                    acc.extend_from_slice(&bytes[off..off + take]);
                }
                acc
            }
            SpanKind::MsiMiniChain {
                mini_sectors,
                root_sectors,
                size,
                sector_size,
                mini_sector_size,
            } => {
                let target = max_bytes.map_or(*size, |lim| (*size).min(lim));
                if target > MAX_INSTALLER_IN_MEMORY_BYTES {
                    return Err(ZiprError::Codec {
                        codec: "MSI/CFB".into(),
                        message: format!(
                            "mini-stream size ({target} bytes) exceeds {} MiB in-memory limit; use streaming extraction (write_entry_to)",
                            MAX_INSTALLER_IN_MEMORY_BYTES / (1024 * 1024)
                        ),
                    });
                }
                let mut acc = Vec::with_capacity(target.min(16 * 1024 * 1024));
                let minis_per_sec = (*sector_size / (*mini_sector_size).max(1)).max(1);
                for &msec in mini_sectors {
                    let rem = target.saturating_sub(acc.len());
                    if rem == 0 {
                        break;
                    }
                    let m = msec as usize;
                    let root_idx = m / minis_per_sec;
                    let intra = (m % minis_per_sec) * (*mini_sector_size);
                    let Some(&rsec) = root_sectors.get(root_idx) else {
                        break;
                    };
                    let Some(off) = (rsec as usize)
                        .checked_add(1)
                        .and_then(|s| s.checked_mul(*sector_size))
                        .and_then(|base| base.checked_add(intra))
                    else {
                        break;
                    };
                    if off >= bytes.len() {
                        break;
                    }
                    let end = off.saturating_add(*mini_sector_size).min(bytes.len());
                    let take = (end - off).min(rem);
                    acc.extend_from_slice(&bytes[off..off + take]);
                }
                acc
            }
            SpanKind::SyntheticText(v) => {
                let take = max_bytes.map_or(v.len(), |lim| v.len().min(lim));
                v[..take].to_vec()
            }
            SpanKind::Szdd => {
                let expected_len = read_szdd_expected_len(bytes)?;
                if expected_len > MAX_SZDD_BYTES {
                    return Err(ZiprError::Codec {
                        codec: "SZDD".into(),
                        message: format!(
                            "declared output size {expected_len} exceeds {} MiB safety limit",
                            MAX_SZDD_BYTES / (1024 * 1024)
                        ),
                    });
                }
                if let Some(lim) = max_bytes
                    && expected_len > lim
                    && expected_len > MAX_SZDD_PREVIEW_DECODE_BYTES
                {
                    return Err(ZiprError::Codec {
                        codec: "SZDD".into(),
                        message: format!(
                            "SZDD output size ({expected_len} bytes) exceeds requested cap ({lim} bytes)"
                        ),
                    });
                }
                BombGuard::new(BombLimits::default()).check_ratio(
                    &self.entries[idx].path,
                    expected_len as u64,
                    bytes.len() as u64,
                )?;
                decode_ms_szdd(bytes)?
            }
            SpanKind::Unsupported(msg) => {
                return Err(ZiprError::UnsupportedFormat(msg.clone()));
            }
        };
        if let Some(limit) = max_bytes {
            out.truncate(limit);
        }
        Ok(out)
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
        let span = self
            .spans
            .get(idx)
            .ok_or_else(|| ZiprError::EntryNotFound(entry_id.to_string()))?;
        let entry = &self.entries[idx];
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
        let bytes = self.source.as_bytes();
        let mut written = 0u64;
        match span {
            SpanKind::Raw { offset, len } => {
                let end = offset
                    .checked_add(*len)
                    .filter(|&e| e <= bytes.len())
                    .ok_or_else(|| ZiprError::CorruptHeader("span out of bounds".into()))?;
                stream_write_slice(
                    out,
                    &bytes[*offset..end],
                    &entry.path,
                    entry.packed_size,
                    &mut written,
                    &guard,
                    cancel,
                )?;
            }
            SpanKind::CabStore {
                chunks,
                uoff,
                cb_file,
            } => {
                let cap = limits
                    .max_total_bytes
                    .map(|m| usize::try_from(m.saturating_add(1)).unwrap_or(usize::MAX));
                let data = read_cab_store_entry(bytes, chunks, *uoff, *cb_file, cap)?;
                stream_write_slice(
                    out,
                    &data,
                    &entry.path,
                    entry.packed_size,
                    &mut written,
                    &guard,
                    cancel,
                )?;
            }
            SpanKind::CabMsZip {
                chunks,
                uoff,
                cb_file,
            } => {
                let cap = limits
                    .max_total_bytes
                    .map(|m| usize::try_from(m.saturating_add(1)).unwrap_or(usize::MAX));
                let data = read_cab_mszip_entry(bytes, chunks, *uoff, *cb_file, cap)?;
                let packed_for_ratio = if entry.packed_size > 0 {
                    entry.packed_size
                } else {
                    bytes.len() as u64
                };
                stream_write_slice(
                    out,
                    &data,
                    &entry.path,
                    packed_for_ratio,
                    &mut written,
                    &guard,
                    cancel,
                )?;
            }
            SpanKind::MsiFatChain {
                sectors,
                size,
                sector_size,
            } => {
                let mut rem = *size;
                for &sec in sectors {
                    if rem == 0 {
                        break;
                    }
                    if cancel.load(Ordering::Relaxed) {
                        return Err(ZiprError::Cancelled);
                    }
                    let Some(off) = (sec as usize)
                        .checked_add(1)
                        .and_then(|s| s.checked_mul(*sector_size))
                    else {
                        break;
                    };
                    if off >= bytes.len() {
                        break;
                    }
                    let end = off.saturating_add(*sector_size).min(bytes.len());
                    let take = (end - off).min(rem);
                    stream_write_slice(
                        out,
                        &bytes[off..off + take],
                        &entry.path,
                        entry.packed_size,
                        &mut written,
                        &guard,
                        cancel,
                    )?;
                    rem -= take;
                }
            }
            SpanKind::MsiMiniChain {
                mini_sectors,
                root_sectors,
                size,
                sector_size,
                mini_sector_size,
            } => {
                let mut rem = *size;
                let minis_per_sec = (*sector_size / (*mini_sector_size).max(1)).max(1);
                for &msec in mini_sectors {
                    if rem == 0 {
                        break;
                    }
                    if cancel.load(Ordering::Relaxed) {
                        return Err(ZiprError::Cancelled);
                    }
                    let m = msec as usize;
                    let root_idx = m / minis_per_sec;
                    let intra = (m % minis_per_sec) * (*mini_sector_size);
                    let Some(&rsec) = root_sectors.get(root_idx) else {
                        break;
                    };
                    let Some(off) = (rsec as usize)
                        .checked_add(1)
                        .and_then(|s| s.checked_mul(*sector_size))
                        .and_then(|base| base.checked_add(intra))
                    else {
                        break;
                    };
                    if off >= bytes.len() {
                        break;
                    }
                    let end = off.saturating_add(*mini_sector_size).min(bytes.len());
                    let take = (end - off).min(rem);
                    stream_write_slice(
                        out,
                        &bytes[off..off + take],
                        &entry.path,
                        entry.packed_size,
                        &mut written,
                        &guard,
                        cancel,
                    )?;
                    rem -= take;
                }
            }
            SpanKind::SyntheticText(v) => {
                stream_write_slice(
                    out,
                    v,
                    &entry.path,
                    entry.packed_size,
                    &mut written,
                    &guard,
                    cancel,
                )?;
            }
            SpanKind::Szdd => {
                let expected_len = read_szdd_expected_len(bytes)?;
                if expected_len > MAX_SZDD_BYTES {
                    return Err(ZiprError::Codec {
                        codec: "SZDD".into(),
                        message: format!(
                            "declared output size {expected_len} exceeds {} MiB safety limit",
                            MAX_SZDD_BYTES / (1024 * 1024)
                        ),
                    });
                }
                if let Some(max_total) = limits.max_total_bytes
                    && (expected_len as u64) > max_total
                {
                    return Err(ZiprError::CorruptHeader(format!(
                        "extraction bomb limit exceeded: SZDD size {expected_len} > max {max_total}"
                    )));
                }
                guard.check_ratio(&entry.path, expected_len as u64, bytes.len() as u64)?;
                let data = decode_ms_szdd(bytes)?;
                stream_write_slice(
                    out,
                    &data,
                    &entry.path,
                    entry.packed_size,
                    &mut written,
                    &guard,
                    cancel,
                )?;
            }
            SpanKind::Unsupported(msg) => {
                return Err(ZiprError::UnsupportedFormat(msg.clone()));
            }
        }
        Ok(written)
    }

    fn verify_all(&self, password: Option<&str>) -> Result<(u64, u64)> {
        struct CrcSink(Option<crc32fast::Hasher>);
        impl Write for CrcSink {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                if let Some(h) = self.0.as_mut() {
                    h.update(buf);
                }
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let limits = BombLimits::default();
        let mut verified_files = 0u64;
        let mut verified_bytes = 0u64;
        for entry in &self.entries {
            if entry.is_dir || entry.is_symlink {
                continue;
            }
            let mut sink = CrcSink(entry.crc32.map(|_| crc32fast::Hasher::new()));
            let len = self.write_entry_to(entry.id, password, &limits, None, &mut sink)?;
            if let Some(expected_crc) = entry.crc32 {
                let actual_crc = sink.0.expect("crc hasher initialized").finalize();
                if actual_crc != expected_crc {
                    return Err(ZiprError::ChecksumMismatch {
                        entry: entry.path.clone(),
                        expected: format!("{expected_crc:08x}"),
                        actual: format!("{actual_crc:08x}"),
                    });
                }
            }
            verified_files += 1;
            verified_bytes = verified_bytes.saturating_add(len);
        }
        Ok((verified_files, verified_bytes))
    }
}

fn parse_ar_or_deb(bytes: &[u8]) -> Result<(Vec<VfsEntry>, Vec<SpanKind>)> {
    if !bytes.starts_with(b"!<arch>\n") {
        return Err(ZiprError::CorruptHeader("missing AR magic".into()));
    }
    let mut pos = 8usize;
    let mut entries = Vec::new();
    let mut spans = Vec::new();
    let mut long_names: Option<&[u8]> = None;

    while pos + 60 <= bytes.len() {
        let hdr = &bytes[pos..pos + 60];
        if &hdr[58..60] != b"`\n" {
            break;
        }
        let raw_name = String::from_utf8_lossy(&hdr[0..16]).trim().to_string();
        let size_str = String::from_utf8_lossy(&hdr[48..58]).trim().to_string();
        let size = size_str.parse::<usize>().unwrap_or(0);
        let data_start = pos + 60;
        let data_end = data_start.saturating_add(size).min(bytes.len());

        if raw_name == "//" {
            long_names = Some(&bytes[data_start..data_end]);
        } else if raw_name != "/" && raw_name != "/SYM64/" {
            let name = if let Some(rest) = raw_name.strip_prefix('/')
                && let Ok(off) = rest.trim_end_matches('/').parse::<usize>()
                && let Some(tbl) = long_names
                && off < tbl.len()
            {
                let sub = &tbl[off..];
                let end = sub.iter().position(|&b| b == b'/' || b == b'\n').unwrap_or(sub.len());
                String::from_utf8_lossy(&sub[..end]).into_owned()
            } else {
                raw_name.trim_end_matches('/').to_string()
            };

            let mut e = VfsEntry::from_raw_path(entries.len() as u64, &name, false);
            e.size = size as u64;
            e.packed_size = size as u64;
            e.codec = CodecId::Store;
            e.data_offset = data_start as u64;
            e.data_len = size as u64;
            entries.push(e);
            spans.push(SpanKind::Raw {
                offset: data_start,
                len: size,
            });
        }

        let next_pos = data_start.saturating_add(size).saturating_add(size & 1);
        if next_pos <= pos {
            break;
        }
        pos = next_pos;
    }

    Ok((entries, spans))
}

fn parse_cpio(bytes: &[u8]) -> Result<(Vec<VfsEntry>, Vec<SpanKind>)> {
    let mut pos = 0usize;
    let mut entries = Vec::new();
    let mut spans = Vec::new();

    while pos + 110 <= bytes.len() && (&bytes[pos..pos + 6] == b"070701" || &bytes[pos..pos + 6] == b"070702") {
        let hex_u32 = |s: &[u8]| u32::from_str_radix(std::str::from_utf8(s).unwrap_or("0"), 16).unwrap_or(0);
        let mode = hex_u32(&bytes[pos + 14..pos + 22]);
        let mtime = hex_u32(&bytes[pos + 46..pos + 54]);
        let filesize = hex_u32(&bytes[pos + 54..pos + 62]) as usize;
        let namesize = hex_u32(&bytes[pos + 94..pos + 102]) as usize;

        let name_start = pos + 110;
        let name_end = name_start.saturating_add(namesize).min(bytes.len());
        let name = String::from_utf8_lossy(&bytes[name_start..name_end])
            .trim_end_matches('\0')
            .to_string();
        let data_start = name_start.saturating_add(namesize).saturating_add(3) & !3;
        if name == "TRAILER!!!" {
            break;
        }
        let is_dir = (mode & 0o170000) == 0o040000;
        let mut e = VfsEntry::from_raw_path(entries.len() as u64, &name, is_dir);
        e.size = if is_dir { 0 } else { filesize as u64 };
        e.packed_size = e.size;
        e.permissions = Some(mode);
        e.modified_unix = Some(mtime as i64);
        e.data_offset = data_start as u64;
        e.data_len = filesize as u64;
        entries.push(e);
        spans.push(SpanKind::Raw {
            offset: data_start,
            len: filesize,
        });

        let next_pos = data_start.saturating_add(filesize).saturating_add(3) & !3;
        if next_pos <= pos {
            break;
        }
        pos = next_pos;
    }

    Ok((entries, spans))
}

fn read_cab_store_entry(
    bytes: &[u8],
    chunks: &[(usize, usize, usize)],
    uoff: usize,
    cb_file: usize,
    max_bytes: Option<usize>,
) -> Result<Vec<u8>> {
    let target_len = max_bytes.map(|m| m.min(cb_file)).unwrap_or(cb_file);
    let want_end = uoff
        .checked_add(target_len)
        .ok_or_else(|| ZiprError::CorruptHeader("CAB file offset overflow".into()))?;
    let mut out = Vec::with_capacity(target_len.min(64 * 1024 * 1024));
    let mut folder_pos = 0usize;

    for &(off, cb_data, cb_uncomp) in chunks {
        if folder_pos >= want_end {
            break;
        }
        let end = off
            .checked_add(cb_data)
            .filter(|&e| e <= bytes.len())
            .ok_or_else(|| ZiprError::CorruptHeader("CAB CFDATA span out of bounds".into()))?;
        if cb_data < cb_uncomp {
            return Err(ZiprError::CorruptHeader(
                "CAB Store CFDATA cbData smaller than cbUncomp".into(),
            ));
        }
        let payload = &bytes[off..off + cb_uncomp.min(end - off)];
        let chunk_end = folder_pos
            .checked_add(payload.len())
            .ok_or_else(|| ZiprError::CorruptHeader("CAB folder offset overflow".into()))?;
        if chunk_end > uoff && folder_pos < want_end {
            let rel_start = uoff.saturating_sub(folder_pos);
            let rel_end = want_end.min(chunk_end) - folder_pos;
            out.extend_from_slice(&payload[rel_start..rel_end]);
        }
        folder_pos = chunk_end;
    }

    if out.len() < target_len {
        return Err(ZiprError::CorruptHeader(format!(
            "CAB Store folder truncated: expected {} bytes at offset {}, got {}",
            target_len,
            uoff,
            out.len()
        )));
    }
    Ok(out)
}

fn inflate_mszip_block(
    raw_deflate: &[u8],
    prev_window: &[u8],
    expected_uncomp: usize,
    block_out: &mut Vec<u8>,
) -> Result<()> {
    const MAX_MSZIP_BLOCK: usize = 65_536;
    let max_out = if expected_uncomp > 0 {
        expected_uncomp.min(MAX_MSZIP_BLOCK)
    } else {
        MAX_MSZIP_BLOCK
    };
    block_out.clear();

    let mut dec = Decompress::new(false);
    if !prev_window.is_empty() {
        dec.set_dictionary(prev_window).map_err(|e| ZiprError::Codec {
            codec: "CAB MSZip".into(),
            message: format!("CAB MSZip set_dictionary failed: {e}"),
        })?;
    }

    let mut in_pos = 0usize;
    let mut tmp = [0u8; 8192];
    loop {
        let before_in = dec.total_in();
        let before_out = dec.total_out();
        let status = dec
            .decompress(&raw_deflate[in_pos..], &mut tmp, FlushDecompress::Sync)
            .map_err(|e| ZiprError::Codec {
                codec: "CAB MSZip".into(),
                message: format!("CAB MSZip inflate failed: {e}"),
            })?;
        let consumed = (dec.total_in() - before_in) as usize;
        let produced = (dec.total_out() - before_out) as usize;
        in_pos += consumed;
        if produced > 0 {
            if block_out.len().saturating_add(produced) > max_out {
                return Err(ZiprError::CorruptHeader(
                    "CAB MSZip block uncompressed size exceeds header limit".into(),
                ));
            }
            block_out.extend_from_slice(&tmp[..produced]);
        }
        match status {
            Status::StreamEnd => break,
            Status::Ok => {
                if consumed == 0 && produced == 0 {
                    break;
                }
            }
            Status::BufError => {
                if in_pos >= raw_deflate.len() {
                    break;
                }
                return Err(ZiprError::Codec {
                    codec: "CAB MSZip".into(),
                    message: "CAB MSZip inflate stalled".into(),
                });
            }
        }
    }

    if expected_uncomp > 0 && block_out.len() != expected_uncomp {
        return Err(ZiprError::CorruptHeader(format!(
            "CAB MSZip block size mismatch: expected {}, got {}",
            expected_uncomp,
            block_out.len()
        )));
    }
    Ok(())
}

fn read_cab_mszip_entry(
    bytes: &[u8],
    chunks: &[(usize, usize, usize)],
    uoff: usize,
    cb_file: usize,
    max_bytes: Option<usize>,
) -> Result<Vec<u8>> {
    const MSZIP_WINDOW: usize = 32_768;
    let target_len = max_bytes.map(|m| m.min(cb_file)).unwrap_or(cb_file);
    let want_end = uoff
        .checked_add(target_len)
        .ok_or_else(|| ZiprError::CorruptHeader("CAB file offset overflow".into()))?;
    let mut out = Vec::with_capacity(target_len.min(64 * 1024 * 1024));
    let mut prev_window: Vec<u8> = Vec::with_capacity(MSZIP_WINDOW);
    let mut block_out: Vec<u8> = Vec::with_capacity(MSZIP_WINDOW);
    let mut folder_pos = 0usize;

    for &(off, cb_data, cb_uncomp) in chunks {
        if folder_pos >= want_end {
            break;
        }
        let end = off
            .checked_add(cb_data)
            .filter(|&e| e <= bytes.len())
            .ok_or_else(|| ZiprError::CorruptHeader("CAB MSZip CFDATA span out of bounds".into()))?;
        let slice = &bytes[off..end];
        if slice.len() < 2 || &slice[..2] != b"CK" {
            return Err(ZiprError::CorruptHeader(
                "CAB MSZip CFDATA block missing CK signature".into(),
            ));
        }
        inflate_mszip_block(&slice[2..], &prev_window, cb_uncomp, &mut block_out)?;

        let chunk_end = folder_pos
            .checked_add(block_out.len())
            .ok_or_else(|| ZiprError::CorruptHeader("CAB folder offset overflow".into()))?;
        if chunk_end > uoff && folder_pos < want_end {
            let rel_start = uoff.saturating_sub(folder_pos);
            let rel_end = want_end.min(chunk_end) - folder_pos;
            out.extend_from_slice(&block_out[rel_start..rel_end]);
        }

        // Carry rolling 32 KiB sliding dictionary into the next CFDATA block.
        if block_out.len() >= MSZIP_WINDOW {
            prev_window.clear();
            prev_window.extend_from_slice(&block_out[block_out.len() - MSZIP_WINDOW..]);
        } else {
            let total = prev_window.len() + block_out.len();
            if total > MSZIP_WINDOW {
                prev_window.drain(0..total - MSZIP_WINDOW);
            }
            prev_window.extend_from_slice(&block_out);
        }

        folder_pos = chunk_end;
    }

    if out.len() < target_len {
        return Err(ZiprError::CorruptHeader(format!(
            "CAB MSZip folder truncated: expected {} bytes at offset {}, got {}",
            target_len,
            uoff,
            out.len()
        )));
    }
    Ok(out)
}

fn skip_cab_cstring(bytes: &[u8], mut pos: usize) -> Result<usize> {
    let rel = bytes
        .get(pos..)
        .and_then(|s| s.iter().position(|&b| b == 0))
        .ok_or_else(|| ZiprError::CorruptHeader("CAB header string unterminated".into()))?;
    pos = pos
        .checked_add(rel)
        .and_then(|v| v.checked_add(1))
        .ok_or_else(|| ZiprError::CorruptHeader("CAB header string offset overflow".into()))?;
    Ok(pos)
}

fn parse_cab(bytes: &[u8]) -> Result<(Vec<VfsEntry>, Vec<SpanKind>)> {
    if bytes.len() < 36 || &bytes[0..4] != b"MSCF" {
        return Err(ZiprError::CorruptHeader("missing MSCF CAB magic".into()));
    }
    let coff_files = u32::from_le_bytes(bytes[16..20].try_into().expect("4")) as usize;
    let c_folders = u16::from_le_bytes([bytes[26], bytes[27]]) as usize;
    let c_files = u16::from_le_bytes([bytes[28], bytes[29]]) as usize;
    let flags = u16::from_le_bytes([bytes[30], bytes[31]]);

    let mut pos = 36usize;
    let mut cb_cffolder = 0usize;
    let mut cb_cfdata = 0usize;
    if (flags & 0x0004) != 0 {
        if pos.checked_add(4).is_none_or(|end| end > bytes.len()) {
            return Err(ZiprError::CorruptHeader(
                "CAB CFHEADER reserve fields truncated".into(),
            ));
        }
        let cb_cfheader = u16::from_le_bytes([bytes[pos], bytes[pos + 1]]) as usize;
        cb_cffolder = bytes[pos + 2] as usize;
        cb_cfdata = bytes[pos + 3] as usize;
        pos = pos
            .checked_add(4)
            .and_then(|v| v.checked_add(cb_cfheader))
            .ok_or_else(|| ZiprError::CorruptHeader("CAB header offset overflow".into()))?;
        if pos > bytes.len() {
            return Err(ZiprError::CorruptHeader("CAB CFHEADER reserve data truncated".into()));
        }
    }
    if (flags & 0x0001) != 0 {
        // cfhdrPREV_CABINET: cabinet name + disk name.
        pos = skip_cab_cstring(bytes, pos)?;
        pos = skip_cab_cstring(bytes, pos)?;
    }
    if (flags & 0x0002) != 0 {
        // cfhdrNEXT_CABINET: cabinet name + disk name.
        pos = skip_cab_cstring(bytes, pos)?;
        pos = skip_cab_cstring(bytes, pos)?;
    }

    #[derive(Clone)]
    struct CabFolder {
        coff_data: usize,
        c_data: u16,
        comp_type: u16,
    }
    let mut folders = Vec::with_capacity(c_folders.min(4096));
    for _ in 0..c_folders {
        if pos.checked_add(8).is_none_or(|end| end > bytes.len()) {
            return Err(ZiprError::CorruptHeader("CAB CFFOLDER truncated".into()));
        }
        let coff_data = u32::from_le_bytes(bytes[pos..pos + 4].try_into().expect("4")) as usize;
        let c_data = u16::from_le_bytes([bytes[pos + 4], bytes[pos + 5]]);
        let comp_type = u16::from_le_bytes([bytes[pos + 6], bytes[pos + 7]]) & 0x0F;
        folders.push(CabFolder {
            coff_data,
            c_data,
            comp_type,
        });
        pos = pos
            .checked_add(8)
            .and_then(|v| v.checked_add(cb_cffolder))
            .ok_or_else(|| ZiprError::CorruptHeader("CAB CFFOLDER offset overflow".into()))?;
        if pos > bytes.len() {
            return Err(ZiprError::CorruptHeader("CAB CFFOLDER reserve data truncated".into()));
        }
    }

    // Collect CFDATA slices per folder as shared (payload_offset, cb_data, cb_uncomp) tables.
    let mut folder_chunks: Vec<Arc<[(usize, usize, usize)]>> = Vec::with_capacity(folders.len());
    for f in &folders {
        let mut chunks = Vec::with_capacity((f.c_data as usize).min(65_536));
        let mut dpos = f.coff_data;
        for _ in 0..f.c_data {
            if dpos.checked_add(8).is_none_or(|end| end > bytes.len()) {
                return Err(ZiprError::CorruptHeader("CAB CFDATA header truncated".into()));
            }
            let cb_data = u16::from_le_bytes([bytes[dpos + 4], bytes[dpos + 5]]) as usize;
            let cb_uncomp = u16::from_le_bytes([bytes[dpos + 6], bytes[dpos + 7]]) as usize;
            let payload_off = dpos
                .checked_add(8)
                .and_then(|v| v.checked_add(cb_cfdata))
                .ok_or_else(|| ZiprError::CorruptHeader("CAB CFDATA offset overflow".into()))?;
            if payload_off
                .checked_add(cb_data)
                .is_none_or(|end| end > bytes.len())
            {
                return Err(ZiprError::CorruptHeader("CAB CFDATA payload truncated".into()));
            }
            chunks.push((payload_off, cb_data, cb_uncomp));
            dpos = payload_off
                .checked_add(cb_data)
                .ok_or_else(|| ZiprError::CorruptHeader("CAB CFDATA offset overflow".into()))?;
        }
        folder_chunks.push(Arc::from(chunks));
    }

    let mut fpos = coff_files;
    let mut entries = Vec::with_capacity(c_files.min(65_536));
    let mut spans = Vec::with_capacity(c_files.min(65_536));
    for _ in 0..c_files {
        if fpos.checked_add(16).is_none_or(|end| end > bytes.len()) {
            return Err(ZiprError::CorruptHeader("CAB CFFILE truncated".into()));
        }
        let cb_file = u32::from_le_bytes(bytes[fpos..fpos + 4].try_into().expect("4")) as usize;
        let uoff = u32::from_le_bytes(bytes[fpos + 4..fpos + 8].try_into().expect("4")) as usize;
        let i_folder = u16::from_le_bytes([bytes[fpos + 8], bytes[fpos + 9]]);
        fpos += 16;
        let Some(nul) = bytes[fpos..].iter().position(|&b| b == 0) else {
            return Err(ZiprError::CorruptHeader("CAB CFFILE name unterminated".into()));
        };
        let name = String::from_utf8_lossy(&bytes[fpos..fpos + nul]).into_owned();
        fpos = fpos
            .checked_add(nul)
            .and_then(|v| v.checked_add(1))
            .ok_or_else(|| ZiprError::CorruptHeader("CAB CFFILE offset overflow".into()))?;

        let mut e = VfsEntry::from_raw_path(entries.len() as u64, &name, false);
        if i_folder >= 0xFFFD {
            e.size = cb_file as u64;
            e.packed_size = 0;
            e.codec = CodecId::Unknown;
            entries.push(e);
            spans.push(SpanKind::Unsupported(
                "multi-volume CAB continuation entry is not supported".into(),
            ));
            continue;
        }
        let fi = i_folder as usize;
        let Some(folder) = folders.get(fi) else {
            return Err(ZiprError::CorruptHeader(format!(
                "CAB CFFILE references missing folder {i_folder}"
            )));
        };
        let f_type = folder.comp_type;
        e.size = cb_file as u64;
        e.packed_size = if f_type == 0 { cb_file as u64 } else { 0 };
        e.codec = match f_type {
            0 => CodecId::Store,
            1 => CodecId::Deflate,
            3 => CodecId::Lzx,
            _ => CodecId::Unknown,
        };
        entries.push(e);
        let chunks = Arc::clone(&folder_chunks[fi]);
        let span = match f_type {
            0 => SpanKind::CabStore {
                chunks,
                uoff,
                cb_file,
            },
            1 => SpanKind::CabMsZip {
                chunks,
                uoff,
                cb_file,
            },
            2 => SpanKind::Unsupported("CAB Quantum compression is not supported".into()),
            3 => SpanKind::Unsupported("CAB LZX compression is not yet supported".into()),
            other => SpanKind::Unsupported(format!("CAB compression method {other} is not supported")),
        };
        spans.push(span);
    }

    Ok((entries, spans))
}

fn parse_rpm(bytes: &[u8]) -> Result<(Vec<VfsEntry>, Vec<SpanKind>)> {
    if bytes.len() < 96 || &bytes[0..4] != b"\xED\xAB\xEE\xDB" {
        return Err(ZiprError::CorruptHeader("missing RPM lead magic".into()));
    }
    let pkg_name = String::from_utf8_lossy(&bytes[10..76])
        .trim_end_matches('\0')
        .to_string();
    // Locate embedded payload header (GZIP/XZ/Zstd/CPIO) after RPM Signature + Header sections
    let mut payload_off = 96usize;
    for win in bytes[96..].windows(6).enumerate() {
        let (rel, w) = win;
        if w.starts_with(b"\xFD7zXZ\x00") || w.starts_with(b"\x1F\x8B\x08") || w.starts_with(b"\x28\xB5\x2F\xFD") {
            payload_off = 96 + rel;
            break;
        }
    }
    let mut entries = Vec::new();
    let mut spans = Vec::new();
    let ext = if bytes[payload_off..].starts_with(b"\xFD7zXZ\x00") {
        "cpio.xz"
    } else if bytes[payload_off..].starts_with(b"\x28\xB5\x2F\xFD") {
        "cpio.zst"
    } else {
        "cpio.gz"
    };
    let payload_len = bytes.len().saturating_sub(payload_off);
    let mut e = VfsEntry::from_raw_path(0, &format!("{pkg_name}.{ext}"), false);
    e.size = payload_len as u64;
    e.packed_size = payload_len as u64;
    e.codec = CodecId::Lzma2;
    entries.push(e);
    spans.push(SpanKind::Raw {
        offset: payload_off,
        len: payload_len,
    });
    Ok((entries, spans))
}

const CFB_END_OF_CHAIN: u32 = 0xFFFF_FFFE;
const CFB_FREE_SECT: u32 = 0xFFFF_FFFF;

fn follow_cfb_chain(fat: &[u32], start: u32, max_steps: usize) -> Vec<u32> {
    let mut chain = Vec::new();
    let mut visited = HashSet::new();
    let mut cur = start;
    while cur < 0xFFFF_FFFA && chain.len() < max_steps && visited.insert(cur) {
        chain.push(cur);
        match fat.get(cur as usize).copied() {
            Some(next) if next != CFB_END_OF_CHAIN && next != CFB_FREE_SECT => cur = next,
            _ => break,
        }
    }
    chain
}

fn cfb_sector_slice(bytes: &[u8], sec: u32, sector_size: usize) -> Option<&[u8]> {
    let off = (sec as usize).checked_add(1)?.checked_mul(sector_size)?;
    let end = off.checked_add(sector_size)?;
    bytes.get(off..end)
}

fn parse_cfb(bytes: &[u8]) -> Result<(Vec<VfsEntry>, Vec<SpanKind>)> {
    if bytes.len() < 512 || &bytes[0..8] != b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1" {
        return Err(ZiprError::CorruptHeader("missing CFB/MSI magic header".into()));
    }
    let sector_shift = u16::from_le_bytes([bytes[30], bytes[31]]) as u32;
    let sector_size = 1usize << sector_shift.clamp(9, 12);
    let mini_shift = u16::from_le_bytes([bytes[32], bytes[33]]) as u32;
    let mini_sector_size = 1usize << mini_shift.clamp(6, 9);
    let num_fat = u32::from_le_bytes(bytes[44..48].try_into().expect("4")) as usize;
    let first_dir_sec = u32::from_le_bytes(bytes[48..52].try_into().expect("4"));
    let mini_cutoff = u32::from_le_bytes(bytes[56..60].try_into().expect("4")) as usize;
    let first_mini_fat = u32::from_le_bytes(bytes[60..64].try_into().expect("4"));
    let num_mini_fat = u32::from_le_bytes(bytes[64..68].try_into().expect("4")) as usize;
    let first_difat = u32::from_le_bytes(bytes[68..72].try_into().expect("4"));
    let num_difat = u32::from_le_bytes(bytes[72..76].try_into().expect("4")) as usize;

    let max_sectors = bytes.len() / sector_size;
    // Collect DIFAT entries (first 109 in header + linked DIFAT sectors).
    let mut difat = Vec::with_capacity(num_fat.min(max_sectors));
    for i in 0..109 {
        let off = 76 + i * 4;
        let sec = u32::from_le_bytes(bytes[off..off + 4].try_into().expect("4"));
        if sec != CFB_FREE_SECT && sec < 0xFFFF_FFFA {
            difat.push(sec);
        }
    }
    let mut cur_difat = first_difat;
    let mut seen_difat = HashSet::new();
    for _ in 0..num_difat.min(max_sectors) {
        if cur_difat >= 0xFFFF_FFFA || !seen_difat.insert(cur_difat) {
            break;
        }
        let Some(sec_bytes) = cfb_sector_slice(bytes, cur_difat, sector_size) else {
            break;
        };
        let entries_per_sec = (sector_size / 4).saturating_sub(1);
        for i in 0..entries_per_sec {
            let sec = u32::from_le_bytes(sec_bytes[i * 4..i * 4 + 4].try_into().expect("4"));
            if sec != CFB_FREE_SECT && sec < 0xFFFF_FFFA {
                difat.push(sec);
            }
        }
        let next_off = entries_per_sec * 4;
        cur_difat = u32::from_le_bytes(sec_bytes[next_off..next_off + 4].try_into().expect("4"));
    }

    // Build full FAT table.
    let mut fat = Vec::with_capacity(difat.len().saturating_mul(sector_size / 4).min(max_sectors * 2));
    for &fsec in difat.iter().take(num_fat.max(difat.len()).min(max_sectors)) {
        let Some(sec_bytes) = cfb_sector_slice(bytes, fsec, sector_size) else {
            break;
        };
        for chunk in sec_bytes.chunks_exact(4) {
            fat.push(u32::from_le_bytes(chunk.try_into().expect("4")));
        }
    }

    // Build mini-FAT table (for streams smaller than mini_cutoff).
    let mut mini_fat = Vec::new();
    if first_mini_fat < 0xFFFF_FFFA && num_mini_fat > 0 {
        for msec in follow_cfb_chain(&fat, first_mini_fat, num_mini_fat.min(max_sectors)) {
            if let Some(sec_bytes) = cfb_sector_slice(bytes, msec, sector_size) {
                for chunk in sec_bytes.chunks_exact(4) {
                    mini_fat.push(u32::from_le_bytes(chunk.try_into().expect("4")));
                }
            }
        }
    }

    // Walk directory sectors via FAT chain (falling back to single start sector if FAT empty).
    let dir_sectors = if fat.is_empty() {
        vec![first_dir_sec]
    } else {
        follow_cfb_chain(&fat, first_dir_sec, max_sectors.max(1))
    };

    struct RawDirRec {
        name: String,
        obj_type: u8,
        start_sec: u32,
        stream_size: usize,
    }
    let mut records = Vec::new();
    let mut root_start_sec: Option<u32> = None;
    for dsec in dir_sectors {
        let Some(sec_bytes) = cfb_sector_slice(bytes, dsec, sector_size) else {
            break;
        };
        for rec in sec_bytes.chunks_exact(128) {
            if records.len() >= 65_536 {
                break;
            }
            let obj_type = rec[66];
            if obj_type == 0 {
                continue;
            }
            let name_len = u16::from_le_bytes([rec[64], rec[65]]) as usize;
            let u16_count = name_len.min(64) / 2;
            let mut chars = Vec::with_capacity(u16_count);
            for i in 0..u16_count {
                let ch = u16::from_le_bytes([rec[i * 2], rec[i * 2 + 1]]);
                if ch == 0 {
                    break;
                }
                chars.push(ch);
            }
            let name = String::from_utf16_lossy(&chars);
            let start_sec = u32::from_le_bytes(rec[116..120].try_into().expect("4"));
            let stream_size = if sector_size >= 4096 {
                usize::try_from(u64::from_le_bytes(rec[120..128].try_into().expect("8")))
                    .unwrap_or(0)
            } else {
                u32::from_le_bytes(rec[120..124].try_into().expect("4")) as usize
            };
            if obj_type == 5 {
                root_start_sec = Some(start_sec);
            }
            records.push(RawDirRec {
                name,
                obj_type,
                start_sec,
                stream_size,
            });
        }
    }

    let root_sectors: Arc<[u32]> = if let Some(rsec) = root_start_sec
        && rsec < 0xFFFF_FFFA
    {
        let chain = if fat.is_empty() {
            vec![rsec]
        } else {
            follow_cfb_chain(&fat, rsec, max_sectors.max(1))
        };
        Arc::from(chain)
    } else {
        Arc::from(Vec::new())
    };

    let cutoff = if mini_cutoff == 0 { 4096 } else { mini_cutoff };
    let mut entries = Vec::with_capacity(records.len());
    let mut spans = Vec::with_capacity(records.len());
    for r in records {
        if r.name.is_empty() {
            continue;
        }
        let is_dir = r.obj_type == 1 || r.obj_type == 5;
        let mut e = VfsEntry::from_raw_path(entries.len() as u64, &r.name, is_dir);
        e.size = if is_dir { 0 } else { r.stream_size as u64 };
        e.packed_size = e.size;
        entries.push(e);
        if is_dir || r.stream_size == 0 || r.start_sec >= 0xFFFF_FFFA {
            spans.push(SpanKind::MsiFatChain {
                sectors: Vec::new(),
                size: 0,
                sector_size,
            });
        } else if r.stream_size < cutoff && !mini_fat.is_empty() && !root_sectors.is_empty() {
            let mini_sectors = follow_cfb_chain(
                &mini_fat,
                r.start_sec,
                root_sectors.len().saturating_mul(sector_size / mini_sector_size).max(1),
            );
            spans.push(SpanKind::MsiMiniChain {
                mini_sectors,
                root_sectors: Arc::clone(&root_sectors),
                size: r.stream_size,
                sector_size,
                mini_sector_size,
            });
        } else {
            let sectors = if fat.is_empty() {
                vec![r.start_sec]
            } else {
                follow_cfb_chain(&fat, r.start_sec, max_sectors.max(1))
            };
            spans.push(SpanKind::MsiFatChain {
                sectors,
                size: r.stream_size,
                sector_size,
            });
        }
    }
    Ok((entries, spans))
}

fn skip_arj_header_tail(bytes: &[u8], hdr_end: usize) -> Result<usize> {
    let mut cur = hdr_end
        .checked_add(4)
        .ok_or_else(|| ZiprError::CorruptHeader("ARJ header tail offset overflow".into()))?;
    if cur > bytes.len() {
        return Err(ZiprError::CorruptHeader(
            "ARJ basic header CRC truncated".into(),
        ));
    }
    loop {
        if cur.checked_add(2).is_none_or(|end| end > bytes.len()) {
            return Err(ZiprError::CorruptHeader(
                "ARJ extended header truncated".into(),
            ));
        }
        let ext_size = u16::from_le_bytes([bytes[cur], bytes[cur + 1]]) as usize;
        if ext_size == 0 {
            break;
        }
        cur = cur
            .checked_add(2)
            .and_then(|v| v.checked_add(ext_size))
            .and_then(|v| v.checked_add(4))
            .ok_or_else(|| ZiprError::CorruptHeader("ARJ extended header overflow".into()))?;
        if cur > bytes.len() {
            return Err(ZiprError::CorruptHeader(
                "ARJ extended header truncated".into(),
            ));
        }
    }
    cur.checked_add(2)
        .ok_or_else(|| ZiprError::CorruptHeader("ARJ data offset overflow".into()))
}

fn parse_arj(bytes: &[u8]) -> Result<(Vec<VfsEntry>, Vec<SpanKind>)> {
    if bytes.len() < 12 || &bytes[0..2] != b"\x60\xEA" {
        return Err(ZiprError::CorruptHeader("missing ARJ magic".into()));
    }
    let main_hdr_size = u16::from_le_bytes([bytes[2], bytes[3]]) as usize;
    let mut entries = Vec::new();
    let mut spans = Vec::new();
    if main_hdr_size == 0 {
        return Ok((entries, spans));
    }
    let main_hdr_end = 4usize
        .checked_add(main_hdr_size)
        .ok_or_else(|| ZiprError::CorruptHeader("ARJ main header size overflow".into()))?;
    if main_hdr_end > bytes.len() {
        return Err(ZiprError::CorruptHeader("ARJ main header truncated".into()));
    }
    let mut pos = skip_arj_header_tail(bytes, main_hdr_end)?;

    while pos.checked_add(4).is_some_and(|end| end <= bytes.len())
        && &bytes[pos..pos + 2] == b"\x60\xEA"
    {
        let hdr_size = u16::from_le_bytes([bytes[pos + 2], bytes[pos + 3]]) as usize;
        if hdr_size == 0 {
            break;
        }
        let hdr_end = pos
            .checked_add(4)
            .and_then(|v| v.checked_add(hdr_size))
            .ok_or_else(|| ZiprError::CorruptHeader("ARJ file header size overflow".into()))?;
        if hdr_end > bytes.len() {
            return Err(ZiprError::CorruptHeader("ARJ file header truncated".into()));
        }
        if pos.checked_add(4).is_none_or(|p| p >= hdr_end) {
            break;
        }
        let first_hdr_size = bytes[pos + 4] as usize;
        let fixed_end = pos
            .checked_add(4)
            .and_then(|v| v.checked_add(first_hdr_size))
            .ok_or_else(|| ZiprError::CorruptHeader("ARJ first header offset overflow".into()))?;
        if first_hdr_size < 20 || fixed_end > hdr_end {
            return Err(ZiprError::CorruptHeader(
                "ARJ first header size out of bounds".into(),
            ));
        }
        let method = bytes[pos + 9];
        let file_type = bytes[pos + 10];
        let comp_size = u32::from_le_bytes(bytes[pos + 16..pos + 20].try_into().expect("4")) as usize;
        let orig_size = u32::from_le_bytes(bytes[pos + 20..pos + 24].try_into().expect("4")) as usize;
        let file_crc32 = if first_hdr_size >= 24 {
            Some(u32::from_le_bytes(
                bytes[pos + 24..pos + 28].try_into().expect("4"),
            ))
        } else {
            None
        };
        let name_slice = &bytes[fixed_end..hdr_end];
        let name = if let Some(nul) = name_slice.iter().position(|&b| b == 0) {
            String::from_utf8_lossy(&name_slice[..nul]).into_owned()
        } else {
            String::from_utf8_lossy(name_slice).into_owned()
        };
        let data_start = skip_arj_header_tail(bytes, hdr_end)?;
        let is_dir = file_type == 3 || name.ends_with('/');
        let mut e = VfsEntry::from_raw_path(entries.len() as u64, &name, is_dir);
        e.size = orig_size as u64;
        e.packed_size = comp_size as u64;
        if let Some(crc) = file_crc32 {
            e.crc32 = Some(crc);
        }
        if data_start
            .checked_add(comp_size)
            .is_none_or(|end| end > bytes.len())
        {
            return Err(ZiprError::CorruptHeader(format!(
                "ARJ entry data out of bounds for {name}"
            )));
        }
        if is_dir {
            spans.push(SpanKind::Raw {
                offset: data_start,
                len: 0,
            });
        } else if method == 0 {
            if comp_size != orig_size {
                return Err(ZiprError::CorruptHeader(format!(
                    "ARJ stored entry size mismatch: compressed {comp_size} vs original {orig_size}"
                )));
            }
            e.codec = CodecId::Store;
            spans.push(SpanKind::Raw {
                offset: data_start,
                len: comp_size,
            });
        } else {
            e.codec = CodecId::Unknown;
            spans.push(SpanKind::Unsupported(format!(
                "ARJ compression method {method} is not supported (only Stored method 0 is supported)"
            )));
        }
        entries.push(e);
        let next_pos = data_start
            .checked_add(comp_size)
            .ok_or_else(|| ZiprError::CorruptHeader("ARJ data offset overflow".into()))?;
        if next_pos <= pos {
            break;
        }
        pos = next_pos;
    }
    Ok((entries, spans))
}

fn parse_lzh(bytes: &[u8]) -> Result<(Vec<VfsEntry>, Vec<SpanKind>)> {
    let mut entries = Vec::new();
    let mut spans = Vec::new();
    let mut pos = 0usize;

    while entries.len() < 65_536 {
        if pos >= bytes.len() {
            break;
        }
        if pos.checked_add(21).is_none_or(|end| end > bytes.len()) {
            if bytes[pos] == 0 {
                break;
            }
            return Err(ZiprError::CorruptHeader("LZH header truncated".into()));
        }
        let level = bytes[pos + 20];
        if level == 2 {
            if u16::from_le_bytes([bytes[pos], bytes[pos + 1]]) == 0 {
                break;
            }
        } else if bytes[pos] == 0 {
            break;
        }

        let method = String::from_utf8_lossy(&bytes[pos + 2..pos + 7]).into_owned();
        let comp_size =
            u32::from_le_bytes(bytes[pos + 7..pos + 11].try_into().expect("4")) as usize;
        let orig_size =
            u32::from_le_bytes(bytes[pos + 11..pos + 15].try_into().expect("4")) as usize;

        let mut basic_name: Option<String> = None;
        let mut ext_filename: Option<String> = None;
        let mut ext_dir: Option<Vec<u8>> = None;

        let data_start: usize;
        let data_len: usize;
        match level {
            0 => {
                let header_size = bytes[pos] as usize;
                if header_size < 20 {
                    return Err(ZiprError::CorruptHeader(
                        "LZH level 0 header too small".into(),
                    ));
                }
                let hdr_end = pos
                    .checked_add(2)
                    .and_then(|v| v.checked_add(header_size))
                    .ok_or_else(|| ZiprError::CorruptHeader("LZH header size overflow".into()))?;
                if hdr_end > bytes.len() {
                    return Err(ZiprError::CorruptHeader(
                        "LZH level 0 header out of bounds".into(),
                    ));
                }
                let name_len = bytes[pos + 21] as usize;
                let name_start = pos + 22;
                let name_end = name_start
                    .checked_add(name_len)
                    .ok_or_else(|| ZiprError::CorruptHeader("LZH name length overflow".into()))?;
                if name_end > hdr_end {
                    return Err(ZiprError::CorruptHeader(
                        "LZH level 0 filename out of bounds".into(),
                    ));
                }
                let name = String::from_utf8_lossy(&bytes[name_start..name_end]).into_owned();
                if !name.is_empty() {
                    basic_name = Some(name);
                }
                data_start = hdr_end;
                data_len = comp_size;
            }
            1 => {
                let basic_hdr_size = bytes[pos] as usize;
                if basic_hdr_size < 25 {
                    return Err(ZiprError::CorruptHeader(
                        "LZH level 1 basic header too small".into(),
                    ));
                }
                let basic_end = pos
                    .checked_add(2)
                    .and_then(|v| v.checked_add(basic_hdr_size))
                    .ok_or_else(|| ZiprError::CorruptHeader("LZH header size overflow".into()))?;
                if basic_end > bytes.len() {
                    return Err(ZiprError::CorruptHeader(
                        "LZH level 1 header out of bounds".into(),
                    ));
                }
                let name_len = bytes[pos + 21] as usize;
                let name_start = pos + 22;
                let name_end = name_start
                    .checked_add(name_len)
                    .ok_or_else(|| ZiprError::CorruptHeader("LZH name length overflow".into()))?;
                // Base header ends with 2-byte CRC16 + 1-byte OS ID + 2-byte first_ext_size.
                if name_end.checked_add(5).is_none_or(|e| e > basic_end) {
                    return Err(ZiprError::CorruptHeader(
                        "LZH level 1 filename out of bounds".into(),
                    ));
                }
                let name = String::from_utf8_lossy(&bytes[name_start..name_end]).into_owned();
                if !name.is_empty() {
                    basic_name = Some(name);
                }

                let mut ext_pos = basic_end;
                let mut total_ext_bytes = 0usize;
                let mut next_ext_size =
                    u16::from_le_bytes([bytes[basic_end - 2], bytes[basic_end - 1]]) as usize;
                while next_ext_size > 0 {
                    if next_ext_size < 3 {
                        return Err(ZiprError::CorruptHeader(
                            "LZH extended header too small".into(),
                        ));
                    }
                    let cur_ext_size = next_ext_size;
                    let ext_end = ext_pos.checked_add(cur_ext_size).ok_or_else(|| {
                        ZiprError::CorruptHeader("LZH extended header overflow".into())
                    })?;
                    if ext_end > bytes.len() {
                        return Err(ZiprError::CorruptHeader(
                            "LZH extended header out of bounds".into(),
                        ));
                    }
                    let ext_type = bytes[ext_pos];
                    let ext_data = &bytes[ext_pos + 1..ext_end - 2];
                    match ext_type {
                        0x01 => {
                            let s = String::from_utf8_lossy(ext_data).into_owned();
                            if !s.is_empty() {
                                ext_filename = Some(s);
                            }
                        }
                        0x02 => {
                            ext_dir = Some(ext_data.to_vec());
                        }
                        _ => {}
                    }
                    next_ext_size =
                        u16::from_le_bytes([bytes[ext_end - 2], bytes[ext_end - 1]]) as usize;
                    ext_pos = ext_end;
                    total_ext_bytes = total_ext_bytes
                        .checked_add(cur_ext_size)
                        .ok_or_else(|| {
                            ZiprError::CorruptHeader("LZH extended header overflow".into())
                        })?;
                }
                if total_ext_bytes > comp_size {
                    return Err(ZiprError::CorruptHeader(
                        "LZH extended headers exceed compressed size".into(),
                    ));
                }
                data_start = ext_pos;
                data_len = comp_size - total_ext_bytes;
            }
            2 => {
                let total_header_size = u16::from_le_bytes([bytes[pos], bytes[pos + 1]]) as usize;
                if total_header_size < 26 {
                    return Err(ZiprError::CorruptHeader(
                        "LZH level 2 header too small".into(),
                    ));
                }
                let header_end = pos.checked_add(total_header_size).ok_or_else(|| {
                    ZiprError::CorruptHeader("LZH level 2 header size overflow".into())
                })?;
                if header_end > bytes.len() {
                    return Err(ZiprError::CorruptHeader(
                        "LZH level 2 header out of bounds".into(),
                    ));
                }
                let mut ext_pos = pos + 26;
                let mut next_ext_size =
                    u16::from_le_bytes([bytes[pos + 24], bytes[pos + 25]]) as usize;
                while next_ext_size > 0 {
                    if next_ext_size < 3 {
                        return Err(ZiprError::CorruptHeader(
                            "LZH extended header too small".into(),
                        ));
                    }
                    let ext_end = ext_pos.checked_add(next_ext_size).ok_or_else(|| {
                        ZiprError::CorruptHeader("LZH extended header overflow".into())
                    })?;
                    if ext_end > header_end {
                        return Err(ZiprError::CorruptHeader(
                            "LZH extended header out of bounds".into(),
                        ));
                    }
                    let ext_type = bytes[ext_pos];
                    let ext_data = &bytes[ext_pos + 1..ext_end - 2];
                    match ext_type {
                        0x01 => {
                            let s = String::from_utf8_lossy(ext_data).into_owned();
                            if !s.is_empty() {
                                ext_filename = Some(s);
                            }
                        }
                        0x02 => {
                            ext_dir = Some(ext_data.to_vec());
                        }
                        _ => {}
                    }
                    next_ext_size =
                        u16::from_le_bytes([bytes[ext_end - 2], bytes[ext_end - 1]]) as usize;
                    ext_pos = ext_end;
                }
                data_start = header_end;
                data_len = comp_size;
            }
            other => {
                return Err(ZiprError::CorruptHeader(format!(
                    "unsupported LZH header level {other}"
                )));
            }
        }

        let raw_name = match ext_filename.or(basic_name) {
            Some(n) if !n.is_empty() => n,
            _ => format!("lzh_entry_{}", entries.len()),
        };
        let name = if let Some(dir_bytes) = ext_dir {
            let replaced: Vec<u8> = dir_bytes
                .iter()
                .map(|&b| if b == 0xFF { b'/' } else { b })
                .collect();
            let dir = String::from_utf8_lossy(&replaced);
            let d = dir.trim_end_matches('\0').trim_end_matches('/');
            let f = raw_name.trim_matches('\0').trim_start_matches('/');
            if d.is_empty() {
                f.to_string()
            } else if f.is_empty() {
                format!("{d}/")
            } else {
                format!("{d}/{f}")
            }
        } else {
            raw_name.trim_matches('\0').to_string()
        };

        if data_start
            .checked_add(data_len)
            .is_none_or(|end| end > bytes.len())
        {
            return Err(ZiprError::CorruptHeader(format!(
                "LZH entry data out of bounds for {name}"
            )));
        }
        let is_dir = method == "-lhd-" || name.ends_with('/');
        let mut e = VfsEntry::from_raw_path(entries.len() as u64, &name, is_dir);
        e.size = orig_size as u64;
        e.packed_size = comp_size as u64;
        if is_dir {
            e.codec = CodecId::Store;
            spans.push(SpanKind::Raw {
                offset: data_start,
                len: 0,
            });
        } else if method == "-lh0-" || method == "-lz4-" {
            if data_len != orig_size {
                return Err(ZiprError::CorruptHeader(format!(
                    "LZH stored entry size mismatch: compressed {data_len} vs original {orig_size}"
                )));
            }
            e.codec = CodecId::Store;
            spans.push(SpanKind::Raw {
                offset: data_start,
                len: data_len,
            });
        } else {
            e.codec = CodecId::Unknown;
            spans.push(SpanKind::Unsupported(format!(
                "LZH compression method '{method}' is not supported (only Stored -lh0-/-lz4- is supported)"
            )));
        }
        entries.push(e);

        let next_pos = data_start
            .checked_add(data_len)
            .ok_or_else(|| ZiprError::CorruptHeader("LZH data offset overflow".into()))?;
        if next_pos <= pos {
            break;
        }
        pos = next_pos;
    }

    Ok((entries, spans))
}

fn parse_szdd(name: &str, bytes: &[u8]) -> Result<(Vec<VfsEntry>, Vec<SpanKind>)> {
    let unp_len = read_szdd_expected_len(bytes)?;
    if unp_len > MAX_SZDD_BYTES {
        return Err(ZiprError::Codec {
            codec: "SZDD".into(),
            message: format!(
                "declared output size {unp_len} exceeds {} MiB safety limit",
                MAX_SZDD_BYTES / (1024 * 1024)
            ),
        });
    }
    let last_char = bytes[9] as char;
    let out_name = if let Some(prefix) = name.strip_suffix('_') {
        format!("{prefix}{last_char}")
    } else {
        format!("{name}.expanded")
    };
    let mut e = VfsEntry::from_raw_path(0, &out_name, false);
    e.size = unp_len as u64;
    e.packed_size = bytes.len() as u64;
    Ok((vec![e], vec![SpanKind::Szdd]))
}

fn parse_ihex(bytes: &[u8]) -> Result<(Vec<VfsEntry>, Vec<SpanKind>)> {
    let text = String::from_utf8_lossy(bytes);
    let mut base_addr = 0u64;
    let mut segments: Vec<(u64, Vec<u8>)> = Vec::new();
    for line in text.lines() {
        let l = line.trim();
        if !l.is_ascii()
            || !l.starts_with(':')
            || l.len() < 11
            || !l[1..].bytes().all(|b| b.is_ascii_hexdigit())
        {
            continue;
        }
        let Ok(count) = usize::from_str_radix(&l[1..3], 16) else {
            continue;
        };
        let expected_len = 11 + count * 2;
        if l.len() != expected_len {
            continue;
        }
        // Verify Intel HEX two's-complement checksum across all bytes in record.
        let mut sum: u8 = 0;
        let mut valid = true;
        for idx in (1..expected_len).step_by(2) {
            if let Ok(b) = u8::from_str_radix(&l[idx..idx + 2], 16) {
                sum = sum.wrapping_add(b);
            } else {
                valid = false;
                break;
            }
        }
        if !valid || sum != 0 {
            continue;
        }
        let Ok(addr) = u16::from_str_radix(&l[3..7], 16) else {
            continue;
        };
        let Ok(rec_type) = u8::from_str_radix(&l[7..9], 16) else {
            continue;
        };
        match rec_type {
            0x00 => {
                if count == 0 {
                    continue;
                }
                let full_addr = base_addr.checked_add(u64::from(addr)).ok_or_else(|| {
                    ZiprError::CorruptHeader("IHEX record address overflow".into())
                })?;
                let _ = full_addr.checked_add(count as u64).ok_or_else(|| {
                    ZiprError::CorruptHeader("IHEX record end address overflow".into())
                })?;
                let mut data = Vec::with_capacity(count);
                for i in 0..count {
                    let b = u8::from_str_radix(&l[9 + i * 2..11 + i * 2], 16).map_err(|_| {
                        ZiprError::CorruptHeader("invalid hex in IHEX data record".into())
                    })?;
                    data.push(b);
                }
                segments.push((full_addr, data));
            }
            0x01 => {
                if count != 0 {
                    return Err(ZiprError::CorruptHeader(
                        "invalid IHEX EOF record length".into(),
                    ));
                }
                break;
            }
            0x02 => {
                if count != 2 || addr != 0 {
                    return Err(ZiprError::CorruptHeader(
                        "invalid IHEX extended segment address record".into(),
                    ));
                }
                let seg = u16::from_str_radix(&l[9..13], 16).map_err(|_| {
                    ZiprError::CorruptHeader("invalid hex in IHEX extended segment address".into())
                })?;
                base_addr = u64::from(seg) << 4;
            }
            0x03 | 0x05 => {
                if count != 4 || addr != 0 {
                    return Err(ZiprError::CorruptHeader(
                        "invalid IHEX start address record".into(),
                    ));
                }
            }
            0x04 => {
                if count != 2 || addr != 0 {
                    return Err(ZiprError::CorruptHeader(
                        "invalid IHEX extended linear address record".into(),
                    ));
                }
                let upper = u16::from_str_radix(&l[9..13], 16).map_err(|_| {
                    ZiprError::CorruptHeader("invalid hex in IHEX extended linear address".into())
                })?;
                base_addr = u64::from(upper) << 16;
            }
            other => {
                return Err(ZiprError::CorruptHeader(format!(
                    "unsupported IHEX record type 0x{other:02x}"
                )));
            }
        }
    }
    let (min_addr, bin) = if segments.is_empty() {
        (0u64, Vec::new())
    } else {
        segments.sort_by_key(|(start, _)| *start);
        let min_addr = segments[0].0;
        let mut max_end = min_addr;
        let mut prev_end = min_addr;
        for (idx, (start, data)) in segments.iter().enumerate() {
            let end = start
                .checked_add(data.len() as u64)
                .ok_or_else(|| ZiprError::CorruptHeader("IHEX record address overflow".into()))?;
            if idx > 0 {
                if *start < prev_end {
                    return Err(ZiprError::CorruptHeader(format!(
                        "overlapping IHEX records at address 0x{start:x} (previous ended at 0x{prev_end:x})"
                    )));
                }
                let gap = *start - prev_end;
                if gap > MAX_IHEX_GAP_BYTES {
                    return Err(ZiprError::CorruptHeader(format!(
                        "IHEX address gap ({gap} bytes) exceeds {} MiB safety limit",
                        MAX_IHEX_GAP_BYTES / (1024 * 1024)
                    )));
                }
            }
            let span = end - min_addr;
            if span > MAX_IHEX_OUTPUT_BYTES as u64 {
                return Err(ZiprError::CorruptHeader(format!(
                    "IHEX output span ({span} bytes) exceeds {} MiB safety limit",
                    MAX_IHEX_OUTPUT_BYTES / (1024 * 1024)
                )));
            }
            prev_end = end;
            max_end = max_end.max(end);
        }
        let total_len = usize::try_from(max_end - min_addr).map_err(|_| {
            ZiprError::CorruptHeader("IHEX output span exceeds addressable memory".into())
        })?;
        let mut bin = Vec::new();
        bin.try_reserve_exact(total_len)
            .map_err(|_| ZiprError::Codec {
                codec: "IHEX".into(),
                message: format!("cannot allocate {total_len} bytes for IHEX image"),
            })?;
        bin.resize(total_len, 0);
        for (start, data) in segments {
            let off = (start - min_addr) as usize;
            bin[off..off + data.len()].copy_from_slice(&data);
        }
        (min_addr, bin)
    };
    let mut e = VfsEntry::from_raw_path(0, "firmware.bin", false);
    e.size = bin.len() as u64;
    e.packed_size = bytes.len() as u64;
    e.data_offset = min_addr;
    Ok((vec![e], vec![SpanKind::SyntheticText(bin)]))
}

fn parse_swf(bytes: &[u8]) -> Result<(Vec<VfsEntry>, Vec<SpanKind>)> {
    if bytes.len() < 8 {
        return Err(ZiprError::CorruptHeader("SWF truncated".into()));
    }
    let file_length = u32::from_le_bytes(bytes[4..8].try_into().expect("4")) as usize;
    if file_length < 8 {
        return Err(ZiprError::CorruptHeader(format!(
            "SWF FileLength ({file_length}) smaller than 8-byte header"
        )));
    }
    let expected_body_len = file_length - 8;
    if expected_body_len > MAX_SWF_UNCOMPRESSED_BYTES {
        return Err(ZiprError::CorruptHeader(format!(
            "SWF uncompressed size ({file_length} bytes) exceeds {} MiB open-time safety limit",
            MAX_SWF_UNCOMPRESSED_BYTES / (1024 * 1024)
        )));
    }
    let body = match &bytes[0..3] {
        b"FWS" => {
            if bytes[8..].len() < expected_body_len {
                return Err(ZiprError::CorruptHeader("SWF FWS body truncated".into()));
            }
            bytes[8..8 + expected_body_len].to_vec()
        }
        b"CWS" => {
            BombGuard::new(BombLimits::default()).check_ratio(
                "swf_body.bin",
                expected_body_len as u64,
                bytes.len() as u64,
            )?;
            let decoded = decompress_zlib_bounded(&bytes[8..], expected_body_len)?;
            if decoded.len() != expected_body_len {
                return Err(ZiprError::CorruptHeader(format!(
                    "SWF CWS body size mismatch: expected {expected_body_len}, got {}",
                    decoded.len()
                )));
            }
            decoded
        }
        b"ZWS" => {
            if bytes.len() < 17 {
                return Err(ZiprError::CorruptHeader(
                    "SWF ZWS LZMA header truncated".into(),
                ));
            }
            let dict_size = u32::from_le_bytes(bytes[13..17].try_into().expect("4"));
            if dict_size > MAX_SWF_UNCOMPRESSED_BYTES as u32 {
                return Err(ZiprError::CorruptHeader(format!(
                    "SWF ZWS LZMA dictionary ({dict_size} bytes) exceeds {} MiB open-time safety limit",
                    MAX_SWF_UNCOMPRESSED_BYTES / (1024 * 1024)
                )));
            }
            BombGuard::new(BombLimits::default()).check_ratio(
                "swf_body.bin",
                expected_body_len as u64,
                bytes.len() as u64,
            )?;
            let decoded = decompress_bytes(CodecId::Lzma, &bytes[12..], Some(expected_body_len))?;
            if decoded.len() != expected_body_len {
                return Err(ZiprError::CorruptHeader(format!(
                    "SWF ZWS body size mismatch: expected {expected_body_len}, got {}",
                    decoded.len()
                )));
            }
            decoded
        }
        _ => return Err(ZiprError::CorruptHeader("invalid SWF magic".into())),
    };
    let mut e = VfsEntry::from_raw_path(0, "swf_body.bin", false);
    e.size = body.len() as u64;
    e.packed_size = bytes.len() as u64;
    Ok((vec![e], vec![SpanKind::SyntheticText(body)]))
}

fn parse_flv(bytes: &[u8]) -> Result<(Vec<VfsEntry>, Vec<SpanKind>)> {
    if bytes.len() < 13 || &bytes[0..3] != b"FLV" {
        return Err(ZiprError::CorruptHeader("invalid FLV header".into()));
    }
    let data_offset = u32::from_be_bytes(bytes[5..9].try_into().expect("4")) as usize;
    if data_offset < 9 {
        return Err(ZiprError::CorruptHeader(format!(
            "invalid FLV DataOffset {data_offset} (must be >= 9)"
        )));
    }
    let mut pos = data_offset
        .checked_add(4)
        .ok_or_else(|| ZiprError::CorruptHeader("FLV DataOffset overflow".into()))?;
    if pos > bytes.len() {
        return Err(ZiprError::CorruptHeader(format!(
            "FLV header DataOffset ({data_offset}) + PreviousTagSize0 out of bounds (len {})",
            bytes.len()
        )));
    }
    let mut video = Vec::new();
    let mut audio = Vec::new();
    while pos + 11 <= bytes.len() {
        let tag_type = bytes[pos];
        let data_size = ((bytes[pos + 1] as usize) << 16)
            | ((bytes[pos + 2] as usize) << 8)
            | (bytes[pos + 3] as usize);
        let payload_start = pos + 11;
        let Some(payload_end) = payload_start.checked_add(data_size) else {
            break;
        };
        if payload_end > bytes.len() {
            break;
        }
        match tag_type {
            8 => audio.extend_from_slice(&bytes[payload_start..payload_end]),
            9 => video.extend_from_slice(&bytes[payload_start..payload_end]),
            _ => {}
        }
        let Some(next_pos) = payload_end.checked_add(4) else {
            break;
        };
        if next_pos <= pos {
            break;
        }
        pos = next_pos;
    }
    let mut entries = Vec::new();
    let mut spans = Vec::new();
    if !video.is_empty() {
        let mut e = VfsEntry::from_raw_path(0, "video.elementary", false);
        e.size = video.len() as u64;
        e.packed_size = e.size;
        entries.push(e);
        spans.push(SpanKind::SyntheticText(video));
    }
    if !audio.is_empty() {
        let mut e = VfsEntry::from_raw_path(entries.len() as u64, "audio.elementary", false);
        e.size = audio.len() as u64;
        e.packed_size = e.size;
        entries.push(e);
        spans.push(SpanKind::SyntheticText(audio));
    }
    Ok((entries, spans))
}

fn parse_mub(bytes: &[u8]) -> Result<(Vec<VfsEntry>, Vec<SpanKind>)> {
    if bytes.len() < 8 {
        return Err(ZiprError::CorruptHeader("MUB header too small".into()));
    }
    let nfat = u32::from_be_bytes(bytes[4..8].try_into().expect("4")) as usize;
    let mut entries = Vec::new();
    let mut spans = Vec::new();
    for i in 0..nfat.min(16) {
        let off = 8 + i * 20;
        if off + 20 > bytes.len() {
            break;
        }
        let cpu = u32::from_be_bytes(bytes[off..off + 4].try_into().expect("4"));
        let slice_off = u32::from_be_bytes(bytes[off + 8..off + 12].try_into().expect("4")) as usize;
        let slice_size = u32::from_be_bytes(bytes[off + 12..off + 16].try_into().expect("4")) as usize;
        if slice_off
            .checked_add(slice_size)
            .is_none_or(|end| end > bytes.len())
        {
            continue;
        }
        let arch = match cpu {
            0x0100_0007 => "x86_64",
            0x0100_000C => "arm64",
            _ => "arch",
        };
        let mut e = VfsEntry::from_raw_path(i as u64, &format!("slice_{i}_{arch}.macho"), false);
        e.size = slice_size as u64;
        e.packed_size = slice_size as u64;
        entries.push(e);
        spans.push(SpanKind::Raw {
            offset: slice_off,
            len: slice_size,
        });
    }
    Ok((entries, spans))
}

fn parse_executable_view(
    format: FormatId,
    bytes: &[u8],
) -> Result<(Vec<VfsEntry>, Vec<SpanKind>)> {
    let summary = inspect_executable(bytes);
    let mut entries = Vec::new();
    let mut spans = Vec::new();

    if let Some(s) = summary {
        let report = format!(
            "Executable Format: {}\nArchitecture: {} ({}-bit {})\nEntry Point: {:?}\nSections/Commands: {:?}\n",
            s.kind, s.arch, s.bits, s.endianness, s.entry_point, s.section_count
        );
        let mut e = VfsEntry::from_raw_path(0, "executable_header.txt", false);
        e.size = report.len() as u64;
        e.packed_size = report.len() as u64;
        entries.push(e);
        spans.push(SpanKind::SyntheticText(report.into_bytes()));
    }
    let mut raw = VfsEntry::from_raw_path(entries.len() as u64, &format!("binary.{format:?}.bin"), false);
    raw.size = bytes.len() as u64;
    raw.packed_size = bytes.len() as u64;
    entries.push(raw);
    spans.push(SpanKind::Raw {
        offset: 0,
        len: bytes.len(),
    });
    Ok((entries, spans))
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compress, Compression, FlushCompress};
    use zipr_core::ExtractOptions;

    fn deflate_raw_block(data: &[u8], dict: Option<&[u8]>) -> Vec<u8> {
        let mut comp = Compress::new(Compression::default(), false);
        if let Some(d) = dict {
            comp.set_dictionary(d).unwrap();
        }
        let mut out = Vec::with_capacity(data.len() / 2 + 64);
        let mut in_pos = 0usize;
        let mut buf = [0u8; 8192];
        loop {
            let before_in = comp.total_in();
            let before_out = comp.total_out();
            let status = comp
                .compress(&data[in_pos..], &mut buf, FlushCompress::Finish)
                .unwrap();
            let consumed = (comp.total_in() - before_in) as usize;
            let produced = (comp.total_out() - before_out) as usize;
            in_pos += consumed;
            if produced > 0 {
                out.extend_from_slice(&buf[..produced]);
            }
            if status == Status::StreamEnd {
                break;
            }
            if consumed == 0 && produced == 0 {
                break;
            }
        }
        assert_eq!(in_pos, data.len(), "compressor did not consume all input");
        out
    }

    type CabFolderSpec = (u16, Vec<(Vec<u8>, u16)>);

    /// Build a minimal CAB with zero reserve fields, one CFFOLDER per entry,
    /// and CFDATA chunks laid out contiguously after the CFFILE table.
    /// Folder entries: (comp_type, chunks[(payload_bytes, cb_uncomp)]).
    /// File entries: (name, uoff, cb_file, folder_index).
    fn build_cab(
        folders: &[CabFolderSpec],
        files: &[(&str, u32, u32, u16)],
    ) -> Vec<u8> {
        let header_len = 36usize;
        let coff_files = header_len + folders.len() * 8;
        let files_len: usize = files.iter().map(|(name, ..)| 16 + name.len() + 1).sum();
        let cfdata_start = coff_files + files_len;
        let total_cfdata: usize = folders
            .iter()
            .flat_map(|(_, chunks)| chunks.iter())
            .map(|(payload, _)| 8 + payload.len())
            .sum();
        let total_len = cfdata_start + total_cfdata;
        let mut out = vec![0u8; total_len];

        out[0..4].copy_from_slice(b"MSCF");
        out[8..12].copy_from_slice(&(total_len as u32).to_le_bytes());
        out[16..20].copy_from_slice(&(coff_files as u32).to_le_bytes());
        out[24] = 1;
        out[25] = 1;
        out[26..28].copy_from_slice(&(folders.len() as u16).to_le_bytes());
        out[28..30].copy_from_slice(&(files.len() as u16).to_le_bytes());

        let mut cursor = cfdata_start;
        for (i, (comp_type, chunks)) in folders.iter().enumerate() {
            let fpos = header_len + i * 8;
            out[fpos..fpos + 4].copy_from_slice(&(cursor as u32).to_le_bytes());
            out[fpos + 4..fpos + 6].copy_from_slice(&(chunks.len() as u16).to_le_bytes());
            out[fpos + 6..fpos + 8].copy_from_slice(&comp_type.to_le_bytes());
            for (payload, uncomp) in chunks {
                let dpos = cursor;
                let payload_off = dpos + 8;
                out[dpos + 4..dpos + 6].copy_from_slice(&(payload.len() as u16).to_le_bytes());
                out[dpos + 6..dpos + 8].copy_from_slice(&uncomp.to_le_bytes());
                out[payload_off..payload_off + payload.len()].copy_from_slice(payload);
                cursor = payload_off + payload.len();
            }
        }

        let mut fpos = coff_files;
        for (name, uoff, cb_file, folder_idx) in files {
            out[fpos..fpos + 4].copy_from_slice(&cb_file.to_le_bytes());
            out[fpos + 4..fpos + 8].copy_from_slice(&uoff.to_le_bytes());
            out[fpos + 8..fpos + 10].copy_from_slice(&folder_idx.to_le_bytes());
            fpos += 16;
            out[fpos..fpos + name.len()].copy_from_slice(name.as_bytes());
            fpos += name.len();
            out[fpos] = 0;
            fpos += 1;
        }
        assert_eq!(fpos, cfdata_start);
        out
    }

    fn push_arj_record(
        out: &mut Vec<u8>,
        method: u8,
        file_type: u8,
        name: &str,
        data: &[u8],
        orig_size: usize,
        crc: u32,
    ) {
        let pos = out.len();
        let first_hdr_size = 24usize;
        let name_bytes = name.as_bytes();
        let hdr_size = first_hdr_size + name_bytes.len() + 1;
        out.extend_from_slice(b"\x60\xEA");
        out.extend_from_slice(&(hdr_size as u16).to_le_bytes());
        let fixed_start = out.len();
        out.resize(fixed_start + first_hdr_size, 0);
        out[pos + 4] = first_hdr_size as u8;
        out[pos + 9] = method;
        out[pos + 10] = file_type;
        out[pos + 16..pos + 20].copy_from_slice(&(data.len() as u32).to_le_bytes());
        out[pos + 20..pos + 24].copy_from_slice(&(orig_size as u32).to_le_bytes());
        out[pos + 24..pos + 28].copy_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.push(0);
        out.extend_from_slice(&[0u8; 4]); // basic header CRC32
        out.extend_from_slice(&0u16.to_le_bytes()); // extended header terminator
        out.extend_from_slice(data);
    }

    fn build_arj() -> Vec<u8> {
        let mut out = Vec::new();
        let main_basic_size = 20usize;
        out.extend_from_slice(b"\x60\xEA");
        out.extend_from_slice(&(main_basic_size as u16).to_le_bytes());
        out.resize(4 + main_basic_size, 0);
        out[4] = main_basic_size as u8;
        out.extend_from_slice(&[0u8; 4]); // main header CRC32
        out.extend_from_slice(&0u16.to_le_bytes()); // extended header terminator
        push_arj_record(
            &mut out,
            0,
            2,
            "stored.txt",
            b"hello",
            5,
            crc32fast::hash(b"hello"),
        );
        push_arj_record(
            &mut out,
            1,
            2,
            "compressed.txt",
            &[0xDE, 0xAD, 0xBE, 0xEF],
            8,
            0x1234_5678,
        );
        out
    }

    fn push_lzh_level0(
        out: &mut Vec<u8>,
        method: &str,
        name: &str,
        data: &[u8],
        orig_size: u32,
    ) {
        let name_bytes = name.as_bytes();
        let header_size = (20 + name_bytes.len() + 2) as u8;
        let pos = out.len();
        out.push(header_size);
        out.push(0); // header checksum
        out.extend_from_slice(method.as_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&orig_size.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // timestamp
        out.push(0x20); // attribute
        out.push(0); // level 0
        out.push(name_bytes.len() as u8);
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(&0u16.to_le_bytes()); // header CRC16
        assert_eq!(out.len() - pos, 2 + header_size as usize);
        out.extend_from_slice(data);
    }

    #[test]
    fn cab_store_multi_file_and_multi_chunk_respects_uoff() {
        let data = b"0123456789".to_vec();
        let chunks = vec![
            (data[0..4].to_vec(), 4u16),
            (data[4..10].to_vec(), 6u16),
        ];
        let cab = build_cab(
            &[(0u16, chunks)],
            &[
                ("cross.bin", 2, 6, 0),
                ("tail.bin", 8, 2, 0),
            ],
        );
        let container =
            InstallerContainer::open(FormatId::Cab, ArchiveSource::from_bytes("store.cab", cab))
                .unwrap();
        assert_eq!(container.entries().len(), 2);
        assert_eq!(
            container.read_entry_bytes(0, None, None).unwrap(),
            &data[2..8]
        );
        assert_eq!(
            container.read_entry_bytes(1, None, None).unwrap(),
            &data[8..10]
        );
        assert_eq!(
            container.read_entry_bytes(0, None, Some(3)).unwrap(),
            &data[2..5]
        );
    }

    #[test]
    fn cab_mszip_multi_block_carries_32k_dictionary_and_respects_uoff() {
        let block1: Vec<u8> = (0..32_768usize)
            .map(|i| ((i * 37 + (i / 251) + (i % 13) * 7) % 251) as u8)
            .collect();
        // Block 2 repeats long strings from block 1 so decoding requires the
        // rolling 32 KiB MSZip dictionary.
        let block2: Vec<u8> = block1[0..4096].iter().copied().cycle().take(32_768).collect();

        let def1 = deflate_raw_block(&block1, None);
        let def2 = deflate_raw_block(&block2, Some(&block1));
        let mut payload1 = b"CK".to_vec();
        payload1.extend_from_slice(&def1);
        let mut payload2 = b"CK".to_vec();
        payload2.extend_from_slice(&def2);

        let mut folder_data = Vec::with_capacity(block1.len() + block2.len());
        folder_data.extend_from_slice(&block1);
        folder_data.extend_from_slice(&block2);

        let cab = build_cab(
            &[(
                1u16,
                vec![(payload1, 32_768u16), (payload2, 32_768u16)],
            )],
            &[
                ("cross.bin", 32_000, 2_000, 0),
                ("dict.bin", 40_000, 5_000, 0),
            ],
        );
        let container =
            InstallerContainer::open(FormatId::Cab, ArchiveSource::from_bytes("mszip.cab", cab))
                .unwrap();
        assert_eq!(container.entries().len(), 2);
        assert_eq!(
            container.read_entry_bytes(0, None, None).unwrap(),
            &folder_data[32_000..34_000]
        );
        assert_eq!(
            container.read_entry_bytes(1, None, None).unwrap(),
            &folder_data[40_000..45_000]
        );
        assert_eq!(
            container.read_entry_bytes(1, None, Some(128)).unwrap(),
            &folder_data[40_000..40_128]
        );
    }

    #[test]
    fn cab_lzx_returns_unsupported_not_garbage() {
        let cab = build_cab(&[(3u16, vec![])], &[("lzx.bin", 0, 5, 0)]);
        let container =
            InstallerContainer::open(FormatId::Cab, ArchiveSource::from_bytes("lzx.cab", cab))
                .unwrap();
        assert_eq!(container.entries().len(), 1);
        assert_eq!(container.entries()[0].path, "lzx.bin");
        assert_eq!(container.entries()[0].codec, CodecId::Lzx);

        match container.read_entry_bytes(0, None, None) {
            Err(ZiprError::UnsupportedFormat(msg)) => assert!(msg.contains("LZX")),
            other => panic!("expected UnsupportedFormat for LZX, got {other:?}"),
        }

        let tmp = tempfile::tempdir().unwrap();
        let err = container
            .extract_to(&ExtractOptions::new(tmp.path()), None)
            .unwrap_err();
        assert!(matches!(err, ZiprError::UnsupportedFormat(_)));
    }

    #[test]
    fn arj_store_extracts_and_compressed_returns_unsupported() {
        let arj = build_arj();
        let container =
            InstallerContainer::open(FormatId::Arj, ArchiveSource::from_bytes("test.arj", arj))
                .unwrap();
        assert_eq!(container.entries().len(), 2);
        assert_eq!(container.entries()[0].path, "stored.txt");
        assert_eq!(
            container.entries()[0].crc32,
            Some(crc32fast::hash(b"hello"))
        );
        assert_eq!(
            container.read_entry_bytes(0, None, None).unwrap(),
            b"hello"
        );
        match container.read_entry_bytes(1, None, None) {
            Err(ZiprError::UnsupportedFormat(msg)) => assert!(msg.contains("method 1")),
            other => panic!("expected UnsupportedFormat for ARJ method 1, got {other:?}"),
        }

        let tmp = tempfile::tempdir().unwrap();
        let mut opts = ExtractOptions::new(tmp.path());
        opts.selected_ids = Some(vec![0]);
        let sum = container.extract_to(&opts, None).unwrap();
        assert_eq!(sum.files_extracted, 1);
        assert_eq!(std::fs::read(tmp.path().join("stored.txt")).unwrap(), b"hello");
    }

    #[test]
    fn lzh_multi_file_store_and_compressed_returns_unsupported() {
        let mut lzh = Vec::new();
        push_lzh_level0(&mut lzh, "-lh0-", "stored.txt", b"hello", 5);
        push_lzh_level0(
            &mut lzh,
            "-lh5-",
            "compressed.txt",
            &[1, 2, 3, 4],
            10,
        );
        let container =
            InstallerContainer::open(FormatId::Lzh, ArchiveSource::from_bytes("test.lzh", lzh))
                .unwrap();
        assert_eq!(container.entries().len(), 2);
        assert_eq!(container.entries()[0].path, "stored.txt");
        assert_eq!(container.entries()[1].path, "compressed.txt");
        assert_eq!(
            container.read_entry_bytes(0, None, None).unwrap(),
            b"hello"
        );
        match container.read_entry_bytes(1, None, None) {
            Err(ZiprError::UnsupportedFormat(msg)) => assert!(msg.contains("-lh5-")),
            other => panic!("expected UnsupportedFormat for LZH -lh5-, got {other:?}"),
        }
    }

    #[test]
    fn lzh_level1_extended_dir_and_filename_extracts_cleanly() {
        let dir = b"sub\xFFdir";
        let filename = b"hello.txt";
        let payload = b"hello level1";
        let dir_ext_size = 1 + dir.len() + 2;
        let name_ext_size = 1 + filename.len() + 2;
        let ext_total = dir_ext_size + name_ext_size;
        let comp_size = (payload.len() + ext_total) as u32;
        let orig_size = payload.len() as u32;

        let mut lzh = Vec::new();
        lzh.push(25u8); // basic header size excluding 2-byte prefix (no basic filename)
        lzh.push(0); // header checksum
        lzh.extend_from_slice(b"-lh0-");
        lzh.extend_from_slice(&comp_size.to_le_bytes());
        lzh.extend_from_slice(&orig_size.to_le_bytes());
        lzh.extend_from_slice(&0u32.to_le_bytes()); // timestamp
        lzh.push(0x20); // attribute
        lzh.push(1); // level 1
        lzh.push(0); // basic filename length
        lzh.extend_from_slice(&0u16.to_le_bytes()); // header CRC16
        lzh.push(0); // OS ID
        lzh.extend_from_slice(&(dir_ext_size as u16).to_le_bytes()); // first_ext_size

        // 0x02 directory extended header: [type][data][next_ext_size]
        lzh.push(0x02);
        lzh.extend_from_slice(dir);
        lzh.extend_from_slice(&(name_ext_size as u16).to_le_bytes());

        // 0x01 filename extended header: [type][data][next_ext_size = 0]
        lzh.push(0x01);
        lzh.extend_from_slice(filename);
        lzh.extend_from_slice(&0u16.to_le_bytes());

        lzh.extend_from_slice(payload);

        let container =
            InstallerContainer::open(FormatId::Lzh, ArchiveSource::from_bytes("level1.lzh", lzh))
                .unwrap();
        assert_eq!(container.entries().len(), 1);
        assert_eq!(container.entries()[0].path, "sub/dir/hello.txt");
        assert_eq!(
            container.read_entry_bytes(0, None, None).unwrap(),
            payload
        );
    }

    fn ihex_record(addr: u16, rec_type: u8, data: &[u8]) -> String {
        let mut bytes = Vec::with_capacity(4 + data.len());
        bytes.push(data.len() as u8);
        bytes.extend_from_slice(&addr.to_be_bytes());
        bytes.push(rec_type);
        bytes.extend_from_slice(data);
        let sum = bytes.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
        let checksum = (!sum).wrapping_add(1);
        let mut line = String::from(":");
        for b in bytes {
            line.push_str(&format!("{b:02X}"));
        }
        line.push_str(&format!("{checksum:02X}\n"));
        line
    }

    #[test]
    fn ihex_tracks_extended_addresses_gaps_out_of_order_and_eof() {
        let mut seg_hex = String::new();
        seg_hex.push_str(&ihex_record(0, 0x02, &0x1000u16.to_be_bytes())); // base 0x10000
        seg_hex.push_str(&ihex_record(0x0010, 0x00, b"AB"));
        seg_hex.push_str(&ihex_record(0x0014, 0x00, b"CD"));
        seg_hex.push_str(&ihex_record(0, 0x01, &[])); // EOF
        seg_hex.push_str(&ihex_record(0x0016, 0x00, b"ZZ")); // ignored after EOF

        let c = InstallerContainer::open(
            FormatId::Ihex,
            ArchiveSource::from_bytes("seg.hex", seg_hex.into_bytes()),
        )
        .unwrap();
        assert_eq!(c.entries()[0].data_offset, 0x10010);
        assert_eq!(c.read_entry_bytes(0, None, None).unwrap(), b"AB\0\0CD");

        let mut lin_hex = String::new();
        lin_hex.push_str(&ihex_record(0, 0x04, &0x0800u16.to_be_bytes())); // base 0x0800_0000
        lin_hex.push_str(&ihex_record(0x0004, 0x00, &[0x03, 0x04])); // out of order
        lin_hex.push_str(&ihex_record(0x0000, 0x00, &[0x01, 0x02]));
        lin_hex.push_str(&ihex_record(0, 0x01, &[]));

        let lc = InstallerContainer::open(
            FormatId::Ihex,
            ArchiveSource::from_bytes("lin.hex", lin_hex.into_bytes()),
        )
        .unwrap();
        assert_eq!(lc.entries()[0].data_offset, 0x0800_0000);
        assert_eq!(
            lc.read_entry_bytes(0, None, None).unwrap(),
            &[0x01, 0x02, 0x00, 0x00, 0x03, 0x04]
        );
    }

    #[test]
    fn ihex_rejects_overlap_and_huge_gap() {
        let mut overlap = String::new();
        overlap.push_str(&ihex_record(0x0000, 0x00, b"AAAA"));
        overlap.push_str(&ihex_record(0x0002, 0x00, b"BBBB"));
        overlap.push_str(&ihex_record(0, 0x01, &[]));
        assert!(
            InstallerContainer::open(
                FormatId::Ihex,
                ArchiveSource::from_bytes("overlap.hex", overlap.into_bytes()),
            )
            .is_err()
        );

        let mut gap = String::new();
        gap.push_str(&ihex_record(0, 0x04, &0x0000u16.to_be_bytes()));
        gap.push_str(&ihex_record(0x0000, 0x00, b"A"));
        gap.push_str(&ihex_record(0, 0x04, &0x0101u16.to_be_bytes())); // > 16 MiB gap
        gap.push_str(&ihex_record(0x0000, 0x00, b"B"));
        gap.push_str(&ihex_record(0, 0x01, &[]));
        assert!(
            InstallerContainer::open(
                FormatId::Ihex,
                ArchiveSource::from_bytes("gap.hex", gap.into_bytes()),
            )
            .is_err()
        );
    }

    #[test]
    fn swf_validates_file_length_and_bounds_open_time_decompression() {
        use flate2::write::ZlibEncoder;

        // Valid FWS
        let mut fws = b"FWS\x09".to_vec();
        fws.extend_from_slice(&12u32.to_le_bytes());
        fws.extend_from_slice(b"TEST");
        let fc =
            InstallerContainer::open(FormatId::Swf, ArchiveSource::from_bytes("ok.swf", fws))
                .unwrap();
        assert_eq!(fc.read_entry_bytes(0, None, None).unwrap(), b"TEST");

        // Invalid FWS FileLength < 8
        let mut bad_fws = b"FWS\x09".to_vec();
        bad_fws.extend_from_slice(&7u32.to_le_bytes());
        assert!(
            InstallerContainer::open(FormatId::Swf, ArchiveSource::from_bytes("bad.swf", bad_fws))
                .is_err()
        );

        // Valid CWS
        let plain = b"hello swf";
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(plain).unwrap();
        let compressed = enc.finish().unwrap();
        let mut cws = b"CWS\x09".to_vec();
        cws.extend_from_slice(&((8 + plain.len()) as u32).to_le_bytes());
        cws.extend_from_slice(&compressed);
        let cc =
            InstallerContainer::open(FormatId::Swf, ArchiveSource::from_bytes("ok.cws", cws))
                .unwrap();
        assert_eq!(cc.read_entry_bytes(0, None, None).unwrap(), plain);

        // CWS exceeding 64 MiB open-time safety limit
        let mut huge_cws = b"CWS\x09".to_vec();
        huge_cws.extend_from_slice(&(100 * 1024 * 1024u32).to_le_bytes());
        let err = InstallerContainer::open(
            FormatId::Swf,
            ArchiveSource::from_bytes("huge.swf", huge_cws),
        )
        .err()
        .expect("oversized CWS must fail");
        assert!(err.to_string().contains("safety limit"), "{err}");

        // CWS bomb ratio check before decompression (40 MiB declared from tiny input)
        let mut ratio_cws = b"CWS\x09".to_vec();
        ratio_cws.extend_from_slice(&(40 * 1024 * 1024u32 + 8).to_le_bytes());
        ratio_cws.extend_from_slice(&[0u8; 32]);
        let rerr = InstallerContainer::open(
            FormatId::Swf,
            ArchiveSource::from_bytes("ratio.swf", ratio_cws),
        )
        .err()
        .expect("high-ratio CWS must fail");
        assert!(rerr.to_string().contains("decompression bomb"), "{rerr}");

        // CWS lying about FileLength (declares 4 body bytes, stream expands to 64 bytes)
        let mut lie_enc = ZlibEncoder::new(Vec::new(), Compression::default());
        lie_enc.write_all(&[0x55u8; 64]).unwrap();
        let lie_z = lie_enc.finish().unwrap();
        let mut lie_cws = b"CWS\x09".to_vec();
        lie_cws.extend_from_slice(&12u32.to_le_bytes());
        lie_cws.extend_from_slice(&lie_z);
        assert!(
            InstallerContainer::open(FormatId::Swf, ArchiveSource::from_bytes("lie.swf", lie_cws))
                .is_err()
        );

        // ZWS exceeding 64 MiB open-time safety limit
        let mut huge_zws = b"ZWS\x0D".to_vec();
        huge_zws.extend_from_slice(&(100 * 1024 * 1024u32).to_le_bytes());
        huge_zws.extend_from_slice(&[0u8; 16]);
        assert!(
            InstallerContainer::open(
                FormatId::Swf,
                ArchiveSource::from_bytes("huge.zws", huge_zws),
            )
            .is_err()
        );
    }

    #[test]
    fn flv_respects_data_offset_and_rejects_invalid_offsets() {
        let mut flv = Vec::new();
        flv.extend_from_slice(b"FLV");
        flv.push(1); // version
        flv.push(0x01); // has video
        flv.extend_from_slice(&17u32.to_be_bytes()); // DataOffset = 17 (8 extra header bytes)
        flv.extend_from_slice(&[0xFFu8; 8]); // extended header padding
        flv.extend_from_slice(&0u32.to_be_bytes()); // PreviousTagSize0
        // Video tag at offset 21: type 9, payload "VID" (3 bytes)
        flv.push(9);
        flv.extend_from_slice(&[0, 0, 3]);
        flv.extend_from_slice(&[0; 7]); // timestamp + stream id
        flv.extend_from_slice(b"VID");
        flv.extend_from_slice(&14u32.to_be_bytes());

        let c = InstallerContainer::open(FormatId::Flv, ArchiveSource::from_bytes("ext.flv", flv))
            .unwrap();
        assert_eq!(c.entries().len(), 1);
        assert_eq!(c.entries()[0].path, "video.elementary");
        assert_eq!(c.read_entry_bytes(0, None, None).unwrap(), b"VID");

        for bad_off in [8u32, 999u32, u32::MAX] {
            let mut bad = b"FLV\x01\x01".to_vec();
            bad.extend_from_slice(&bad_off.to_be_bytes());
            bad.extend_from_slice(&0u32.to_be_bytes());
            assert!(
                InstallerContainer::open(FormatId::Flv, ArchiveSource::from_bytes("bad.flv", bad))
                    .is_err(),
                "FLV DataOffset {bad_off} must be rejected"
            );
        }
    }

    #[test]
    fn szdd_and_installer_materialization_guards() {
        // Reject oversized SZDD at open time (> 64 MiB).
        let mut huge_szdd = b"SZDD\x88\xF0\x27\x33A_".to_vec();
        huge_szdd.extend_from_slice(&(100 * 1024 * 1024u32).to_le_bytes());
        assert!(
            InstallerContainer::open(
                FormatId::Mslz,
                ArchiveSource::from_bytes("huge.ex_", huge_szdd),
            )
            .is_err()
        );

        // Skip full SZDD decode when requested cap or BombLimits is much smaller.
        let mut big_szdd = b"SZDD\x88\xF0\x27\x33A_".to_vec();
        big_szdd.extend_from_slice(&(10 * 1024 * 1024u32).to_le_bytes());
        let mut sz_entry = VfsEntry::from_raw_path(0, "big.exe", false);
        sz_entry.size = 10 * 1024 * 1024;
        sz_entry.packed_size = big_szdd.len() as u64;
        let sz_c = InstallerContainer {
            format: FormatId::Mslz,
            source: ArchiveSource::from_bytes("big.ex_", big_szdd),
            entries: vec![sz_entry],
            spans: vec![SpanKind::Szdd],
        };
        assert!(
            sz_c.read_entry_bytes(0, None, Some(64))
                .unwrap_err()
                .to_string()
                .contains("requested cap")
        );
        let lim = BombLimits {
            max_total_bytes: Some(64),
            ..Default::default()
        };
        assert!(
            sz_c.write_entry_to(0, None, &lim, None, &mut Vec::new())
                .unwrap_err()
                .to_string()
                .contains("bomb limit")
        );

        // MsiFatChain enforces 256 MiB in-memory cap on unbounded read_entry_bytes.
        let big = 257 * 1024 * 1024usize;
        let mut msi_entry = VfsEntry::from_raw_path(0, "huge.bin", false);
        msi_entry.size = big as u64;
        msi_entry.packed_size = big as u64;
        let msi_c = InstallerContainer {
            format: FormatId::MsiCom,
            source: ArchiveSource::from_bytes("big.msi", vec![0x7Au8; 1024]),
            entries: vec![msi_entry],
            spans: vec![SpanKind::MsiFatChain {
                sectors: vec![0],
                size: big,
                sector_size: 512,
            }],
        };
        assert!(
            msi_c
                .read_entry_bytes(0, None, None)
                .unwrap_err()
                .to_string()
                .contains("256 MiB")
        );
        assert_eq!(msi_c.read_entry_bytes(0, None, Some(16)).unwrap(), [0x7A; 16]);
    }
}
