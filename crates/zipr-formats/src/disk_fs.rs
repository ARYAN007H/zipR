use std::collections::HashSet;
use std::fs;
use std::io::{BufWriter, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;
use zipr_codecs::decompress_zlib_bounded;

use zipr_core::{
    ArchiveContainer, ArchiveSource, BombGuard, BombLimits, CodecId, DropCacheBufWriter, ExtractOptions,
    ExtractSummary, FormatId, FormatSupport, ProgressUpdate, Result, VfsEntry, ZiprError,
    open_target_for_policy_checked, prepare_extract_targets, set_file_mtime_safe,
    set_file_permissions_safe,
};

/// Maximum bytes allowed when materializing a disk image entry completely into RAM via `read_entry_bytes`.
/// Callers extracting larger images must use streaming `ArchiveContainer::extract_to`.
const MAX_DISK_IN_MEMORY_BYTES: usize = 256 * 1024 * 1024;
/// Hard upper bound on declared virtual disk sizes to prevent integer/allocation DoS on crafted headers.
const MAX_VIRTUAL_DISK_BYTES: u64 = 64 * 1024 * 1024 * 1024;
/// Maximum number of chunks allowed in an Android sparse image header.
const MAX_ANDROID_SPARSE_CHUNKS: usize = 262_144;
/// Bounded scratch buffer size (1 MiB, <= 2 MiB) used for streaming sparse/zero/fill writes to disk.
const STREAM_SCRATCH_BYTES: usize = 1024 * 1024;
/// Ceiling for in-memory compressed-cluster amplification inside `materialize_qcow2`.
const MAX_IN_MEMORY_QCOW2_RATIO: u64 = 250;

fn resolve_in_memory_target_len(
    codec: &str,
    total_bytes: u64,
    max_bytes: Option<usize>,
) -> Result<usize> {
    let cap_u64 = max_bytes.map_or(total_bytes, |lim| total_bytes.min(lim as u64));
    if cap_u64 > MAX_DISK_IN_MEMORY_BYTES as u64 {
        return Err(ZiprError::Codec {
            codec: codec.into(),
            message: format!(
                "virtual disk entry size ({cap_u64} bytes) exceeds {} MiB in-memory limit; use streaming extraction (extract_to)",
                MAX_DISK_IN_MEMORY_BYTES / (1024 * 1024)
            ),
        });
    }
    usize::try_from(cap_u64).map_err(|_| ZiprError::Codec {
        codec: codec.into(),
        message: "virtual disk size exceeds addressable memory".into(),
    })
}

fn validate_virtual_disk_size(codec: &str, virtual_size: u64) -> Result<()> {
    if virtual_size > MAX_VIRTUAL_DISK_BYTES {
        return Err(ZiprError::CorruptHeader(format!(
            "{codec} declared virtual size ({virtual_size} bytes) exceeds {} GiB safety limit",
            MAX_VIRTUAL_DISK_BYTES / (1024 * 1024 * 1024)
        )));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn stream_write_slice<W: Write + ?Sized>(
    writer: &mut W,
    data: &[u8],
    entry_name: &str,
    packed_size: u64,
    written: &mut u64,
    bomb_guard: &BombGuard,
    cancel_flag: &std::sync::atomic::AtomicBool,
) -> Result<()> {
    for chunk in data.chunks(STREAM_SCRATCH_BYTES) {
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

#[allow(clippy::too_many_arguments)]
fn stream_write_zeros<W: Write + ?Sized>(
    writer: &mut W,
    mut remaining: u64,
    zero_buf: &[u8],
    entry_name: &str,
    packed_size: u64,
    written: &mut u64,
    bomb_guard: &BombGuard,
    cancel_flag: &std::sync::atomic::AtomicBool,
) -> Result<()> {
    while remaining > 0 {
        if cancel_flag.load(Ordering::Relaxed) {
            return Err(ZiprError::Cancelled);
        }
        let take = (remaining as usize).min(zero_buf.len());
        let n = take as u64;
        *written = written.saturating_add(n);
        bomb_guard.record_bytes(n)?;
        bomb_guard.check_ratio(entry_name, *written, packed_size)?;
        writer.write_all(&zero_buf[..take])?;
        remaining -= n;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn stream_write_fill<W: Write + ?Sized>(
    writer: &mut W,
    pattern: [u8; 4],
    mut remaining: u64,
    scratch: &mut [u8],
    entry_name: &str,
    packed_size: u64,
    written: &mut u64,
    bomb_guard: &BombGuard,
    cancel_flag: &std::sync::atomic::AtomicBool,
) -> Result<()> {
    if remaining == 0 {
        return Ok(());
    }
    let fill_len = (remaining as usize).min(scratch.len());
    for (i, b) in scratch[..fill_len].iter_mut().enumerate() {
        *b = pattern[i & 3];
    }
    let mut phase = 0usize;
    while remaining > 0 {
        if cancel_flag.load(Ordering::Relaxed) {
            return Err(ZiprError::Cancelled);
        }
        let take = (remaining as usize).min(scratch.len());
        if phase == 0 {
            writer.write_all(&scratch[..take])?;
        } else {
            for (i, b) in scratch[..take].iter_mut().enumerate() {
                *b = pattern[(phase + i) & 3];
            }
            writer.write_all(&scratch[..take])?;
        }
        phase = (phase + take) & 3;
        let n = take as u64;
        *written = written.saturating_add(n);
        bomb_guard.record_bytes(n)?;
        bomb_guard.check_ratio(entry_name, *written, packed_size)?;
        remaining -= n;
    }
    Ok(())
}

#[derive(Debug, Clone)]
enum SparseRun {
    Raw { offset: usize, len: usize },
    Fill { pattern: [u8; 4], len: usize },
    Zero { len: usize },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExtentRun {
    Data { offset: usize, len: usize },
    Sparse { len: u64 },
}

#[derive(Debug, Clone)]
enum DiskSpan {
    Raw {
        offset: usize,
        len: usize,
    },
    Extents(Vec<ExtentRun>),
    Synthetic(Vec<u8>),
    AndroidSparse {
        runs: Vec<SparseRun>,
        total_bytes: u64,
    },
    DynamicVhd {
        table_offset: usize,
        max_entries: usize,
        block_size: usize,
        bitmap_size: usize,
        virtual_size: u64,
    },
    Qcow2 {
        cluster_bits: u32,
        cluster_size: usize,
        l1_offset: usize,
        l1_size: usize,
        compression_type: u8,
        virtual_size: u64,
    },
    Vdi {
        image_type: u32,
        offset_blocks: usize,
        offset_data: usize,
        block_size: usize,
        blocks_in_hdd: usize,
        virtual_size: u64,
    },
    Vhdx {
        bat_offset: usize,
        bat_len: usize,
        block_size: u64,
        logical_sector_size: u64,
        virtual_size: u64,
    },
    Vmdk {
        grains: Vec<u64>,
        grain_bytes: usize,
        virtual_size: u64,
        compressed: bool,
        has_markers: bool,
    },
}

/// Wave 3 unified parser for Disk, Partition, Virtual Machine, and Filesystem Images:
/// ISO-9660(+Joliet), UDF, GPT, MBR, APM, FAT12/16/32, NTFS, EXT2/3/4, HFS+, APFS,
/// SquashFS, CramFS, DMG, Sparse, VHD, VHDX, VDI, VMDK, QCOW2, UEFI, AVB, LVM, LP.
pub struct DiskImageContainer {
    format: FormatId,
    source: ArchiveSource,
    entries: Vec<VfsEntry>,
    spans: Vec<DiskSpan>,
}

impl DiskImageContainer {
    pub fn open(format: FormatId, source: ArchiveSource) -> Result<Self> {
        if format.support() == FormatSupport::IdentifyOnly {
            return Err(ZiprError::UnsupportedFormat(format!(
                "{} is currently identify-only; extraction is not yet implemented",
                format.descriptor().name
            )));
        }
        let bytes = source.as_bytes();
        let (entries, spans) = match format {
            FormatId::Iso => parse_iso9660(bytes)?,
            FormatId::Gpt => parse_gpt(bytes)?,
            FormatId::Mbr => parse_mbr(bytes)?,
            FormatId::Apm => parse_apm(bytes)?,
            FormatId::Fat => parse_fat(bytes)?,
            FormatId::Ntfs => parse_ntfs(bytes)?,
            FormatId::Sparse => parse_android_sparse(bytes)?,
            FormatId::Vhd => parse_vhd(bytes)?,
            FormatId::Vhdx => parse_vhdx(bytes)?,
            FormatId::Qcow2 => parse_qcow2(bytes)?,
            FormatId::Vdi => parse_vdi(bytes)?,
            FormatId::Vmdk => parse_vmdk(bytes)?,
            _ => return Err(ZiprError::UnsupportedFormat(format!("{format:?}"))),
        };
        Ok(Self {
            format,
            source,
            entries,
            spans,
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn stream_extents<W: Write + ?Sized>(
    bytes: &[u8],
    runs: &[ExtentRun],
    declared_size: u64,
    writer: &mut W,
    zero_buf: &[u8],
    entry_name: &str,
    packed_size: u64,
    written: &mut u64,
    bomb_guard: &BombGuard,
    cancel_flag: &AtomicBool,
) -> Result<()> {
    let mut remaining = declared_size;
    for run in runs {
        if remaining == 0 {
            break;
        }
        if cancel_flag.load(Ordering::Relaxed) {
            return Err(ZiprError::Cancelled);
        }
        match *run {
            ExtentRun::Data { offset, len } => {
                let take_u64 = (len as u64).min(remaining);
                let take = usize::try_from(take_u64).map_err(|_| {
                    ZiprError::CorruptHeader("NTFS data extent length overflow".into())
                })?;
                let end = offset.checked_add(take).ok_or_else(|| {
                    ZiprError::CorruptHeader("NTFS data extent offset overflow".into())
                })?;
                if end > bytes.len() {
                    return Err(ZiprError::CorruptHeader(
                        "NTFS data extent out of bounds".into(),
                    ));
                }
                stream_write_slice(
                    writer,
                    &bytes[offset..end],
                    entry_name,
                    packed_size,
                    written,
                    bomb_guard,
                    cancel_flag,
                )?;
                remaining -= take_u64;
            }
            ExtentRun::Sparse { len } => {
                let take = len.min(remaining);
                stream_write_zeros(
                    writer,
                    take,
                    zero_buf,
                    entry_name,
                    packed_size,
                    written,
                    bomb_guard,
                    cancel_flag,
                )?;
                remaining -= take;
            }
        }
    }
    if remaining > 0 {
        return Err(ZiprError::CorruptHeader(format!(
            "NTFS extent list shorter than declared size ({declared_size} bytes, short by {remaining} bytes)"
        )));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn stream_disk_span<W: Write + ?Sized>(
    bytes: &[u8],
    entry: &VfsEntry,
    span: &DiskSpan,
    writer: &mut W,
    zero_buf: &[u8],
    fill_scratch: &mut Vec<u8>,
    entry_written: &mut u64,
    bomb_guard: &BombGuard,
    cancel_flag: &AtomicBool,
) -> Result<()> {
    match span {
        DiskSpan::Raw { offset, len } => {
            if *offset > bytes.len() {
                return Err(ZiprError::CorruptHeader("disk span out of bounds".into()));
            }
            let span_len = (*len as u64).min(entry.size);
            let avail = (bytes.len() - *offset) as u64;
            let take = usize::try_from(span_len.min(avail))
                .map_err(|_| ZiprError::CorruptHeader("disk span length overflow".into()))?;
            let end = offset
                .checked_add(take)
                .ok_or_else(|| ZiprError::CorruptHeader("disk span offset overflow".into()))?;
            stream_write_slice(
                writer,
                &bytes[*offset..end],
                &entry.path,
                entry.packed_size,
                entry_written,
                bomb_guard,
                cancel_flag,
            )?;
        }
        DiskSpan::Extents(runs) => {
            stream_extents(
                bytes,
                runs,
                entry.size,
                writer,
                zero_buf,
                &entry.path,
                entry.packed_size,
                entry_written,
                bomb_guard,
                cancel_flag,
            )?;
        }
        DiskSpan::Synthetic(v) => {
            stream_write_slice(
                writer,
                v,
                &entry.path,
                entry.packed_size,
                entry_written,
                bomb_guard,
                cancel_flag,
            )?;
        }
        DiskSpan::AndroidSparse { runs, total_bytes } => {
            if fill_scratch.is_empty() {
                fill_scratch.resize(STREAM_SCRATCH_BYTES, 0);
            }
            stream_android_sparse(
                bytes,
                runs,
                *total_bytes,
                writer,
                zero_buf,
                fill_scratch,
                &entry.path,
                entry.packed_size,
                entry_written,
                bomb_guard,
                cancel_flag,
            )?;
        }
        DiskSpan::DynamicVhd {
            table_offset,
            max_entries,
            block_size,
            bitmap_size,
            virtual_size,
        } => {
            stream_dynamic_vhd(
                bytes,
                *table_offset,
                *max_entries,
                *block_size,
                *bitmap_size,
                *virtual_size,
                writer,
                zero_buf,
                &entry.path,
                entry.packed_size,
                entry_written,
                bomb_guard,
                cancel_flag,
            )?;
        }
        DiskSpan::Qcow2 {
            cluster_bits,
            cluster_size,
            l1_offset,
            l1_size,
            compression_type,
            virtual_size,
        } => {
            stream_qcow2(
                bytes,
                *cluster_bits,
                *cluster_size,
                *l1_offset,
                *l1_size,
                *compression_type,
                *virtual_size,
                writer,
                zero_buf,
                &entry.path,
                entry.packed_size,
                entry_written,
                bomb_guard,
                cancel_flag,
            )?;
        }
        DiskSpan::Vdi {
            image_type,
            offset_blocks,
            offset_data,
            block_size,
            blocks_in_hdd,
            virtual_size,
        } => {
            stream_vdi(
                bytes,
                *image_type,
                *offset_blocks,
                *offset_data,
                *block_size,
                *blocks_in_hdd,
                *virtual_size,
                writer,
                zero_buf,
                &entry.path,
                entry.packed_size,
                entry_written,
                bomb_guard,
                cancel_flag,
            )?;
        }
        DiskSpan::Vhdx {
            bat_offset,
            bat_len,
            block_size,
            logical_sector_size,
            virtual_size,
        } => {
            stream_vhdx(
                bytes,
                *bat_offset,
                *bat_len,
                *block_size,
                *logical_sector_size,
                *virtual_size,
                writer,
                zero_buf,
                &entry.path,
                entry.packed_size,
                entry_written,
                bomb_guard,
                cancel_flag,
            )?;
        }
        DiskSpan::Vmdk {
            grains,
            grain_bytes,
            virtual_size,
            compressed,
            has_markers,
        } => {
            stream_vmdk(
                bytes,
                grains,
                *grain_bytes,
                *virtual_size,
                *compressed,
                *has_markers,
                writer,
                zero_buf,
                &entry.path,
                entry.packed_size,
                entry_written,
                bomb_guard,
                cancel_flag,
            )?;
        }
    }
    Ok(())
}

impl ArchiveContainer for DiskImageContainer {
    fn format(&self) -> FormatId {
        self.format
    }

    fn source_name(&self) -> &str {
        self.source.name()
    }

    fn entries(&self) -> &[VfsEntry] {
        &self.entries
    }

    fn verify_all(&self, _password: Option<&str>) -> Result<(u64, u64)> {
        let mut files = 0u64;
        let mut total = 0u64;
        let bytes = self.source.as_bytes();
        let guard = BombGuard::new(Default::default());
        let cancel = AtomicBool::new(false);
        let mut sink = std::io::sink();
        let zero_buf = vec![0u8; STREAM_SCRATCH_BYTES];
        let mut fill_scratch = Vec::new();
        for (idx, entry) in self.entries.iter().enumerate() {
            if entry.is_dir || entry.is_symlink {
                continue;
            }
            let span = self
                .spans
                .get(idx)
                .ok_or_else(|| ZiprError::EntryNotFound(entry.id.to_string()))?;
            let mut written = 0u64;
            guard.record_file()?;
            stream_disk_span(
                bytes,
                entry,
                span,
                &mut sink,
                &zero_buf,
                &mut fill_scratch,
                &mut written,
                &guard,
                &cancel,
            )?;
            files += 1;
            total = total.checked_add(written).ok_or_else(|| ZiprError::Codec {
                codec: "disk image".into(),
                message: "verification byte count overflow".into(),
            })?;
        }
        Ok((files, total))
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
            DiskSpan::Raw { offset, len } => {
                if *offset > bytes.len() {
                    return Err(ZiprError::CorruptHeader("disk span out of bounds".into()));
                }
                let entry_size = self.entries[idx].size;
                let span_len = (*len as u64).min(entry_size);
                let target_len = resolve_in_memory_target_len("disk raw", span_len, max_bytes)?;
                let avail = bytes.len() - *offset;
                let take = target_len.min(avail);
                let end = offset
                    .checked_add(take)
                    .ok_or_else(|| ZiprError::CorruptHeader("disk span offset overflow".into()))?;
                bytes[*offset..end].to_vec()
            }
            DiskSpan::Extents(runs) => {
                let entry_size = self.entries[idx].size;
                let summed = runs.iter().try_fold(0u64, |acc, r| {
                    let rlen = match *r {
                        ExtentRun::Data { len, .. } => len as u64,
                        ExtentRun::Sparse { len } => len,
                    };
                    acc.checked_add(rlen).ok_or_else(|| {
                        ZiprError::CorruptHeader("NTFS extent list total length overflow".into())
                    })
                })?;
                if summed < entry_size {
                    return Err(ZiprError::CorruptHeader(format!(
                        "NTFS extent list shorter than declared size ({entry_size} bytes, got {summed} bytes)"
                    )));
                }
                let effective_len = entry_size.min(summed);
                let target_len = resolve_in_memory_target_len("NTFS", effective_len, max_bytes)?;
                let mut acc = Vec::new();
                acc.try_reserve_exact(target_len)
                    .map_err(|_| ZiprError::Codec {
                        codec: "NTFS".into(),
                        message: format!("cannot allocate {target_len} bytes for NTFS entry"),
                    })?;
                for run in runs {
                    let rem = target_len.saturating_sub(acc.len());
                    if rem == 0 {
                        break;
                    }
                    match *run {
                        ExtentRun::Data { offset, len } => {
                            let take = len.min(rem);
                            let end = offset.checked_add(take).ok_or_else(|| {
                                ZiprError::CorruptHeader("NTFS data extent offset overflow".into())
                            })?;
                            if end > bytes.len() {
                                return Err(ZiprError::CorruptHeader(
                                    "NTFS data extent out of bounds".into(),
                                ));
                            }
                            acc.extend_from_slice(&bytes[offset..end]);
                        }
                        ExtentRun::Sparse { len } => {
                            let take = usize::try_from(len.min(rem as u64)).map_err(|_| {
                                ZiprError::CorruptHeader("NTFS sparse extent overflow".into())
                            })?;
                            acc.resize(acc.len() + take, 0);
                        }
                    }
                }
                if acc.len() < target_len {
                    return Err(ZiprError::CorruptHeader(format!(
                        "NTFS extent list shorter than declared size ({target_len} bytes, got {} bytes)",
                        acc.len()
                    )));
                }
                acc
            }
            DiskSpan::Synthetic(v) => {
                let take = max_bytes.map_or(v.len(), |lim| v.len().min(lim));
                v[..take].to_vec()
            }
            DiskSpan::AndroidSparse { runs, total_bytes } => {
                let target_len =
                    resolve_in_memory_target_len("AndroidSparse", *total_bytes, max_bytes)?;
                let mut acc = Vec::new();
                acc.try_reserve_exact(target_len)
                    .map_err(|_| ZiprError::Codec {
                        codec: "AndroidSparse".into(),
                        message: format!("cannot allocate {target_len} bytes for sparse image"),
                    })?;
                for run in runs {
                    let rem = target_len.saturating_sub(acc.len());
                    if rem == 0 {
                        break;
                    }
                    match *run {
                        SparseRun::Raw { offset, len } => {
                            let take = len.min(rem);
                            let end = offset.checked_add(take).ok_or_else(|| {
                                ZiprError::CorruptHeader(
                                    "Android sparse raw offset overflow".into(),
                                )
                            })?;
                            if end > bytes.len() {
                                return Err(ZiprError::CorruptHeader(
                                    "Android sparse raw chunk truncated".into(),
                                ));
                            }
                            acc.extend_from_slice(&bytes[offset..end]);
                        }
                        SparseRun::Fill { pattern, len } => {
                            let take = len.min(rem);
                            let full = take / 4;
                            for _ in 0..full {
                                acc.extend_from_slice(&pattern);
                            }
                            let tail = take % 4;
                            if tail > 0 {
                                acc.extend_from_slice(&pattern[..tail]);
                            }
                        }
                        SparseRun::Zero { len } => {
                            let take = len.min(rem);
                            acc.resize(acc.len() + take, 0);
                        }
                    }
                }
                if acc.len() < target_len {
                    return Err(ZiprError::CorruptHeader(format!(
                        "Android sparse runs shorter than declared size ({target_len} bytes, got {} bytes)",
                        acc.len()
                    )));
                }
                acc
            }
            DiskSpan::DynamicVhd {
                table_offset,
                max_entries,
                block_size,
                bitmap_size,
                virtual_size,
            } => materialize_dynamic_vhd(
                bytes,
                *table_offset,
                *max_entries,
                *block_size,
                *bitmap_size,
                *virtual_size,
                max_bytes,
            )?,
            DiskSpan::Qcow2 {
                cluster_bits,
                cluster_size,
                l1_offset,
                l1_size,
                compression_type,
                virtual_size,
            } => materialize_qcow2(
                bytes,
                *cluster_bits,
                *cluster_size,
                *l1_offset,
                *l1_size,
                *compression_type,
                *virtual_size,
                max_bytes,
            )?,
            DiskSpan::Vdi {
                image_type,
                offset_blocks,
                offset_data,
                block_size,
                blocks_in_hdd,
                virtual_size,
            } => materialize_vdi(
                bytes,
                *image_type,
                *offset_blocks,
                *offset_data,
                *block_size,
                *blocks_in_hdd,
                *virtual_size,
                max_bytes,
            )?,
            DiskSpan::Vhdx {
                bat_offset,
                bat_len,
                block_size,
                logical_sector_size,
                virtual_size,
            } => materialize_vhdx(
                bytes,
                *bat_offset,
                *bat_len,
                *block_size,
                *logical_sector_size,
                *virtual_size,
                max_bytes,
            )?,
            DiskSpan::Vmdk {
                grains,
                grain_bytes,
                virtual_size,
                compressed,
                has_markers,
            } => materialize_vmdk(
                bytes,
                grains,
                *grain_bytes,
                *virtual_size,
                *compressed,
                *has_markers,
                max_bytes,
            )?,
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
        let bomb_guard = BombGuard::new(*limits);
        bomb_guard.record_file()?;
        let bytes = self.source.as_bytes();
        let zero_buf = vec![0u8; STREAM_SCRATCH_BYTES];
        let mut fill_scratch = Vec::new();
        let mut entry_written = 0u64;

        stream_disk_span(
            bytes,
            entry,
            span,
            out,
            &zero_buf,
            &mut fill_scratch,
            &mut entry_written,
            &bomb_guard,
            cancel,
        )?;
        Ok(entry_written)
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
        let bytes = self.source.as_bytes();
        let zero_buf = vec![0u8; STREAM_SCRATCH_BYTES];
        let mut fill_scratch = Vec::new();

        for (entry, target_ref) in &file_targets {
            if options.cancel_flag.load(Ordering::Relaxed) {
                return Err(ZiprError::Cancelled);
            }
            let idx = entry.id as usize;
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
                DropCacheBufWriter::new(BufWriter::with_capacity(2 * 1024 * 1024, opened.file));

            let mut entry_written = 0u64;
            let stream_res = (|| -> Result<()> {
                bomb_guard.record_file()?;
                stream_disk_span(
                    bytes,
                    entry,
                    span,
                    &mut writer,
                    &zero_buf,
                    &mut fill_scratch,
                    &mut entry_written,
                    &bomb_guard,
                    &options.cancel_flag,
                )
            })();

            if let Err(err) = stream_res {
                drop(writer);
                if created_new {
                    let _ = fs::remove_file(&opened_path);
                }
                return Err(err);
            }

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

            processed_bytes = processed_bytes.saturating_add(entry_written);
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

/// Real ISO-9660 (+ Joliet UTF-16BE SVD preference) directory tree traversal & file extraction.
fn parse_iso9660(bytes: &[u8]) -> Result<(Vec<VfsEntry>, Vec<DiskSpan>)> {
    if bytes.len() < 0x8800 || &bytes[0x8001..0x8006] != b"CD001" {
        return Err(ZiprError::CorruptHeader(
            "missing ISO-9660 CD001 signature".into(),
        ));
    }
    let mut sector = 16usize;
    let mut root_lba = 0usize;
    let mut root_len = 0usize;
    let mut is_joliet = false;

    while (sector + 1) * 2048 <= bytes.len() {
        let off = sector * 2048;
        let vd = &bytes[off..off + 2048];
        if &vd[1..6] != b"CD001" {
            break;
        }
        let vtype = vd[0];
        if vtype == 255 {
            break;
        }
        if vtype == 1 && root_lba == 0 {
            root_lba = u32::from_le_bytes(vd[156 + 2..156 + 6].try_into().expect("4")) as usize;
            root_len = u32::from_le_bytes(vd[156 + 10..156 + 14].try_into().expect("4")) as usize;
        } else if vtype == 2 && vd[88] == 0x25 && vd[89] == 0x2F {
            // Joliet UCS-2 Supplementary Volume Descriptor
            root_lba = u32::from_le_bytes(vd[156 + 2..156 + 6].try_into().expect("4")) as usize;
            root_len = u32::from_le_bytes(vd[156 + 10..156 + 14].try_into().expect("4")) as usize;
            is_joliet = true;
        }
        sector += 1;
    }

    let mut entries = Vec::new();
    let mut spans = Vec::new();
    let mut visited = HashSet::new();
    if root_lba > 0 {
        walk_iso_dir(
            bytes,
            "",
            root_lba,
            root_len,
            is_joliet,
            0,
            &mut visited,
            &mut entries,
            &mut spans,
        );
    }
    Ok((entries, spans))
}

#[allow(clippy::too_many_arguments)]
fn walk_iso_dir(
    bytes: &[u8],
    prefix: &str,
    dir_lba: usize,
    dir_len: usize,
    is_joliet: bool,
    depth: usize,
    visited: &mut HashSet<usize>,
    entries: &mut Vec<VfsEntry>,
    spans: &mut Vec<DiskSpan>,
) {
    if depth >= 64 || !visited.insert(dir_lba) || entries.len() > 50_000 {
        return;
    }
    let Some(start) = dir_lba.checked_mul(2048) else {
        return;
    };
    let end = start.saturating_add(dir_len).min(bytes.len());
    let mut pos = start;
    while pos < end {
        let rec_len = bytes[pos] as usize;
        if rec_len == 0 {
            let next_sector = ((pos / 2048) + 1) * 2048;
            if next_sector >= end {
                break;
            }
            pos = next_sector;
            continue;
        }
        if pos.checked_add(rec_len).is_none_or(|n| n > end) || rec_len < 34 {
            break;
        }
        let rec = &bytes[pos..pos + rec_len];
        let ext_lba = u32::from_le_bytes(rec[2..6].try_into().expect("4")) as usize;
        let data_len = u32::from_le_bytes(rec[10..14].try_into().expect("4")) as usize;
        let flags = rec[25];
        let name_len = rec[32] as usize;
        let name_raw = &rec[33..33 + name_len.min(rec_len - 33)];
        pos += rec_len;

        if name_raw == b"\x00" || name_raw == b"\x01" {
            continue;
        }

        let mut name = if is_joliet {
            let u16s: Vec<u16> = name_raw
                .chunks_exact(2)
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16_lossy(&u16s)
        } else {
            String::from_utf8_lossy(name_raw).into_owned()
        };
        if let Some((base, _ver)) = name.rsplit_once(';') {
            name = base.trim_end_matches('.').to_string();
        }
        let full_path = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        let is_dir = (flags & 0x02) != 0;
        let Some(ext_offset) = ext_lba.checked_mul(2048) else {
            continue;
        };
        let mut e = VfsEntry::from_raw_path(entries.len() as u64, &full_path, is_dir);
        e.size = if is_dir { 0 } else { data_len as u64 };
        e.packed_size = e.size;
        e.codec = CodecId::Filesystem;
        e.data_offset = ext_offset as u64;
        e.data_len = e.size;
        entries.push(e);
        spans.push(DiskSpan::Raw {
            offset: ext_offset,
            len: data_len,
        });

        if is_dir {
            walk_iso_dir(
                bytes,
                &full_path,
                ext_lba,
                data_len,
                is_joliet,
                depth + 1,
                visited,
                entries,
                spans,
            );
        }
    }
}

fn parse_gpt(bytes: &[u8]) -> Result<(Vec<VfsEntry>, Vec<DiskSpan>)> {
    if bytes.len() < 1024 || &bytes[512..520] != b"EFI PART" {
        return Err(ZiprError::CorruptHeader("missing GPT EFI PART".into()));
    }
    let part_lba = u64::from_le_bytes(bytes[512 + 72..512 + 80].try_into().expect("8")) as usize;
    let num_parts = u32::from_le_bytes(bytes[512 + 80..512 + 84].try_into().expect("4")) as usize;
    let entry_size = u32::from_le_bytes(bytes[512 + 84..512 + 88].try_into().expect("4")) as usize;
    if entry_size < 128 {
        return Err(ZiprError::CorruptHeader(
            "invalid GPT partition entry size".into(),
        ));
    }

    let mut entries = Vec::new();
    let mut spans = Vec::new();
    let base = part_lba.saturating_mul(512);

    for i in 0..num_parts.min(128) {
        let Some(off) = i.checked_mul(entry_size).and_then(|d| base.checked_add(d)) else {
            break;
        };
        if off.checked_add(128).is_none_or(|end| end > bytes.len()) {
            break;
        }
        let rec = &bytes[off..off + 128];
        if rec[0..16].iter().all(|&b| b == 0) {
            continue;
        }
        let first_lba = u64::from_le_bytes(rec[32..40].try_into().expect("8")) as usize;
        let last_lba = u64::from_le_bytes(rec[40..48].try_into().expect("8")) as usize;
        if last_lba < first_lba {
            continue;
        }
        let u16s: Vec<u16> = rec[56..128]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take_while(|&ch| ch != 0)
            .collect();
        let label = if u16s.is_empty() {
            format!("partition_{i}.img")
        } else {
            format!("{}_{}.img", i, String::from_utf16_lossy(&u16s))
        };
        let byte_off = first_lba.saturating_mul(512);
        let byte_len = last_lba
            .saturating_sub(first_lba)
            .saturating_add(1)
            .saturating_mul(512);
        let mut e = VfsEntry::from_raw_path(entries.len() as u64, &label, false);
        e.size = byte_len as u64;
        e.packed_size = byte_len as u64;
        e.codec = CodecId::Filesystem;
        entries.push(e);
        spans.push(DiskSpan::Raw {
            offset: byte_off,
            len: byte_len,
        });
    }
    Ok((entries, spans))
}

fn parse_mbr(bytes: &[u8]) -> Result<(Vec<VfsEntry>, Vec<DiskSpan>)> {
    if bytes.len() < 512 || bytes[510] != 0x55 || bytes[511] != 0xAA {
        return Err(ZiprError::CorruptHeader(
            "missing MBR 0x55AA signature".into(),
        ));
    }
    let mut entries = Vec::new();
    let mut spans = Vec::new();
    for i in 0..4 {
        let off = 446 + i * 16;
        let ptype = bytes[off + 4];
        if ptype == 0 {
            continue;
        }
        let lba_start =
            u32::from_le_bytes(bytes[off + 8..off + 12].try_into().expect("4")) as usize;
        let sectors = u32::from_le_bytes(bytes[off + 12..off + 16].try_into().expect("4")) as usize;
        let mut e = VfsEntry::from_raw_path(
            entries.len() as u64,
            &format!("{i}.type_{ptype:02x}.img"),
            false,
        );
        e.size = (sectors as u64).saturating_mul(512);
        e.packed_size = e.size;
        e.codec = CodecId::Filesystem;
        entries.push(e);
        spans.push(DiskSpan::Raw {
            offset: lba_start.saturating_mul(512),
            len: sectors.saturating_mul(512),
        });
    }
    Ok((entries, spans))
}

fn parse_apm(bytes: &[u8]) -> Result<(Vec<VfsEntry>, Vec<DiskSpan>)> {
    let mut entries = Vec::new();
    let mut spans = Vec::new();
    for i in 1..64 {
        let off = i * 512;
        if off + 512 > bytes.len() || &bytes[off..off + 2] != b"PM" {
            break;
        }
        let start = u32::from_be_bytes(bytes[off + 8..off + 12].try_into().expect("4")) as usize;
        let count = u32::from_be_bytes(bytes[off + 12..off + 16].try_into().expect("4")) as usize;
        let name = String::from_utf8_lossy(&bytes[off + 16..off + 48])
            .trim_end_matches('\0')
            .to_string();
        let mut e = VfsEntry::from_raw_path(
            entries.len() as u64,
            &format!(
                "{}.img",
                if name.is_empty() {
                    format!("apm_{i}")
                } else {
                    name
                }
            ),
            false,
        );
        let Some(byte_off) = start.checked_mul(512) else {
            continue;
        };
        let Some(byte_len) = count.checked_mul(512) else {
            continue;
        };
        e.size = byte_len as u64;
        e.packed_size = e.size;
        entries.push(e);
        spans.push(DiskSpan::Raw {
            offset: byte_off,
            len: byte_len,
        });
    }
    Ok((entries, spans))
}

fn parse_fat(bytes: &[u8]) -> Result<(Vec<VfsEntry>, Vec<DiskSpan>)> {
    if bytes.len() < 512 {
        return Err(ZiprError::CorruptHeader("FAT image truncated".into()));
    }
    let bytes_per_sec = u16::from_le_bytes([bytes[11], bytes[12]]) as usize;
    if !(512..=4096).contains(&bytes_per_sec) || !bytes_per_sec.is_power_of_two() {
        return Err(ZiprError::CorruptHeader("invalid FAT sector size".into()));
    }
    let sec_per_clus = (bytes[13] as usize).max(1);
    let rsvd_secs = u16::from_le_bytes([bytes[14], bytes[15]]) as usize;
    let num_fats = bytes[16] as usize;
    let root_entries = u16::from_le_bytes([bytes[17], bytes[18]]) as usize;
    let fat_secs16 = u16::from_le_bytes([bytes[22], bytes[23]]) as usize;
    let fat_secs32 = u32::from_le_bytes(bytes[36..40].try_into().expect("4")) as usize;
    let fat_secs = if fat_secs16 != 0 {
        fat_secs16
    } else {
        fat_secs32
    };

    let fat_total_secs = num_fats
        .checked_mul(fat_secs)
        .and_then(|v| v.checked_add(rsvd_secs))
        .ok_or_else(|| ZiprError::CorruptHeader("FAT header sector overflow".into()))?;
    let root_dir_off = fat_total_secs
        .checked_mul(bytes_per_sec)
        .ok_or_else(|| ZiprError::CorruptHeader("FAT root directory offset overflow".into()))?;
    if root_dir_off >= bytes.len() {
        return Err(ZiprError::CorruptHeader(
            "FAT root directory out of bounds".into(),
        ));
    }
    let root_dir_bytes = root_entries
        .checked_mul(32)
        .ok_or_else(|| ZiprError::CorruptHeader("FAT root entry count overflow".into()))?;
    let root_dir_secs = root_dir_bytes.div_ceil(bytes_per_sec);
    let data_start = root_dir_secs
        .checked_mul(bytes_per_sec)
        .and_then(|v| root_dir_off.checked_add(v))
        .ok_or_else(|| ZiprError::CorruptHeader("FAT data offset overflow".into()))?;
    let cluster_bytes = sec_per_clus
        .checked_mul(bytes_per_sec)
        .ok_or_else(|| ZiprError::CorruptHeader("FAT cluster size overflow".into()))?;

    let mut entries = Vec::new();
    let mut spans = Vec::new();
    // FAT32 stores root directory in a cluster chain (`root_entries == 0`); do not scan past data_start.
    if root_entries == 0 {
        return Ok((entries, spans));
    }
    let scan_end = root_entries
        .min(65_536)
        .saturating_mul(32)
        .saturating_add(root_dir_off)
        .min(bytes.len());
    let mut pos = root_dir_off;
    while pos + 32 <= scan_end && entries.len() < 65_536 {
        let rec = &bytes[pos..pos + 32];
        pos += 32;
        if rec[0] == 0 {
            break;
        }
        if rec[0] == 0xE5 || rec[11] == 0x0F || (rec[11] & 0x08) != 0 {
            continue;
        }
        let stem = String::from_utf8_lossy(&rec[0..8]).trim().to_string();
        let ext = String::from_utf8_lossy(&rec[8..11]).trim().to_string();
        let name = if ext.is_empty() {
            stem
        } else {
            format!("{stem}.{ext}")
        };
        let is_dir = (rec[11] & 0x10) != 0;
        let clus = ((u16::from_le_bytes([rec[20], rec[21]]) as usize) << 16)
            | (u16::from_le_bytes([rec[26], rec[27]]) as usize);
        let size = u32::from_le_bytes(rec[28..32].try_into().expect("4")) as usize;
        let Some(off) = clus
            .saturating_sub(2)
            .checked_mul(cluster_bytes)
            .and_then(|v| data_start.checked_add(v))
        else {
            continue;
        };

        let mut e = VfsEntry::from_raw_path(entries.len() as u64, &name, is_dir);
        e.size = if is_dir { 0 } else { size as u64 };
        e.packed_size = e.size;
        e.codec = CodecId::Filesystem;
        entries.push(e);
        spans.push(DiskSpan::Raw {
            offset: off,
            len: size,
        });
    }
    Ok((entries, spans))
}

fn parse_ntfs(bytes: &[u8]) -> Result<(Vec<VfsEntry>, Vec<DiskSpan>)> {
    if bytes.len() < 512 || &bytes[3..11] != b"NTFS    " {
        return Err(ZiprError::CorruptHeader("missing NTFS OEM ID".into()));
    }
    let bytes_per_sec = u16::from_le_bytes([bytes[11], bytes[12]]) as usize;
    if !(512..=4096).contains(&bytes_per_sec) || !bytes_per_sec.is_power_of_two() {
        return Err(ZiprError::CorruptHeader("invalid NTFS sector size".into()));
    }
    let sec_per_clus = (bytes[13] as usize).max(1);
    let cluster_size = bytes_per_sec
        .checked_mul(sec_per_clus)
        .ok_or_else(|| ZiprError::CorruptHeader("NTFS cluster size overflow".into()))?;
    let mft_lcn = usize::try_from(u64::from_le_bytes(bytes[48..56].try_into().expect("8")))
        .map_err(|_| ZiprError::CorruptHeader("NTFS MFT offset overflow".into()))?;
    let mft_off = mft_lcn
        .checked_mul(cluster_size)
        .ok_or_else(|| ZiprError::CorruptHeader("NTFS MFT offset overflow".into()))?;

    let raw_cpfr = bytes[64] as i8;
    let record_size: usize = if raw_cpfr < 0 {
        let shift = (-raw_cpfr) as u32;
        if shift > 16 {
            return Err(ZiprError::CorruptHeader(
                "invalid NTFS MFT record size".into(),
            ));
        }
        1usize << shift
    } else if raw_cpfr == 0 {
        1024usize
    } else {
        (raw_cpfr as usize).saturating_mul(cluster_size)
    };
    if !(256..=65_536).contains(&record_size) {
        return Err(ZiprError::CorruptHeader(
            "NTFS MFT record size out of bounds".into(),
        ));
    }

    let mut entries = Vec::new();
    let mut spans = Vec::new();
    let mut rec_buf = vec![0u8; record_size];
    let max_records = 65_536usize;

    for idx in 0..max_records {
        let Some(rec_off) = idx
            .checked_mul(record_size)
            .and_then(|v| mft_off.checked_add(v))
        else {
            break;
        };
        if rec_off
            .checked_add(record_size)
            .is_none_or(|end| end > bytes.len())
        {
            break;
        }
        let raw_rec = &bytes[rec_off..rec_off + record_size];
        if &raw_rec[0..4] != b"FILE" {
            continue;
        }
        rec_buf.copy_from_slice(raw_rec);
        // Apply NTFS Update Sequence Array (USA) fixups so attributes crossing 512-byte
        // sector boundaries are decoded accurately instead of containing the USN marker.
        if !apply_ntfs_usa_fixups(&mut rec_buf) {
            continue;
        }
        let rec = &rec_buf[..];
        let flags = u16::from_le_bytes([rec[22], rec[23]]);
        if (flags & 0x01) == 0 {
            continue; // unallocated
        }
        let is_dir = (flags & 0x02) != 0;
        let first_attr = u16::from_le_bytes([rec[20], rec[21]]) as usize;
        let mut apos = first_attr;
        let mut filename: Option<String> = None;
        let mut filename_is_dos = true;
        let mut resident_data: Option<Vec<u8>> = None;
        let mut non_resident_runs: Vec<ExtentRun> = Vec::new();
        let mut real_size = 0u64;

        while apos + 8 <= record_size {
            let atype = u32::from_le_bytes(rec[apos..apos + 4].try_into().expect("4"));
            if atype == 0xFFFF_FFFF {
                break;
            }
            let alen = u32::from_le_bytes(rec[apos + 4..apos + 8].try_into().expect("4")) as usize;
            if alen < 24 || apos.checked_add(alen).is_none_or(|end| end > record_size) {
                break;
            }
            let non_res = rec[apos + 8];
            if atype == 0x30 && non_res == 0 && apos + 88 <= record_size {
                // $FILE_NAME attribute — prefer POSIX/Win32 (ns != 2) over DOS 8.3 short names.
                let content_off = u16::from_le_bytes([rec[apos + 20], rec[apos + 21]]) as usize;
                if let Some(fn_base) = apos.checked_add(content_off)
                    && fn_base + 66 <= apos + alen
                {
                    let nlen = rec[fn_base + 64] as usize;
                    let ns = rec[fn_base + 65];
                    let is_dos = ns == 2;
                    if filename.is_none() || (filename_is_dos && !is_dos) {
                        let nend = fn_base
                            .saturating_add(66)
                            .saturating_add(nlen.saturating_mul(2))
                            .min(apos + alen);
                        let u16s: Vec<u16> = rec[fn_base + 66..nend]
                            .chunks_exact(2)
                            .map(|c| u16::from_le_bytes([c[0], c[1]]))
                            .collect();
                        filename = Some(String::from_utf16_lossy(&u16s));
                        filename_is_dos = is_dos;
                    }
                }
            } else if atype == 0x80 && rec[apos + 9] == 0 {
                // Unnamed default $DATA attribute (skip named Alternate Data Streams).
                if non_res == 0 {
                    let val_len =
                        u32::from_le_bytes(rec[apos + 16..apos + 20].try_into().expect("4"))
                            as usize;
                    let val_off = u16::from_le_bytes([rec[apos + 20], rec[apos + 21]]) as usize;
                    let dstart = apos.checked_add(val_off).ok_or_else(|| {
                        ZiprError::CorruptHeader("NTFS resident $DATA offset overflow".into())
                    })?;
                    let dend = dstart.checked_add(val_len).ok_or_else(|| {
                        ZiprError::CorruptHeader("NTFS resident $DATA length overflow".into())
                    })?;
                    if dend > apos + alen {
                        return Err(ZiprError::CorruptHeader(
                            "NTFS resident $DATA out of bounds".into(),
                        ));
                    }
                    real_size = val_len as u64;
                    resident_data = Some(rec[dstart..dend].to_vec());
                    non_resident_runs.clear();
                } else {
                    if alen < 56 {
                        return Err(ZiprError::CorruptHeader(
                            "truncated NTFS non-resident $DATA header".into(),
                        ));
                    }
                    let run_off = u16::from_le_bytes([rec[apos + 32], rec[apos + 33]]) as usize;
                    if run_off < 56 || run_off > alen {
                        return Err(ZiprError::CorruptHeader(format!(
                            "invalid NTFS data run offset {run_off} (attr len {alen})"
                        )));
                    }
                    let data_size =
                        u64::from_le_bytes(rec[apos + 48..apos + 56].try_into().expect("8"));
                    validate_virtual_disk_size("NTFS", data_size)?;
                    let runs =
                        decode_ntfs_data_runs(&rec[apos + run_off..apos + alen], cluster_size)?;
                    real_size = data_size;
                    non_resident_runs = runs;
                    resident_data = None;
                }
            }
            apos += alen;
        }

        if let Some(name) = filename {
            let mut e = VfsEntry::from_raw_path(entries.len() as u64, &name, is_dir);
            e.size = if is_dir { 0 } else { real_size };
            e.codec = CodecId::Filesystem;
            if let Some(data) = resident_data {
                e.packed_size = if is_dir { 0 } else { data.len() as u64 };
                entries.push(e);
                spans.push(DiskSpan::Synthetic(data));
            } else {
                e.packed_size = if is_dir {
                    0
                } else {
                    extent_on_disk_bytes(&non_resident_runs, real_size, bytes.len())
                };
                entries.push(e);
                spans.push(DiskSpan::Extents(non_resident_runs));
            }
        }
    }

    Ok((entries, spans))
}

/// Restores original sector-tail bytes in an NTFS MFT `FILE` record from its Update Sequence Array.
/// Returns `false` if the USA bounds are malformed or a sector tail does not match the USN.
fn apply_ntfs_usa_fixups(rec: &mut [u8]) -> bool {
    if rec.len() < 48 {
        return false;
    }
    let usa_off = u16::from_le_bytes([rec[4], rec[5]]) as usize;
    let usa_count = u16::from_le_bytes([rec[6], rec[7]]) as usize;
    if usa_count < 2 || usa_off < 8 {
        return false;
    }
    let Some(usa_end) = usa_count
        .checked_mul(2)
        .and_then(|v| usa_off.checked_add(v))
    else {
        return false;
    };
    if usa_end > rec.len() {
        return false;
    }
    let usn0 = rec[usa_off];
    let usn1 = rec[usa_off + 1];
    let sectors = usa_count - 1;
    for s in 0..sectors {
        let Some(tail) = (s + 1).checked_mul(512).and_then(|v| v.checked_sub(2)) else {
            return false;
        };
        if tail + 2 > rec.len() {
            break;
        }
        if rec[tail] != usn0 || rec[tail + 1] != usn1 {
            return false;
        }
        let fix_off = usa_off + 2 + s * 2;
        let b0 = rec[fix_off];
        let b1 = rec[fix_off + 1];
        rec[tail] = b0;
        rec[tail + 1] = b1;
    }
    true
}

fn extent_on_disk_bytes(runs: &[ExtentRun], real_size: u64, image_len: usize) -> u64 {
    let mut remaining = real_size;
    let mut on_disk = 0u64;
    for run in runs {
        if remaining == 0 {
            break;
        }
        match *run {
            ExtentRun::Data { offset, len } => {
                let take = (len as u64).min(remaining);
                if offset < image_len {
                    let avail = (image_len - offset) as u64;
                    on_disk = on_disk.saturating_add(take.min(avail));
                }
                remaining -= take;
            }
            ExtentRun::Sparse { len } => {
                let take = len.min(remaining);
                remaining -= take;
            }
        }
    }
    on_disk.min(image_len as u64)
}

fn decode_ntfs_data_runs(runs: &[u8], cluster_size: usize) -> Result<Vec<ExtentRun>> {
    let mut pos = 0usize;
    let mut cur_lcn: i64 = 0;
    let mut out = Vec::new();
    let mut saw_terminator = false;
    while pos < runs.len() {
        let hdr = runs[pos];
        pos += 1;
        if hdr == 0 {
            saw_terminator = true;
            break;
        }
        let len_bytes = (hdr & 0x0F) as usize;
        let off_bytes = (hdr >> 4) as usize;
        if len_bytes == 0 || len_bytes > 8 || off_bytes > 8 {
            return Err(ZiprError::CorruptHeader(format!(
                "invalid NTFS data run header 0x{hdr:02x}"
            )));
        }
        let end = pos
            .checked_add(len_bytes)
            .and_then(|p| p.checked_add(off_bytes))
            .ok_or_else(|| ZiprError::CorruptHeader("NTFS data run length overflow".into()))?;
        if end > runs.len() {
            return Err(ZiprError::CorruptHeader(
                "truncated NTFS data runlist".into(),
            ));
        }
        let mut run_len = 0u64;
        for i in 0..len_bytes {
            run_len |= (runs[pos + i] as u64) << (i * 8);
        }
        pos += len_bytes;
        if run_len == 0 {
            return Err(ZiprError::CorruptHeader(
                "NTFS data run has zero cluster length".into(),
            ));
        }
        let byte_len = run_len
            .checked_mul(cluster_size as u64)
            .ok_or_else(|| ZiprError::CorruptHeader("NTFS data run byte length overflow".into()))?;
        if off_bytes == 0 {
            // NTFS sparse run: emits zero-filled bytes without moving cur_lcn.
            out.push(ExtentRun::Sparse { len: byte_len });
            continue;
        }
        let mut delta_u = 0u64;
        for i in 0..off_bytes {
            delta_u |= (runs[pos + i] as u64) << (i * 8);
        }
        if off_bytes < 8 && (runs[pos + off_bytes - 1] & 0x80) != 0 {
            delta_u |= !0u64 << (off_bytes * 8);
        }
        pos += off_bytes;
        let delta = delta_u as i64;
        cur_lcn = cur_lcn
            .checked_add(delta)
            .ok_or_else(|| ZiprError::CorruptHeader("NTFS LCN offset overflow".into()))?;
        if cur_lcn < 0 {
            return Err(ZiprError::CorruptHeader(format!(
                "NTFS data run resolves to negative LCN {cur_lcn}"
            )));
        }
        let byte_off = (cur_lcn as u64)
            .checked_mul(cluster_size as u64)
            .and_then(|v| usize::try_from(v).ok())
            .ok_or_else(|| ZiprError::CorruptHeader("NTFS data run byte offset overflow".into()))?;
        let data_len = usize::try_from(byte_len)
            .map_err(|_| ZiprError::CorruptHeader("NTFS data run length overflow".into()))?;
        out.push(ExtentRun::Data {
            offset: byte_off,
            len: data_len,
        });
    }
    if !runs.is_empty() && !saw_terminator {
        return Err(ZiprError::CorruptHeader(
            "unterminated NTFS data runlist".into(),
        ));
    }
    Ok(out)
}

fn parse_android_sparse(bytes: &[u8]) -> Result<(Vec<VfsEntry>, Vec<DiskSpan>)> {
    if bytes.len() < 28 || &bytes[0..4] != b"\x3A\xFF\x26\xED" {
        return Err(ZiprError::CorruptHeader(
            "missing Android sparse magic".into(),
        ));
    }
    let hdr_sz = u16::from_le_bytes([bytes[8], bytes[9]]) as usize;
    let chunk_hdr_sz = u16::from_le_bytes([bytes[10], bytes[11]]) as usize;
    let blk_sz = u32::from_le_bytes(bytes[12..16].try_into().expect("4")) as usize;
    let total_blks = u32::from_le_bytes(bytes[16..20].try_into().expect("4")) as usize;
    let total_chunks = u32::from_le_bytes(bytes[20..24].try_into().expect("4")) as usize;
    if blk_sz == 0 || hdr_sz < 28 || hdr_sz > bytes.len() || chunk_hdr_sz < 12 {
        return Err(ZiprError::CorruptHeader(
            "invalid Android sparse header block/header size".into(),
        ));
    }
    if total_chunks > MAX_ANDROID_SPARSE_CHUNKS {
        return Err(ZiprError::CorruptHeader(format!(
            "Android sparse chunk count {total_chunks} exceeds safety limit {MAX_ANDROID_SPARSE_CHUNKS}"
        )));
    }

    let declared_bytes = (total_blks as u64)
        .checked_mul(blk_sz as u64)
        .ok_or_else(|| {
            ZiprError::CorruptHeader("Android sparse declared image size overflow".into())
        })?;
    validate_virtual_disk_size("AndroidSparse", declared_bytes)?;

    let mut pos = hdr_sz;
    let mut runs = Vec::new();
    let mut emitted_bytes = 0u64;
    for _ in 0..total_chunks {
        let payload_off = pos
            .checked_add(chunk_hdr_sz)
            .filter(|&off| off <= bytes.len())
            .ok_or_else(|| {
                ZiprError::CorruptHeader("truncated Android sparse chunk header".into())
            })?;
        let ctype = u16::from_le_bytes([bytes[pos], bytes[pos + 1]]);
        let chunk_sz = u32::from_le_bytes(bytes[pos + 4..pos + 8].try_into().expect("4")) as usize;
        let total_sz = u32::from_le_bytes(bytes[pos + 8..pos + 12].try_into().expect("4")) as usize;
        if total_sz < chunk_hdr_sz
            || pos
                .checked_add(total_sz)
                .is_none_or(|end| end > bytes.len())
        {
            return Err(ZiprError::CorruptHeader(
                "Android sparse chunk truncated or invalid total_sz".into(),
            ));
        }
        let payload_len = total_sz - chunk_hdr_sz;
        let out_len_u64 = (chunk_sz as u64)
            .checked_mul(blk_sz as u64)
            .ok_or_else(|| {
                ZiprError::CorruptHeader("Android sparse chunk output size overflow".into())
            })?;
        match ctype {
            0xCAC1 => {
                let out_len = usize::try_from(out_len_u64).map_err(|_| {
                    ZiprError::CorruptHeader("Android sparse raw chunk size overflow".into())
                })?;
                if payload_len != out_len {
                    return Err(ZiprError::CorruptHeader(format!(
                        "Android sparse raw chunk payload length ({payload_len}) does not match chunk_sz * blk_sz ({out_len})"
                    )));
                }
                runs.push(SparseRun::Raw {
                    offset: payload_off,
                    len: out_len,
                });
                emitted_bytes = emitted_bytes.checked_add(out_len_u64).ok_or_else(|| {
                    ZiprError::CorruptHeader("Android sparse total output size overflow".into())
                })?;
            }
            0xCAC2 => {
                if payload_len != 4 {
                    return Err(ZiprError::CorruptHeader(format!(
                        "Android sparse fill chunk payload length ({payload_len}) must be 4 bytes"
                    )));
                }
                let out_len = usize::try_from(out_len_u64).map_err(|_| {
                    ZiprError::CorruptHeader("Android sparse fill chunk size overflow".into())
                })?;
                let pattern = [
                    bytes[payload_off],
                    bytes[payload_off + 1],
                    bytes[payload_off + 2],
                    bytes[payload_off + 3],
                ];
                runs.push(SparseRun::Fill {
                    pattern,
                    len: out_len,
                });
                emitted_bytes = emitted_bytes.checked_add(out_len_u64).ok_or_else(|| {
                    ZiprError::CorruptHeader("Android sparse total output size overflow".into())
                })?;
            }
            0xCAC3 => {
                if payload_len != 0 {
                    return Err(ZiprError::CorruptHeader(format!(
                        "Android sparse don't-care chunk must have empty payload (got {payload_len} bytes)"
                    )));
                }
                let out_len = usize::try_from(out_len_u64).map_err(|_| {
                    ZiprError::CorruptHeader("Android sparse don't-care chunk size overflow".into())
                })?;
                runs.push(SparseRun::Zero { len: out_len });
                emitted_bytes = emitted_bytes.checked_add(out_len_u64).ok_or_else(|| {
                    ZiprError::CorruptHeader("Android sparse total output size overflow".into())
                })?;
            }
            0xCAC4 => {
                // Optional CRC32 metadata chunk; emits 0 output bytes.
                if chunk_sz != 0 || payload_len != 4 {
                    return Err(ZiprError::CorruptHeader(format!(
                        "invalid Android sparse CRC32 chunk (chunk_sz={chunk_sz}, payload_len={payload_len})"
                    )));
                }
            }
            other => {
                return Err(ZiprError::UnsupportedFormat(format!(
                    "unsupported Android sparse chunk type 0x{other:04X}"
                )));
            }
        }
        validate_virtual_disk_size("AndroidSparse", emitted_bytes)?;
        pos += total_sz;
    }

    let total_bytes = if declared_bytes > 0 {
        if emitted_bytes != declared_bytes {
            return Err(ZiprError::CorruptHeader(format!(
                "Android sparse output size ({emitted_bytes} bytes) does not match header total_blks * blk_sz ({declared_bytes} bytes)"
            )));
        }
        declared_bytes
    } else {
        emitted_bytes
    };
    let mut e = VfsEntry::from_raw_path(0, "raw_partition.img", false);
    e.size = total_bytes;
    e.packed_size = bytes.len() as u64;
    Ok((vec![e], vec![DiskSpan::AndroidSparse { runs, total_bytes }]))
}

#[allow(clippy::too_many_arguments)]
fn stream_android_sparse<W: Write + ?Sized>(
    bytes: &[u8],
    runs: &[SparseRun],
    total_bytes: u64,
    writer: &mut W,
    zero_buf: &[u8],
    fill_scratch: &mut [u8],
    entry_name: &str,
    packed_size: u64,
    written: &mut u64,
    bomb_guard: &BombGuard,
    cancel_flag: &std::sync::atomic::AtomicBool,
) -> Result<()> {
    let mut remaining_total = total_bytes;
    for run in runs {
        if remaining_total == 0 {
            break;
        }
        if cancel_flag.load(Ordering::Relaxed) {
            return Err(ZiprError::Cancelled);
        }
        match *run {
            SparseRun::Raw { offset, len } => {
                let take = (len as u64).min(remaining_total) as usize;
                let end = offset.checked_add(take).ok_or_else(|| {
                    ZiprError::CorruptHeader("Android sparse raw offset overflow".into())
                })?;
                if end > bytes.len() {
                    return Err(ZiprError::CorruptHeader(
                        "Android sparse raw chunk truncated".into(),
                    ));
                }
                stream_write_slice(
                    writer,
                    &bytes[offset..end],
                    entry_name,
                    packed_size,
                    written,
                    bomb_guard,
                    cancel_flag,
                )?;
                remaining_total -= take as u64;
            }
            SparseRun::Fill { pattern, len } => {
                let take = (len as u64).min(remaining_total);
                stream_write_fill(
                    writer,
                    pattern,
                    take,
                    fill_scratch,
                    entry_name,
                    packed_size,
                    written,
                    bomb_guard,
                    cancel_flag,
                )?;
                remaining_total -= take;
            }
            SparseRun::Zero { len } => {
                let take = (len as u64).min(remaining_total);
                stream_write_zeros(
                    writer,
                    take,
                    zero_buf,
                    entry_name,
                    packed_size,
                    written,
                    bomb_guard,
                    cancel_flag,
                )?;
                remaining_total -= take;
            }
        }
    }
    if remaining_total > 0 {
        return Err(ZiprError::CorruptHeader(format!(
            "Android sparse runs shorter than declared size ({total_bytes} bytes, short by {remaining_total} bytes)"
        )));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn stream_dynamic_vhd<W: Write + ?Sized>(
    bytes: &[u8],
    table_offset: usize,
    max_entries: usize,
    block_size: usize,
    bitmap_size: usize,
    virtual_size: u64,
    writer: &mut W,
    zero_buf: &[u8],
    entry_name: &str,
    packed_size: u64,
    written: &mut u64,
    bomb_guard: &BombGuard,
    cancel_flag: &std::sync::atomic::AtomicBool,
) -> Result<()> {
    let mut emitted = 0u64;
    let mut block_idx = 0usize;
    while emitted < virtual_size {
        if cancel_flag.load(Ordering::Relaxed) {
            return Err(ZiprError::Cancelled);
        }
        let copy_len = (virtual_size - emitted).min(block_size as u64) as usize;
        let bat_entry = if block_idx < max_entries {
            let off = table_offset + block_idx * 4;
            u32::from_be_bytes(bytes[off..off + 4].try_into().expect("4"))
        } else {
            u32::MAX
        };
        if bat_entry == u32::MAX {
            stream_write_zeros(
                writer,
                copy_len as u64,
                zero_buf,
                entry_name,
                packed_size,
                written,
                bomb_guard,
                cancel_flag,
            )?;
            emitted += copy_len as u64;
            block_idx += 1;
            continue;
        }
        let block_start = (bat_entry as usize).checked_mul(512).ok_or_else(|| {
            ZiprError::CorruptHeader(format!("VHD BAT block {block_idx} offset overflow"))
        })?;
        let data_start = block_start.checked_add(bitmap_size).ok_or_else(|| {
            ZiprError::CorruptHeader(format!("VHD BAT block {block_idx} data offset overflow"))
        })?;
        if data_start > bytes.len() {
            return Err(ZiprError::CorruptHeader(format!(
                "VHD dynamic block {block_idx} bitmap out of bounds"
            )));
        }
        let bitmap = &bytes[block_start..data_start];
        let sectors_needed = copy_len.div_ceil(512);
        let all_allocated = (0..sectors_needed).all(|s| {
            let byte = bitmap.get(s / 8).copied().unwrap_or(0);
            ((byte >> (7 - (s % 8))) & 1) != 0
        });
        if all_allocated
            && let Some(data_end) = data_start.checked_add(copy_len)
            && data_end <= bytes.len()
        {
            stream_write_slice(
                writer,
                &bytes[data_start..data_end],
                entry_name,
                packed_size,
                written,
                bomb_guard,
                cancel_flag,
            )?;
        } else {
            for s in 0..sectors_needed {
                if cancel_flag.load(Ordering::Relaxed) {
                    return Err(ZiprError::Cancelled);
                }
                let sec_len = copy_len.saturating_sub(s * 512).min(512);
                let byte = bitmap.get(s / 8).copied().unwrap_or(0);
                let allocated = ((byte >> (7 - (s % 8))) & 1) != 0;
                if allocated {
                    let sec_off = data_start.checked_add(s * 512).ok_or_else(|| {
                        ZiprError::CorruptHeader("VHD sector offset overflow".into())
                    })?;
                    let sec_end = sec_off.checked_add(sec_len).ok_or_else(|| {
                        ZiprError::CorruptHeader("VHD sector end overflow".into())
                    })?;
                    if sec_end > bytes.len() {
                        return Err(ZiprError::CorruptHeader(format!(
                            "VHD dynamic block {block_idx} sector {s} truncated"
                        )));
                    }
                    stream_write_slice(
                        writer,
                        &bytes[sec_off..sec_end],
                        entry_name,
                        packed_size,
                        written,
                        bomb_guard,
                        cancel_flag,
                    )?;
                } else {
                    stream_write_zeros(
                        writer,
                        sec_len as u64,
                        zero_buf,
                        entry_name,
                        packed_size,
                        written,
                        bomb_guard,
                        cancel_flag,
                    )?;
                }
            }
        }
        emitted += copy_len as u64;
        block_idx += 1;
    }
    Ok(())
}

fn materialize_dynamic_vhd(
    bytes: &[u8],
    table_offset: usize,
    max_entries: usize,
    block_size: usize,
    bitmap_size: usize,
    virtual_size: u64,
    max_bytes: Option<usize>,
) -> Result<Vec<u8>> {
    let target_len = resolve_in_memory_target_len("VHD-Dynamic", virtual_size, max_bytes)?;
    let mut out = Vec::new();
    out.try_reserve_exact(target_len)
        .map_err(|_| ZiprError::Codec {
            codec: "VHD-Dynamic".into(),
            message: format!("cannot allocate {target_len} bytes for dynamic VHD"),
        })?;

    let mut block_idx = 0usize;
    while out.len() < target_len {
        let copy_len = (target_len - out.len()).min(block_size);
        let bat_entry = if block_idx < max_entries {
            let off = table_offset + block_idx * 4;
            u32::from_be_bytes(bytes[off..off + 4].try_into().expect("4"))
        } else {
            u32::MAX
        };
        if bat_entry == u32::MAX {
            out.resize(out.len() + copy_len, 0);
            block_idx += 1;
            continue;
        }
        let block_start = (bat_entry as usize).checked_mul(512).ok_or_else(|| {
            ZiprError::CorruptHeader(format!("VHD BAT block {block_idx} offset overflow"))
        })?;
        let data_start = block_start.checked_add(bitmap_size).ok_or_else(|| {
            ZiprError::CorruptHeader(format!("VHD BAT block {block_idx} data offset overflow"))
        })?;
        if data_start > bytes.len() {
            return Err(ZiprError::CorruptHeader(format!(
                "VHD dynamic block {block_idx} bitmap out of bounds"
            )));
        }
        let bitmap = &bytes[block_start..data_start];
        let sectors_needed = copy_len.div_ceil(512);
        let all_allocated = (0..sectors_needed).all(|s| {
            let byte = bitmap.get(s / 8).copied().unwrap_or(0);
            ((byte >> (7 - (s % 8))) & 1) != 0
        });
        if all_allocated
            && let Some(data_end) = data_start.checked_add(copy_len)
            && data_end <= bytes.len()
        {
            out.extend_from_slice(&bytes[data_start..data_end]);
        } else {
            for s in 0..sectors_needed {
                let sec_len = copy_len.saturating_sub(s * 512).min(512);
                let byte = bitmap.get(s / 8).copied().unwrap_or(0);
                let allocated = ((byte >> (7 - (s % 8))) & 1) != 0;
                if allocated {
                    let sec_off = data_start.checked_add(s * 512).ok_or_else(|| {
                        ZiprError::CorruptHeader("VHD sector offset overflow".into())
                    })?;
                    let sec_end = sec_off.checked_add(sec_len).ok_or_else(|| {
                        ZiprError::CorruptHeader("VHD sector end overflow".into())
                    })?;
                    if sec_end > bytes.len() {
                        return Err(ZiprError::CorruptHeader(format!(
                            "VHD dynamic block {block_idx} sector {s} truncated"
                        )));
                    }
                    out.extend_from_slice(&bytes[sec_off..sec_end]);
                } else {
                    out.resize(out.len() + sec_len, 0);
                }
            }
        }
        block_idx += 1;
    }
    Ok(out)
}

fn parse_vhd(bytes: &[u8]) -> Result<(Vec<VfsEntry>, Vec<DiskSpan>)> {
    if bytes.len() < 512 {
        return Err(ZiprError::CorruptHeader("VHD too small".into()));
    }
    let body_len = bytes.len() - 512;
    let f = &bytes[body_len..];
    if &f[0..8] != b"conectix" {
        return Err(ZiprError::CorruptHeader(
            "missing VHD conectix footer".into(),
        ));
    }
    let data_offset_u64 = u64::from_be_bytes(f[16..24].try_into().expect("8"));
    let cur_size = u64::from_be_bytes(f[48..56].try_into().expect("8"));
    let disk_type = u32::from_be_bytes(f[60..64].try_into().expect("4"));
    validate_virtual_disk_size("VHD", cur_size)?;

    let mut e = VfsEntry::from_raw_path(0, "disk0.img", false);
    e.size = cur_size;
    e.packed_size = bytes.len() as u64;

    match disk_type {
        2 => {
            let span = DiskSpan::Raw {
                offset: 0,
                len: body_len,
            };
            Ok((vec![e], vec![span]))
        }
        3 => {
            let hdr_off = usize::try_from(data_offset_u64).map_err(|_| {
                ZiprError::CorruptHeader("VHD dynamic header offset overflow".into())
            })?;
            let hdr_end = hdr_off.checked_add(1024).ok_or_else(|| {
                ZiprError::CorruptHeader("VHD dynamic header range overflow".into())
            })?;
            if hdr_end > body_len {
                return Err(ZiprError::CorruptHeader(
                    "VHD dynamic header truncated".into(),
                ));
            }
            let hdr = &bytes[hdr_off..hdr_end];
            if &hdr[0..8] != b"cxsparse" {
                return Err(ZiprError::CorruptHeader(
                    "missing VHD cxsparse dynamic header".into(),
                ));
            }
            let table_off_u64 = u64::from_be_bytes(hdr[16..24].try_into().expect("8"));
            let max_entries = u32::from_be_bytes(hdr[28..32].try_into().expect("4")) as usize;
            let block_size = u32::from_be_bytes(hdr[32..36].try_into().expect("4")) as usize;
            if block_size < 512 || !block_size.is_power_of_two() || block_size > 64 * 1024 * 1024 {
                return Err(ZiprError::CorruptHeader(format!(
                    "invalid VHD dynamic block size {block_size}"
                )));
            }
            let table_offset = usize::try_from(table_off_u64)
                .map_err(|_| ZiprError::CorruptHeader("VHD BAT offset overflow".into()))?;
            let bat_bytes = max_entries
                .checked_mul(4)
                .ok_or_else(|| ZiprError::CorruptHeader("VHD BAT size overflow".into()))?;
            let bat_end = table_offset
                .checked_add(bat_bytes)
                .ok_or_else(|| ZiprError::CorruptHeader("VHD BAT end overflow".into()))?;
            if bat_end > body_len {
                return Err(ZiprError::CorruptHeader("VHD BAT truncated".into()));
            }
            let sectors_per_block = block_size / 512;
            let bitmap_size = sectors_per_block.div_ceil(8).div_ceil(512) * 512;
            Ok((
                vec![e],
                vec![DiskSpan::DynamicVhd {
                    table_offset,
                    max_entries,
                    block_size,
                    bitmap_size,
                    virtual_size: cur_size,
                }],
            ))
        }
        4 => Err(ZiprError::UnsupportedFormat(
            "VHD disk type 4 (differencing) requires its parent VHD chain and is not yet supported"
                .into(),
        )),
        other => Err(ZiprError::UnsupportedFormat(format!(
            "unsupported VHD disk type {other}"
        ))),
    }
}

/// Parse a QEMU QCOW2 (v2/v3) disk image header. Rejects encrypted or backing-file chains explicitly.
fn parse_qcow2(bytes: &[u8]) -> Result<(Vec<VfsEntry>, Vec<DiskSpan>)> {
    if bytes.len() < 72 || &bytes[0..4] != b"QFI\xFB" {
        return Err(ZiprError::CorruptHeader(
            "missing QCOW2 QFI signature".into(),
        ));
    }
    let version = u32::from_be_bytes(bytes[4..8].try_into().expect("4"));
    if version != 2 && version != 3 {
        return Err(ZiprError::UnsupportedFormat(format!(
            "unsupported QCOW2 version {version} (only v2 and v3 are supported)"
        )));
    }
    let backing_file_offset = u64::from_be_bytes(bytes[8..16].try_into().expect("8"));
    if backing_file_offset != 0 {
        return Err(ZiprError::UnsupportedFormat(
            "QCOW2 images referencing an external backing file are not yet supported".into(),
        ));
    }
    let cluster_bits = u32::from_be_bytes(bytes[20..24].try_into().expect("4"));
    if !(9..=21).contains(&cluster_bits) {
        return Err(ZiprError::CorruptHeader(format!(
            "invalid QCOW2 cluster_bits {cluster_bits}"
        )));
    }
    let cluster_size = 1usize << cluster_bits;
    let virtual_size = u64::from_be_bytes(bytes[24..32].try_into().expect("8"));
    validate_virtual_disk_size("QCOW2", virtual_size)?;
    let crypt_method = u32::from_be_bytes(bytes[32..36].try_into().expect("4"));
    if crypt_method != 0 {
        return Err(ZiprError::UnsupportedFormat(format!(
            "encrypted QCOW2 (crypt_method={crypt_method}) is not yet supported"
        )));
    }
    let l1_size = u32::from_be_bytes(bytes[36..40].try_into().expect("4")) as usize;
    let l1_off_u64 = u64::from_be_bytes(bytes[40..48].try_into().expect("8"));
    let l1_offset = usize::try_from(l1_off_u64)
        .map_err(|_| ZiprError::CorruptHeader("QCOW2 L1 table offset overflow".into()))?;
    let l1_bytes = l1_size
        .checked_mul(8)
        .ok_or_else(|| ZiprError::CorruptHeader("QCOW2 L1 table size overflow".into()))?;
    let l1_end = l1_offset
        .checked_add(l1_bytes)
        .ok_or_else(|| ZiprError::CorruptHeader("QCOW2 L1 table end overflow".into()))?;
    if l1_end > bytes.len() {
        return Err(ZiprError::CorruptHeader("QCOW2 L1 table truncated".into()));
    }
    let compression_type = if version == 3 {
        if bytes.len() < 104 {
            return Err(ZiprError::CorruptHeader("QCOW2 v3 header truncated".into()));
        }
        let incompatible_features = u64::from_be_bytes(bytes[72..80].try_into().expect("8"));
        if incompatible_features != 0 {
            return Err(ZiprError::UnsupportedFormat(format!(
                "unsupported QCOW2 v3 incompatible_features mask 0x{incompatible_features:016x}"
            )));
        }
        let header_len = u32::from_be_bytes(bytes[100..104].try_into().expect("4")) as usize;
        if header_len > 104 && bytes.len() > 104 {
            bytes[104]
        } else {
            0
        }
    } else {
        0
    };
    if compression_type > 1 {
        return Err(ZiprError::UnsupportedFormat(format!(
            "unsupported QCOW2 compression_type {compression_type}"
        )));
    }

    let mut e = VfsEntry::from_raw_path(0, "disk0.img", false);
    e.size = virtual_size;
    e.packed_size = bytes.len() as u64;
    e.codec = if compression_type == 1 {
        CodecId::Zstd
    } else {
        CodecId::Deflate
    };
    Ok((
        vec![e],
        vec![DiskSpan::Qcow2 {
            cluster_bits,
            cluster_size,
            l1_offset,
            l1_size,
            compression_type,
            virtual_size,
        }],
    ))
}

#[allow(clippy::too_many_arguments)]
fn stream_qcow2<W: Write + ?Sized>(
    bytes: &[u8],
    cluster_bits: u32,
    cluster_size: usize,
    l1_offset: usize,
    l1_size: usize,
    compression_type: u8,
    virtual_size: u64,
    writer: &mut W,
    zero_buf: &[u8],
    entry_name: &str,
    packed_size: u64,
    written: &mut u64,
    bomb_guard: &BombGuard,
    cancel_flag: &std::sync::atomic::AtomicBool,
) -> Result<()> {
    const OFFSET_MASK: u64 = 0x00FF_FFFF_FFFF_FE00;
    const COMPRESSED_FLAG: u64 = 1u64 << 62;
    const ZERO_CLUSTER_FLAG: u64 = 1u64;

    let l2_entries = cluster_size / 8;
    let mut emitted = 0u64;
    let mut virt_cluster = 0usize;
    let mut compressed_decoded_bytes = 0u64;
    while emitted < virtual_size {
        if cancel_flag.load(Ordering::Relaxed) {
            return Err(ZiprError::Cancelled);
        }
        let copy_len = (virtual_size - emitted).min(cluster_size as u64) as usize;
        let l1_idx = virt_cluster / l2_entries;
        let l2_idx = virt_cluster % l2_entries;
        if l1_idx >= l1_size {
            stream_write_zeros(
                writer,
                copy_len as u64,
                zero_buf,
                entry_name,
                packed_size,
                written,
                bomb_guard,
                cancel_flag,
            )?;
            emitted += copy_len as u64;
            virt_cluster += 1;
            continue;
        }
        let l1_pos = l1_offset + l1_idx * 8;
        let l1_entry = u64::from_be_bytes(bytes[l1_pos..l1_pos + 8].try_into().expect("8"));
        let l2_table_off = l1_entry & OFFSET_MASK;
        if l2_table_off == 0 {
            stream_write_zeros(
                writer,
                copy_len as u64,
                zero_buf,
                entry_name,
                packed_size,
                written,
                bomb_guard,
                cancel_flag,
            )?;
            emitted += copy_len as u64;
            virt_cluster += 1;
            continue;
        }
        if l2_table_off % (cluster_size as u64) != 0 {
            return Err(ZiprError::CorruptHeader(format!(
                "QCOW2 L2 table offset 0x{l2_table_off:x} is not aligned to cluster size {cluster_size}"
            )));
        }
        let l2_off = usize::try_from(l2_table_off)
            .map_err(|_| ZiprError::CorruptHeader("QCOW2 L2 table offset overflow".into()))?;
        let l2_entry_pos = l2_off
            .checked_add(l2_idx * 8)
            .ok_or_else(|| ZiprError::CorruptHeader("QCOW2 L2 entry offset overflow".into()))?;
        let l2_entry_end = l2_entry_pos
            .checked_add(8)
            .ok_or_else(|| ZiprError::CorruptHeader("QCOW2 L2 entry end overflow".into()))?;
        if l2_entry_end > bytes.len() {
            return Err(ZiprError::CorruptHeader(format!(
                "QCOW2 L2 table for cluster {virt_cluster} out of bounds"
            )));
        }
        let l2_entry = u64::from_be_bytes(bytes[l2_entry_pos..l2_entry_end].try_into().expect("8"));
        if (l2_entry & COMPRESSED_FLAG) != 0 {
            let x = 62 - (cluster_bits - 8);
            let host_off_u64 = l2_entry & ((1u64 << x) - 1);
            if host_off_u64 == 0 {
                return Err(ZiprError::CorruptHeader(format!(
                    "QCOW2 compressed cluster {virt_cluster} has zero host offset"
                )));
            }
            let add_sectors = (l2_entry >> x) & ((1u64 << (cluster_bits - 8)) - 1);
            let comp_len_u64 = (add_sectors + 1)
                .saturating_mul(512)
                .saturating_sub(host_off_u64 & 511);
            let host_off = usize::try_from(host_off_u64).map_err(|_| {
                ZiprError::CorruptHeader("QCOW2 compressed cluster offset overflow".into())
            })?;
            let comp_end = host_off
                .saturating_add(usize::try_from(comp_len_u64).unwrap_or(usize::MAX))
                .min(bytes.len());
            if host_off >= bytes.len() {
                return Err(ZiprError::CorruptHeader(format!(
                    "QCOW2 compressed cluster {virt_cluster} out of bounds"
                )));
            }
            let comp_slice = &bytes[host_off..comp_end];
            let mut decoded = if compression_type == 1 {
                zipr_codecs::decompress_zstd_single_frame(comp_slice, Some(cluster_size))?
            } else {
                zipr_codecs::decompress_raw_deflate(comp_slice, Some(cluster_size))?
            };
            compressed_decoded_bytes =
                compressed_decoded_bytes.saturating_add(decoded.len().max(cluster_size) as u64);
            bomb_guard.check_ratio(entry_name, compressed_decoded_bytes, packed_size)?;
            decoded.resize(cluster_size, 0);
            stream_write_slice(
                writer,
                &decoded[..copy_len],
                entry_name,
                packed_size,
                written,
                bomb_guard,
                cancel_flag,
            )?;
        } else {
            let host_off_u64 = l2_entry & OFFSET_MASK;
            if host_off_u64 == 0 || (l2_entry & ZERO_CLUSTER_FLAG) != 0 {
                stream_write_zeros(
                    writer,
                    copy_len as u64,
                    zero_buf,
                    entry_name,
                    packed_size,
                    written,
                    bomb_guard,
                    cancel_flag,
                )?;
            } else {
                let host_off = usize::try_from(host_off_u64).map_err(|_| {
                    ZiprError::CorruptHeader("QCOW2 cluster offset overflow".into())
                })?;
                let host_end = host_off
                    .checked_add(copy_len)
                    .ok_or_else(|| ZiprError::CorruptHeader("QCOW2 cluster end overflow".into()))?;
                if host_end > bytes.len() {
                    return Err(ZiprError::CorruptHeader(format!(
                        "QCOW2 cluster {virt_cluster} truncated"
                    )));
                }
                stream_write_slice(
                    writer,
                    &bytes[host_off..host_end],
                    entry_name,
                    packed_size,
                    written,
                    bomb_guard,
                    cancel_flag,
                )?;
            }
        }
        emitted += copy_len as u64;
        virt_cluster += 1;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn materialize_qcow2(
    bytes: &[u8],
    cluster_bits: u32,
    cluster_size: usize,
    l1_offset: usize,
    l1_size: usize,
    compression_type: u8,
    virtual_size: u64,
    max_bytes: Option<usize>,
) -> Result<Vec<u8>> {
    const OFFSET_MASK: u64 = 0x00FF_FFFF_FFFF_FE00;
    const COMPRESSED_FLAG: u64 = 1u64 << 62;
    const ZERO_CLUSTER_FLAG: u64 = 1u64;

    let target_len = resolve_in_memory_target_len("QCOW2", virtual_size, max_bytes)?;
    let mut out = Vec::new();
    out.try_reserve_exact(target_len)
        .map_err(|_| ZiprError::Codec {
            codec: "QCOW2".into(),
            message: format!("cannot allocate {target_len} bytes for QCOW2 image"),
        })?;

    let l2_entries = cluster_size / 8;
    let max_comp_decoded = (bytes.len() as u64)
        .max(1)
        .saturating_mul(MAX_IN_MEMORY_QCOW2_RATIO)
        .max(32 * 1024 * 1024);
    let mut compressed_decoded_bytes = 0u64;
    let mut virt_cluster = 0usize;
    while out.len() < target_len {
        let copy_len = (target_len - out.len()).min(cluster_size);
        let l1_idx = virt_cluster / l2_entries;
        let l2_idx = virt_cluster % l2_entries;
        if l1_idx >= l1_size {
            out.resize(out.len() + copy_len, 0);
            virt_cluster += 1;
            continue;
        }
        let l1_pos = l1_offset + l1_idx * 8;
        let l1_entry = u64::from_be_bytes(bytes[l1_pos..l1_pos + 8].try_into().expect("8"));
        let l2_table_off = l1_entry & OFFSET_MASK;
        if l2_table_off == 0 {
            out.resize(out.len() + copy_len, 0);
            virt_cluster += 1;
            continue;
        }
        if l2_table_off % (cluster_size as u64) != 0 {
            return Err(ZiprError::CorruptHeader(format!(
                "QCOW2 L2 table offset 0x{l2_table_off:x} is not aligned to cluster size {cluster_size}"
            )));
        }
        let l2_off = usize::try_from(l2_table_off)
            .map_err(|_| ZiprError::CorruptHeader("QCOW2 L2 table offset overflow".into()))?;
        let l2_entry_pos = l2_off
            .checked_add(l2_idx * 8)
            .ok_or_else(|| ZiprError::CorruptHeader("QCOW2 L2 entry offset overflow".into()))?;
        let l2_entry_end = l2_entry_pos
            .checked_add(8)
            .ok_or_else(|| ZiprError::CorruptHeader("QCOW2 L2 entry end overflow".into()))?;
        if l2_entry_end > bytes.len() {
            return Err(ZiprError::CorruptHeader(format!(
                "QCOW2 L2 table for cluster {virt_cluster} out of bounds"
            )));
        }
        let l2_entry = u64::from_be_bytes(bytes[l2_entry_pos..l2_entry_end].try_into().expect("8"));
        if (l2_entry & COMPRESSED_FLAG) != 0 {
            let x = 62 - (cluster_bits - 8);
            let host_off_u64 = l2_entry & ((1u64 << x) - 1);
            if host_off_u64 == 0 {
                return Err(ZiprError::CorruptHeader(format!(
                    "QCOW2 compressed cluster {virt_cluster} has zero host offset"
                )));
            }
            let add_sectors = (l2_entry >> x) & ((1u64 << (cluster_bits - 8)) - 1);
            let comp_len_u64 = (add_sectors + 1)
                .saturating_mul(512)
                .saturating_sub(host_off_u64 & 511);
            let host_off = usize::try_from(host_off_u64).map_err(|_| {
                ZiprError::CorruptHeader("QCOW2 compressed cluster offset overflow".into())
            })?;
            let comp_end = host_off
                .saturating_add(usize::try_from(comp_len_u64).unwrap_or(usize::MAX))
                .min(bytes.len());
            if host_off >= bytes.len() {
                return Err(ZiprError::CorruptHeader(format!(
                    "QCOW2 compressed cluster {virt_cluster} out of bounds"
                )));
            }
            let comp_slice = &bytes[host_off..comp_end];
            let mut decoded = if compression_type == 1 {
                zipr_codecs::decompress_zstd_single_frame(comp_slice, Some(cluster_size))?
            } else {
                zipr_codecs::decompress_raw_deflate(comp_slice, Some(cluster_size))?
            };
            compressed_decoded_bytes =
                compressed_decoded_bytes.saturating_add(decoded.len().max(cluster_size) as u64);
            if compressed_decoded_bytes > max_comp_decoded {
                return Err(ZiprError::CorruptHeader(format!(
                    "QCOW2 compressed-cluster amplification limit exceeded ({compressed_decoded_bytes} > {max_comp_decoded} bytes)"
                )));
            }
            decoded.resize(cluster_size, 0);
            out.extend_from_slice(&decoded[..copy_len]);
        } else {
            let host_off_u64 = l2_entry & OFFSET_MASK;
            if host_off_u64 == 0 || (l2_entry & ZERO_CLUSTER_FLAG) != 0 {
                out.resize(out.len() + copy_len, 0);
            } else {
                let host_off = usize::try_from(host_off_u64).map_err(|_| {
                    ZiprError::CorruptHeader("QCOW2 cluster offset overflow".into())
                })?;
                let host_end = host_off
                    .checked_add(copy_len)
                    .ok_or_else(|| ZiprError::CorruptHeader("QCOW2 cluster end overflow".into()))?;
                if host_end > bytes.len() {
                    return Err(ZiprError::CorruptHeader(format!(
                        "QCOW2 cluster {virt_cluster} truncated"
                    )));
                }
                out.extend_from_slice(&bytes[host_off..host_end]);
            }
        }
        virt_cluster += 1;
    }
    Ok(out)
}

/// Parse a VMware VMDK sparse extent (`monolithicSparse` or `streamOptimized`) header.
fn parse_vmdk(bytes: &[u8]) -> Result<(Vec<VfsEntry>, Vec<DiskSpan>)> {
    const VMDK_FLAG_COMPRESSED: u32 = 1 << 16;
    const VMDK_FLAG_MARKERS: u32 = 1 << 17;

    fn u64_at(b: &[u8], o: usize) -> Result<u64> {
        let s = b
            .get(
                o..o.checked_add(8)
                    .ok_or_else(|| ZiprError::CorruptHeader("VMDK offset overflow".into()))?,
            )
            .ok_or_else(|| ZiprError::CorruptHeader("truncated VMDK header".into()))?;
        Ok(u64::from_le_bytes(s.try_into().map_err(|_| {
            ZiprError::CorruptHeader("bad VMDK u64".into())
        })?))
    }
    fn u32_at(b: &[u8], o: usize) -> Result<u32> {
        let s = b
            .get(
                o..o.checked_add(4)
                    .ok_or_else(|| ZiprError::CorruptHeader("VMDK offset overflow".into()))?,
            )
            .ok_or_else(|| ZiprError::CorruptHeader("truncated VMDK header".into()))?;
        Ok(u32::from_le_bytes(s.try_into().map_err(|_| {
            ZiprError::CorruptHeader("bad VMDK u32".into())
        })?))
    }
    if bytes.len() < 512 || &bytes[..4] != b"KDMV" {
        return Err(ZiprError::CorruptHeader(
            "invalid VMDK sparse extent signature".into(),
        ));
    }
    let mut header = &bytes[..512];
    let mut gd_sector = u64_at(header, 56)?;
    if gd_sector == u64::MAX {
        // streamOptimized stores the active SparseExtentHeader footer at len - 1024.
        let foot = bytes
            .len()
            .checked_sub(1024)
            .ok_or_else(|| ZiprError::CorruptHeader("missing VMDK footer".into()))?;
        header = bytes
            .get(foot..foot + 512)
            .ok_or_else(|| ZiprError::CorruptHeader("truncated VMDK footer".into()))?;
        if &header[..4] != b"KDMV" {
            return Err(ZiprError::CorruptHeader("invalid VMDK footer".into()));
        }
        gd_sector = u64_at(header, 56)?;
        if gd_sector == u64::MAX {
            return Err(ZiprError::CorruptHeader(
                "VMDK footer gdOffset is invalid (u64::MAX)".into(),
            ));
        }
    }
    let version = u32_at(header, 4)?;
    if !(1..=3).contains(&version) {
        return Err(ZiprError::CorruptHeader("unsupported VMDK version".into()));
    }
    let flags = u32_at(header, 8)?;
    let capacity = u64_at(header, 12)?;
    let grain_sectors = u64_at(header, 20)?;
    let num_gtes = u32_at(header, 44)? as usize;
    let algorithm = u32::from(u16::from_le_bytes([header[77], header[78]]));
    let grain_bytes_u64 = grain_sectors
        .checked_mul(512)
        .ok_or_else(|| ZiprError::CorruptHeader("VMDK grain size overflow".into()))?;
    if grain_sectors < 8 || !grain_sectors.is_power_of_two() || grain_bytes_u64 > 16 * 1024 * 1024 {
        return Err(ZiprError::CorruptHeader("invalid VMDK grain size".into()));
    }
    if !(1..=4096).contains(&num_gtes) {
        return Err(ZiprError::CorruptHeader("invalid VMDK GTE count".into()));
    }
    let virtual_size = capacity
        .checked_mul(512)
        .ok_or_else(|| ZiprError::CorruptHeader("VMDK capacity overflow".into()))?;
    validate_virtual_disk_size("VMDK", virtual_size)?;
    let compressed = algorithm == 1;
    let has_markers = (flags & VMDK_FLAG_MARKERS) != 0;
    if algorithm > 1 || (compressed && (flags & VMDK_FLAG_COMPRESSED) == 0) {
        return Err(ZiprError::UnsupportedFormat(
            "unsupported VMDK compression algorithm or flags".into(),
        ));
    }
    let grain_bytes = usize::try_from(grain_bytes_u64)
        .map_err(|_| ZiprError::CorruptHeader("VMDK grain size is not addressable".into()))?;
    let grain_count_u64 = capacity.div_ceil(grain_sectors);
    let grain_count = usize::try_from(grain_count_u64)
        .map_err(|_| ZiprError::CorruptHeader("VMDK grain table too large".into()))?;
    if grain_count > 4_194_304 {
        return Err(ZiprError::CorruptHeader(
            "VMDK grain table exceeds bounded metadata limit".into(),
        ));
    }
    let gd_count = grain_count.div_ceil(num_gtes);
    let gd_off_u64 = gd_sector
        .checked_mul(512)
        .ok_or_else(|| ZiprError::CorruptHeader("VMDK GD offset overflow".into()))?;
    let gd_off = usize::try_from(gd_off_u64)
        .map_err(|_| ZiprError::CorruptHeader("VMDK GD offset invalid".into()))?;
    let gd_len = gd_count
        .checked_mul(4)
        .ok_or_else(|| ZiprError::CorruptHeader("VMDK GD size overflow".into()))?;
    let gd = bytes
        .get(
            gd_off
                ..gd_off
                    .checked_add(gd_len)
                    .ok_or_else(|| ZiprError::CorruptHeader("VMDK GD range overflow".into()))?,
        )
        .ok_or_else(|| ZiprError::CorruptHeader("truncated VMDK grain directory".into()))?;
    let mut grains = Vec::with_capacity(grain_count);
    for i in 0..gd_count {
        let gt_sector = u32::from_le_bytes(
            gd[i * 4..i * 4 + 4]
                .try_into()
                .map_err(|_| ZiprError::CorruptHeader("bad VMDK GT entry".into()))?,
        ) as u64;
        if gt_sector == 0 {
            grains.extend(std::iter::repeat_n(
                0,
                num_gtes.min(grain_count - grains.len()),
            ));
            continue;
        }
        let gt_off = usize::try_from(
            gt_sector
                .checked_mul(512)
                .ok_or_else(|| ZiprError::CorruptHeader("VMDK GT offset overflow".into()))?,
        )
        .map_err(|_| ZiprError::CorruptHeader("VMDK GT offset invalid".into()))?;
        let gt_len = num_gtes
            .checked_mul(4)
            .ok_or_else(|| ZiprError::CorruptHeader("VMDK GT size overflow".into()))?;
        let gt = bytes
            .get(
                gt_off
                    ..gt_off
                        .checked_add(gt_len)
                        .ok_or_else(|| ZiprError::CorruptHeader("VMDK GT range overflow".into()))?,
            )
            .ok_or_else(|| ZiprError::CorruptHeader("truncated VMDK grain table".into()))?;
        let take = num_gtes.min(grain_count - grains.len());
        for j in 0..take {
            grains.push(u32::from_le_bytes(
                gt[j * 4..j * 4 + 4]
                    .try_into()
                    .map_err(|_| ZiprError::CorruptHeader("bad VMDK grain entry".into()))?,
            ) as u64);
        }
    }
    let mut e = VfsEntry::from_raw_path(0, "disk0.img", false);
    e.size = virtual_size;
    e.packed_size = bytes.len() as u64;
    e.codec = if compressed {
        CodecId::Deflate
    } else {
        CodecId::Store
    };
    Ok((
        vec![e],
        vec![DiskSpan::Vmdk {
            grains,
            grain_bytes,
            virtual_size,
            compressed,
            has_markers,
        }],
    ))
}

fn materialize_vmdk(
    bytes: &[u8],
    grains: &[u64],
    grain_bytes: usize,
    virtual_size: u64,
    compressed: bool,
    has_markers: bool,
    max_bytes: Option<usize>,
) -> Result<Vec<u8>> {
    let target = resolve_in_memory_target_len("VMDK", virtual_size, max_bytes)?;
    let mut out = Vec::new();
    out.try_reserve_exact(target)
        .map_err(|_| ZiprError::Codec {
            codec: "VMDK".into(),
            message: "cannot allocate virtual disk".into(),
        })?;
    let mut written = 0;
    let zero_buf = vec![0; STREAM_SCRATCH_BYTES.min(target.max(4096))];
    let guard = BombGuard::new(zipr_core::BombLimits {
        max_compression_ratio: None,
        ..Default::default()
    });
    stream_vmdk(
        bytes,
        grains,
        grain_bytes,
        target as u64,
        compressed,
        has_markers,
        &mut out,
        &zero_buf,
        "disk0.img",
        bytes.len() as u64,
        &mut written,
        &guard,
        &std::sync::atomic::AtomicBool::new(false),
    )?;
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn stream_vmdk<W: Write + ?Sized>(
    bytes: &[u8],
    grains: &[u64],
    grain_bytes: usize,
    virtual_size: u64,
    compressed: bool,
    has_markers: bool,
    writer: &mut W,
    zero_buf: &[u8],
    name: &str,
    packed: u64,
    written: &mut u64,
    guard: &BombGuard,
    cancel: &std::sync::atomic::AtomicBool,
) -> Result<()> {
    let grain_sectors = (grain_bytes / 512) as u64;
    let mut remaining = virtual_size;
    for (grain_idx, &sector) in grains.iter().enumerate() {
        if remaining == 0 {
            break;
        }
        let take = remaining.min(grain_bytes as u64) as usize;
        if cancel.load(Ordering::Relaxed) {
            return Err(ZiprError::Cancelled);
        }
        if sector == 0 {
            stream_write_zeros(
                writer,
                take as u64,
                zero_buf,
                name,
                packed,
                written,
                guard,
                cancel,
            )?;
        } else {
            let off =
                usize::try_from(sector.checked_mul(512).ok_or_else(|| {
                    ZiprError::CorruptHeader("VMDK grain offset overflow".into())
                })?)
                .map_err(|_| ZiprError::CorruptHeader("VMDK grain offset invalid".into()))?;
            if compressed {
                if !has_markers {
                    return Err(ZiprError::CorruptHeader(
                        "compressed VMDK extent missing grain marker flag (bit 17)".into(),
                    ));
                }
                let marker = bytes
                    .get(
                        off..off.checked_add(12).ok_or_else(|| {
                            ZiprError::CorruptHeader("VMDK marker overflow".into())
                        })?,
                    )
                    .ok_or_else(|| {
                        ZiprError::CorruptHeader("truncated VMDK grain marker".into())
                    })?;
                let lba = u64::from_le_bytes(
                    marker[..8]
                        .try_into()
                        .map_err(|_| ZiprError::CorruptHeader("bad VMDK marker".into()))?,
                );
                let size = u32::from_le_bytes(
                    marker[8..12]
                        .try_into()
                        .map_err(|_| ZiprError::CorruptHeader("bad VMDK marker".into()))?,
                ) as usize;
                let expected_lba = (grain_idx as u64)
                    .checked_mul(grain_sectors)
                    .ok_or_else(|| ZiprError::CorruptHeader("VMDK grain LBA overflow".into()))?;
                if lba != expected_lba {
                    return Err(ZiprError::CorruptHeader(format!(
                        "VMDK grain marker LBA mismatch: expected {expected_lba}, got {lba}"
                    )));
                }
                if size == 0 || size > grain_bytes.saturating_add(1024) {
                    return Err(ZiprError::CorruptHeader(format!(
                        "VMDK compressed grain size {size} out of bounds for {grain_bytes}-byte grain"
                    )));
                }
                let end = off
                    .checked_add(12)
                    .and_then(|v| v.checked_add(size))
                    .ok_or_else(|| {
                        ZiprError::CorruptHeader("VMDK compressed range overflow".into())
                    })?;
                let packed_grain = bytes.get(off + 12..end).ok_or_else(|| {
                    ZiprError::CorruptHeader("truncated VMDK compressed grain".into())
                })?;
                let decoded = decompress_zlib_bounded(packed_grain, grain_bytes)?;
                if decoded.len() < take {
                    return Err(ZiprError::CorruptHeader(
                        "short VMDK compressed grain".into(),
                    ));
                }
                stream_write_slice(
                    writer,
                    &decoded[..take],
                    name,
                    packed,
                    written,
                    guard,
                    cancel,
                )?;
            } else {
                let data_off = if has_markers {
                    let marker = bytes
                        .get(
                            off..off.checked_add(12).ok_or_else(|| {
                                ZiprError::CorruptHeader("VMDK marker overflow".into())
                            })?,
                        )
                        .ok_or_else(|| {
                            ZiprError::CorruptHeader("truncated VMDK grain marker".into())
                        })?;
                    let size = u32::from_le_bytes(
                        marker[8..12]
                            .try_into()
                            .map_err(|_| ZiprError::CorruptHeader("bad VMDK marker".into()))?,
                    ) as usize;
                    if size != 0 && size != grain_bytes {
                        return Err(ZiprError::CorruptHeader(format!(
                            "unexpected uncompressed VMDK grain marker size {size}"
                        )));
                    }
                    off.checked_add(12)
                        .ok_or_else(|| ZiprError::CorruptHeader("VMDK offset overflow".into()))?
                } else {
                    off
                };
                let end = data_off
                    .checked_add(take)
                    .ok_or_else(|| ZiprError::CorruptHeader("VMDK grain range overflow".into()))?;
                let raw = bytes
                    .get(data_off..end)
                    .ok_or_else(|| ZiprError::CorruptHeader("truncated VMDK grain".into()))?;
                stream_write_slice(writer, raw, name, packed, written, guard, cancel)?;
            }
        }
        remaining -= take as u64;
    }
    if remaining != 0 {
        return Err(ZiprError::CorruptHeader(
            "VMDK grain map shorter than virtual disk".into(),
        ));
    }
    Ok(())
}

fn parse_vdi(bytes: &[u8]) -> Result<(Vec<VfsEntry>, Vec<DiskSpan>)> {
    if bytes.len() < 400 || &bytes[64..68] != b"\x7F\x10\xDA\xBE" {
        return Err(ZiprError::CorruptHeader(
            "missing VirtualBox VDI signature".into(),
        ));
    }
    let version = u32::from_le_bytes(bytes[68..72].try_into().expect("4"));
    if (version >> 16) != 1 {
        return Err(ZiprError::UnsupportedFormat(format!(
            "unsupported VDI major version {}",
            version >> 16
        )));
    }
    let image_type = u32::from_le_bytes(bytes[76..80].try_into().expect("4"));
    if image_type != 1 && image_type != 2 {
        return Err(ZiprError::UnsupportedFormat(format!(
            "VDI image type {image_type} (undo/differencing) is not yet supported"
        )));
    }
    let offset_blocks = u32::from_le_bytes(bytes[340..344].try_into().expect("4")) as usize;
    let offset_data = u32::from_le_bytes(bytes[344..348].try_into().expect("4")) as usize;
    let virtual_size = u64::from_le_bytes(bytes[368..376].try_into().expect("8"));
    let block_size = u32::from_le_bytes(bytes[376..380].try_into().expect("4")) as usize;
    let blocks_in_hdd = u32::from_le_bytes(bytes[384..388].try_into().expect("4")) as usize;
    validate_virtual_disk_size("VDI", virtual_size)?;
    if offset_data < 512 {
        return Err(ZiprError::CorruptHeader(format!(
            "VDI offset_data ({offset_data}) overlaps 512-byte header"
        )));
    }
    if block_size < 512 || !block_size.is_power_of_two() || block_size > 64 * 1024 * 1024 {
        return Err(ZiprError::CorruptHeader(format!(
            "invalid VDI block size {block_size}"
        )));
    }
    let hdd_capacity = (blocks_in_hdd as u64)
        .checked_mul(block_size as u64)
        .ok_or_else(|| {
            ZiprError::CorruptHeader("VDI blocks_in_hdd * block_size overflow".into())
        })?;
    if image_type == 1 {
        if virtual_size > hdd_capacity {
            return Err(ZiprError::CorruptHeader(format!(
                "VDI virtual_size ({virtual_size}) exceeds blocks_in_hdd * block_size ({hdd_capacity})"
            )));
        }
        let tbl_bytes = blocks_in_hdd
            .checked_mul(4)
            .ok_or_else(|| ZiprError::CorruptHeader("VDI block map size overflow".into()))?;
        let tbl_end = offset_blocks
            .checked_add(tbl_bytes)
            .ok_or_else(|| ZiprError::CorruptHeader("VDI block map end overflow".into()))?;
        if tbl_end > bytes.len() {
            return Err(ZiprError::CorruptHeader("VDI block map truncated".into()));
        }
    } else if offset_data > bytes.len() {
        return Err(ZiprError::CorruptHeader(
            "VDI data offset out of bounds".into(),
        ));
    }

    let mut e = VfsEntry::from_raw_path(0, "disk0.img", false);
    e.size = virtual_size;
    e.packed_size = bytes.len() as u64;
    e.codec = CodecId::Store;
    Ok((
        vec![e],
        vec![DiskSpan::Vdi {
            image_type,
            offset_blocks,
            offset_data,
            block_size,
            blocks_in_hdd,
            virtual_size,
        }],
    ))
}

#[allow(clippy::too_many_arguments)]
fn stream_vdi<W: Write + ?Sized>(
    bytes: &[u8],
    image_type: u32,
    offset_blocks: usize,
    offset_data: usize,
    block_size: usize,
    blocks_in_hdd: usize,
    virtual_size: u64,
    writer: &mut W,
    zero_buf: &[u8],
    entry_name: &str,
    packed_size: u64,
    written: &mut u64,
    bomb_guard: &BombGuard,
    cancel_flag: &std::sync::atomic::AtomicBool,
) -> Result<()> {
    if image_type == 2 {
        let target_len = usize::try_from(virtual_size).map_err(|_| ZiprError::Codec {
            codec: "VDI".into(),
            message: "virtual disk size exceeds addressable memory".into(),
        })?;
        let end = offset_data
            .checked_add(target_len)
            .ok_or_else(|| ZiprError::CorruptHeader("VDI fixed data end overflow".into()))?;
        if end > bytes.len() {
            return Err(ZiprError::CorruptHeader("VDI fixed image truncated".into()));
        }
        return stream_write_slice(
            writer,
            &bytes[offset_data..end],
            entry_name,
            packed_size,
            written,
            bomb_guard,
            cancel_flag,
        );
    }
    let mut emitted = 0u64;
    let mut block_idx = 0usize;
    while emitted < virtual_size {
        if cancel_flag.load(Ordering::Relaxed) {
            return Err(ZiprError::Cancelled);
        }
        let copy_len = (virtual_size - emitted).min(block_size as u64) as usize;
        let mapped = if block_idx < blocks_in_hdd {
            let pos = offset_blocks + block_idx * 4;
            u32::from_le_bytes(bytes[pos..pos + 4].try_into().expect("4"))
        } else {
            u32::MAX
        };
        if mapped >= 0xFFFF_FFFE {
            stream_write_zeros(
                writer,
                copy_len as u64,
                zero_buf,
                entry_name,
                packed_size,
                written,
                bomb_guard,
                cancel_flag,
            )?;
        } else {
            let host_off = (mapped as usize)
                .checked_mul(block_size)
                .and_then(|rel| offset_data.checked_add(rel))
                .ok_or_else(|| ZiprError::CorruptHeader("VDI block offset overflow".into()))?;
            let host_end = host_off
                .checked_add(copy_len)
                .ok_or_else(|| ZiprError::CorruptHeader("VDI block end overflow".into()))?;
            if host_end > bytes.len() {
                return Err(ZiprError::CorruptHeader(format!(
                    "VDI block {block_idx} truncated"
                )));
            }
            stream_write_slice(
                writer,
                &bytes[host_off..host_end],
                entry_name,
                packed_size,
                written,
                bomb_guard,
                cancel_flag,
            )?;
        }
        emitted += copy_len as u64;
        block_idx += 1;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn materialize_vdi(
    bytes: &[u8],
    image_type: u32,
    offset_blocks: usize,
    offset_data: usize,
    block_size: usize,
    blocks_in_hdd: usize,
    virtual_size: u64,
    max_bytes: Option<usize>,
) -> Result<Vec<u8>> {
    let target_len = resolve_in_memory_target_len("VDI", virtual_size, max_bytes)?;
    if image_type == 2 {
        let end = offset_data
            .checked_add(target_len)
            .ok_or_else(|| ZiprError::CorruptHeader("VDI fixed data end overflow".into()))?;
        if end > bytes.len() {
            return Err(ZiprError::CorruptHeader("VDI fixed image truncated".into()));
        }
        return Ok(bytes[offset_data..end].to_vec());
    }
    let mut out = Vec::new();
    out.try_reserve_exact(target_len)
        .map_err(|_| ZiprError::Codec {
            codec: "VDI".into(),
            message: format!("cannot allocate {target_len} bytes for dynamic VDI"),
        })?;

    let mut block_idx = 0usize;
    while out.len() < target_len {
        let copy_len = (target_len - out.len()).min(block_size);
        let mapped = if block_idx < blocks_in_hdd {
            let pos = offset_blocks + block_idx * 4;
            u32::from_le_bytes(bytes[pos..pos + 4].try_into().expect("4"))
        } else {
            u32::MAX
        };
        if mapped >= 0xFFFF_FFFE {
            out.resize(out.len() + copy_len, 0);
        } else {
            let host_off = (mapped as usize)
                .checked_mul(block_size)
                .and_then(|rel| offset_data.checked_add(rel))
                .ok_or_else(|| ZiprError::CorruptHeader("VDI block offset overflow".into()))?;
            let host_end = host_off
                .checked_add(copy_len)
                .ok_or_else(|| ZiprError::CorruptHeader("VDI block end overflow".into()))?;
            if host_end > bytes.len() {
                return Err(ZiprError::CorruptHeader(format!(
                    "VDI block {block_idx} truncated"
                )));
            }
            out.extend_from_slice(&bytes[host_off..host_end]);
        }
        block_idx += 1;
    }
    Ok(out)
}

const VHDX_HEADER_1_OFF: usize = 0x1_0000;
const VHDX_HEADER_2_OFF: usize = 0x2_0000;
const VHDX_HEADER_LEN: usize = 4096;
const VHDX_REGION_1_OFF: usize = 0x3_0000;
const VHDX_REGION_2_OFF: usize = 0x4_0000;
const VHDX_REGION_LEN: usize = 65_536;
const VHDX_MAX_ENTRIES: usize = 2047;

const VHDX_BAT_GUID: [u8; 16] = [
    0x66, 0x77, 0xC2, 0x2D, 0x23, 0xF6, 0x00, 0x42, 0x9D, 0x64, 0x11, 0x5E, 0x9B, 0xFD, 0x4A, 0x08,
];
const VHDX_META_GUID: [u8; 16] = [
    0x06, 0xA2, 0x7C, 0x8B, 0x90, 0x47, 0x9A, 0x4B, 0xB8, 0xFE, 0x57, 0x5F, 0x05, 0x0F, 0x88, 0x6E,
];
const VHDX_ITEM_FILE_PARAMS: [u8; 16] = [
    0x37, 0x67, 0xA1, 0xCA, 0x36, 0xFA, 0x43, 0x4D, 0xB3, 0xB6, 0x33, 0xF0, 0xAA, 0x44, 0xE7, 0x6B,
];
const VHDX_ITEM_VIRTUAL_SIZE: [u8; 16] = [
    0x24, 0x42, 0xA5, 0x2F, 0x1B, 0xCD, 0x76, 0x48, 0xB2, 0x11, 0x5D, 0xBE, 0xD8, 0x3B, 0xF4, 0xB8,
];
const VHDX_ITEM_LOGICAL_SECTOR: [u8; 16] = [
    0x1D, 0xBF, 0x41, 0x81, 0x6F, 0xA9, 0x09, 0x47, 0xBA, 0x47, 0xF2, 0x33, 0xA8, 0xFA, 0xAB, 0x5F,
];

const fn make_crc32c_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut j = 0;
        while j < 8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0x82F6_3B78;
            } else {
                crc >>= 1;
            }
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

const CRC32C_TABLE: [u32; 256] = make_crc32c_table();

/// Castagnoli CRC-32C over `buf` treating bytes `4..8` (the checksum field) as zeros.
fn vhdx_crc32c_zeroed_field(buf: &[u8]) -> u32 {
    let mut crc = !0u32;
    for (idx, &b) in buf.iter().enumerate() {
        let byte = if (4..8).contains(&idx) { 0 } else { b };
        crc = (crc >> 8) ^ CRC32C_TABLE[((crc ^ byte as u32) & 0xFF) as usize];
    }
    !crc
}

fn validate_vhdx_header(bytes: &[u8], off: usize) -> Option<(u64, u16)> {
    let end = off.checked_add(VHDX_HEADER_LEN)?;
    let hdr = bytes.get(off..end)?;
    if &hdr[0..4] != b"head" {
        return None;
    }
    let stored = u32::from_le_bytes(hdr[4..8].try_into().expect("4"));
    if vhdx_crc32c_zeroed_field(hdr) != stored {
        return None;
    }
    let seq = u64::from_le_bytes(hdr[8..16].try_into().expect("8"));
    let version = u16::from_le_bytes([hdr[68], hdr[69]]);
    Some((seq, version))
}

fn parse_vhdx_region_table(bytes: &[u8], off: usize) -> Option<((usize, usize), (usize, usize))> {
    let end = off.checked_add(VHDX_REGION_LEN)?;
    let tbl = bytes.get(off..end)?;
    if &tbl[0..4] != b"regi" {
        return None;
    }
    let stored = u32::from_le_bytes(tbl[4..8].try_into().expect("4"));
    if vhdx_crc32c_zeroed_field(tbl) != stored {
        return None;
    }
    let entry_count = u32::from_le_bytes(tbl[8..12].try_into().expect("4")) as usize;
    if entry_count > VHDX_MAX_ENTRIES {
        return None;
    }
    let mut bat: Option<(usize, usize)> = None;
    let mut meta: Option<(usize, usize)> = None;
    for i in 0..entry_count {
        let eoff = 16usize.checked_add(i.checked_mul(32)?)?;
        let e = tbl.get(eoff..eoff.checked_add(32)?)?;
        let guid: [u8; 16] = e[0..16].try_into().expect("16");
        let file_off =
            usize::try_from(u64::from_le_bytes(e[16..24].try_into().expect("8"))).ok()?;
        let len = u32::from_le_bytes(e[24..28].try_into().expect("4")) as usize;
        if guid == VHDX_BAT_GUID {
            bat = Some((file_off, len));
        } else if guid == VHDX_META_GUID {
            meta = Some((file_off, len));
        }
    }
    Some((bat?, meta?))
}

fn parse_vhdx(bytes: &[u8]) -> Result<(Vec<VfsEntry>, Vec<DiskSpan>)> {
    if bytes.len() < VHDX_REGION_2_OFF + VHDX_REGION_LEN || &bytes[0..8] != b"vhdxfile" {
        return Err(ZiprError::CorruptHeader(
            "missing or truncated VHDX signature ('vhdxfile')".into(),
        ));
    }
    let h1 = validate_vhdx_header(bytes, VHDX_HEADER_1_OFF);
    let h2 = validate_vhdx_header(bytes, VHDX_HEADER_2_OFF);
    let (_seq, version) = match (h1, h2) {
        (Some(a), Some(b)) => {
            if a.0 >= b.0 {
                a
            } else {
                b
            }
        }
        (Some(a), None) => a,
        (None, Some(b)) => b,
        (None, None) => {
            return Err(ZiprError::CorruptHeader(
                "VHDX has no valid CRC-32C header".into(),
            ));
        }
    };
    if version != 1 {
        return Err(ZiprError::UnsupportedFormat(format!(
            "unsupported VHDX header version {version} (expected 1)"
        )));
    }

    let ((bat_offset, bat_len), (meta_offset, meta_len)) =
        parse_vhdx_region_table(bytes, VHDX_REGION_1_OFF)
            .or_else(|| parse_vhdx_region_table(bytes, VHDX_REGION_2_OFF))
            .ok_or_else(|| {
                ZiprError::CorruptHeader(
                    "VHDX has no valid CRC-32C region table containing BAT and Metadata regions"
                        .into(),
                )
            })?;

    let bat_end = bat_offset
        .checked_add(bat_len)
        .ok_or_else(|| ZiprError::CorruptHeader("VHDX BAT end overflow".into()))?;
    let meta_end = meta_offset
        .checked_add(meta_len)
        .ok_or_else(|| ZiprError::CorruptHeader("VHDX metadata end overflow".into()))?;
    if bat_end > bytes.len() || meta_end > bytes.len() || meta_len < 32 {
        return Err(ZiprError::CorruptHeader(
            "VHDX BAT or metadata region out of bounds".into(),
        ));
    }

    let meta = &bytes[meta_offset..meta_end];
    if &meta[0..8] != b"metadata" {
        return Err(ZiprError::CorruptHeader(
            "invalid VHDX metadata region signature".into(),
        ));
    }
    let meta_count = u16::from_le_bytes([meta[10], meta[11]]) as usize;
    if meta_count > VHDX_MAX_ENTRIES {
        return Err(ZiprError::CorruptHeader(format!(
            "VHDX metadata entry count ({meta_count}) exceeds 2047"
        )));
    }
    let mut block_size: Option<u64> = None;
    let mut virtual_size: Option<u64> = None;
    let mut logical_sector_size: Option<u64> = None;
    let mut has_parent = false;

    for i in 0..meta_count {
        let eoff = 32usize
            .checked_add(i.checked_mul(32).ok_or_else(|| {
                ZiprError::CorruptHeader("VHDX metadata entry offset overflow".into())
            })?)
            .ok_or_else(|| ZiprError::CorruptHeader("VHDX metadata entry overflow".into()))?;
        let eend = eoff
            .checked_add(32)
            .ok_or_else(|| ZiprError::CorruptHeader("VHDX metadata entry end overflow".into()))?;
        if eend > meta.len() {
            return Err(ZiprError::CorruptHeader(
                "VHDX metadata table truncated".into(),
            ));
        }
        let e = &meta[eoff..eend];
        let item_id: [u8; 16] = e[0..16].try_into().expect("16");
        let item_off = u32::from_le_bytes(e[16..20].try_into().expect("4")) as usize;
        let item_len = u32::from_le_bytes(e[20..24].try_into().expect("4")) as usize;
        let item_end = item_off
            .checked_add(item_len)
            .ok_or_else(|| ZiprError::CorruptHeader("VHDX metadata item end overflow".into()))?;
        if item_end > meta.len() {
            return Err(ZiprError::CorruptHeader(
                "VHDX metadata item out of bounds".into(),
            ));
        }
        let val = &meta[item_off..item_end];
        if item_id == VHDX_ITEM_FILE_PARAMS {
            if val.len() < 8 {
                return Err(ZiprError::CorruptHeader(
                    "VHDX File Parameters item truncated".into(),
                ));
            }
            let bs = u32::from_le_bytes(val[0..4].try_into().expect("4")) as u64;
            let flags = u32::from_le_bytes(val[4..8].try_into().expect("4"));
            if !(1_048_576..=268_435_456).contains(&bs) || !bs.is_power_of_two() {
                return Err(ZiprError::CorruptHeader(format!(
                    "invalid VHDX block_size {bs} (must be power of two in 1 MiB..=256 MiB)"
                )));
            }
            has_parent = (flags & 0x02) != 0;
            block_size = Some(bs);
        } else if item_id == VHDX_ITEM_VIRTUAL_SIZE {
            if val.len() < 8 {
                return Err(ZiprError::CorruptHeader(
                    "VHDX Virtual Disk Size item truncated".into(),
                ));
            }
            virtual_size = Some(u64::from_le_bytes(val[0..8].try_into().expect("8")));
        } else if item_id == VHDX_ITEM_LOGICAL_SECTOR {
            if val.len() < 4 {
                return Err(ZiprError::CorruptHeader(
                    "VHDX Logical Sector Size item truncated".into(),
                ));
            }
            let lss = u32::from_le_bytes(val[0..4].try_into().expect("4")) as u64;
            if lss != 512 && lss != 4096 {
                return Err(ZiprError::CorruptHeader(format!(
                    "invalid VHDX logical sector size {lss} (expected 512 or 4096)"
                )));
            }
            logical_sector_size = Some(lss);
        }
    }

    if has_parent {
        return Err(ZiprError::UnsupportedFormat(
            "differencing VHDX (HasParent=1) is not supported".into(),
        ));
    }
    let block_size = block_size.ok_or_else(|| {
        ZiprError::CorruptHeader("VHDX missing File Parameters metadata item".into())
    })?;
    let virtual_size = virtual_size.ok_or_else(|| {
        ZiprError::CorruptHeader("VHDX missing Virtual Disk Size metadata item".into())
    })?;
    let logical_sector_size = logical_sector_size.ok_or_else(|| {
        ZiprError::CorruptHeader("VHDX missing Logical Sector Size metadata item".into())
    })?;
    validate_virtual_disk_size("VHDX", virtual_size)?;

    let mut e = VfsEntry::from_raw_path(0, "disk0.img", false);
    e.size = virtual_size;
    e.packed_size = bytes.len() as u64;
    e.codec = CodecId::Store;
    Ok((
        vec![e],
        vec![DiskSpan::Vhdx {
            bat_offset,
            bat_len,
            block_size,
            logical_sector_size,
            virtual_size,
        }],
    ))
}

#[allow(clippy::too_many_arguments)]
fn stream_vhdx<W: Write + ?Sized>(
    bytes: &[u8],
    bat_offset: usize,
    bat_len: usize,
    block_size: u64,
    logical_sector_size: u64,
    virtual_size: u64,
    writer: &mut W,
    zero_buf: &[u8],
    entry_name: &str,
    packed_size: u64,
    written: &mut u64,
    bomb_guard: &BombGuard,
    cancel_flag: &std::sync::atomic::AtomicBool,
) -> Result<()> {
    let chunk_ratio = (1u64 << 23)
        .checked_mul(logical_sector_size)
        .and_then(|v| v.checked_div(block_size))
        .filter(|&r| r > 0)
        .ok_or_else(|| ZiprError::CorruptHeader("VHDX chunk_ratio overflow".into()))?;
    let bat_end = bat_offset
        .checked_add(bat_len)
        .ok_or_else(|| ZiprError::CorruptHeader("VHDX BAT end overflow".into()))?;
    let num_payload_blocks = virtual_size.div_ceil(block_size);
    let mut emitted = 0u64;

    for i in 0..num_payload_blocks {
        if cancel_flag.load(Ordering::Relaxed) {
            return Err(ZiprError::Cancelled);
        }
        let copy_len = (virtual_size - emitted).min(block_size);
        let bat_idx = i
            .checked_add(i / chunk_ratio)
            .ok_or_else(|| ZiprError::CorruptHeader("VHDX BAT index overflow".into()))?;
        let e_off = usize::try_from(bat_idx)
            .ok()
            .and_then(|idx| idx.checked_mul(8))
            .and_then(|rel| bat_offset.checked_add(rel))
            .ok_or_else(|| ZiprError::CorruptHeader("VHDX BAT entry offset overflow".into()))?;
        let e_end = e_off
            .checked_add(8)
            .ok_or_else(|| ZiprError::CorruptHeader("VHDX BAT entry end overflow".into()))?;
        let entry = if e_end <= bat_end && e_end <= bytes.len() {
            u64::from_le_bytes(bytes[e_off..e_end].try_into().expect("8"))
        } else {
            return Err(ZiprError::CorruptHeader(format!(
                "VHDX BAT entry {bat_idx} out of bounds"
            )));
        };
        match entry & 0x07 {
            0..=3 => {
                stream_write_zeros(
                    writer,
                    copy_len,
                    zero_buf,
                    entry_name,
                    packed_size,
                    written,
                    bomb_guard,
                    cancel_flag,
                )?;
            }
            6 => {
                let file_offset_mb = entry >> 20;
                let phys_off = file_offset_mb
                    .checked_shl(20)
                    .and_then(|v| usize::try_from(v).ok())
                    .ok_or_else(|| ZiprError::CorruptHeader("VHDX block offset overflow".into()))?;
                let phys_end = phys_off
                    .checked_add(copy_len as usize)
                    .ok_or_else(|| ZiprError::CorruptHeader("VHDX block end overflow".into()))?;
                if phys_end > bytes.len() {
                    return Err(ZiprError::CorruptHeader(format!(
                        "VHDX payload block {i} out of bounds"
                    )));
                }
                stream_write_slice(
                    writer,
                    &bytes[phys_off..phys_end],
                    entry_name,
                    packed_size,
                    written,
                    bomb_guard,
                    cancel_flag,
                )?;
            }
            7 => {
                return Err(ZiprError::UnsupportedFormat(
                    "differencing VHDX (partially present payload block) is not supported".into(),
                ));
            }
            other => {
                return Err(ZiprError::CorruptHeader(format!(
                    "invalid VHDX BAT payload block state {other}"
                )));
            }
        }
        emitted += copy_len;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn materialize_vhdx(
    bytes: &[u8],
    bat_offset: usize,
    bat_len: usize,
    block_size: u64,
    logical_sector_size: u64,
    virtual_size: u64,
    max_bytes: Option<usize>,
) -> Result<Vec<u8>> {
    let target_len = resolve_in_memory_target_len("VHDX", virtual_size, max_bytes)?;
    let mut out = Vec::new();
    out.try_reserve_exact(target_len)
        .map_err(|_| ZiprError::Codec {
            codec: "VHDX".into(),
            message: format!("cannot allocate {target_len} bytes for VHDX image"),
        })?;
    let guard = BombGuard::new(zipr_core::BombLimits {
        max_compression_ratio: None,
        ..Default::default()
    });
    let cancel = std::sync::atomic::AtomicBool::new(false);
    let zero_buf = vec![0u8; STREAM_SCRATCH_BYTES.min(target_len.max(4096))];
    let mut written = 0u64;
    let packed = bytes.len() as u64;
    stream_vhdx(
        bytes,
        bat_offset,
        bat_len,
        block_size,
        logical_sector_size,
        target_len as u64,
        &mut out,
        &zero_buf,
        "disk0.img",
        packed,
        &mut written,
        &guard,
        &cancel,
    )?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_vhd_footer(disk_type: u32, data_offset: u64, current_size: u64) -> [u8; 512] {
        let mut f = [0u8; 512];
        f[0..8].copy_from_slice(b"conectix");
        f[16..24].copy_from_slice(&data_offset.to_be_bytes());
        f[48..56].copy_from_slice(&current_size.to_be_bytes());
        f[60..64].copy_from_slice(&disk_type.to_be_bytes());
        f
    }

    #[test]
    fn dynamic_vhd_decodes_allocated_sparse_and_unallocated_blocks() {
        // Virtual disk: 3 blocks of 1024 bytes (2 sectors each) = 3072 bytes.
        // Block 0: allocated, both sectors present (0xAA.. and 0xBB..).
        // Block 1: unallocated (0xFFFFFFFF -> all zeros).
        // Block 2: allocated, only sector 1 present (bitmap bit 7=0, bit 6=1 -> 0x00.., 0xCC..).
        let block_size = 1024usize;
        let bitmap_size = 512usize;
        let table_offset = 1536usize;
        let blk0_offset = 2048usize; // sector 4
        let blk2_offset = blk0_offset + bitmap_size + block_size; // 3584 = sector 7

        let mut img = Vec::new();
        let footer = build_vhd_footer(3, 512, 3072);
        img.extend_from_slice(&footer); // 0..512 (copy)

        let mut dyn_hdr = [0u8; 1024];
        dyn_hdr[0..8].copy_from_slice(b"cxsparse");
        dyn_hdr[16..24].copy_from_slice(&(table_offset as u64).to_be_bytes());
        dyn_hdr[28..32].copy_from_slice(&3u32.to_be_bytes());
        dyn_hdr[32..36].copy_from_slice(&(block_size as u32).to_be_bytes());
        img.extend_from_slice(&dyn_hdr); // 512..1536

        let mut bat = [0u8; 512];
        bat[0..4].copy_from_slice(&((blk0_offset / 512) as u32).to_be_bytes());
        bat[4..8].copy_from_slice(&u32::MAX.to_be_bytes());
        bat[8..12].copy_from_slice(&((blk2_offset / 512) as u32).to_be_bytes());
        img.extend_from_slice(&bat); // 1536..2048

        // Block 0: bitmap 0xC0 (MSB-first sectors 0 and 1 allocated)
        let mut bm0 = [0u8; 512];
        bm0[0] = 0b1100_0000;
        img.extend_from_slice(&bm0);
        img.extend_from_slice(&[0xAAu8; 512]);
        img.extend_from_slice(&[0xBBu8; 512]);

        // Block 2: bitmap 0x40 (only sector 1 allocated)
        let mut bm2 = [0u8; 512];
        bm2[0] = 0b0100_0000;
        img.extend_from_slice(&bm2);
        img.extend_from_slice(&[0xEEu8; 512]); // unallocated sector should be ignored and zeroed
        img.extend_from_slice(&[0xCCu8; 512]);

        img.extend_from_slice(&footer); // trailing footer

        let c = DiskImageContainer::open(FormatId::Vhd, ArchiveSource::from_bytes("dyn.vhd", img))
            .unwrap();
        assert_eq!(c.entries()[0].size, 3072);

        let full = c.read_entry_bytes(0, None, None).unwrap();
        assert_eq!(full.len(), 3072);
        assert!(full[0..512].iter().all(|&b| b == 0xAA));
        assert!(full[512..1024].iter().all(|&b| b == 0xBB));
        assert!(full[1024..2048].iter().all(|&b| b == 0x00));
        assert!(full[2048..2560].iter().all(|&b| b == 0x00));
        assert!(full[2560..3072].iter().all(|&b| b == 0xCC));

        // Preview cap stops cleanly mid-image
        let head = c.read_entry_bytes(0, None, Some(600)).unwrap();
        assert_eq!(head.len(), 600);
        assert_eq!(head[511], 0xAA);
        assert_eq!(head[512], 0xBB);

        // Differencing VHD (type 4) returns an explicit unsupported error
        let diff_footer = build_vhd_footer(4, 512, 3072);
        assert!(
            DiskImageContainer::open(
                FormatId::Vhd,
                ArchiveSource::from_bytes("diff.vhd", diff_footer.to_vec())
            )
            .is_err()
        );
    }

    #[test]
    fn android_sparse_preserves_raw_fill_dont_care_and_crc32_offsets() {
        // 4 blocks of 16 bytes = 64 bytes:
        // chunk 0: RAW (1 block = 0x11..), chunk 1: FILL (1 block = 0xDEADBEEF repeated),
        // chunk 2: DONT_CARE (1 block = zeros), chunk 3: CRC32 (0 bytes), chunk 4: RAW (1 block = 0x22..).
        let mut s = Vec::new();
        s.extend_from_slice(b"\x3A\xFF\x26\xED"); // magic
        s.extend_from_slice(&1u16.to_le_bytes()); // major
        s.extend_from_slice(&0u16.to_le_bytes()); // minor
        s.extend_from_slice(&28u16.to_le_bytes()); // file_hdr_sz
        s.extend_from_slice(&12u16.to_le_bytes()); // chunk_hdr_sz
        s.extend_from_slice(&16u32.to_le_bytes()); // blk_sz
        s.extend_from_slice(&4u32.to_le_bytes()); // total_blks
        s.extend_from_slice(&5u32.to_le_bytes()); // total_chunks
        s.extend_from_slice(&0u32.to_le_bytes()); // image_checksum

        // RAW
        s.extend_from_slice(&0xCAC1u16.to_le_bytes());
        s.extend_from_slice(&0u16.to_le_bytes());
        s.extend_from_slice(&1u32.to_le_bytes());
        s.extend_from_slice(&(12 + 16u32).to_le_bytes());
        s.extend_from_slice(&[0x11u8; 16]);

        // FILL
        s.extend_from_slice(&0xCAC2u16.to_le_bytes());
        s.extend_from_slice(&0u16.to_le_bytes());
        s.extend_from_slice(&1u32.to_le_bytes());
        s.extend_from_slice(&(12 + 4u32).to_le_bytes());
        s.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);

        // DONT_CARE
        s.extend_from_slice(&0xCAC3u16.to_le_bytes());
        s.extend_from_slice(&0u16.to_le_bytes());
        s.extend_from_slice(&1u32.to_le_bytes());
        s.extend_from_slice(&12u32.to_le_bytes());

        // CRC32
        s.extend_from_slice(&0xCAC4u16.to_le_bytes());
        s.extend_from_slice(&0u16.to_le_bytes());
        s.extend_from_slice(&0u32.to_le_bytes());
        s.extend_from_slice(&(12 + 4u32).to_le_bytes());
        s.extend_from_slice(&0x1234_5678u32.to_le_bytes());

        // RAW
        s.extend_from_slice(&0xCAC1u16.to_le_bytes());
        s.extend_from_slice(&0u16.to_le_bytes());
        s.extend_from_slice(&1u32.to_le_bytes());
        s.extend_from_slice(&(12 + 16u32).to_le_bytes());
        s.extend_from_slice(&[0x22u8; 16]);

        let c =
            DiskImageContainer::open(FormatId::Sparse, ArchiveSource::from_bytes("system.img", s))
                .unwrap();
        let out = c.read_entry_bytes(0, None, None).unwrap();
        assert_eq!(out.len(), 64);
        assert_eq!(&out[0..16], &[0x11u8; 16]);
        assert_eq!(&out[16..20], &[0xDE, 0xAD, 0xBE, 0xEF]);
        assert_eq!(&out[28..32], &[0xDE, 0xAD, 0xBE, 0xEF]);
        assert_eq!(&out[32..48], &[0x00u8; 16]);
        assert_eq!(&out[48..64], &[0x22u8; 16]);

        let preview = c.read_entry_bytes(0, None, Some(22)).unwrap();
        assert_eq!(preview.len(), 22);
        assert_eq!(&preview[16..22], &[0xDE, 0xAD, 0xBE, 0xEF, 0xDE, 0xAD]);
    }

    #[test]
    fn qcow2_decodes_raw_unallocated_and_deflate_compressed_clusters() {
        // cluster_bits = 10 -> cluster_size = 1024 bytes (128 L2 entries per table)
        // Virtual size: 3 * 1024 = 3072 bytes
        //   cluster 0: raw at 0x800 (filled with 0x55)
        //   cluster 1: unallocated (0 -> zeros)
        //   cluster 2: raw-deflate compressed at 0xC00 (filled with 0x77)
        let mut img = vec![0u8; 0x1000];
        img[0..4].copy_from_slice(b"QFI\xFB");
        img[4..8].copy_from_slice(&3u32.to_be_bytes()); // v3
        img[20..24].copy_from_slice(&10u32.to_be_bytes()); // cluster_bits
        img[24..32].copy_from_slice(&3072u64.to_be_bytes()); // size
        img[36..40].copy_from_slice(&1u32.to_be_bytes()); // l1_size
        img[40..48].copy_from_slice(&0x200u64.to_be_bytes()); // l1_offset
        img[100..104].copy_from_slice(&104u32.to_be_bytes()); // header_length

        // L1[0] -> L2 table at 0x400
        img[0x200..0x208].copy_from_slice(&0x400u64.to_be_bytes());
        // L2[0] -> raw cluster at 0x800
        img[0x400..0x408].copy_from_slice(&0x800u64.to_be_bytes());
        // L2[1] -> 0 (unallocated zeros)
        // L2[2] -> Deflate-compressed cluster at 0xC00
        let comp = zipr_codecs::compress_raw_deflate(&vec![0x77u8; 1024], 6).unwrap();
        assert!(comp.len() <= 512);
        img[0xC00..0xC00 + comp.len()].copy_from_slice(&comp);
        let l2_comp_entry = (1u64 << 62) | 0xC00u64; // x=60, add_sectors=0 -> 1 sector (512 bytes)
        img[0x410..0x418].copy_from_slice(&l2_comp_entry.to_be_bytes());
        img[0x800..0xC00].fill(0x55);

        let c =
            DiskImageContainer::open(FormatId::Qcow2, ArchiveSource::from_bytes("vm.qcow2", img))
                .unwrap();
        let out = c.read_entry_bytes(0, None, None).unwrap();
        assert_eq!(out.len(), 3072);
        assert!(out[0..1024].iter().all(|&b| b == 0x55));
        assert!(out[1024..2048].iter().all(|&b| b == 0x00));
        assert!(out[2048..3072].iter().all(|&b| b == 0x77));

        let head = c.read_entry_bytes(0, None, Some(1500)).unwrap();
        assert_eq!(head.len(), 1500);
        assert_eq!(head[1023], 0x55);
        assert_eq!(head[1024], 0x00);

        // Backing-file QCOW2 must be rejected explicitly
        let mut backed = vec![0u8; 104];
        backed[0..4].copy_from_slice(b"QFI\xFB");
        backed[4..8].copy_from_slice(&2u32.to_be_bytes());
        backed[8..16].copy_from_slice(&104u64.to_be_bytes());
        assert!(
            DiskImageContainer::open(
                FormatId::Qcow2,
                ArchiveSource::from_bytes("overlay.qcow2", backed)
            )
            .is_err()
        );

        // v3 Zstd-compressed cluster with trailing zero padding inside the 512-byte sector window
        let mut zimg = vec![0u8; 0xC00];
        zimg[0..4].copy_from_slice(b"QFI\xFB");
        zimg[4..8].copy_from_slice(&3u32.to_be_bytes());
        zimg[20..24].copy_from_slice(&10u32.to_be_bytes());
        zimg[24..32].copy_from_slice(&1024u64.to_be_bytes());
        zimg[36..40].copy_from_slice(&1u32.to_be_bytes());
        zimg[40..48].copy_from_slice(&0x200u64.to_be_bytes());
        zimg[100..104].copy_from_slice(&105u32.to_be_bytes()); // header_length includes compression_type
        zimg[104] = 1; // Zstd
        zimg[0x200..0x208].copy_from_slice(&0x400u64.to_be_bytes());
        let zcomp = zipr_codecs::compress_bytes(CodecId::Zstd, &vec![0xABu8; 1024], 3).unwrap();
        assert!(zcomp.len() < 512);
        zimg[0x800..0x800 + zcomp.len()].copy_from_slice(&zcomp);
        zimg[0x400..0x408].copy_from_slice(&((1u64 << 62) | 0x800u64).to_be_bytes());

        let zc = DiskImageContainer::open(
            FormatId::Qcow2,
            ArchiveSource::from_bytes("vm-zstd.qcow2", zimg),
        )
        .unwrap();
        let zout = zc.read_entry_bytes(0, None, None).unwrap();
        assert_eq!(zout.len(), 1024);
        assert!(zout.iter().all(|&b| b == 0xAB));
    }

    #[test]
    fn dynamic_vdi_decodes_allocated_and_sparse_blocks() {
        // 3 blocks of 512 bytes = 1536 bytes; block 0 -> host slot 1, block 1 -> unallocated, block 2 -> host slot 0.
        let mut vdi = vec![0u8; 1536];
        vdi[64..68].copy_from_slice(b"\x7F\x10\xDA\xBE");
        vdi[68..72].copy_from_slice(&0x0001_0001u32.to_le_bytes());
        vdi[76..80].copy_from_slice(&1u32.to_le_bytes()); // dynamic
        vdi[340..344].copy_from_slice(&400u32.to_le_bytes()); // offset_blocks
        vdi[344..348].copy_from_slice(&512u32.to_le_bytes()); // offset_data
        vdi[368..376].copy_from_slice(&1536u64.to_le_bytes()); // disk_size
        vdi[376..380].copy_from_slice(&512u32.to_le_bytes()); // block_size
        vdi[384..388].copy_from_slice(&3u32.to_le_bytes()); // blocks_in_hdd

        vdi[400..404].copy_from_slice(&1u32.to_le_bytes());
        vdi[404..408].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        vdi[408..412].copy_from_slice(&0u32.to_le_bytes());

        vdi[512..1024].fill(0x33); // host slot 0 -> virtual block 2
        vdi[1024..1536].fill(0x99); // host slot 1 -> virtual block 0

        let c = DiskImageContainer::open(FormatId::Vdi, ArchiveSource::from_bytes("vbox.vdi", vdi))
            .unwrap();
        let out = c.read_entry_bytes(0, None, None).unwrap();
        assert_eq!(out.len(), 1536);
        assert!(out[0..512].iter().all(|&b| b == 0x99));
        assert!(out[512..1024].iter().all(|&b| b == 0x00));
        assert!(out[1024..1536].iter().all(|&b| b == 0x33));
    }

    #[test]
    fn qcow2_rejects_huge_virtual_size_without_oom() {
        let mut img = vec![0u8; 0x200];
        img[0..4].copy_from_slice(b"QFI\xFB");
        img[4..8].copy_from_slice(&3u32.to_be_bytes());
        img[20..24].copy_from_slice(&12u32.to_be_bytes()); // 4 KiB clusters
        img[24..32].copy_from_slice(&(1024u64 * 1024 * 1024 * 1024).to_be_bytes()); // 1 TiB
        img[36..40].copy_from_slice(&1u32.to_be_bytes());
        img[40..48].copy_from_slice(&0x100u64.to_be_bytes());
        img[100..104].copy_from_slice(&104u32.to_be_bytes());

        let err = DiskImageContainer::open(
            FormatId::Qcow2,
            ArchiveSource::from_bytes("huge.qcow2", img),
        )
        .err()
        .expect("1 TiB QCOW2 must be rejected without allocating");
        assert!(err.to_string().contains("safety limit"), "{err}");
    }

    #[test]
    fn qcow2_rejects_unknown_v3_incompatible_features() {
        let mut img = vec![0u8; 0x200];
        img[0..4].copy_from_slice(b"QFI\xFB");
        img[4..8].copy_from_slice(&3u32.to_be_bytes());
        img[20..24].copy_from_slice(&12u32.to_be_bytes());
        img[24..32].copy_from_slice(&4096u64.to_be_bytes());
        img[36..40].copy_from_slice(&1u32.to_be_bytes());
        img[40..48].copy_from_slice(&0x100u64.to_be_bytes());
        img[72..80].copy_from_slice(&0x0000_0000_0000_0004u64.to_be_bytes()); // external data file
        img[100..104].copy_from_slice(&104u32.to_be_bytes());

        let err = DiskImageContainer::open(
            FormatId::Qcow2,
            ArchiveSource::from_bytes("incompat.qcow2", img),
        )
        .err()
        .expect("unknown QCOW2 v3 incompatible feature must fail");
        assert!(err.to_string().contains("incompatible_features"), "{err}");
    }

    #[test]
    fn qcow2_and_vdi_stream_extract_respects_bomb_guard_and_cancel() {
        use std::sync::Arc;
        use std::sync::atomic::AtomicBool;
        use zipr_core::{BombLimits, ConflictPolicy};

        // Sparse QCOW2: 2 MiB virtual disk with empty L1 table.
        let mut qimg = vec![0u8; 0x200];
        qimg[0..4].copy_from_slice(b"QFI\xFB");
        qimg[4..8].copy_from_slice(&3u32.to_be_bytes());
        qimg[20..24].copy_from_slice(&12u32.to_be_bytes()); // 4 KiB
        qimg[24..32].copy_from_slice(&(2 * 1024 * 1024u64).to_be_bytes());
        qimg[36..40].copy_from_slice(&1u32.to_be_bytes());
        qimg[40..48].copy_from_slice(&0x100u64.to_be_bytes());
        qimg[100..104].copy_from_slice(&104u32.to_be_bytes());

        let qc = DiskImageContainer::open(
            FormatId::Qcow2,
            ArchiveSource::from_bytes("sparse.qcow2", qimg),
        )
        .unwrap();

        let tmp = tempfile::tempdir().unwrap();
        let mut bomb_opts = ExtractOptions::new(tmp.path().join("q_bomb"));
        bomb_opts.conflict = ConflictPolicy::Overwrite;
        bomb_opts.bomb_limits = BombLimits {
            max_total_bytes: Some(512 * 1024),
            ..Default::default()
        };
        assert!(qc.extract_to(&bomb_opts, None).is_err());
        assert!(
            !bomb_opts.dest_dir.join("disk0.img").exists(),
            "partial QCOW2 file must be removed on BombGuard failure"
        );

        let cancel_flag = Arc::new(AtomicBool::new(true));
        let mut cancel_opts = ExtractOptions::new(tmp.path().join("q_cancel"));
        cancel_opts.conflict = ConflictPolicy::Overwrite;
        cancel_opts.cancel_flag = cancel_flag;
        assert!(matches!(
            qc.extract_to(&cancel_opts, None),
            Err(ZiprError::Cancelled)
        ));

        // Sparse dynamic VDI: 4 blocks of 512 KiB = 2 MiB, all unallocated.
        let mut vdi = vec![0u8; 512];
        vdi[64..68].copy_from_slice(b"\x7F\x10\xDA\xBE");
        vdi[68..72].copy_from_slice(&0x0001_0001u32.to_le_bytes());
        vdi[76..80].copy_from_slice(&1u32.to_le_bytes());
        vdi[340..344].copy_from_slice(&400u32.to_le_bytes());
        vdi[344..348].copy_from_slice(&512u32.to_le_bytes());
        vdi[368..376].copy_from_slice(&(2 * 1024 * 1024u64).to_le_bytes());
        vdi[376..380].copy_from_slice(&(512 * 1024u32).to_le_bytes());
        vdi[384..388].copy_from_slice(&4u32.to_le_bytes());
        for i in 0..4usize {
            vdi[400 + i * 4..404 + i * 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        }

        let vc =
            DiskImageContainer::open(FormatId::Vdi, ArchiveSource::from_bytes("sparse.vdi", vdi))
                .unwrap();
        let mut v_bomb_opts = ExtractOptions::new(tmp.path().join("v_bomb"));
        v_bomb_opts.conflict = ConflictPolicy::Overwrite;
        v_bomb_opts.bomb_limits = BombLimits {
            max_total_bytes: Some(256 * 1024),
            ..Default::default()
        };
        assert!(vc.extract_to(&v_bomb_opts, None).is_err());
        assert!(
            !v_bomb_opts.dest_dir.join("disk0.img").exists(),
            "partial VDI file must be removed on BombGuard failure"
        );

        let mut v_ok_opts = ExtractOptions::new(tmp.path().join("v_ok"));
        v_ok_opts.conflict = ConflictPolicy::Overwrite;
        let sum = vc.extract_to(&v_ok_opts, None).unwrap();
        assert_eq!(sum.bytes_written, 2 * 1024 * 1024);
        assert_eq!(
            fs::metadata(v_ok_opts.dest_dir.join("disk0.img"))
                .unwrap()
                .len(),
            2 * 1024 * 1024
        );
    }

    #[test]
    fn android_sparse_rejects_excessive_chunk_count() {
        let mut s = vec![0u8; 28];
        s[0..4].copy_from_slice(b"\x3A\xFF\x26\xED");
        s[8..10].copy_from_slice(&28u16.to_le_bytes());
        s[10..12].copy_from_slice(&12u16.to_le_bytes());
        s[12..16].copy_from_slice(&4096u32.to_le_bytes());
        s[16..20].copy_from_slice(&1u32.to_le_bytes());
        s[20..24].copy_from_slice(&((MAX_ANDROID_SPARSE_CHUNKS as u32) + 1).to_le_bytes());

        let err = DiskImageContainer::open(
            FormatId::Sparse,
            ArchiveSource::from_bytes("many_chunks.img", s),
        )
        .err()
        .expect("excessive chunk count must fail instead of truncating");
        assert!(err.to_string().contains("safety limit"), "{err}");
    }

    fn build_synthetic_vhdx(virtual_size: u64, file_param_flags: u32) -> Vec<u8> {
        let block_size = 1024 * 1024u32; // 1 MiB
        let logical_sector = 512u32;
        let bat_offset = 0x10_0000usize; // 1 MiB
        let bat_len = 0x10_0000usize; // 1 MiB
        let meta_offset = 0x20_0000usize; // 2 MiB
        let meta_len = 0x10_0000usize; // 1 MiB
        let payload_offset = 0x30_0000usize; // 3 MiB
        let total_len = payload_offset + block_size as usize;
        let mut img = vec![0u8; total_len];

        img[0..8].copy_from_slice(b"vhdxfile");

        // Header 1 (seq 1) and Header 2 (seq 2, preferred)
        for (off, seq) in [(VHDX_HEADER_1_OFF, 1u64), (VHDX_HEADER_2_OFF, 2u64)] {
            let hdr = &mut img[off..off + VHDX_HEADER_LEN];
            hdr[0..4].copy_from_slice(b"head");
            hdr[8..16].copy_from_slice(&seq.to_le_bytes());
            hdr[68..70].copy_from_slice(&1u16.to_le_bytes());
            let crc = vhdx_crc32c_zeroed_field(hdr);
            hdr[4..8].copy_from_slice(&crc.to_le_bytes());
        }

        // Region table 1
        {
            let tbl = &mut img[VHDX_REGION_1_OFF..VHDX_REGION_1_OFF + VHDX_REGION_LEN];
            tbl[0..4].copy_from_slice(b"regi");
            tbl[8..12].copy_from_slice(&2u32.to_le_bytes());
            // Entry 0: BAT
            tbl[16..32].copy_from_slice(&VHDX_BAT_GUID);
            tbl[32..40].copy_from_slice(&(bat_offset as u64).to_le_bytes());
            tbl[40..44].copy_from_slice(&(bat_len as u32).to_le_bytes());
            // Entry 1: Metadata
            tbl[48..64].copy_from_slice(&VHDX_META_GUID);
            tbl[64..72].copy_from_slice(&(meta_offset as u64).to_le_bytes());
            tbl[72..76].copy_from_slice(&(meta_len as u32).to_le_bytes());
            let crc = vhdx_crc32c_zeroed_field(tbl);
            tbl[4..8].copy_from_slice(&crc.to_le_bytes());
        }

        // Metadata region
        {
            let meta = &mut img[meta_offset..meta_offset + meta_len];
            meta[0..8].copy_from_slice(b"metadata");
            meta[10..12].copy_from_slice(&3u16.to_le_bytes());
            let data_base = 0x10000usize;
            // Item 0: File Parameters (8 bytes)
            meta[32..48].copy_from_slice(&VHDX_ITEM_FILE_PARAMS);
            meta[48..52].copy_from_slice(&(data_base as u32).to_le_bytes());
            meta[52..56].copy_from_slice(&8u32.to_le_bytes());
            meta[data_base..data_base + 4].copy_from_slice(&block_size.to_le_bytes());
            meta[data_base + 4..data_base + 8].copy_from_slice(&file_param_flags.to_le_bytes());
            // Item 1: Virtual Disk Size (8 bytes)
            meta[64..80].copy_from_slice(&VHDX_ITEM_VIRTUAL_SIZE);
            meta[80..84].copy_from_slice(&((data_base + 16) as u32).to_le_bytes());
            meta[84..88].copy_from_slice(&8u32.to_le_bytes());
            meta[data_base + 16..data_base + 24].copy_from_slice(&virtual_size.to_le_bytes());
            // Item 2: Logical Sector Size (4 bytes)
            meta[96..112].copy_from_slice(&VHDX_ITEM_LOGICAL_SECTOR);
            meta[112..116].copy_from_slice(&((data_base + 32) as u32).to_le_bytes());
            meta[116..120].copy_from_slice(&4u32.to_le_bytes());
            meta[data_base + 32..data_base + 36].copy_from_slice(&logical_sector.to_le_bytes());
        }

        // BAT: block 0 = unmapped/zero (state 2), block 1 = fully present at payload_offset (state 6)
        let bat_entry_0 = 2u64;
        let bat_entry_1 = (((payload_offset as u64) >> 20) << 20) | 6u64;
        img[bat_offset..bat_offset + 8].copy_from_slice(&bat_entry_0.to_le_bytes());
        img[bat_offset + 8..bat_offset + 16].copy_from_slice(&bat_entry_1.to_le_bytes());

        // Payload block 1 pattern
        img[payload_offset..payload_offset + block_size as usize].fill(0x5A);
        img
    }

    #[test]
    fn vhdx_decodes_sparse_and_present_blocks_and_streams_safely() {
        use std::sync::Arc;
        use std::sync::atomic::AtomicBool;
        use zipr_core::{BombLimits, ConflictPolicy};

        let vs = 2 * 1024 * 1024u64; // 2 MiB: block 0 zero, block 1 = 0x5A
        let img = build_synthetic_vhdx(vs, 0);
        let c =
            DiskImageContainer::open(FormatId::Vhdx, ArchiveSource::from_bytes("test.vhdx", img))
                .unwrap();

        let tmp = tempfile::tempdir().unwrap();
        let mut opts = ExtractOptions::new(tmp.path().join("ok"));
        opts.conflict = ConflictPolicy::Overwrite;
        let sum = c.extract_to(&opts, None).unwrap();
        assert_eq!(sum.bytes_written, vs);
        let out = fs::read(opts.dest_dir.join("disk0.img")).unwrap();
        assert_eq!(out.len() as u64, vs);
        assert!(out[..1024 * 1024].iter().all(|&b| b == 0));
        assert!(out[1024 * 1024..].iter().all(|&b| b == 0x5A));

        let mut b_opts = ExtractOptions::new(tmp.path().join("bomb"));
        b_opts.bomb_limits = BombLimits {
            max_total_bytes: Some(512 * 1024),
            ..Default::default()
        };
        assert!(c.extract_to(&b_opts, None).is_err());
        assert!(!b_opts.dest_dir.join("disk0.img").exists());

        let mut c_opts = ExtractOptions::new(tmp.path().join("cancel"));
        c_opts.cancel_flag = Arc::new(AtomicBool::new(true));
        assert!(matches!(
            c.extract_to(&c_opts, None),
            Err(ZiprError::Cancelled)
        ));
    }

    #[test]
    fn vhdx_rejects_huge_virtual_size_without_oom() {
        let img = build_synthetic_vhdx(1024 * 1024 * 1024 * 1024u64, 0); // 1 TiB
        let err =
            DiskImageContainer::open(FormatId::Vhdx, ArchiveSource::from_bytes("huge.vhdx", img))
                .err()
                .expect("1 TiB VHDX must fail safety limit without OOM");
        assert!(err.to_string().contains("safety limit"), "{err}");
    }

    #[test]
    fn vhdx_rejects_differencing_parent() {
        let img = build_synthetic_vhdx(2 * 1024 * 1024u64, 0x02); // HasParent=1
        let err =
            DiskImageContainer::open(FormatId::Vhdx, ArchiveSource::from_bytes("diff.vhdx", img))
                .err()
                .expect("differencing VHDX must be rejected");
        assert!(matches!(err, ZiprError::UnsupportedFormat(_)));
    }

    #[test]
    fn vmdk_monolithic_sparse_streams_and_writes_entry_to() {
        use std::sync::Arc;
        use std::sync::atomic::AtomicBool;
        use zipr_core::{BombLimits, ConflictPolicy};

        // 2 grains of 4 KiB (8 sectors each): grain 0 sparse (0), grain 1 = 0x5A
        let mut img = vec![0u8; 512 * 11];
        img[0..4].copy_from_slice(b"KDMV");
        img[4..8].copy_from_slice(&1u32.to_le_bytes()); // version
        img[12..20].copy_from_slice(&16u64.to_le_bytes()); // capacity = 16 sectors = 8 KiB
        img[20..28].copy_from_slice(&8u64.to_le_bytes()); // grain_size = 8 sectors = 4 KiB
        img[44..48].copy_from_slice(&512u32.to_le_bytes()); // num_gtes_per_gt
        img[56..64].copy_from_slice(&1u64.to_le_bytes()); // gd_offset = sector 1
        img[512..516].copy_from_slice(&2u32.to_le_bytes()); // GD[0] -> GT at sector 2
        img[1024..1028].copy_from_slice(&0u32.to_le_bytes()); // GT[0] = sparse
        img[1028..1032].copy_from_slice(&3u32.to_le_bytes()); // GT[1] -> sector 3
        img[1536..1536 + 4096].fill(0x5A);

        let c =
            DiskImageContainer::open(FormatId::Vmdk, ArchiveSource::from_bytes("disk.vmdk", img))
                .unwrap();

        // write_entry_to streaming path
        let mut streamed = Vec::new();
        let written = c
            .write_entry_to(0, None, &BombLimits::default(), None, &mut streamed)
            .unwrap();
        assert_eq!(written, 8192);
        assert!(streamed[..4096].iter().all(|&b| b == 0));
        assert!(streamed[4096..].iter().all(|&b| b == 0x5A));

        // extract_to path
        let tmp = tempfile::tempdir().unwrap();
        let mut opts = ExtractOptions::new(tmp.path().join("ok"));
        opts.conflict = ConflictPolicy::Overwrite;
        let sum = c.extract_to(&opts, None).unwrap();
        assert_eq!(sum.bytes_written, 8192);
        assert_eq!(fs::read(opts.dest_dir.join("disk0.img")).unwrap(), streamed);

        // BombGuard cleans up newly created partial file
        let mut b_opts = ExtractOptions::new(tmp.path().join("bomb"));
        b_opts.bomb_limits = BombLimits {
            max_total_bytes: Some(2048),
            ..Default::default()
        };
        assert!(c.extract_to(&b_opts, None).is_err());
        assert!(!b_opts.dest_dir.join("disk0.img").exists());

        // cancel_flag honoured
        let mut c_opts = ExtractOptions::new(tmp.path().join("cancel"));
        c_opts.cancel_flag = Arc::new(AtomicBool::new(true));
        assert!(matches!(
            c.extract_to(&c_opts, None),
            Err(ZiprError::Cancelled)
        ));
    }

    #[test]
    fn vmdk_stream_optimized_footer_and_zlib_marker_roundtrip() {
        use flate2::Compression;
        use flate2::write::ZlibEncoder;
        use zipr_core::BombLimits;

        // 2 grains of 4 KiB (8 sectors each): grain 0 zlib-compressed (0x3C), grain 1 sparse.
        let grain0_plain: Vec<u8> = (0..4096).map(|i| (i * 13 + 7) as u8).collect();
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&grain0_plain).unwrap();
        let grain0_zlib = enc.finish().unwrap();

        let mut img = Vec::new();
        // Sector 0: primary header with gd_offset = u64::MAX (signals footer at len - 1024).
        let mut hdr = [0u8; 512];
        hdr[0..4].copy_from_slice(b"KDMV");
        hdr[4..8].copy_from_slice(&3u32.to_le_bytes()); // version 3
        hdr[8..12].copy_from_slice(&((1u32 << 16) | (1u32 << 17)).to_le_bytes()); // compressed + markers
        hdr[12..20].copy_from_slice(&16u64.to_le_bytes()); // capacity = 16 sectors = 8 KiB
        hdr[20..28].copy_from_slice(&8u64.to_le_bytes()); // grain_size = 8 sectors = 4 KiB
        hdr[44..48].copy_from_slice(&512u32.to_le_bytes()); // num_gtes_per_gt
        hdr[56..64].copy_from_slice(&u64::MAX.to_le_bytes()); // gd_offset in footer
        hdr[77..79].copy_from_slice(&1u16.to_le_bytes()); // compressAlgorithm = deflate/zlib
        img.extend_from_slice(&hdr);

        // Sector 1: grain 0 marker (lba=0, size=grain0_zlib.len()) + zlib payload, padded to sector.
        let grain0_sector = 1u32;
        img.extend_from_slice(&0u64.to_le_bytes()); // marker lba
        img.extend_from_slice(&(grain0_zlib.len() as u32).to_le_bytes()); // marker size
        img.extend_from_slice(&grain0_zlib);
        let pad = (512 - (img.len() % 512)) % 512;
        img.resize(img.len() + pad, 0);

        // Grain table sector
        let gt_sector = (img.len() / 512) as u32;
        let mut gt = [0u8; 2048];
        gt[0..4].copy_from_slice(&grain0_sector.to_le_bytes());
        img.extend_from_slice(&gt);

        // Grain directory sector
        let gd_sector = (img.len() / 512) as u64;
        let mut gd = [0u8; 512];
        gd[0..4].copy_from_slice(&gt_sector.to_le_bytes());
        img.extend_from_slice(&gd);

        // Footer header at len - 1024, followed by 512-byte EOS sector.
        let mut footer = hdr;
        footer[56..64].copy_from_slice(&gd_sector.to_le_bytes());
        img.extend_from_slice(&footer);
        img.extend_from_slice(&[0u8; 512]); // EOS marker

        let c =
            DiskImageContainer::open(FormatId::Vmdk, ArchiveSource::from_bytes("so.vmdk", img))
                .unwrap();
        let mut out = Vec::new();
        let n = c
            .write_entry_to(0, None, &BombLimits::default(), None, &mut out)
            .unwrap();
        assert_eq!(n, 8192);
        assert_eq!(&out[..4096], &grain0_plain[..]);
        assert!(out[4096..].iter().all(|&b| b == 0));
        assert_eq!(c.verify_all(None).unwrap(), (1, 8192));
    }

    #[test]
    fn vmdk_rejects_huge_capacity_without_oom() {
        let mut img = vec![0u8; 512];
        img[0..4].copy_from_slice(b"KDMV");
        img[4..8].copy_from_slice(&1u32.to_le_bytes());
        img[12..20].copy_from_slice(&((64u64 * 1024 * 1024 * 1024 / 512) + 1).to_le_bytes());
        img[20..28].copy_from_slice(&8u64.to_le_bytes());
        img[44..48].copy_from_slice(&512u32.to_le_bytes());
        img[56..64].copy_from_slice(&1u64.to_le_bytes());
        let err =
            DiskImageContainer::open(FormatId::Vmdk, ArchiveSource::from_bytes("huge.vmdk", img))
                .err()
                .expect("oversized VMDK must be rejected");
        assert!(err.to_string().contains("safety limit"), "{err}");
    }

    fn build_ntfs_nonresident_image(real_size: u64, data_runs: &[u8]) -> Vec<u8> {
        let cluster_size = 512usize;
        let mut img = vec![0u8; cluster_size * 6];
        // Boot sector (cluster 0) contains non-zero data so sparse runs must never read it.
        img[3..11].copy_from_slice(b"NTFS    ");
        img[11..13].copy_from_slice(&512u16.to_le_bytes());
        img[13] = 1; // 1 sector/cluster = 512 bytes/cluster
        img[48..56].copy_from_slice(&1u64.to_le_bytes()); // MFT at LCN 1 (offset 512)
        img[64] = (-10i8) as u8; // MFT record size = 1024 bytes

        // Cluster 3 (offset 1536): 0xAA; Cluster 5 (offset 2560): 12 bytes of 0xBB + 500 bytes of 0xDD slack.
        img[1536..2048].fill(0xAA);
        img[2560..2572].fill(0xBB);
        img[2572..3072].fill(0xDD);

        let rec = &mut img[512..1536];
        rec[0..4].copy_from_slice(b"FILE");
        rec[4..6].copy_from_slice(&48u16.to_le_bytes()); // USA offset
        rec[6..8].copy_from_slice(&3u16.to_le_bytes()); // USN + 2 sector tails
        rec[20..22].copy_from_slice(&64u16.to_le_bytes()); // first attribute offset
        rec[22..24].copy_from_slice(&0x01u16.to_le_bytes()); // in-use file
        rec[48..50].copy_from_slice(&0x5678u16.to_le_bytes()); // USN
        rec[510..512].copy_from_slice(&0x5678u16.to_le_bytes());
        rec[1022..1024].copy_from_slice(&0x5678u16.to_le_bytes());

        // Attr 1: $FILE_NAME ("sparse.bin", Win32 namespace = 1) at offset 64, len 112.
        let a1 = 64usize;
        rec[a1..a1 + 4].copy_from_slice(&0x30u32.to_le_bytes());
        rec[a1 + 4..a1 + 8].copy_from_slice(&112u32.to_le_bytes());
        rec[a1 + 8] = 0;
        rec[a1 + 20..a1 + 22].copy_from_slice(&24u16.to_le_bytes());
        let fn1 = a1 + 24;
        rec[fn1 + 64] = 10;
        rec[fn1 + 65] = 1;
        for (i, ch) in "sparse.bin".encode_utf16().enumerate() {
            rec[fn1 + 66 + i * 2..fn1 + 68 + i * 2].copy_from_slice(&ch.to_le_bytes());
        }

        // Attr 2: Non-resident $DATA at offset 176, runlist starts at +64.
        let a2 = 176usize;
        let alen = (64 + data_runs.len()).div_ceil(8) * 8;
        rec[a2..a2 + 4].copy_from_slice(&0x80u32.to_le_bytes());
        rec[a2 + 4..a2 + 8].copy_from_slice(&(alen as u32).to_le_bytes());
        rec[a2 + 8] = 1; // non-resident
        rec[a2 + 32..a2 + 34].copy_from_slice(&64u16.to_le_bytes());
        rec[a2 + 48..a2 + 56].copy_from_slice(&real_size.to_le_bytes());
        rec[a2 + 64..a2 + 64 + data_runs.len()].copy_from_slice(data_runs);

        // Attribute terminator.
        let end_off = a2 + alen;
        rec[end_off..end_off + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        img
    }

    #[test]
    fn ntfs_sparse_runs_emit_zeros_and_clip_cluster_slack() {
        // [Sparse(1), Data(delta=+3 -> LCN 3, 1), Sparse(1), Data(delta=+2 -> LCN 5, 1)]
        let runs = [0x01u8, 0x01, 0x11, 0x01, 0x03, 0x01, 0x01, 0x11, 0x01, 0x02, 0x00];
        let real_size = 512 * 3 + 12u64; // 1548 bytes (clips 500 bytes of 0xDD slack in LCN 5)
        let img = build_ntfs_nonresident_image(real_size, &runs);

        let c = DiskImageContainer::open(
            FormatId::Ntfs,
            ArchiveSource::from_bytes("sparse.ntfs", img),
        )
        .unwrap();
        assert_eq!(c.entries().len(), 1);
        assert_eq!(c.entries()[0].size, real_size);
        assert_eq!(c.entries()[0].packed_size, 512 + 12);

        let data = c.read_entry_bytes(0, None, None).unwrap();
        assert_eq!(data.len(), real_size as usize);
        assert!(data[0..512].iter().all(|&b| b == 0));
        assert!(data[512..1024].iter().all(|&b| b == 0xAA));
        assert!(data[1024..1536].iter().all(|&b| b == 0));
        assert!(data[1536..1548].iter().all(|&b| b == 0xBB));

        let preview = c.read_entry_bytes(0, None, Some(600)).unwrap();
        assert_eq!(preview, &data[..600]);

        let mut streamed = Vec::new();
        let written = c
            .write_entry_to(0, None, &BombLimits::default(), None, &mut streamed)
            .unwrap();
        assert_eq!(written, real_size);
        assert_eq!(streamed, data);

        let tmp = tempfile::tempdir().unwrap();
        let mut opts = ExtractOptions::new(tmp.path());
        opts.conflict = zipr_core::ConflictPolicy::Overwrite;
        let sum = c.extract_to(&opts, None).unwrap();
        assert_eq!(sum.bytes_written, real_size);
        assert_eq!(fs::read(tmp.path().join("sparse.bin")).unwrap(), data);
        assert_eq!(c.verify_all(None).unwrap(), (1, real_size));
    }

    #[test]
    fn ntfs_rejects_malformed_runs_short_extents_and_sparse_bombs() {
        assert_eq!(decode_ntfs_data_runs(&[0x00], 512).unwrap(), vec![]);
        assert!(decode_ntfs_data_runs(&[0x11, 0x01, 0xFF, 0x00], 512).is_err()); // negative LCN
        assert!(decode_ntfs_data_runs(&[0x11, 0x01], 512).is_err()); // truncated
        assert!(decode_ntfs_data_runs(&[0x10, 0x01, 0x00], 512).is_err()); // zero len_bytes
        assert!(decode_ntfs_data_runs(&[0x11, 0x00, 0x01, 0x00], 512).is_err()); // zero run_len
        assert!(decode_ntfs_data_runs(&[0x11, 0x01, 0x01], 512).is_err()); // missing terminator

        // Short extent list (declared 1024 bytes, only 512 bytes sparse run).
        let short_img = build_ntfs_nonresident_image(1024, &[0x01, 0x01, 0x00]);
        let short_c = DiskImageContainer::open(
            FormatId::Ntfs,
            ArchiveSource::from_bytes("short.ntfs", short_img),
        )
        .unwrap();
        assert!(short_c.read_entry_bytes(0, None, None).is_err());
        assert!(
            short_c
                .write_entry_to(0, None, &BombLimits::default(), None, &mut Vec::new())
                .is_err()
        );
        assert!(short_c.verify_all(None).is_err());

        // Sparse bomb: 40 MiB sparse run (81_920 clusters of 512 bytes = 0x0001_4000).
        let bomb_runs = [0x03u8, 0x00, 0x40, 0x01, 0x00];
        let bomb_img = build_ntfs_nonresident_image(40 * 1024 * 1024, &bomb_runs);
        let bomb_c = DiskImageContainer::open(
            FormatId::Ntfs,
            ArchiveSource::from_bytes("bomb.ntfs", bomb_img),
        )
        .unwrap();
        assert_eq!(bomb_c.entries()[0].packed_size, 0);
        let err = bomb_c.verify_all(None).unwrap_err();
        assert!(
            err.to_string().contains("decompression bomb"),
            "expected bomb error, got: {err}"
        );
        assert_eq!(bomb_c.read_entry_bytes(0, None, Some(64)).unwrap(), vec![0u8; 64]);
    }

    #[test]
    fn verify_all_streams_large_non_vmdk_and_caps_raw_and_extents() {
        // Android sparse: 2 MiB RAW + 256 MiB DONT_CARE = 258 MiB (> 256 MiB in-memory cap, ratio ~129x).
        let blk_sz = 4096u32;
        let raw_blocks = 512u32; // 2 MiB
        let zero_blocks = 65_536u32; // 256 MiB
        let raw_bytes = (raw_blocks as usize) * (blk_sz as usize);
        let total_bytes = ((raw_blocks + zero_blocks) as u64) * (blk_sz as u64);
        let mut s = Vec::with_capacity(52 + raw_bytes);
        s.extend_from_slice(b"\x3A\xFF\x26\xED");
        s.extend_from_slice(&1u16.to_le_bytes());
        s.extend_from_slice(&0u16.to_le_bytes());
        s.extend_from_slice(&28u16.to_le_bytes());
        s.extend_from_slice(&12u16.to_le_bytes());
        s.extend_from_slice(&blk_sz.to_le_bytes());
        s.extend_from_slice(&(raw_blocks + zero_blocks).to_le_bytes());
        s.extend_from_slice(&2u32.to_le_bytes());
        s.extend_from_slice(&0u32.to_le_bytes());
        // RAW chunk
        s.extend_from_slice(&0xCAC1u16.to_le_bytes());
        s.extend_from_slice(&0u16.to_le_bytes());
        s.extend_from_slice(&raw_blocks.to_le_bytes());
        s.extend_from_slice(&(12 + raw_bytes as u32).to_le_bytes());
        s.resize(s.len() + raw_bytes, 0x42);
        // DONT_CARE chunk
        s.extend_from_slice(&0xCAC3u16.to_le_bytes());
        s.extend_from_slice(&0u16.to_le_bytes());
        s.extend_from_slice(&zero_blocks.to_le_bytes());
        s.extend_from_slice(&12u32.to_le_bytes());

        let sparse =
            DiskImageContainer::open(FormatId::Sparse, ArchiveSource::from_bytes("big.simg", s))
                .unwrap();
        let mem_err = sparse.read_entry_bytes(0, None, None).unwrap_err();
        assert!(mem_err.to_string().contains("256 MiB"), "{mem_err}");
        assert_eq!(sparse.verify_all(None).unwrap(), (1, total_bytes));

        // Raw span enforces 256 MiB in-memory cap and clips to entry.size.
        let mut raw_entry = VfsEntry::from_raw_path(0, "big.img", false);
        let big = 257 * 1024 * 1024usize;
        raw_entry.size = big as u64;
        raw_entry.packed_size = big as u64;
        let raw_c = DiskImageContainer {
            format: FormatId::Mbr,
            source: ArchiveSource::from_bytes("big.mbr", vec![0xAB; 16]),
            entries: vec![raw_entry],
            spans: vec![DiskSpan::Raw {
                offset: 0,
                len: big,
            }],
        };
        assert!(
            raw_c
                .read_entry_bytes(0, None, None)
                .unwrap_err()
                .to_string()
                .contains("256 MiB")
        );
        assert_eq!(raw_c.read_entry_bytes(0, None, Some(8)).unwrap(), [0xAB; 8]);

        let mut clip_entry = VfsEntry::from_raw_path(0, "clip.img", false);
        clip_entry.size = 4;
        clip_entry.packed_size = 4;
        let clip_c = DiskImageContainer {
            format: FormatId::Mbr,
            source: ArchiveSource::from_bytes("clip.mbr", vec![0xCD; 16]),
            entries: vec![clip_entry],
            spans: vec![DiskSpan::Raw {
                offset: 0,
                len: 16,
            }],
        };
        assert_eq!(clip_c.read_entry_bytes(0, None, None).unwrap(), [0xCD; 4]);
        assert_eq!(clip_c.verify_all(None).unwrap(), (1, 4));

        // Extents span enforces 256 MiB in-memory cap.
        let mut ext_entry = VfsEntry::from_raw_path(0, "big_ext.bin", false);
        ext_entry.size = big as u64;
        ext_entry.packed_size = 0;
        let ext_c = DiskImageContainer {
            format: FormatId::Ntfs,
            source: ArchiveSource::from_bytes("big.ntfs", Vec::new()),
            entries: vec![ext_entry],
            spans: vec![DiskSpan::Extents(vec![ExtentRun::Sparse {
                len: big as u64,
            }])],
        };
        assert!(
            ext_c
                .read_entry_bytes(0, None, None)
                .unwrap_err()
                .to_string()
                .contains("256 MiB")
        );
    }

    fn ntfs_resident_data_attr(name: &str, data: &[u8]) -> Vec<u8> {
        let name_units: Vec<u16> = name.encode_utf16().collect();
        let name_bytes = name_units.len() * 2;
        let name_off = 24usize;
        let val_off = (name_off + name_bytes).div_ceil(8) * 8;
        let alen = (val_off + data.len()).div_ceil(8) * 8;
        let mut a = vec![0u8; alen];
        a[0..4].copy_from_slice(&0x80u32.to_le_bytes());
        a[4..8].copy_from_slice(&(alen as u32).to_le_bytes());
        a[8] = 0; // resident
        a[9] = name_units.len() as u8;
        a[10..12].copy_from_slice(&(name_off as u16).to_le_bytes());
        a[16..20].copy_from_slice(&(data.len() as u32).to_le_bytes());
        a[20..22].copy_from_slice(&(val_off as u16).to_le_bytes());
        for (i, ch) in name_units.iter().enumerate() {
            a[name_off + i * 2..name_off + i * 2 + 2].copy_from_slice(&ch.to_le_bytes());
        }
        a[val_off..val_off + data.len()].copy_from_slice(data);
        a
    }

    fn ntfs_nonresident_data_attr(name: &str, real_size: u64, data_runs: &[u8]) -> Vec<u8> {
        let name_units: Vec<u16> = name.encode_utf16().collect();
        let name_bytes = name_units.len() * 2;
        let name_off = 64usize;
        let run_off = (name_off + name_bytes).div_ceil(8) * 8;
        let alen = (run_off + data_runs.len()).div_ceil(8) * 8;
        let mut a = vec![0u8; alen];
        a[0..4].copy_from_slice(&0x80u32.to_le_bytes());
        a[4..8].copy_from_slice(&(alen as u32).to_le_bytes());
        a[8] = 1; // non-resident
        a[9] = name_units.len() as u8;
        a[10..12].copy_from_slice(&(name_off as u16).to_le_bytes());
        a[32..34].copy_from_slice(&(run_off as u16).to_le_bytes());
        a[48..56].copy_from_slice(&real_size.to_le_bytes());
        for (i, ch) in name_units.iter().enumerate() {
            a[name_off + i * 2..name_off + i * 2 + 2].copy_from_slice(&ch.to_le_bytes());
        }
        a[run_off..run_off + data_runs.len()].copy_from_slice(data_runs);
        a
    }

    fn build_ntfs_image_with_data_attrs(data_attrs: &[Vec<u8>]) -> Vec<u8> {
        let cluster_size = 512usize;
        let mut img = vec![0u8; cluster_size * 5];
        img[3..11].copy_from_slice(b"NTFS    ");
        img[11..13].copy_from_slice(&512u16.to_le_bytes());
        img[13] = 1;
        img[48..56].copy_from_slice(&1u64.to_le_bytes()); // MFT at LCN 1 (offset 512)
        img[64] = (-10i8) as u8; // MFT record size = 1024 bytes

        // Cluster 3 (offset 1536): 12 bytes of 0xAA + slack filled with 0xCC.
        img[1536..1548].fill(0xAA);
        img[1548..2048].fill(0xCC);

        let rec = &mut img[512..1536];
        rec[0..4].copy_from_slice(b"FILE");
        rec[4..6].copy_from_slice(&48u16.to_le_bytes());
        rec[6..8].copy_from_slice(&3u16.to_le_bytes());
        rec[20..22].copy_from_slice(&64u16.to_le_bytes());
        rec[22..24].copy_from_slice(&0x01u16.to_le_bytes());
        rec[48..50].copy_from_slice(&0x5678u16.to_le_bytes());
        rec[510..512].copy_from_slice(&0x5678u16.to_le_bytes());
        rec[1022..1024].copy_from_slice(&0x5678u16.to_le_bytes());

        // $FILE_NAME ("file.bin", Win32 namespace = 1) at offset 64, len 112.
        let a1 = 64usize;
        rec[a1..a1 + 4].copy_from_slice(&0x30u32.to_le_bytes());
        rec[a1 + 4..a1 + 8].copy_from_slice(&112u32.to_le_bytes());
        rec[a1 + 8] = 0;
        rec[a1 + 20..a1 + 22].copy_from_slice(&24u16.to_le_bytes());
        let fn1 = a1 + 24;
        rec[fn1 + 64] = 8;
        rec[fn1 + 65] = 1;
        for (i, ch) in "file.bin".encode_utf16().enumerate() {
            rec[fn1 + 66 + i * 2..fn1 + 68 + i * 2].copy_from_slice(&ch.to_le_bytes());
        }

        let mut pos = a1 + 112;
        for attr in data_attrs {
            assert!(
                pos + attr.len() + 4 <= 510,
                "synthetic NTFS attrs must not cross USA sector tail"
            );
            rec[pos..pos + attr.len()].copy_from_slice(attr);
            pos += attr.len();
        }
        rec[pos..pos + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        img
    }

    #[test]
    fn ntfs_ignores_named_ads_and_clears_opposite_data_variant() {
        let payload = b"0123456789";
        let runs = [0x11u8, 0x01, 0x03, 0x00]; // LCN 3, 1 cluster

        // Unnamed resident (10 bytes) + named non-resident ADS (1 MiB, invalid empty runlist).
        let img = build_ntfs_image_with_data_attrs(&[
            ntfs_resident_data_attr("", payload),
            ntfs_nonresident_data_attr("Zone", 1_048_576, &[]),
        ]);
        let c =
            DiskImageContainer::open(FormatId::Ntfs, ArchiveSource::from_bytes("ads1.ntfs", img))
                .unwrap();
        assert_eq!(c.entries()[0].size, 10);
        assert_eq!(c.entries()[0].packed_size, 10);
        assert_eq!(c.read_entry_bytes(0, None, None).unwrap(), payload);
        assert_eq!(c.verify_all(None).unwrap(), (1, 10));

        // Unnamed resident (10 bytes) + named resident ADS (32 bytes).
        let img = build_ntfs_image_with_data_attrs(&[
            ntfs_resident_data_attr("", payload),
            ntfs_resident_data_attr("alt", &[0xEE; 32]),
        ]);
        let c =
            DiskImageContainer::open(FormatId::Ntfs, ArchiveSource::from_bytes("ads2.ntfs", img))
                .unwrap();
        assert_eq!(c.entries()[0].size, 10);
        assert_eq!(c.entries()[0].packed_size, 10);
        assert_eq!(c.read_entry_bytes(0, None, None).unwrap(), payload);

        // Unnamed non-resident (12 bytes) + named resident ADS (24 bytes).
        let img = build_ntfs_image_with_data_attrs(&[
            ntfs_nonresident_data_attr("", 12, &runs),
            ntfs_resident_data_attr("ads", &[0xFF; 24]),
        ]);
        let c =
            DiskImageContainer::open(FormatId::Ntfs, ArchiveSource::from_bytes("ads3.ntfs", img))
                .unwrap();
        assert_eq!(c.entries()[0].size, 12);
        assert_eq!(c.entries()[0].packed_size, 12);
        assert_eq!(c.read_entry_bytes(0, None, None).unwrap(), vec![0xAA; 12]);
        assert_eq!(c.verify_all(None).unwrap(), (1, 12));

        // Unnamed resident followed by unnamed non-resident must clear resident_data.
        let img = build_ntfs_image_with_data_attrs(&[
            ntfs_resident_data_attr("", payload),
            ntfs_nonresident_data_attr("", 12, &runs),
        ]);
        let c =
            DiskImageContainer::open(FormatId::Ntfs, ArchiveSource::from_bytes("nr.ntfs", img))
                .unwrap();
        assert_eq!(c.entries()[0].size, 12);
        assert_eq!(c.entries()[0].packed_size, 12);
        assert_eq!(c.read_entry_bytes(0, None, None).unwrap(), vec![0xAA; 12]);
        assert_eq!(c.verify_all(None).unwrap(), (1, 12));

        // Unnamed non-resident followed by unnamed resident must clear non_resident_runs.
        let img = build_ntfs_image_with_data_attrs(&[
            ntfs_nonresident_data_attr("", 12, &runs),
            ntfs_resident_data_attr("", payload),
        ]);
        let c =
            DiskImageContainer::open(FormatId::Ntfs, ArchiveSource::from_bytes("res.ntfs", img))
                .unwrap();
        assert_eq!(c.entries()[0].size, 10);
        assert_eq!(c.entries()[0].packed_size, 10);
        assert_eq!(c.read_entry_bytes(0, None, None).unwrap(), payload);
        assert_eq!(c.verify_all(None).unwrap(), (1, 10));

        // Only named ADS (no unnamed $DATA) leaves entry empty.
        let img = build_ntfs_image_with_data_attrs(&[ntfs_resident_data_attr("only", &[0xDD; 16])]);
        let c =
            DiskImageContainer::open(FormatId::Ntfs, ArchiveSource::from_bytes("only.ntfs", img))
                .unwrap();
        assert_eq!(c.entries()[0].size, 0);
        assert_eq!(c.entries()[0].packed_size, 0);
        assert!(c.read_entry_bytes(0, None, None).unwrap().is_empty());
        assert_eq!(c.verify_all(None).unwrap(), (1, 0));
    }

    fn build_android_sparse_header(blk_sz: u32, total_blks: u32, total_chunks: u32) -> Vec<u8> {
        let mut s = Vec::new();
        s.extend_from_slice(b"\x3A\xFF\x26\xED");
        s.extend_from_slice(&1u16.to_le_bytes()); // major
        s.extend_from_slice(&0u16.to_le_bytes()); // minor
        s.extend_from_slice(&28u16.to_le_bytes()); // hdr_sz
        s.extend_from_slice(&12u16.to_le_bytes()); // chunk_hdr_sz
        s.extend_from_slice(&blk_sz.to_le_bytes());
        s.extend_from_slice(&total_blks.to_le_bytes());
        s.extend_from_slice(&total_chunks.to_le_bytes());
        s.extend_from_slice(&0u32.to_le_bytes()); // checksum
        s
    }

    fn push_sparse_chunk(s: &mut Vec<u8>, ctype: u16, chunk_sz: u32, payload: &[u8]) {
        s.extend_from_slice(&ctype.to_le_bytes());
        s.extend_from_slice(&0u16.to_le_bytes());
        s.extend_from_slice(&chunk_sz.to_le_bytes());
        s.extend_from_slice(&(12 + payload.len() as u32).to_le_bytes());
        s.extend_from_slice(payload);
    }

    #[test]
    fn android_sparse_rejects_truncated_chunks_and_inconsistent_counts() {
        // Missing second chunk header (EOF right after chunk 0).
        let mut trunc = build_android_sparse_header(16, 2, 2);
        push_sparse_chunk(&mut trunc, 0xCAC1, 1, &[0x11; 16]);
        let err = DiskImageContainer::open(
            FormatId::Sparse,
            ArchiveSource::from_bytes("trunc.simg", trunc),
        )
        .err()
        .expect("missing chunk header must fail");
        assert!(
            err.to_string()
                .contains("truncated Android sparse chunk header"),
            "{err}"
        );

        // Partial second chunk header (11 of 12 bytes).
        let mut partial_hdr = build_android_sparse_header(16, 2, 2);
        push_sparse_chunk(&mut partial_hdr, 0xCAC1, 1, &[0x11; 16]);
        partial_hdr.extend_from_slice(&[0u8; 11]);
        let err = DiskImageContainer::open(
            FormatId::Sparse,
            ArchiveSource::from_bytes("partial_hdr.simg", partial_hdr),
        )
        .err()
        .expect("partial chunk header must fail");
        assert!(
            err.to_string()
                .contains("truncated Android sparse chunk header"),
            "{err}"
        );

        // Output bytes shorter than header total_blks * blk_sz.
        let mut short_out = build_android_sparse_header(16, 2, 1);
        push_sparse_chunk(&mut short_out, 0xCAC1, 1, &[0x22; 16]);
        let err = DiskImageContainer::open(
            FormatId::Sparse,
            ArchiveSource::from_bytes("short_out.simg", short_out),
        )
        .err()
        .expect("short emitted byte count must fail");
        assert!(err.to_string().contains("does not match"), "{err}");

        // Output bytes longer than header total_blks * blk_sz.
        let mut long_out = build_android_sparse_header(16, 1, 1);
        push_sparse_chunk(&mut long_out, 0xCAC1, 2, &[0x33; 32]);
        let err = DiskImageContainer::open(
            FormatId::Sparse,
            ArchiveSource::from_bytes("long_out.simg", long_out),
        )
        .err()
        .expect("excess emitted byte count must fail");
        assert!(err.to_string().contains("does not match"), "{err}");

        // Inconsistent chunk payload lengths for RAW, FILL, DONT_CARE, and CRC32.
        let mut bad_raw = build_android_sparse_header(16, 1, 1);
        push_sparse_chunk(&mut bad_raw, 0xCAC1, 1, &[0x44; 20]);
        assert!(
            DiskImageContainer::open(
                FormatId::Sparse,
                ArchiveSource::from_bytes("bad_raw.simg", bad_raw)
            )
            .is_err()
        );

        let mut bad_fill = build_android_sparse_header(16, 1, 1);
        push_sparse_chunk(&mut bad_fill, 0xCAC2, 1, &[0x44; 8]);
        assert!(
            DiskImageContainer::open(
                FormatId::Sparse,
                ArchiveSource::from_bytes("bad_fill.simg", bad_fill)
            )
            .is_err()
        );

        let mut bad_skip = build_android_sparse_header(16, 1, 1);
        push_sparse_chunk(&mut bad_skip, 0xCAC3, 1, &[0x44; 4]);
        assert!(
            DiskImageContainer::open(
                FormatId::Sparse,
                ArchiveSource::from_bytes("bad_skip.simg", bad_skip)
            )
            .is_err()
        );

        let mut bad_crc_sz = build_android_sparse_header(16, 0, 1);
        push_sparse_chunk(&mut bad_crc_sz, 0xCAC4, 1, &[0u8; 4]);
        assert!(
            DiskImageContainer::open(
                FormatId::Sparse,
                ArchiveSource::from_bytes("bad_crc_sz.simg", bad_crc_sz)
            )
            .is_err()
        );

        let mut bad_crc_len = build_android_sparse_header(16, 0, 1);
        push_sparse_chunk(&mut bad_crc_len, 0xCAC4, 0, &[]);
        assert!(
            DiskImageContainer::open(
                FormatId::Sparse,
                ArchiveSource::from_bytes("bad_crc_len.simg", bad_crc_len)
            )
            .is_err()
        );

        // Short DiskSpan::AndroidSparse must fail instead of zero-filling or returning short data.
        let mut entry = VfsEntry::from_raw_path(0, "raw_partition.img", false);
        entry.size = 32;
        entry.packed_size = 28;
        let short_span = DiskImageContainer {
            format: FormatId::Sparse,
            source: ArchiveSource::from_bytes("short_span.simg", Vec::new()),
            entries: vec![entry],
            spans: vec![DiskSpan::AndroidSparse {
                runs: vec![SparseRun::Zero { len: 16 }],
                total_bytes: 32,
            }],
        };
        assert!(
            short_span
                .verify_all(None)
                .unwrap_err()
                .to_string()
                .contains("shorter than declared size")
        );
        assert!(
            short_span
                .read_entry_bytes(0, None, None)
                .unwrap_err()
                .to_string()
                .contains("shorter than declared size")
        );
    }
}
