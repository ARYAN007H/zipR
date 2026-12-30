//! Clean-room read-only unencrypted Apple APFS (`NXSB` / `APSB`) filesystem parser.
//!
//! Features:
//! - Fletcher-64 block checksum verification on superblocks and B-Tree nodes.
//! - Bounded Object Map (`omap_phys_t` -> `btree_node_phys_t`) resolver with cycle guard and
//!   depth cap (`<= 16`).
//! - Explicit rejection of encrypted APFS volumes (`ZiprError::PasswordRequired` / clear
//!   unsupported encrypted volume error).
//! - Volume FS-Tree traversal (`APFS_TYPE_INODE`, `APFS_TYPE_DIR_REC`, `APFS_TYPE_FILE_EXTENT`)
//!   with path reconstruction from root inode `2`, cycle guards, depth `<= 64`, max `250,000`
//!   entries, and symlink safety.
//! - Full `ArchiveContainer` parity: streaming `extract_to`, `write_entry_to`, bounded
//!   `read_entry_bytes` (256 MiB cap), and zero-disk `verify_all`.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{self, BufWriter, Write};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use zipr_core::{
    ArchiveContainer, ArchiveSource, BombGuard, BombLimits, CodecId, DropCacheBufWriter,
    ExtractOptions, ExtractSummary, FormatId, ProgressUpdate, Result, VfsEntry, ZiprError,
    open_target_for_policy_checked, prepare_extract_targets, sanitize_extract_path,
    set_file_mtime_safe, set_file_permissions_safe,
};

const NX_MAGIC: &[u8; 4] = b"NXSB";
const APSB_MAGIC: &[u8; 4] = b"APSB";
const ROOT_INODE_ID: u64 = 2;

const APFS_FS_UNENCRYPTED: u64 = 0x0000_0001;
const APFS_FS_CRYPTO_MASK: u64 = 0x0000_000E;

const BTNODE_ROOT: u16 = 0x0001;
const BTNODE_LEAF: u16 = 0x0002;
const BTNODE_FIXED_KV_SIZE: u16 = 0x0004;
const BTREE_HEADER_SIZE: usize = 56;
const BTREE_INFO_SIZE: usize = 40;

const APFS_TYPE_INODE: u8 = 3;
const APFS_TYPE_FILE_EXTENT: u8 = 8;
const APFS_TYPE_DIR_REC: u8 = 9;
const OBJ_ID_MASK: u64 = 0x0FFF_FFFF_FFFF_FFFF;
const EXTENT_LEN_MASK: u64 = 0x00FF_FFFF_FFFF_FFFF;

const MAX_BLOCK_SIZE: u32 = 65_536;
const MAX_VOLUMES: usize = 100;
const MAX_BTREE_DEPTH: usize = 16;
const MAX_PATH_DEPTH: usize = 64;
const MAX_ENTRIES: usize = 250_000;
const MAX_IN_MEMORY_BYTES: usize = 256 * 1024 * 1024;
const STREAM_CHUNK_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone)]
struct ApfsExtent {
    logical_addr: u64,
    len_bytes: u64,
    phys_block: u64,
}

#[derive(Debug, Clone)]
struct ApfsFileSpec {
    size: u64,
    packed_size: u64,
    extents: Vec<ApfsExtent>,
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

fn compute_apfs_packed_size(
    size: u64,
    extents: &[ApfsExtent],
    block_size: u64,
    block_count: u64,
) -> Result<u64> {
    let mut remaining = size;
    let mut logical_pos = 0u64;
    let mut phys_ranges = Vec::new();
    for ext in extents {
        if remaining == 0 {
            break;
        }
        if ext.len_bytes == 0 {
            continue;
        }
        if ext.logical_addr < logical_pos {
            return Err(ZiprError::CorruptHeader(format!(
                "APFS overlapping file extent at logical offset {} (current {})",
                ext.logical_addr, logical_pos
            )));
        }
        if ext.logical_addr > logical_pos {
            let gap = (ext.logical_addr - logical_pos).min(remaining);
            logical_pos = logical_pos.saturating_add(gap);
            remaining = remaining.saturating_sub(gap);
        }
        if remaining == 0 {
            break;
        }
        let take = ext.len_bytes.min(remaining);
        if ext.phys_block != 0
            && ext.phys_block < block_count
            && take > 0
            && let Some(start) = ext.phys_block.checked_mul(block_size)
        {
            phys_ranges.push((start, start.saturating_add(take)));
        }
        logical_pos = logical_pos.saturating_add(take);
        remaining = remaining.saturating_sub(take);
    }
    Ok(unique_range_bytes(phys_ranges))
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

fn validate_child_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('\0')
        || name.contains('/')
        || name.contains('\\')
    {
        return Err(ZiprError::PathTraversal(
            format!("invalid APFS entry name: {name:?}").into(),
        ));
    }
    Ok(())
}

fn validate_entry_path(rel_path: &str) -> Result<()> {
    sanitize_extract_path(Path::new("/__zipr_apfs_root__"), rel_path)?;
    Ok(())
}

#[derive(Debug, Clone)]
struct ApfsInode {
    mode: u16,
    size: u64,
    mtime: Option<i64>,
}

#[derive(Debug, Clone)]
struct ApfsDirRec {
    parent_id: u64,
    file_id: u64,
    name: String,
}

/// Streaming read-only container for unencrypted Apple APFS container images.
pub struct ApfsContainer {
    source: ArchiveSource,
    block_size: u64,
    block_count: u64,
    entries: Vec<VfsEntry>,
    specs: Vec<Option<Arc<ApfsFileSpec>>>,
}

impl ApfsContainer {
    pub fn open(source: ArchiveSource) -> Result<Self> {
        Self::open_with_max_entries(source, MAX_ENTRIES)
    }

    fn open_with_max_entries(source: ArchiveSource, max_entries: usize) -> Result<Self> {
        let bytes = source.as_bytes();
        let (block_size, block_count, entries, specs) =
            parse_apfs_with_max_entries(bytes, max_entries)?;
        Ok(Self {
            source,
            block_size,
            block_count,
            entries,
            specs,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn stream_spec(
        &self,
        spec: &ApfsFileSpec,
        entry_name: &str,
        out: &mut dyn Write,
        max_output: Option<u64>,
        mut archive_written: Option<&mut u64>,
        guard: &BombGuard,
        cancel: &AtomicBool,
    ) -> Result<u64> {
        let bytes = self.source.as_bytes();
        let archive_bytes = self
            .block_count
            .saturating_mul(self.block_size)
            .min(bytes.len() as u64);
        let packed = spec.packed_size;
        let mut remaining = max_output.map_or(spec.size, |lim| spec.size.min(lim));
        let mut logical_pos = 0u64;
        let mut written = 0u64;
        let zero_chunk = vec![
            0u8;
            STREAM_CHUNK_BYTES.min(usize::try_from(remaining).unwrap_or(STREAM_CHUNK_BYTES).max(4096))
        ];

        for ext in &spec.extents {
            if remaining == 0 {
                break;
            }
            if ext.len_bytes == 0 {
                continue;
            }
            if ext.logical_addr < logical_pos {
                return Err(ZiprError::CorruptHeader(format!(
                    "APFS overlapping file extent at logical offset {} (current {})",
                    ext.logical_addr, logical_pos
                )));
            }
            if cancel.load(Ordering::Relaxed) {
                return Err(ZiprError::Cancelled);
            }
            // Sparse gap before this extent -> emit zeros.
            if ext.logical_addr > logical_pos {
                let mut gap = (ext.logical_addr - logical_pos).min(remaining);
                while gap > 0 {
                    if cancel.load(Ordering::Relaxed) {
                        return Err(ZiprError::Cancelled);
                    }
                    let take = gap.min(zero_chunk.len() as u64) as usize;
                    let n = take as u64;
                    check_and_record_output(
                        guard,
                        entry_name,
                        packed,
                        archive_bytes,
                        n,
                        &mut written,
                        &mut archive_written,
                    )?;
                    out.write_all(&zero_chunk[..take])?;
                    gap -= n;
                    logical_pos = logical_pos.saturating_add(n);
                    remaining = remaining.saturating_sub(n);
                }
            }
            if remaining == 0 {
                break;
            }
            let take_u64 = ext.len_bytes.min(remaining);
            if ext.phys_block == 0 {
                let mut sparse = take_u64;
                while sparse > 0 {
                    if cancel.load(Ordering::Relaxed) {
                        return Err(ZiprError::Cancelled);
                    }
                    let take = sparse.min(zero_chunk.len() as u64) as usize;
                    let n = take as u64;
                    check_and_record_output(
                        guard,
                        entry_name,
                        packed,
                        archive_bytes,
                        n,
                        &mut written,
                        &mut archive_written,
                    )?;
                    out.write_all(&zero_chunk[..take])?;
                    sparse -= n;
                }
            } else {
                if ext.phys_block >= self.block_count {
                    return Err(ZiprError::CorruptHeader(format!(
                        "APFS extent block {} out of bounds ({})",
                        ext.phys_block, self.block_count
                    )));
                }
                let start_u64 = ext
                    .phys_block
                    .checked_mul(self.block_size)
                    .ok_or_else(|| ZiprError::CorruptHeader("APFS extent offset overflow".into()))?;
                let start = usize::try_from(start_u64)
                    .map_err(|_| ZiprError::CorruptHeader("APFS extent offset out of range".into()))?;
                let end = start
                    .checked_add(
                        usize::try_from(take_u64)
                            .map_err(|_| ZiprError::CorruptHeader("APFS extent len out of range".into()))?,
                    )
                    .ok_or_else(|| ZiprError::CorruptHeader("APFS extent end overflow".into()))?;
                let slice = bytes
                    .get(start..end)
                    .ok_or_else(|| ZiprError::CorruptHeader("APFS extent data truncated".into()))?;
                for chunk in slice.chunks(STREAM_CHUNK_BYTES) {
                    if cancel.load(Ordering::Relaxed) {
                        return Err(ZiprError::Cancelled);
                    }
                    let n = chunk.len() as u64;
                    check_and_record_output(
                        guard,
                        entry_name,
                        packed,
                        archive_bytes,
                        n,
                        &mut written,
                        &mut archive_written,
                    )?;
                    out.write_all(chunk)?;
                }
            }
            logical_pos = logical_pos.saturating_add(take_u64);
            remaining = remaining.saturating_sub(take_u64);
        }

        // Trailing sparse bytes.
        while remaining > 0 {
            if cancel.load(Ordering::Relaxed) {
                return Err(ZiprError::Cancelled);
            }
            let take = remaining.min(zero_chunk.len() as u64) as usize;
            let n = take as u64;
            check_and_record_output(
                guard,
                entry_name,
                packed,
                archive_bytes,
                n,
                &mut written,
                &mut archive_written,
            )?;
            out.write_all(&zero_chunk[..take])?;
            remaining -= n;
        }
        Ok(written)
    }
}

impl ArchiveContainer for ApfsContainer {
    fn format(&self) -> FormatId {
        FormatId::Apfs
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
        let Some(spec) = self.specs.get(idx).and_then(|o| o.as_deref()) else {
            return Ok(Vec::new());
        };
        let cap_u64 = max_bytes.map_or(spec.size, |m| spec.size.min(m as u64));
        if cap_u64 > MAX_IN_MEMORY_BYTES as u64 {
            return Err(ZiprError::Codec {
                codec: "APFS".into(),
                message: format!(
                    "APFS entry ({cap_u64} bytes) exceeds {} MiB in-memory limit; use extract_to",
                    MAX_IN_MEMORY_BYTES / (1024 * 1024)
                ),
            });
        }
        if cap_u64 == 0 {
            return Ok(Vec::new());
        }
        let mut buf = Vec::with_capacity((cap_u64 as usize).min(1024 * 1024));
        let guard = BombGuard::new(BombLimits::default());
        let cancel = AtomicBool::new(false);
        self.stream_spec(
            spec,
            &entry.path,
            &mut buf,
            Some(cap_u64),
            None,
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
        let Some(spec) = self.specs.get(idx).and_then(|o| o.as_deref()) else {
            return Ok(0);
        };
        let default_cancel = AtomicBool::new(false);
        let cancel = cancel_flag.unwrap_or(&default_cancel);
        if cancel.load(Ordering::Relaxed) {
            return Err(ZiprError::Cancelled);
        }
        let guard = BombGuard::new(*limits);
        guard.record_file()?;
        self.stream_spec(spec, &entry.path, out, None, None, &guard, cancel)
    }

    fn verify_all(&self, _password: Option<&str>) -> Result<(u64, u64)> {
        let guard = BombGuard::new(BombLimits::default());
        let cancel = AtomicBool::new(false);
        let mut files = 0u64;
        let mut total = 0u64;
        let mut archive_written = 0u64;
        for (idx, entry) in self.entries.iter().enumerate() {
            if entry.is_dir || entry.is_symlink {
                continue;
            }
            if let Some(spec) = self.specs.get(idx).and_then(|o| o.as_deref()) {
                guard.record_file()?;
                let n = self.stream_spec(
                    spec,
                    &entry.path,
                    &mut io::sink(),
                    None,
                    Some(&mut archive_written),
                    &guard,
                    &cancel,
                )?;
                files += 1;
                total = total.checked_add(n).ok_or_else(|| ZiprError::Codec {
                    codec: "APFS".into(),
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
        let mut archive_written = 0u64;
        let bomb_guard = BombGuard::new(options.bomb_limits);

        for (entry, target_ref) in &file_targets {
            if options.cancel_flag.load(Ordering::Relaxed) {
                return Err(ZiprError::Cancelled);
            }
            if entry.is_symlink {
                skipped += 1;
                continue;
            }
            let idx = usize::try_from(entry.id)
                .map_err(|_| ZiprError::EntryNotFound(entry.id.to_string()))?;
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
                DropCacheBufWriter::new(BufWriter::with_capacity(STREAM_CHUNK_BYTES, opened.file));

            let res = (|| -> Result<u64> {
                bomb_guard.record_file()?;
                if let Some(spec) = self.specs.get(idx).and_then(|o| o.as_deref()) {
                    self.stream_spec(
                        spec,
                        &entry.path,
                        &mut writer,
                        None,
                        Some(&mut archive_written),
                        &bomb_guard,
                        &options.cancel_flag,
                    )
                } else {
                    Ok(0)
                }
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

#[inline]
fn read_u16_le(b: &[u8], off: usize) -> Result<u16> {
    let s = b
        .get(off..off.checked_add(2).ok_or_else(|| ZiprError::CorruptHeader("APFS offset overflow".into()))?)
        .ok_or_else(|| ZiprError::CorruptHeader("truncated APFS u16".into()))?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

#[inline]
fn read_u32_le(b: &[u8], off: usize) -> Result<u32> {
    let s = b
        .get(off..off.checked_add(4).ok_or_else(|| ZiprError::CorruptHeader("APFS offset overflow".into()))?)
        .ok_or_else(|| ZiprError::CorruptHeader("truncated APFS u32".into()))?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
fn read_u64_le(b: &[u8], off: usize) -> Result<u64> {
    let s = b
        .get(off..off.checked_add(8).ok_or_else(|| ZiprError::CorruptHeader("APFS offset overflow".into()))?)
        .ok_or_else(|| ZiprError::CorruptHeader("truncated APFS u64".into()))?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

/// Compute the APFS Fletcher-64 block checksum over `block[8..]`.
pub fn apfs_fletcher64(block: &[u8]) -> u64 {
    let mut sum1: u64 = 0;
    let mut sum2: u64 = 0;
    for chunk in block[8..].chunks_exact(4) {
        let word = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) as u64;
        sum1 = (sum1 + word) % 0xFFFF_FFFF;
        sum2 = (sum2 + sum1) % 0xFFFF_FFFF;
    }
    let chk1 = 0xFFFF_FFFF - ((sum1 + sum2) % 0xFFFF_FFFF);
    let chk2 = 0xFFFF_FFFF - ((sum1 + chk1) % 0xFFFF_FFFF);
    (chk2 << 32) | chk1
}

fn verify_block_checksum(block: &[u8], label: &str) -> Result<()> {
    let stored = read_u64_le(block, 0)?;
    let calc = apfs_fletcher64(block);
    if stored != calc {
        return Err(ZiprError::ChecksumMismatch {
            entry: label.to_string(),
            expected: format!("{stored:016x}"),
            actual: format!("{calc:016x}"),
        });
    }
    Ok(())
}

fn get_block<'a>(bytes: &'a [u8], paddr: u64, block_size: u64, block_count: u64) -> Result<&'a [u8]> {
    if paddr >= block_count {
        return Err(ZiprError::CorruptHeader(format!(
            "APFS block {paddr} out of bounds ({block_count})"
        )));
    }
    let start_u64 = paddr
        .checked_mul(block_size)
        .ok_or_else(|| ZiprError::CorruptHeader("APFS block offset overflow".into()))?;
    let start = usize::try_from(start_u64)
        .map_err(|_| ZiprError::CorruptHeader("APFS block offset out of range".into()))?;
    let end = start
        .checked_add(block_size as usize)
        .ok_or_else(|| ZiprError::CorruptHeader("APFS block end overflow".into()))?;
    bytes
        .get(start..end)
        .ok_or_else(|| ZiprError::CorruptHeader("APFS block truncated".into()))
}

fn kv_entries(node: &[u8], block_size: usize) -> Result<Vec<(&[u8], &[u8])>> {
    let flags = read_u16_le(node, 32)?;
    let nkeys = read_u32_le(node, 36)? as usize;
    let toc_off = read_u16_le(node, 40)? as usize;
    let toc_len = read_u16_le(node, 42)? as usize;
    let toc_start = BTREE_HEADER_SIZE
        .checked_add(toc_off)
        .ok_or_else(|| ZiprError::CorruptHeader("APFS B-Tree TOC overflow".into()))?;
    let key_base = toc_start
        .checked_add(toc_len)
        .ok_or_else(|| ZiprError::CorruptHeader("APFS B-Tree key base overflow".into()))?;
    let val_base = if (flags & BTNODE_ROOT) != 0 {
        block_size.saturating_sub(BTREE_INFO_SIZE)
    } else {
        block_size
    };
    if key_base > val_base || val_base > node.len() {
        return Err(ZiprError::CorruptHeader("APFS B-Tree layout invalid".into()));
    }
    let is_fixed = (flags & BTNODE_FIXED_KV_SIZE) != 0;
    let entry_sz = if is_fixed { 4usize } else { 8usize };
    if nkeys
        .checked_mul(entry_sz)
        .and_then(|l| toc_start.checked_add(l))
        .is_none_or(|end| end > key_base)
    {
        return Err(ZiprError::CorruptHeader("APFS B-Tree TOC truncated".into()));
    }

    let mut out = Vec::with_capacity(nkeys.min(1024));
    for i in 0..nkeys {
        let eo = toc_start + i * entry_sz;
        if is_fixed {
            let k_off = read_u16_le(node, eo)? as usize;
            let v_off = read_u16_le(node, eo + 2)? as usize;
            let k_start = key_base.saturating_add(k_off);
            let k_end = k_start.saturating_add(16); // omap fixed key size
            let v_len = if (flags & BTNODE_LEAF) != 0 { 16 } else { 8 };
            let v_start = val_base.saturating_sub(v_off);
            let v_end = v_start.saturating_add(v_len);
            if k_end <= val_base && v_end <= val_base && v_start <= v_end && k_start <= k_end {
                out.push((&node[k_start..k_end], &node[v_start..v_end]));
            }
        } else {
            let k_off = read_u16_le(node, eo)? as usize;
            let k_len = read_u16_le(node, eo + 2)? as usize;
            let v_off = read_u16_le(node, eo + 4)? as usize;
            let v_len = read_u16_le(node, eo + 6)? as usize;
            let k_start = key_base.saturating_add(k_off);
            let k_end = k_start.saturating_add(k_len);
            let v_start = val_base.saturating_sub(v_off);
            let v_end = v_start.saturating_add(v_len);
            if k_end <= val_base && v_end <= val_base && v_start <= v_end && k_start <= k_end {
                out.push((&node[k_start..k_end], &node[v_start..v_end]));
            }
        }
    }
    Ok(out)
}

/// Resolve virtual `(oid, xid)` -> physical block address via an APFS object map (`omap_phys_t`).
fn omap_lookup(
    bytes: &[u8],
    omap_paddr: u64,
    block_size: u64,
    block_count: u64,
    target_oid: u64,
    max_xid: u64,
) -> Result<u64> {
    let omap_blk = get_block(bytes, omap_paddr, block_size, block_count)?;
    verify_block_checksum(omap_blk, "apfs-omap")?;
    let tree_oid = read_u64_le(omap_blk, 48)?;

    let mut cur_paddr = tree_oid;
    let mut visited = HashSet::new();
    for _depth in 0..MAX_BTREE_DEPTH {
        if !visited.insert(cur_paddr) {
            return Err(ZiprError::CorruptHeader("APFS omap B-Tree cycle detected".into()));
        }
        let node = get_block(bytes, cur_paddr, block_size, block_count)?;
        verify_block_checksum(node, "apfs-omap-node")?;
        let flags = read_u16_le(node, 32)?;
        let entries = kv_entries(node, block_size as usize)?;
        if (flags & BTNODE_LEAF) != 0 {
            let mut best: Option<(u64, u64)> = None;
            for (k, v) in entries {
                if k.len() < 16 || v.len() < 16 {
                    continue;
                }
                let ok_oid = read_u64_le(k, 0)?;
                let ok_xid = read_u64_le(k, 8)?;
                if ok_oid == target_oid && ok_xid <= max_xid {
                    let ov_paddr = read_u64_le(v, 8)?;
                    if best.is_none_or(|(bx, _)| ok_xid >= bx) {
                        best = Some((ok_xid, ov_paddr));
                    }
                }
            }
            return best
                .map(|(_, p)| p)
                .ok_or_else(|| ZiprError::CorruptHeader(format!("APFS oid {target_oid} not found in omap")));
        }

        // Index node: follow the greatest key <= (target_oid, max_xid).
        let mut chosen = None;
        for (k, v) in entries {
            if k.len() < 16 || v.len() < 8 {
                continue;
            }
            let ok_oid = read_u64_le(k, 0)?;
            let ok_xid = read_u64_le(k, 8)?;
            if (ok_oid, ok_xid) <= (target_oid, max_xid) {
                chosen = Some(read_u64_le(v, 0)?);
            }
        }
        cur_paddr = chosen.ok_or_else(|| ZiprError::CorruptHeader("APFS omap index miss".into()))?;
    }

    Err(ZiprError::CorruptHeader("APFS omap B-Tree depth exceeded".into()))
}

#[allow(clippy::too_many_arguments)]
fn walk_fs_btree(
    bytes: &[u8],
    vol_omap_paddr: u64,
    vol_xid: u64,
    node_oid: u64,
    block_size: u64,
    block_count: u64,
    depth: usize,
    existing_entries: usize,
    max_entries: usize,
    visited: &mut HashSet<u64>,
    inodes: &mut HashMap<u64, ApfsInode>,
    dir_recs: &mut Vec<ApfsDirRec>,
    extents: &mut HashMap<u64, Vec<ApfsExtent>>,
) -> Result<()> {
    if depth > MAX_BTREE_DEPTH {
        return Err(ZiprError::CorruptHeader("APFS FS-Tree depth exceeded".into()));
    }
    if !visited.insert(node_oid) {
        return Err(ZiprError::CorruptHeader("APFS FS-Tree cycle detected".into()));
    }
    let paddr = omap_lookup(bytes, vol_omap_paddr, block_size, block_count, node_oid, vol_xid)?;
    let node = get_block(bytes, paddr, block_size, block_count)?;
    verify_block_checksum(node, "apfs-fs-node")?;
    let flags = read_u16_le(node, 32)?;
    let entries = kv_entries(node, block_size as usize)?;

    if (flags & BTNODE_LEAF) == 0 {
        for (_k, v) in entries {
            if v.len() >= 8 {
                let child_oid = read_u64_le(v, 0)?;
                walk_fs_btree(
                    bytes,
                    vol_omap_paddr,
                    vol_xid,
                    child_oid,
                    block_size,
                    block_count,
                    depth + 1,
                    existing_entries,
                    max_entries,
                    visited,
                    inodes,
                    dir_recs,
                    extents,
                )?;
            }
        }
        return Ok(());
    }

    for (k, v) in entries {
        if k.len() < 8 {
            continue;
        }
        let hdr = read_u64_le(k, 0)?;
        let obj_id = hdr & OBJ_ID_MASK;
        let rec_type = (hdr >> 60) as u8;

        match rec_type {
            APFS_TYPE_INODE if v.len() >= 92 => {
                let mod_ns = read_u64_le(v, 24)?;
                let mode = read_u16_le(v, 80)?;
                let mut size = read_u64_le(v, 84)?;
                // Check xfields for INO_EXT_TYPE_DSTREAM (8) if present.
                if size == 0 && v.len() >= 96 {
                    let xf_count = read_u16_le(v, 92)? as usize;
                    let hdr_end = 96usize.saturating_add(xf_count.saturating_mul(4));
                    if hdr_end <= v.len() {
                        let mut data_cursor = hdr_end;
                        for xi in 0..xf_count {
                            let xo = 96 + xi * 4;
                            let xtype = v[xo];
                            let xlen = read_u16_le(v, xo + 2)? as usize;
                            let aligned = (xlen + 7) & !7;
                            if xtype == 8 && xlen >= 8 && data_cursor + 8 <= v.len() {
                                size = read_u64_le(v, data_cursor)?;
                            }
                            data_cursor = data_cursor.saturating_add(aligned);
                        }
                    }
                }
                let mtime = (mod_ns > 0).then(|| (mod_ns / 1_000_000_000) as i64);
                inodes.insert(obj_id, ApfsInode { mode, size, mtime });
            }
            APFS_TYPE_DIR_REC if k.len() >= 12 && v.len() >= 18 => {
                if existing_entries.saturating_add(dir_recs.len()) >= max_entries {
                    return Err(ZiprError::CorruptHeader(
                        "APFS directory entry count exceeds safety limit".into(),
                    ));
                }
                let name_len = (read_u32_le(k, 8)? & 0x3FF) as usize;
                let name_end = 12usize.saturating_add(name_len);
                if name_end <= k.len() {
                    let raw = &k[12..name_end];
                    let trimmed = raw.strip_suffix(&[0]).unwrap_or(raw);
                    let name = String::from_utf8_lossy(trimmed).into_owned();
                    let file_id = read_u64_le(v, 0)?;
                    if !name.is_empty() && name != "." && name != ".." {
                        validate_child_name(&name)?;
                        dir_recs.push(ApfsDirRec {
                            parent_id: obj_id,
                            file_id,
                            name,
                        });
                    }
                }
            }
            APFS_TYPE_FILE_EXTENT if k.len() >= 16 && v.len() >= 16 => {
                let logical_addr = read_u64_le(k, 8)?;
                let len_bytes = read_u64_le(v, 0)? & EXTENT_LEN_MASK;
                let phys_block = read_u64_le(v, 8)?;
                extents.entry(obj_id).or_default().push(ApfsExtent {
                    logical_addr,
                    len_bytes,
                    phys_block,
                });
            }
            _ => {}
        }
    }
    Ok(())
}

#[allow(clippy::type_complexity)]
fn parse_apfs_with_max_entries(
    bytes: &[u8],
    max_entries: usize,
) -> Result<(u64, u64, Vec<VfsEntry>, Vec<Option<Arc<ApfsFileSpec>>>)> {
    if bytes.len() < 4096 || &bytes[32..36] != NX_MAGIC {
        return Err(ZiprError::CorruptHeader("missing APFS NXSB superblock".into()));
    }
    let block_size = read_u32_le(bytes, 36)?;
    if !block_size.is_power_of_two() || !(4096..=MAX_BLOCK_SIZE).contains(&block_size) {
        return Err(ZiprError::CorruptHeader(format!(
            "invalid APFS block_size {block_size}"
        )));
    }
    let bs_u64 = u64::from(block_size);
    let nx_blk = bytes
        .get(0..block_size as usize)
        .ok_or_else(|| ZiprError::CorruptHeader("APFS superblock truncated".into()))?;
    verify_block_checksum(nx_blk, "apfs-nxsb")?;

    let nx_xid = read_u64_le(nx_blk, 16)?;
    let block_count = read_u64_le(nx_blk, 40)?;
    let nx_omap_oid = read_u64_le(nx_blk, 152)?;
    let max_fs = (read_u32_le(nx_blk, 180)? as usize).min(MAX_VOLUMES);

    let mut fs_oids = Vec::new();
    for i in 0..max_fs {
        let off = 184 + i * 8;
        if off + 8 > nx_blk.len() {
            break;
        }
        let oid = read_u64_le(nx_blk, off)?;
        if oid != 0 {
            fs_oids.push(oid);
        }
    }

    let mut entries = Vec::new();
    let mut specs = Vec::new();
    let multi_vol = fs_oids.len() > 1;

    for (vi, fs_oid) in fs_oids.into_iter().enumerate() {
        let vol_paddr = omap_lookup(bytes, nx_omap_oid, bs_u64, block_count, fs_oid, nx_xid)?;
        let vol_blk = get_block(bytes, vol_paddr, bs_u64, block_count)?;
        verify_block_checksum(vol_blk, "apfs-apsb")?;
        if &vol_blk[32..36] != APSB_MAGIC {
            return Err(ZiprError::CorruptHeader("APFS volume missing APSB magic".into()));
        }

        let fs_flags = read_u64_le(vol_blk, 72)?;
        if (fs_flags & APFS_FS_UNENCRYPTED) == 0 && (fs_flags & APFS_FS_CRYPTO_MASK) != 0 {
            return Err(ZiprError::PasswordRequired);
        }

        let vol_xid = read_u64_le(vol_blk, 16)?;
        let vol_omap_oid = read_u64_le(vol_blk, 128)?;
        let root_tree_oid = read_u64_le(vol_blk, 136)?;

        let mut inodes = HashMap::new();
        let mut dir_recs = Vec::new();
        let mut extents: HashMap<u64, Vec<ApfsExtent>> = HashMap::new();
        let mut visited = HashSet::new();
        walk_fs_btree(
            bytes,
            vol_omap_oid,
            vol_xid,
            root_tree_oid,
            bs_u64,
            block_count,
            0,
            entries.len(),
            max_entries,
            &mut visited,
            &mut inodes,
            &mut dir_recs,
            &mut extents,
        )?;

        let vol_prefix = if multi_vol {
            format!("vol_{vi}")
        } else {
            String::new()
        };

        // Map child_id -> (parent_id, name) for directory path reconstruction.
        let mut parent_map: HashMap<u64, (u64, String)> = HashMap::with_capacity(dir_recs.len());
        for dr in &dir_recs {
            parent_map.insert(dr.file_id, (dr.parent_id, dr.name.clone()));
        }

        let resolve_path = |parent_id: u64, leaf: &str| -> Option<String> {
            let mut parts = vec![leaf.to_string()];
            let mut cur = parent_id;
            let mut seen = HashSet::new();
            while cur != ROOT_INODE_ID {
                if parts.len() >= MAX_PATH_DEPTH || !seen.insert(cur) {
                    return None;
                }
                let (np, nm) = parent_map.get(&cur)?;
                parts.push(nm.clone());
                cur = *np;
            }
            if !vol_prefix.is_empty() {
                parts.push(vol_prefix.clone());
            }
            parts.reverse();
            Some(parts.join("/"))
        };

        let mut spec_cache: HashMap<u64, Arc<ApfsFileSpec>> = HashMap::new();
        for dr in dir_recs {
            validate_child_name(&dr.name)?;
            let Some(full_path) = resolve_path(dr.parent_id, &dr.name) else {
                continue;
            };
            validate_entry_path(&full_path)?;
            let inode = inodes.get(&dr.file_id);
            let mode = inode.map(|i| i.mode).unwrap_or(0);
            let is_dir = (mode & 0o170000) == 0o040000;
            let is_symlink = (mode & 0o170000) == 0o120000;
            let mut entry = VfsEntry::from_raw_path(entries.len() as u64, &full_path, is_dir);
            entry.is_symlink = is_symlink;
            if is_symlink {
                entry.symlink_target = Some("<symlink>".into());
            }
            entry.permissions = (mode != 0).then_some(u32::from(mode));
            entry.modified_unix = inode.and_then(|i| i.mtime);

            let spec = if !is_dir && !is_symlink {
                let shared = if let Some(cached) = spec_cache.get(&dr.file_id) {
                    Arc::clone(cached)
                } else {
                    let mut file_exts = extents.remove(&dr.file_id).unwrap_or_default();
                    file_exts.sort_by_key(|e| e.logical_addr);
                    let size = inode.map(|i| i.size).unwrap_or(0);
                    let packed_size =
                        compute_apfs_packed_size(size, &file_exts, bs_u64, block_count)?;
                    let arc = Arc::new(ApfsFileSpec {
                        size,
                        packed_size,
                        extents: file_exts,
                    });
                    spec_cache.insert(dr.file_id, Arc::clone(&arc));
                    arc
                };
                entry.size = shared.size;
                entry.packed_size = shared.packed_size;
                entry.codec = CodecId::Store;
                Some(shared)
            } else {
                None
            };
            entries.push(entry);
            specs.push(spec);
        }
    }

    Ok((bs_u64, block_count, entries, specs))
}

#[cfg(test)]
mod tests {
    use super::*;
    use zipr_core::ConflictPolicy;

    fn seal_block(block: &mut [u8]) {
        let chk = apfs_fletcher64(block);
        block[0..8].copy_from_slice(&chk.to_le_bytes());
    }

    fn build_fixed_leaf_omap(block_size: usize, entries: &[(u64, u64, u64)]) -> Vec<u8> {
        let mut node = vec![0u8; block_size];
        let flags = BTNODE_ROOT | BTNODE_LEAF | BTNODE_FIXED_KV_SIZE;
        node[32..34].copy_from_slice(&flags.to_le_bytes());
        node[36..40].copy_from_slice(&(entries.len() as u32).to_le_bytes());
        let toc_len = entries.len() * 4;
        node[40..42].copy_from_slice(&0u16.to_le_bytes());
        node[42..44].copy_from_slice(&(toc_len as u16).to_le_bytes());
        let key_base = BTREE_HEADER_SIZE + toc_len;
        let val_base = block_size - BTREE_INFO_SIZE;
        let mut k_off = 0usize;
        let mut v_off = 0usize;
        for (i, &(oid, xid, paddr)) in entries.iter().enumerate() {
            let eo = BTREE_HEADER_SIZE + i * 4;
            node[eo..eo + 2].copy_from_slice(&(k_off as u16).to_le_bytes());
            v_off += 16;
            node[eo + 2..eo + 4].copy_from_slice(&(v_off as u16).to_le_bytes());
            let ks = key_base + k_off;
            node[ks..ks + 8].copy_from_slice(&oid.to_le_bytes());
            node[ks + 8..ks + 16].copy_from_slice(&xid.to_le_bytes());
            let vs = val_base - v_off;
            node[vs + 8..vs + 16].copy_from_slice(&paddr.to_le_bytes());
            k_off += 16;
        }
        seal_block(&mut node);
        node
    }

    fn build_var_leaf_fs(block_size: usize, kvs: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
        let mut node = vec![0u8; block_size];
        let flags = BTNODE_ROOT | BTNODE_LEAF;
        node[32..34].copy_from_slice(&flags.to_le_bytes());
        node[36..40].copy_from_slice(&(kvs.len() as u32).to_le_bytes());
        let toc_len = kvs.len() * 8;
        node[40..42].copy_from_slice(&0u16.to_le_bytes());
        node[42..44].copy_from_slice(&(toc_len as u16).to_le_bytes());
        let key_base = BTREE_HEADER_SIZE + toc_len;
        let val_base = block_size - BTREE_INFO_SIZE;
        let mut k_off = 0usize;
        let mut v_off = 0usize;
        for (i, (k, v)) in kvs.iter().enumerate() {
            let eo = BTREE_HEADER_SIZE + i * 8;
            node[eo..eo + 2].copy_from_slice(&(k_off as u16).to_le_bytes());
            node[eo + 2..eo + 4].copy_from_slice(&(k.len() as u16).to_le_bytes());
            v_off += v.len();
            node[eo + 4..eo + 6].copy_from_slice(&(v_off as u16).to_le_bytes());
            node[eo + 6..eo + 8].copy_from_slice(&(v.len() as u16).to_le_bytes());
            node[key_base + k_off..key_base + k_off + k.len()].copy_from_slice(k);
            node[val_base - v_off..val_base - v_off + v.len()].copy_from_slice(v);
            k_off += k.len();
        }
        seal_block(&mut node);
        node
    }

    fn build_synthetic_apfs(vol_flags: u64, payload: &[u8]) -> Vec<u8> {
        let bs = 4096usize;
        let blocks = 8u64;
        let mut img = vec![0u8; bs * blocks as usize];

        // Block 0: NXSB container superblock
        let mut nx = vec![0u8; bs];
        nx[16..24].copy_from_slice(&1u64.to_le_bytes()); // xid=1
        nx[32..36].copy_from_slice(NX_MAGIC);
        nx[36..40].copy_from_slice(&(bs as u32).to_le_bytes());
        nx[40..48].copy_from_slice(&blocks.to_le_bytes());
        nx[152..160].copy_from_slice(&1u64.to_le_bytes()); // nx_omap at block 1
        nx[180..184].copy_from_slice(&1u32.to_le_bytes()); // 1 volume
        nx[184..192].copy_from_slice(&100u64.to_le_bytes()); // vol oid = 100
        seal_block(&mut nx);
        img[0..bs].copy_from_slice(&nx);

        // Block 1: NX omap_phys_t -> tree at block 2
        let mut nx_omap = vec![0u8; bs];
        nx_omap[48..56].copy_from_slice(&2u64.to_le_bytes());
        seal_block(&mut nx_omap);
        img[bs..bs * 2].copy_from_slice(&nx_omap);

        // Block 2: NX omap B-Tree mapping vol oid 100 -> block 3
        let nx_tree = build_fixed_leaf_omap(bs, &[(100, 1, 3)]);
        img[bs * 2..bs * 3].copy_from_slice(&nx_tree);

        // Block 3: APSB volume superblock
        let mut apsb = vec![0u8; bs];
        apsb[16..24].copy_from_slice(&1u64.to_le_bytes()); // xid=1
        apsb[32..36].copy_from_slice(APSB_MAGIC);
        apsb[72..80].copy_from_slice(&vol_flags.to_le_bytes());
        apsb[128..136].copy_from_slice(&4u64.to_le_bytes()); // vol omap at block 4
        apsb[136..144].copy_from_slice(&200u64.to_le_bytes()); // root_tree oid = 200
        seal_block(&mut apsb);
        img[bs * 3..bs * 4].copy_from_slice(&apsb);

        // Block 4: vol omap_phys_t -> tree at block 5
        let mut vol_omap = vec![0u8; bs];
        vol_omap[48..56].copy_from_slice(&5u64.to_le_bytes());
        seal_block(&mut vol_omap);
        img[bs * 4..bs * 5].copy_from_slice(&vol_omap);

        // Block 5: vol omap B-Tree mapping root_tree oid 200 -> block 6
        let vol_tree = build_fixed_leaf_omap(bs, &[(200, 1, 6)]);
        img[bs * 5..bs * 6].copy_from_slice(&vol_tree);

        // Block 6: FS-Tree leaf with dir_rec "hello.txt" -> inode 16, inode 16, extent -> block 7
        let mut k_drec = Vec::new();
        k_drec.extend_from_slice(&(((APFS_TYPE_DIR_REC as u64) << 60) | ROOT_INODE_ID).to_le_bytes());
        let name = b"hello.txt\0";
        k_drec.extend_from_slice(&(name.len() as u32).to_le_bytes());
        k_drec.extend_from_slice(name);
        let mut v_drec = vec![0u8; 18];
        v_drec[0..8].copy_from_slice(&16u64.to_le_bytes());

        let mut k_ino = Vec::new();
        k_ino.extend_from_slice(&(((APFS_TYPE_INODE as u64) << 60) | 16).to_le_bytes());
        let mut v_ino = vec![0u8; 92];
        v_ino[24..32].copy_from_slice(&(1_700_000_000u64 * 1_000_000_000).to_le_bytes());
        v_ino[80..82].copy_from_slice(&0o100644u16.to_le_bytes());
        v_ino[84..92].copy_from_slice(&(payload.len() as u64).to_le_bytes());

        let mut k_ext = Vec::new();
        k_ext.extend_from_slice(&(((APFS_TYPE_FILE_EXTENT as u64) << 60) | 16).to_le_bytes());
        k_ext.extend_from_slice(&0u64.to_le_bytes()); // logical_addr = 0
        let mut v_ext = vec![0u8; 24];
        v_ext[0..8].copy_from_slice(&4096u64.to_le_bytes());
        v_ext[8..16].copy_from_slice(&7u64.to_le_bytes()); // block 7

        let fs_node = build_var_leaf_fs(bs, &[(k_drec, v_drec), (k_ino, v_ino), (k_ext, v_ext)]);
        img[bs * 6..bs * 7].copy_from_slice(&fs_node);

        // Block 7: file data
        img[bs * 7..bs * 7 + payload.len()].copy_from_slice(payload);
        img
    }

    #[test]
    fn apfs_unencrypted_extracts_and_verifies() {
        let payload = b"Clean-room unencrypted Apple APFS payload!";
        let img = build_synthetic_apfs(APFS_FS_UNENCRYPTED, payload);
        let c = ApfsContainer::open(ArchiveSource::from_bytes("test.apfs", img)).unwrap();
        assert_eq!(c.entries().len(), 1);
        assert_eq!(c.entries()[0].path, "hello.txt");
        assert_eq!(c.entries()[0].packed_size, payload.len() as u64);
        assert_eq!(c.read_entry_bytes(0, None, None).unwrap(), payload);
        assert_eq!(c.verify_all(None).unwrap(), (1, payload.len() as u64));

        let tmp = tempfile::tempdir().unwrap();
        let mut opts = ExtractOptions::new(tmp.path().join("out"));
        opts.conflict = ConflictPolicy::Overwrite;
        let sum = c.extract_to(&opts, None).unwrap();
        assert_eq!(sum.files_extracted, 1);
        assert_eq!(fs::read(opts.dest_dir.join("hello.txt")).unwrap(), payload);
    }

    #[test]
    fn apfs_rejects_encrypted_volume_and_bad_checksum() {
        let enc_img = build_synthetic_apfs(0x02, b"secret");
        assert!(matches!(
            ApfsContainer::open(ArchiveSource::from_bytes("enc.apfs", enc_img)),
            Err(ZiprError::PasswordRequired)
        ));

        let mut bad_chk = build_synthetic_apfs(APFS_FS_UNENCRYPTED, b"tampered");
        bad_chk[100] ^= 0xFF;
        assert!(matches!(
            ApfsContainer::open(ArchiveSource::from_bytes("bad.apfs", bad_chk)),
            Err(ZiprError::ChecksumMismatch { .. })
        ));
    }

    fn build_synthetic_apfs_sparse(file_size: u64) -> Vec<u8> {
        let bs = 4096usize;
        let blocks = 8u64;
        let mut img = vec![0u8; bs * blocks as usize];

        let mut nx = vec![0u8; bs];
        nx[16..24].copy_from_slice(&1u64.to_le_bytes());
        nx[32..36].copy_from_slice(NX_MAGIC);
        nx[36..40].copy_from_slice(&(bs as u32).to_le_bytes());
        nx[40..48].copy_from_slice(&blocks.to_le_bytes());
        nx[152..160].copy_from_slice(&1u64.to_le_bytes());
        nx[180..184].copy_from_slice(&1u32.to_le_bytes());
        nx[184..192].copy_from_slice(&100u64.to_le_bytes());
        seal_block(&mut nx);
        img[0..bs].copy_from_slice(&nx);

        let mut nx_omap = vec![0u8; bs];
        nx_omap[48..56].copy_from_slice(&2u64.to_le_bytes());
        seal_block(&mut nx_omap);
        img[bs..bs * 2].copy_from_slice(&nx_omap);

        let nx_tree = build_fixed_leaf_omap(bs, &[(100, 1, 3)]);
        img[bs * 2..bs * 3].copy_from_slice(&nx_tree);

        let mut apsb = vec![0u8; bs];
        apsb[16..24].copy_from_slice(&1u64.to_le_bytes());
        apsb[32..36].copy_from_slice(APSB_MAGIC);
        apsb[72..80].copy_from_slice(&APFS_FS_UNENCRYPTED.to_le_bytes());
        apsb[128..136].copy_from_slice(&4u64.to_le_bytes());
        apsb[136..144].copy_from_slice(&200u64.to_le_bytes());
        seal_block(&mut apsb);
        img[bs * 3..bs * 4].copy_from_slice(&apsb);

        let mut vol_omap = vec![0u8; bs];
        vol_omap[48..56].copy_from_slice(&5u64.to_le_bytes());
        seal_block(&mut vol_omap);
        img[bs * 4..bs * 5].copy_from_slice(&vol_omap);

        let vol_tree = build_fixed_leaf_omap(bs, &[(200, 1, 6)]);
        img[bs * 5..bs * 6].copy_from_slice(&vol_tree);

        let mut k_drec = Vec::new();
        k_drec.extend_from_slice(&(((APFS_TYPE_DIR_REC as u64) << 60) | ROOT_INODE_ID).to_le_bytes());
        let name = b"sparse.bin\0";
        k_drec.extend_from_slice(&(name.len() as u32).to_le_bytes());
        k_drec.extend_from_slice(name);
        let mut v_drec = vec![0u8; 18];
        v_drec[0..8].copy_from_slice(&16u64.to_le_bytes());

        let mut k_ino = Vec::new();
        k_ino.extend_from_slice(&(((APFS_TYPE_INODE as u64) << 60) | 16).to_le_bytes());
        let mut v_ino = vec![0u8; 92];
        v_ino[80..82].copy_from_slice(&0o100644u16.to_le_bytes());
        v_ino[84..92].copy_from_slice(&file_size.to_le_bytes());

        let fs_node = build_var_leaf_fs(bs, &[(k_drec, v_drec), (k_ino, v_ino)]);
        img[bs * 6..bs * 7].copy_from_slice(&fs_node);
        img
    }

    #[test]
    fn apfs_sparse_bomb_sets_zero_packed_size_and_triggers_bomb_guard() {
        let small = build_synthetic_apfs_sparse(16 * 1024);
        let c_small = ApfsContainer::open(ArchiveSource::from_bytes("small.apfs", small)).unwrap();
        assert_eq!(c_small.entries()[0].size, 16 * 1024);
        assert_eq!(c_small.entries()[0].packed_size, 0);
        assert_eq!(
            c_small.read_entry_bytes(0, None, None).unwrap(),
            vec![0u8; 16 * 1024]
        );
        assert_eq!(c_small.verify_all(None).unwrap(), (1, 16 * 1024));

        let bomb_size = 40 * 1024 * 1024u64;
        let bomb = build_synthetic_apfs_sparse(bomb_size);
        let c_bomb = ApfsContainer::open(ArchiveSource::from_bytes("bomb.apfs", bomb)).unwrap();
        assert_eq!(c_bomb.entries()[0].size, bomb_size);
        assert_eq!(c_bomb.entries()[0].packed_size, 0);
        let err = c_bomb.verify_all(None).unwrap_err();
        assert!(
            matches!(err, ZiprError::CorruptHeader(ref m) if m.contains("decompression bomb")),
            "unexpected error: {err}"
        );
        assert!(matches!(
            c_bomb.read_entry_bytes(0, None, None),
            Err(ZiprError::CorruptHeader(ref m)) if m.contains("decompression bomb")
        ));
        let tmp = tempfile::tempdir().unwrap();
        let opts = ExtractOptions::new(tmp.path().join("out"));
        assert!(matches!(
            c_bomb.extract_to(&opts, None),
            Err(ZiprError::CorruptHeader(ref m)) if m.contains("decompression bomb")
        ));
        assert!(!opts.dest_dir.join("sparse.bin").exists());
    }

    fn make_drec_kv(parent_id: u64, name: &[u8], file_id: u64) -> (Vec<u8>, Vec<u8>) {
        let mut k = Vec::new();
        k.extend_from_slice(&(((APFS_TYPE_DIR_REC as u64) << 60) | parent_id).to_le_bytes());
        k.extend_from_slice(&(name.len() as u32).to_le_bytes());
        k.extend_from_slice(name);
        let mut v = vec![0u8; 18];
        v[0..8].copy_from_slice(&file_id.to_le_bytes());
        (k, v)
    }

    fn make_inode_kv(file_id: u64, mode: u16, size: u64) -> (Vec<u8>, Vec<u8>) {
        let mut k = Vec::new();
        k.extend_from_slice(&(((APFS_TYPE_INODE as u64) << 60) | file_id).to_le_bytes());
        let mut v = vec![0u8; 92];
        v[80..82].copy_from_slice(&mode.to_le_bytes());
        v[84..92].copy_from_slice(&size.to_le_bytes());
        (k, v)
    }

    fn make_extent_kv(
        file_id: u64,
        logical_addr: u64,
        len_bytes: u64,
        phys_block: u64,
    ) -> (Vec<u8>, Vec<u8>) {
        let mut k = Vec::new();
        k.extend_from_slice(&(((APFS_TYPE_FILE_EXTENT as u64) << 60) | file_id).to_le_bytes());
        k.extend_from_slice(&logical_addr.to_le_bytes());
        let mut v = vec![0u8; 24];
        v[0..8].copy_from_slice(&len_bytes.to_le_bytes());
        v[8..16].copy_from_slice(&phys_block.to_le_bytes());
        (k, v)
    }

    fn build_single_vol_apfs(kvs: &[(Vec<u8>, Vec<u8>)], payload: &[u8]) -> Vec<u8> {
        let bs = 4096usize;
        let blocks = 8u64;
        let mut img = vec![0u8; bs * blocks as usize];

        let mut nx = vec![0u8; bs];
        nx[16..24].copy_from_slice(&1u64.to_le_bytes());
        nx[32..36].copy_from_slice(NX_MAGIC);
        nx[36..40].copy_from_slice(&(bs as u32).to_le_bytes());
        nx[40..48].copy_from_slice(&blocks.to_le_bytes());
        nx[152..160].copy_from_slice(&1u64.to_le_bytes());
        nx[180..184].copy_from_slice(&1u32.to_le_bytes());
        nx[184..192].copy_from_slice(&100u64.to_le_bytes());
        seal_block(&mut nx);
        img[0..bs].copy_from_slice(&nx);

        let mut nx_omap = vec![0u8; bs];
        nx_omap[48..56].copy_from_slice(&2u64.to_le_bytes());
        seal_block(&mut nx_omap);
        img[bs..bs * 2].copy_from_slice(&nx_omap);

        let nx_tree = build_fixed_leaf_omap(bs, &[(100, 1, 3)]);
        img[bs * 2..bs * 3].copy_from_slice(&nx_tree);

        let mut apsb = vec![0u8; bs];
        apsb[16..24].copy_from_slice(&1u64.to_le_bytes());
        apsb[32..36].copy_from_slice(APSB_MAGIC);
        apsb[72..80].copy_from_slice(&APFS_FS_UNENCRYPTED.to_le_bytes());
        apsb[128..136].copy_from_slice(&4u64.to_le_bytes());
        apsb[136..144].copy_from_slice(&200u64.to_le_bytes());
        seal_block(&mut apsb);
        img[bs * 3..bs * 4].copy_from_slice(&apsb);

        let mut vol_omap = vec![0u8; bs];
        vol_omap[48..56].copy_from_slice(&5u64.to_le_bytes());
        seal_block(&mut vol_omap);
        img[bs * 4..bs * 5].copy_from_slice(&vol_omap);

        let vol_tree = build_fixed_leaf_omap(bs, &[(200, 1, 6)]);
        img[bs * 5..bs * 6].copy_from_slice(&vol_tree);

        let fs_node = build_var_leaf_fs(bs, kvs);
        img[bs * 6..bs * 7].copy_from_slice(&fs_node);

        if !payload.is_empty() {
            img[bs * 7..bs * 7 + payload.len()].copy_from_slice(payload);
        }
        img
    }

    #[test]
    fn apfs_hardlinks_share_extents_and_block_cross_entry_bomb() {
        let payload = b"Hardlink shared APFS payload!";
        let kvs = vec![
            make_drec_kv(ROOT_INODE_ID, b"orig.txt\0", 16),
            make_drec_kv(ROOT_INODE_ID, b"alias.txt\0", 16),
            make_inode_kv(16, 0o100644, payload.len() as u64),
            make_extent_kv(16, 0, 4096, 7),
        ];
        let img = build_single_vol_apfs(&kvs, payload);
        let c = ApfsContainer::open(ArchiveSource::from_bytes("hl.apfs", img)).unwrap();
        assert_eq!(c.entries().len(), 2);
        for e in c.entries() {
            assert_eq!(e.size, payload.len() as u64);
            assert_eq!(e.packed_size, payload.len() as u64);
            assert_eq!(c.read_entry_bytes(e.id, None, None).unwrap(), payload);
        }

        // Ten 4 MiB hardlinks (< 32 MiB per entry) in a 32 KiB image must trip cross-entry BombGuard.
        let mut bomb_kvs = Vec::new();
        for i in 0..10u32 {
            let name = format!("link_{i}.bin\0");
            bomb_kvs.push(make_drec_kv(ROOT_INODE_ID, name.as_bytes(), 16));
        }
        bomb_kvs.push(make_inode_kv(16, 0o100644, 4 * 1024 * 1024));
        let bomb_img = build_single_vol_apfs(&bomb_kvs, &[]);
        let c_bomb =
            ApfsContainer::open(ArchiveSource::from_bytes("hl_bomb.apfs", bomb_img)).unwrap();
        assert_eq!(c_bomb.entries().len(), 10);
        assert!(matches!(
            c_bomb.verify_all(None),
            Err(ZiprError::CorruptHeader(ref m)) if m.contains("decompression bomb")
        ));
        let tmp = tempfile::tempdir().unwrap();
        let opts = ExtractOptions::new(tmp.path().join("out"));
        assert!(matches!(
            c_bomb.extract_to(&opts, None),
            Err(ZiprError::CorruptHeader(ref m)) if m.contains("decompression bomb")
        ));
        assert!(!opts.dest_dir.join("link_9.bin").exists());
    }

    #[test]
    fn apfs_rejects_bad_child_names_and_overlapping_extents() {
        for bad_name in [
            &b"../evil\0"[..],
            &b"a/b\0"[..],
            &b"a\\b\0"[..],
            &b"a\0b\0"[..],
        ] {
            let kvs = vec![
                make_drec_kv(ROOT_INODE_ID, bad_name, 16),
                make_inode_kv(16, 0o100644, 0),
            ];
            let img = build_single_vol_apfs(&kvs, &[]);
            assert!(
                matches!(
                    ApfsContainer::open(ArchiveSource::from_bytes("badname.apfs", img)),
                    Err(ZiprError::PathTraversal(_))
                ),
                "expected PathTraversal for {bad_name:?}"
            );
        }

        let overlap_cases = [
            vec![
                make_drec_kv(ROOT_INODE_ID, b"ov.bin\0", 16),
                make_inode_kv(16, 0o100644, 8192),
                make_extent_kv(16, 0, 4096, 7),
                make_extent_kv(16, 2048, 4096, 7),
            ],
            vec![
                make_drec_kv(ROOT_INODE_ID, b"dup.bin\0", 16),
                make_inode_kv(16, 0o100644, 8192),
                make_extent_kv(16, 0, 4096, 7),
                make_extent_kv(16, 0, 4096, 7),
            ],
        ];
        for kvs in overlap_cases {
            let img = build_single_vol_apfs(&kvs, &[]);
            let err = ApfsContainer::open(ArchiveSource::from_bytes("ov.apfs", img))
                .err()
                .expect("overlapping extents must fail");
            assert!(err.to_string().contains("overlapping"), "{err}");
        }
    }

    #[test]
    fn apfs_read_entry_bytes_stops_early_and_checks_entry_id() {
        let payload = b"0123456789abcdefTAIL";
        let kvs = vec![
            make_drec_kv(ROOT_INODE_ID, b"preview.bin\0", 16),
            make_inode_kv(16, 0o100644, 8192),
            make_extent_kv(16, 0, 4096, 7),
            make_extent_kv(16, 4096, 4096, 999),
        ];
        let img = build_single_vol_apfs(&kvs, payload);
        let c = ApfsContainer::open(ArchiveSource::from_bytes("preview.apfs", img)).unwrap();
        assert_eq!(c.read_entry_bytes(0, None, Some(0)).unwrap(), Vec::<u8>::new());
        assert_eq!(
            c.read_entry_bytes(0, None, Some(16)).unwrap(),
            b"0123456789abcdef"
        );
        assert!(c.read_entry_bytes(0, None, None).is_err());
        assert!(matches!(
            c.read_entry_bytes(u64::MAX, None, None),
            Err(ZiprError::EntryNotFound(_))
        ));
        assert!(matches!(
            c.write_entry_to(u64::MAX, None, &BombLimits::default(), None, &mut io::sink()),
            Err(ZiprError::EntryNotFound(_))
        ));
    }

    #[test]
    fn apfs_max_entries_applies_across_volumes() {
        let bs = 4096usize;
        let blocks = 12u64;
        let mut img = vec![0u8; bs * blocks as usize];

        let mut nx = vec![0u8; bs];
        nx[16..24].copy_from_slice(&1u64.to_le_bytes());
        nx[32..36].copy_from_slice(NX_MAGIC);
        nx[36..40].copy_from_slice(&(bs as u32).to_le_bytes());
        nx[40..48].copy_from_slice(&blocks.to_le_bytes());
        nx[152..160].copy_from_slice(&1u64.to_le_bytes());
        nx[180..184].copy_from_slice(&2u32.to_le_bytes());
        nx[184..192].copy_from_slice(&100u64.to_le_bytes());
        nx[192..200].copy_from_slice(&101u64.to_le_bytes());
        seal_block(&mut nx);
        img[0..bs].copy_from_slice(&nx);

        let mut nx_omap = vec![0u8; bs];
        nx_omap[48..56].copy_from_slice(&2u64.to_le_bytes());
        seal_block(&mut nx_omap);
        img[bs..bs * 2].copy_from_slice(&nx_omap);

        let nx_tree = build_fixed_leaf_omap(bs, &[(100, 1, 3), (101, 1, 7)]);
        img[bs * 2..bs * 3].copy_from_slice(&nx_tree);

        for (apsb_blk, omap_blk, tree_blk, fs_blk, root_oid, names) in [
            (3usize, 4usize, 5usize, 6usize, 200u64, [&b"a.txt\0"[..], &b"b.txt\0"[..]]),
            (7usize, 8usize, 9usize, 10usize, 201u64, [&b"c.txt\0"[..], &b"d.txt\0"[..]]),
        ] {
            let mut apsb = vec![0u8; bs];
            apsb[16..24].copy_from_slice(&1u64.to_le_bytes());
            apsb[32..36].copy_from_slice(APSB_MAGIC);
            apsb[72..80].copy_from_slice(&APFS_FS_UNENCRYPTED.to_le_bytes());
            apsb[128..136].copy_from_slice(&(omap_blk as u64).to_le_bytes());
            apsb[136..144].copy_from_slice(&root_oid.to_le_bytes());
            seal_block(&mut apsb);
            img[bs * apsb_blk..bs * (apsb_blk + 1)].copy_from_slice(&apsb);

            let mut vol_omap = vec![0u8; bs];
            vol_omap[48..56].copy_from_slice(&(tree_blk as u64).to_le_bytes());
            seal_block(&mut vol_omap);
            img[bs * omap_blk..bs * (omap_blk + 1)].copy_from_slice(&vol_omap);

            let vol_tree = build_fixed_leaf_omap(bs, &[(root_oid, 1, fs_blk as u64)]);
            img[bs * tree_blk..bs * (tree_blk + 1)].copy_from_slice(&vol_tree);

            let kvs = vec![
                make_drec_kv(ROOT_INODE_ID, names[0], 16),
                make_drec_kv(ROOT_INODE_ID, names[1], 17),
                make_inode_kv(16, 0o100644, 0),
                make_inode_kv(17, 0o100644, 0),
            ];
            let fs_node = build_var_leaf_fs(bs, &kvs);
            img[bs * fs_blk..bs * (fs_blk + 1)].copy_from_slice(&fs_node);
        }

        let err = ApfsContainer::open_with_max_entries(
            ArchiveSource::from_bytes("multi.apfs", img),
            3,
        )
        .err()
        .expect("cumulative multi-volume entry count must fail");
        assert!(err.to_string().contains("entry count exceeds"), "{err}");
    }
}
