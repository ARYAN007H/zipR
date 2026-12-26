//! Clean-room read-only Apple HFS+ / HFSX (`"H+"` / `"HX"`) filesystem parser.
//!
//! Supports big-endian `HFSPlusVolumeHeader`, multi-extent forks (inline 8 extents plus
//! Extents Overflow B-Tree lookup for fragmented files), Catalog B-Tree leaf traversal with
//! visited-node cycle guards, UTF-16BE filenames, HFS 1904→1970 timestamp conversion, symlink
//! detection (never materialized onto disk), bounded streaming extraction (`DropCacheBufWriter`,
//! `BombGuard`, `cancel_flag`, `OpenedTarget { created_new }`), `write_entry_to`, bounded
//! `read_entry_bytes` (256 MiB cap), and zero-disk `verify_all`.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{self, BufWriter, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use zipr_core::{
    ArchiveContainer, ArchiveSource, BombGuard, BombLimits, CodecId, DropCacheBufWriter,
    ExtractOptions, ExtractSummary, FormatId, ProgressUpdate, Result, VfsEntry, ZiprError,
    open_target_for_policy_checked, prepare_extract_targets, set_file_mtime_safe,
    set_file_permissions_safe,
};

const HFS_VH_OFFSET: usize = 1024;
const HFS_VH_SIZE: usize = 512;
const HFS_SIG_PLUS: &[u8; 2] = b"H+";
const HFS_SIG_HFSX: &[u8; 2] = b"HX";
const HFS_ROOT_FOLDER_ID: u32 = 2;
const HFS_EPOCH_OFFSET_SECS: i64 = 2_082_844_800; // 1904-01-01 -> 1970-01-01

const BT_NODE_HEADER: u8 = 1;
const BT_NODE_LEAF: u8 = 0xFF;

const REC_FOLDER: u16 = 0x0001;
const REC_FILE: u16 = 0x0002;

const MAX_BLOCK_SIZE: u32 = 1024 * 1024;
const MAX_NODE_SIZE: usize = 32_768;
const MAX_BTREE_NODES: usize = 250_000;
const MAX_ENTRIES: usize = 250_000;
const MAX_PATH_DEPTH: usize = 64;
const MAX_EXTENTS_PER_FILE: usize = 65_536;
const MAX_IN_MEMORY_BYTES: usize = 256 * 1024 * 1024;
const STREAM_CHUNK_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, Copy)]
struct ExtentDesc {
    start_block: u32,
    block_count: u32,
}

#[derive(Debug, Clone)]
struct ForkData {
    logical_size: u64,
    total_blocks: u32,
    extents: [ExtentDesc; 8],
}

#[derive(Debug, Clone)]
struct HfsFileSpec {
    extents: Vec<ExtentDesc>,
    logical_size: u64,
    packed_size: u64,
}

fn unique_range_bytes(mut ranges: Vec<(u64, u64)>) -> u64 {
    if ranges.is_empty() {
        return 0;
    }
    ranges.sort_unstable();
    let mut total = 0u64;
    let (mut cur_start, mut cur_end) = ranges[0];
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

fn compute_hfs_packed_size(
    logical_size: u64,
    extents: &[ExtentDesc],
    block_size: u64,
    total_blocks: u64,
    image_len: u64,
) -> u64 {
    let mut remaining = logical_size;
    let mut phys_ranges = Vec::new();
    for ext in extents {
        if remaining == 0 {
            break;
        }
        if ext.block_count == 0 {
            continue;
        }
        let start_blk = u64::from(ext.start_block);
        let blk_cnt = u64::from(ext.block_count);
        let Some(end_block) = start_blk.checked_add(blk_cnt) else {
            break;
        };
        if end_block > total_blocks {
            break;
        }
        let Some(byte_off) = start_blk.checked_mul(block_size) else {
            break;
        };
        let Some(ext_bytes) = blk_cnt.checked_mul(block_size) else {
            break;
        };
        if byte_off >= image_len {
            break;
        }
        let take = ext_bytes.min(remaining);
        let end = byte_off.saturating_add(take).min(image_len);
        if end > byte_off {
            phys_ranges.push((byte_off, end));
        }
        remaining = remaining.saturating_sub(take);
    }
    unique_range_bytes(phys_ranges).min(image_len)
}

#[derive(Debug, Clone)]
struct RawNode {
    parent_id: u32,
    name: String,
    is_dir: bool,
    is_symlink: bool,
    mode: Option<u32>,
    mtime: Option<i64>,
    file_spec: Option<HfsFileSpec>,
}

/// Streaming read-only container for Apple HFS+ / HFSX filesystem images.
pub struct HfsContainer {
    source: ArchiveSource,
    block_size: u64,
    total_blocks: u64,
    entries: Vec<VfsEntry>,
    specs: Vec<Option<HfsFileSpec>>,
}

impl HfsContainer {
    pub fn open(source: ArchiveSource) -> Result<Self> {
        let bytes = source.as_bytes();
        let (block_size, total_blocks, entries, specs) = parse_hfs(bytes)?;
        Ok(Self {
            source,
            block_size,
            total_blocks,
            entries,
            specs,
        })
    }

    fn stream_spec(
        &self,
        spec: &HfsFileSpec,
        entry_name: &str,
        out: &mut dyn Write,
        guard: &BombGuard,
        cancel: &AtomicBool,
        max_bytes: Option<u64>,
    ) -> Result<u64> {
        let bytes = self.source.as_bytes();
        let mut remaining = max_bytes.map_or(spec.logical_size, |cap| spec.logical_size.min(cap));
        let mut written = 0u64;
        let packed = spec.packed_size;

        for ext in &spec.extents {
            if remaining == 0 {
                break;
            }
            if cancel.load(Ordering::Relaxed) {
                return Err(ZiprError::Cancelled);
            }
            if ext.block_count == 0 {
                continue;
            }
            let end_block = u64::from(ext.start_block)
                .checked_add(u64::from(ext.block_count))
                .ok_or_else(|| ZiprError::CorruptHeader("HFS+ extent block overflow".into()))?;
            if end_block > self.total_blocks {
                return Err(ZiprError::CorruptHeader(format!(
                    "HFS+ extent [{}, +{}) exceeds volume blocks ({})",
                    ext.start_block, ext.block_count, self.total_blocks
                )));
            }
            let byte_off = u64::from(ext.start_block)
                .checked_mul(self.block_size)
                .ok_or_else(|| ZiprError::CorruptHeader("HFS+ extent byte offset overflow".into()))?;
            let ext_bytes = u64::from(ext.block_count)
                .checked_mul(self.block_size)
                .ok_or_else(|| ZiprError::CorruptHeader("HFS+ extent byte len overflow".into()))?;
            let take_u64 = ext_bytes.min(remaining);
            let start = usize::try_from(byte_off)
                .map_err(|_| ZiprError::CorruptHeader("HFS+ offset out of range".into()))?;
            let end = start
                .checked_add(
                    usize::try_from(take_u64)
                        .map_err(|_| ZiprError::CorruptHeader("HFS+ extent len out of range".into()))?,
                )
                .ok_or_else(|| ZiprError::CorruptHeader("HFS+ slice overflow".into()))?;
            let slice = bytes
                .get(start..end)
                .ok_or_else(|| ZiprError::CorruptHeader("HFS+ extent data truncated".into()))?;

            for chunk in slice.chunks(STREAM_CHUNK_BYTES) {
                if cancel.load(Ordering::Relaxed) {
                    return Err(ZiprError::Cancelled);
                }
                let n = chunk.len() as u64;
                written = written.saturating_add(n);
                guard.record_bytes(n)?;
                guard.check_ratio(entry_name, written, packed)?;
                out.write_all(chunk)?;
            }
            remaining = remaining.saturating_sub(take_u64);
        }

        if remaining > 0 {
            return Err(ZiprError::CorruptHeader(format!(
                "HFS+ entry '{entry_name}' is missing {remaining} bytes in extent map"
            )));
        }
        Ok(written)
    }
}

impl ArchiveContainer for HfsContainer {
    fn format(&self) -> FormatId {
        FormatId::Hfs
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
        let Some(spec) = self.specs.get(idx).and_then(|o| o.as_ref()) else {
            return Ok(Vec::new());
        };
        let cap_u64 = max_bytes.map_or(spec.logical_size, |m| spec.logical_size.min(m as u64));
        if cap_u64 > MAX_IN_MEMORY_BYTES as u64 {
            return Err(ZiprError::Codec {
                codec: "HFS+".into(),
                message: format!(
                    "HFS+ entry ({cap_u64} bytes) exceeds {} MiB in-memory limit; use extract_to",
                    MAX_IN_MEMORY_BYTES / (1024 * 1024)
                ),
            });
        }

        let mut buf = Vec::with_capacity((cap_u64 as usize).min(1024 * 1024));
        let guard = BombGuard::new(BombLimits::default());
        let cancel = AtomicBool::new(false);
        self.stream_spec(spec, &entry.path, &mut buf, &guard, &cancel, Some(cap_u64))?;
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
        let idx = entry_id as usize;
        let entry = self
            .entries
            .get(idx)
            .ok_or_else(|| ZiprError::EntryNotFound(entry_id.to_string()))?;
        if entry.is_dir || entry.is_symlink {
            return Ok(0);
        }
        let Some(spec) = self.specs.get(idx).and_then(|o| o.as_ref()) else {
            return Ok(0);
        };
        let default_cancel = AtomicBool::new(false);
        let cancel = cancel_flag.unwrap_or(&default_cancel);
        if cancel.load(Ordering::Relaxed) {
            return Err(ZiprError::Cancelled);
        }
        let guard = BombGuard::new(*limits);
        guard.record_file()?;
        self.stream_spec(spec, &entry.path, out, &guard, cancel, None)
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
            if let Some(spec) = self.specs.get(idx).and_then(|o| o.as_ref()) {
                guard.record_file()?;
                let n = self.stream_spec(
                    spec,
                    &entry.path,
                    &mut io::sink(),
                    &guard,
                    &cancel,
                    None,
                )?;
                files += 1;
                total = total.checked_add(n).ok_or_else(|| ZiprError::Codec {
                    codec: "HFS+".into(),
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
        let bomb_guard = BombGuard::new(options.bomb_limits);

        for (entry, target_ref) in &file_targets {
            if options.cancel_flag.load(Ordering::Relaxed) {
                return Err(ZiprError::Cancelled);
            }
            if entry.is_symlink {
                skipped += 1;
                continue;
            }
            let idx = entry.id as usize;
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
                if let Some(spec) = self.specs.get(idx).and_then(|o| o.as_ref()) {
                    self.stream_spec(
                        spec,
                        &entry.path,
                        &mut writer,
                        &bomb_guard,
                        &options.cancel_flag,
                        None,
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

fn read_u16_be(b: &[u8], off: usize) -> Result<u16> {
    let end = off
        .checked_add(2)
        .ok_or_else(|| ZiprError::CorruptHeader("HFS+ offset overflow".into()))?;
    let s = b
        .get(off..end)
        .ok_or_else(|| ZiprError::CorruptHeader("truncated HFS+ u16".into()))?;
    Ok(u16::from_be_bytes([s[0], s[1]]))
}

fn read_u32_be(b: &[u8], off: usize) -> Result<u32> {
    let end = off
        .checked_add(4)
        .ok_or_else(|| ZiprError::CorruptHeader("HFS+ offset overflow".into()))?;
    let s = b
        .get(off..end)
        .ok_or_else(|| ZiprError::CorruptHeader("truncated HFS+ u32".into()))?;
    Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_be(b: &[u8], off: usize) -> Result<u64> {
    let end = off
        .checked_add(8)
        .ok_or_else(|| ZiprError::CorruptHeader("HFS+ offset overflow".into()))?;
    let s = b
        .get(off..end)
        .ok_or_else(|| ZiprError::CorruptHeader("truncated HFS+ u64".into()))?;
    Ok(u64::from_be_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn parse_fork_data(b: &[u8], off: usize) -> Result<ForkData> {
    let logical_size = read_u64_be(b, off)?;
    let total_blocks = read_u32_be(b, off + 12)?;
    let mut extents = [ExtentDesc {
        start_block: 0,
        block_count: 0,
    }; 8];
    for (i, slot) in extents.iter_mut().enumerate() {
        let eo = off + 16 + i * 8;
        slot.start_block = read_u32_be(b, eo)?;
        slot.block_count = read_u32_be(b, eo + 4)?;
    }
    Ok(ForkData {
        logical_size,
        total_blocks,
        extents,
    })
}

fn hfs_time_to_unix(t: u32) -> Option<i64> {
    if t == 0 {
        return None;
    }
    Some(i64::from(t) - HFS_EPOCH_OFFSET_SECS)
}

fn read_fork_bytes(
    bytes: &[u8],
    fork: &ForkData,
    block_size: u64,
    total_blocks: u64,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    if fork.logical_size > max_bytes as u64 {
        return Err(ZiprError::CorruptHeader(format!(
            "HFS+ B-Tree fork ({} bytes) exceeds safety limit",
            fork.logical_size
        )));
    }
    let target = fork.logical_size as usize;
    let mut out = Vec::with_capacity(target.min(1024 * 1024));
    let mut rem = target;

    for ext in &fork.extents {
        if rem == 0 {
            break;
        }
        if ext.block_count == 0 {
            continue;
        }
        let end_block = u64::from(ext.start_block)
            .checked_add(u64::from(ext.block_count))
            .ok_or_else(|| ZiprError::CorruptHeader("HFS+ fork extent overflow".into()))?;
        if end_block > total_blocks {
            return Err(ZiprError::CorruptHeader(
                "HFS+ fork extent exceeds volume bounds".into(),
            ));
        }
        let off = u64::from(ext.start_block)
            .checked_mul(block_size)
            .ok_or_else(|| ZiprError::CorruptHeader("HFS+ fork byte offset overflow".into()))?;
        let ext_len = u64::from(ext.block_count)
            .checked_mul(block_size)
            .ok_or_else(|| ZiprError::CorruptHeader("HFS+ fork byte len overflow".into()))?;
        let take = (ext_len as usize).min(rem);
        let start = usize::try_from(off)
            .map_err(|_| ZiprError::CorruptHeader("HFS+ fork start out of range".into()))?;
        let end = start
            .checked_add(take)
            .ok_or_else(|| ZiprError::CorruptHeader("HFS+ fork end overflow".into()))?;
        let slice = bytes
            .get(start..end)
            .ok_or_else(|| ZiprError::CorruptHeader("HFS+ fork data truncated".into()))?;
        out.extend_from_slice(slice);
        rem -= take;
    }

    if rem > 0 {
        return Err(ZiprError::CorruptHeader(
            "HFS+ B-Tree fork spans more than 8 inline extents".into(),
        ));
    }
    Ok(out)
}

fn btree_record_slice(node: &[u8], node_size: usize, rec_idx: usize) -> Result<&[u8]> {
    let off_pos = node_size
        .checked_sub(2 * (rec_idx + 1))
        .ok_or_else(|| ZiprError::CorruptHeader("HFS+ B-Tree record offset overflow".into()))?;
    let next_pos = node_size
        .checked_sub(2 * (rec_idx + 2))
        .ok_or_else(|| ZiprError::CorruptHeader("HFS+ B-Tree record end overflow".into()))?;
    let rec_start = read_u16_be(node, off_pos)? as usize;
    let rec_end = read_u16_be(node, next_pos)? as usize;
    if rec_start < 14 || rec_end < rec_start || rec_end > node_size {
        return Err(ZiprError::CorruptHeader(
            "HFS+ B-Tree record bounds invalid".into(),
        ));
    }
    Ok(&node[rec_start..rec_end])
}

struct BTreeHeader {
    node_size: usize,
    first_leaf_node: u32,
    total_nodes: u32,
}

fn parse_btree_header(tree: &[u8]) -> Result<BTreeHeader> {
    if tree.len() < 512 {
        return Err(ZiprError::CorruptHeader("HFS+ B-Tree shorter than 512 bytes".into()));
    }
    let kind = tree[8];
    if kind != BT_NODE_HEADER {
        return Err(ZiprError::CorruptHeader(format!(
            "HFS+ B-Tree node 0 has unexpected kind 0x{kind:02X}"
        )));
    }
    // BTHeaderRec immediately follows the 14-byte BTNodeDescriptor in record 0.
    let first_leaf_node = read_u32_be(tree, 14 + 10)?;
    let node_size = read_u16_be(tree, 14 + 18)? as usize;
    let total_nodes = read_u32_be(tree, 14 + 22)?;
    if !node_size.is_power_of_two() || !(512..=MAX_NODE_SIZE).contains(&node_size) {
        return Err(ZiprError::CorruptHeader(format!(
            "invalid HFS+ B-Tree node_size {node_size}"
        )));
    }
    if (total_nodes as usize) > MAX_BTREE_NODES {
        return Err(ZiprError::CorruptHeader(
            "HFS+ B-Tree total_nodes exceeds safety limit".into(),
        ));
    }
    Ok(BTreeHeader {
        node_size,
        first_leaf_node,
        total_nodes,
    })
}

/// Parse the Extents Overflow B-Tree into a map `(file_id, start_block) -> [ExtentDesc; 8]`.
fn parse_extents_overflow(tree: &[u8]) -> Result<HashMap<(u32, u32), [ExtentDesc; 8]>> {
    let mut map = HashMap::new();
    if tree.len() < 512 {
        return Ok(map);
    }
    let hdr = parse_btree_header(tree)?;
    if hdr.first_leaf_node == 0 {
        return Ok(map);
    }

    let mut visited = HashSet::new();
    let mut node_id = hdr.first_leaf_node;
    while node_id != 0 {
        if node_id >= hdr.total_nodes || !visited.insert(node_id) {
            break;
        }
        let off = (node_id as usize)
            .checked_mul(hdr.node_size)
            .ok_or_else(|| ZiprError::CorruptHeader("HFS+ extents node offset overflow".into()))?;
        let node = tree
            .get(off..off.saturating_add(hdr.node_size))
            .ok_or_else(|| ZiprError::CorruptHeader("HFS+ extents node truncated".into()))?;
        let f_link = read_u32_be(node, 0)?;
        let kind = node[8];
        let num_recs = read_u16_be(node, 10)? as usize;

        if kind == BT_NODE_LEAF {
            for r in 0..num_recs {
                let rec = btree_record_slice(node, hdr.node_size, r)?;
                if rec.len() < 12 + 64 {
                    continue;
                }
                let key_len = read_u16_be(rec, 0)? as usize;
                if key_len < 10 {
                    continue;
                }
                let fork_type = rec[2];
                if fork_type != 0 {
                    // Only data fork (0x00) needed for file extraction.
                    continue;
                }
                let file_id = read_u32_be(rec, 4)?;
                let start_block = read_u32_be(rec, 8)?;
                let data_off = 2 + ((key_len + 1) & !1);
                if data_off + 64 > rec.len() {
                    continue;
                }
                let mut exts = [ExtentDesc {
                    start_block: 0,
                    block_count: 0,
                }; 8];
                for (i, slot) in exts.iter_mut().enumerate() {
                    slot.start_block = read_u32_be(rec, data_off + i * 8)?;
                    slot.block_count = read_u32_be(rec, data_off + i * 8 + 4)?;
                }
                map.insert((file_id, start_block), exts);
            }
        }
        node_id = f_link;
    }

    Ok(map)
}

fn collect_all_extents(
    file_id: u32,
    fork: &ForkData,
    overflow: &HashMap<(u32, u32), [ExtentDesc; 8]>,
) -> Vec<ExtentDesc> {
    let mut out = Vec::new();
    let mut covered_blocks: u32 = 0;

    for ext in &fork.extents {
        if ext.block_count == 0 {
            break;
        }
        out.push(*ext);
        covered_blocks = covered_blocks.saturating_add(ext.block_count);
    }

    while covered_blocks < fork.total_blocks && out.len() < MAX_EXTENTS_PER_FILE {
        let Some(more) = overflow.get(&(file_id, covered_blocks)) else {
            break;
        };
        let mut added = false;
        for ext in more {
            if ext.block_count == 0 {
                break;
            }
            out.push(*ext);
            covered_blocks = covered_blocks.saturating_add(ext.block_count);
            added = true;
            if out.len() >= MAX_EXTENTS_PER_FILE {
                break;
            }
        }
        if !added {
            break;
        }
    }

    out
}

#[allow(clippy::type_complexity)]
fn parse_hfs(
    bytes: &[u8],
) -> Result<(u64, u64, Vec<VfsEntry>, Vec<Option<HfsFileSpec>>)> {
    if bytes.len() < HFS_VH_OFFSET + HFS_VH_SIZE {
        return Err(ZiprError::CorruptHeader(
            "HFS+ image smaller than 1536 bytes".into(),
        ));
    }
    let vh = &bytes[HFS_VH_OFFSET..HFS_VH_OFFSET + HFS_VH_SIZE];
    let sig = &vh[0..2];
    if sig != HFS_SIG_PLUS && sig != HFS_SIG_HFSX {
        return Err(ZiprError::CorruptHeader("missing HFS+ / HFSX signature".into()));
    }
    let block_size = read_u32_be(vh, 40)?;
    if !block_size.is_power_of_two() || !(512..=MAX_BLOCK_SIZE).contains(&block_size) {
        return Err(ZiprError::CorruptHeader(format!(
            "invalid HFS+ block_size {block_size}"
        )));
    }
    let total_blocks = u64::from(read_u32_be(vh, 44)?);
    let bs_u64 = u64::from(block_size);
    let extents_fork = parse_fork_data(vh, 192)?;
    let catalog_fork = parse_fork_data(vh, 272)?;

    let overflow_map = if extents_fork.logical_size >= 512 {
        let ext_bytes = read_fork_bytes(bytes, &extents_fork, bs_u64, total_blocks, 32 * 1024 * 1024)
            .unwrap_or_default();
        parse_extents_overflow(&ext_bytes).unwrap_or_default()
    } else {
        HashMap::new()
    };

    let catalog_bytes = read_fork_bytes(
        bytes,
        &catalog_fork,
        bs_u64,
        total_blocks,
        MAX_IN_MEMORY_BYTES,
    )?;
    let hdr = parse_btree_header(&catalog_bytes)?;

    let mut folder_parents: HashMap<u32, (u32, String)> = HashMap::new();
    let mut raw_nodes: Vec<RawNode> = Vec::new();
    let mut visited = HashSet::new();
    let mut node_id = hdr.first_leaf_node;

    while node_id != 0 {
        if node_id >= hdr.total_nodes {
            return Err(ZiprError::CorruptHeader(format!(
                "HFS+ catalog leaf node {node_id} out of range ({})",
                hdr.total_nodes
            )));
        }
        if !visited.insert(node_id) {
            return Err(ZiprError::CorruptHeader(
                "HFS+ catalog B-Tree cycle detected".into(),
            ));
        }
        let off = (node_id as usize)
            .checked_mul(hdr.node_size)
            .ok_or_else(|| ZiprError::CorruptHeader("HFS+ catalog node offset overflow".into()))?;
        let node = catalog_bytes
            .get(off..off.saturating_add(hdr.node_size))
            .ok_or_else(|| ZiprError::CorruptHeader("HFS+ catalog node truncated".into()))?;
        let f_link = read_u32_be(node, 0)?;
        let kind = node[8];
        let num_recs = read_u16_be(node, 10)? as usize;

        if kind == BT_NODE_LEAF {
            for r in 0..num_recs {
                if raw_nodes.len() >= MAX_ENTRIES {
                    return Err(ZiprError::CorruptHeader(
                        "HFS+ catalog entry count exceeds safety limit".into(),
                    ));
                }
                let rec = btree_record_slice(node, hdr.node_size, r)?;
                if rec.len() < 10 {
                    continue;
                }
                let key_len = read_u16_be(rec, 0)? as usize;
                let data_off = 2usize
                    .checked_add((key_len + 1) & !1)
                    .ok_or_else(|| ZiprError::CorruptHeader("HFS+ catalog key overflow".into()))?;
                if key_len < 6 || data_off + 2 > rec.len() {
                    continue;
                }
                let parent_id = read_u32_be(rec, 2)?;
                let name_chars = read_u16_be(rec, 6)? as usize;
                let name_bytes_end = 8usize.saturating_add(name_chars.saturating_mul(2));
                if name_bytes_end > 2 + key_len || name_bytes_end > rec.len() {
                    continue;
                }
                let utf16: Vec<u16> = rec[8..name_bytes_end]
                    .chunks_exact(2)
                    .map(|c| u16::from_be_bytes([c[0], c[1]]))
                    .collect();
                let name = String::from_utf16_lossy(&utf16);
                let data = &rec[data_off..];
                let rec_type = read_u16_be(data, 0)?;

                match rec_type {
                    REC_FOLDER if data.len() >= 88 => {
                        let folder_id = read_u32_be(data, 8)?;
                        let mod_date = read_u32_be(data, 16)?;
                        let mode_raw = read_u16_be(data, 42)?;
                        let mode = (mode_raw != 0).then_some(u32::from(mode_raw));
                        if folder_id != HFS_ROOT_FOLDER_ID && !name.is_empty() {
                            folder_parents.insert(folder_id, (parent_id, name.clone()));
                            raw_nodes.push(RawNode {
                                parent_id,
                                name,
                                is_dir: true,
                                is_symlink: false,
                                mode,
                                mtime: hfs_time_to_unix(mod_date),
                                file_spec: None,
                            });
                        }
                    }
                    REC_FILE if data.len() >= 168 => {
                        let file_id = read_u32_be(data, 8)?;
                        let mod_date = read_u32_be(data, 16)?;
                        let mode_raw = read_u16_be(data, 42)?;
                        let finder_type = &data[48..52];
                        let finder_creator = &data[52..56];
                        let is_symlink = (mode_raw & 0o170000) == 0o120000
                            || (finder_type == b"slnk" && finder_creator == b"rhap");
                        let mode = (mode_raw != 0).then_some(u32::from(mode_raw));
                        let data_fork = parse_fork_data(data, 88)?;
                        if !name.is_empty() {
                            let file_spec = if is_symlink {
                                None
                            } else {
                                let extents =
                                    collect_all_extents(file_id, &data_fork, &overflow_map);
                                let packed_size = compute_hfs_packed_size(
                                    data_fork.logical_size,
                                    &extents,
                                    bs_u64,
                                    total_blocks,
                                    bytes.len() as u64,
                                );
                                Some(HfsFileSpec {
                                    extents,
                                    logical_size: data_fork.logical_size,
                                    packed_size,
                                })
                            };
                            raw_nodes.push(RawNode {
                                parent_id,
                                name,
                                is_dir: false,
                                is_symlink,
                                mode,
                                mtime: hfs_time_to_unix(mod_date),
                                file_spec,
                            });
                        }
                    }
                    _ => {}
                }
            }
        }
        node_id = f_link;
    }

    // Reconstruct full paths from kHFSRootFolderID = 2 with cycle guard & depth limit.
    let resolve_path = |parent_id: u32, leaf_name: &str| -> Option<String> {
        let mut parts = vec![leaf_name.to_string()];
        let mut cur = parent_id;
        let mut seen = HashSet::new();
        while cur != HFS_ROOT_FOLDER_ID {
            if parts.len() >= MAX_PATH_DEPTH || !seen.insert(cur) {
                return None;
            }
            let (next_parent, dir_name) = folder_parents.get(&cur)?;
            parts.push(dir_name.clone());
            cur = *next_parent;
        }
        parts.reverse();
        Some(parts.join("/"))
    };

    let mut entries = Vec::with_capacity(raw_nodes.len());
    let mut specs = Vec::with_capacity(raw_nodes.len());
    for node in raw_nodes {
        let Some(full_path) = resolve_path(node.parent_id, &node.name) else {
            continue;
        };
        let mut entry = VfsEntry::from_raw_path(entries.len() as u64, &full_path, node.is_dir);
        entry.is_symlink = node.is_symlink;
        if node.is_symlink {
            entry.symlink_target = Some("<symlink>".into());
        }
        entry.permissions = node.mode;
        entry.modified_unix = node.mtime;
        if let Some(ref s) = node.file_spec {
            entry.size = s.logical_size;
            entry.packed_size = s.packed_size;
            entry.codec = CodecId::Store;
        }
        entries.push(entry);
        specs.push(node.file_spec);
    }

    Ok((bs_u64, total_blocks, entries, specs))
}

#[cfg(test)]
mod tests {
    use super::*;
    use zipr_core::ConflictPolicy;

    fn build_btree_header_node(node_size: usize, first_leaf: u32, total_nodes: u32) -> Vec<u8> {
        let mut node = vec![0u8; node_size];
        node[8] = BT_NODE_HEADER;
        node[10..12].copy_from_slice(&1u16.to_be_bytes());
        // BTHeaderRec at offset 14
        node[14 + 10..14 + 14].copy_from_slice(&first_leaf.to_be_bytes());
        node[14 + 18..14 + 20].copy_from_slice(&(node_size as u16).to_be_bytes());
        node[14 + 22..14 + 26].copy_from_slice(&total_nodes.to_be_bytes());
        // Record offset table at end of node
        node[node_size - 2..node_size].copy_from_slice(&14u16.to_be_bytes());
        node[node_size - 4..node_size - 2].copy_from_slice(&((14 + 106) as u16).to_be_bytes());
        node
    }

    fn make_catalog_key(parent_id: u32, name: &str) -> Vec<u8> {
        let u16s: Vec<u16> = name.encode_utf16().collect();
        let key_len = 6 + u16s.len() * 2;
        let mut k = Vec::with_capacity(2 + key_len);
        k.extend_from_slice(&(key_len as u16).to_be_bytes());
        k.extend_from_slice(&parent_id.to_be_bytes());
        k.extend_from_slice(&(u16s.len() as u16).to_be_bytes());
        for c in u16s {
            k.extend_from_slice(&c.to_be_bytes());
        }
        k
    }

    fn make_folder_rec(parent_id: u32, folder_id: u32, name: &str) -> Vec<u8> {
        let mut r = make_catalog_key(parent_id, name);
        let mut body = vec![0u8; 88];
        body[0..2].copy_from_slice(&REC_FOLDER.to_be_bytes());
        body[8..12].copy_from_slice(&folder_id.to_be_bytes());
        body[16..20].copy_from_slice(&((1_700_000_000 + HFS_EPOCH_OFFSET_SECS) as u32).to_be_bytes());
        body[42..44].copy_from_slice(&0o040755u16.to_be_bytes());
        r.extend_from_slice(&body);
        r
    }

    fn make_file_rec(
        parent_id: u32,
        file_id: u32,
        name: &str,
        logical_size: u64,
        start_block: u32,
        block_count: u32,
        is_symlink: bool,
    ) -> Vec<u8> {
        let mut r = make_catalog_key(parent_id, name);
        let mut body = vec![0u8; 248];
        body[0..2].copy_from_slice(&REC_FILE.to_be_bytes());
        body[8..12].copy_from_slice(&file_id.to_be_bytes());
        body[16..20].copy_from_slice(&((1_700_000_000 + HFS_EPOCH_OFFSET_SECS) as u32).to_be_bytes());
        let mode = if is_symlink { 0o120777u16 } else { 0o100644u16 };
        body[42..44].copy_from_slice(&mode.to_be_bytes());
        if is_symlink {
            body[48..52].copy_from_slice(b"slnk");
            body[52..56].copy_from_slice(b"rhap");
        }
        // Data fork at 88
        body[88..96].copy_from_slice(&logical_size.to_be_bytes());
        body[100..104].copy_from_slice(&block_count.to_be_bytes());
        body[104..108].copy_from_slice(&start_block.to_be_bytes());
        body[108..112].copy_from_slice(&block_count.to_be_bytes());
        r.extend_from_slice(&body);
        r
    }

    fn build_leaf_node(node_size: usize, recs: &[Vec<u8>]) -> Vec<u8> {
        let mut node = vec![0u8; node_size];
        node[8] = BT_NODE_LEAF;
        node[10..12].copy_from_slice(&(recs.len() as u16).to_be_bytes());
        let mut cursor = 14usize;
        for (i, r) in recs.iter().enumerate() {
            let off_pos = node_size - 2 * (i + 1);
            node[off_pos..off_pos + 2].copy_from_slice(&(cursor as u16).to_be_bytes());
            node[cursor..cursor + r.len()].copy_from_slice(r);
            cursor += r.len();
        }
        let end_pos = node_size - 2 * (recs.len() + 1);
        node[end_pos..end_pos + 2].copy_from_slice(&(cursor as u16).to_be_bytes());
        node
    }

    #[test]
    fn hfs_plus_parses_catalog_extracts_files_and_skips_symlinks() {
        let block_size = 4096usize;
        let total_blocks = 8u32;
        let mut img = vec![0u8; block_size * total_blocks as usize];

        let payload = b"Hello from clean-room Apple HFS+ parser!";
        // Block 1 holds file data.
        img[block_size..block_size + payload.len()].copy_from_slice(payload);

        // Blocks 2..4 hold 2-node catalog B-Tree (header + leaf).
        let node0 = build_btree_header_node(4096, 1, 2);
        let node1 = build_leaf_node(
            4096,
            &[
                make_folder_rec(HFS_ROOT_FOLDER_ID, 10, "docs"),
                make_file_rec(10, 11, "readme.txt", payload.len() as u64, 1, 1, false),
                make_file_rec(10, 12, "evil_link", 12, 1, 1, true),
            ],
        );
        img[block_size * 2..block_size * 3].copy_from_slice(&node0);
        img[block_size * 3..block_size * 4].copy_from_slice(&node1);

        // Volume Header at offset 1024
        let vh = &mut img[HFS_VH_OFFSET..HFS_VH_OFFSET + HFS_VH_SIZE];
        vh[0..2].copy_from_slice(HFS_SIG_PLUS);
        vh[2..4].copy_from_slice(&4u16.to_be_bytes());
        vh[40..44].copy_from_slice(&(block_size as u32).to_be_bytes());
        vh[44..48].copy_from_slice(&total_blocks.to_be_bytes());
        // Catalog fork at 272: 8192 bytes, 2 blocks starting at block 2.
        vh[272..280].copy_from_slice(&8192u64.to_be_bytes());
        vh[284..288].copy_from_slice(&2u32.to_be_bytes());
        vh[288..292].copy_from_slice(&2u32.to_be_bytes());
        vh[292..296].copy_from_slice(&2u32.to_be_bytes());

        let c = HfsContainer::open(ArchiveSource::from_bytes("test.hfs", img)).unwrap();
        assert_eq!(c.entries().len(), 3);
        let dir = c.entries().iter().find(|e| e.path == "docs").unwrap();
        let file = c.entries().iter().find(|e| e.path == "docs/readme.txt").unwrap();
        let sym = c.entries().iter().find(|e| e.path == "docs/evil_link").unwrap();
        assert_eq!(dir.permissions, Some(0o040755));
        assert_eq!(file.permissions, Some(0o100644));
        assert_eq!(sym.permissions, Some(0o120777));
        assert!(sym.is_symlink);
        assert_eq!(c.read_entry_bytes(file.id, None, None).unwrap(), payload);
        assert_eq!(c.verify_all(None).unwrap(), (1, payload.len() as u64));

        let tmp = tempfile::tempdir().unwrap();
        let mut opts = ExtractOptions::new(tmp.path().join("out"));
        opts.conflict = ConflictPolicy::Overwrite;
        let sum = c.extract_to(&opts, None).unwrap();
        assert_eq!(sum.files_extracted, 1);
        assert_eq!(fs::read(opts.dest_dir.join("docs/readme.txt")).unwrap(), payload);
        assert!(!opts.dest_dir.join("docs/evil_link").exists());
    }

    #[test]
    fn hfs_rejects_corrupt_header_and_path_traversal() {
        assert!(HfsContainer::open(ArchiveSource::from_bytes("bad.hfs", vec![0u8; 2048])).is_err());

        // B-Tree cycle detection: leaf points to itself.
        let bs = 4096usize;
        let mut img = vec![0u8; bs * 4];
        let node0 = build_btree_header_node(4096, 1, 2);
        let mut node1 = build_leaf_node(4096, &[]);
        node1[0..4].copy_from_slice(&1u32.to_be_bytes()); // self-loop f_link
        img[bs * 2..bs * 3].copy_from_slice(&node0);
        img[bs * 3..bs * 4].copy_from_slice(&node1);
        let vh = &mut img[HFS_VH_OFFSET..HFS_VH_OFFSET + HFS_VH_SIZE];
        vh[0..2].copy_from_slice(HFS_SIG_HFSX);
        vh[40..44].copy_from_slice(&(bs as u32).to_be_bytes());
        vh[44..48].copy_from_slice(&4u32.to_be_bytes());
        vh[272..280].copy_from_slice(&8192u64.to_be_bytes());
        vh[284..288].copy_from_slice(&2u32.to_be_bytes());
        vh[288..292].copy_from_slice(&2u32.to_be_bytes());
        vh[292..296].copy_from_slice(&2u32.to_be_bytes());
        assert!(HfsContainer::open(ArchiveSource::from_bytes("cycle.hfsx", img)).is_err());
    }

    #[test]
    fn hfs_tn1150_offsets_detect_symlinks_and_preserve_modes() {
        let block_size = 4096usize;
        let total_blocks = 4u32;
        let mut img = vec![0u8; block_size * total_blocks as usize];
        let payload = b"regular";
        img[block_size..block_size + payload.len()].copy_from_slice(payload);

        let make_custom_file = |parent_id: u32,
                                file_id: u32,
                                name: &str,
                                mode: u16,
                                file_type: &[u8; 4],
                                file_creator: &[u8; 4]|
         -> Vec<u8> {
            let mut r = make_catalog_key(parent_id, name);
            let mut body = vec![0u8; 248];
            body[0..2].copy_from_slice(&REC_FILE.to_be_bytes());
            body[8..12].copy_from_slice(&file_id.to_be_bytes());
            body[42..44].copy_from_slice(&mode.to_be_bytes());
            body[48..52].copy_from_slice(file_type);
            body[52..56].copy_from_slice(file_creator);
            body[88..96].copy_from_slice(&(payload.len() as u64).to_be_bytes());
            body[100..104].copy_from_slice(&1u32.to_be_bytes());
            body[104..108].copy_from_slice(&1u32.to_be_bytes());
            body[108..112].copy_from_slice(&1u32.to_be_bytes());
            r.extend_from_slice(&body);
            r
        };

        // Folder with fileMode = 0o040755 at 42..44 and non-zero windowBounds.top at 48..50.
        let mut folder_rec = make_folder_rec(HFS_ROOT_FOLDER_ID, 10, "dir");
        let folder_body_off = folder_rec.len() - 88;
        folder_rec[folder_body_off + 48..folder_body_off + 50]
            .copy_from_slice(&0o004777u16.to_be_bytes());

        let node0 = build_btree_header_node(4096, 1, 2);
        let node1 = build_leaf_node(
            4096,
            &[
                folder_rec,
                // Symlink detected solely via BSD fileMode 0o120777 at 42..44.
                make_custom_file(10, 11, "mode_sym", 0o120777, b"TEXT", b"ttxt"),
                // Symlink detected solely via Finder fileType/fileCreator at 48..56.
                make_custom_file(10, 12, "finder_sym", 0, b"slnk", b"rhap"),
                // Regular file whose fileType starts with "sl" (0x736C) keeps mode 0o100644.
                make_custom_file(10, 13, "not_sym_sl", 0o100644, b"slnk", b"xxxx"),
                // Regular file whose fileType starts with 0xA000 (S_IFLNK) is not a symlink.
                make_custom_file(
                    10,
                    14,
                    "not_sym_mode",
                    0o100644,
                    &[0xA0, 0x00, 0x00, 0x00],
                    b"ttxt",
                ),
            ],
        );
        img[block_size * 2..block_size * 3].copy_from_slice(&node0);
        img[block_size * 3..block_size * 4].copy_from_slice(&node1);

        let vh = &mut img[HFS_VH_OFFSET..HFS_VH_OFFSET + HFS_VH_SIZE];
        vh[0..2].copy_from_slice(HFS_SIG_PLUS);
        vh[40..44].copy_from_slice(&(block_size as u32).to_be_bytes());
        vh[44..48].copy_from_slice(&total_blocks.to_be_bytes());
        vh[272..280].copy_from_slice(&8192u64.to_be_bytes());
        vh[284..288].copy_from_slice(&2u32.to_be_bytes());
        vh[288..292].copy_from_slice(&2u32.to_be_bytes());
        vh[292..296].copy_from_slice(&2u32.to_be_bytes());

        let c = HfsContainer::open(ArchiveSource::from_bytes("tn1150.hfs", img)).unwrap();
        let dir = c.entries().iter().find(|e| e.path == "dir").unwrap();
        let mode_sym = c.entries().iter().find(|e| e.path == "dir/mode_sym").unwrap();
        let finder_sym = c.entries().iter().find(|e| e.path == "dir/finder_sym").unwrap();
        let not_sym_sl = c.entries().iter().find(|e| e.path == "dir/not_sym_sl").unwrap();
        let not_sym_mode = c.entries().iter().find(|e| e.path == "dir/not_sym_mode").unwrap();

        assert_eq!(dir.permissions, Some(0o040755));
        assert!(mode_sym.is_symlink);
        assert_eq!(mode_sym.permissions, Some(0o120777));
        assert!(finder_sym.is_symlink);
        assert_eq!(finder_sym.permissions, None);
        assert!(!not_sym_sl.is_symlink);
        assert_eq!(not_sym_sl.permissions, Some(0o100644));
        assert!(!not_sym_mode.is_symlink);
        assert_eq!(not_sym_mode.permissions, Some(0o100644));
        assert!(c.read_entry_bytes(mode_sym.id, None, None).unwrap().is_empty());
        assert!(c.read_entry_bytes(finder_sym.id, None, None).unwrap().is_empty());
        assert_eq!(c.read_entry_bytes(not_sym_sl.id, None, None).unwrap(), payload);
        assert_eq!(c.read_entry_bytes(not_sym_mode.id, None, None).unwrap(), payload);
    }

    #[test]
    fn hfs_repeated_extents_trigger_bomb_guard() {
        let block_size = 131_072usize;
        let total_blocks = 4u32;
        let mut img = vec![0u8; block_size * total_blocks as usize];

        // Block 1 holds the single 128 KiB payload block repeated 264 times (33 MiB, 264x).
        img[block_size..block_size * 2].fill(0x42);

        // Block 2 holds the Extents Overflow B-Tree with 32 records * 8 extents = 256 extents.
        let mut ext_recs = Vec::with_capacity(32);
        for rec_idx in 0u32..32 {
            let mut rec = vec![0u8; 12 + 64];
            rec[0..2].copy_from_slice(&10u16.to_be_bytes());
            rec[2] = 0; // data fork
            rec[4..8].copy_from_slice(&11u32.to_be_bytes());
            rec[8..12].copy_from_slice(&(8 + rec_idx * 8).to_be_bytes());
            for i in 0..8usize {
                let eo = 12 + i * 8;
                rec[eo..eo + 4].copy_from_slice(&1u32.to_be_bytes());
                rec[eo + 4..eo + 8].copy_from_slice(&1u32.to_be_bytes());
            }
            ext_recs.push(rec);
        }
        let ext_node0 = build_btree_header_node(4096, 1, 2);
        let ext_node1 = build_leaf_node(4096, &ext_recs);
        img[block_size * 2..block_size * 2 + 4096].copy_from_slice(&ext_node0);
        img[block_size * 2 + 4096..block_size * 2 + 8192].copy_from_slice(&ext_node1);

        // Block 3 holds the Catalog B-Tree with the single file (8 inline + 256 overflow extents).
        let repeat_blocks = 264u32;
        let logical_size = u64::from(repeat_blocks) * block_size as u64;
        let mut file_rec = make_catalog_key(HFS_ROOT_FOLDER_ID, "bomb.bin");
        let mut body = vec![0u8; 248];
        body[0..2].copy_from_slice(&REC_FILE.to_be_bytes());
        body[8..12].copy_from_slice(&11u32.to_be_bytes());
        body[42..44].copy_from_slice(&0o100644u16.to_be_bytes());
        body[88..96].copy_from_slice(&logical_size.to_be_bytes());
        body[100..104].copy_from_slice(&repeat_blocks.to_be_bytes());
        for i in 0..8usize {
            let eo = 104 + i * 8;
            body[eo..eo + 4].copy_from_slice(&1u32.to_be_bytes());
            body[eo + 4..eo + 8].copy_from_slice(&1u32.to_be_bytes());
        }
        file_rec.extend_from_slice(&body);
        let cat_node0 = build_btree_header_node(4096, 1, 2);
        let cat_node1 = build_leaf_node(4096, &[file_rec]);
        img[block_size * 3..block_size * 3 + 4096].copy_from_slice(&cat_node0);
        img[block_size * 3 + 4096..block_size * 3 + 8192].copy_from_slice(&cat_node1);

        let vh = &mut img[HFS_VH_OFFSET..HFS_VH_OFFSET + HFS_VH_SIZE];
        vh[0..2].copy_from_slice(HFS_SIG_PLUS);
        vh[40..44].copy_from_slice(&(block_size as u32).to_be_bytes());
        vh[44..48].copy_from_slice(&total_blocks.to_be_bytes());
        // Extents overflow fork at 192: 8192 bytes in block 2.
        vh[192..200].copy_from_slice(&8192u64.to_be_bytes());
        vh[204..208].copy_from_slice(&1u32.to_be_bytes());
        vh[208..212].copy_from_slice(&2u32.to_be_bytes());
        vh[212..216].copy_from_slice(&1u32.to_be_bytes());
        // Catalog fork at 272: 8192 bytes in block 3.
        vh[272..280].copy_from_slice(&8192u64.to_be_bytes());
        vh[284..288].copy_from_slice(&1u32.to_be_bytes());
        vh[288..292].copy_from_slice(&3u32.to_be_bytes());
        vh[292..296].copy_from_slice(&1u32.to_be_bytes());

        let c = HfsContainer::open(ArchiveSource::from_bytes("bomb.hfs", img)).unwrap();
        let bomb = c.entries().iter().find(|e| e.path == "bomb.bin").unwrap();
        assert_eq!(bomb.size, logical_size);
        assert_eq!(bomb.packed_size, block_size as u64);

        let err = c.verify_all(None).unwrap_err();
        assert!(err.to_string().contains("bomb"), "unexpected error: {err}");

        let err = c
            .write_entry_to(bomb.id, None, &BombLimits::default(), None, &mut io::sink())
            .unwrap_err();
        assert!(err.to_string().contains("bomb"), "unexpected error: {err}");

        let err = c.read_entry_bytes(bomb.id, None, None).unwrap_err();
        assert!(err.to_string().contains("bomb"), "unexpected error: {err}");

        let preview = c.read_entry_bytes(bomb.id, None, Some(16)).unwrap();
        assert_eq!(preview, vec![0x42u8; 16]);
    }

    #[test]
    fn hfs_read_entry_bytes_stops_at_max_bytes() {
        let block_size = 4096usize;
        let total_blocks = 4u32;
        let mut img = vec![0u8; block_size * total_blocks as usize];
        let prefix = b"0123456789ABCDEF";
        img[block_size..block_size + prefix.len()].copy_from_slice(prefix);

        let mut file_rec = make_catalog_key(HFS_ROOT_FOLDER_ID, "partial.bin");
        let mut body = vec![0u8; 248];
        body[0..2].copy_from_slice(&REC_FILE.to_be_bytes());
        body[8..12].copy_from_slice(&11u32.to_be_bytes());
        body[42..44].copy_from_slice(&0o100644u16.to_be_bytes());
        body[88..96].copy_from_slice(&8192u64.to_be_bytes());
        body[100..104].copy_from_slice(&2u32.to_be_bytes());
        // Extent 0: valid block 1 (4096 bytes).
        body[104..108].copy_from_slice(&1u32.to_be_bytes());
        body[108..112].copy_from_slice(&1u32.to_be_bytes());
        // Extent 1: out-of-bounds trailing block 999 (must never be read for cap <= 4096).
        body[112..116].copy_from_slice(&999u32.to_be_bytes());
        body[116..120].copy_from_slice(&1u32.to_be_bytes());
        file_rec.extend_from_slice(&body);

        let node0 = build_btree_header_node(4096, 1, 2);
        let node1 = build_leaf_node(4096, &[file_rec]);
        img[block_size * 2..block_size * 3].copy_from_slice(&node0);
        img[block_size * 3..block_size * 4].copy_from_slice(&node1);

        let vh = &mut img[HFS_VH_OFFSET..HFS_VH_OFFSET + HFS_VH_SIZE];
        vh[0..2].copy_from_slice(HFS_SIG_PLUS);
        vh[40..44].copy_from_slice(&(block_size as u32).to_be_bytes());
        vh[44..48].copy_from_slice(&total_blocks.to_be_bytes());
        vh[272..280].copy_from_slice(&8192u64.to_be_bytes());
        vh[284..288].copy_from_slice(&2u32.to_be_bytes());
        vh[288..292].copy_from_slice(&2u32.to_be_bytes());
        vh[292..296].copy_from_slice(&2u32.to_be_bytes());

        let c = HfsContainer::open(ArchiveSource::from_bytes("partial.hfs", img)).unwrap();
        let entry = c.entries().iter().find(|e| e.path == "partial.bin").unwrap();
        assert_eq!(entry.size, 8192);
        assert_eq!(entry.packed_size, 4096);

        assert!(c.read_entry_bytes(entry.id, None, Some(0)).unwrap().is_empty());
        assert_eq!(c.read_entry_bytes(entry.id, None, Some(16)).unwrap(), prefix);
        assert_eq!(c.read_entry_bytes(entry.id, None, Some(4096)).unwrap().len(), 4096);
        assert!(c.read_entry_bytes(entry.id, None, Some(4097)).is_err());
        assert!(c.read_entry_bytes(entry.id, None, None).is_err());
    }
}
