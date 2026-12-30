use std::collections::HashSet;
use std::fs;
use std::io::{self, BufWriter, Write};
use std::sync::atomic::Ordering;
use std::time::Instant;

use zipr_core::{
    ArchiveContainer, ArchiveSource, BombGuard, CodecId, DropCacheBufWriter, ExtractOptions,
    ExtractSummary, FormatId, ProgressUpdate, Result, VfsEntry, ZiprError,
    open_target_for_policy_checked, prepare_extract_targets, set_file_mtime_safe,
    set_file_permissions_safe,
};

const EXT_SUPERBLOCK_OFFSET: usize = 1024;
const EXT_SUPERBLOCK_SIZE: usize = 1024;
const EXT_SUPER_MAGIC: u16 = 0xEF53;
const EXT_ROOT_INO: u32 = 2;
const EXT_INCOMPAT_64BIT: u32 = 0x80;
const EXT4_EXTENTS_FL: u32 = 0x0008_0000;
const EXT4_EXTENT_MAGIC: u16 = 0xF30A;
const EXT_S_IFMT: u16 = 0xF000;
const EXT_S_IFDIR: u16 = 0x4000;
const EXT_S_IFREG: u16 = 0x8000;
const EXT_S_IFLNK: u16 = 0xA000;
const EXT_MAX_DEPTH: usize = 64;
const EXT_MAX_ENTRIES: usize = 250_000;
const EXT_MAX_EXTENT_DEPTH: u16 = 5;
const MAX_DISK_IN_MEMORY_BYTES: usize = 256 * 1024 * 1024;
const STREAM_ZERO_BUF_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, Copy)]
struct ExtSuperblock {
    inodes_count: u32,
    blocks_count: u64,
    first_data_block: u32,
    block_size: usize,
    inodes_per_group: u32,
    inode_size: usize,
    desc_size: usize,
    incompat_64bit: bool,
    gdt_offset: usize,
}

#[derive(Debug, Clone)]
struct ExtInode {
    mode: u16,
    size: u64,
    mtime: i64,
    flags: u32,
    i_block: [u8; 60],
}

#[derive(Debug, Clone, Copy)]
enum BlockRun {
    Data { phys_block: u64, count: u64 },
    Sparse { count: u64 },
}

fn parse_superblock(bytes: &[u8]) -> Result<ExtSuperblock> {
    if bytes.len() < EXT_SUPERBLOCK_OFFSET + EXT_SUPERBLOCK_SIZE {
        return Err(ZiprError::CorruptHeader(
            "EXT image too small for superblock at offset 1024".into(),
        ));
    }
    let sb = &bytes[EXT_SUPERBLOCK_OFFSET..EXT_SUPERBLOCK_OFFSET + EXT_SUPERBLOCK_SIZE];
    let magic = u16::from_le_bytes([sb[56], sb[57]]);
    if magic != EXT_SUPER_MAGIC {
        return Err(ZiprError::CorruptHeader(format!(
            "invalid EXT superblock magic 0x{magic:04x} (expected 0xEF53)"
        )));
    }
    let inodes_count = u32::from_le_bytes(sb[0..4].try_into().expect("4"));
    let blocks_count_lo = u32::from_le_bytes(sb[4..8].try_into().expect("4"));
    let first_data_block = u32::from_le_bytes(sb[20..24].try_into().expect("4"));
    let log_block_size = u32::from_le_bytes(sb[24..28].try_into().expect("4"));
    if log_block_size > 6 {
        return Err(ZiprError::CorruptHeader(format!(
            "invalid EXT s_log_block_size {log_block_size} (must be <= 6)"
        )));
    }
    let block_size = 1024usize
        .checked_shl(log_block_size)
        .ok_or_else(|| ZiprError::CorruptHeader("EXT block size overflow".into()))?;
    let blocks_per_group = u32::from_le_bytes(sb[32..36].try_into().expect("4"));
    let inodes_per_group = u32::from_le_bytes(sb[40..44].try_into().expect("4"));
    if inodes_count == 0 || blocks_per_group == 0 || inodes_per_group == 0 {
        return Err(ZiprError::CorruptHeader(
            "EXT superblock has zero inode/group counts".into(),
        ));
    }
    let rev_level = u32::from_le_bytes(sb[76..80].try_into().expect("4"));
    let inode_size = if rev_level == 0 {
        128usize
    } else {
        let s = u16::from_le_bytes([sb[88], sb[89]]) as usize;
        if !(128..=4096).contains(&s) || !s.is_power_of_two() {
            return Err(ZiprError::CorruptHeader(format!(
                "invalid EXT s_inode_size {s} (must be power of two in 128..=4096)"
            )));
        }
        s
    };
    let feature_incompat = u32::from_le_bytes(sb[96..100].try_into().expect("4"));
    let incompat_64bit = (feature_incompat & EXT_INCOMPAT_64BIT) != 0;
    let desc_size = if incompat_64bit {
        let raw = u16::from_le_bytes([sb[254], sb[255]]) as usize;
        if raw >= 64 {
            if raw > 1024 || !raw.is_power_of_two() {
                return Err(ZiprError::CorruptHeader(format!(
                    "invalid EXT 64-bit s_desc_size {raw}"
                )));
            }
            raw
        } else {
            64
        }
    } else {
        32
    };
    let blocks_count = if incompat_64bit {
        let hi = u32::from_le_bytes(sb[336..340].try_into().expect("4")) as u64;
        (hi << 32) | (blocks_count_lo as u64)
    } else {
        blocks_count_lo as u64
    };
    if blocks_count == 0 {
        return Err(ZiprError::CorruptHeader("EXT s_blocks_count is zero".into()));
    }
    let gdt_block = if block_size == 1024 { 2usize } else { 1usize };
    let gdt_offset = gdt_block
        .checked_mul(block_size)
        .ok_or_else(|| ZiprError::CorruptHeader("EXT GDT offset overflow".into()))?;
    if gdt_offset >= bytes.len() {
        return Err(ZiprError::CorruptHeader(
            "EXT block group descriptor table out of bounds".into(),
        ));
    }

    Ok(ExtSuperblock {
        inodes_count,
        blocks_count,
        first_data_block,
        block_size,
        inodes_per_group,
        inode_size,
        desc_size,
        incompat_64bit,
        gdt_offset,
    })
}

fn read_block_slice<'a>(bytes: &'a [u8], sb: &ExtSuperblock, block_num: u64) -> Result<&'a [u8]> {
    if block_num >= sb.blocks_count {
        return Err(ZiprError::CorruptHeader(format!(
            "EXT block {block_num} exceeds s_blocks_count {}",
            sb.blocks_count
        )));
    }
    let off = usize::try_from(block_num)
        .ok()
        .and_then(|b| b.checked_mul(sb.block_size))
        .ok_or_else(|| ZiprError::CorruptHeader("EXT block byte offset overflow".into()))?;
    let end = off
        .checked_add(sb.block_size)
        .ok_or_else(|| ZiprError::CorruptHeader("EXT block byte end overflow".into()))?;
    if end > bytes.len() {
        return Err(ZiprError::CorruptHeader(format!(
            "EXT block {block_num} out of bounds for image length {}",
            bytes.len()
        )));
    }
    Ok(&bytes[off..end])
}

fn read_inode_table_block(bytes: &[u8], sb: &ExtSuperblock, group: u32) -> Result<u64> {
    let g_off = (group as usize)
        .checked_mul(sb.desc_size)
        .and_then(|rel| sb.gdt_offset.checked_add(rel))
        .ok_or_else(|| ZiprError::CorruptHeader("EXT group descriptor offset overflow".into()))?;
    let g_end = g_off
        .checked_add(sb.desc_size)
        .ok_or_else(|| ZiprError::CorruptHeader("EXT group descriptor end overflow".into()))?;
    if g_end > bytes.len() {
        return Err(ZiprError::CorruptHeader(format!(
            "EXT group descriptor {group} out of bounds"
        )));
    }
    let d = &bytes[g_off..g_end];
    let lo = u32::from_le_bytes(d[8..12].try_into().expect("4")) as u64;
    let hi = if sb.incompat_64bit && sb.desc_size >= 64 {
        u32::from_le_bytes(d[40..44].try_into().expect("4")) as u64
    } else {
        0
    };
    let table_blk = (hi << 32) | lo;
    if table_blk == 0 || table_blk >= sb.blocks_count {
        return Err(ZiprError::CorruptHeader(format!(
            "EXT group {group} inode table block {table_blk} out of bounds"
        )));
    }
    Ok(table_blk)
}

fn read_inode(bytes: &[u8], sb: &ExtSuperblock, ino: u32) -> Result<ExtInode> {
    if ino == 0 || ino > sb.inodes_count {
        return Err(ZiprError::CorruptHeader(format!(
            "EXT inode number {ino} out of range 1..={}",
            sb.inodes_count
        )));
    }
    let rel = ino - 1;
    let group = rel / sb.inodes_per_group;
    let idx = rel % sb.inodes_per_group;
    let table_blk = read_inode_table_block(bytes, sb, group)?;
    let off = usize::try_from(table_blk)
        .ok()
        .and_then(|b| b.checked_mul(sb.block_size))
        .and_then(|base| (idx as usize).checked_mul(sb.inode_size).and_then(|r| base.checked_add(r)))
        .ok_or_else(|| ZiprError::CorruptHeader("EXT inode offset overflow".into()))?;
    let end = off
        .checked_add(sb.inode_size)
        .ok_or_else(|| ZiprError::CorruptHeader("EXT inode end overflow".into()))?;
    if end > bytes.len() || sb.inode_size < 128 {
        return Err(ZiprError::CorruptHeader(format!(
            "EXT inode {ino} out of bounds"
        )));
    }
    let raw = &bytes[off..end];
    let mode = u16::from_le_bytes([raw[0], raw[1]]);
    let size_lo = u32::from_le_bytes(raw[4..8].try_into().expect("4")) as u64;
    let mtime = u32::from_le_bytes(raw[16..20].try_into().expect("4")) as i64;
    let flags = u32::from_le_bytes(raw[32..36].try_into().expect("4"));
    let mut i_block = [0u8; 60];
    i_block.copy_from_slice(&raw[40..100]);
    let size_high = if (mode & EXT_S_IFMT) == EXT_S_IFREG {
        u32::from_le_bytes(raw[108..112].try_into().expect("4")) as u64
    } else {
        0
    };
    let size = (size_high << 32) | size_lo;
    Ok(ExtInode {
        mode,
        size,
        mtime,
        flags,
        i_block,
    })
}

fn push_run(runs: &mut Vec<BlockRun>, run: BlockRun) {
    match (runs.last_mut(), run) {
        (Some(BlockRun::Sparse { count: c }), BlockRun::Sparse { count: add }) => {
            *c = c.saturating_add(add);
        }
        (
            Some(BlockRun::Data {
                phys_block: p,
                count: c,
            }),
            BlockRun::Data {
                phys_block: p2,
                count: add,
            },
        ) if p.saturating_add(*c) == p2 => {
            *c = c.saturating_add(add);
        }
        (_, other) => runs.push(other),
    }
}

fn collect_extent_node(
    bytes: &[u8],
    sb: &ExtSuperblock,
    node: &[u8],
    expected_depth: Option<u16>,
    total_blocks: u64,
    next_logical: &mut u64,
    visited: &mut HashSet<u64>,
    runs: &mut Vec<BlockRun>,
) -> Result<()> {
    if node.len() < 12 {
        return Err(ZiprError::CorruptHeader(
            "EXT4 extent node smaller than 12-byte header".into(),
        ));
    }
    let eh_magic = u16::from_le_bytes([node[0], node[1]]);
    if eh_magic != EXT4_EXTENT_MAGIC {
        return Err(ZiprError::CorruptHeader(format!(
            "invalid EXT4 extent magic 0x{eh_magic:04x} (expected 0xF30A)"
        )));
    }
    let eh_entries = u16::from_le_bytes([node[2], node[3]]) as usize;
    let eh_max = u16::from_le_bytes([node[4], node[5]]) as usize;
    let eh_depth = u16::from_le_bytes([node[6], node[7]]);
    if eh_depth > EXT_MAX_EXTENT_DEPTH {
        return Err(ZiprError::CorruptHeader(format!(
            "EXT4 extent depth {eh_depth} exceeds max {EXT_MAX_EXTENT_DEPTH}"
        )));
    }
    if let Some(exp) = expected_depth
        && eh_depth != exp
    {
        return Err(ZiprError::CorruptHeader(format!(
            "EXT4 extent tree depth mismatch: got {eh_depth}, expected {exp}"
        )));
    }
    if eh_entries > eh_max {
        return Err(ZiprError::CorruptHeader(
            "EXT4 extent eh_entries exceeds eh_max".into(),
        ));
    }
    let needed = 12usize
        .checked_add(eh_entries.checked_mul(12).ok_or_else(|| {
            ZiprError::CorruptHeader("EXT4 extent table size overflow".into())
        })?)
        .ok_or_else(|| ZiprError::CorruptHeader("EXT4 extent table end overflow".into()))?;
    if needed > node.len() {
        return Err(ZiprError::CorruptHeader(
            "EXT4 extent entries overflow node buffer".into(),
        ));
    }

    if eh_depth == 0 {
        for i in 0..eh_entries {
            if *next_logical >= total_blocks {
                break;
            }
            let off = 12 + i * 12;
            let ee_block = u32::from_le_bytes(node[off..off + 4].try_into().expect("4")) as u64;
            let ee_len_raw = u16::from_le_bytes([node[off + 4], node[off + 5]]);
            let ee_start_hi = u16::from_le_bytes([node[off + 6], node[off + 7]]) as u64;
            let ee_start_lo = u32::from_le_bytes(node[off + 8..off + 12].try_into().expect("4")) as u64;
            let (is_uninit, ee_len) = if ee_len_raw > 32768 {
                (true, (ee_len_raw - 32768) as u64)
            } else {
                (false, ee_len_raw as u64)
            };
            if ee_len == 0 {
                continue;
            }
            if ee_block > *next_logical {
                let gap = (ee_block - *next_logical).min(total_blocks - *next_logical);
                push_run(runs, BlockRun::Sparse { count: gap });
                *next_logical += gap;
            } else if ee_block < *next_logical {
                return Err(ZiprError::CorruptHeader(
                    "EXT4 overlapping/out-of-order extent entry".into(),
                ));
            }
            if *next_logical >= total_blocks {
                break;
            }
            let take = ee_len.min(total_blocks - *next_logical);
            if is_uninit {
                push_run(runs, BlockRun::Sparse { count: take });
            } else {
                let phys_start = (ee_start_hi << 32) | ee_start_lo;
                if phys_start.checked_add(take).is_none_or(|e| e > sb.blocks_count) {
                    return Err(ZiprError::CorruptHeader(
                        "EXT4 extent physical range out of bounds".into(),
                    ));
                }
                push_run(
                    runs,
                    BlockRun::Data {
                        phys_block: phys_start,
                        count: take,
                    },
                );
            }
            *next_logical += take;
        }
    } else {
        for i in 0..eh_entries {
            if *next_logical >= total_blocks {
                break;
            }
            let off = 12 + i * 12;
            let ei_leaf_lo = u32::from_le_bytes(node[off + 4..off + 8].try_into().expect("4")) as u64;
            let ei_leaf_hi = u16::from_le_bytes([node[off + 8], node[off + 9]]) as u64;
            let child_blk = (ei_leaf_hi << 32) | ei_leaf_lo;
            if child_blk == 0 || !visited.insert(child_blk) {
                return Err(ZiprError::CorruptHeader(format!(
                    "EXT4 extent index cycle or null block {child_blk}"
                )));
            }
            let child_node = read_block_slice(bytes, sb, child_blk)?;
            collect_extent_node(
                bytes,
                sb,
                child_node,
                Some(eh_depth - 1),
                total_blocks,
                next_logical,
                visited,
                runs,
            )?;
        }
    }
    Ok(())
}

fn collect_indirect_block(
    bytes: &[u8],
    sb: &ExtSuperblock,
    block_num: u32,
    level: u8,
    remaining: &mut u64,
    visited: &mut HashSet<u64>,
    runs: &mut Vec<BlockRun>,
) -> Result<()> {
    if *remaining == 0 {
        return Ok(());
    }
    let ptrs_per_block = (sb.block_size / 4) as u64;
    if block_num == 0 {
        let span = ptrs_per_block.saturating_pow(level as u32);
        let take = span.min(*remaining);
        push_run(runs, BlockRun::Sparse { count: take });
        *remaining -= take;
        return Ok(());
    }
    if level == 0 {
        if (block_num as u64) >= sb.blocks_count {
            return Err(ZiprError::CorruptHeader(format!(
                "EXT indirect data block {block_num} out of bounds"
            )));
        }
        push_run(
            runs,
            BlockRun::Data {
                phys_block: block_num as u64,
                count: 1,
            },
        );
        *remaining -= 1;
        return Ok(());
    }
    if !visited.insert(block_num as u64) {
        return Err(ZiprError::CorruptHeader(format!(
            "EXT indirect block cycle at block {block_num}"
        )));
    }
    let blk = read_block_slice(bytes, sb, block_num as u64)?;
    for chunk in blk.chunks_exact(4) {
        if *remaining == 0 {
            break;
        }
        let child = u32::from_le_bytes(chunk.try_into().expect("4"));
        collect_indirect_block(bytes, sb, child, level - 1, remaining, visited, runs)?;
    }
    Ok(())
}

fn resolve_inode_runs(bytes: &[u8], sb: &ExtSuperblock, inode: &ExtInode) -> Result<Vec<BlockRun>> {
    let total_blocks = inode.size.div_ceil(sb.block_size as u64);
    if total_blocks == 0 {
        return Ok(Vec::new());
    }
    let mut runs = Vec::new();
    let mut visited = HashSet::new();
    if (inode.flags & EXT4_EXTENTS_FL) != 0 {
        let mut next_logical = 0u64;
        collect_extent_node(
            bytes,
            sb,
            &inode.i_block,
            None,
            total_blocks,
            &mut next_logical,
            &mut visited,
            &mut runs,
        )?;
        if next_logical < total_blocks {
            push_run(
                &mut runs,
                BlockRun::Sparse {
                    count: total_blocks - next_logical,
                },
            );
        }
    } else {
        let mut remaining = total_blocks;
        for i in 0..12 {
            if remaining == 0 {
                break;
            }
            let ptr = u32::from_le_bytes(inode.i_block[i * 4..i * 4 + 4].try_into().expect("4"));
            if ptr == 0 {
                push_run(&mut runs, BlockRun::Sparse { count: 1 });
                remaining -= 1;
            } else {
                collect_indirect_block(bytes, sb, ptr, 0, &mut remaining, &mut visited, &mut runs)?;
            }
        }
        for (idx, level) in [(12usize, 1u8), (13usize, 2u8), (14usize, 3u8)] {
            if remaining == 0 {
                break;
            }
            let ptr =
                u32::from_le_bytes(inode.i_block[idx * 4..idx * 4 + 4].try_into().expect("4"));
            collect_indirect_block(bytes, sb, ptr, level, &mut remaining, &mut visited, &mut runs)?;
        }
        if remaining > 0 {
            push_run(&mut runs, BlockRun::Sparse { count: remaining });
        }
    }
    Ok(runs)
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

fn compute_ext_packed_size(bytes: &[u8], sb: &ExtSuperblock, inode: &ExtInode) -> Result<u64> {
    let runs = resolve_inode_runs(bytes, sb, inode)?;
    let mut remaining = inode.size;
    let bs = sb.block_size as u64;
    let mut phys_ranges = Vec::new();
    for run in runs {
        if remaining == 0 {
            break;
        }
        match run {
            BlockRun::Sparse { count } => {
                let skip = count.saturating_mul(bs).min(remaining);
                remaining -= skip;
            }
            BlockRun::Data { phys_block, count } => {
                let run_bytes = count.saturating_mul(bs).min(remaining);
                if run_bytes > 0
                    && let Some(start) = phys_block.checked_mul(bs)
                {
                    phys_ranges.push((start, start.saturating_add(run_bytes)));
                }
                remaining -= run_bytes;
            }
        }
    }
    Ok(unique_range_bytes(phys_ranges))
}

fn read_symlink_target(bytes: &[u8], sb: &ExtSuperblock, inode: &ExtInode) -> Result<String> {
    let target_len = usize::try_from(inode.size.min(65_536))
        .map_err(|_| ZiprError::CorruptHeader("EXT symlink length overflow".into()))?;
    if target_len <= 60 && (inode.flags & EXT4_EXTENTS_FL) == 0 {
        return Ok(String::from_utf8_lossy(&inode.i_block[..target_len]).into_owned());
    }
    let runs = resolve_inode_runs(bytes, sb, inode)?;
    let mut out = Vec::with_capacity(target_len.min(4096));
    let mut rem = target_len;
    for run in runs {
        if rem == 0 {
            break;
        }
        match run {
            BlockRun::Sparse { count } => {
                let take = count
                    .saturating_mul(sb.block_size as u64)
                    .min(rem as u64) as usize;
                out.resize(out.len() + take, 0);
                rem -= take;
            }
            BlockRun::Data { phys_block, count } => {
                for b in 0..count {
                    if rem == 0 {
                        break;
                    }
                    let blk = read_block_slice(bytes, sb, phys_block + b)?;
                    let take = blk.len().min(rem);
                    out.extend_from_slice(&blk[..take]);
                    rem -= take;
                }
            }
        }
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

fn validate_dir_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        return Err(ZiprError::PathTraversal(
            format!("invalid EXT directory entry name: {name:?}").into(),
        ));
    }
    Ok(())
}

fn walk_dir(
    bytes: &[u8],
    sb: &ExtSuperblock,
    dir_ino: u32,
    prefix: &str,
    depth: usize,
    visited_dirs: &mut HashSet<u32>,
    entries: &mut Vec<VfsEntry>,
    inodes: &mut Vec<Option<ExtInode>>,
) -> Result<()> {
    if depth > EXT_MAX_DEPTH {
        return Err(ZiprError::CorruptHeader(format!(
            "EXT directory nesting exceeded max depth {EXT_MAX_DEPTH}"
        )));
    }
    if !visited_dirs.insert(dir_ino) {
        return Err(ZiprError::CorruptHeader(format!(
            "EXT directory inode cycle detected at inode {dir_ino}"
        )));
    }
    let dir_inode = read_inode(bytes, sb, dir_ino)?;
    if (dir_inode.mode & EXT_S_IFMT) != EXT_S_IFDIR {
        return Err(ZiprError::CorruptHeader(format!(
            "EXT inode {dir_ino} is not a directory"
        )));
    }
    let dir_runs = resolve_inode_runs(bytes, sb, &dir_inode)?;
    let mut rem_size = dir_inode.size;
    let bs = sb.block_size;
    let _ = sb.first_data_block;

    for run in dir_runs {
        if rem_size == 0 {
            break;
        }
        match run {
            BlockRun::Sparse { count } => {
                let skip = count.saturating_mul(bs as u64).min(rem_size);
                rem_size -= skip;
            }
            BlockRun::Data { phys_block, count } => {
                for b in 0..count {
                    if rem_size == 0 {
                        break;
                    }
                    let blk = read_block_slice(bytes, sb, phys_block + b)?;
                    let blk_limit = rem_size.min(blk.len() as u64) as usize;
                    rem_size -= blk_limit as u64;
                    let mut pos = 0usize;
                    while pos < blk_limit {
                        if blk_limit - pos < 8 {
                            return Err(ZiprError::CorruptHeader(
                                "EXT truncated directory entry header".into(),
                            ));
                        }
                        let child_ino =
                            u32::from_le_bytes(blk[pos..pos + 4].try_into().expect("4"));
                        let rec_len = u16::from_le_bytes([blk[pos + 4], blk[pos + 5]]) as usize;
                        let name_len = blk[pos + 6] as usize;
                        let file_type = blk[pos + 7];
                        if rec_len < 8 || rec_len % 4 != 0 || pos + rec_len > blk.len() {
                            return Err(ZiprError::CorruptHeader(format!(
                                "invalid EXT directory rec_len {rec_len} at offset {pos}"
                            )));
                        }
                        if child_ino != 0 && file_type != 0xDE {
                            if 8 + name_len > rec_len {
                                return Err(ZiprError::CorruptHeader(
                                    "EXT directory name_len exceeds rec_len".into(),
                                ));
                            }
                            let name_raw = &blk[pos + 8..pos + 8 + name_len];
                            let name = String::from_utf8_lossy(name_raw).into_owned();
                            if name != "." && name != ".." {
                                validate_dir_name(&name)?;
                                if entries.len() >= EXT_MAX_ENTRIES {
                                    return Err(ZiprError::CorruptHeader(format!(
                                        "EXT entry count exceeded safety limit ({EXT_MAX_ENTRIES})"
                                    )));
                                }
                                let full_path = if prefix.is_empty() {
                                    name
                                } else {
                                    format!("{prefix}/{name}")
                                };
                                let child = read_inode(bytes, sb, child_ino)?;
                                let ftype = child.mode & EXT_S_IFMT;
                                let id = entries.len() as u64;
                                match ftype {
                                    EXT_S_IFDIR => {
                                        let mut e = VfsEntry::from_raw_path(id, &full_path, true);
                                        e.permissions = Some((child.mode & 0x0FFF) as u32);
                                        e.modified_unix = Some(child.mtime);
                                        e.codec = CodecId::Filesystem;
                                        entries.push(e);
                                        inodes.push(None);
                                        walk_dir(
                                            bytes,
                                            sb,
                                            child_ino,
                                            &full_path,
                                            depth + 1,
                                            visited_dirs,
                                            entries,
                                            inodes,
                                        )?;
                                    }
                                    EXT_S_IFREG => {
                                        let packed_size =
                                            compute_ext_packed_size(bytes, sb, &child)?;
                                        let mut e = VfsEntry::from_raw_path(id, &full_path, false);
                                        e.size = child.size;
                                        e.packed_size = packed_size;
                                        e.permissions = Some((child.mode & 0x0FFF) as u32);
                                        e.modified_unix = Some(child.mtime);
                                        e.codec = CodecId::Filesystem;
                                        entries.push(e);
                                        inodes.push(Some(child));
                                    }
                                    EXT_S_IFLNK => {
                                        let target = read_symlink_target(bytes, sb, &child)?;
                                        let mut e = VfsEntry::from_raw_path(id, &full_path, false);
                                        e.is_symlink = true;
                                        e.symlink_target = Some(target);
                                        e.permissions = Some((child.mode & 0x0FFF) as u32);
                                        e.modified_unix = Some(child.mtime);
                                        e.codec = CodecId::Filesystem;
                                        entries.push(e);
                                        inodes.push(None);
                                    }
                                    _ => {}
                                }
                            }
                        }
                        pos += rec_len;
                    }
                }
            }
        }
    }
    Ok(())
}

pub struct ExtFsContainer {
    source: ArchiveSource,
    sb: ExtSuperblock,
    entries: Vec<VfsEntry>,
    inodes: Vec<Option<ExtInode>>,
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

impl ExtFsContainer {
    pub fn open(source: ArchiveSource) -> Result<Self> {
        let bytes = source.as_bytes();
        let sb = parse_superblock(bytes)?;
        let mut visited_dirs = HashSet::new();
        let mut entries = Vec::new();
        let mut inodes = Vec::new();
        walk_dir(
            bytes,
            &sb,
            EXT_ROOT_INO,
            "",
            0,
            &mut visited_dirs,
            &mut entries,
            &mut inodes,
        )?;
        Ok(Self {
            source,
            sb,
            entries,
            inodes,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn stream_inode<W: Write + ?Sized>(
        &self,
        inode: &ExtInode,
        entry_name: &str,
        packed_size: u64,
        writer: &mut W,
        max_output: Option<u64>,
        mut archive_written: Option<&mut u64>,
        zero_buf: &[u8],
        bomb_guard: &BombGuard,
        cancel_flag: &std::sync::atomic::AtomicBool,
    ) -> Result<u64> {
        let bytes = self.source.as_bytes();
        let bs = self.sb.block_size as u64;
        let archive_bytes = self
            .sb
            .blocks_count
            .saturating_mul(bs)
            .min(bytes.len() as u64);
        let runs = resolve_inode_runs(bytes, &self.sb, inode)?;
        let mut remaining = max_output.map_or(inode.size, |lim| inode.size.min(lim));
        let mut written = 0u64;

        for run in runs {
            if remaining == 0 {
                break;
            }
            match run {
                BlockRun::Sparse { count } => {
                    let mut left = count.saturating_mul(bs).min(remaining);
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
                BlockRun::Data { phys_block, count } => {
                    for b in 0..count {
                        if remaining == 0 {
                            break;
                        }
                        if cancel_flag.load(Ordering::Relaxed) {
                            return Err(ZiprError::Cancelled);
                        }
                        let blk = read_block_slice(bytes, &self.sb, phys_block + b)?;
                        let take = remaining.min(blk.len() as u64) as usize;
                        check_and_record_output(
                            bomb_guard,
                            entry_name,
                            packed_size,
                            archive_bytes,
                            take as u64,
                            &mut written,
                            &mut archive_written,
                        )?;
                        writer.write_all(&blk[..take])?;
                        remaining -= take as u64;
                    }
                }
            }
        }
        Ok(written)
    }
}

impl ArchiveContainer for ExtFsContainer {
    fn format(&self) -> FormatId {
        FormatId::Ext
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
        let inode = self
            .inodes
            .get(idx)
            .and_then(|o| o.as_ref())
            .ok_or_else(|| ZiprError::EntryNotFound(entry_id.to_string()))?;
        let cap_u64 = max_bytes.map_or(inode.size, |m| inode.size.min(m as u64));
        if cap_u64 > MAX_DISK_IN_MEMORY_BYTES as u64 {
            return Err(ZiprError::Codec {
                codec: "EXT".into(),
                message: format!(
                    "entry exceeds {} MiB in-memory limit; use extract_to",
                    MAX_DISK_IN_MEMORY_BYTES / (1024 * 1024)
                ),
            });
        }
        if cap_u64 == 0 {
            return Ok(Vec::new());
        }
        let mut buf = Vec::with_capacity((cap_u64 as usize).min(64 * 1024));
        let zero_len = STREAM_ZERO_BUF_BYTES.min((cap_u64 as usize).max(4096));
        let zero_buf = vec![0u8; zero_len];
        let guard = BombGuard::new(zipr_core::BombLimits::default());
        let cancel = std::sync::atomic::AtomicBool::new(false);
        self.stream_inode(
            inode,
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

    fn verify_all(&self, _password: Option<&str>) -> Result<(u64, u64)> {
        let zero_buf = vec![0u8; STREAM_ZERO_BUF_BYTES];
        let guard = BombGuard::new(zipr_core::BombLimits::default());
        let cancel = std::sync::atomic::AtomicBool::new(false);
        let mut files = 0u64;
        let mut total_bytes = 0u64;
        let mut archive_written = 0u64;
        for (idx, entry) in self.entries.iter().enumerate() {
            if entry.is_dir || entry.is_symlink {
                continue;
            }
            if let Some(inode) = self.inodes.get(idx).and_then(|o| o.as_ref()) {
                guard.record_file()?;
                let n = self.stream_inode(
                    inode,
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

    fn write_entry_to(
        &self,
        entry_id: u64,
        _password: Option<&str>,
        limits: &zipr_core::BombLimits,
        cancel_flag: Option<&std::sync::atomic::AtomicBool>,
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
        let default_cancel = std::sync::atomic::AtomicBool::new(false);
        let cancel = cancel_flag.unwrap_or(&default_cancel);
        if cancel.load(Ordering::Relaxed) {
            return Err(ZiprError::Cancelled);
        }
        let inode = self
            .inodes
            .get(idx)
            .and_then(|o| o.as_ref())
            .ok_or_else(|| ZiprError::EntryNotFound(entry_id.to_string()))?;
        let guard = BombGuard::new(*limits);
        guard.record_file()?;
        let zero_buf = vec![0u8; STREAM_ZERO_BUF_BYTES];
        self.stream_inode(
            inode,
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
            let inode = self
                .inodes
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
                self.stream_inode(
                    inode,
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use zipr_core::{BombLimits, ConflictPolicy};

    fn write_dir_entry(blk: &mut [u8], pos: usize, ino: u32, rec_len: u16, file_type: u8, name: &[u8]) {
        blk[pos..pos + 4].copy_from_slice(&ino.to_le_bytes());
        blk[pos + 4..pos + 6].copy_from_slice(&rec_len.to_le_bytes());
        blk[pos + 6] = name.len() as u8;
        blk[pos + 7] = file_type;
        blk[pos + 8..pos + 8 + name.len()].copy_from_slice(name);
    }

    fn build_synthetic_ext(use_extents: bool) -> Vec<u8> {
        let bs = 4096usize;
        let num_blocks = 16usize;
        let mut img = vec![0u8; num_blocks * bs];
        // Superblock at offset 1024
        let sb = &mut img[1024..2048];
        sb[0..4].copy_from_slice(&16u32.to_le_bytes()); // inodes_count
        sb[4..8].copy_from_slice(&(num_blocks as u32).to_le_bytes()); // blocks_count
        sb[20..24].copy_from_slice(&0u32.to_le_bytes()); // first_data_block
        sb[24..28].copy_from_slice(&2u32.to_le_bytes()); // log_block_size=2 -> 4096
        sb[32..36].copy_from_slice(&(num_blocks as u32).to_le_bytes());
        sb[40..44].copy_from_slice(&16u32.to_le_bytes());
        sb[56..58].copy_from_slice(&EXT_SUPER_MAGIC.to_le_bytes());
        sb[76..80].copy_from_slice(&1u32.to_le_bytes()); // rev 1
        sb[88..90].copy_from_slice(&128u16.to_le_bytes()); // inode_size
        if use_extents {
            sb[96..100].copy_from_slice(&(EXT_INCOMPAT_64BIT | 0x40).to_le_bytes());
            sb[254..256].copy_from_slice(&64u16.to_le_bytes()); // desc_size
        }

        // GDT at block 1: inode table starts at block 2
        img[bs + 8..bs + 12].copy_from_slice(&2u32.to_le_bytes());

        // Block 3: root directory block
        // Block 4: sub directory block
        // Block 5: data block for file1 (first 4096 bytes); block 6: sparse gap; block 7: tail
        // Block 8: indirect pointer block (for classic EXT2 mode)
        let it_off = 2 * bs;
        let put_inode = |img: &mut [u8], ino: u32, mode: u16, size: u64, flags: u32, iblock: &[u8]| {
            let off = it_off + (ino as usize - 1) * 128;
            img[off..off + 2].copy_from_slice(&mode.to_le_bytes());
            img[off + 4..off + 8].copy_from_slice(&(size as u32).to_le_bytes());
            img[off + 16..off + 20].copy_from_slice(&1_700_000_000u32.to_le_bytes());
            img[off + 32..off + 36].copy_from_slice(&flags.to_le_bytes());
            img[off + 40..off + 40 + iblock.len()].copy_from_slice(iblock);
            if (mode & EXT_S_IFMT) == EXT_S_IFREG {
                img[off + 108..off + 112].copy_from_slice(&((size >> 32) as u32).to_le_bytes());
            }
        };

        let make_extent_leaf = |entries: &[(u32, u16, u64)]| -> [u8; 60] {
            let mut b = [0u8; 60];
            b[0..2].copy_from_slice(&EXT4_EXTENT_MAGIC.to_le_bytes());
            b[2..4].copy_from_slice(&(entries.len() as u16).to_le_bytes());
            b[4..6].copy_from_slice(&4u16.to_le_bytes());
            b[6..8].copy_from_slice(&0u16.to_le_bytes());
            for (i, &(ee_blk, ee_len, phys)) in entries.iter().enumerate() {
                let o = 12 + i * 12;
                b[o..o + 4].copy_from_slice(&ee_blk.to_le_bytes());
                b[o + 4..o + 6].copy_from_slice(&ee_len.to_le_bytes());
                b[o + 6..o + 8].copy_from_slice(&((phys >> 32) as u16).to_le_bytes());
                b[o + 8..o + 12].copy_from_slice(&(phys as u32).to_le_bytes());
            }
            b
        };

        // Root dir (ino 2) -> block 3
        let root_ib = if use_extents {
            make_extent_leaf(&[(0, 1, 3)])
        } else {
            let mut b = [0u8; 60];
            b[0..4].copy_from_slice(&3u32.to_le_bytes());
            b
        };
        put_inode(
            &mut img,
            2,
            EXT_S_IFDIR | 0o755,
            bs as u64,
            if use_extents { EXT4_EXTENTS_FL } else { 0 },
            &root_ib,
        );
        {
            let blk = &mut img[3 * bs..4 * bs];
            write_dir_entry(blk, 0, 2, 12, 2, b".");
            write_dir_entry(blk, 12, 2, 12, 2, b"..");
            write_dir_entry(blk, 24, 12, 12, 2, b"sub");
            write_dir_entry(blk, 36, 14, (bs - 36) as u16, 7, b"link");
        }

        // Sub dir (ino 12) -> block 4
        let sub_ib = if use_extents {
            make_extent_leaf(&[(0, 1, 4)])
        } else {
            let mut b = [0u8; 60];
            b[0..4].copy_from_slice(&4u32.to_le_bytes());
            b
        };
        put_inode(
            &mut img,
            12,
            EXT_S_IFDIR | 0o755,
            bs as u64,
            if use_extents { EXT4_EXTENTS_FL } else { 0 },
            &sub_ib,
        );
        {
            let blk = &mut img[4 * bs..5 * bs];
            write_dir_entry(blk, 0, 12, 12, 2, b".");
            write_dir_entry(blk, 12, 2, 12, 2, b"..");
            write_dir_entry(blk, 24, 13, (bs - 24) as u16, 1, b"sparse.bin");
        }

        // File data: block 5 = 'X', logical block 1 = sparse zeros, logical block 2 (phys 7) = 'Y'
        img[5 * bs..6 * bs].fill(b'X');
        img[7 * bs..7 * bs + 128].fill(b'Y');
        let file_size = (2 * bs + 128) as u64;

        let file_ib = if use_extents {
            // Extent 0: logical 0 -> phys 5 (len 1)
            // Extent 1: logical 1 -> uninitialized/sparse (len 1 -> 32768 + 1)
            // Extent 2: logical 2 -> phys 7 (len 1)
            make_extent_leaf(&[(0, 1, 5), (1, 32769, 0), (2, 1, 7)])
        } else {
            let mut b = [0u8; 60];
            b[0..4].copy_from_slice(&5u32.to_le_bytes());
            b[4..8].copy_from_slice(&0u32.to_le_bytes()); // sparse
            b[8..12].copy_from_slice(&7u32.to_le_bytes());
            b
        };
        put_inode(
            &mut img,
            13,
            EXT_S_IFREG | 0o644,
            file_size,
            if use_extents { EXT4_EXTENTS_FL } else { 0 },
            &file_ib,
        );

        // Fast symlink (ino 14) -> "/etc/shadow"
        let mut sym_ib = [0u8; 60];
        let target = b"/etc/shadow";
        sym_ib[..target.len()].copy_from_slice(target);
        put_inode(&mut img, 14, EXT_S_IFLNK | 0o777, target.len() as u64, 0, &sym_ib);
        img
    }

    #[test]
    fn ext4_extent_and_ext2_indirect_extract_sparse_and_skip_symlink() {
        for (label, use_extents) in [("ext4.img", true), ("ext2.img", false)] {
            let img = build_synthetic_ext(use_extents);
            let c = ExtFsContainer::open(ArchiveSource::from_bytes(label, img)).unwrap();
            let sparse_entry = c
                .entries()
                .iter()
                .find(|e| e.path == "sub/sparse.bin")
                .unwrap();
            assert_eq!(sparse_entry.packed_size, 4096 + 128, "{label}");
            let (vf, vb) = c.verify_all(None).unwrap();
            assert_eq!(vf, 1, "{label}");
            assert_eq!(vb, 8192 + 128, "{label}");

            let tmp = tempfile::tempdir().unwrap();
            let mut opts = ExtractOptions::new(tmp.path().join("out"));
            opts.conflict = ConflictPolicy::Overwrite;
            let sum = c.extract_to(&opts, None).unwrap();
            assert_eq!(sum.files_extracted, 1);
            let data = fs::read(opts.dest_dir.join("sub/sparse.bin")).unwrap();
            assert_eq!(data.len(), 8192 + 128);
            assert!(data[..4096].iter().all(|&b| b == b'X'));
            assert!(data[4096..8192].iter().all(|&b| b == 0));
            assert!(data[8192..].iter().all(|&b| b == b'Y'));
            assert!(!opts.dest_dir.join("link").exists());

            let mut b_opts = ExtractOptions::new(tmp.path().join("bomb"));
            b_opts.bomb_limits = BombLimits {
                max_total_bytes: Some(1024),
                ..Default::default()
            };
            assert!(c.extract_to(&b_opts, None).is_err());
            assert!(!b_opts.dest_dir.join("sub/sparse.bin").exists());

            let mut c_opts = ExtractOptions::new(tmp.path().join("cancel"));
            c_opts.cancel_flag = Arc::new(AtomicBool::new(true));
            assert!(matches!(c.extract_to(&c_opts, None), Err(ZiprError::Cancelled)));
        }
    }

    #[test]
    fn ext_rejects_directory_cycle() {
        let mut img = build_synthetic_ext(true);
        // Make "sub" (block 4) contain a child entry pointing back to root inode 2.
        let bs = 4096usize;
        let blk = &mut img[4 * bs..5 * bs];
        write_dir_entry(blk, 24, 2, (bs - 24) as u16, 2, b"loop");
        let err = ExtFsContainer::open(ArchiveSource::from_bytes("loop.ext4", img))
            .err()
            .expect("directory cycle must fail");
        assert!(err.to_string().contains("cycle"), "{err}");
    }

    #[test]
    fn ext4_real_mkfs_interop_test() {
        let Ok(check) = std::process::Command::new("which").arg("mkfs.ext4").output() else {
            return;
        };
        if !check.status.success() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("root");
        fs::create_dir_all(src_dir.join("dir")).unwrap();
        let payload = b"hello from real mkfs.ext4 -d! ".repeat(100);
        fs::write(src_dir.join("dir/hello.txt"), &payload).unwrap();
        fs::write(src_dir.join("top.txt"), b"top-level").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("/etc/passwd", src_dir.join("bad_link")).unwrap();

        let img_path = tmp.path().join("real.ext4");
        let status = std::process::Command::new("mkfs.ext4")
            .args([
                "-q",
                "-d",
                src_dir.to_str().unwrap(),
                img_path.to_str().unwrap(),
                "8M",
            ])
            .status()
            .unwrap();
        assert!(status.success(), "mkfs.ext4 failed");

        let c = ExtFsContainer::open(ArchiveSource::open_file(&img_path).unwrap()).unwrap();
        let out_dir = tmp.path().join("extracted");
        let mut opts = ExtractOptions::new(&out_dir);
        opts.conflict = ConflictPolicy::Overwrite;
        let sum = c.extract_to(&opts, None).unwrap();
        assert_eq!(sum.files_extracted, 2);
        assert_eq!(fs::read(out_dir.join("dir/hello.txt")).unwrap(), payload);
        assert_eq!(fs::read(out_dir.join("top.txt")).unwrap(), b"top-level");
        assert!(!out_dir.join("bad_link").exists());
    }

    #[test]
    fn ext4_sparse_bomb_sets_zero_packed_size_and_triggers_bomb_guard() {
        let mut img = build_synthetic_ext(true);
        let bs = 4096usize;
        let it_off = 2 * bs;
        let off = it_off + (13 - 1) * 128;
        let bomb_size = 40 * 1024 * 1024u64;
        img[off + 4..off + 8].copy_from_slice(&(bomb_size as u32).to_le_bytes());
        img[off + 108..off + 112].copy_from_slice(&((bomb_size >> 32) as u32).to_le_bytes());
        let mut empty_ext = [0u8; 60];
        empty_ext[0..2].copy_from_slice(&EXT4_EXTENT_MAGIC.to_le_bytes());
        empty_ext[2..4].copy_from_slice(&0u16.to_le_bytes());
        empty_ext[4..6].copy_from_slice(&4u16.to_le_bytes());
        empty_ext[6..8].copy_from_slice(&0u16.to_le_bytes());
        img[off + 40..off + 100].copy_from_slice(&empty_ext);

        let c = ExtFsContainer::open(ArchiveSource::from_bytes("bomb.ext4", img)).unwrap();
        let entry = c
            .entries()
            .iter()
            .find(|e| e.path == "sub/sparse.bin")
            .unwrap();
        assert_eq!(entry.size, bomb_size);
        assert_eq!(entry.packed_size, 0);
        assert!(matches!(
            c.verify_all(None),
            Err(ZiprError::CorruptHeader(ref m)) if m.contains("decompression bomb")
        ));
        assert!(matches!(
            c.read_entry_bytes(entry.id, None, None),
            Err(ZiprError::CorruptHeader(ref m)) if m.contains("decompression bomb")
        ));
        let tmp = tempfile::tempdir().unwrap();
        let opts = ExtractOptions::new(tmp.path().join("out"));
        assert!(matches!(
            c.extract_to(&opts, None),
            Err(ZiprError::CorruptHeader(ref m)) if m.contains("decompression bomb")
        ));
        assert!(!opts.dest_dir.join("sub/sparse.bin").exists());
    }

    #[test]
    fn ext4_verify_all_and_extract_block_shared_sparse_bomb() {
        let mut img = build_synthetic_ext(true);
        let bs = 4096usize;
        let it_off = 2 * bs;
        let off = it_off + (13 - 1) * 128;
        let bomb_size = 4 * 1024 * 1024u64;
        img[off + 4..off + 8].copy_from_slice(&(bomb_size as u32).to_le_bytes());
        img[off + 108..off + 112].copy_from_slice(&((bomb_size >> 32) as u32).to_le_bytes());
        let mut empty_ext = [0u8; 60];
        empty_ext[0..2].copy_from_slice(&EXT4_EXTENT_MAGIC.to_le_bytes());
        empty_ext[4..6].copy_from_slice(&4u16.to_le_bytes());
        img[off + 40..off + 100].copy_from_slice(&empty_ext);

        // Replace sub dir block (block 4) with 10 entries (< 32 MiB each) sharing inode 13.
        let blk = &mut img[4 * bs..5 * bs];
        blk.fill(0);
        write_dir_entry(blk, 0, 12, 12, 2, b".");
        write_dir_entry(blk, 12, 2, 12, 2, b"..");
        for i in 0..10usize {
            let pos = 24 + i * 12;
            let rec_len = if i == 9 { (bs - pos) as u16 } else { 12 };
            let name = format!("f{i}");
            write_dir_entry(blk, pos, 13, rec_len, 1, name.as_bytes());
        }

        let c = ExtFsContainer::open(ArchiveSource::from_bytes("shared_bomb.ext4", img)).unwrap();
        assert_eq!(c.entries().iter().filter(|e| !e.is_dir && !e.is_symlink).count(), 10);
        assert!(matches!(
            c.verify_all(None),
            Err(ZiprError::CorruptHeader(ref m)) if m.contains("decompression bomb")
        ));
        let tmp = tempfile::tempdir().unwrap();
        let opts = ExtractOptions::new(tmp.path().join("out"));
        assert!(matches!(
            c.extract_to(&opts, None),
            Err(ZiprError::CorruptHeader(ref m)) if m.contains("decompression bomb")
        ));
        assert!(!opts.dest_dir.join("sub/f9").exists());
    }

    #[test]
    fn ext4_read_entry_bytes_stops_early_and_checks_entry_id() {
        let mut img = build_synthetic_ext(true);
        let bs = 4096usize;
        img[5 * bs..5 * bs + 16].copy_from_slice(b"0123456789abcdef");
        // Keep block 5 valid but truncate before block 7 so reading past block 0 fails.
        img.truncate(7 * bs);

        let c = ExtFsContainer::open(ArchiveSource::from_bytes("preview.ext4", img)).unwrap();
        let entry = c
            .entries()
            .iter()
            .find(|e| e.path == "sub/sparse.bin")
            .unwrap();
        assert_eq!(
            c.read_entry_bytes(entry.id, None, Some(0)).unwrap(),
            Vec::<u8>::new()
        );
        assert_eq!(
            c.read_entry_bytes(entry.id, None, Some(16)).unwrap(),
            b"0123456789abcdef"
        );
        assert!(c.read_entry_bytes(entry.id, None, None).is_err());
        assert!(matches!(
            c.read_entry_bytes(u64::MAX, None, None),
            Err(ZiprError::EntryNotFound(_))
        ));
        assert!(matches!(
            c.write_entry_to(u64::MAX, None, &BombLimits::default(), None, &mut io::sink()),
            Err(ZiprError::EntryNotFound(_))
        ));
    }
}
