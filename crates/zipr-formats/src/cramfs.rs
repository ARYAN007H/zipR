//! Clean-room streaming CramFS (Compressed ROMFS) extraction parser.

use std::collections::HashSet;
use std::fs;
use std::io::{self, BufWriter, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use zipr_codecs::decompress_zlib_bounded;
use zipr_core::{
    ArchiveContainer, ArchiveSource, BombGuard, BombLimits, CodecId, DropCacheBufWriter,
    ExtractOptions, ExtractSummary, FormatId, ProgressUpdate, Result, VfsEntry, ZiprError,
    open_target_for_policy_checked, prepare_extract_targets, sanitize_extract_path,
    set_file_mtime_safe, set_file_permissions_safe,
};

const CRAMFS_MAGIC: u32 = 0x28CD_3D45;
const CRAMFS_SIGNATURE: &[u8; 16] = b"Compressed ROMFS";
const CRAMFS_SUPERBLOCK_SIZE: usize = 64;
const CRAMFS_INODE_SIZE: usize = 12;
const CRAMFS_MIN_IMAGE_SIZE: usize = CRAMFS_SUPERBLOCK_SIZE + CRAMFS_INODE_SIZE;
const CRAMFS_FLAG_FSID_VERSION_2: u32 = 0x0000_0001;
const CRAMFS_FLAG_EXT_BLOCK_POINTERS: u32 = 0x0000_0800;
const CRAMFS_BLK_FLAG_UNCOMPRESSED: u32 = 0x8000_0000;
const CRAMFS_BLK_FLAG_DIRECT_PTR: u32 = 0x4000_0000;
const CRAMFS_BLK_OFFSET_MASK: u32 = 0x3FFF_FFFF;

const CRAMFS_PAGE_SIZE: usize = 4096;
const CRAMFS_MAX_DEPTH: usize = 64;
const CRAMFS_MAX_ENTRIES: usize = 250_000;
const CRAMFS_MAX_SYMLINK_LEN: usize = 65_536;
const CRAMFS_MAX_TOTAL_SYMLINK_BYTES: usize = 8 * 1024 * 1024;
const MAX_IN_MEMORY_BYTES: usize = 256 * 1024 * 1024;

const S_IFMT: u16 = 0o170000;
const S_IFDIR: u16 = 0o040000;
const S_IFREG: u16 = 0o100000;
const S_IFLNK: u16 = 0o120000;

#[derive(Debug, Clone, Copy)]
struct CramFsSuperblock {
    size: usize,
    ext_block_ptrs: bool,
    root: CramFsInode,
}

#[derive(Debug, Clone, Copy)]
struct CramFsInode {
    mode: u16,
    size: u32,
    namelen: usize,
    offset: usize,
}

#[derive(Debug, Clone, Copy)]
struct CramFsFileLoc {
    data_offset: usize,
    size: u32,
}

fn parse_inode(buf: &[u8]) -> Result<CramFsInode> {
    if buf.len() < CRAMFS_INODE_SIZE {
        return Err(ZiprError::CorruptHeader(
            "CramFS inode truncated".into(),
        ));
    }
    let mode = u16::from_le_bytes([buf[0], buf[1]]);
    let size_gid = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let size = size_gid & 0x00FF_FFFF;
    let name_off = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
    let namelen_x4 = (name_off & 0x3F) as usize;
    let offset_x4 = ((name_off >> 6) & 0x03FF_FFFF) as usize;
    let namelen = namelen_x4
        .checked_mul(4)
        .ok_or_else(|| ZiprError::CorruptHeader("CramFS inode name length overflow".into()))?;
    let offset = offset_x4
        .checked_mul(4)
        .ok_or_else(|| ZiprError::CorruptHeader("CramFS inode offset overflow".into()))?;
    Ok(CramFsInode {
        mode,
        size,
        namelen,
        offset,
    })
}

fn cramfs_crc32(image: &[u8]) -> u32 {
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(&image[..32]);
    hasher.update(&[0u8; 4]);
    hasher.update(&image[36..]);
    hasher.finalize()
}

fn parse_superblock(bytes: &[u8]) -> Result<CramFsSuperblock> {
    if bytes.len() < CRAMFS_MIN_IMAGE_SIZE {
        return Err(ZiprError::CorruptHeader(
            "CramFS image too small for 76-byte superblock and root inode".into(),
        ));
    }
    let magic = u32::from_le_bytes(bytes[0..4].try_into().expect("4"));
    if magic != CRAMFS_MAGIC {
        return Err(ZiprError::CorruptHeader(format!(
            "invalid CramFS magic 0x{magic:08x} (expected 0x{CRAMFS_MAGIC:08x})"
        )));
    }
    let size = usize::try_from(u32::from_le_bytes(bytes[4..8].try_into().expect("4")))
        .map_err(|_| ZiprError::CorruptHeader("CramFS size overflow".into()))?;
    if size < CRAMFS_MIN_IMAGE_SIZE || size > bytes.len() {
        return Err(ZiprError::CorruptHeader(format!(
            "invalid CramFS size {size} (image len {})",
            bytes.len()
        )));
    }
    let flags = u32::from_le_bytes(bytes[8..12].try_into().expect("4"));
    if &bytes[16..32] != CRAMFS_SIGNATURE {
        return Err(ZiprError::CorruptHeader(
            "invalid CramFS signature (expected \"Compressed ROMFS\")".into(),
        ));
    }
    if (flags & CRAMFS_FLAG_FSID_VERSION_2) != 0 {
        let expected_crc = u32::from_le_bytes(bytes[32..36].try_into().expect("4"));
        let actual_crc = cramfs_crc32(&bytes[..size]);
        if actual_crc != expected_crc {
            return Err(ZiprError::CorruptHeader(format!(
                "CramFS superblock CRC32 mismatch: expected 0x{expected_crc:08x}, got 0x{actual_crc:08x}"
            )));
        }
    }
    let root = parse_inode(&bytes[CRAMFS_SUPERBLOCK_SIZE..CRAMFS_MIN_IMAGE_SIZE])?;
    if (root.mode & S_IFMT) != S_IFDIR {
        return Err(ZiprError::CorruptHeader(format!(
            "CramFS root inode is not a directory (mode 0o{:o})",
            root.mode
        )));
    }
    Ok(CramFsSuperblock {
        size,
        ext_block_ptrs: (flags & CRAMFS_FLAG_EXT_BLOCK_POINTERS) != 0,
        root,
    })
}

fn validate_entry_path(rel_path: &str) -> Result<()> {
    let sentinel = Path::new("/__zipr_cramfs_root__");
    sanitize_extract_path(sentinel, rel_path)?;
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
            format!("invalid CramFS entry name: {name:?}").into(),
        ));
    }
    Ok(())
}

fn compute_cramfs_packed_size(bytes: &[u8], sb: &CramFsSuperblock, loc: CramFsFileLoc) -> u64 {
    let total_size = loc.size as usize;
    if total_size == 0 {
        return 0;
    }
    let num_blocks = total_size.div_ceil(CRAMFS_PAGE_SIZE);
    let Some(ptr_table_bytes) = num_blocks.checked_mul(4) else {
        return 0;
    };
    let Some(data_start) = loc.data_offset.checked_add(ptr_table_bytes) else {
        return 0;
    };
    if data_start > sb.size {
        return 0;
    }
    let mut prev_end = data_start;
    let mut physical = 0u64;
    for i in 0..num_blocks {
        let ptr_off = loc.data_offset + i * 4;
        let raw_ptr = u32::from_le_bytes(bytes[ptr_off..ptr_off + 4].try_into().expect("4"));
        let (is_direct, ptr) = if sb.ext_block_ptrs {
            (
                (raw_ptr & CRAMFS_BLK_FLAG_DIRECT_PTR) != 0,
                (raw_ptr & CRAMFS_BLK_OFFSET_MASK) as usize,
            )
        } else {
            (false, raw_ptr as usize)
        };
        if is_direct {
            break;
        }
        if raw_ptr == 0 || ptr == prev_end {
            continue;
        }
        if ptr < prev_end || ptr > sb.size {
            break;
        }
        physical = physical.saturating_add((ptr - prev_end) as u64);
        prev_end = ptr;
    }
    physical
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
fn stream_cramfs_file<W: Write + ?Sized>(
    bytes: &[u8],
    sb: &CramFsSuperblock,
    loc: CramFsFileLoc,
    entry_name: &str,
    packed_size: u64,
    writer: &mut W,
    max_output: Option<u64>,
    mut archive_written: Option<&mut u64>,
    bomb_guard: &BombGuard,
    cancel_flag: &AtomicBool,
) -> Result<u64> {
    let total_size = loc.size as usize;
    if total_size == 0 {
        return Ok(0);
    }
    let num_blocks = total_size.div_ceil(CRAMFS_PAGE_SIZE);
    let ptr_table_bytes = num_blocks
        .checked_mul(4)
        .ok_or_else(|| ZiprError::CorruptHeader("CramFS block pointer table overflow".into()))?;
    let data_start = loc
        .data_offset
        .checked_add(ptr_table_bytes)
        .ok_or_else(|| ZiprError::CorruptHeader("CramFS file data offset overflow".into()))?;
    if data_start > sb.size {
        return Err(ZiprError::CorruptHeader(
            "CramFS block pointer table extends beyond image".into(),
        ));
    }

    let zero_block = [0u8; CRAMFS_PAGE_SIZE];
    let archive_bytes = sb.size as u64;
    let mut prev_end = data_start;
    let mut written = 0u64;
    let mut remaining = total_size;

    for i in 0..num_blocks {
        if let Some(lim) = max_output
            && written >= lim
        {
            return Ok(written);
        }
        if cancel_flag.load(Ordering::Relaxed) {
            return Err(ZiprError::Cancelled);
        }
        let expected_len = remaining.min(CRAMFS_PAGE_SIZE);
        let ptr_off = loc.data_offset + i * 4;
        let raw_ptr = u32::from_le_bytes(bytes[ptr_off..ptr_off + 4].try_into().expect("4"));

        let (is_uncompressed, is_direct, ptr) = if sb.ext_block_ptrs {
            (
                (raw_ptr & CRAMFS_BLK_FLAG_UNCOMPRESSED) != 0,
                (raw_ptr & CRAMFS_BLK_FLAG_DIRECT_PTR) != 0,
                (raw_ptr & CRAMFS_BLK_OFFSET_MASK) as usize,
            )
        } else {
            (false, false, raw_ptr as usize)
        };

        if is_direct {
            return Err(ZiprError::UnsupportedFormat(
                "CramFS direct block pointers are not supported".into(),
            ));
        }

        if raw_ptr == 0 || ptr == prev_end {
            let take = match max_output {
                Some(lim) => expected_len
                    .min(usize::try_from(lim.saturating_sub(written)).unwrap_or(usize::MAX)),
                None => expected_len,
            };
            check_and_record_output(
                bomb_guard,
                entry_name,
                packed_size,
                archive_bytes,
                take as u64,
                &mut written,
                &mut archive_written,
            )?;
            writer.write_all(&zero_block[..take])?;
            remaining -= expected_len;
            continue;
        }

        if ptr < prev_end || ptr > sb.size {
            return Err(ZiprError::CorruptHeader(format!(
                "CramFS block pointer {i} out of bounds: {ptr} (prev {prev_end}, image {})",
                sb.size
            )));
        }
        let span = &bytes[prev_end..ptr];
        prev_end = ptr;

        if is_uncompressed {
            if span.len() > expected_len {
                return Err(ZiprError::CorruptHeader(format!(
                    "CramFS uncompressed block {i} size {} exceeds expected {expected_len}",
                    span.len()
                )));
            }
            let take = match max_output {
                Some(lim) => expected_len
                    .min(usize::try_from(lim.saturating_sub(written)).unwrap_or(usize::MAX)),
                None => expected_len,
            };
            check_and_record_output(
                bomb_guard,
                entry_name,
                packed_size,
                archive_bytes,
                take as u64,
                &mut written,
                &mut archive_written,
            )?;
            let data_take = span.len().min(take);
            writer.write_all(&span[..data_take])?;
            if data_take < take {
                writer.write_all(&zero_block[..take - data_take])?;
            }
        } else {
            let decoded = decompress_zlib_bounded(span, CRAMFS_PAGE_SIZE)?;
            if decoded.len() < expected_len {
                return Err(ZiprError::CorruptHeader(format!(
                    "CramFS zlib block {i} decoded {} bytes, expected {expected_len}",
                    decoded.len()
                )));
            }
            let take = match max_output {
                Some(lim) => expected_len
                    .min(usize::try_from(lim.saturating_sub(written)).unwrap_or(usize::MAX)),
                None => expected_len,
            };
            check_and_record_output(
                bomb_guard,
                entry_name,
                packed_size,
                archive_bytes,
                take as u64,
                &mut written,
                &mut archive_written,
            )?;
            writer.write_all(&decoded[..take])?;
        }
        remaining -= expected_len;
    }

    Ok(written)
}

fn decode_symlink_target(bytes: &[u8], sb: &CramFsSuperblock, loc: CramFsFileLoc) -> Result<String> {
    if loc.size as usize > CRAMFS_MAX_SYMLINK_LEN {
        return Err(ZiprError::CorruptHeader(format!(
            "CramFS symlink target too large ({} bytes)",
            loc.size
        )));
    }
    let mut out = Vec::with_capacity(loc.size as usize);
    let guard = BombGuard::new(BombLimits::default());
    let cancel = AtomicBool::new(false);
    stream_cramfs_file(
        bytes,
        sb,
        loc,
        "symlink",
        compute_cramfs_packed_size(bytes, sb, loc),
        &mut out,
        None,
        None,
        &guard,
        &cancel,
    )?;
    Ok(String::from_utf8_lossy(&out).into_owned())
}

#[allow(clippy::too_many_arguments)]
fn walk_dir(
    bytes: &[u8],
    sb: &CramFsSuperblock,
    dir: CramFsInode,
    prefix: &str,
    depth: usize,
    visited_dirs: &mut HashSet<usize>,
    total_symlink_bytes: &mut usize,
    max_total_symlink_bytes: usize,
    entries: &mut Vec<VfsEntry>,
    files: &mut Vec<Option<CramFsFileLoc>>,
) -> Result<()> {
    if depth > CRAMFS_MAX_DEPTH {
        return Err(ZiprError::CorruptHeader(format!(
            "CramFS directory nesting exceeded {CRAMFS_MAX_DEPTH}"
        )));
    }
    let dir_size = dir.size as usize;
    if dir_size == 0 {
        return Ok(());
    }
    let dir_end = dir
        .offset
        .checked_add(dir_size)
        .ok_or_else(|| ZiprError::CorruptHeader("CramFS directory end overflow".into()))?;
    if dir_end > sb.size {
        return Err(ZiprError::CorruptHeader(
            "CramFS directory extends beyond image".into(),
        ));
    }
    if !visited_dirs.insert(dir.offset) {
        return Err(ZiprError::CorruptHeader(format!(
            "CramFS directory cycle detected at offset {}",
            dir.offset
        )));
    }

    let mut pos = dir.offset;
    while pos < dir_end {
        let entry_hdr_end = pos
            .checked_add(CRAMFS_INODE_SIZE)
            .ok_or_else(|| ZiprError::CorruptHeader("CramFS directory entry overflow".into()))?;
        if entry_hdr_end > dir_end {
            return Err(ZiprError::CorruptHeader(
                "CramFS truncated directory entry inode".into(),
            ));
        }
        let child = parse_inode(&bytes[pos..entry_hdr_end])?;
        if child.namelen == 0 {
            return Err(ZiprError::CorruptHeader(
                "CramFS directory entry has zero name length".into(),
            ));
        }
        let name_end = entry_hdr_end
            .checked_add(child.namelen)
            .ok_or_else(|| ZiprError::CorruptHeader("CramFS directory name overflow".into()))?;
        if name_end > dir_end {
            return Err(ZiprError::CorruptHeader(
                "CramFS directory entry name extends beyond directory".into(),
            ));
        }
        let raw_name = &bytes[entry_hdr_end..name_end];
        let trimmed = match raw_name.iter().position(|&b| b == 0) {
            Some(nul) => &raw_name[..nul],
            None => raw_name,
        };
        let name = String::from_utf8_lossy(trimmed).into_owned();
        validate_child_name(&name)?;

        if entries.len() >= CRAMFS_MAX_ENTRIES {
            return Err(ZiprError::CorruptHeader(format!(
                "CramFS entry count exceeded safety limit ({CRAMFS_MAX_ENTRIES})"
            )));
        }

        let full_path = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        validate_entry_path(&full_path)?;

        let id = entries.len() as u64;
        let ftype = child.mode & S_IFMT;
        match ftype {
            S_IFDIR => {
                let mut e = VfsEntry::from_raw_path(id, &full_path, true);
                e.permissions = Some((child.mode & 0x0FFF) as u32);
                e.codec = CodecId::Deflate;
                entries.push(e);
                files.push(None);
                walk_dir(
                    bytes,
                    sb,
                    child,
                    &full_path,
                    depth + 1,
                    visited_dirs,
                    total_symlink_bytes,
                    max_total_symlink_bytes,
                    entries,
                    files,
                )?;
            }
            S_IFREG => {
                let loc = CramFsFileLoc {
                    data_offset: child.offset,
                    size: child.size,
                };
                let mut e = VfsEntry::from_raw_path(id, &full_path, false);
                e.size = child.size as u64;
                e.packed_size = compute_cramfs_packed_size(bytes, sb, loc);
                e.permissions = Some((child.mode & 0x0FFF) as u32);
                e.codec = CodecId::Deflate;
                entries.push(e);
                files.push(Some(loc));
            }
            S_IFLNK => {
                let loc = CramFsFileLoc {
                    data_offset: child.offset,
                    size: child.size,
                };
                let next_symlink_bytes = total_symlink_bytes
                    .checked_add(loc.size as usize)
                    .ok_or_else(|| {
                        ZiprError::CorruptHeader("CramFS cumulative symlink size overflow".into())
                    })?;
                if next_symlink_bytes > max_total_symlink_bytes {
                    return Err(ZiprError::CorruptHeader(format!(
                        "CramFS cumulative symlink target bytes ({next_symlink_bytes}) exceeded safety limit ({max_total_symlink_bytes})"
                    )));
                }
                *total_symlink_bytes = next_symlink_bytes;
                let target = decode_symlink_target(bytes, sb, loc)?;
                let mut e = VfsEntry::from_raw_path(id, &full_path, false);
                e.is_symlink = true;
                e.symlink_target = Some(target);
                e.size = child.size as u64;
                e.permissions = Some((child.mode & 0x0FFF) as u32);
                e.codec = CodecId::Deflate;
                entries.push(e);
                files.push(None);
            }
            _ => {}
        }

        pos = name_end;
    }

    Ok(())
}

pub struct CramFsContainer {
    source: ArchiveSource,
    sb: CramFsSuperblock,
    entries: Vec<VfsEntry>,
    files: Vec<Option<CramFsFileLoc>>,
}

impl CramFsContainer {
    pub fn open(source: ArchiveSource) -> Result<Self> {
        Self::open_with_symlink_budget(source, CRAMFS_MAX_TOTAL_SYMLINK_BYTES)
    }

    fn open_with_symlink_budget(
        source: ArchiveSource,
        max_total_symlink_bytes: usize,
    ) -> Result<Self> {
        let bytes = source.as_bytes();
        let sb = parse_superblock(bytes)?;
        let mut visited_dirs = HashSet::new();
        let mut total_symlink_bytes = 0usize;
        let mut entries = Vec::new();
        let mut files = Vec::new();
        walk_dir(
            bytes,
            &sb,
            sb.root,
            "",
            0,
            &mut visited_dirs,
            &mut total_symlink_bytes,
            max_total_symlink_bytes,
            &mut entries,
            &mut files,
        )?;
        Ok(Self {
            source,
            sb,
            entries,
            files,
        })
    }
}

impl ArchiveContainer for CramFsContainer {
    fn format(&self) -> FormatId {
        FormatId::CramFs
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
        let loc = self
            .files
            .get(idx)
            .and_then(|o| *o)
            .ok_or_else(|| ZiprError::EntryNotFound(entry_id.to_string()))?;
        let cap_u64 = max_bytes.map_or(loc.size as u64, |m| (loc.size as u64).min(m as u64));
        if cap_u64 > MAX_IN_MEMORY_BYTES as u64 {
            return Err(ZiprError::Codec {
                codec: "CramFS".into(),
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
        let guard = BombGuard::new(BombLimits::default());
        let cancel = AtomicBool::new(false);
        stream_cramfs_file(
            self.source.as_bytes(),
            &self.sb,
            loc,
            &entry.path,
            entry.packed_size,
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
        let default_cancel = AtomicBool::new(false);
        let cancel = cancel_flag.unwrap_or(&default_cancel);
        if cancel.load(Ordering::Relaxed) {
            return Err(ZiprError::Cancelled);
        }
        let loc = self
            .files
            .get(idx)
            .and_then(|o| *o)
            .ok_or_else(|| ZiprError::EntryNotFound(entry_id.to_string()))?;
        let guard = BombGuard::new(*limits);
        guard.record_file()?;
        stream_cramfs_file(
            self.source.as_bytes(),
            &self.sb,
            loc,
            &entry.path,
            entry.packed_size,
            out,
            None,
            None,
            &guard,
            cancel,
        )
    }

    fn verify_all(&self, _password: Option<&str>) -> Result<(u64, u64)> {
        let guard = BombGuard::new(BombLimits::default());
        let cancel = AtomicBool::new(false);
        let mut files = 0u64;
        let mut total_bytes = 0u64;
        let mut archive_written = 0u64;
        for (idx, entry) in self.entries.iter().enumerate() {
            if entry.is_dir || entry.is_symlink {
                continue;
            }
            if let Some(loc) = self.files.get(idx).and_then(|o| *o) {
                guard.record_file()?;
                let n = stream_cramfs_file(
                    self.source.as_bytes(),
                    &self.sb,
                    loc,
                    &entry.path,
                    entry.packed_size,
                    &mut io::sink(),
                    None,
                    Some(&mut archive_written),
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

        for (entry, target_ref) in &file_targets {
            if options.cancel_flag.load(Ordering::Relaxed) {
                return Err(ZiprError::Cancelled);
            }
            let idx = usize::try_from(entry.id)
                .map_err(|_| ZiprError::EntryNotFound(entry.id.to_string()))?;
            let loc = self
                .files
                .get(idx)
                .and_then(|o| *o)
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
                stream_cramfs_file(
                    self.source.as_bytes(),
                    &self.sb,
                    loc,
                    &entry.path,
                    entry.packed_size,
                    &mut writer,
                    None,
                    Some(&mut archive_written),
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
    use flate2::{Compression, write::ZlibEncoder};

    fn zlib_compress(data: &[u8]) -> Vec<u8> {
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    fn encode_inode(mode: u16, uid: u16, size: u32, gid: u8, namelen: usize, offset: usize) -> [u8; 12] {
        assert_eq!(namelen % 4, 0);
        assert_eq!(offset % 4, 0);
        let mut buf = [0u8; 12];
        buf[0..2].copy_from_slice(&mode.to_le_bytes());
        buf[2..4].copy_from_slice(&uid.to_le_bytes());
        let size_gid = (size & 0x00FF_FFFF) | ((gid as u32) << 24);
        buf[4..8].copy_from_slice(&size_gid.to_le_bytes());
        let name_off = (((namelen / 4) as u32) & 0x3F) | ((((offset / 4) as u32) & 0x03FF_FFFF) << 6);
        buf[8..12].copy_from_slice(&name_off.to_le_bytes());
        buf
    }

    fn pad4(bytes: &[u8]) -> Vec<u8> {
        let mut v = bytes.to_vec();
        while v.len() % 4 != 0 {
            v.push(0);
        }
        v
    }

    fn write_cramfs_file(img: &mut Vec<u8>, data: &[u8], ext_uncompressed: bool, hole_block: bool) -> usize {
        while img.len() % 4 != 0 {
            img.push(0);
        }
        let start = img.len();
        if data.is_empty() {
            return start;
        }
        let num_blocks = data.len().div_ceil(CRAMFS_PAGE_SIZE);
        img.resize(start + num_blocks * 4, 0);
        for (i, chunk) in data.chunks(CRAMFS_PAGE_SIZE).enumerate() {
            let ptr = if hole_block && i == 1 {
                img.len() as u32
            } else if ext_uncompressed && i == 0 {
                img.extend_from_slice(chunk);
                (img.len() as u32) | CRAMFS_BLK_FLAG_UNCOMPRESSED
            } else {
                let comp = zlib_compress(chunk);
                img.extend_from_slice(&comp);
                img.len() as u32
            };
            img[start + i * 4..start + i * 4 + 4].copy_from_slice(&ptr.to_le_bytes());
        }
        start
    }

    fn finalize_superblock(img: &mut [u8], flags: u32, root_inode: [u8; 12]) {
        let len = img.len() as u32;
        img[0..4].copy_from_slice(&CRAMFS_MAGIC.to_le_bytes());
        img[4..8].copy_from_slice(&len.to_le_bytes());
        img[8..12].copy_from_slice(&flags.to_le_bytes());
        img[16..32].copy_from_slice(CRAMFS_SIGNATURE);
        img[32..36].copy_from_slice(&0u32.to_le_bytes());
        img[48..60].copy_from_slice(b"test-cramfs\0");
        img[64..76].copy_from_slice(&root_inode);
        if (flags & CRAMFS_FLAG_FSID_VERSION_2) != 0 {
            let crc = cramfs_crc32(img);
            img[32..36].copy_from_slice(&crc.to_le_bytes());
        }
    }

    fn build_sample_cramfs() -> (Vec<u8>, Vec<u8>) {
        let mut img = vec![0u8; CRAMFS_MIN_IMAGE_SIZE];
        let mut big = vec![0x41u8; CRAMFS_PAGE_SIZE];
        big.extend_from_slice(&vec![0u8; CRAMFS_PAGE_SIZE]); // hole block
        big.extend_from_slice(b"tail-block-data!");
        let big_off = write_cramfs_file(&mut img, &big, true, true);
        let sym_off = write_cramfs_file(&mut img, b"sub/big.bin", false, false);
        let hello_off = write_cramfs_file(&mut img, b"hello cramfs", false, false);

        // sub directory containing big.bin
        while img.len() % 4 != 0 {
            img.push(0);
        }
        let sub_dir_off = img.len();
        let big_name = pad4(b"big.bin");
        img.extend_from_slice(&encode_inode(S_IFREG | 0o644, 0, big.len() as u32, 0, big_name.len(), big_off));
        img.extend_from_slice(&big_name);
        let sub_dir_size = (img.len() - sub_dir_off) as u32;

        // root directory containing hello.txt, sub/, link.bin
        while img.len() % 4 != 0 {
            img.push(0);
        }
        let root_off = img.len();
        let h_name = pad4(b"hello.txt");
        img.extend_from_slice(&encode_inode(S_IFREG | 0o644, 0, 12, 0, h_name.len(), hello_off));
        img.extend_from_slice(&h_name);
        let s_name = pad4(b"sub");
        img.extend_from_slice(&encode_inode(S_IFDIR | 0o755, 0, sub_dir_size, 0, s_name.len(), sub_dir_off));
        img.extend_from_slice(&s_name);
        let l_name = pad4(b"link.bin");
        img.extend_from_slice(&encode_inode(S_IFLNK | 0o777, 0, 11, 0, l_name.len(), sym_off));
        img.extend_from_slice(&l_name);
        let root_size = (img.len() - root_off) as u32;

        let root_inode = encode_inode(S_IFDIR | 0o755, 0, root_size, 0, 0, root_off);
        finalize_superblock(
            &mut img,
            CRAMFS_FLAG_FSID_VERSION_2 | CRAMFS_FLAG_EXT_BLOCK_POINTERS,
            root_inode,
        );
        (img, big)
    }

    #[test]
    fn cramfs_roundtrip_extract_verify_and_write() {
        let (img, big) = build_sample_cramfs();
        let container =
            CramFsContainer::open(ArchiveSource::from_bytes("rootfs.cramfs", img)).unwrap();
        assert_eq!(container.format(), FormatId::CramFs);
        assert_eq!(container.entries().len(), 4);

        let hello = container.entries().iter().find(|e| e.path == "hello.txt").unwrap();
        assert_eq!(container.read_entry_bytes(hello.id, None, None).unwrap(), b"hello cramfs");

        let big_entry = container.entries().iter().find(|e| e.path == "sub/big.bin").unwrap();
        assert!(big_entry.packed_size > CRAMFS_PAGE_SIZE as u64);
        assert!(big_entry.packed_size < big.len() as u64);
        assert_eq!(container.read_entry_bytes(big_entry.id, None, None).unwrap(), big);

        let sym = container.entries().iter().find(|e| e.path == "link.bin").unwrap();
        assert!(sym.is_symlink);
        assert_eq!(sym.symlink_target.as_deref(), Some("sub/big.bin"));

        let mut streamed = Vec::new();
        let n = container
            .write_entry_to(big_entry.id, None, &BombLimits::default(), None, &mut streamed)
            .unwrap();
        assert_eq!(n, big.len() as u64);
        assert_eq!(streamed, big);

        assert_eq!(container.verify_all(None).unwrap(), (2, 12 + big.len() as u64));

        let tmp = tempfile::tempdir().unwrap();
        let sum = container.extract_to(&ExtractOptions::new(tmp.path()), None).unwrap();
        assert_eq!(sum.files_extracted, 2);
        assert_eq!(fs::read(tmp.path().join("hello.txt")).unwrap(), b"hello cramfs");
        assert_eq!(fs::read(tmp.path().join("sub/big.bin")).unwrap(), big);
        assert!(!tmp.path().join("link.bin").exists());
    }

    #[test]
    fn cramfs_rejects_bad_crc_cycle_and_traversal() {
        let (mut bad_crc, _) = build_sample_cramfs();
        bad_crc[32] ^= 0xFF;
        assert!(matches!(
            CramFsContainer::open(ArchiveSource::from_bytes("bad.cramfs", bad_crc)),
            Err(ZiprError::CorruptHeader(_))
        ));

        // Directory cycle
        let mut cyc = vec![0u8; CRAMFS_MIN_IMAGE_SIZE];
        let dir_off = cyc.len();
        let name = pad4(b"loop");
        cyc.extend_from_slice(&encode_inode(S_IFDIR | 0o755, 0, (12 + name.len()) as u32, 0, name.len(), dir_off));
        cyc.extend_from_slice(&name);
        let root_inode = encode_inode(S_IFDIR | 0o755, 0, (12 + name.len()) as u32, 0, 0, dir_off);
        finalize_superblock(&mut cyc, CRAMFS_FLAG_FSID_VERSION_2, root_inode);
        assert!(matches!(
            CramFsContainer::open(ArchiveSource::from_bytes("cyc.cramfs", cyc)),
            Err(ZiprError::CorruptHeader(_))
        ));

        // Path traversal entry name
        let mut trav = vec![0u8; CRAMFS_MIN_IMAGE_SIZE];
        let t_off = trav.len();
        let bad_name = pad4(b"../x");
        trav.extend_from_slice(&encode_inode(S_IFREG | 0o644, 0, 0, 0, bad_name.len(), 0));
        trav.extend_from_slice(&bad_name);
        let root_inode = encode_inode(S_IFDIR | 0o755, 0, (12 + bad_name.len()) as u32, 0, 0, t_off);
        finalize_superblock(&mut trav, CRAMFS_FLAG_FSID_VERSION_2, root_inode);
        assert!(matches!(
            CramFsContainer::open(ArchiveSource::from_bytes("trav.cramfs", trav)),
            Err(ZiprError::PathTraversal(_))
        ));
    }

    #[test]
    fn cramfs_pure_hole_file_has_zero_packed_size() {
        let mut img = vec![0u8; CRAMFS_MIN_IMAGE_SIZE];
        let hole_size = 64 * 1024u32;
        let num_blocks = (hole_size as usize) / CRAMFS_PAGE_SIZE;
        let file_off = img.len();
        img.resize(file_off + num_blocks * 4, 0);
        let dir_off = img.len();
        let name = pad4(b"holes.bin");
        img.extend_from_slice(&encode_inode(
            S_IFREG | 0o644,
            0,
            hole_size,
            0,
            name.len(),
            file_off,
        ));
        img.extend_from_slice(&name);
        let root_inode = encode_inode(S_IFDIR | 0o755, 0, (12 + name.len()) as u32, 0, 0, dir_off);
        finalize_superblock(&mut img, CRAMFS_FLAG_FSID_VERSION_2, root_inode);

        let c = CramFsContainer::open(ArchiveSource::from_bytes("holes.cramfs", img)).unwrap();
        assert_eq!(c.entries()[0].size, hole_size as u64);
        assert_eq!(c.entries()[0].packed_size, 0);
        assert_eq!(
            c.read_entry_bytes(0, None, None).unwrap(),
            vec![0u8; hole_size as usize]
        );
        let tight = BombLimits {
            max_compression_ratio: Some(250.0),
            ratio_check_min_bytes: 16 * 1024,
            ..Default::default()
        };
        assert!(matches!(
            c.write_entry_to(0, None, &tight, None, &mut io::sink()),
            Err(ZiprError::CorruptHeader(ref m)) if m.contains("decompression bomb")
        ));
    }

    #[test]
    fn cramfs_rejects_shared_directory_dag_and_symlink_byte_cap() {
        // Non-cyclic diamond DAG: root -> d1 -> shared, root -> d2 -> shared.
        let mut dag = vec![0u8; CRAMFS_MIN_IMAGE_SIZE];
        let leaf_name = pad4(b"f");
        let shared_off = dag.len();
        dag.extend_from_slice(&encode_inode(
            S_IFREG | 0o644,
            0,
            0,
            0,
            leaf_name.len(),
            0,
        ));
        dag.extend_from_slice(&leaf_name);
        let shared_size = (dag.len() - shared_off) as u32;

        let root_off = dag.len();
        let d1_name = pad4(b"d1");
        dag.extend_from_slice(&encode_inode(
            S_IFDIR | 0o755,
            0,
            shared_size,
            0,
            d1_name.len(),
            shared_off,
        ));
        dag.extend_from_slice(&d1_name);
        let d2_name = pad4(b"d2");
        dag.extend_from_slice(&encode_inode(
            S_IFDIR | 0o755,
            0,
            shared_size,
            0,
            d2_name.len(),
            shared_off,
        ));
        dag.extend_from_slice(&d2_name);
        let root_size = (dag.len() - root_off) as u32;
        let root_inode = encode_inode(S_IFDIR | 0o755, 0, root_size, 0, 0, root_off);
        finalize_superblock(&mut dag, CRAMFS_FLAG_FSID_VERSION_2, root_inode);

        let err = CramFsContainer::open(ArchiveSource::from_bytes("dag.cramfs", dag))
            .err()
            .expect("shared directory DAG must fail");
        assert!(err.to_string().contains("cycle"), "{err}");

        // Cumulative symlink bytes cap.
        let mut sym_img = vec![0u8; CRAMFS_MIN_IMAGE_SIZE];
        let target = vec![b'a'; 100];
        let s1_off = write_cramfs_file(&mut sym_img, &target, false, false);
        let s2_off = write_cramfs_file(&mut sym_img, &target, false, false);
        while sym_img.len() % 4 != 0 {
            sym_img.push(0);
        }
        let s_root_off = sym_img.len();
        let n1 = pad4(b"l1");
        sym_img.extend_from_slice(&encode_inode(
            S_IFLNK | 0o777,
            0,
            target.len() as u32,
            0,
            n1.len(),
            s1_off,
        ));
        sym_img.extend_from_slice(&n1);
        let n2 = pad4(b"l2");
        sym_img.extend_from_slice(&encode_inode(
            S_IFLNK | 0o777,
            0,
            target.len() as u32,
            0,
            n2.len(),
            s2_off,
        ));
        sym_img.extend_from_slice(&n2);
        let s_root_size = (sym_img.len() - s_root_off) as u32;
        let s_root = encode_inode(S_IFDIR | 0o755, 0, s_root_size, 0, 0, s_root_off);
        finalize_superblock(&mut sym_img, CRAMFS_FLAG_FSID_VERSION_2, s_root);

        let err = CramFsContainer::open_with_symlink_budget(
            ArchiveSource::from_bytes("sym.cramfs", sym_img),
            150,
        )
        .err()
        .expect("cumulative symlink cap must fail");
        assert!(err.to_string().contains("cumulative symlink"), "{err}");
    }

    #[test]
    fn cramfs_verify_all_and_extract_block_shared_bomb() {
        let mut img = vec![0u8; CRAMFS_MIN_IMAGE_SIZE];
        let hole_size = 4 * 1024 * 1024u32;
        let num_blocks = (hole_size as usize) / CRAMFS_PAGE_SIZE;
        let file_off = img.len();
        img.resize(file_off + num_blocks * 4, 0);

        let dir_off = img.len();
        for i in 0..10u32 {
            let name = pad4(format!("f{i}.bin").as_bytes());
            img.extend_from_slice(&encode_inode(
                S_IFREG | 0o644,
                0,
                hole_size,
                0,
                name.len(),
                file_off,
            ));
            img.extend_from_slice(&name);
        }
        let dir_size = (img.len() - dir_off) as u32;
        let root_inode = encode_inode(S_IFDIR | 0o755, 0, dir_size, 0, 0, dir_off);
        finalize_superblock(&mut img, CRAMFS_FLAG_FSID_VERSION_2, root_inode);

        let c = CramFsContainer::open(ArchiveSource::from_bytes("bomb.cramfs", img)).unwrap();
        assert_eq!(c.entries().len(), 10);
        assert!(matches!(
            c.verify_all(None),
            Err(ZiprError::CorruptHeader(ref m)) if m.contains("decompression bomb")
        ));
        let tmp = tempfile::tempdir().unwrap();
        assert!(matches!(
            c.extract_to(&ExtractOptions::new(tmp.path()), None),
            Err(ZiprError::CorruptHeader(ref m)) if m.contains("decompression bomb")
        ));
        assert!(!tmp.path().join("f9.bin").exists());
    }

    #[test]
    fn cramfs_read_entry_bytes_stops_early_at_cap() {
        let mut img = vec![0u8; CRAMFS_MIN_IMAGE_SIZE];
        let mut blk0 = vec![b'X'; CRAMFS_PAGE_SIZE];
        blk0[..16].copy_from_slice(b"0123456789abcdef");
        let comp0 = zlib_compress(&blk0);
        let corrupt1 = [0xFFu8, 0xFE, 0xFD, 0xFC];

        let file_off = img.len();
        img.resize(file_off + 8, 0);
        img.extend_from_slice(&comp0);
        let end0 = img.len() as u32;
        img.extend_from_slice(&corrupt1);
        let end1 = img.len() as u32;
        img[file_off..file_off + 4].copy_from_slice(&end0.to_le_bytes());
        img[file_off + 4..file_off + 8].copy_from_slice(&end1.to_le_bytes());

        while img.len() % 4 != 0 {
            img.push(0);
        }
        let dir_off = img.len();
        let name = pad4(b"preview.bin");
        img.extend_from_slice(&encode_inode(
            S_IFREG | 0o644,
            0,
            (CRAMFS_PAGE_SIZE * 2) as u32,
            0,
            name.len(),
            file_off,
        ));
        img.extend_from_slice(&name);
        let dir_size = (img.len() - dir_off) as u32;
        let root_inode = encode_inode(S_IFDIR | 0o755, 0, dir_size, 0, 0, dir_off);
        finalize_superblock(&mut img, CRAMFS_FLAG_FSID_VERSION_2, root_inode);

        let c = CramFsContainer::open(ArchiveSource::from_bytes("preview.cramfs", img)).unwrap();
        assert_eq!(c.read_entry_bytes(0, None, Some(0)).unwrap(), Vec::<u8>::new());
        assert_eq!(
            c.read_entry_bytes(0, None, Some(16)).unwrap(),
            b"0123456789abcdef"
        );
        assert!(c.read_entry_bytes(0, None, None).is_err());
        assert!(c.verify_all(None).is_err());
    }
}
