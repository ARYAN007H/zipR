use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::io::{self, BufWriter, Read, Write};
use std::sync::Mutex;
use std::sync::atomic::Ordering;
use std::time::Instant;

use flate2::read::ZlibDecoder;
use lzma_rust2::{LzmaReader, XzReader};
use zipr_core::{
    ArchiveContainer, ArchiveSource, BombGuard, CodecId, DropCacheBufWriter, ExtractOptions,
    ExtractSummary, FormatId, ProgressUpdate, Result, VfsEntry, ZiprError,
    open_target_for_policy_checked, prepare_extract_targets, set_file_mtime_safe,
    set_file_permissions_safe,
};

/// Little-endian SquashFS v4.0 superblock magic (`"hsqs"`).
const SQUASHFS_MAGIC: u32 = 0x7371_7368;
const SQUASHFS_SUPERBLOCK_SIZE: usize = 96;
const SQUASHFS_META_BLOCK_CAP: usize = 8192;
const SQUASHFS_META_CACHE_CAP: usize = 64;
const SQUASHFS_MAX_DEPTH: usize = 64;
const SQUASHFS_MAX_ENTRIES: usize = 250_000;
const SQUASHFS_MAX_FRAGMENTS: usize = 250_000;
const SQUASHFS_MAX_SYMLINK_LEN: usize = 65_536;
const SQUASHFS_NO_TABLE: u64 = u64::MAX;
const SQUASHFS_NO_FRAGMENT: u32 = 0xFFFF_FFFF;
const SQUASHFS_DATA_UNCOMPRESSED_BIT: u32 = 1 << 24;
const SQUASHFS_DATA_SIZE_MASK: u32 = (1 << 24) - 1;
const SQUASHFS_META_UNCOMPRESSED_BIT: u16 = 0x8000;
const SQUASHFS_META_SIZE_MASK: u16 = 0x7FFF;
const MAX_DISK_IN_MEMORY_BYTES: usize = 256 * 1024 * 1024;
const SQUASHFS_LZMA_MEM_LIMIT: u32 = 128 * 1024 * 1024;

const INODE_BASIC_DIR: u16 = 1;
const INODE_BASIC_FILE: u16 = 2;
const INODE_BASIC_SYMLINK: u16 = 3;
const INODE_EXT_DIR: u16 = 8;
const INODE_EXT_FILE: u16 = 9;
const INODE_EXT_SYMLINK: u16 = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SquashCompression {
    Gzip,
    Lzma,
    Xz,
    Lz4,
    Zstd,
}

impl SquashCompression {
    fn from_id(id: u16) -> Result<Self> {
        match id {
            1 => Ok(Self::Gzip),
            2 => Ok(Self::Lzma),
            3 => Err(ZiprError::UnsupportedFormat(
                "SquashFS LZO compression (id=3) is not supported".into(),
            )),
            4 => Ok(Self::Xz),
            5 => Ok(Self::Lz4),
            6 => Ok(Self::Zstd),
            other => Err(ZiprError::UnsupportedFormat(format!(
                "SquashFS compression id={other} is not supported"
            ))),
        }
    }

    fn codec_id(self) -> CodecId {
        match self {
            Self::Gzip => CodecId::Deflate,
            Self::Lzma => CodecId::Lzma,
            Self::Xz => CodecId::Lzma2,
            Self::Lz4 => CodecId::Lz4,
            Self::Zstd => CodecId::Zstd,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct SquashSuperblock {
    inode_count: u32,
    block_size: u32,
    fragment_entry_count: u32,
    compression: SquashCompression,
    root_inode_ref: u64,
    bytes_used: u64,
    inode_table_start: u64,
    directory_table_start: u64,
    fragment_table_start: u64,
}

#[derive(Debug, Clone, Copy)]
struct FragmentEntry {
    start_block: u64,
    size: u32,
}

#[derive(Debug, Clone)]
struct SquashFileLayout {
    blocks_start: u64,
    file_size: u64,
    fragment_index: u32,
    fragment_offset: u32,
    block_sizes: Vec<u32>,
}

/// Bounded FIFO/LRU cache of decoded 8 KiB SquashFS metadata blocks.
struct MetaCache {
    cap: usize,
    order: VecDeque<u64>,
    map: HashMap<u64, (Vec<u8>, u64)>,
}

impl MetaCache {
    fn new(cap: usize) -> Self {
        Self {
            cap,
            order: VecDeque::with_capacity(cap),
            map: HashMap::with_capacity(cap),
        }
    }

    fn get(&mut self, abs_pos: u64) -> Option<(Vec<u8>, u64)> {
        let val = self.map.get(&abs_pos)?.clone();
        if let Some(pos) = self.order.iter().position(|&k| k == abs_pos) {
            self.order.remove(pos);
            self.order.push_back(abs_pos);
        }
        Some(val)
    }

    fn insert(&mut self, abs_pos: u64, decoded: Vec<u8>, next_abs_pos: u64) {
        if self.map.contains_key(&abs_pos) {
            return;
        }
        if self.order.len() >= self.cap
            && let Some(evict) = self.order.pop_front()
        {
            self.map.remove(&evict);
        }
        self.order.push_back(abs_pos);
        self.map.insert(abs_pos, (decoded, next_abs_pos));
    }
}

struct MetaReader<'a> {
    bytes: &'a [u8],
    limit: usize,
    compression: SquashCompression,
    cache: Mutex<MetaCache>,
}

impl<'a> MetaReader<'a> {
    fn new(bytes: &'a [u8], limit: usize, compression: SquashCompression) -> Self {
        Self {
            bytes,
            limit,
            compression,
            cache: Mutex::new(MetaCache::new(SQUASHFS_META_CACHE_CAP)),
        }
    }

    fn read_block(&self, abs_pos: u64) -> Result<(Vec<u8>, u64)> {
        if let Ok(mut guard) = self.cache.lock()
            && let Some(hit) = guard.get(abs_pos)
        {
            return Ok(hit);
        }
        let pos = usize::try_from(abs_pos)
            .map_err(|_| ZiprError::CorruptHeader("SquashFS metadata offset overflow".into()))?;
        let hdr_end = pos
            .checked_add(2)
            .ok_or_else(|| ZiprError::CorruptHeader("SquashFS metadata header overflow".into()))?;
        if hdr_end > self.limit {
            return Err(ZiprError::CorruptHeader(
                "SquashFS metadata block header out of bounds".into(),
            ));
        }
        let raw_hdr = u16::from_le_bytes([self.bytes[pos], self.bytes[pos + 1]]);
        let uncompressed = (raw_hdr & SQUASHFS_META_UNCOMPRESSED_BIT) != 0;
        let on_disk_len = (raw_hdr & SQUASHFS_META_SIZE_MASK) as usize;
        if on_disk_len == 0 {
            return Err(ZiprError::CorruptHeader(
                "SquashFS metadata block has zero length".into(),
            ));
        }
        if uncompressed && on_disk_len > SQUASHFS_META_BLOCK_CAP {
            return Err(ZiprError::CorruptHeader(format!(
                "SquashFS uncompressed metadata block ({on_disk_len} bytes) exceeds 8192 cap"
            )));
        }
        let data_end = hdr_end
            .checked_add(on_disk_len)
            .ok_or_else(|| ZiprError::CorruptHeader("SquashFS metadata length overflow".into()))?;
        if data_end > self.limit {
            return Err(ZiprError::CorruptHeader(
                "SquashFS metadata block truncated".into(),
            ));
        }
        let payload = &self.bytes[hdr_end..data_end];
        let decoded = if uncompressed {
            payload.to_vec()
        } else {
            decompress_squashfs_block(self.compression, payload, SQUASHFS_META_BLOCK_CAP, true)?
        };
        if decoded.len() > SQUASHFS_META_BLOCK_CAP {
            return Err(ZiprError::CorruptHeader(
                "SquashFS decoded metadata block exceeds 8192 bytes".into(),
            ));
        }
        let next_abs = data_end as u64;
        if let Ok(mut guard) = self.cache.lock() {
            guard.insert(abs_pos, decoded.clone(), next_abs);
        }
        Ok((decoded, next_abs))
    }

    fn read_at(&self, table_start: u64, block_off: u64, byte_off: u16, len: usize) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(len.min(SQUASHFS_META_BLOCK_CAP));
        let mut cur_abs = table_start
            .checked_add(block_off)
            .ok_or_else(|| ZiprError::CorruptHeader("SquashFS table offset overflow".into()))?;
        let mut cur_off = byte_off as usize;
        let mut remaining = len;
        let mut hops = 0usize;
        while remaining > 0 {
            hops += 1;
            if hops > 1024 {
                return Err(ZiprError::CorruptHeader(
                    "SquashFS metadata read spanned too many blocks".into(),
                ));
            }
            let (blk, next_abs) = self.read_block(cur_abs)?;
            if cur_off > blk.len() {
                return Err(ZiprError::CorruptHeader(
                    "SquashFS metadata intra-block offset out of bounds".into(),
                ));
            }
            let avail = blk.len() - cur_off;
            if avail == 0 {
                cur_abs = next_abs;
                cur_off = 0;
                continue;
            }
            let take = remaining.min(avail);
            out.extend_from_slice(&blk[cur_off..cur_off + take]);
            remaining -= take;
            cur_abs = next_abs;
            cur_off = 0;
        }
        Ok(out)
    }

    fn cursor(&self, table_start: u64, block_off: u64, byte_off: u16) -> Result<MetaCursor<'_, 'a>> {
        let cur_abs = table_start
            .checked_add(block_off)
            .ok_or_else(|| ZiprError::CorruptHeader("SquashFS cursor offset overflow".into()))?;
        let (buf, next_abs) = self.read_block(cur_abs)?;
        let pos = byte_off as usize;
        if pos > buf.len() {
            return Err(ZiprError::CorruptHeader(
                "SquashFS cursor offset past end of metadata block".into(),
            ));
        }
        Ok(MetaCursor {
            reader: self,
            buf,
            pos,
            next_abs,
        })
    }
}

struct MetaCursor<'r, 'a> {
    reader: &'r MetaReader<'a>,
    buf: Vec<u8>,
    pos: usize,
    next_abs: u64,
}

impl MetaCursor<'_, '_> {
    fn read_exact(&mut self, len: usize) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(len.min(SQUASHFS_META_BLOCK_CAP));
        let mut remaining = len;
        let mut hops = 0usize;
        while remaining > 0 {
            if self.pos >= self.buf.len() {
                hops += 1;
                if hops > 1024 {
                    return Err(ZiprError::CorruptHeader(
                        "SquashFS cursor spanned too many metadata blocks".into(),
                    ));
                }
                let (next_buf, next_abs) = self.reader.read_block(self.next_abs)?;
                self.buf = next_buf;
                self.next_abs = next_abs;
                self.pos = 0;
                if self.buf.is_empty() {
                    return Err(ZiprError::CorruptHeader(
                        "SquashFS unexpected empty metadata block".into(),
                    ));
                }
            }
            let take = remaining.min(self.buf.len() - self.pos);
            out.extend_from_slice(&self.buf[self.pos..self.pos + take]);
            self.pos += take;
            remaining -= take;
        }
        Ok(out)
    }

    fn read_u16(&mut self) -> Result<u16> {
        let b = self.read_exact(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn read_i16(&mut self) -> Result<i16> {
        let b = self.read_exact(2)?;
        Ok(i16::from_le_bytes([b[0], b[1]]))
    }

    fn read_u32(&mut self) -> Result<u32> {
        let b = self.read_exact(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_u64(&mut self) -> Result<u64> {
        let b = self.read_exact(8)?;
        Ok(u64::from_le_bytes(b[..8].try_into().expect("8")))
    }
}

fn read_to_end_capped_codec<R: Read>(reader: R, codec: &str, max_len: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(max_len.min(64 * 1024));
    let mut limited = reader.take((max_len as u64).saturating_add(1));
    limited.read_to_end(&mut out).map_err(|e| ZiprError::Codec {
        codec: codec.into(),
        message: e.to_string(),
    })?;
    if out.len() > max_len {
        return Err(ZiprError::Codec {
            codec: codec.into(),
            message: format!("SquashFS block output exceeds {max_len}-byte cap"),
        });
    }
    Ok(out)
}

fn decompress_squashfs_block(
    compression: SquashCompression,
    input: &[u8],
    max_len: usize,
    is_metadata: bool,
) -> Result<Vec<u8>> {
    match compression {
        SquashCompression::Gzip => {
            read_to_end_capped_codec(ZlibDecoder::new(input), "SquashFS(zlib)", max_len)
        }
        SquashCompression::Lzma => {
            let dec = LzmaReader::new_mem_limit(input, SQUASHFS_LZMA_MEM_LIMIT, None).map_err(|e| {
                ZiprError::Codec {
                    codec: "SquashFS(LZMA)".into(),
                    message: e.to_string(),
                }
            })?;
            read_to_end_capped_codec(dec, "SquashFS(LZMA)", max_len)
        }
        SquashCompression::Xz => {
            read_to_end_capped_codec(XzReader::new(input, true), "SquashFS(XZ)", max_len)
        }
        SquashCompression::Lz4 => {
            if max_len == 0 {
                return Ok(Vec::new());
            }
            let mut out = vec![0u8; max_len];
            let written = lz4_flex::block::decompress_into(input, &mut out).map_err(|e| {
                ZiprError::Codec {
                    codec: "SquashFS(LZ4)".into(),
                    message: e.to_string(),
                }
            })?;
            if !is_metadata && written > max_len {
                return Err(ZiprError::Codec {
                    codec: "SquashFS(LZ4)".into(),
                    message: "LZ4 block exceeded expected size".into(),
                });
            }
            out.truncate(written);
            Ok(out)
        }
        SquashCompression::Zstd => {
            let dec = zstd::stream::read::Decoder::new(input)
                .map_err(|e| ZiprError::Codec {
                    codec: "SquashFS(Zstd)".into(),
                    message: e.to_string(),
                })?
                .single_frame();
            read_to_end_capped_codec(dec, "SquashFS(Zstd)", max_len)
        }
    }
}

fn parse_superblock(bytes: &[u8]) -> Result<SquashSuperblock> {
    if bytes.len() < SQUASHFS_SUPERBLOCK_SIZE {
        return Err(ZiprError::CorruptHeader(
            "SquashFS image smaller than 96-byte superblock".into(),
        ));
    }
    let magic = u32::from_le_bytes(bytes[0..4].try_into().expect("4"));
    if magic != SQUASHFS_MAGIC {
        return Err(ZiprError::CorruptHeader(format!(
            "invalid SquashFS magic 0x{magic:08x} (expected little-endian 'hsqs')"
        )));
    }
    let inode_count = u32::from_le_bytes(bytes[4..8].try_into().expect("4"));
    let block_size = u32::from_le_bytes(bytes[12..16].try_into().expect("4"));
    if !(4096..=1_048_576).contains(&block_size) || !block_size.is_power_of_two() {
        return Err(ZiprError::CorruptHeader(format!(
            "invalid SquashFS block_size {block_size} (must be power of two in 4 KiB..=1 MiB)"
        )));
    }
    let fragment_entry_count = u32::from_le_bytes(bytes[16..20].try_into().expect("4"));
    if (fragment_entry_count as usize) > SQUASHFS_MAX_FRAGMENTS {
        return Err(ZiprError::CorruptHeader(format!(
            "SquashFS fragment_entry_count ({fragment_entry_count}) exceeds safety limit"
        )));
    }
    let compression_id = u16::from_le_bytes(bytes[20..22].try_into().expect("2"));
    let compression = SquashCompression::from_id(compression_id)?;
    let block_log = u16::from_le_bytes(bytes[22..24].try_into().expect("2"));
    if block_log as u32 != block_size.trailing_zeros() {
        return Err(ZiprError::CorruptHeader(format!(
            "SquashFS block_log ({block_log}) does not match block_size ({block_size})"
        )));
    }
    let major = u16::from_le_bytes(bytes[28..30].try_into().expect("2"));
    let minor = u16::from_le_bytes(bytes[30..32].try_into().expect("2"));
    if major != 4 || minor != 0 {
        return Err(ZiprError::UnsupportedFormat(format!(
            "SquashFS version {major}.{minor} is not supported (expected 4.0)"
        )));
    }
    let root_inode_ref = u64::from_le_bytes(bytes[32..40].try_into().expect("8"));
    let bytes_used = u64::from_le_bytes(bytes[40..48].try_into().expect("8"));
    let inode_table_start = u64::from_le_bytes(bytes[64..72].try_into().expect("8"));
    let directory_table_start = u64::from_le_bytes(bytes[72..80].try_into().expect("8"));
    let fragment_table_start = u64::from_le_bytes(bytes[80..88].try_into().expect("8"));

    if bytes_used < SQUASHFS_SUPERBLOCK_SIZE as u64 || bytes_used > bytes.len() as u64 {
        return Err(ZiprError::CorruptHeader(format!(
            "SquashFS bytes_used ({bytes_used}) out of range for image size {}",
            bytes.len()
        )));
    }
    if inode_table_start < SQUASHFS_SUPERBLOCK_SIZE as u64 || inode_table_start >= bytes_used {
        return Err(ZiprError::CorruptHeader(
            "SquashFS inode_table_start out of bounds".into(),
        ));
    }
    if directory_table_start < SQUASHFS_SUPERBLOCK_SIZE as u64 || directory_table_start >= bytes_used
    {
        return Err(ZiprError::CorruptHeader(
            "SquashFS directory_table_start out of bounds".into(),
        ));
    }
    if fragment_entry_count > 0
        && fragment_table_start != SQUASHFS_NO_TABLE
        && (fragment_table_start < SQUASHFS_SUPERBLOCK_SIZE as u64
            || fragment_table_start >= bytes_used)
    {
        return Err(ZiprError::CorruptHeader(
            "SquashFS fragment_table_start out of bounds".into(),
        ));
    }

    Ok(SquashSuperblock {
        inode_count,
        block_size,
        fragment_entry_count,
        compression,
        root_inode_ref,
        bytes_used,
        inode_table_start,
        directory_table_start,
        fragment_table_start,
    })
}

fn parse_fragment_table(
    bytes: &[u8],
    sb: &SquashSuperblock,
    meta: &MetaReader<'_>,
) -> Result<Vec<FragmentEntry>> {
    if sb.fragment_entry_count == 0 || sb.fragment_table_start == SQUASHFS_NO_TABLE {
        return Ok(Vec::new());
    }
    let count = sb.fragment_entry_count as usize;
    let entries_per_meta = SQUASHFS_META_BLOCK_CAP / 16; // 512
    let num_ptrs = count.div_ceil(entries_per_meta);
    let ptrs_bytes = num_ptrs
        .checked_mul(8)
        .ok_or_else(|| ZiprError::CorruptHeader("SquashFS fragment pointer table overflow".into()))?;
    let tbl_start = usize::try_from(sb.fragment_table_start)
        .map_err(|_| ZiprError::CorruptHeader("SquashFS fragment table offset overflow".into()))?;
    let tbl_end = tbl_start
        .checked_add(ptrs_bytes)
        .ok_or_else(|| ZiprError::CorruptHeader("SquashFS fragment table end overflow".into()))?;
    if tbl_end > sb.bytes_used as usize {
        return Err(ZiprError::CorruptHeader(
            "SquashFS fragment pointer table truncated".into(),
        ));
    }

    let mut out = Vec::with_capacity(count.min(4096));
    let mut remaining = count;
    for i in 0..num_ptrs {
        let p = tbl_start + i * 8;
        let meta_ptr = u64::from_le_bytes(bytes[p..p + 8].try_into().expect("8"));
        if meta_ptr < SQUASHFS_SUPERBLOCK_SIZE as u64 || meta_ptr >= sb.bytes_used {
            return Err(ZiprError::CorruptHeader(
                "SquashFS fragment metadata block pointer out of bounds".into(),
            ));
        }
        let need = remaining.min(entries_per_meta);
        let raw = meta.read_at(meta_ptr, 0, 0, need * 16)?;
        for j in 0..need {
            let off = j * 16;
            let start_block = u64::from_le_bytes(raw[off..off + 8].try_into().expect("8"));
            let size = u32::from_le_bytes(raw[off + 8..off + 12].try_into().expect("4"));
            out.push(FragmentEntry { start_block, size });
        }
        remaining -= need;
    }
    Ok(out)
}

fn validate_entry_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        return Err(ZiprError::PathTraversal(
            format!("invalid SquashFS directory entry name: {name:?}").into(),
        ));
    }
    Ok(())
}

struct ParsedInode {
    inode_number: u32,
    permissions: u32,
    mtime: i64,
    kind: InodeKind,
}

enum InodeKind {
    Dir {
        dir_block_start: u32,
        dir_block_offset: u16,
        file_size: u32,
    },
    File(SquashFileLayout),
    Symlink(String),
    Other,
}

fn read_inode(
    sb: &SquashSuperblock,
    meta: &MetaReader<'_>,
    inode_ref: u64,
) -> Result<ParsedInode> {
    let block_off = inode_ref >> 16;
    let byte_off = (inode_ref & 0xFFFF) as u16;
    let mut cur = meta.cursor(sb.inode_table_start, block_off, byte_off)?;
    let inode_type = cur.read_u16()?;
    let permissions = cur.read_u16()? as u32;
    let _uid_idx = cur.read_u16()?;
    let _gid_idx = cur.read_u16()?;
    let mtime = cur.read_u32()? as i64;
    let inode_number = cur.read_u32()?;

    let kind = match inode_type {
        INODE_BASIC_DIR => {
            let dir_block_start = cur.read_u32()?;
            let _nlink = cur.read_u32()?;
            let file_size = cur.read_u16()? as u32;
            let dir_block_offset = cur.read_u16()?;
            let _parent = cur.read_u32()?;
            InodeKind::Dir {
                dir_block_start,
                dir_block_offset,
                file_size: file_size.saturating_sub(3),
            }
        }
        INODE_EXT_DIR => {
            let _nlink = cur.read_u32()?;
            let file_size = cur.read_u32()?;
            let dir_block_start = cur.read_u32()?;
            let _parent = cur.read_u32()?;
            let _index_count = cur.read_u16()?;
            let dir_block_offset = cur.read_u16()?;
            let _xattr = cur.read_u32()?;
            InodeKind::Dir {
                dir_block_start,
                dir_block_offset,
                file_size: file_size.saturating_sub(3),
            }
        }
        INODE_BASIC_FILE => {
            let blocks_start = cur.read_u32()? as u64;
            let fragment_index = cur.read_u32()?;
            let fragment_offset = cur.read_u32()?;
            let file_size = cur.read_u32()? as u64;
            let bs = sb.block_size as u64;
            let num_blocks = if fragment_index == SQUASHFS_NO_FRAGMENT {
                file_size.div_ceil(bs)
            } else {
                file_size / bs
            };
            let max_blocks = (sb.bytes_used / 1).saturating_add(1).min(4 * 1024 * 1024);
            if num_blocks > max_blocks {
                return Err(ZiprError::CorruptHeader(format!(
                    "SquashFS basic file block count ({num_blocks}) exceeds safety bound"
                )));
            }
            let mut block_sizes = Vec::with_capacity((num_blocks as usize).min(4096));
            for _ in 0..num_blocks {
                block_sizes.push(cur.read_u32()?);
            }
            InodeKind::File(SquashFileLayout {
                blocks_start,
                file_size,
                fragment_index,
                fragment_offset,
                block_sizes,
            })
        }
        INODE_EXT_FILE => {
            let blocks_start = cur.read_u64()?;
            let file_size = cur.read_u64()?;
            let _sparse = cur.read_u64()?;
            let _nlink = cur.read_u32()?;
            let fragment_index = cur.read_u32()?;
            let fragment_offset = cur.read_u32()?;
            let _xattr = cur.read_u32()?;
            let bs = sb.block_size as u64;
            let num_blocks = if fragment_index == SQUASHFS_NO_FRAGMENT {
                file_size.div_ceil(bs)
            } else {
                file_size / bs
            };
            let max_blocks = (sb.bytes_used).saturating_add(1).min(4 * 1024 * 1024);
            if num_blocks > max_blocks {
                return Err(ZiprError::CorruptHeader(format!(
                    "SquashFS extended file block count ({num_blocks}) exceeds safety bound"
                )));
            }
            let mut block_sizes = Vec::with_capacity((num_blocks as usize).min(4096));
            for _ in 0..num_blocks {
                block_sizes.push(cur.read_u32()?);
            }
            InodeKind::File(SquashFileLayout {
                blocks_start,
                file_size,
                fragment_index,
                fragment_offset,
                block_sizes,
            })
        }
        INODE_BASIC_SYMLINK | INODE_EXT_SYMLINK => {
            let _nlink = cur.read_u32()?;
            let target_size = cur.read_u32()? as usize;
            if target_size > SQUASHFS_MAX_SYMLINK_LEN {
                return Err(ZiprError::CorruptHeader(format!(
                    "SquashFS symlink target length ({target_size}) exceeds safety limit"
                )));
            }
            let raw = cur.read_exact(target_size)?;
            InodeKind::Symlink(String::from_utf8_lossy(&raw).into_owned())
        }
        _ => InodeKind::Other,
    };

    Ok(ParsedInode {
        inode_number,
        permissions,
        mtime,
        kind,
    })
}

fn walk_tree(
    sb: &SquashSuperblock,
    meta: &MetaReader<'_>,
    inode_ref: u64,
    prefix: &str,
    depth: usize,
    visited: &mut HashSet<u32>,
    entries: &mut Vec<VfsEntry>,
    layouts: &mut Vec<Option<SquashFileLayout>>,
) -> Result<()> {
    if depth > SQUASHFS_MAX_DEPTH {
        return Err(ZiprError::CorruptHeader(format!(
            "SquashFS directory nesting exceeded max depth {SQUASHFS_MAX_DEPTH}"
        )));
    }
    let inode = read_inode(sb, meta, inode_ref)?;
    if !visited.insert(inode.inode_number) {
        return Err(ZiprError::CorruptHeader(format!(
            "SquashFS inode cycle detected at inode {}",
            inode.inode_number
        )));
    }
    let InodeKind::Dir {
        dir_block_start,
        dir_block_offset,
        file_size,
    } = inode.kind
    else {
        return Err(ZiprError::CorruptHeader(
            "SquashFS directory reference did not point to a directory inode".into(),
        ));
    };

    if file_size == 0 {
        return Ok(());
    }
    let mut dcur = meta.cursor(
        sb.directory_table_start,
        dir_block_start as u64,
        dir_block_offset,
    )?;
    let mut consumed = 0usize;
    let total = file_size as usize;

    while consumed < total {
        if total - consumed < 12 {
            return Err(ZiprError::CorruptHeader(
                "SquashFS truncated directory header".into(),
            ));
        }
        let count_raw = dcur.read_u32()?;
        let start_block = dcur.read_u32()?;
        let _base_inode = dcur.read_u32()?;
        consumed += 12;
        if count_raw >= 256 {
            return Err(ZiprError::CorruptHeader(format!(
                "SquashFS directory header count ({}) exceeds spec max 256",
                count_raw.saturating_add(1)
            )));
        }
        let entry_count = (count_raw as usize) + 1;
        for _ in 0..entry_count {
            if entries.len() >= SQUASHFS_MAX_ENTRIES {
                return Err(ZiprError::CorruptHeader(format!(
                    "SquashFS entry count exceeded safety limit ({SQUASHFS_MAX_ENTRIES})"
                )));
            }
            if total - consumed < 8 {
                return Err(ZiprError::CorruptHeader(
                    "SquashFS truncated directory entry".into(),
                ));
            }
            let offset = dcur.read_u16()?;
            let _inode_delta = dcur.read_i16()?;
            let _entry_type = dcur.read_u16()?;
            let name_len = (dcur.read_u16()? as usize) + 1;
            consumed += 8;
            if name_len > total - consumed {
                return Err(ZiprError::CorruptHeader(
                    "SquashFS directory entry name overflows dir_size".into(),
                ));
            }
            let name_bytes = dcur.read_exact(name_len)?;
            consumed += name_len;
            let name = String::from_utf8_lossy(&name_bytes).into_owned();
            validate_entry_name(&name)?;

            let full_path = if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            };
            let child_ref = ((start_block as u64) << 16) | (offset as u64);
            let child_inode = read_inode(sb, meta, child_ref)?;
            let id = entries.len() as u64;

            match child_inode.kind {
                InodeKind::Dir { .. } => {
                    let mut e = VfsEntry::from_raw_path(id, &full_path, true);
                    e.permissions = Some(child_inode.permissions);
                    e.modified_unix = Some(child_inode.mtime);
                    e.codec = CodecId::Filesystem;
                    entries.push(e);
                    layouts.push(None);
                    walk_tree(
                        sb,
                        meta,
                        child_ref,
                        &full_path,
                        depth + 1,
                        visited,
                        entries,
                        layouts,
                    )?;
                }
                InodeKind::File(layout) => {
                    let mut e = VfsEntry::from_raw_path(id, &full_path, false);
                    let mut packed = 0u64;
                    for &bs in &layout.block_sizes {
                        if bs != 0 {
                            packed = packed.saturating_add((bs & SQUASHFS_DATA_SIZE_MASK) as u64);
                        }
                    }
                    e.size = layout.file_size;
                    e.packed_size = packed.max(1);
                    e.permissions = Some(child_inode.permissions);
                    e.modified_unix = Some(child_inode.mtime);
                    e.codec = sb.compression.codec_id();
                    e.data_offset = layout.blocks_start;
                    e.data_len = packed;
                    entries.push(e);
                    layouts.push(Some(layout));
                }
                InodeKind::Symlink(target) => {
                    let mut e = VfsEntry::from_raw_path(id, &full_path, false);
                    e.is_symlink = true;
                    e.symlink_target = Some(target);
                    e.permissions = Some(child_inode.permissions);
                    e.modified_unix = Some(child_inode.mtime);
                    e.codec = CodecId::Filesystem;
                    entries.push(e);
                    layouts.push(None);
                }
                InodeKind::Other => {
                    // Device nodes / FIFOs / sockets are ignored cleanly.
                }
            }
        }
    }
    Ok(())
}

pub struct SquashFsContainer {
    source: ArchiveSource,
    sb: SquashSuperblock,
    fragments: Vec<FragmentEntry>,
    entries: Vec<VfsEntry>,
    layouts: Vec<Option<SquashFileLayout>>,
}

impl SquashFsContainer {
    pub fn open(source: ArchiveSource) -> Result<Self> {
        let bytes = source.as_bytes();
        let sb = parse_superblock(bytes)?;
        let meta = MetaReader::new(bytes, sb.bytes_used as usize, sb.compression);
        let fragments = parse_fragment_table(bytes, &sb, &meta)?;
        let _ = sb.inode_count;
        let mut visited = HashSet::new();
        let mut entries = Vec::new();
        let mut layouts = Vec::new();
        walk_tree(
            &sb,
            &meta,
            sb.root_inode_ref,
            "",
            0,
            &mut visited,
            &mut entries,
            &mut layouts,
        )?;
        Ok(Self {
            source,
            sb,
            fragments,
            entries,
            layouts,
        })
    }

    fn decode_fragment(&self, frag_index: u32, cache: &mut Option<(u32, Vec<u8>)>) -> Result<Vec<u8>> {
        if let Some((cached_idx, data)) = cache.as_ref()
            && *cached_idx == frag_index
        {
            return Ok(data.clone());
        }
        let frag = self.fragments.get(frag_index as usize).ok_or_else(|| {
            ZiprError::CorruptHeader(format!("SquashFS fragment index {frag_index} out of bounds"))
        })?;
        let uncompressed = (frag.size & SQUASHFS_DATA_UNCOMPRESSED_BIT) != 0;
        let on_disk_len = (frag.size & SQUASHFS_DATA_SIZE_MASK) as usize;
        if on_disk_len == 0 {
            return Err(ZiprError::CorruptHeader(
                "SquashFS fragment has zero on-disk size".into(),
            ));
        }
        let start = usize::try_from(frag.start_block)
            .map_err(|_| ZiprError::CorruptHeader("SquashFS fragment offset overflow".into()))?;
        let end = start
            .checked_add(on_disk_len)
            .ok_or_else(|| ZiprError::CorruptHeader("SquashFS fragment end overflow".into()))?;
        let bytes = self.source.as_bytes();
        if end > self.sb.bytes_used as usize {
            return Err(ZiprError::CorruptHeader(
                "SquashFS fragment data truncated".into(),
            ));
        }
        let payload = &bytes[start..end];
        let decoded = if uncompressed {
            if on_disk_len > self.sb.block_size as usize {
                return Err(ZiprError::CorruptHeader(
                    "SquashFS uncompressed fragment exceeds block_size".into(),
                ));
            }
            payload.to_vec()
        } else {
            decompress_squashfs_block(
                self.sb.compression,
                payload,
                self.sb.block_size as usize,
                false,
            )?
        };
        *cache = Some((frag_index, decoded.clone()));
        Ok(decoded)
    }

    #[allow(clippy::too_many_arguments)]
    fn stream_layout<W: Write + ?Sized>(
        &self,
        layout: &SquashFileLayout,
        entry_name: &str,
        packed_size: u64,
        writer: &mut W,
        frag_cache: &mut Option<(u32, Vec<u8>)>,
        bomb_guard: &BombGuard,
        cancel_flag: &std::sync::atomic::AtomicBool,
    ) -> Result<u64> {
        let bytes = self.source.as_bytes();
        let bs = self.sb.block_size as u64;
        let limit = self.sb.bytes_used as usize;
        let mut cursor = layout.blocks_start;
        let mut remaining = layout.file_size;
        let mut written = 0u64;
        let mut zero_buf: Option<Vec<u8>> = None;

        for &blk_word in &layout.block_sizes {
            if cancel_flag.load(Ordering::Relaxed) {
                return Err(ZiprError::Cancelled);
            }
            let expected = remaining.min(bs) as usize;
            if blk_word == 0 {
                let zb = zero_buf.get_or_insert_with(|| vec![0u8; expected.max(4096)]);
                if zb.len() < expected {
                    zb.resize(expected, 0);
                }
                written = written.saturating_add(expected as u64);
                bomb_guard.record_bytes(expected as u64)?;
                bomb_guard.check_ratio(entry_name, written, packed_size)?;
                writer.write_all(&zb[..expected])?;
            } else {
                let uncompressed = (blk_word & SQUASHFS_DATA_UNCOMPRESSED_BIT) != 0;
                let on_disk_len = (blk_word & SQUASHFS_DATA_SIZE_MASK) as usize;
                let start = usize::try_from(cursor).map_err(|_| {
                    ZiprError::CorruptHeader("SquashFS data block offset overflow".into())
                })?;
                let end = start.checked_add(on_disk_len).ok_or_else(|| {
                    ZiprError::CorruptHeader("SquashFS data block end overflow".into())
                })?;
                if end > limit {
                    return Err(ZiprError::CorruptHeader(
                        "SquashFS data block truncated".into(),
                    ));
                }
                let payload = &bytes[start..end];
                if uncompressed {
                    if on_disk_len < expected {
                        return Err(ZiprError::CorruptHeader(
                            "SquashFS uncompressed data block shorter than expected".into(),
                        ));
                    }
                    written = written.saturating_add(expected as u64);
                    bomb_guard.record_bytes(expected as u64)?;
                    bomb_guard.check_ratio(entry_name, written, packed_size)?;
                    writer.write_all(&payload[..expected])?;
                } else {
                    let dec = decompress_squashfs_block(
                        self.sb.compression,
                        payload,
                        expected,
                        false,
                    )?;
                    if dec.len() != expected {
                        return Err(ZiprError::CorruptHeader(format!(
                            "SquashFS decoded block length {} != expected {}",
                            dec.len(),
                            expected
                        )));
                    }
                    written = written.saturating_add(dec.len() as u64);
                    bomb_guard.record_bytes(dec.len() as u64)?;
                    bomb_guard.check_ratio(entry_name, written, packed_size)?;
                    writer.write_all(&dec)?;
                }
                cursor = cursor
                    .checked_add(on_disk_len as u64)
                    .ok_or_else(|| ZiprError::CorruptHeader("SquashFS block cursor overflow".into()))?;
            }
            remaining -= expected as u64;
        }

        if remaining > 0 {
            if layout.fragment_index == SQUASHFS_NO_FRAGMENT {
                return Err(ZiprError::CorruptHeader(
                    "SquashFS file has trailing bytes without fragment reference".into(),
                ));
            }
            let frag_data = self.decode_fragment(layout.fragment_index, frag_cache)?;
            let frag_off = layout.fragment_offset as usize;
            let frag_end = frag_off.checked_add(remaining as usize).ok_or_else(|| {
                ZiprError::CorruptHeader("SquashFS fragment slice overflow".into())
            })?;
            if frag_end > frag_data.len() {
                return Err(ZiprError::CorruptHeader(
                    "SquashFS fragment slice exceeds decoded fragment".into(),
                ));
            }
            let slice = &frag_data[frag_off..frag_end];
            written = written.saturating_add(slice.len() as u64);
            bomb_guard.record_bytes(slice.len() as u64)?;
            bomb_guard.check_ratio(entry_name, written, packed_size)?;
            writer.write_all(slice)?;
        }

        Ok(written)
    }
}

impl ArchiveContainer for SquashFsContainer {
    fn format(&self) -> FormatId {
        FormatId::SquashFs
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
        let layout = self
            .layouts
            .get(idx)
            .and_then(|o| o.as_ref())
            .ok_or_else(|| ZiprError::EntryNotFound(entry_id.to_string()))?;
        let cap_u64 = max_bytes.map_or(layout.file_size, |m| layout.file_size.min(m as u64));
        if cap_u64 > MAX_DISK_IN_MEMORY_BYTES as u64 {
            return Err(ZiprError::Codec {
                codec: "SquashFS".into(),
                message: format!(
                    "entry exceeds {} MiB in-memory limit; use extract_to",
                    MAX_DISK_IN_MEMORY_BYTES / (1024 * 1024)
                ),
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
        let mut frag_cache = None;
        let guard = BombGuard::new(zipr_core::BombLimits::default());
        let cancel = std::sync::atomic::AtomicBool::new(false);
        self.stream_layout(
            layout,
            &entry.path,
            entry.packed_size,
            &mut sink,
            &mut frag_cache,
            &guard,
            &cancel,
        )?;
        Ok(sink.buf)
    }

    fn verify_all(&self, _password: Option<&str>) -> Result<(u64, u64)> {
        let mut frag_cache = None;
        let guard = BombGuard::new(zipr_core::BombLimits::default());
        let cancel = std::sync::atomic::AtomicBool::new(false);
        let mut files = 0u64;
        let mut total_bytes = 0u64;
        for (idx, entry) in self.entries.iter().enumerate() {
            if entry.is_dir || entry.is_symlink {
                continue;
            }
            if let Some(layout) = self.layouts.get(idx).and_then(|o| o.as_ref()) {
                guard.record_file()?;
                let n = self.stream_layout(
                    layout,
                    &entry.path,
                    entry.packed_size,
                    &mut io::sink(),
                    &mut frag_cache,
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
        let idx = entry_id as usize;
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
        let layout = self
            .layouts
            .get(idx)
            .and_then(|o| o.as_ref())
            .ok_or_else(|| ZiprError::EntryNotFound(entry_id.to_string()))?;
        let guard = BombGuard::new(*limits);
        guard.record_file()?;
        let mut frag_cache = None;
        self.stream_layout(
            layout,
            &entry.path,
            entry.packed_size,
            out,
            &mut frag_cache,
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
        let bomb_guard = BombGuard::new(options.bomb_limits);
        let mut frag_cache = None;

        for (entry, target_ref) in &file_targets {
            if options.cancel_flag.load(Ordering::Relaxed) {
                return Err(ZiprError::Cancelled);
            }
            let idx = entry.id as usize;
            let layout = self
                .layouts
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
                self.stream_layout(
                    layout,
                    &entry.path,
                    entry.packed_size,
                    &mut writer,
                    &mut frag_cache,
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
    use flate2::Compression;
    use flate2::write::ZlibEncoder;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use zipr_core::{BombLimits, ConflictPolicy};

    fn meta_block_uncompressed(data: &[u8]) -> Vec<u8> {
        let hdr = (data.len() as u16) | SQUASHFS_META_UNCOMPRESSED_BIT;
        let mut out = Vec::with_capacity(2 + data.len());
        out.extend_from_slice(&hdr.to_le_bytes());
        out.extend_from_slice(data);
        out
    }

    fn build_synthetic_sqfs(comp_id: u16, compress_data: impl Fn(&[u8]) -> Vec<u8>) -> Vec<u8> {
        let block_size = 4096u32;
        // File 1 ("hello.txt"): 1 compressed block (4096 bytes) + 1 sparse block (0) = 8192 bytes
        let mut file1 = vec![0u8; 8192];
        for (i, b) in file1[..4096].iter_mut().enumerate() {
            *b = b'A' + (i % 26) as u8;
        }
        let file1_blk0_comp = compress_data(&file1[..4096]);

        // Fragment block containing "frag-data!"
        let frag_payload = b"frag-data!".to_vec();
        let frag_comp = compress_data(&frag_payload);

        let mut img = vec![0u8; 96]; // superblock placeholder

        // Data area starts at offset 96
        let file1_start = img.len() as u64;
        img.extend_from_slice(&file1_blk0_comp);

        let frag_start = img.len() as u64;
        img.extend_from_slice(&frag_comp);

        // Build inode table raw bytes
        let mut inode_raw = Vec::new();
        // Inode 1: sub directory (basic dir, 32 bytes)
        let sub_ino_off = inode_raw.len() as u16;
        inode_raw.extend_from_slice(&INODE_BASIC_DIR.to_le_bytes());
        inode_raw.extend_from_slice(&0o755u16.to_le_bytes());
        inode_raw.extend_from_slice(&0u16.to_le_bytes());
        inode_raw.extend_from_slice(&0u16.to_le_bytes());
        inode_raw.extend_from_slice(&1_700_000_000u32.to_le_bytes());
        inode_raw.extend_from_slice(&2u32.to_le_bytes()); // ino 2
        // dir_block_start=0, filled below via dir_raw offset
        let sub_dir_start_pos = inode_raw.len();
        inode_raw.extend_from_slice(&0u32.to_le_bytes()); // dir_block_start
        inode_raw.extend_from_slice(&2u32.to_le_bytes()); // nlink
        let sub_dir_size_pos = inode_raw.len();
        inode_raw.extend_from_slice(&0u16.to_le_bytes()); // file_size
        let sub_dir_off_pos = inode_raw.len();
        inode_raw.extend_from_slice(&0u16.to_le_bytes()); // block_offset
        inode_raw.extend_from_slice(&1u32.to_le_bytes()); // parent

        // Inode 3: "hello.txt" (basic file, 1 comp block + 1 sparse block)
        let f1_ino_off = inode_raw.len() as u16;
        inode_raw.extend_from_slice(&INODE_BASIC_FILE.to_le_bytes());
        inode_raw.extend_from_slice(&0o644u16.to_le_bytes());
        inode_raw.extend_from_slice(&0u16.to_le_bytes());
        inode_raw.extend_from_slice(&0u16.to_le_bytes());
        inode_raw.extend_from_slice(&1_700_000_001u32.to_le_bytes());
        inode_raw.extend_from_slice(&3u32.to_le_bytes());
        inode_raw.extend_from_slice(&(file1_start as u32).to_le_bytes());
        inode_raw.extend_from_slice(&SQUASHFS_NO_FRAGMENT.to_le_bytes());
        inode_raw.extend_from_slice(&0u32.to_le_bytes());
        inode_raw.extend_from_slice(&(file1.len() as u32).to_le_bytes());
        inode_raw.extend_from_slice(&(file1_blk0_comp.len() as u32).to_le_bytes());
        inode_raw.extend_from_slice(&0u32.to_le_bytes()); // sparse block

        // Inode 4: "sub/small.txt" (extended file using fragment 0)
        let f2_ino_off = inode_raw.len() as u16;
        inode_raw.extend_from_slice(&INODE_EXT_FILE.to_le_bytes());
        inode_raw.extend_from_slice(&0o640u16.to_le_bytes());
        inode_raw.extend_from_slice(&0u16.to_le_bytes());
        inode_raw.extend_from_slice(&0u16.to_le_bytes());
        inode_raw.extend_from_slice(&1_700_000_002u32.to_le_bytes());
        inode_raw.extend_from_slice(&4u32.to_le_bytes());
        inode_raw.extend_from_slice(&0u64.to_le_bytes()); // blocks_start
        inode_raw.extend_from_slice(&(frag_payload.len() as u64).to_le_bytes()); // file_size
        inode_raw.extend_from_slice(&0u64.to_le_bytes()); // sparse
        inode_raw.extend_from_slice(&1u32.to_le_bytes()); // nlink
        inode_raw.extend_from_slice(&0u32.to_le_bytes()); // frag_index = 0
        inode_raw.extend_from_slice(&0u32.to_le_bytes()); // frag_offset = 0
        inode_raw.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // xattr

        // Inode 5: "escape" symlink
        let sym_ino_off = inode_raw.len() as u16;
        let target = b"/etc/passwd";
        inode_raw.extend_from_slice(&INODE_BASIC_SYMLINK.to_le_bytes());
        inode_raw.extend_from_slice(&0o777u16.to_le_bytes());
        inode_raw.extend_from_slice(&0u16.to_le_bytes());
        inode_raw.extend_from_slice(&0u16.to_le_bytes());
        inode_raw.extend_from_slice(&1_700_000_003u32.to_le_bytes());
        inode_raw.extend_from_slice(&5u32.to_le_bytes());
        inode_raw.extend_from_slice(&1u32.to_le_bytes());
        inode_raw.extend_from_slice(&(target.len() as u32).to_le_bytes());
        inode_raw.extend_from_slice(target);

        // Root directory inode (ino 1)
        let root_ino_off = inode_raw.len() as u16;
        inode_raw.extend_from_slice(&INODE_BASIC_DIR.to_le_bytes());
        inode_raw.extend_from_slice(&0o755u16.to_le_bytes());
        inode_raw.extend_from_slice(&0u16.to_le_bytes());
        inode_raw.extend_from_slice(&0u16.to_le_bytes());
        inode_raw.extend_from_slice(&1_700_000_000u32.to_le_bytes());
        inode_raw.extend_from_slice(&1u32.to_le_bytes());
        let root_dir_start_pos = inode_raw.len();
        inode_raw.extend_from_slice(&0u32.to_le_bytes());
        inode_raw.extend_from_slice(&2u32.to_le_bytes());
        let root_dir_size_pos = inode_raw.len();
        inode_raw.extend_from_slice(&0u16.to_le_bytes());
        let root_dir_off_pos = inode_raw.len();
        inode_raw.extend_from_slice(&0u16.to_le_bytes());
        inode_raw.extend_from_slice(&1u32.to_le_bytes());

        // Build directory table raw bytes
        let mut dir_raw = Vec::new();
        // sub dir entries: small.txt
        let sub_dir_off = dir_raw.len() as u16;
        dir_raw.extend_from_slice(&0u32.to_le_bytes()); // count=0 -> 1 entry
        dir_raw.extend_from_slice(&0u32.to_le_bytes()); // start=0
        dir_raw.extend_from_slice(&4u32.to_le_bytes()); // base inode
        let name_s = b"small.txt";
        dir_raw.extend_from_slice(&f2_ino_off.to_le_bytes());
        dir_raw.extend_from_slice(&0i16.to_le_bytes());
        dir_raw.extend_from_slice(&INODE_BASIC_FILE.to_le_bytes());
        dir_raw.extend_from_slice(&((name_s.len() - 1) as u16).to_le_bytes());
        dir_raw.extend_from_slice(name_s);
        let sub_dir_len = (dir_raw.len() as u16) - sub_dir_off;

        // root dir entries: sub, hello.txt, escape
        let root_dir_off = dir_raw.len() as u16;
        dir_raw.extend_from_slice(&2u32.to_le_bytes()); // count=2 -> 3 entries
        dir_raw.extend_from_slice(&0u32.to_le_bytes());
        dir_raw.extend_from_slice(&1u32.to_le_bytes());
        for (ino_off, name, typ) in [
            (sub_ino_off, &b"sub"[..], INODE_BASIC_DIR),
            (f1_ino_off, &b"hello.txt"[..], INODE_BASIC_FILE),
            (sym_ino_off, &b"escape"[..], INODE_BASIC_SYMLINK),
        ] {
            dir_raw.extend_from_slice(&ino_off.to_le_bytes());
            dir_raw.extend_from_slice(&0i16.to_le_bytes());
            dir_raw.extend_from_slice(&typ.to_le_bytes());
            dir_raw.extend_from_slice(&((name.len() - 1) as u16).to_le_bytes());
            dir_raw.extend_from_slice(name);
        }
        let root_dir_len = (dir_raw.len() as u16) - root_dir_off;

        // Patch directory offsets/sizes back into inode_raw
        inode_raw[sub_dir_start_pos..sub_dir_start_pos + 4].copy_from_slice(&0u32.to_le_bytes());
        inode_raw[sub_dir_size_pos..sub_dir_size_pos + 2]
            .copy_from_slice(&(sub_dir_len + 3).to_le_bytes());
        inode_raw[sub_dir_off_pos..sub_dir_off_pos + 2].copy_from_slice(&sub_dir_off.to_le_bytes());
        inode_raw[root_dir_start_pos..root_dir_start_pos + 4].copy_from_slice(&0u32.to_le_bytes());
        inode_raw[root_dir_size_pos..root_dir_size_pos + 2]
            .copy_from_slice(&(root_dir_len + 3).to_le_bytes());
        inode_raw[root_dir_off_pos..root_dir_off_pos + 2]
            .copy_from_slice(&root_dir_off.to_le_bytes());

        let inode_table_start = img.len() as u64;
        img.extend_from_slice(&meta_block_uncompressed(&inode_raw));

        let directory_table_start = img.len() as u64;
        img.extend_from_slice(&meta_block_uncompressed(&dir_raw));

        // Fragment table: 1 metadata block holding 1 FragmentEntry, plus 1 u64 pointer table
        let mut frag_meta_raw = Vec::new();
        frag_meta_raw.extend_from_slice(&frag_start.to_le_bytes());
        frag_meta_raw.extend_from_slice(&(frag_comp.len() as u32).to_le_bytes());
        frag_meta_raw.extend_from_slice(&0u32.to_le_bytes());
        let frag_meta_ptr = img.len() as u64;
        img.extend_from_slice(&meta_block_uncompressed(&frag_meta_raw));

        let fragment_table_start = img.len() as u64;
        img.extend_from_slice(&frag_meta_ptr.to_le_bytes());

        let bytes_used = img.len() as u64;
        img[0..4].copy_from_slice(&SQUASHFS_MAGIC.to_le_bytes());
        img[4..8].copy_from_slice(&5u32.to_le_bytes());
        img[12..16].copy_from_slice(&block_size.to_le_bytes());
        img[16..20].copy_from_slice(&1u32.to_le_bytes());
        img[20..22].copy_from_slice(&comp_id.to_le_bytes());
        img[22..24].copy_from_slice(&(block_size.trailing_zeros() as u16).to_le_bytes());
        img[28..30].copy_from_slice(&4u16.to_le_bytes());
        img[30..32].copy_from_slice(&0u16.to_le_bytes());
        img[32..40].copy_from_slice(&(root_ino_off as u64).to_le_bytes());
        img[40..48].copy_from_slice(&bytes_used.to_le_bytes());
        img[48..56].copy_from_slice(&SQUASHFS_NO_TABLE.to_le_bytes());
        img[56..64].copy_from_slice(&SQUASHFS_NO_TABLE.to_le_bytes());
        img[64..72].copy_from_slice(&inode_table_start.to_le_bytes());
        img[72..80].copy_from_slice(&directory_table_start.to_le_bytes());
        img[80..88].copy_from_slice(&fragment_table_start.to_le_bytes());
        img[88..96].copy_from_slice(&SQUASHFS_NO_TABLE.to_le_bytes());
        img
    }

    #[test]
    fn squashfs_v4_zlib_and_zstd_extract_fragments_sparse_and_skip_symlink() {
        let zlib_img = build_synthetic_sqfs(1, |data| {
            let mut e = ZlibEncoder::new(Vec::new(), Compression::default());
            e.write_all(data).unwrap();
            e.finish().unwrap()
        });
        let zstd_img = build_synthetic_sqfs(6, |data| zstd::stream::encode_all(data, 3).unwrap());

        for (label, img) in [("zlib.sqfs", zlib_img), ("zstd.sqfs", zstd_img)] {
            let c = SquashFsContainer::open(ArchiveSource::from_bytes(label, img)).unwrap();
            let (vf, vb) = c.verify_all(None).unwrap();
            assert_eq!(vf, 2, "{label}");
            assert_eq!(vb, 8192 + 10, "{label}");

            let tmp = tempfile::tempdir().unwrap();
            let mut opts = ExtractOptions::new(tmp.path().join("out"));
            opts.conflict = ConflictPolicy::Overwrite;
            let sum = c.extract_to(&opts, None).unwrap();
            assert_eq!(sum.files_extracted, 2, "{label}");
            assert_eq!(
                fs::read(opts.dest_dir.join("sub/small.txt")).unwrap(),
                b"frag-data!",
                "{label}"
            );
            let hello = fs::read(opts.dest_dir.join("hello.txt")).unwrap();
            assert_eq!(hello.len(), 8192);
            assert!(hello[4096..].iter().all(|&b| b == 0));
            assert!(!opts.dest_dir.join("escape").exists());

            // BombGuard removes created partial file
            let mut b_opts = ExtractOptions::new(tmp.path().join("bomb"));
            b_opts.bomb_limits = BombLimits {
                max_total_bytes: Some(100),
                ..Default::default()
            };
            assert!(c.extract_to(&b_opts, None).is_err());

            // Cancel flag honored
            let mut c_opts = ExtractOptions::new(tmp.path().join("cancel"));
            c_opts.cancel_flag = Arc::new(AtomicBool::new(true));
            assert!(matches!(c.extract_to(&c_opts, None), Err(ZiprError::Cancelled)));
        }
    }

    #[test]
    fn squashfs_rejects_lzo_and_directory_cycle() {
        let mut lzo = build_synthetic_sqfs(1, |d| d.to_vec());
        lzo[20..22].copy_from_slice(&3u16.to_le_bytes()); // LZO
        let err = SquashFsContainer::open(ArchiveSource::from_bytes("lzo.sqfs", lzo))
            .err()
            .expect("LZO must return explicit unsupported error");
        assert!(matches!(err, ZiprError::UnsupportedFormat(_)));

        // Build minimal self-referential root directory cycle
        let mut inode_raw = vec![0u8; 32];
        inode_raw[0..2].copy_from_slice(&INODE_BASIC_DIR.to_le_bytes());
        inode_raw[12..16].copy_from_slice(&1u32.to_le_bytes());
        inode_raw[24..26].copy_from_slice(&(23u16 + 3).to_le_bytes());
        let mut dir_raw = Vec::new();
        dir_raw.extend_from_slice(&0u32.to_le_bytes());
        dir_raw.extend_from_slice(&0u32.to_le_bytes());
        dir_raw.extend_from_slice(&1u32.to_le_bytes());
        dir_raw.extend_from_slice(&0u16.to_le_bytes()); // points back to root inode offset 0
        dir_raw.extend_from_slice(&0i16.to_le_bytes());
        dir_raw.extend_from_slice(&INODE_BASIC_DIR.to_le_bytes());
        dir_raw.extend_from_slice(&2u16.to_le_bytes()); // name len = 3 ("cyc")
        dir_raw.extend_from_slice(b"cyc");
        let mut img = vec![0u8; 96];
        let it_start = img.len() as u64;
        img.extend_from_slice(&meta_block_uncompressed(&inode_raw));
        let dt_start = img.len() as u64;
        img.extend_from_slice(&meta_block_uncompressed(&dir_raw));
        let bytes_used = img.len() as u64;
        img[0..4].copy_from_slice(&SQUASHFS_MAGIC.to_le_bytes());
        img[4..8].copy_from_slice(&1u32.to_le_bytes());
        img[12..16].copy_from_slice(&4096u32.to_le_bytes());
        img[20..22].copy_from_slice(&1u16.to_le_bytes());
        img[22..24].copy_from_slice(&12u16.to_le_bytes());
        img[28..30].copy_from_slice(&4u16.to_le_bytes());
        img[40..48].copy_from_slice(&bytes_used.to_le_bytes());
        img[64..72].copy_from_slice(&it_start.to_le_bytes());
        img[72..80].copy_from_slice(&dt_start.to_le_bytes());
        img[80..88].copy_from_slice(&SQUASHFS_NO_TABLE.to_le_bytes());
        let err = SquashFsContainer::open(ArchiveSource::from_bytes("cycle.sqfs", img))
            .err()
            .expect("directory cycle must fail");
        assert!(err.to_string().contains("cycle"), "{err}");
    }

    #[test]
    fn squashfs_real_mksquashfs_interop_if_available() {
        let Ok(status) = std::process::Command::new("which").arg("mksquashfs").output() else {
            return;
        };
        if !status.status.success() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src");
        fs::create_dir_all(src_dir.join("nested")).unwrap();
        fs::write(src_dir.join("nested/hello.txt"), b"hello real squashfs!").unwrap();
        let img_path = tmp.path().join("real.sqfs");
        let ok = std::process::Command::new("mksquashfs")
            .args([src_dir.to_str().unwrap(), img_path.to_str().unwrap(), "-noappend"])
            .status()
            .unwrap();
        assert!(ok.success());
        let c = SquashFsContainer::open(ArchiveSource::open_file(&img_path).unwrap()).unwrap();
        let (vf, _) = c.verify_all(None).unwrap();
        assert_eq!(vf, 1);
    }
}
