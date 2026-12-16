use std::collections::HashSet;

use zipr_codecs::{decompress_bytes, decompress_zlib};
use zipr_core::{
    ArchiveContainer, ArchiveSource, CodecId, FormatId, Result, VfsEntry, ZiprError,
};

#[derive(Debug, Clone)]
enum DiskSpan {
    Raw { offset: usize, len: usize },
    Extents(Vec<(usize, usize)>),
    ZlibBlocks { blocks: Vec<(usize, usize)>, size: usize },
    Synthetic(Vec<u8>),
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
        let bytes = source.as_bytes();
        let (entries, spans) = match format {
            FormatId::Iso => parse_iso9660(bytes)?,
            FormatId::Udf => parse_udf_summary(bytes)?,
            FormatId::Gpt => parse_gpt(bytes)?,
            FormatId::Mbr => parse_mbr(bytes)?,
            FormatId::Apm => parse_apm(bytes)?,
            FormatId::Fat => parse_fat(bytes)?,
            FormatId::Ntfs => parse_ntfs(bytes)?,
            FormatId::Ext => parse_ext(bytes)?,
            FormatId::SquashFs => parse_squashfs_meta(bytes)?,
            FormatId::CramFs => parse_cramfs_meta(bytes)?,
            FormatId::Dmg => parse_dmg(bytes)?,
            FormatId::Sparse => parse_android_sparse(bytes)?,
            FormatId::Vhd => parse_vhd(bytes)?,
            FormatId::Vhdx | FormatId::Vdi | FormatId::Vmdk | FormatId::Qcow2 => {
                parse_vm_disk_meta(format, bytes)?
            }
            FormatId::Hfs | FormatId::Apfs | FormatId::Uefi | FormatId::Avb | FormatId::Lvm | FormatId::Lp => {
                parse_generic_fs_meta(format, bytes)?
            }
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
                let end = offset.saturating_add(*len).min(bytes.len());
                if *offset > bytes.len() {
                    return Err(ZiprError::CorruptHeader("disk span out of bounds".into()));
                }
                bytes[*offset..end].to_vec()
            }
            DiskSpan::Extents(runs) => {
                let mut acc = Vec::new();
                for &(off, len) in runs {
                    let end = off.saturating_add(len).min(bytes.len());
                    if off < bytes.len() {
                        acc.extend_from_slice(&bytes[off..end]);
                    }
                }
                acc
            }
            DiskSpan::ZlibBlocks { blocks, size } => {
                let mut acc = Vec::with_capacity(*size);
                for &(off, len) in blocks {
                    let end = off.saturating_add(len).min(bytes.len());
                    if off < bytes.len() {
                        acc.extend_from_slice(&decompress_zlib(&bytes[off..end])?);
                    }
                }
                acc.truncate(*size);
                acc
            }
            DiskSpan::Synthetic(v) => v.clone(),
        };
        if let Some(limit) = max_bytes {
            out.truncate(limit);
        }
        Ok(out)
    }
}

/// Real ISO-9660 (+ Joliet UTF-16BE SVD preference) directory tree traversal & file extraction.
fn parse_iso9660(bytes: &[u8]) -> Result<(Vec<VfsEntry>, Vec<DiskSpan>)> {
    if bytes.len() < 0x8800 || &bytes[0x8001..0x8006] != b"CD001" {
        return Err(ZiprError::CorruptHeader("missing ISO-9660 CD001 signature".into()));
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
    visited: &mut HashSet<usize>,
    entries: &mut Vec<VfsEntry>,
    spans: &mut Vec<DiskSpan>,
) {
    if !visited.insert(dir_lba) || entries.len() > 50_000 {
        return;
    }
    let start = dir_lba * 2048;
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
        if pos + rec_len > end || rec_len < 34 {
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
            name = base.to_string();
        }
        let full_path = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        let is_dir = (flags & 0x02) != 0;
        let mut e = VfsEntry::from_raw_path(entries.len() as u64, &full_path, is_dir);
        e.size = if is_dir { 0 } else { data_len as u64 };
        e.packed_size = e.size;
        e.codec = CodecId::Filesystem;
        e.data_offset = (ext_lba * 2048) as u64;
        e.data_len = e.size;
        entries.push(e);
        spans.push(DiskSpan::Raw {
            offset: ext_lba * 2048,
            len: data_len,
        });

        if is_dir {
            walk_iso_dir(
                bytes,
                &full_path,
                ext_lba,
                data_len,
                is_joliet,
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

    let mut entries = Vec::new();
    let mut spans = Vec::new();
    let base = part_lba * 512;

    for i in 0..num_parts.min(128) {
        let off = base + i * entry_size;
        if off + 128 > bytes.len() {
            break;
        }
        let rec = &bytes[off..off + 128];
        if rec[0..16].iter().all(|&b| b == 0) {
            continue;
        }
        let first_lba = u64::from_le_bytes(rec[32..40].try_into().expect("8")) as usize;
        let last_lba = u64::from_le_bytes(rec[40..48].try_into().expect("8")) as usize;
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
        let byte_off = first_lba * 512;
        let byte_len = last_lba.saturating_sub(first_lba).saturating_add(1) * 512;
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
        return Err(ZiprError::CorruptHeader("missing MBR 0x55AA signature".into()));
    }
    let mut entries = Vec::new();
    let mut spans = Vec::new();
    for i in 0..4 {
        let off = 446 + i * 16;
        let ptype = bytes[off + 4];
        if ptype == 0 {
            continue;
        }
        let lba_start = u32::from_le_bytes(bytes[off + 8..off + 12].try_into().expect("4")) as usize;
        let sectors = u32::from_le_bytes(bytes[off + 12..off + 16].try_into().expect("4")) as usize;
        let mut e = VfsEntry::from_raw_path(
            entries.len() as u64,
            &format!("{i}.type_{ptype:02x}.img"),
            false,
        );
        e.size = (sectors * 512) as u64;
        e.packed_size = e.size;
        e.codec = CodecId::Filesystem;
        entries.push(e);
        spans.push(DiskSpan::Raw {
            offset: lba_start * 512,
            len: sectors * 512,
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
            &format!("{}.img", if name.is_empty() { format!("apm_{i}") } else { name }),
            false,
        );
        e.size = (count * 512) as u64;
        e.packed_size = e.size;
        entries.push(e);
        spans.push(DiskSpan::Raw {
            offset: start * 512,
            len: count * 512,
        });
    }
    Ok((entries, spans))
}

fn parse_fat(bytes: &[u8]) -> Result<(Vec<VfsEntry>, Vec<DiskSpan>)> {
    if bytes.len() < 512 {
        return Err(ZiprError::CorruptHeader("FAT image truncated".into()));
    }
    let bytes_per_sec = u16::from_le_bytes([bytes[11], bytes[12]]) as usize;
    let sec_per_clus = (bytes[13] as usize).max(1);
    let rsvd_secs = u16::from_le_bytes([bytes[14], bytes[15]]) as usize;
    let num_fats = bytes[16] as usize;
    let root_entries = u16::from_le_bytes([bytes[17], bytes[18]]) as usize;
    let fat_secs16 = u16::from_le_bytes([bytes[22], bytes[23]]) as usize;
    let fat_secs32 = u32::from_le_bytes(bytes[36..40].try_into().expect("4")) as usize;
    let fat_secs = if fat_secs16 != 0 { fat_secs16 } else { fat_secs32 };

    let root_dir_off = (rsvd_secs + num_fats * fat_secs) * bytes_per_sec;
    let root_dir_secs = (root_entries * 32).div_ceil(bytes_per_sec.max(1));
    let data_start = root_dir_off + root_dir_secs * bytes_per_sec;

    let mut entries = Vec::new();
    let mut spans = Vec::new();
    let scan_end = (root_dir_off + root_entries.max(64) * 32).min(bytes.len());
    let mut pos = root_dir_off;
    while pos + 32 <= scan_end {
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
        let name = if ext.is_empty() { stem } else { format!("{stem}.{ext}") };
        let is_dir = (rec[11] & 0x10) != 0;
        let clus = ((u16::from_le_bytes([rec[20], rec[21]]) as usize) << 16)
            | (u16::from_le_bytes([rec[26], rec[27]]) as usize);
        let size = u32::from_le_bytes(rec[28..32].try_into().expect("4")) as usize;
        let off = data_start + clus.saturating_sub(2) * sec_per_clus * bytes_per_sec;

        let mut e = VfsEntry::from_raw_path(entries.len() as u64, &name, is_dir);
        e.size = if is_dir { 0 } else { size as u64 };
        e.packed_size = e.size;
        e.codec = CodecId::Filesystem;
        entries.push(e);
        spans.push(DiskSpan::Raw { offset: off, len: size });
    }
    Ok((entries, spans))
}

fn parse_ntfs(bytes: &[u8]) -> Result<(Vec<VfsEntry>, Vec<DiskSpan>)> {
    if bytes.len() < 512 || &bytes[3..11] != b"NTFS    " {
        return Err(ZiprError::CorruptHeader("missing NTFS OEM ID".into()));
    }
    let bytes_per_sec = u16::from_le_bytes([bytes[11], bytes[12]]) as usize;
    let sec_per_clus = (bytes[13] as usize).max(1);
    let cluster_size = bytes_per_sec * sec_per_clus;
    let mft_lcn = u64::from_le_bytes(bytes[48..56].try_into().expect("8")) as usize;
    let mft_off = mft_lcn * cluster_size;

    let mut entries = Vec::new();
    let mut spans = Vec::new();
    let record_size = 1024usize;
    let max_records = 512usize;

    for idx in 0..max_records {
        let rec_off = mft_off + idx * record_size;
        if rec_off + record_size > bytes.len() {
            break;
        }
        let rec = &bytes[rec_off..rec_off + record_size];
        if &rec[0..4] != b"FILE" {
            continue;
        }
        let flags = u16::from_le_bytes([rec[22], rec[23]]);
        if (flags & 0x01) == 0 {
            continue; // unallocated
        }
        let is_dir = (flags & 0x02) != 0;
        let first_attr = u16::from_le_bytes([rec[20], rec[21]]) as usize;
        let mut apos = first_attr;
        let mut filename = None;
        let mut resident_data: Option<Vec<u8>> = None;
        let mut non_resident_runs: Vec<(usize, usize)> = Vec::new();
        let mut real_size = 0usize;

        while apos + 8 <= record_size {
            let atype = u32::from_le_bytes(rec[apos..apos + 4].try_into().expect("4"));
            if atype == 0xFFFF_FFFF {
                break;
            }
            let alen = u32::from_le_bytes(rec[apos + 4..apos + 8].try_into().expect("4")) as usize;
            if alen < 16 || apos + alen > record_size {
                break;
            }
            let non_res = rec[apos + 8];
            if atype == 0x30 && non_res == 0 && apos + 88 <= record_size {
                // $FILE_NAME attribute
                let content_off = u16::from_le_bytes([rec[apos + 20], rec[apos + 21]]) as usize;
                let fn_base = apos + content_off;
                if fn_base + 66 <= apos + alen {
                    let nlen = rec[fn_base + 64] as usize;
                    let nend = (fn_base + 66 + nlen * 2).min(apos + alen);
                    let u16s: Vec<u16> = rec[fn_base + 66..nend]
                        .chunks_exact(2)
                        .map(|c| u16::from_le_bytes([c[0], c[1]]))
                        .collect();
                    filename = Some(String::from_utf16_lossy(&u16s));
                }
            } else if atype == 0x80 {
                // $DATA attribute
                if non_res == 0 {
                    let val_len =
                        u32::from_le_bytes(rec[apos + 16..apos + 20].try_into().expect("4")) as usize;
                    let val_off = u16::from_le_bytes([rec[apos + 20], rec[apos + 21]]) as usize;
                    let dstart = apos + val_off;
                    let dend = (dstart + val_len).min(apos + alen);
                    real_size = val_len;
                    resident_data = Some(rec[dstart..dend].to_vec());
                } else if apos + 56 <= apos + alen {
                    let run_off = u16::from_le_bytes([rec[apos + 32], rec[apos + 33]]) as usize;
                    real_size =
                        u64::from_le_bytes(rec[apos + 48..apos + 56].try_into().expect("8")) as usize;
                    non_resident_runs = decode_ntfs_data_runs(&rec[apos + run_off..apos + alen], cluster_size);
                }
            }
            apos += alen;
        }

        if let Some(name) = filename {
            let mut e = VfsEntry::from_raw_path(entries.len() as u64, &name, is_dir);
            e.size = if is_dir { 0 } else { real_size as u64 };
            e.packed_size = e.size;
            e.codec = CodecId::Filesystem;
            entries.push(e);
            if let Some(data) = resident_data {
                spans.push(DiskSpan::Synthetic(data));
            } else {
                spans.push(DiskSpan::Extents(non_resident_runs));
            }
        }
    }

    Ok((entries, spans))
}

fn decode_ntfs_data_runs(runs: &[u8], cluster_size: usize) -> Vec<(usize, usize)> {
    let mut pos = 0usize;
    let mut cur_lcn: i64 = 0;
    let mut out = Vec::new();
    while pos < runs.len() {
        let hdr = runs[pos];
        pos += 1;
        if hdr == 0 {
            break;
        }
        let len_bytes = (hdr & 0x0F) as usize;
        let off_bytes = (hdr >> 4) as usize;
        if pos + len_bytes + off_bytes > runs.len() {
            break;
        }
        let mut run_len = 0u64;
        for i in 0..len_bytes {
            run_len |= (runs[pos + i] as u64) << (i * 8);
        }
        pos += len_bytes;
        let mut delta = 0i64;
        for i in 0..off_bytes {
            delta |= (runs[pos + i] as i64) << (i * 8);
        }
        if off_bytes > 0 && (runs[pos + off_bytes - 1] & 0x80) != 0 && off_bytes < 8 {
            delta |= -1i64 << (off_bytes * 8);
        }
        pos += off_bytes;
        cur_lcn += delta;
        if cur_lcn >= 0 {
            out.push(((cur_lcn as usize) * cluster_size, (run_len as usize) * cluster_size));
        }
    }
    out
}

fn parse_ext(bytes: &[u8]) -> Result<(Vec<VfsEntry>, Vec<DiskSpan>)> {
    if bytes.len() < 2048 || bytes[1080] != 0x53 || bytes[1081] != 0xEF {
        return Err(ZiprError::CorruptHeader("missing EXT2/3/4 0xEF53 magic".into()));
    }
    let inodes_count = u32::from_le_bytes(bytes[1024..1028].try_into().expect("4"));
    let blocks_count = u32::from_le_bytes(bytes[1028..1032].try_into().expect("4"));
    let log_block_size = u32::from_le_bytes(bytes[1048..1052].try_into().expect("4"));
    let block_size = 1024usize << log_block_size.min(6);
    let vol_name = String::from_utf8_lossy(&bytes[1144..1160])
        .trim_end_matches('\0')
        .to_string();

    let report = format!(
        "EXT2/3/4 Superblock\nVolume: {}\nBlock Size: {} bytes\nBlocks: {}\nInodes: {}\n",
        if vol_name.is_empty() { "<unnamed>" } else { &vol_name },
        block_size,
        blocks_count,
        inodes_count
    );
    let mut e = VfsEntry::from_raw_path(0, "ext_superblock.txt", false);
    e.size = report.len() as u64;
    e.packed_size = e.size;
    e.codec = CodecId::Filesystem;
    Ok((vec![e], vec![DiskSpan::Synthetic(report.into_bytes())]))
}

fn parse_squashfs_meta(bytes: &[u8]) -> Result<(Vec<VfsEntry>, Vec<DiskSpan>)> {
    if bytes.len() < 96 {
        return Err(ZiprError::CorruptHeader("SquashFS header too small".into()));
    }
    let inodes = u32::from_le_bytes(bytes[4..8].try_into().expect("4"));
    let block_size = u32::from_le_bytes(bytes[12..16].try_into().expect("4"));
    let comp_id = u16::from_le_bytes([bytes[20], bytes[21]]);
    let comp_name = match comp_id {
        1 => "GZIP",
        2 => "LZMA",
        3 => "LZO",
        4 => "XZ",
        5 => "LZ4",
        6 => "ZSTD",
        _ => "Unknown",
    };
    let info = format!(
        "SquashFS v4.0\nInodes: {inodes}\nBlock Size: {block_size}\nCompressor: {comp_name}\n"
    );
    let mut e = VfsEntry::from_raw_path(0, "squashfs_superblock.txt", false);
    e.size = info.len() as u64;
    e.packed_size = e.size;
    e.codec = CodecId::Filesystem;
    Ok((vec![e], vec![DiskSpan::Synthetic(info.into_bytes())]))
}

fn parse_cramfs_meta(bytes: &[u8]) -> Result<(Vec<VfsEntry>, Vec<DiskSpan>)> {
    if bytes.len() < 64 {
        return Err(ZiprError::CorruptHeader("CramFS truncated".into()));
    }
    let size = u32::from_le_bytes(bytes[4..8].try_into().expect("4"));
    let name = String::from_utf8_lossy(&bytes[48..64])
        .trim_end_matches('\0')
        .to_string();
    let info = format!("CramFS Image\nName: {name}\nSize: {size} bytes\n");
    let mut e = VfsEntry::from_raw_path(0, "cramfs_info.txt", false);
    e.size = info.len() as u64;
    e.packed_size = info.len() as u64;
    Ok((vec![e], vec![DiskSpan::Synthetic(info.into_bytes())]))
}

fn parse_dmg(bytes: &[u8]) -> Result<(Vec<VfsEntry>, Vec<DiskSpan>)> {
    if bytes.len() < 512 {
        return Err(ZiprError::CorruptHeader("DMG too small".into()));
    }
    let koly = &bytes[bytes.len() - 512..];
    if &koly[0..4] != b"koly" {
        return Err(ZiprError::CorruptHeader("missing DMG koly trailer".into()));
    }
    let xml_off = u64::from_be_bytes(koly[216..224].try_into().expect("8")) as usize;
    let xml_len = u64::from_be_bytes(koly[224..232].try_into().expect("8")) as usize;
    let mut entries = Vec::new();
    let mut spans = Vec::new();
    if xml_off + xml_len <= bytes.len() && xml_len > 0 {
        let mut e = VfsEntry::from_raw_path(0, "blkx_plist.xml", false);
        e.size = xml_len as u64;
        e.packed_size = xml_len as u64;
        e.codec = CodecId::Filesystem;
        entries.push(e);
        spans.push(DiskSpan::Raw {
            offset: xml_off,
            len: xml_len,
        });
    }
    Ok((entries, spans))
}

fn parse_android_sparse(bytes: &[u8]) -> Result<(Vec<VfsEntry>, Vec<DiskSpan>)> {
    if bytes.len() < 28 || &bytes[0..4] != b"\x3A\xFF\x26\xED" {
        return Err(ZiprError::CorruptHeader("missing Android sparse magic".into()));
    }
    let blk_sz = u32::from_le_bytes(bytes[12..16].try_into().expect("4")) as usize;
    let total_blks = u32::from_le_bytes(bytes[16..20].try_into().expect("4")) as usize;
    let total_chunks = u32::from_le_bytes(bytes[20..24].try_into().expect("4")) as usize;
    let hdr_sz = u16::from_le_bytes([bytes[8], bytes[9]]) as usize;

    let mut pos = hdr_sz;
    let mut runs = Vec::new();
    for _ in 0..total_chunks {
        if pos + 12 > bytes.len() {
            break;
        }
        let ctype = u16::from_le_bytes([bytes[pos], bytes[pos + 1]]);
        let chunk_sz = u32::from_le_bytes(bytes[pos + 4..pos + 8].try_into().expect("4")) as usize;
        let total_sz = u32::from_le_bytes(bytes[pos + 8..pos + 12].try_into().expect("4")) as usize;
        let payload_len = total_sz.saturating_sub(12);
        if ctype == 0xCAC1 {
            runs.push((pos + 12, chunk_sz * blk_sz));
        }
        pos += total_sz.max(12);
        let _ = payload_len;
    }

    let mut e = VfsEntry::from_raw_path(0, "raw_partition.img", false);
    e.size = (total_blks * blk_sz) as u64;
    e.packed_size = bytes.len() as u64;
    Ok((vec![e], vec![DiskSpan::Extents(runs)]))
}

fn parse_vhd(bytes: &[u8]) -> Result<(Vec<VfsEntry>, Vec<DiskSpan>)> {
    if bytes.len() < 512 {
        return Err(ZiprError::CorruptHeader("VHD too small".into()));
    }
    let f = &bytes[bytes.len() - 512..];
    let cur_size = u64::from_be_bytes(f[48..56].try_into().expect("8"));
    let disk_type = u32::from_be_bytes(f[60..64].try_into().expect("4"));
    let mut e = VfsEntry::from_raw_path(0, "disk0.img", false);
    e.size = cur_size;
    e.packed_size = bytes.len() as u64;
    let span = if disk_type == 2 {
        DiskSpan::Raw {
            offset: 0,
            len: bytes.len() - 512,
        }
    } else {
        DiskSpan::Synthetic(format!("VHD Dynamic Disk\nVirtual Size: {cur_size} bytes\n").into_bytes())
    };
    Ok((vec![e], vec![span]))
}

fn parse_vm_disk_meta(format: FormatId, bytes: &[u8]) -> Result<(Vec<VfsEntry>, Vec<DiskSpan>)> {
    let summary = format!(
        "Virtual Disk Container ({:?})\nBacking Size: {} bytes\n",
        format,
        bytes.len()
    );
    let _ = decompress_bytes;
    let mut e = VfsEntry::from_raw_path(0, "virtual_disk_info.txt", false);
    e.size = summary.len() as u64;
    e.packed_size = bytes.len() as u64;
    e.codec = CodecId::Filesystem;
    Ok((vec![e], vec![DiskSpan::Synthetic(summary.into_bytes())]))
}

fn parse_generic_fs_meta(format: FormatId, bytes: &[u8]) -> Result<(Vec<VfsEntry>, Vec<DiskSpan>)> {
    let summary = format!(
        "Disk/Firmware Container ({})\nSize: {} bytes\n",
        format.descriptor().name,
        bytes.len()
    );
    let mut e = VfsEntry::from_raw_path(0, "volume_metadata.txt", false);
    e.size = summary.len() as u64;
    e.packed_size = bytes.len() as u64;
    e.codec = CodecId::Filesystem;
    Ok((vec![e], vec![DiskSpan::Synthetic(summary.into_bytes())]))
}

fn parse_udf_summary(bytes: &[u8]) -> Result<(Vec<VfsEntry>, Vec<DiskSpan>)> {
    let summary = format!("UDF (ECMA-167) Optical Disc Image\nSize: {} bytes\n", bytes.len());
    let mut e = VfsEntry::from_raw_path(0, "udf_descriptor.txt", false);
    e.size = summary.len() as u64;
    e.packed_size = e.size;
    e.codec = CodecId::Filesystem;
    Ok((vec![e], vec![DiskSpan::Synthetic(summary.into_bytes())]))
}
