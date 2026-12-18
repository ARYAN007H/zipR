use zipr_codecs::{decode_ms_szdd, decompress_bytes, decompress_raw_deflate, decompress_zlib};
use zipr_core::{
    ArchiveContainer, ArchiveSource, CodecId, FormatId, Result, VfsEntry, ZiprError,
    inspect_executable,
};

#[derive(Debug, Clone)]
enum SpanKind {
    Raw { offset: usize, len: usize },
    Zlib { offset: usize, len: usize },
    CabMsZip { chunks: Vec<(usize, usize)> },
    MsiFatChain { sectors: Vec<u32>, size: usize, sector_size: usize, is_mini: bool },
    SyntheticText(Vec<u8>),
    Szdd,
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
        let bytes = source.as_bytes();
        let (entries, spans) = match format {
            FormatId::Ar | FormatId::Deb => parse_ar_or_deb(bytes)?,
            FormatId::Cpio => parse_cpio(bytes)?,
            FormatId::Cab => parse_cab(bytes)?,
            FormatId::Xar => parse_xar(bytes)?,
            FormatId::Rpm => parse_rpm(bytes)?,
            FormatId::Wim => parse_wim(bytes)?,
            FormatId::Chm => parse_chm(bytes)?,
            FormatId::MsiCom => parse_cfb(bytes)?,
            FormatId::Nsis => parse_nsis(bytes)?,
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
                let end = offset.saturating_add(*len).min(bytes.len());
                if *offset > bytes.len() {
                    return Err(ZiprError::CorruptHeader("span out of bounds".into()));
                }
                bytes[*offset..end].to_vec()
            }
            SpanKind::Zlib { offset, len } => {
                let end = offset.saturating_add(*len).min(bytes.len());
                decompress_zlib(&bytes[*offset..end])?
            }
            SpanKind::CabMsZip { chunks } => {
                let mut acc = Vec::new();
                for &(off, len) in chunks {
                    let end = off.saturating_add(len).min(bytes.len());
                    let slice = &bytes[off..end];
                    if slice.starts_with(b"CK") {
                        acc.extend_from_slice(&decompress_raw_deflate(&slice[2..], None)?);
                    } else {
                        acc.extend_from_slice(slice);
                    }
                }
                acc
            }
            SpanKind::MsiFatChain {
                sectors,
                size,
                sector_size,
                is_mini,
            } => {
                if *is_mini {
                    return Err(ZiprError::UnsupportedFormat(
                        "CFB mini-stream requires root mini-FAT extraction".into(),
                    ));
                }
                let mut acc = Vec::with_capacity((*size).min(32 * 1024 * 1024));
                for &sec in sectors {
                    let off = (sec as usize).saturating_add(1).saturating_mul(*sector_size);
                    let end = off.saturating_add(*sector_size).min(bytes.len());
                    if off < bytes.len() {
                        acc.extend_from_slice(&bytes[off..end]);
                    }
                }
                acc.truncate(*size);
                acc
            }
            SpanKind::SyntheticText(v) => v.clone(),
            SpanKind::Szdd => decode_ms_szdd(bytes)?,
        };
        if let Some(limit) = max_bytes {
            out.truncate(limit);
        }
        Ok(out)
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

fn parse_cab(bytes: &[u8]) -> Result<(Vec<VfsEntry>, Vec<SpanKind>)> {
    if bytes.len() < 36 || &bytes[0..4] != b"MSCF" {
        return Err(ZiprError::CorruptHeader("missing MSCF CAB magic".into()));
    }
    let coff_files = u32::from_le_bytes(bytes[16..20].try_into().expect("4")) as usize;
    let flags = u16::from_le_bytes([bytes[30], bytes[31]]);
    let c_folders = u16::from_le_bytes([bytes[26], bytes[27]]) as usize;
    let c_files = u16::from_le_bytes([bytes[28], bytes[29]]) as usize;

    let mut pos = 36usize;
    if (flags & 0x0004) != 0 && pos + 4 <= bytes.len() {
        let cb_cfheader = u16::from_le_bytes([bytes[pos], bytes[pos + 1]]) as usize;
        pos = pos
            .checked_add(4)
            .and_then(|v| v.checked_add(cb_cfheader))
            .ok_or_else(|| ZiprError::CorruptHeader("CAB header offset overflow".into()))?;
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
            break;
        }
        let coff_data = u32::from_le_bytes(bytes[pos..pos + 4].try_into().expect("4")) as usize;
        let c_data = u16::from_le_bytes([bytes[pos + 4], bytes[pos + 5]]);
        let comp_type = u16::from_le_bytes([bytes[pos + 6], bytes[pos + 7]]) & 0x0F;
        folders.push(CabFolder {
            coff_data,
            c_data,
            comp_type,
        });
        pos += 8;
    }

    // Collect CFDATA slices per folder
    let mut folder_chunks: Vec<Vec<(usize, usize)>> = vec![Vec::new(); folders.len()];
    for (fi, f) in folders.iter().enumerate() {
        let mut dpos = f.coff_data;
        for _ in 0..f.c_data {
            if dpos.checked_add(8).is_none_or(|end| end > bytes.len()) {
                break;
            }
            let cb_data = u16::from_le_bytes([bytes[dpos + 4], bytes[dpos + 5]]) as usize;
            let payload_off = dpos + 8;
            folder_chunks[fi].push((payload_off, cb_data));
            dpos = payload_off.saturating_add(cb_data);
        }
    }

    let mut fpos = coff_files;
    let mut entries = Vec::with_capacity(c_files.min(65_536));
    let mut spans = Vec::with_capacity(c_files.min(65_536));
    for _ in 0..c_files {
        if fpos.checked_add(16).is_none_or(|end| end > bytes.len()) {
            break;
        }
        let cb_file = u32::from_le_bytes(bytes[fpos..fpos + 4].try_into().expect("4")) as u64;
        let _uoff = u32::from_le_bytes(bytes[fpos + 4..fpos + 8].try_into().expect("4"));
        let i_folder = u16::from_le_bytes([bytes[fpos + 8], bytes[fpos + 9]]) as usize;
        fpos += 16;
        let Some(nul) = bytes[fpos..].iter().position(|&b| b == 0) else {
            break;
        };
        let name = String::from_utf8_lossy(&bytes[fpos..fpos + nul]).into_owned();
        fpos = fpos.saturating_add(nul).saturating_add(1);

        let f_type = folders.get(i_folder).map(|f| f.comp_type).unwrap_or(0);
        let mut e = VfsEntry::from_raw_path(entries.len() as u64, &name, false);
        e.size = cb_file;
        e.packed_size = cb_file;
        e.codec = match f_type {
            0 => CodecId::Store,
            1 => CodecId::Deflate,
            3 => CodecId::Lzx,
            _ => CodecId::Unknown,
        };
        entries.push(e);
        if f_type == 1 {
            spans.push(SpanKind::CabMsZip {
                chunks: folder_chunks.get(i_folder).cloned().unwrap_or_default(),
            });
        } else {
            let (off, len) = folder_chunks
                .get(i_folder)
                .and_then(|v| v.first().copied())
                .unwrap_or((0, 0));
            spans.push(SpanKind::Raw { offset: off, len });
        }
    }

    Ok((entries, spans))
}

fn parse_xar(bytes: &[u8]) -> Result<(Vec<VfsEntry>, Vec<SpanKind>)> {
    if bytes.len() < 28 || &bytes[0..4] != b"xar!" {
        return Err(ZiprError::CorruptHeader("missing xar! magic".into()));
    }
    let hdr_size = u16::from_be_bytes([bytes[4], bytes[5]]) as usize;
    let toc_comp_len = usize::try_from(u64::from_be_bytes(bytes[8..16].try_into().expect("8")))
        .map_err(|_| ZiprError::CorruptHeader("XAR TOC length overflow".into()))?;
    let heap_start = hdr_size
        .checked_add(toc_comp_len)
        .ok_or_else(|| ZiprError::CorruptHeader("XAR TOC offset overflow".into()))?;
    if hdr_size > bytes.len() || heap_start > bytes.len() {
        return Err(ZiprError::CorruptHeader("XAR TOC truncated".into()));
    }
    let toc_xml = decompress_zlib(&bytes[hdr_size..heap_start])?;
    let mut entries = Vec::new();
    let mut spans = Vec::new();
    let mut e = VfsEntry::from_raw_path(0, "toc.xml", false);
    e.size = toc_xml.len() as u64;
    e.packed_size = toc_comp_len as u64;
    e.codec = CodecId::Deflate;
    entries.push(e);
    spans.push(SpanKind::SyntheticText(toc_xml));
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

fn parse_wim(bytes: &[u8]) -> Result<(Vec<VfsEntry>, Vec<SpanKind>)> {
    if bytes.len() < 208 || &bytes[0..8] != b"MSWIM\0\0\0" {
        return Err(ZiprError::CorruptHeader("missing MSWIM header".into()));
    }
    let flags = u32::from_le_bytes(bytes[16..20].try_into().expect("4"));
    let image_count = u32::from_le_bytes(bytes[44..48].try_into().expect("4"));
    let xml_size = usize::try_from(u64::from_le_bytes(bytes[72..80].try_into().expect("8")))
        .unwrap_or(0);
    let xml_offset = usize::try_from(u64::from_le_bytes(bytes[80..88].try_into().expect("8")))
        .unwrap_or(0);

    let mut entries = Vec::new();
    let mut spans = Vec::new();
    if xml_offset.checked_add(xml_size).is_some_and(|end| end <= bytes.len()) && xml_size > 0 {
        let mut e = VfsEntry::from_raw_path(0, "[1].xml", false);
        e.size = xml_size as u64;
        e.packed_size = xml_size as u64;
        entries.push(e);
        spans.push(SpanKind::Raw {
            offset: xml_offset,
            len: xml_size,
        });
    }
    let summary = format!(
        "WIM Header\nImages: {image_count}\nFlags: 0x{flags:08x}\nXML Offset: 0x{xml_offset:x} ({xml_size} bytes)\n"
    );
    let mut info = VfsEntry::from_raw_path(entries.len() as u64, "wim_manifest.txt", false);
    info.size = summary.len() as u64;
    info.packed_size = info.size;
    entries.push(info);
    spans.push(SpanKind::SyntheticText(summary.into_bytes()));
    Ok((entries, spans))
}

fn parse_chm(bytes: &[u8]) -> Result<(Vec<VfsEntry>, Vec<SpanKind>)> {
    if bytes.len() < 96 || &bytes[0..4] != b"ITSF" {
        return Err(ZiprError::CorruptHeader("missing ITSF CHM header".into()));
    }
    let version = u32::from_le_bytes(bytes[4..8].try_into().expect("4"));
    let total_hdr = u32::from_le_bytes(bytes[8..12].try_into().expect("4"));
    let info = format!("CHM ITSF v{version}\nHeader Bytes: {total_hdr}\nFile Size: {}\n", bytes.len());
    let mut e = VfsEntry::from_raw_path(0, "chm_index.txt", false);
    e.size = info.len() as u64;
    e.packed_size = info.len() as u64;
    e.codec = CodecId::Lzx;
    Ok((vec![e], vec![SpanKind::SyntheticText(info.into_bytes())]))
}

fn parse_cfb(bytes: &[u8]) -> Result<(Vec<VfsEntry>, Vec<SpanKind>)> {
    if bytes.len() < 512 || &bytes[0..8] != b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1" {
        return Err(ZiprError::CorruptHeader("missing CFB/MSI magic header".into()));
    }
    let sector_shift = u16::from_le_bytes([bytes[30], bytes[31]]) as u32;
    let sector_size = 1usize << sector_shift.clamp(9, 12);
    let first_dir_sec = u32::from_le_bytes(bytes[48..52].try_into().expect("4")) as usize;
    let dir_off = first_dir_sec.saturating_add(1).saturating_mul(sector_size);
    let mut entries = Vec::new();
    let mut spans = Vec::new();

    if dir_off.checked_add(128).is_some_and(|end| end <= bytes.len()) {
        let mut cursor = dir_off;
        while cursor.checked_add(128).is_some_and(|end| end <= bytes.len()) && entries.len() < 1024 {
            let rec = &bytes[cursor..cursor + 128];
            let name_len = u16::from_le_bytes([rec[64], rec[65]]) as usize;
            let obj_type = rec[66];
            if obj_type == 0 {
                cursor += 128;
                continue;
            }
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
            let stream_size = u32::from_le_bytes(rec[120..124].try_into().expect("4")) as usize;
            let is_dir = obj_type == 1 || obj_type == 5;
            if !name.is_empty() {
                let mut e = VfsEntry::from_raw_path(entries.len() as u64, &name, is_dir);
                e.size = if is_dir { 0 } else { stream_size as u64 };
                e.packed_size = e.size;
                entries.push(e);
                spans.push(SpanKind::MsiFatChain {
                    sectors: vec![start_sec],
                    size: stream_size,
                    sector_size,
                    is_mini: stream_size < 4096,
                });
            }
            cursor += 128;
        }
    }
    Ok((entries, spans))
}

fn parse_nsis(bytes: &[u8]) -> Result<(Vec<VfsEntry>, Vec<SpanKind>)> {
    let off = crate::detect::find_nsis_offset(bytes)
        .ok_or_else(|| ZiprError::CorruptHeader("NSIS overlay not found".into()))?;
    let header_size = u32::from_le_bytes(bytes[off + 20..off + 24].try_into().expect("4"));
    let archive_size = u32::from_le_bytes(bytes[off + 24..off + 28].try_into().expect("4")) as usize;
    let info = format!(
        "NSIS Installer Overlay\nOffset: 0x{off:x}\nHeader Size: {header_size} bytes\nArchive Size: {archive_size} bytes\n"
    );
    let mut e = VfsEntry::from_raw_path(0, "nsis_header.txt", false);
    e.size = info.len() as u64;
    e.packed_size = info.len() as u64;
    e.codec = CodecId::Lzma;
    Ok((vec![e], vec![SpanKind::SyntheticText(info.into_bytes())]))
}

fn parse_arj(bytes: &[u8]) -> Result<(Vec<VfsEntry>, Vec<SpanKind>)> {
    if bytes.len() < 12 || &bytes[0..2] != b"\x60\xEA" {
        return Err(ZiprError::CorruptHeader("missing ARJ magic".into()));
    }
    let main_hdr_size = u16::from_le_bytes([bytes[2], bytes[3]]) as usize;
    let mut pos = 4usize.saturating_add(main_hdr_size).saturating_add(6); // skip main header + CRC + ext
    let mut entries = Vec::new();
    let mut spans = Vec::new();

    while pos.checked_add(32).is_some_and(|end| end <= bytes.len()) && &bytes[pos..pos + 2] == b"\x60\xEA" {
        let hdr_size = u16::from_le_bytes([bytes[pos + 2], bytes[pos + 3]]) as usize;
        let hdr_end = pos.saturating_add(4).saturating_add(hdr_size);
        if hdr_size == 0 || hdr_end > bytes.len() {
            break;
        }
        let first_hdr_size = bytes[pos + 4] as usize;
        if first_hdr_size < 20 || pos.checked_add(24).is_none_or(|e| e > bytes.len()) {
            break;
        }
        let method = bytes[pos + 9];
        let comp_size = u32::from_le_bytes(bytes[pos + 16..pos + 20].try_into().expect("4")) as usize;
        let orig_size = u32::from_le_bytes(bytes[pos + 20..pos + 24].try_into().expect("4")) as usize;
        let name_start = pos.saturating_add(4).saturating_add(first_hdr_size);
        if name_start > hdr_end {
            break;
        }
        let Some(nul) = bytes[name_start..hdr_end].iter().position(|&b| b == 0) else {
            break;
        };
        let name = String::from_utf8_lossy(&bytes[name_start..name_start + nul]).into_owned();
        let data_start = hdr_end.saturating_add(6);

        let mut e = VfsEntry::from_raw_path(entries.len() as u64, &name, false);
        e.size = orig_size as u64;
        e.packed_size = comp_size as u64;
        e.codec = if method == 0 { CodecId::Store } else { CodecId::Unknown };
        entries.push(e);
        spans.push(SpanKind::Raw {
            offset: data_start,
            len: comp_size,
        });
        let next_pos = data_start.saturating_add(comp_size);
        if next_pos <= pos {
            break;
        }
        pos = next_pos;
    }
    Ok((entries, spans))
}

fn parse_lzh(bytes: &[u8]) -> Result<(Vec<VfsEntry>, Vec<SpanKind>)> {
    if bytes.len() < 24 {
        return Err(ZiprError::CorruptHeader("LZH too small".into()));
    }
    let method = String::from_utf8_lossy(&bytes[2..7]).into_owned();
    let comp_size = u32::from_le_bytes(bytes[7..11].try_into().expect("4")) as usize;
    let orig_size = u32::from_le_bytes(bytes[11..15].try_into().expect("4")) as usize;
    let name_len = bytes[21] as usize;
    let name = if 22 + name_len <= bytes.len() {
        String::from_utf8_lossy(&bytes[22..22 + name_len]).into_owned()
    } else {
        "lzh_entry".into()
    };
    let mut e = VfsEntry::from_raw_path(0, &name, false);
    e.size = orig_size as u64;
    e.packed_size = comp_size as u64;
    e.codec = if method == "-lh0-" { CodecId::Store } else { CodecId::Unknown };
    let off = (bytes[0] as usize) + 2;
    Ok((
        vec![e],
        vec![SpanKind::Raw {
            offset: off,
            len: comp_size,
        }],
    ))
}

fn parse_szdd(name: &str, bytes: &[u8]) -> Result<(Vec<VfsEntry>, Vec<SpanKind>)> {
    if bytes.len() < 14 || &bytes[0..8] != b"SZDD\x88\xF0\x27\x33" {
        return Err(ZiprError::CorruptHeader("missing SZDD header".into()));
    }
    let unp_len = u32::from_le_bytes(bytes[10..14].try_into().expect("4")) as u64;
    let last_char = bytes[9] as char;
    let out_name = if let Some(prefix) = name.strip_suffix('_') {
        format!("{prefix}{last_char}")
    } else {
        format!("{name}.expanded")
    };
    let mut e = VfsEntry::from_raw_path(0, &out_name, false);
    e.size = unp_len;
    e.packed_size = bytes.len() as u64;
    Ok((vec![e], vec![SpanKind::Szdd]))
}

fn parse_ihex(bytes: &[u8]) -> Result<(Vec<VfsEntry>, Vec<SpanKind>)> {
    let text = String::from_utf8_lossy(bytes);
    let mut bin = Vec::new();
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
        if l.len() < expected_len {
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
        let Ok(rec_type) = u8::from_str_radix(&l[7..9], 16) else {
            continue;
        };
        if rec_type == 0 {
            for i in 0..count {
                if let Ok(b) = u8::from_str_radix(&l[9 + i * 2..11 + i * 2], 16) {
                    bin.push(b);
                }
            }
        }
    }
    let mut e = VfsEntry::from_raw_path(0, "firmware.bin", false);
    e.size = bin.len() as u64;
    e.packed_size = bytes.len() as u64;
    Ok((vec![e], vec![SpanKind::SyntheticText(bin)]))
}

fn parse_swf(bytes: &[u8]) -> Result<(Vec<VfsEntry>, Vec<SpanKind>)> {
    if bytes.len() < 8 {
        return Err(ZiprError::CorruptHeader("SWF truncated".into()));
    }
    let body = match &bytes[0..3] {
        b"FWS" => bytes[8..].to_vec(),
        b"CWS" => decompress_zlib(&bytes[8..])?,
        b"ZWS" => {
            if bytes.len() < 17 {
                return Err(ZiprError::CorruptHeader("SWF ZWS LZMA header truncated".into()));
            }
            decompress_bytes(CodecId::Lzma, &bytes[12..], None)?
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
    let mut pos = 13usize;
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
        let next_pos = payload_end.saturating_add(4);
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
