use std::fs;
use std::io::{self, BufWriter, Read, Write};
use std::sync::atomic::Ordering;
use std::time::Instant;

use bzip2::read::BzDecoder;
use flate2::read::{MultiGzDecoder, ZlibDecoder};
use lzma_rust2::{LzmaReader, XzReader};
use zipr_codecs::StreamingDigest;
use zipr_core::{
    ArchiveContainer, ArchiveSource, BombGuard, CodecId, DropCacheBufWriter, ExtractOptions,
    ExtractSummary, FormatId, ProgressUpdate, Result, VfsEntry, ZiprError,
    open_target_for_policy_checked, prepare_extract_targets, set_file_mtime_safe,
    set_file_permissions_safe,
};

const XAR_MAGIC: &[u8; 4] = b"xar!";
const XAR_MIN_HEADER: usize = 28;
const XAR_MAX_TOC_UNCOMPRESSED: u64 = 64 * 1024 * 1024;
const XAR_MAX_DEPTH: usize = 64;
const XAR_MAX_FILE_DEPTH: usize = 48;
const XAR_MAX_NAME_BYTES: usize = 1024;
const XAR_MAX_PATH_BYTES: usize = 4096;
const XAR_MAX_TOTAL_PATH_BYTES: usize = 16 * 1024 * 1024;
const XAR_MAX_ENTRIES: usize = 250_000;
const MAX_DISK_IN_MEMORY_BYTES: usize = 256 * 1024 * 1024;
const STREAM_BUF_BYTES: usize = 64 * 1024;
const XAR_LZMA_MEM_LIMIT: u32 = 128 * 1024 * 1024;

#[derive(Debug, Clone)]
enum XarEncoding {
    Raw,
    GzipOrZlib,
    Bzip2,
    Lzma,
    Xz,
}

impl XarEncoding {
    fn from_style(style: &str) -> Result<Self> {
        let s = style.trim().to_ascii_lowercase();
        match s.as_str() {
            "" | "application/octet-stream" => Ok(Self::Raw),
            "application/x-gzip" | "application/gzip" | "application/zlib" => Ok(Self::GzipOrZlib),
            "application/x-bzip2" | "application/bzip2" => Ok(Self::Bzip2),
            "application/x-lzma" => Ok(Self::Lzma),
            "application/x-xz" => Ok(Self::Xz),
            other => Err(ZiprError::UnsupportedFormat(format!(
                "unsupported XAR encoding style: {other}"
            ))),
        }
    }

    fn codec_id(&self) -> CodecId {
        match self {
            Self::Raw => CodecId::Store,
            Self::GzipOrZlib => CodecId::Deflate,
            Self::Bzip2 => CodecId::Bzip2,
            Self::Lzma => CodecId::Lzma,
            Self::Xz => CodecId::Lzma2,
        }
    }
}

#[derive(Debug, Clone)]
struct XarDataSpec {
    offset: u64,
    length: u64,
    size: u64,
    encoding: XarEncoding,
    extracted_cksum: Option<(String, String)>, // (style_lower, hex_lower)
}

#[derive(Debug, Clone, Default)]
struct XarFileFrame {
    name: String,
    file_type: String,
    mode: Option<u32>,
    mtime: Option<i64>,
    link_target: Option<String>,
    data_offset: Option<u64>,
    data_length: Option<u64>,
    data_size: Option<u64>,
    data_encoding: Option<String>,
    extracted_cksum_style: Option<String>,
    extracted_cksum_hex: Option<String>,
    emitted: bool,
    path_prefix: String,
}

fn decode_xml_entities(input: &str) -> String {
    if !input.contains('&') {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        if let Some(semi) = after.find(';') {
            let ent = &after[..semi];
            match ent {
                "amp" => out.push('&'),
                "lt" => out.push('<'),
                "gt" => out.push('>'),
                "quot" => out.push('"'),
                "apos" => out.push('\''),
                _ if ent.starts_with("#x") || ent.starts_with("#X") => {
                    if let Ok(code) = u32::from_str_radix(&ent[2..], 16)
                        && let Some(ch) = char::from_u32(code)
                    {
                        out.push(ch);
                    }
                }
                _ if ent.starts_with('#') => {
                    if let Ok(code) = ent[1..].parse::<u32>()
                        && let Some(ch) = char::from_u32(code)
                    {
                        out.push(ch);
                    }
                }
                _ => {
                    out.push('&');
                    out.push_str(ent);
                    out.push(';');
                }
            }
            rest = &after[semi + 1..];
        } else {
            out.push('&');
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

/// Best-effort ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`) to Unix timestamp converter.
fn parse_iso8601(s: &str) -> Option<i64> {
    let b = s.trim().as_bytes();
    if b.len() < 19 || b[4] != b'-' || b[7] != b'-' || (b[10] != b'T' && b[10] != b' ') {
        return None;
    }
    let parse_u = |slice: &[u8]| std::str::from_utf8(slice).ok()?.parse::<i64>().ok();
    let y = parse_u(&b[0..4])?;
    let m = parse_u(&b[5..7])?;
    let d = parse_u(&b[8..10])?;
    let hh = parse_u(&b[11..13])?;
    let mm = parse_u(&b[14..16])?;
    let ss = parse_u(&b[17..19])?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || hh > 23 || mm > 59 || ss > 60 {
        return None;
    }
    // Howard Hinnant's civil-from-days inverse (UTC)
    let y_adj = if m <= 2 { y - 1 } else { y };
    let era = y_adj.div_euclid(400);
    let yoe = y_adj - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hh * 3_600 + mm * 60 + ss)
}

fn find_attr(attrs: &str, attr_name: &str) -> Option<String> {
    let mut rest = attrs.trim();
    while !rest.is_empty() {
        rest = rest.trim_start();
        let eq = rest.find('=')?;
        let key = rest[..eq].trim();
        rest = rest[eq + 1..].trim_start();
        let quote = rest.chars().next()?;
        if quote != '"' && quote != '\'' {
            return None;
        }
        let inner = &rest[1..];
        let end = inner.find(quote)?;
        let val = &inner[..end];
        if key.eq_ignore_ascii_case(attr_name) {
            return Some(decode_xml_entities(val));
        }
        rest = &inner[end + 1..];
    }
    None
}

fn checked_joined_path_len(prefix: &str, name: &str) -> Result<usize> {
    let len = if prefix.is_empty() {
        name.len()
    } else {
        prefix
            .len()
            .checked_add(1)
            .and_then(|n| n.checked_add(name.len()))
            .ok_or_else(|| ZiprError::CorruptHeader("XAR path length overflow".into()))?
    };
    if len > XAR_MAX_PATH_BYTES {
        return Err(ZiprError::CorruptHeader(format!(
            "XAR entry path length ({len}) exceeds limit ({XAR_MAX_PATH_BYTES})"
        )));
    }
    Ok(len)
}

fn emit_file_frame(
    frame: &mut XarFileFrame,
    entries: &mut Vec<VfsEntry>,
    specs: &mut Vec<Option<XarDataSpec>>,
    total_path_bytes: &mut usize,
) -> Result<()> {
    if frame.emitted {
        return Ok(());
    }
    frame.emitted = true;
    if frame.name.is_empty()
        || frame.name == "."
        || frame.name == ".."
        || frame.name.contains('/')
        || frame.name.contains('\\')
        || frame.name.contains('\0')
    {
        return Err(ZiprError::PathTraversal(
            format!("invalid XAR entry name: {:?}", frame.name).into(),
        ));
    }
    if frame.name.len() > XAR_MAX_NAME_BYTES {
        return Err(ZiprError::CorruptHeader(format!(
            "XAR entry name length ({}) exceeds limit ({XAR_MAX_NAME_BYTES})",
            frame.name.len()
        )));
    }
    if entries.len() >= XAR_MAX_ENTRIES {
        return Err(ZiprError::CorruptHeader(format!(
            "XAR entry count exceeded safety limit ({XAR_MAX_ENTRIES})"
        )));
    }
    let full_path_len = checked_joined_path_len(&frame.path_prefix, &frame.name)?;
    let new_total_path_bytes = total_path_bytes
        .checked_add(full_path_len)
        .ok_or_else(|| ZiprError::CorruptHeader("XAR cumulative path size overflow".into()))?;
    if new_total_path_bytes > XAR_MAX_TOTAL_PATH_BYTES {
        return Err(ZiprError::CorruptHeader(format!(
            "XAR cumulative path bytes ({new_total_path_bytes}) exceed safety limit ({XAR_MAX_TOTAL_PATH_BYTES})"
        )));
    }
    *total_path_bytes = new_total_path_bytes;
    let full_path = if frame.path_prefix.is_empty() {
        frame.name.clone()
    } else {
        format!("{}/{}", frame.path_prefix, frame.name)
    };
    let id = entries.len() as u64;
    match frame.file_type.trim().to_ascii_lowercase().as_str() {
        "directory" => {
            let mut e = VfsEntry::from_raw_path(id, &full_path, true);
            e.permissions = frame.mode;
            e.modified_unix = frame.mtime;
            e.codec = CodecId::Store;
            entries.push(e);
            specs.push(None);
        }
        "symlink" => {
            let mut e = VfsEntry::from_raw_path(id, &full_path, false);
            e.is_symlink = true;
            e.symlink_target = frame.link_target.clone();
            e.permissions = frame.mode;
            e.modified_unix = frame.mtime;
            e.codec = CodecId::Store;
            entries.push(e);
            specs.push(None);
        }
        "file" | "" => {
            let enc_style = frame
                .data_encoding
                .as_deref()
                .unwrap_or("application/octet-stream");
            let encoding = XarEncoding::from_style(enc_style)?;
            let offset = frame.data_offset.unwrap_or(0);
            let length = frame.data_length.unwrap_or(0);
            let size = frame.data_size.unwrap_or(length);
            let extracted_cksum = match (
                frame.extracted_cksum_style.as_deref(),
                frame.extracted_cksum_hex.as_deref(),
            ) {
                (Some(style), Some(hex)) if !hex.trim().is_empty() => {
                    let norm_style = style.trim().to_ascii_lowercase();
                    match norm_style.as_str() {
                        "sha1" | "sha-1" | "sha256" | "sha-256" => {
                            Some((norm_style, hex.trim().to_ascii_lowercase()))
                        }
                        other => {
                            return Err(ZiprError::UnsupportedFormat(format!(
                                "unsupported XAR extracted-checksum style: {other}"
                            )));
                        }
                    }
                }
                (None, Some(hex)) if !hex.trim().is_empty() => {
                    return Err(ZiprError::CorruptHeader(
                        "XAR <extracted-checksum> missing style attribute".into(),
                    ));
                }
                _ => None,
            };
            let mut e = VfsEntry::from_raw_path(id, &full_path, false);
            e.size = size;
            e.packed_size = length.max(1);
            e.permissions = frame.mode;
            e.modified_unix = frame.mtime;
            e.codec = encoding.codec_id();
            e.data_offset = offset;
            e.data_len = length;
            entries.push(e);
            specs.push(Some(XarDataSpec {
                offset,
                length,
                size,
                encoding,
                extracted_cksum,
            }));
        }
        _ => {
            // Skip exotic types (fifo, block device, socket) safely.
        }
    }
    Ok(())
}

/// Fuzz-safe, non-recursive stack-based XML parser for XAR `<toc>`.
fn parse_xar_toc_xml(xml: &str) -> Result<(Vec<VfsEntry>, Vec<Option<XarDataSpec>>)> {
    let mut entries = Vec::new();
    let mut specs = Vec::new();
    let mut tag_stack: Vec<String> = Vec::new();
    let mut file_stack: Vec<XarFileFrame> = Vec::new();
    let mut cur_text = String::new();
    let mut in_data = false;
    let mut cur_ext_cksum_style: Option<String> = None;
    let mut total_path_bytes = 0usize;

    let bytes = xml.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'<' {
            // Flush text accumulated before tag (plain text was already entity-decoded, CDATA stayed raw)
            let text_val = if !cur_text.is_empty() {
                Some(std::mem::take(&mut cur_text))
            } else {
                None
            };
            if let Some(txt) = text_val
                && let Some(top) = tag_stack.last()
                && let Some(frame) = file_stack.last_mut()
            {
                let trimmed = txt.trim();
                if !trimmed.is_empty() {
                    if in_data {
                        match top.as_str() {
                            "offset" => {
                                frame.data_offset = Some(trimmed.parse::<u64>().map_err(|_| {
                                    ZiprError::CorruptHeader("invalid XAR <offset>".into())
                                })?);
                            }
                            "length" => {
                                frame.data_length = Some(trimmed.parse::<u64>().map_err(|_| {
                                    ZiprError::CorruptHeader("invalid XAR <length>".into())
                                })?);
                            }
                            "size" => {
                                frame.data_size = Some(trimmed.parse::<u64>().map_err(|_| {
                                    ZiprError::CorruptHeader("invalid XAR <size>".into())
                                })?);
                            }
                            "extracted-checksum" => {
                                frame.extracted_cksum_style = cur_ext_cksum_style.clone();
                                frame.extracted_cksum_hex = Some(trimmed.to_string());
                            }
                            _ => {}
                        }
                    } else if tag_stack.iter().rev().nth(1).map(|s| s.as_str()) == Some("file") {
                        match top.as_str() {
                            "name" => {
                                if txt.len() > XAR_MAX_NAME_BYTES {
                                    return Err(ZiprError::CorruptHeader(format!(
                                        "XAR entry name length ({}) exceeds limit ({XAR_MAX_NAME_BYTES})",
                                        txt.len()
                                    )));
                                }
                                frame.name = txt;
                            }
                            "type" => frame.file_type = trimmed.to_string(),
                            "mode" => {
                                frame.mode = u32::from_str_radix(trimmed, 8).ok();
                            }
                            "mtime" => {
                                frame.mtime = parse_iso8601(trimmed);
                            }
                            "link" => {
                                frame.link_target = Some(txt);
                            }
                            _ => {}
                        }
                    }
                }
            }

            if bytes[i..].starts_with(b"<!--") {
                let end = xml[i + 4..].find("-->").ok_or_else(|| {
                    ZiprError::CorruptHeader("unterminated XML comment in XAR TOC".into())
                })?;
                i = i + 4 + end + 3;
                continue;
            }
            if bytes[i..].starts_with(b"<![CDATA[") {
                let end = xml[i + 9..].find("]]>").ok_or_else(|| {
                    ZiprError::CorruptHeader("unterminated CDATA in XAR TOC".into())
                })?;
                cur_text.push_str(&xml[i + 9..i + 9 + end]);
                i = i + 9 + end + 3;
                continue;
            }
            if bytes[i..].starts_with(b"<?") {
                let end = xml[i + 2..].find("?>").ok_or_else(|| {
                    ZiprError::CorruptHeader("unterminated XML PI in XAR TOC".into())
                })?;
                i = i + 2 + end + 2;
                continue;
            }
            if bytes[i..].starts_with(b"<!") {
                let end = xml[i + 2..].find('>').ok_or_else(|| {
                    ZiprError::CorruptHeader("unterminated XML declaration in XAR TOC".into())
                })?;
                i = i + 2 + end + 1;
                continue;
            }
            let gt = xml[i + 1..].find('>').ok_or_else(|| {
                ZiprError::CorruptHeader("unterminated XML tag in XAR TOC".into())
            })?;
            let inside = xml[i + 1..i + 1 + gt].trim();
            i = i + 1 + gt + 1;

            if let Some(close_name) = inside.strip_prefix('/') {
                let close_name = close_name.trim();
                let popped = tag_stack.pop().ok_or_else(|| {
                    ZiprError::CorruptHeader(format!("unexpected closing tag </{close_name}>"))
                })?;
                if popped != close_name {
                    return Err(ZiprError::CorruptHeader(format!(
                        "mismatched XML closing tag: </{close_name}> vs <{popped}>"
                    )));
                }
                if close_name == "data" {
                    in_data = false;
                } else if close_name == "extracted-checksum" {
                    cur_ext_cksum_style = None;
                } else if close_name == "file"
                    && let Some(mut frame) = file_stack.pop()
                {
                    emit_file_frame(&mut frame, &mut entries, &mut specs, &mut total_path_bytes)?;
                }
            } else {
                let (self_closing, body) = match inside.strip_suffix('/') {
                    Some(b) => (true, b.trim()),
                    None => (false, inside),
                };
                let (tag_name, attrs) = match body.find(|c: char| c.is_ascii_whitespace()) {
                    Some(pos) => (&body[..pos], &body[pos..]),
                    None => (body, ""),
                };
                if tag_name.is_empty() {
                    return Err(ZiprError::CorruptHeader("empty XML tag in XAR TOC".into()));
                }
                if tag_stack.len() >= XAR_MAX_DEPTH {
                    return Err(ZiprError::CorruptHeader(format!(
                        "XAR TOC XML nesting exceeded max depth {XAR_MAX_DEPTH}"
                    )));
                }

                if tag_name == "encoding" && in_data {
                    if let Some(style) = find_attr(attrs, "style")
                        && let Some(frame) = file_stack.last_mut()
                    {
                        frame.data_encoding = Some(style);
                    }
                } else if tag_name == "extracted-checksum" && in_data {
                    cur_ext_cksum_style = find_attr(attrs, "style");
                } else if tag_name == "file" && !self_closing {
                    if file_stack.len() >= XAR_MAX_FILE_DEPTH {
                        return Err(ZiprError::CorruptHeader(format!(
                            "XAR <file> nesting exceeded max depth {XAR_MAX_FILE_DEPTH}"
                        )));
                    }
                    if let Some(parent) = file_stack.last_mut() {
                        emit_file_frame(parent, &mut entries, &mut specs, &mut total_path_bytes)?;
                        checked_joined_path_len(&parent.path_prefix, &parent.name)?;
                        let next_prefix = if parent.path_prefix.is_empty() {
                            parent.name.clone()
                        } else {
                            format!("{}/{}", parent.path_prefix, parent.name)
                        };
                        file_stack.push(XarFileFrame {
                            path_prefix: next_prefix,
                            ..Default::default()
                        });
                    } else {
                        file_stack.push(XarFileFrame::default());
                    }
                } else if tag_name == "data" && !self_closing {
                    in_data = true;
                }

                if !self_closing {
                    tag_stack.push(tag_name.to_string());
                } else if tag_name == "extracted-checksum" {
                    cur_ext_cksum_style = None;
                }
            }
        } else {
            let next_lt = xml[i..].find('<').map_or(bytes.len(), |p| i + p);
            cur_text.push_str(&decode_xml_entities(&xml[i..next_lt]));
            i = next_lt;
        }
    }

    if !tag_stack.is_empty() {
        return Err(ZiprError::CorruptHeader(
            "unclosed XML tags in XAR TOC".into(),
        ));
    }
    Ok((entries, specs))
}

pub struct XarContainer {
    source: ArchiveSource,
    heap_offset: usize,
    entries: Vec<VfsEntry>,
    specs: Vec<Option<XarDataSpec>>,
}

impl XarContainer {
    pub fn open(source: ArchiveSource) -> Result<Self> {
        let bytes = source.as_bytes();
        if bytes.len() < XAR_MIN_HEADER || &bytes[0..4] != XAR_MAGIC {
            return Err(ZiprError::CorruptHeader(
                "missing or truncated XAR header ('xar!')".into(),
            ));
        }
        let header_size = u16::from_be_bytes([bytes[4], bytes[5]]) as usize;
        let version = u16::from_be_bytes([bytes[6], bytes[7]]);
        if header_size < XAR_MIN_HEADER {
            return Err(ZiprError::CorruptHeader(format!(
                "invalid XAR header_size {header_size} (must be >= 28)"
            )));
        }
        if version != 1 {
            return Err(ZiprError::UnsupportedFormat(format!(
                "unsupported XAR version {version} (expected 1)"
            )));
        }
        let toc_comp_len = u64::from_be_bytes(bytes[8..16].try_into().expect("8"));
        let toc_uncomp_len = u64::from_be_bytes(bytes[16..24].try_into().expect("8"));
        if toc_uncomp_len > XAR_MAX_TOC_UNCOMPRESSED {
            return Err(ZiprError::CorruptHeader(format!(
                "XAR TOC uncompressed size ({toc_uncomp_len}) exceeds 64 MiB safety limit"
            )));
        }
        let toc_comp_usize = usize::try_from(toc_comp_len)
            .map_err(|_| ZiprError::CorruptHeader("XAR TOC length overflow".into()))?;
        let heap_offset = header_size
            .checked_add(toc_comp_usize)
            .ok_or_else(|| ZiprError::CorruptHeader("XAR heap offset overflow".into()))?;
        if heap_offset > bytes.len() {
            return Err(ZiprError::CorruptHeader("XAR TOC exceeds file size".into()));
        }

        let toc_slice = &bytes[header_size..heap_offset];
        let mut toc_bytes = Vec::with_capacity((toc_uncomp_len as usize).min(64 * 1024));
        ZlibDecoder::new(toc_slice)
            .take(toc_uncomp_len.saturating_add(1))
            .read_to_end(&mut toc_bytes)
            .map_err(|e| ZiprError::Codec {
                codec: "XAR(zlib-TOC)".into(),
                message: e.to_string(),
            })?;
        if toc_bytes.len() as u64 > toc_uncomp_len {
            return Err(ZiprError::CorruptHeader(
                "XAR decompressed TOC exceeds declared toc_length_uncompressed".into(),
            ));
        }
        let toc_xml = std::str::from_utf8(&toc_bytes)
            .map_err(|_| ZiprError::CorruptHeader("XAR TOC is not valid UTF-8".into()))?;
        let (entries, specs) = parse_xar_toc_xml(toc_xml)?;
        Ok(Self {
            source,
            heap_offset,
            entries,
            specs,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn stream_spec<W: Write + ?Sized>(
        &self,
        spec: &XarDataSpec,
        entry_name: &str,
        writer: &mut W,
        verify_checksum: bool,
        bomb_guard: &BombGuard,
        cancel_flag: &std::sync::atomic::AtomicBool,
    ) -> Result<u64> {
        let bytes = self.source.as_bytes();
        let off = usize::try_from(spec.offset)
            .ok()
            .and_then(|o| self.heap_offset.checked_add(o))
            .ok_or_else(|| ZiprError::CorruptHeader("XAR data offset overflow".into()))?;
        let len = usize::try_from(spec.length)
            .map_err(|_| ZiprError::CorruptHeader("XAR data length overflow".into()))?;
        let end = off
            .checked_add(len)
            .ok_or_else(|| ZiprError::CorruptHeader("XAR data end overflow".into()))?;
        if end > bytes.len() {
            return Err(ZiprError::CorruptHeader(format!(
                "XAR entry '{entry_name}' data truncated"
            )));
        }
        let slice = &bytes[off..end];
        let mut hasher = if verify_checksum {
            match spec.extracted_cksum.as_ref() {
                Some((style, _)) => match style.as_str() {
                    "sha1" | "sha-1" => Some(StreamingDigest::sha1()),
                    "sha256" | "sha-256" => Some(StreamingDigest::sha256()),
                    other => {
                        return Err(ZiprError::UnsupportedFormat(format!(
                            "unsupported XAR extracted-checksum style: {other}"
                        )));
                    }
                },
                None => None,
            }
        } else {
            None
        };

        let mut reader: Box<dyn Read + '_> = match spec.encoding {
            XarEncoding::Raw => Box::new(io::Cursor::new(slice)),
            XarEncoding::GzipOrZlib => {
                if slice.starts_with(b"\x1F\x8B") {
                    Box::new(MultiGzDecoder::new(slice))
                } else {
                    Box::new(ZlibDecoder::new(slice))
                }
            }
            XarEncoding::Bzip2 => Box::new(BzDecoder::new(slice)),
            XarEncoding::Xz => Box::new(XzReader::new(slice, true)),
            XarEncoding::Lzma => {
                if slice.starts_with(b"\xFD7zXZ\x00") {
                    Box::new(XzReader::new(slice, true))
                } else {
                    let dec = LzmaReader::new_mem_limit(slice, XAR_LZMA_MEM_LIMIT, None).map_err(
                        |e| ZiprError::Codec {
                            codec: "XAR(LZMA)".into(),
                            message: e.to_string(),
                        },
                    )?;
                    Box::new(dec)
                }
            }
        };

        let packed_size = spec.length.max(1);
        let mut buf = vec![0u8; STREAM_BUF_BYTES];
        let mut written = 0u64;
        loop {
            if cancel_flag.load(Ordering::Relaxed) {
                return Err(ZiprError::Cancelled);
            }
            let n = reader.read(&mut buf).map_err(|e| ZiprError::Codec {
                codec: "XAR".into(),
                message: e.to_string(),
            })?;
            if n == 0 {
                break;
            }
            written = written.saturating_add(n as u64);
            if written > spec.size {
                return Err(ZiprError::CorruptHeader(format!(
                    "XAR entry '{entry_name}' decoded size ({written}) exceeds declared <size> ({})",
                    spec.size
                )));
            }
            bomb_guard.record_bytes(n as u64)?;
            bomb_guard.check_ratio(entry_name, written, packed_size)?;
            if let Some(h) = hasher.as_mut() {
                h.update(&buf[..n]);
            }
            writer.write_all(&buf[..n])?;
        }

        if written != spec.size {
            return Err(ZiprError::CorruptHeader(format!(
                "XAR entry '{entry_name}' decoded size ({written}) does not match declared <size> ({})",
                spec.size
            )));
        }

        if let Some(h) = hasher
            && let Some((_, expected_hex)) = spec.extracted_cksum.as_ref()
        {
            let actual_hex = h.finalize_hex();
            if actual_hex != *expected_hex {
                return Err(ZiprError::ChecksumMismatch {
                    entry: entry_name.to_string(),
                    expected: expected_hex.clone(),
                    actual: actual_hex,
                });
            }
        }
        Ok(written)
    }
}

impl ArchiveContainer for XarContainer {
    fn format(&self) -> FormatId {
        FormatId::Xar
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
        let spec = self
            .specs
            .get(idx)
            .and_then(|o| o.as_ref())
            .ok_or_else(|| ZiprError::EntryNotFound(entry_id.to_string()))?;
        let cap_u64 = max_bytes.map_or(spec.size, |m| spec.size.min(m as u64));
        if cap_u64 > MAX_DISK_IN_MEMORY_BYTES as u64 {
            return Err(ZiprError::Codec {
                codec: "XAR".into(),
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
        // Always verify checksums and declared size consistently across full and preview reads.
        let verify = true;
        let mut sink = LimitedVec {
            buf: Vec::with_capacity((cap_u64 as usize).min(64 * 1024)),
            cap: cap_u64 as usize,
        };
        let guard = BombGuard::new(zipr_core::BombLimits::default());
        let cancel = std::sync::atomic::AtomicBool::new(false);
        self.stream_spec(spec, &entry.path, &mut sink, verify, &guard, &cancel)?;
        Ok(sink.buf)
    }

    fn verify_all(&self, _password: Option<&str>) -> Result<(u64, u64)> {
        let guard = BombGuard::new(zipr_core::BombLimits::default());
        let cancel = std::sync::atomic::AtomicBool::new(false);
        let mut files = 0u64;
        let mut total_bytes = 0u64;
        for (idx, entry) in self.entries.iter().enumerate() {
            if entry.is_dir || entry.is_symlink {
                continue;
            }
            if let Some(spec) = self.specs.get(idx).and_then(|o| o.as_ref()) {
                guard.record_file()?;
                let n = self.stream_spec(spec, &entry.path, &mut io::sink(), true, &guard, &cancel)?;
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
        let spec = self
            .specs
            .get(idx)
            .and_then(|o| o.as_ref())
            .ok_or_else(|| ZiprError::EntryNotFound(entry_id.to_string()))?;
        let guard = BombGuard::new(*limits);
        guard.record_file()?;
        self.stream_spec(spec, &entry.path, out, true, &guard, cancel)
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
            let idx = usize::try_from(entry.id)
                .map_err(|_| ZiprError::EntryNotFound(entry.id.to_string()))?;
            let spec = self
                .specs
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
                self.stream_spec(
                    spec,
                    &entry.path,
                    &mut writer,
                    options.verify_checksums,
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
    use bzip2::Compression as BzLevel;
    use bzip2::write::BzEncoder;
    use flate2::Compression;
    use flate2::write::ZlibEncoder;
    use lzma_rust2::{XzOptions, XzWriter};
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use zipr_codecs::{hex_lower, sha256_hash};
    use zipr_core::{BombLimits, ConflictPolicy};

    fn build_xar(toc_xml: &str, heap: &[u8]) -> Vec<u8> {
        let mut z = ZlibEncoder::new(Vec::new(), Compression::default());
        z.write_all(toc_xml.as_bytes()).unwrap();
        let toc_comp = z.finish().unwrap();

        let mut out = Vec::with_capacity(28 + toc_comp.len() + heap.len());
        out.extend_from_slice(b"xar!");
        out.extend_from_slice(&28u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&(toc_comp.len() as u64).to_be_bytes());
        out.extend_from_slice(&(toc_xml.len() as u64).to_be_bytes());
        out.extend_from_slice(&1u32.to_be_bytes()); // SHA-1 TOC cksum alg
        out.extend_from_slice(&toc_comp);
        out.extend_from_slice(heap);
        out
    }

    #[test]
    fn xar_extracts_nested_raw_zlib_bzip2_xz_and_verifies_sha256() {
        let raw_payload = b"hello raw xar payload & <cdata>!".to_vec();
        let zlib_payload = b"compressed with zlib inside xar! ".repeat(50);
        let bz2_payload = b"compressed with bzip2 inside xar! ".repeat(50);
        let xz_payload = b"compressed with xz inside xar! ".repeat(50);

        let mut z = ZlibEncoder::new(Vec::new(), Compression::default());
        z.write_all(&zlib_payload).unwrap();
        let zlib_enc = z.finish().unwrap();

        let mut bz = BzEncoder::new(Vec::new(), BzLevel::default());
        bz.write_all(&bz2_payload).unwrap();
        let bz2_enc = bz.finish().unwrap();

        let mut xz = XzWriter::new(Vec::new(), XzOptions::with_preset(1)).unwrap();
        xz.write_all(&xz_payload).unwrap();
        let xz_enc = xz.finish().unwrap();

        let mut heap = Vec::new();
        let off_raw = heap.len();
        heap.extend_from_slice(&raw_payload);
        let off_zlib = heap.len();
        heap.extend_from_slice(&zlib_enc);
        let off_bz2 = heap.len();
        heap.extend_from_slice(&bz2_enc);
        let off_xz = heap.len();
        heap.extend_from_slice(&xz_enc);

        let toc = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<xar><toc>
  <file id="1">
    <name>pkg &amp; dir</name>
    <type>directory</type>
    <mode>0755</mode>
    <mtime>2026-01-02T03:04:05Z</mtime>
    <file id="2">
      <name>raw.txt</name>
      <type>file</type>
      <mode>0644</mode>
      <data>
        <offset>{off_raw}</offset>
        <length>{}</length>
        <size>{}</size>
        <encoding style="application/octet-stream"/>
        <extracted-checksum style="sha256">{}</extracted-checksum>
      </data>
    </file>
    <file id="3">
      <name>zlib.txt</name>
      <type>file</type>
      <data>
        <offset>{off_zlib}</offset>
        <length>{}</length>
        <size>{}</size>
        <encoding style="application/x-gzip"/>
        <extracted-checksum style="sha256">{}</extracted-checksum>
      </data>
    </file>
    <file id="4">
      <name>bz2.txt</name>
      <type>file</type>
      <data>
        <offset>{off_bz2}</offset>
        <length>{}</length>
        <size>{}</size>
        <encoding style="application/x-bzip2"/>
        <extracted-checksum style="sha256">{}</extracted-checksum>
      </data>
    </file>
    <file id="5">
      <name>xz.txt</name>
      <type>file</type>
      <data>
        <offset>{off_xz}</offset>
        <length>{}</length>
        <size>{}</size>
        <encoding style="application/x-xz"/>
        <extracted-checksum style="sha256">{}</extracted-checksum>
      </data>
    </file>
    <file id="6">
      <name>link</name>
      <type>symlink</type>
      <link>/etc/passwd</link>
    </file>
  </file>
</toc></xar>"#,
            raw_payload.len(),
            raw_payload.len(),
            hex_lower(&sha256_hash(&raw_payload)),
            zlib_enc.len(),
            zlib_payload.len(),
            hex_lower(&sha256_hash(&zlib_payload)),
            bz2_enc.len(),
            bz2_payload.len(),
            hex_lower(&sha256_hash(&bz2_payload)),
            xz_enc.len(),
            xz_payload.len(),
            hex_lower(&sha256_hash(&xz_payload)),
        );

        let archive = build_xar(&toc, &heap);
        let c = XarContainer::open(ArchiveSource::from_bytes("test.xar", archive)).unwrap();
        let (vfiles, vbytes) = c.verify_all(None).unwrap();
        assert_eq!(vfiles, 4);
        assert_eq!(
            vbytes,
            (raw_payload.len() + zlib_payload.len() + bz2_payload.len() + xz_payload.len()) as u64
        );

        let tmp = tempfile::tempdir().unwrap();
        let mut opts = ExtractOptions::new(tmp.path().join("out"));
        opts.conflict = ConflictPolicy::Overwrite;
        let sum = c.extract_to(&opts, None).unwrap();
        assert_eq!(sum.files_extracted, 4);
        assert_eq!(
            fs::read(opts.dest_dir.join("pkg & dir/raw.txt")).unwrap(),
            raw_payload
        );
        assert_eq!(
            fs::read(opts.dest_dir.join("pkg & dir/zlib.txt")).unwrap(),
            zlib_payload
        );
        assert_eq!(
            fs::read(opts.dest_dir.join("pkg & dir/bz2.txt")).unwrap(),
            bz2_payload
        );
        assert_eq!(
            fs::read(opts.dest_dir.join("pkg & dir/xz.txt")).unwrap(),
            xz_payload
        );
        assert!(!opts.dest_dir.join("pkg & dir/link").exists());

        // Cancel flag check
        let mut c_opts = ExtractOptions::new(tmp.path().join("cancel"));
        c_opts.cancel_flag = Arc::new(AtomicBool::new(true));
        assert!(matches!(c.extract_to(&c_opts, None), Err(ZiprError::Cancelled)));

        // BombGuard check cleans up created file
        let mut b_opts = ExtractOptions::new(tmp.path().join("bomb"));
        b_opts.bomb_limits = BombLimits {
            max_total_bytes: Some(16),
            ..Default::default()
        };
        assert!(c.extract_to(&b_opts, None).is_err());
        assert!(!b_opts.dest_dir.join("pkg & dir/raw.txt").exists());
    }

    #[test]
    fn xar_rejects_bad_checksum_and_path_traversal() {
        let payload = b"secret";
        let bad_toc = format!(
            r#"<xar><toc><file><name>a.txt</name><type>file</type><data>
<offset>0</offset><length>{}</length><size>{}</size>
<encoding style="application/octet-stream"/>
<extracted-checksum style="sha256">0000000000000000000000000000000000000000000000000000000000000000</extracted-checksum>
</data></file></toc></xar>"#,
            payload.len(),
            payload.len()
        );
        let c = XarContainer::open(ArchiveSource::from_bytes("bad.xar", build_xar(&bad_toc, payload)))
            .unwrap();
        assert!(matches!(
            c.verify_all(None),
            Err(ZiprError::ChecksumMismatch { .. })
        ));
        let tmp = tempfile::tempdir().unwrap();
        let opts = ExtractOptions::new(tmp.path().join("bad_out"));
        assert!(matches!(
            c.extract_to(&opts, None),
            Err(ZiprError::ChecksumMismatch { .. })
        ));
        assert!(matches!(
            c.read_entry_bytes(0, None, Some(2)),
            Err(ZiprError::ChecksumMismatch { .. })
        ));
        assert!(!opts.dest_dir.join("a.txt").exists());

        let evil_toc = r#"<xar><toc><file><name>../escape</name><type>file</type><data><offset>0</offset><length>0</length><size>0</size></data></file></toc></xar>"#;
        let err = XarContainer::open(ArchiveSource::from_bytes("evil.xar", build_xar(evil_toc, b"")))
            .err()
            .expect("path traversal must fail");
        assert!(matches!(err, ZiprError::PathTraversal(_)));

        // CDATA preserves literal '&amp;' without double-decoding
        let cdata_toc = r#"<xar><toc><file><name><![CDATA[a&amp;b.txt]]></name><type>file</type><data><offset>0</offset><length>2</length><size>2</size></data></file></toc></xar>"#;
        let cc = XarContainer::open(ArchiveSource::from_bytes("c.xar", build_xar(cdata_toc, b"ok")))
            .unwrap();
        assert_eq!(cc.entries()[0].name, "a&amp;b.txt");
    }

    #[test]
    fn xar_enforces_size_zero_exact_length_and_rejects_unknown_checksum_style() {
        // Non-empty raw payload claiming <size>0</size> must fail across all APIs.
        let raw_payload = b"hello";
        let size0_toc = format!(
            r#"<xar><toc><file><name>s0.bin</name><type>file</type><data>
<offset>0</offset><length>{}</length><size>0</size>
<encoding style="application/octet-stream"/>
</data></file></toc></xar>"#,
            raw_payload.len()
        );
        let c0 = XarContainer::open(ArchiveSource::from_bytes(
            "s0.xar",
            build_xar(&size0_toc, raw_payload),
        ))
        .unwrap();
        assert!(matches!(
            c0.read_entry_bytes(0, None, None),
            Err(ZiprError::CorruptHeader(_))
        ));
        assert!(matches!(
            c0.read_entry_bytes(0, None, Some(2)),
            Err(ZiprError::CorruptHeader(_))
        ));
        assert!(matches!(
            c0.write_entry_to(0, None, &BombLimits::default(), None, &mut Vec::new()),
            Err(ZiprError::CorruptHeader(_))
        ));
        assert!(matches!(c0.verify_all(None), Err(ZiprError::CorruptHeader(_))));
        let tmp = tempfile::tempdir().unwrap();
        let out_dir = tmp.path().join("s0_out");
        assert!(matches!(
            c0.extract_to(&ExtractOptions::new(&out_dir), None),
            Err(ZiprError::CorruptHeader(_))
        ));
        assert!(!out_dir.join("s0.bin").exists());

        // Compressed payload expanding to non-empty bytes while claiming <size>0</size> must fail.
        let mut z = ZlibEncoder::new(Vec::new(), Compression::default());
        z.write_all(raw_payload).unwrap();
        let z_enc = z.finish().unwrap();
        let z0_toc = format!(
            r#"<xar><toc><file><name>z0.bin</name><type>file</type><data>
<offset>0</offset><length>{}</length><size>0</size>
<encoding style="application/zlib"/>
</data></file></toc></xar>"#,
            z_enc.len()
        );
        let cz0 = XarContainer::open(ArchiveSource::from_bytes("z0.xar", build_xar(&z0_toc, &z_enc)))
            .unwrap();
        assert!(matches!(cz0.verify_all(None), Err(ZiprError::CorruptHeader(_))));
        assert!(matches!(
            cz0.read_entry_bytes(0, None, None),
            Err(ZiprError::CorruptHeader(_))
        ));

        // Legitimate empty file (<length>0</length><size>0</size>) continues to succeed.
        let empty_toc = r#"<xar><toc><file><name>empty.bin</name><type>file</type><data>
<offset>0</offset><length>0</length><size>0</size>
<encoding style="application/octet-stream"/>
</data></file></toc></xar>"#;
        let ce = XarContainer::open(ArchiveSource::from_bytes(
            "empty.xar",
            build_xar(empty_toc, b""),
        ))
        .unwrap();
        assert_eq!(ce.read_entry_bytes(0, None, None).unwrap(), Vec::<u8>::new());
        assert_eq!(ce.verify_all(None).unwrap(), (1, 0));

        // Short payload (written < declared <size>) must fail.
        let short_toc = r#"<xar><toc><file><name>short.bin</name><type>file</type><data>
<offset>0</offset><length>3</length><size>10</size>
<encoding style="application/octet-stream"/>
</data></file></toc></xar>"#;
        let cs = XarContainer::open(ArchiveSource::from_bytes(
            "short.xar",
            build_xar(short_toc, b"abc"),
        ))
        .unwrap();
        assert!(matches!(cs.verify_all(None), Err(ZiprError::CorruptHeader(_))));

        // Unknown checksum style (e.g. md5) and missing style attribute must be rejected.
        let md5_toc = r#"<xar><toc><file><name>m.bin</name><type>file</type><data>
<offset>0</offset><length>2</length><size>2</size>
<encoding style="application/octet-stream"/>
<extracted-checksum style="md5">00000000000000000000000000000000</extracted-checksum>
</data></file></toc></xar>"#;
        assert!(matches!(
            XarContainer::open(ArchiveSource::from_bytes("md5.xar", build_xar(md5_toc, b"ok"))),
            Err(ZiprError::UnsupportedFormat(_))
        ));

        let no_style_toc = r#"<xar><toc><file><name>ns.bin</name><type>file</type><data>
<offset>0</offset><length>2</length><size>2</size>
<encoding style="application/octet-stream"/>
<extracted-checksum>deadbeef</extracted-checksum>
</data></file></toc></xar>"#;
        assert!(matches!(
            XarContainer::open(ArchiveSource::from_bytes(
                "ns.xar",
                build_xar(no_style_toc, b"ok")
            )),
            Err(ZiprError::CorruptHeader(_))
        ));
    }

    #[test]
    fn xar_enforces_name_path_depth_and_cumulative_path_limits() {
        // Component name length limit.
        let long_name = "a".repeat(XAR_MAX_NAME_BYTES + 1);
        let name_toc = format!(
            "<xar><toc><file><name>{long_name}</name><type>file</type><data><offset>0</offset><length>0</length><size>0</size></data></file></toc></xar>"
        );
        assert!(matches!(
            XarContainer::open(ArchiveSource::from_bytes("name.xar", build_xar(&name_toc, b""))),
            Err(ZiprError::CorruptHeader(ref m)) if m.contains("name length")
        ));

        // Full path length limit (each component <= 1024, depth 5 <= 48, total > 4096).
        let mut path_toc = String::from("<xar><toc>");
        for ch in ['a', 'b', 'c', 'd', 'e'] {
            let seg = ch.to_string().repeat(900);
            path_toc.push_str("<file><name>");
            path_toc.push_str(&seg);
            path_toc.push_str("</name><type>directory</type>");
        }
        path_toc.push_str("</file></file></file></file></file></toc></xar>");
        assert!(matches!(
            XarContainer::open(ArchiveSource::from_bytes("path.xar", build_xar(&path_toc, b""))),
            Err(ZiprError::CorruptHeader(ref m)) if m.contains("path length")
        ));

        // Nested <file> depth limit.
        let mut depth_toc = String::from("<xar><toc>");
        for i in 0..=XAR_MAX_FILE_DEPTH {
            depth_toc.push_str("<file><name>d");
            depth_toc.push_str(&i.to_string());
            depth_toc.push_str("</name><type>directory</type>");
        }
        for _ in 0..=XAR_MAX_FILE_DEPTH {
            depth_toc.push_str("</file>");
        }
        depth_toc.push_str("</toc></xar>");
        assert!(matches!(
            XarContainer::open(ArchiveSource::from_bytes(
                "depth.xar",
                build_xar(&depth_toc, b"")
            )),
            Err(ZiprError::CorruptHeader(ref m)) if m.contains("nesting")
        ));

        // Cumulative path byte limit across many leaf entries under a long directory chain.
        let mut cum_toc = String::from("<xar><toc>");
        for ch in ['a', 'b', 'c', 'd'] {
            let seg = ch.to_string().repeat(990);
            cum_toc.push_str("<file><name>");
            cum_toc.push_str(&seg);
            cum_toc.push_str("</name><type>directory</type>");
        }
        for i in 0..4_300usize {
            cum_toc.push_str("<file><name>f");
            cum_toc.push_str(&i.to_string());
            cum_toc.push_str(
                "</name><type>file</type><data><offset>0</offset><length>0</length><size>0</size></data></file>",
            );
        }
        cum_toc.push_str("</file></file></file></file></toc></xar>");
        assert!(matches!(
            XarContainer::open(ArchiveSource::from_bytes("cum.xar", build_xar(&cum_toc, b""))),
            Err(ZiprError::CorruptHeader(ref m)) if m.contains("cumulative path")
        ));

        // Overflowing entry_id returns EntryNotFound cleanly.
        let ok_toc = r#"<xar><toc><file><name>ok.bin</name><type>file</type><data><offset>0</offset><length>0</length><size>0</size></data></file></toc></xar>"#;
        let c = XarContainer::open(ArchiveSource::from_bytes("ok.xar", build_xar(ok_toc, b"")))
            .unwrap();
        assert!(matches!(
            c.read_entry_bytes(u64::MAX, None, None),
            Err(ZiprError::EntryNotFound(_))
        ));
        assert!(matches!(
            c.write_entry_to(u64::MAX, None, &BombLimits::default(), None, &mut Vec::new()),
            Err(ZiprError::EntryNotFound(_))
        ));
    }
}
