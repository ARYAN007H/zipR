use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExecutableSummary {
    pub kind: String,
    pub arch: String,
    pub bits: u8,
    pub endianness: String,
    pub entry_point: Option<u64>,
    pub section_count: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum PreviewKind {
    Code {
        language: String,
        text: String,
        line_count: usize,
        truncated: bool,
    },
    Markdown {
        raw: String,
        truncated: bool,
    },
    Image {
        mime: String,
        bytes: Vec<u8>,
    },
    HexDump {
        total_size: u64,
        slice: Vec<u8>,
        executable: Option<ExecutableSummary>,
    },
    NestedArchiveHint {
        extension: String,
        bytes: Vec<u8>,
    },
    Encrypted,
    Directory {
        path: String,
    },
}

pub fn classify_preview(entry_name: &str, total_size: u64, bytes: &[u8], max_preview: usize) -> PreviewKind {
    let ext = entry_name
        .rsplit('.')
        .next()
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    if is_image_ext(&ext) || looks_like_image(bytes) {
        let mime = match ext.as_str() {
            "png" => "image/png",
            "jpg" | "jpeg" => "image/jpeg",
            "webp" => "image/webp",
            "gif" => "image/gif",
            "svg" => "image/svg+xml",
            "ico" => "image/x-icon",
            "bmp" => "image/bmp",
            "avif" => "image/avif",
            _ => "application/octet-stream",
        };
        return PreviewKind::Image {
            mime: mime.to_string(),
            bytes: bytes.to_vec(),
        };
    }

    if is_archive_ext(&ext) && bytes.len() >= 4 {
        return PreviewKind::NestedArchiveHint {
            extension: ext,
            bytes: bytes.to_vec(),
        };
    }

    let truncated = total_size > bytes.len() as u64 && bytes.len() >= max_preview;

    if (ext == "md" || ext == "mdx" || ext == "markdown") && is_probably_utf8(bytes) {
        return PreviewKind::Markdown {
            raw: String::from_utf8_lossy(bytes).into_owned(),
            truncated,
        };
    }

    if is_probably_utf8(bytes) && !looks_like_binary(bytes) {
        let text = String::from_utf8_lossy(bytes).into_owned();
        let line_count = text.lines().count().max(1);
        return PreviewKind::Code {
            language: detect_language(&ext, entry_name),
            text,
            line_count,
            truncated,
        };
    }

    PreviewKind::HexDump {
        total_size,
        slice: bytes.iter().copied().take(64 * 1024).collect(),
        executable: inspect_executable(bytes),
    }
}

pub fn format_hex_lines(bytes: &[u8], base_offset: u64) -> Vec<String> {
    bytes
        .chunks(16)
        .enumerate()
        .map(|(row, chunk)| {
            let off = base_offset + (row * 16) as u64;
            let mut hex_part = String::with_capacity(49);
            let mut ascii_part = String::with_capacity(16);
            for (i, b) in chunk.iter().enumerate() {
                if i == 8 {
                    hex_part.push(' ');
                }
                hex_part.push_str(&format!("{b:02x} "));
                ascii_part.push(if b.is_ascii_graphic() || *b == b' ' {
                    *b as char
                } else {
                    '.'
                });
            }
            while hex_part.len() < 49 {
                hex_part.push(' ');
            }
            format!("{off:08x}  {hex_part} |{ascii_part}|")
        })
        .collect()
}

pub fn inspect_executable(bytes: &[u8]) -> Option<ExecutableSummary> {
    if bytes.len() >= 52 && &bytes[0..4] == b"\x7fELF" {
        let bits = match bytes[4] {
            1 => 32,
            2 => 64,
            _ => return None,
        };
        let little = bytes[5] == 1;
        let read_u16 = |off: usize| -> u16 {
            let b = [bytes[off], bytes[off + 1]];
            if little { u16::from_le_bytes(b) } else { u16::from_be_bytes(b) }
        };
        let machine = match read_u16(18) {
            0x03 => "x86",
            0x28 => "ARM",
            0x3E => "x86_64",
            0xB7 => "AArch64",
            0xF3 => "RISC-V",
            other => {
                return Some(ExecutableSummary {
                    kind: "ELF".into(),
                    arch: format!("Machine(0x{other:04x})"),
                    bits,
                    endianness: if little { "LE" } else { "BE" }.into(),
                    entry_point: None,
                    section_count: None,
                })
            }
        };
        let (entry, shnum) = if bits == 64 {
            if bytes.len() < 64 {
                (None, None)
            } else {
                let raw_entry = bytes[24..32].try_into().ok()?;
                let e = if little {
                    u64::from_le_bytes(raw_entry)
                } else {
                    u64::from_be_bytes(raw_entry)
                };
                let s = read_u16(60);
                (Some(e), Some(s))
            }
        } else {
            let raw_entry = bytes[24..28].try_into().ok()?;
            let e = if little {
                u32::from_le_bytes(raw_entry) as u64
            } else {
                u32::from_be_bytes(raw_entry) as u64
            };
            let s = read_u16(48);
            (Some(e), Some(s))
        };
        return Some(ExecutableSummary {
            kind: "ELF".into(),
            arch: machine.into(),
            bits,
            endianness: if little { "LE" } else { "BE" }.into(),
            entry_point: entry,
            section_count: shnum,
        });
    }

    if bytes.len() >= 64 && &bytes[0..2] == b"MZ" {
        let pe_off = u32::from_le_bytes(bytes[60..64].try_into().ok()?) as usize;
        if let Some(pe_hdr_end) = pe_off.checked_add(24)
            && pe_hdr_end <= bytes.len()
            && &bytes[pe_off..pe_off + 4] == b"PE\0\0"
        {
            let machine = u16::from_le_bytes([bytes[pe_off + 4], bytes[pe_off + 5]]);
            let sections = u16::from_le_bytes([bytes[pe_off + 6], bytes[pe_off + 7]]);
            let (arch, bits) = match machine {
                0x014c => ("x86", 32),
                0x8664 => ("x86_64", 64),
                0xAA64 => ("ARM64", 64),
                0x01c4 => ("ARMv7", 32),
                _ => ("Unknown", 64),
            };
            let entry = if let Some(entry_end) = pe_off.checked_add(44)
                && entry_end <= bytes.len()
            {
                Some(u32::from_le_bytes(bytes[pe_off + 40..entry_end].try_into().ok()?) as u64)
            } else {
                None
            };
            return Some(ExecutableSummary {
                kind: "PE/COFF".into(),
                arch: arch.into(),
                bits,
                endianness: "LE".into(),
                entry_point: entry,
                section_count: Some(sections),
            });
        }
    }

    if bytes.len() >= 32 {
        let magic_le = u32::from_le_bytes(bytes[0..4].try_into().ok()?);
        let magic_be = u32::from_be_bytes(bytes[0..4].try_into().ok()?);
        let (is_macho, bits, little) = match (magic_le, magic_be) {
            (0xFEED_FACF, _) => (true, 64, true),
            (0xFEED_FACE, _) => (true, 32, true),
            (_, 0xFEED_FACF) => (true, 64, false),
            (_, 0xFEED_FACE) => (true, 32, false),
            _ => (false, 0, true),
        };
        if is_macho {
            let rd32 = |off: usize| -> Option<u32> {
                let raw = bytes[off..off + 4].try_into().ok()?;
                Some(if little {
                    u32::from_le_bytes(raw)
                } else {
                    u32::from_be_bytes(raw)
                })
            };
            let cputype = rd32(4)?;
            let ncmds = rd32(16)? as u16;
            let arch = match cputype {
                0x0100_0007 => "x86_64",
                0x0100_000C => "ARM64",
                7 => "x86",
                _ => "Mach-O",
            };
            return Some(ExecutableSummary {
                kind: "Mach-O".into(),
                arch: arch.into(),
                bits,
                endianness: if little { "LE" } else { "BE" }.into(),
                entry_point: None,
                section_count: Some(ncmds),
            });
        }
    }
    None
}

fn is_probably_utf8(bytes: &[u8]) -> bool {
    std::str::from_utf8(bytes).is_ok()
}

fn looks_like_binary(bytes: &[u8]) -> bool {
    bytes.iter().take(64 * 1024).any(|&b| b == 0)
}

fn is_image_ext(ext: &str) -> bool {
    matches!(
        ext,
        "png" | "jpg" | "jpeg" | "webp" | "gif" | "svg" | "ico" | "bmp" | "avif"
    )
}

fn looks_like_image(bytes: &[u8]) -> bool {
    bytes.starts_with(b"\x89PNG\r\n\x1a\n")
        || bytes.starts_with(b"\xFF\xD8\xFF")
        || bytes.starts_with(b"GIF87a")
        || bytes.starts_with(b"GIF89a")
        || (bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP")
}

fn is_archive_ext(ext: &str) -> bool {
    matches!(
        ext,
        "zipr" | "7z" | "zip" | "tar" | "gz" | "tgz" | "xz" | "txz" | "bz2" | "zst" | "tzst"
            | "rar" | "iso" | "wim" | "cab" | "deb" | "rpm" | "dmg" | "xar" | "cpio" | "vhd"
            | "vhdx" | "qcow2" | "squashfs" | "sqfs"
    )
}

fn detect_language(ext: &str, name: &str) -> String {
    let lower_name = name.to_ascii_lowercase();
    if lower_name == "cargo.toml" || lower_name == "cargo.lock" || ext == "toml" {
        return "TOML".into();
    }
    if lower_name == "dockerfile" {
        return "Dockerfile".into();
    }
    if lower_name == "makefile" {
        return "Makefile".into();
    }
    match ext {
        "rs" => "Rust",
        "ts" | "tsx" => "TypeScript",
        "js" | "jsx" | "mjs" | "cjs" => "JavaScript",
        "py" => "Python",
        "c" | "h" => "C",
        "cpp" | "cc" | "cxx" | "hpp" => "C++",
        "go" => "Go",
        "java" => "Java",
        "json" => "JSON",
        "yaml" | "yml" => "YAML",
        "xml" | "svg" | "plist" => "XML",
        "html" | "htm" => "HTML",
        "css" | "scss" => "CSS",
        "sh" | "bash" | "zsh" => "Shell",
        "sql" => "SQL",
        "ini" | "cfg" | "conf" => "Config",
        _ => "Plain Text",
    }
    .into()
}
