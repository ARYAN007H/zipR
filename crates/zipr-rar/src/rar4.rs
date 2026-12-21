use zipr_codecs::crc32_hash;
use zipr_core::{
    ArchiveContainer, ArchiveSource, CodecId, FormatId, Result, VfsEntry, ZiprError,
};

pub const RAR4_MAGIC: &[u8; 7] = b"Rar!\x1A\x07\x00";

const HEAD_MAIN: u8 = 0x73;
const HEAD_FILE: u8 = 0x74;
const HEAD_ENDARC: u8 = 0x7B;

const LHD_UNICODE: u16 = 0x0200;
const LHD_SOLID: u16 = 0x0010;
const LHD_PASSWORD: u16 = 0x0004;
const LHD_LARGE: u16 = 0x0100;
const LHD_EXTTIME: u16 = 0x1000;
const LHD_SALT: u16 = 0x0400;
const LHD_DIRECTORY_MASK: u16 = 0x00E0;

#[derive(Debug, Clone)]
struct Rar4FileMeta {
    data_offset: usize,
    packed_size: usize,
    unpacked_size: usize,
    method: u8,
    crc32: u32,
    encrypted: bool,
}

pub struct Rar4Container {
    source: ArchiveSource,
    entries: Vec<VfsEntry>,
    metas: Vec<Rar4FileMeta>,
}

impl Rar4Container {
    pub fn open(source: ArchiveSource) -> Result<Self> {
        let bytes = source.as_bytes();
        if bytes.len() < 14 || &bytes[0..7] != RAR4_MAGIC {
            return Err(ZiprError::CorruptHeader("missing RAR4 magic".into()));
        }

        let mut pos = 7usize;
        let mut entries = Vec::new();
        let mut metas = Vec::new();
        let mut solid_group = 0u32;

        while pos + 7 <= bytes.len() {
            let hdr_crc = u16::from_le_bytes([bytes[pos], bytes[pos + 1]]);
            let htype = bytes[pos + 2];
            let hflags = u16::from_le_bytes([bytes[pos + 3], bytes[pos + 4]]);
            let hsize = u16::from_le_bytes([bytes[pos + 5], bytes[pos + 6]]) as usize;
            let hdr_end = pos
                .checked_add(hsize)
                .ok_or_else(|| ZiprError::CorruptHeader("RAR4 header overflow".into()))?;
            if hsize < 7 || hdr_end > bytes.len() {
                return Err(ZiprError::CorruptHeader("RAR4 block truncated".into()));
            }

            let crc_calc = (crc32_hash(&bytes[pos + 2..hdr_end]) & 0xFFFF) as u16;
            if crc_calc != hdr_crc && htype != HEAD_ENDARC {
                return Err(ZiprError::ChecksumMismatch {
                    entry: format!("rar4-block-0x{htype:02x}"),
                    expected: format!("{hdr_crc:04x}"),
                    actual: format!("{crc_calc:04x}"),
                });
            }

            let add_size: usize = if (hflags & 0x8000) != 0 && pos + 11 <= hdr_end {
                u32::from_le_bytes(bytes[pos + 7..pos + 11].try_into().expect("4")) as usize
            } else {
                0
            };

            if htype == HEAD_MAIN {
                pos = hdr_end
                    .checked_add(add_size)
                    .ok_or_else(|| ZiprError::CorruptHeader("RAR4 block offset overflow".into()))?;
                continue;
            }
            if htype == HEAD_ENDARC {
                break;
            }
            if htype == HEAD_FILE && pos + 32 <= hdr_end {
                let pack_lo =
                    u32::from_le_bytes(bytes[pos + 7..pos + 11].try_into().expect("4")) as u64;
                let unp_lo =
                    u32::from_le_bytes(bytes[pos + 11..pos + 15].try_into().expect("4")) as u64;
                let host_os = bytes[pos + 15];
                let file_crc = u32::from_le_bytes(bytes[pos + 16..pos + 20].try_into().expect("4"));
                let _dos_time = u32::from_le_bytes(bytes[pos + 20..pos + 24].try_into().expect("4"));
                let method = bytes[pos + 25];
                let name_size =
                    u16::from_le_bytes([bytes[pos + 26], bytes[pos + 27]]) as usize;
                let attr = u32::from_le_bytes(bytes[pos + 28..pos + 32].try_into().expect("4"));

                let mut cursor = pos + 32;
                let (pack_hi, unp_hi) = if (hflags & LHD_LARGE) != 0 && cursor + 8 <= hdr_end {
                    let ph = u32::from_le_bytes(bytes[cursor..cursor + 4].try_into().expect("4"))
                        as u64;
                    let uh =
                        u32::from_le_bytes(bytes[cursor + 4..cursor + 8].try_into().expect("4"))
                            as u64;
                    cursor += 8;
                    (ph << 32, uh << 32)
                } else {
                    (0, 0)
                };

                let pack_size = usize::try_from(pack_lo | pack_hi)
                    .map_err(|_| ZiprError::CorruptHeader("RAR4 packed size overflow".into()))?;
                let unp_size = usize::try_from(unp_lo | unp_hi)
                    .map_err(|_| ZiprError::CorruptHeader("RAR4 unpacked size overflow".into()))?;

                let name_end = cursor.saturating_add(name_size).min(hdr_end);
                let name_raw = &bytes[cursor..name_end];
                let decoded_name = if (hflags & LHD_UNICODE) != 0 {
                    decode_rar3_unicode_name(name_raw)
                } else {
                    String::from_utf8_lossy(name_raw).into_owned()
                };

                let is_dir = (hflags & LHD_DIRECTORY_MASK) == LHD_DIRECTORY_MASK;
                let is_solid = (hflags & LHD_SOLID) != 0;
                if !is_solid && !is_dir {
                    solid_group += 1;
                }

                let _has_salt = (hflags & LHD_SALT) != 0;
                let _has_exttime = (hflags & LHD_EXTTIME) != 0;
                let encrypted = (hflags & LHD_PASSWORD) != 0;

                let data_offset = hdr_end;
                let id = entries.len() as u64;
                let mut entry = VfsEntry::from_raw_path(id, &decoded_name, is_dir);
                entry.size = if is_dir { 0 } else { unp_size as u64 };
                entry.packed_size = pack_size as u64;
                entry.codec = match method {
                    0x30 => CodecId::Store,
                    0x31..=0x35 => CodecId::Rar4Lz,
                    _ => CodecId::Unknown,
                };
                // RAR4 host_os: 3 = Unix (POSIX mode); 0=MS-DOS, 1=OS/2, 2=Windows store DOS attrs.
                entry.permissions = if host_os == 3 { Some(attr) } else { None };
                entry.crc32 = Some(file_crc);
                entry.encrypted = encrypted;
                entry.solid_group = if is_solid { Some(solid_group) } else { None };
                entry.data_offset = data_offset as u64;
                entry.data_len = pack_size as u64;

                entries.push(entry);
                metas.push(Rar4FileMeta {
                    data_offset,
                    packed_size: pack_size,
                    unpacked_size: unp_size,
                    method,
                    crc32: file_crc,
                    encrypted,
                });

                pos = data_offset
                    .checked_add(pack_size)
                    .ok_or_else(|| ZiprError::CorruptHeader("RAR4 entry offset overflow".into()))?;
                continue;
            }

            pos = hdr_end
                .checked_add(add_size)
                .ok_or_else(|| ZiprError::CorruptHeader("RAR4 block offset overflow".into()))?;
        }

        Ok(Self {
            source,
            entries,
            metas,
        })
    }
}

impl ArchiveContainer for Rar4Container {
    fn format(&self) -> FormatId {
        FormatId::Rar4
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
        let meta = self
            .metas
            .get(entry_id as usize)
            .ok_or_else(|| ZiprError::EntryNotFound(entry_id.to_string()))?;
        let entry = &self.entries[entry_id as usize];
        if entry.is_dir {
            return Ok(Vec::new());
        }
        if meta.encrypted {
            return Err(ZiprError::PasswordRequired);
        }
        let bytes = self.source.as_bytes();
        let end = meta
            .data_offset
            .checked_add(meta.packed_size)
            .ok_or_else(|| ZiprError::CorruptHeader("RAR4 entry offset overflow".into()))?;
        if end > bytes.len() {
            return Err(ZiprError::CorruptHeader("RAR4 entry truncated".into()));
        }
        let slice = &bytes[meta.data_offset..end];

        if meta.method == 0x30 {
            let take = max_bytes
                .unwrap_or(meta.unpacked_size)
                .min(meta.unpacked_size)
                .min(slice.len());
            let out = slice[..take].to_vec();
            if max_bytes.is_none() && crc32_hash(&out) != meta.crc32 {
                return Err(ZiprError::ChecksumMismatch {
                    entry: entry.path.clone(),
                    expected: format!("{:08x}", meta.crc32),
                    actual: format!("{:08x}", crc32_hash(&out)),
                });
            }
            return Ok(out);
        }

        let level = meta.method.checked_sub(0x30).unwrap_or(meta.method);
        Err(ZiprError::Codec {
            codec: format!("RAR4-m{level}"),
            message: format!(
                "RAR4/RAR3 compressed method m{level} (0x{:02x}) is not supported yet; zipR supports RAR4 Store (m0) and RAR5 decompression",
                meta.method
            ),
        })
    }
}

/// Decode RAR3/RAR4 hybrid ASCII + packed UTF-16 filename encoding.
fn decode_rar3_unicode_name(raw: &[u8]) -> String {
    let Some(nul) = raw.iter().position(|&b| b == 0) else {
        return String::from_utf8_lossy(raw).into_owned();
    };
    let ascii = &raw[..nul];
    let enc = &raw[nul + 1..];
    if enc.is_empty() {
        return String::from_utf8_lossy(ascii).into_owned();
    }

    let mut enc_pos = 0usize;
    let high_byte = (enc[enc_pos] as u16) << 8;
    enc_pos += 1;
    let mut flags = 0u8;
    let mut flag_bits = 0u8;
    let mut ascii_pos = 0usize;
    let mut utf16 = Vec::with_capacity(ascii.len() + 8);

    while enc_pos < enc.len() {
        if flag_bits == 0 {
            flags = enc[enc_pos];
            enc_pos += 1;
            flag_bits = 8;
        }
        let op = flags >> 6;
        flags <<= 2;
        flag_bits -= 2;

        match op {
            0 => {
                if enc_pos < enc.len() {
                    utf16.push(enc[enc_pos] as u16);
                    enc_pos += 1;
                    ascii_pos += 1;
                }
            }
            1 => {
                if enc_pos < enc.len() {
                    utf16.push(high_byte | (enc[enc_pos] as u16));
                    enc_pos += 1;
                    ascii_pos += 1;
                }
            }
            2 => {
                if enc_pos + 1 < enc.len() {
                    let ch = (enc[enc_pos] as u16) | ((enc[enc_pos + 1] as u16) << 8);
                    utf16.push(ch);
                    enc_pos += 2;
                    ascii_pos += 1;
                }
            }
            _ => {
                if enc_pos >= enc.len() {
                    break;
                }
                let mut len = enc[enc_pos];
                enc_pos += 1;
                if (len & 0x80) != 0 {
                    let corr = *enc.get(enc_pos).unwrap_or(&0);
                    enc_pos += 1;
                    let cnt = ((len & 0x7F) + 2) as usize;
                    for _ in 0..cnt {
                        if ascii_pos < ascii.len() {
                            utf16.push((((ascii[ascii_pos] as u16) + (corr as u16)) & 0xFF) | high_byte);
                            ascii_pos += 1;
                        }
                    }
                } else {
                    len += 2;
                    for _ in 0..len {
                        if ascii_pos < ascii.len() {
                            utf16.push(ascii[ascii_pos] as u16);
                            ascii_pos += 1;
                        }
                    }
                }
            }
        }
    }

    String::from_utf16_lossy(&utf16)
}
