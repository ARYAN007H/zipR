use std::path::Path;

use zipr_core::{FormatId, FormatSupport, Result, ZiprError};
use zipr_format::{
    ZIPR_FOOTER_MAGIC, ZIPR_FOOTER_MAGIC_V2, ZIPR_HEADER_MAGIC, ZIPR_HEADER_MAGIC_V2,
};
use zipr_rar::{RAR4_MAGIC, RAR5_MAGIC};

/// Recognizes both legacy `.zipr` v1 and authenticated `.zipr` v2 containers by header and footer magic.
fn is_zipr_container(bytes: &[u8]) -> bool {
    if bytes.len() < 64 {
        return false;
    }
    let head = &bytes[0..6];
    let tail = &bytes[bytes.len() - 64..bytes.len() - 58];
    (head == ZIPR_HEADER_MAGIC && tail == ZIPR_FOOTER_MAGIC)
        || (head == ZIPR_HEADER_MAGIC_V2 && tail == ZIPR_FOOTER_MAGIC_V2)
}

/// Multi-layer magic + structural offset + extension format detector covering all 59 zipR formats.
pub fn detect_format(bytes: &[u8], filename: Option<&str>) -> Result<FormatId> {
    if is_zipr_container(bytes) {
        return Ok(FormatId::Zipr);
    }

    if bytes.starts_with(RAR5_MAGIC) {
        return Ok(FormatId::Rar5);
    }
    if bytes.starts_with(RAR4_MAGIC) {
        return Ok(FormatId::Rar4);
    }
    if bytes.starts_with(b"7z\xBC\xAF\x27\x1C") {
        return Ok(FormatId::SevenZ);
    }
    if bytes.starts_with(b"\xFD7zXZ\x00") {
        return Ok(FormatId::Xz);
    }
    if bytes.starts_with(b"\x28\xB5\x2F\xFD") {
        return Ok(FormatId::Zstd);
    }
    if bytes.starts_with(b"\x04\x22\x4D\x18") {
        return Ok(FormatId::Lz4);
    }
    if bytes.starts_with(b"\x1F\x8B") {
        return Ok(FormatId::Gzip);
    }
    if bytes.starts_with(b"BZh") && bytes.len() >= 4 && matches!(bytes[3], b'1'..=b'9') {
        return Ok(FormatId::Bzip2);
    }
    if bytes.starts_with(b"\x1F\x9D") {
        return Ok(FormatId::CompressZ);
    }
    if bytes.starts_with(b"PK\x03\x04")
        || bytes.starts_with(b"PK\x05\x06")
        || bytes.starts_with(b"PK\x01\x02")
    {
        return Ok(FormatId::Zip);
    }
    if bytes.starts_with(b"MSWIM\0\0\0") || bytes.starts_with(b"WLPWM\0\0\0") {
        return Ok(FormatId::Wim);
    }
    if bytes.starts_with(b"MSCF\0\0\0\0") {
        return Ok(FormatId::Cab);
    }
    if bytes.starts_with(b"ITSF\x03\0\0\0") || bytes.starts_with(b"ITSF\x02\0\0\0") {
        return Ok(FormatId::Chm);
    }
    if bytes.starts_with(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1") {
        return Ok(FormatId::MsiCom);
    }
    if bytes.starts_with(b"!<arch>\n") {
        if let Some(name) = filename
            && name.to_ascii_lowercase().ends_with(".deb")
        {
            return Ok(FormatId::Deb);
        }
        if bytes.len() > 68 && &bytes[8..21] == b"debian-binary" {
            return Ok(FormatId::Deb);
        }
        return Ok(FormatId::Ar);
    }
    if bytes.starts_with(b"\xED\xAB\xEE\xDB") {
        return Ok(FormatId::Rpm);
    }
    if bytes.starts_with(b"070701") || bytes.starts_with(b"070702") || bytes.starts_with(b"070707") {
        return Ok(FormatId::Cpio);
    }
    if bytes.len() >= 34 && bytes.starts_with(b"\x60\xEA") {
        let main_hdr_size = u16::from_le_bytes([bytes[2], bytes[3]]) as usize;
        if main_hdr_size >= 30 && 4usize.checked_add(main_hdr_size).and_then(|v| v.checked_add(4)).is_some_and(|e| e <= bytes.len()) {
            return Ok(FormatId::Arj);
        }
    }
    if bytes.starts_with(b"xar!") {
        return Ok(FormatId::Xar);
    }
    if bytes.starts_with(b"SZDD\x88\xF0\x27\x33") {
        return Ok(FormatId::Mslz);
    }
    if bytes.starts_with(b"\x3A\xFF\x26\xED") {
        return Ok(FormatId::Sparse);
    }
    if bytes.starts_with(b"hsqs") || bytes.starts_with(b"sqsh") {
        return Ok(FormatId::SquashFs);
    }
    if bytes.len() >= 4 && u32::from_le_bytes(bytes[0..4].try_into().expect("4")) == 0x28CD_3D45 {
        return Ok(FormatId::CramFs);
    }
    if bytes.starts_with(b"vhdxfile") {
        return Ok(FormatId::Vhdx);
    }
    if bytes.starts_with(b"QFI\xFB") {
        return Ok(FormatId::Qcow2);
    }
    if bytes.starts_with(b"KDMV") {
        return Ok(FormatId::Vmdk);
    }
    if bytes.len() >= 68 && &bytes[64..68] == b"\x7F\x10\xDA\xBE" {
        return Ok(FormatId::Vdi);
    }
    if bytes.starts_with(b"AVB0") {
        return Ok(FormatId::Avb);
    }
    if bytes.starts_with(b"\x7FELF") {
        return Ok(FormatId::Elf);
    }
    if (bytes.starts_with(b"FWS") || bytes.starts_with(b"CWS") || bytes.starts_with(b"ZWS"))
        && bytes.len() >= 8
        && (1..=50).contains(&bytes[3])
    {
        return Ok(FormatId::Swf);
    }
    if bytes.starts_with(b"FLV\x01") {
        return Ok(FormatId::Flv);
    }
    if bytes.len() >= 8 {
        let m = u32::from_be_bytes(bytes[0..4].try_into().expect("4"));
        if m == 0xCAFE_BABE {
            // Distinguish Mach-O Universal Binary (nfat_arch in 1..=20 and table fits)
            // from Java bytecode `.class` files (major version >= 45).
            let second = u32::from_be_bytes(bytes[4..8].try_into().expect("4")) as usize;
            if (1..=20).contains(&second)
                && 8usize
                    .checked_add(second.saturating_mul(20))
                    .is_some_and(|end| end <= bytes.len())
            {
                return Ok(FormatId::Mub);
            }
        }
        let ml = u32::from_le_bytes(bytes[0..4].try_into().expect("4"));
        if ml == 0xFEED_FACE || ml == 0xFEED_FACF || m == 0xFEED_FACE || m == 0xFEED_FACF {
            return Ok(FormatId::MachO);
        }
    }
    if bytes.len() >= 22
        && &bytes[2..5] == b"-lh"
        && (bytes[5].is_ascii_digit() || matches!(bytes[5], b'd' | b's'))
        && bytes[6] == b'-'
    {
        return Ok(FormatId::Lzh);
    }
    // Check TAR ustar signature at offset 257, or V7 TAR via header checksum + typeflag
    if bytes.len() >= 512 && &bytes[257..262] == b"ustar" {
        return Ok(FormatId::Tar);
    }
    if bytes.len() >= 1024
        && matches!(bytes[156], b'0' | 0 | b'1' | b'2' | b'5')
        && let Some(expected_chk) = crate::core_archives::parse_tar_octal(&bytes[148..156])
    {
        let mut sum: u32 = 8 * (b' ' as u32);
        for &b in &bytes[0..148] {
            sum += b as u32;
        }
        for &b in &bytes[156..512] {
            sum += b as u32;
        }
        if sum as u64 == expected_chk {
            return Ok(FormatId::Tar);
        }
    }
    // Check DMG koly trailer at EOF - 512
    if bytes.len() >= 512 && &bytes[bytes.len() - 512..bytes.len() - 508] == b"koly" {
        return Ok(FormatId::Dmg);
    }
    // Check VHD conectix footer at EOF - 512
    if bytes.len() >= 512 && &bytes[bytes.len() - 512..bytes.len() - 504] == b"conectix" {
        return Ok(FormatId::Vhd);
    }
    // Check ISO-9660 PVD at offset 0x8000 (sector 16)
    if bytes.len() >= 0x8006 && &bytes[0x8001..0x8006] == b"CD001" {
        return Ok(FormatId::Iso);
    }
    // Check UDF NSR02 / NSR03 at sector 16+
    if bytes.len() >= 0x8806 && (&bytes[0x8801..0x8806] == b"NSR02" || &bytes[0x8801..0x8806] == b"NSR03") {
        return Ok(FormatId::Udf);
    }
    // Check NTFS OEM ID at offset 3
    if bytes.len() >= 512 && &bytes[3..11] == b"NTFS    " {
        return Ok(FormatId::Ntfs);
    }
    // Check EXT2/3/4 superblock magic 0xEF53 at offset 0x438 (1080)
    if bytes.len() >= 1082 && bytes[1080] == 0x53 && bytes[1081] == 0xEF {
        return Ok(FormatId::Ext);
    }
    // Check HFS+ signature at offset 1024 ("H+" or "HX")
    if bytes.len() >= 1026 && (&bytes[1024..1026] == b"H+" || &bytes[1024..1026] == b"HX") {
        return Ok(FormatId::Hfs);
    }
    // Check APFS NXSB at offset 32
    if bytes.len() >= 40 && &bytes[32..36] == b"NXSB" {
        return Ok(FormatId::Apfs);
    }
    // Check GPT "EFI PART" at offset 512
    if bytes.len() >= 1024 && &bytes[512..520] == b"EFI PART" {
        return Ok(FormatId::Gpt);
    }
    // Check Apple Partition Map "PM" at offset 512
    if bytes.len() >= 1024 && &bytes[512..514] == b"PM" {
        return Ok(FormatId::Apm);
    }
    // Check UEFI Firmware Volume "_FVH" at offset 40
    if bytes.len() >= 48 && &bytes[40..44] == b"_FVH" {
        return Ok(FormatId::Uefi);
    }
    // Check Linux LVM2 "LABELONE" in first 4 sectors (0..2048)
    for sec in 0..4usize {
        let off = sec * 512;
        if bytes.len() >= off + 8 && &bytes[off..off + 8] == b"LABELONE" {
            return Ok(FormatId::Lvm);
        }
    }
    // Check Android Dynamic Partitions (LP): header at 4096 or geometry at 4096/0
    if bytes.len() >= 4100
        && u32::from_le_bytes(bytes[4096..4100].try_into().expect("4")) == 0x414C_5030
    {
        return Ok(FormatId::Lp);
    }
    if bytes.len() >= 4100
        && u32::from_le_bytes(bytes[4096..4100].try_into().expect("4")) == 0x616C_4467
        && (bytes
            .get(12288..12292)
            .is_some_and(|s| u32::from_le_bytes(s.try_into().expect("4")) == 0x414C_5030)
            || bytes
                .get(8192..8196)
                .is_some_and(|s| u32::from_le_bytes(s.try_into().expect("4")) == 0x414C_5030))
    {
        return Ok(FormatId::Lp);
    }
    // Check FAT boot sector ("FAT12   " / "FAT16   " / "FAT32   ")
    if bytes.len() >= 512
        && bytes[510] == 0x55
        && bytes[511] == 0xAA
        && (bytes.get(54..59) == Some(b"FAT12")
            || bytes.get(54..59) == Some(b"FAT16")
            || bytes.get(82..87) == Some(b"FAT32"))
    {
        return Ok(FormatId::Fat);
    }
    // Check PE/NSIS executable
    if bytes.starts_with(b"MZ") {
        if find_nsis_offset(bytes).is_some() {
            return Ok(FormatId::Nsis);
        }
        return Ok(FormatId::Pe);
    }
    // Check MBR signature 0x55AA with valid partition bootable flags and at least one non-zero type
    if bytes.len() >= 512 && bytes[510] == 0x55 && bytes[511] == 0xAA {
        let mut valid_flags = true;
        let mut has_part = false;
        for i in 0..4 {
            let off = 446 + i * 16;
            let status = bytes[off];
            let ptype = bytes[off + 4];
            if status != 0x00 && status != 0x80 {
                valid_flags = false;
                break;
            }
            if ptype != 0 {
                has_part = true;
            }
        }
        if valid_flags && has_part {
            return Ok(FormatId::Mbr);
        }
    }
    // Check Intel HEX ASCII (:LLAAAATT...CC)
    if bytes.starts_with(b":")
        && let Some(line_end) = bytes
            .iter()
            .take(520)
            .position(|&b| b == b'\n' || b == b'\r')
            .or_else(|| (bytes.len() >= 11 && bytes.len() <= 520).then_some(bytes.len()))
        && line_end >= 11
        && bytes[1..line_end].iter().all(|b| b.is_ascii_hexdigit())
        && let Ok(count_str) = std::str::from_utf8(&bytes[1..3])
        && let Ok(count) = usize::from_str_radix(count_str, 16)
        && line_end == 11 + count * 2
    {
        return Ok(FormatId::Ihex);
    }
    // Check PEM / Base64
    if bytes.starts_with(b"-----BEGIN ") {
        return Ok(FormatId::Base64);
    }

    // Extension fallback for raw streams (.lzma, .br, .b64, .001)
    if let Some(name) = filename
        && let Some(ext) = Path::new(name).extension().and_then(|s| s.to_str())
    {
        let lower = ext.to_ascii_lowercase();
        match lower.as_str() {
            "zipr" => return Ok(FormatId::Zipr),
            "zip" | "zipx" | "jar" | "apk" | "ipa" | "whl" | "docx" | "xlsx" | "epub" => {
                return Ok(FormatId::Zip);
            }
            "7z" => return Ok(FormatId::SevenZ),
            "tar" => return Ok(FormatId::Tar),
            "xz" | "txz" => return Ok(FormatId::Xz),
            "lzma" | "tlz" => return Ok(FormatId::Lzma),
            "gz" | "tgz" => return Ok(FormatId::Gzip),
            "bz2" | "tbz2" | "tbz" => return Ok(FormatId::Bzip2),
            "zst" | "tzst" => return Ok(FormatId::Zstd),
            "br" => return Ok(FormatId::Brotli),
            "lz4" => return Ok(FormatId::Lz4),
            "z" | "taz" => return Ok(FormatId::CompressZ),
            "b64" | "pem" => return Ok(FormatId::Base64),
            "001" => return Ok(FormatId::Split),
            "rar" => return Ok(FormatId::Rar5),
            "iso" => return Ok(FormatId::Iso),
            "dmg" => return Ok(FormatId::Dmg),
            "ntfs" => return Ok(FormatId::Ntfs),
            "ext2" | "ext3" | "ext4" => return Ok(FormatId::Ext),
            _ => {}
        }
    }

    Err(ZiprError::UnsupportedFormat(
        filename.unwrap_or("unknown").to_string(),
    ))
}

/// Fast check used during recursive nested extraction: avoid misclassifying random text/PNG/ELF as nested archives.
pub fn is_extractable_nested_archive(filename: &str, bytes: &[u8]) -> Option<FormatId> {
    let candidate = detect_nested_archive_candidate(filename, bytes)?;
    (candidate.support() != FormatSupport::IdentifyOnly).then_some(candidate)
}

fn detect_nested_archive_candidate(filename: &str, bytes: &[u8]) -> Option<FormatId> {
    if bytes.len() < 16 {
        return None;
    }
    let ext = Path::new(filename)
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    // Require strong container magic for recursive unwrap
    if is_zipr_container(bytes) {
        return Some(FormatId::Zipr);
    }
    if bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06") {
        // Don't explode office/apk/jar unless explicitly zip/zipx? Wait: zip-in-zip always has .zip!
        if matches!(ext.as_str(), "zip" | "zipx" | "") {
            return Some(FormatId::Zip);
        }
    }
    if bytes.starts_with(b"7z\xBC\xAF\x27\x1C") {
        return Some(FormatId::SevenZ);
    }
    if bytes.starts_with(RAR5_MAGIC) {
        return Some(FormatId::Rar5);
    }
    if bytes.starts_with(RAR4_MAGIC) {
        return Some(FormatId::Rar4);
    }
    if bytes.len() >= 512 && &bytes[257..262] == b"ustar" {
        return Some(FormatId::Tar);
    }
    if bytes.starts_with(b"\x1F\x8B") && matches!(ext.as_str(), "gz" | "tgz") {
        return Some(FormatId::Gzip);
    }
    if bytes.starts_with(b"\xFD7zXZ\x00") && matches!(ext.as_str(), "xz" | "txz") {
        return Some(FormatId::Xz);
    }
    if bytes.starts_with(b"\x28\xB5\x2F\xFD") && matches!(ext.as_str(), "zst" | "tzst") {
        return Some(FormatId::Zstd);
    }
    if bytes.starts_with(b"BZh") && matches!(ext.as_str(), "bz2" | "tbz2" | "tbz") {
        return Some(FormatId::Bzip2);
    }
    None
}

pub fn find_nsis_offset(bytes: &[u8]) -> Option<usize> {
    const NSIS_SIG: &[u8; 16] = b"\xEF\xBE\xAD\xDENullsoftInst";
    // NSIS headers reside on 512-byte aligned boundaries after the PE overlay.
    let mut off = 512usize;
    while off + 28 <= bytes.len() {
        if &bytes[off + 4..off + 20] == NSIS_SIG {
            return Some(off);
        }
        off += 512;
    }
    None
}
