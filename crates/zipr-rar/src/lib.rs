pub mod bitstream;
pub mod rar29;
pub mod rar4;
pub mod rar5;

pub use rar4::{RAR4_MAGIC, Rar4Container};
pub use rar5::{RAR5_MAGIC, Rar5Container, parse_rar_part_path};

use std::path::Path;

use zipr_core::{ArchiveContainer, ArchiveSource, Result, ZiprError};

pub fn open_rar(source: ArchiveSource) -> Result<Box<dyn ArchiveContainer>> {
    open_rar_with_password(source, None)
}

pub fn open_rar_path(path: &Path, password: Option<&str>) -> Result<Box<dyn ArchiveContainer>> {
    let source = ArchiveSource::open_file(path)?;
    let bytes = source.as_bytes();
    if bytes.starts_with(RAR5_MAGIC) {
        Ok(Box::new(Rar5Container::open_path(path, password)?))
    } else if bytes.starts_with(RAR4_MAGIC) {
        Ok(Box::new(Rar4Container::open(source)?))
    } else {
        Err(ZiprError::UnsupportedFormat(
            "not a valid RAR4 or RAR5 header".into(),
        ))
    }
}

pub fn open_rar_with_password(
    source: ArchiveSource,
    password: Option<&str>,
) -> Result<Box<dyn ArchiveContainer>> {
    let bytes = source.as_bytes();
    if bytes.starts_with(RAR5_MAGIC) {
        Ok(Box::new(Rar5Container::open_with_password(
            source, password,
        )?))
    } else if bytes.starts_with(RAR4_MAGIC) {
        Ok(Box::new(Rar4Container::open(source)?))
    } else {
        Err(ZiprError::UnsupportedFormat(
            "not a valid RAR4 or RAR5 header".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zipr_codecs::crc32_hash;

    #[test]
    fn clean_room_rar5_store_roundtrip() {
        // Synthesize a clean-room RAR5 archive in memory containing one Store file
        let payload = b"clean-room RAR5 synthetic payload!";
        let payload_crc = crc32_hash(payload);

        let mut body = Vec::new();
        // htype = 2 (FILE), hflags = 0x02 (DATA)
        body.push(2);
        body.push(2);
        // data_size vint
        body.push(payload.len() as u8);
        // fflags = 0x04 (CRC32 present)
        body.push(0x04);
        // unpacked_size vint
        body.push(payload.len() as u8);
        // attrs
        body.push(0x20);
        // data_crc32
        body.extend_from_slice(&payload_crc.to_le_bytes());
        // comp_info: method=0 (Store), v=0
        body.push(0x00);
        // host_os = 0
        body.push(0x00);
        // name_len + name
        let name = b"hello_rar5.txt";
        body.push(name.len() as u8);
        body.extend_from_slice(name);

        let mut archive = Vec::new();
        archive.extend_from_slice(RAR5_MAGIC);

        let mut hdr_with_size = vec![body.len() as u8];
        hdr_with_size.extend_from_slice(&body);
        let hdr_crc = crc32_hash(&hdr_with_size);

        archive.extend_from_slice(&hdr_crc.to_le_bytes());
        archive.extend_from_slice(&hdr_with_size);
        archive.extend_from_slice(payload);

        let c = Rar5Container::open(ArchiveSource::from_bytes("test.rar", archive)).unwrap();
        assert_eq!(c.entries().len(), 1);
        assert_eq!(c.entries()[0].path, "hello_rar5.txt");
        let extracted = c.read_entry_bytes(0, None, None).unwrap();
        assert_eq!(extracted, payload);
    }

    #[test]
    fn clean_room_rar4_store_roundtrip() {
        let payload = b"clean-room RAR4 store test";
        let payload_crc = crc32_hash(payload);
        let name = b"rar4.txt";

        let mut hdr = Vec::new();
        hdr.push(0x74); // HEAD_FILE
        hdr.extend_from_slice(&0x8000u16.to_le_bytes()); // LHD_ADD_SIZE
        let total_hdr_len = (32 + name.len()) as u16;
        hdr.extend_from_slice(&total_hdr_len.to_le_bytes());
        hdr.extend_from_slice(&(payload.len() as u32).to_le_bytes()); // pack
        hdr.extend_from_slice(&(payload.len() as u32).to_le_bytes()); // unpack
        hdr.push(3); // host os
        hdr.extend_from_slice(&payload_crc.to_le_bytes());
        hdr.extend_from_slice(&0u32.to_le_bytes()); // dos time
        hdr.push(29); // unp ver
        hdr.push(0x30); // store
        hdr.extend_from_slice(&(name.len() as u16).to_le_bytes());
        hdr.extend_from_slice(&0x20u32.to_le_bytes());
        hdr.extend_from_slice(name);

        let crc16 = (crc32_hash(&hdr) & 0xFFFF) as u16;
        let mut archive = Vec::new();
        archive.extend_from_slice(RAR4_MAGIC);
        archive.extend_from_slice(&crc16.to_le_bytes());
        archive.extend_from_slice(&hdr);
        archive.extend_from_slice(payload);

        let c = Rar4Container::open(ArchiveSource::from_bytes("v4.rar", archive)).unwrap();
        assert_eq!(c.entries().len(), 1);
        let out = c.read_entry_bytes(0, None, None).unwrap();
        assert_eq!(out, payload);
    }

    fn push_rar5_store_block(archive: &mut Vec<u8>, name: &[u8], payload: &[u8]) {
        let payload_crc = crc32_hash(payload);
        let mut body = Vec::new();
        body.push(2); // HDR_FILE
        body.push(2); // HFL_DATA
        // Encode lengths as RAR5 vint
        fn push_vint(dst: &mut Vec<u8>, mut v: usize) {
            loop {
                let mut b = (v & 0x7F) as u8;
                v >>= 7;
                if v != 0 {
                    b |= 0x80;
                }
                dst.push(b);
                if v == 0 {
                    break;
                }
            }
        }
        push_vint(&mut body, payload.len());
        body.push(0x04); // CRC32 present
        push_vint(&mut body, payload.len());
        body.push(0x20); // attrs
        body.extend_from_slice(&payload_crc.to_le_bytes());
        body.push(0x00); // Store
        body.push(0x00); // host_os
        push_vint(&mut body, name.len());
        body.extend_from_slice(name);

        let mut hdr_with_size = Vec::new();
        push_vint(&mut hdr_with_size, body.len());
        hdr_with_size.extend_from_slice(&body);
        let hdr_crc = crc32_hash(&hdr_with_size);

        archive.extend_from_slice(&hdr_crc.to_le_bytes());
        archive.extend_from_slice(&hdr_with_size);
        archive.extend_from_slice(payload);
    }

    #[test]
    fn rar5_multi_entry_empty_and_corrupt_crc_edge_cases() {
        let mut archive = Vec::new();
        archive.extend_from_slice(RAR5_MAGIC);
        let large_a = b"RAR5-first-entry-buffer-isolation-check-".repeat(400);
        let small_b = b"tiny";
        push_rar5_store_block(&mut archive, b"sub/empty.dat", b"");
        push_rar5_store_block(&mut archive, b"sub/large.txt", &large_a);
        push_rar5_store_block(&mut archive, b"small.txt", small_b);

        let base_tmp = std::env::temp_dir().join(format!(
            "zipr_rar_edge_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&base_tmp);
        std::fs::create_dir_all(&base_tmp).unwrap();
        let c =
            Rar5Container::open(ArchiveSource::from_bytes("multi.rar", archive.clone())).unwrap();
        let sum = c
            .extract_to(&zipr_core::ExtractOptions::new(&base_tmp), None)
            .unwrap();
        assert_eq!(sum.files_extracted, 3);
        assert_eq!(std::fs::read(base_tmp.join("sub/empty.dat")).unwrap(), b"");
        assert_eq!(
            std::fs::read(base_tmp.join("sub/large.txt")).unwrap(),
            large_a
        );
        assert_eq!(std::fs::read(base_tmp.join("small.txt")).unwrap(), small_b);

        // Corrupt last payload byte; CRC32 check must reject extraction
        let mut bad = archive;
        let last = bad.len() - 1;
        bad[last] ^= 0xFF;
        let c_bad = Rar5Container::open(ArchiveSource::from_bytes("corrupt.rar", bad)).unwrap();
        assert!(
            c_bad
                .extract_to(
                    &zipr_core::ExtractOptions::new(base_tmp.join("bad_out")),
                    None
                )
                .is_err()
        );
        let _ = std::fs::remove_dir_all(&base_tmp);
    }

    #[test]
    fn rar4_corrupt_m3_stream_returns_codec_error() {
        let name = b"comp.txt";
        let payload = b"FAKE-COMPRESSED-BYTES";
        let mut hdr = Vec::new();
        hdr.push(0x74); // HEAD_FILE
        hdr.extend_from_slice(&0x8000u16.to_le_bytes()); // LHD_ADD_SIZE
        let total_hdr_len = (32 + name.len()) as u16;
        hdr.extend_from_slice(&total_hdr_len.to_le_bytes());
        hdr.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        hdr.extend_from_slice(&(100u32).to_le_bytes());
        hdr.push(3); // host os
        hdr.extend_from_slice(&0u32.to_le_bytes());
        hdr.extend_from_slice(&0u32.to_le_bytes());
        hdr.push(29);
        hdr.push(0x33); // m3 (Normal compression)
        hdr.extend_from_slice(&(name.len() as u16).to_le_bytes());
        hdr.extend_from_slice(&0x20u32.to_le_bytes());
        hdr.extend_from_slice(name);
        let crc16 = (crc32_hash(&hdr) & 0xFFFF) as u16;
        let mut archive = Vec::new();
        archive.extend_from_slice(RAR4_MAGIC);
        archive.extend_from_slice(&crc16.to_le_bytes());
        archive.extend_from_slice(&hdr);
        archive.extend_from_slice(payload);

        let c = Rar4Container::open(ArchiveSource::from_bytes("m3.rar", archive)).unwrap();
        let err = c.read_entry_bytes(0, None, None).unwrap_err();
        assert!(
            matches!(err, ZiprError::Codec { .. }),
            "expected ZiprError::Codec for corrupt m3 stream, got: {err}"
        );
    }

    #[test]
    fn rar5_verify_all_passes_valid_and_detects_corrupt_crc() {
        let mut archive = Vec::new();
        archive.extend_from_slice(RAR5_MAGIC);
        push_rar5_store_block(&mut archive, b"one.txt", b"first rar5 verified entry");
        push_rar5_store_block(&mut archive, b"two.txt", b"second rar5 verified entry");

        let c = Rar5Container::open(ArchiveSource::from_bytes("ok.rar", archive.clone())).unwrap();
        let (files, bytes) = c.verify_all(None).unwrap();
        assert_eq!(files, 2);
        assert_eq!(
            bytes,
            (b"first rar5 verified entry".len() + b"second rar5 verified entry".len()) as u64
        );

        let mut corrupt = archive;
        let last = corrupt.len() - 1;
        corrupt[last] ^= 0x01;
        let c_bad = Rar5Container::open(ArchiveSource::from_bytes("bad.rar", corrupt)).unwrap();
        assert!(c_bad.verify_all(None).is_err());
    }

    #[test]
    fn rar5_multi_volume_part1_part2_extracts_and_verifies() {
        fn push_vint(dst: &mut Vec<u8>, mut v: usize) {
            loop {
                let mut b = (v & 0x7F) as u8;
                v >>= 7;
                if v != 0 {
                    b |= 0x80;
                }
                dst.push(b);
                if v == 0 {
                    break;
                }
            }
        }
        fn make_split_vol(
            hflags: u64,
            name: &[u8],
            total_unpacked: usize,
            seg_payload: &[u8],
            full_crc: u32,
        ) -> Vec<u8> {
            let mut body = Vec::new();
            push_vint(&mut body, 2); // HDR_FILE
            push_vint(&mut body, hflags as usize); // HFL_DATA | SPLIT_*
            push_vint(&mut body, seg_payload.len()); // data_size
            body.push(0x04); // CRC32 present
            push_vint(&mut body, total_unpacked);
            body.push(0x20); // attrs
            body.extend_from_slice(&full_crc.to_le_bytes());
            body.push(0x00); // Store
            body.push(0x00); // host_os
            push_vint(&mut body, name.len());
            body.extend_from_slice(name);

            let mut hdr_with_size = Vec::new();
            push_vint(&mut hdr_with_size, body.len());
            hdr_with_size.extend_from_slice(&body);
            let hdr_crc = crc32_hash(&hdr_with_size);

            let mut out = Vec::new();
            out.extend_from_slice(RAR5_MAGIC);
            out.extend_from_slice(&hdr_crc.to_le_bytes());
            out.extend_from_slice(&hdr_with_size);
            out.extend_from_slice(seg_payload);
            out
        }

        let full_payload = b"hello from part1 +++ and continued cleanly in part2!";
        let split_at = 21;
        let full_crc = crc32_hash(full_payload);
        let vol1 = make_split_vol(
            0x02 | 0x10, // HFL_DATA | HFL_SPLITAFTER
            b"split_file.txt",
            full_payload.len(),
            &full_payload[..split_at],
            full_crc,
        );
        let vol2 = make_split_vol(
            0x02 | 0x08, // HFL_DATA | HFL_SPLITBEFORE
            b"split_file.txt",
            full_payload.len(),
            &full_payload[split_at..],
            full_crc,
        );

        let dir = std::env::temp_dir().join(format!(
            "zipr_rar5_mv_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p1 = dir.join("bundle.part01.rar");
        let p2 = dir.join("bundle.part02.rar");
        std::fs::write(&p1, &vol1).unwrap();
        std::fs::write(&p2, &vol2).unwrap();

        let c = open_rar_path(&p1, None).unwrap();
        assert_eq!(c.entries().len(), 1);
        assert_eq!(c.entries()[0].path, "split_file.txt");
        assert_eq!(c.entries()[0].size, full_payload.len() as u64);

        let (files, bytes) = c.verify_all(None).unwrap();
        assert_eq!(files, 1);
        assert_eq!(bytes, full_payload.len() as u64);

        let out_dir = dir.join("out");
        let sum = c
            .extract_to(&zipr_core::ExtractOptions::new(&out_dir), None)
            .unwrap();
        assert_eq!(sum.files_extracted, 1);
        assert_eq!(
            std::fs::read(out_dir.join("split_file.txt")).unwrap(),
            full_payload
        );

        // Removing part02 must produce a clear missing-volume error.
        std::fs::remove_file(&p2).unwrap();
        let err = match open_rar_path(&p1, None) {
            Ok(_) => panic!("expected missing volume error"),
            Err(e) => e,
        };
        assert!(
            err.to_string().contains("part02.rar"),
            "unexpected error: {err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
