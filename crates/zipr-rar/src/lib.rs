pub mod bitstream;
pub mod rar4;
pub mod rar5;

pub use rar4::{RAR4_MAGIC, Rar4Container};
pub use rar5::{RAR5_MAGIC, Rar5Container};

use zipr_core::{ArchiveContainer, ArchiveSource, Result, ZiprError};

pub fn open_rar(source: ArchiveSource) -> Result<Box<dyn ArchiveContainer>> {
    let bytes = source.as_bytes();
    if bytes.starts_with(RAR5_MAGIC) {
        Ok(Box::new(Rar5Container::open(source)?))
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
}
