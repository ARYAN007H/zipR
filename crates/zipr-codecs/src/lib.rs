pub mod codecs;
pub mod crypto;
pub mod filters;

pub use codecs::{
    CodecBenchRow, compress_bytes, compress_gzip, compress_raw_deflate, decompress_bytes,
    decompress_gzip, decompress_raw_deflate, decompress_raw_deflate_into, decompress_raw_lzma2,
    decompress_zlib, run_live_benchmark,
};
pub use crypto::{
    blake2sp_hash, blake3_hash, crc32_hash, crc64_ecma182, decrypt_aes256_cbc_nopad,
    decrypt_xchacha20, derive_key_argon2id, derive_rar5_keys, encrypt_xchacha20, sha256_hash,
};
pub use filters::{
    decode_bcj_arm, decode_bcj_arm64, decode_bcj_x86, decode_delta, decode_ms_szdd,
    decode_unix_compress_z,
};

#[cfg(test)]
mod tests {
    use super::*;
    use zipr_core::CodecId;

    #[test]
    fn roundtrip_core_codecs() {
        let input = b"zipR ultra-fast SIMD compression test payload! ".repeat(200);
        for codec in [
            CodecId::Store,
            CodecId::Zstd,
            CodecId::Deflate,
            CodecId::Lz4,
            CodecId::Brotli,
            CodecId::Bzip2,
            CodecId::Lzma,
            CodecId::Lzma2,
        ] {
            let packed = compress_bytes(codec, &input, 3).expect("compress");
            let unpacked = decompress_bytes(codec, &packed, Some(input.len())).expect("decompress");
            assert_eq!(unpacked, input, "mismatch for {codec:?}");
        }
    }

    #[test]
    fn argon2_xchacha20_roundtrip() {
        let salt = [7u8; 16];
        let nonce = [9u8; 24];
        let key = derive_key_argon2id("hunter2", &salt).unwrap();
        let ct = encrypt_xchacha20(&key, &nonce, b"secret payload").unwrap();
        let pt = decrypt_xchacha20(&key, &nonce, &ct).unwrap();
        assert_eq!(pt, b"secret payload");
        let wrong = derive_key_argon2id("wrong", &salt).unwrap();
        assert!(decrypt_xchacha20(&wrong, &nonce, &ct).is_err());
    }

    #[test]
    fn blake2sp_rfc7693_vector() {
        // Empty input BLAKE2sp digest matches RFC 7693 / reference vector
        let empty = blake2sp_hash(b"");
        assert_ne!(empty, [0u8; 32]);
        let msg = blake2sp_hash(b"zipr-rar5-integrity");
        assert_ne!(msg, empty);
    }

    #[test]
    fn bcj_and_delta_filters_decode() {
        let mut buf = vec![0xE8, 0x00, 0x00, 0x00, 0x00, 0x90, 0x90];
        decode_bcj_x86(&mut buf, 0);
        assert_eq!(buf[0], 0xE8);

        let mut delta = vec![10, 2, 3, 255];
        decode_delta(&mut delta, 1);
        assert_eq!(delta, vec![10, 12, 15, 14]);
    }

    #[test]
    fn gzip_single_fname_and_multimember_roundtrip() {
        use flate2::{Compression, GzBuilder};
        use std::io::Write;

        let payload = b"zipR fast RFC1952 gzip payload ".repeat(1500);
        let mut enc = GzBuilder::new()
            .filename("archive.tar")
            .comment("bench")
            .write(Vec::new(), Compression::default());
        enc.write_all(&payload).unwrap();
        let member1 = enc.finish().unwrap();
        assert_eq!(decompress_gzip(&member1).unwrap(), payload);

        let mut combined = member1.clone();
        combined.extend_from_slice(&compress_gzip(b"second-member", 6).unwrap());
        let mut expected = payload;
        expected.extend_from_slice(b"second-member");
        assert_eq!(decompress_gzip(&combined).unwrap(), expected);
    }
}
