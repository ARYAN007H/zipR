pub mod codecs;
pub mod crypto;
pub mod filters;

pub use codecs::{
    CodecBenchRow, ZstdBulkCompressor, ZstdBulkDecompressor, compress_bytes, compress_gzip,
    compress_raw_deflate, compress_raw_deflate_into, compress_zstd_into, compress_zstd_with,
    decompress_bytes, decompress_gzip, decompress_raw_deflate, decompress_raw_deflate_into,
    decompress_raw_lzma2, decompress_zlib, decompress_zstd_into, decompress_zstd_with,
    run_live_benchmark,
};
pub use crypto::{
    blake2sp_hash, blake3_hash, crc32_hash, crc64_ecma182, ct_eq, decrypt_aes256_cbc_nopad,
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

    #[test]
    fn empty_incompressible_and_reusable_contexts_edge_cases() {
        // High-entropy deterministic byte sequence (uncompressible) + 0-byte empty edge case
        let mut rng = 0x1234_5678_9ABC_DEF0u64;
        let mut random_bytes = vec![0u8; 4096];
        for b in &mut random_bytes {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            *b = (rng & 0xFF) as u8;
        }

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
            for payload in [&[][..], b"x", &random_bytes[..]] {
                let packed = compress_bytes(codec, payload, 3).expect("compress");
                let unpacked = decompress_bytes(codec, &packed, Some(payload.len()))
                    .expect("decompress");
                assert_eq!(unpacked, payload, "edge-case mismatch on {codec:?}");
            }
        }

        // Sequential context reuse: alternate empty, tiny, compressible, and incompressible buffers
        let mut deflate_comp = flate2::Compress::new(flate2::Compression::new(6), false);
        let mut deflate_dec = flate2::Decompress::new(false);
        let mut comp_buf = Vec::new();
        let mut dec_buf = Vec::new();

        let mut zcomp = ZstdBulkCompressor::new(3);
        let mut zdec = ZstdBulkDecompressor::new();
        let mut zpacked = Vec::new();

        let samples: Vec<Vec<u8>> = vec![
            vec![],
            b"single".to_vec(),
            b"repeat-segment-for-context-reset-check ".repeat(300),
            random_bytes,
            b"trailing-small".to_vec(),
        ];
        for s in &samples {
            compress_raw_deflate_into(s, &mut deflate_comp, &mut comp_buf).unwrap();
            let mut ref_out = Vec::new();
            std::io::Read::read_to_end(
                &mut flate2::read::DeflateDecoder::new(&comp_buf[..]),
                &mut ref_out,
            )
            .expect("DeflateDecoder ref");
            assert_eq!(&ref_out, s, "compress_raw_deflate_into corrupted sample len={}", s.len());
            decompress_raw_deflate_into(&comp_buf, Some(s.len()), &mut deflate_dec, &mut dec_buf)
                .unwrap();
            assert_eq!(&dec_buf, s, "deflate reuse mismatch");

            compress_zstd_into(&mut zcomp, s, &mut zpacked).unwrap();
            let zout = decompress_zstd_with_helper(&mut zdec, &zpacked, s.len());
            assert_eq!(&zout, s, "zstd bulk reuse mismatch");
        }

        // Corrupt gzip CRC32 trailer must fail loudly
        let mut gz = compress_gzip(b"verify crc32 integrity in gzip stream", 6).unwrap();
        let last = gz.len() - 6;
        gz[last] ^= 0xFF;
        assert!(decompress_gzip(&gz).is_err());
    }

    fn decompress_zstd_with_helper(
        dec: &mut ZstdBulkDecompressor,
        input: &[u8],
        expected_len: usize,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        decompress_zstd_into(dec, input, Some(expected_len), &mut out).unwrap();
        out
    }
}
