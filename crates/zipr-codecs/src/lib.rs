pub mod codecs;
pub mod crypto;
pub mod filters;
pub mod lzfse;
pub mod lzms;
pub mod lzx;

pub use codecs::{
    CodecBenchRow, ZstdBulkCompressor, ZstdBulkDecompressor, compress_bytes, compress_gzip, compress_lz4_block_into,
    compress_raw_deflate, compress_raw_deflate_into, compress_zstd_into, compress_zstd_into_with_dict, compress_zstd_with,
    decompress_bytes, decompress_bzip2, decompress_gzip, decompress_lz4_into, decompress_lzma,
    decompress_raw_deflate, decompress_raw_deflate_into, decompress_raw_lzma2, decompress_xz,
    decompress_zlib, decompress_zlib_bounded, decompress_zstd_into, decompress_zstd_into_with_dict,
    decompress_zstd_single_frame,
    decompress_zstd_with, parse_rfc1952_header, run_live_benchmark,
};
pub use lzfse::{decode_lzvn, decompress_lzfse};
pub use lzms::{decode_lzms_x86, decompress_lzms};
pub use lzx::{LzxDecoder, decompress_lzx, decompress_xpress_huffman, decompress_xpress_lz77};
pub use crypto::{
    Blake2spHasher, Crc64Hasher, DigestSet, WinZipAes256Encryptor, ZIPR_V2_ARGON2_M_COST_KIB,
    ZIPR_V2_ARGON2_P_COST, ZIPR_V2_ARGON2_T_COST, ZiprV2Subkeys, blake2sp_hash, blake3_hash,
    crc32_hash, crc64_ecma182, ct_eq, decrypt_aes256_cbc_nopad, decrypt_rar4_aes128_cbc,
    decrypt_xchacha20, decrypt_xchacha20_aad, derive_key_argon2id, derive_key_argon2id_params,
    derive_rar4_aes128_key_iv, derive_rar5_keys, derive_zipr_v2_subkeys,
    encrypt_aes256_cbc_nopad, encrypt_rar4_aes128_cbc, encrypt_xchacha20, encrypt_xchacha20_aad,
    fill_csprng, hash_reader_all, hash_reader_single, hex_lower, rar5_hash_mac_blake2sp,
    rar5_hash_mac_crc32, HashAlgorithm, StreamingDigest,
    sha1_hash, sha256_hash,
};
pub use filters::{
    decode_bcj_arm, decode_bcj_arm64, decode_bcj_x86, decode_delta, decode_ms_szdd,
    decode_rar5_arm, decode_rar5_delta, decode_rar5_e8, decode_unix_compress_z,
};

#[cfg(test)]
mod tests {
    use super::*;
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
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
        // Canonical RFC 7693 / BLAKE2sp 256-bit test vectors (leaf 7 sets last_node = true).
        assert_eq!(
            hex_lower(&blake2sp_hash(b"")),
            "dd0e891776933f43c7d032b08a917e25741f8aa9a12c12e1cac8801500f2ca4f"
        );
        assert_eq!(
            hex_lower(&blake2sp_hash(b"\x00")),
            "a6b9eecc25227ad788c99d3f236debc8da408849e9a5178978727a81457f7239"
        );
        assert_eq!(
            hex_lower(&blake2sp_hash(b"abc")),
            "70f75b58f1fecab821db43c88ad84edde5a52600616cd22517b7bb14d440a7d5"
        );
        assert_eq!(
            hex_lower(&blake2sp_hash(b"zipr-rar5-integrity")),
            "3abad0c4bccd13daff1bb1535c39dec61f40beac6b24afbb5329fed2dd604051"
        );

        // 961 bytes: 1 full 512-byte stripe + 7 full 64-byte blocks + 1 tail byte on leaf 7.
        let seq_961: Vec<u8> = (0..961usize).map(|i| (i & 0xFF) as u8).collect();
        let expected_961 = "38cbd9b7740432b35b8726daf6a6f2cebc1dea2033684f4a4af2c8e2d5127bc7";
        assert_eq!(hex_lower(&blake2sp_hash(&seq_961)), expected_961);
        let mut streaming = Blake2spHasher::new();
        for chunk in seq_961.chunks(63) {
            streaming.update(chunk);
        }
        assert_eq!(hex_lower(&streaming.finalize()), expected_961);

        // 1025 bytes: 2 full 512-byte stripes + 1 tail byte wrapping back to leaf 0.
        let seq_1025: Vec<u8> = (0..1025usize).map(|i| (i & 0xFF) as u8).collect();
        assert_eq!(
            hex_lower(&blake2sp_hash(&seq_1025)),
            "1cf65560deef7dad5282fa8b42e289d71a43b972b24eb3c8ed4d6e725e5f14ad"
        );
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
    fn rar5_filters_match_spec() {
        let mut one_channel = vec![0xF6, 0xFE, 0xFD, 0x01];
        decode_rar5_delta(&mut one_channel, 1);
        assert_eq!(one_channel, vec![10, 12, 15, 14]);

        let mut rgb_planar = vec![
            0xFF, 0xFD, 0xFD, 0xFD, 0xFD, // channel 0
            0xFE, 0xFD, 0xFD, 0xFD, 0xFD, // channel 1
            0xFD, 0xFD, 0xFD, 0xFD, 0xFD, // channel 2
        ];
        decode_rar5_delta(&mut rgb_planar, 3);
        assert_eq!(rgb_planar, (1u8..=15).collect::<Vec<_>>());

        fn instruction(opcode: u8, address: u32) -> [u8; 5] {
            let mut bytes = [0u8; 5];
            bytes[0] = opcode;
            bytes[1..].copy_from_slice(&address.to_le_bytes());
            bytes
        }

        let original = [
            instruction(0xE8, 0xFFFF_F000), // negative address that wraps into the file
            instruction(0xE8, 0x00FF_F000), // positive address near the 16 MiB boundary
            instruction(0xE8, 0xF000_0000), // negative address outside the file range
            instruction(0xE8, 0x0100_1000), // positive address at or above 16 MiB
            instruction(0xE9, 0x0000_2000), // decoded only by E8E9
        ]
        .concat();

        let mut e8_only = original.clone();
        decode_rar5_e8(&mut e8_only, 0x1000, false);
        let expected_e8_only = [
            instruction(0xE8, 0x00FF_F000),
            instruction(0xE8, 0x00FF_DFFA),
            instruction(0xE8, 0xF000_0000),
            instruction(0xE8, 0x0100_1000),
            instruction(0xE9, 0x0000_2000),
        ]
        .concat();
        assert_eq!(e8_only, expected_e8_only);

        let mut e8e9 = original;
        decode_rar5_e8(&mut e8e9, 0x1000, true);
        let expected_e8e9 = [
            instruction(0xE8, 0x00FF_F000),
            instruction(0xE8, 0x00FF_DFFA),
            instruction(0xE8, 0xF000_0000),
            instruction(0xE8, 0x0100_1000),
            instruction(0xE9, 0x0000_0FEB),
        ]
        .concat();
        assert_eq!(e8e9, expected_e8e9);

        let mut arm = vec![
            0x56, 0x35, 0x12, 0xEB, // original immediate 0x123456, encoded with +0x100
            0x22, 0x44, 0x65, 0xEB, // original immediate 0x654321, encoded with +0x101
            0x01, 0x02, 0x03, 0xEA, // non-BL instruction
            0x99, 0x88, // trailing unaligned bytes
        ];
        decode_rar5_arm(&mut arm, 0x400);
        assert_eq!(
            arm,
            vec![
                0x56, 0x34, 0x12, 0xEB, 0x21, 0x43, 0x65, 0xEB, 0x01, 0x02, 0x03, 0xEA, 0x99, 0x88,
            ]
        );
    }

    #[test]
    fn rar5_hash_mac_conversions_match_hmac_sha256() {
        let hash_key = [0x31; 32];
        let other_hash_key = [0x72; 32];
        let digest = [0xA5; 32];
        let crc32: u32 = 0x1234_5678;

        let blake_mac = rar5_hash_mac_blake2sp(&hash_key, &digest);
        let mut expected_blake_mac = <Hmac<Sha256> as Mac>::new_from_slice(&hash_key).unwrap();
        expected_blake_mac.update(&digest);
        let expected_blake_mac: [u8; 32] = expected_blake_mac.finalize().into_bytes().into();
        assert_eq!(blake_mac, expected_blake_mac);
        assert_ne!(blake_mac, digest);
        assert_ne!(blake_mac, rar5_hash_mac_blake2sp(&other_hash_key, &digest));

        let crc_mac = rar5_hash_mac_crc32(&hash_key, crc32);
        let mut expected_crc_mac = <Hmac<Sha256> as Mac>::new_from_slice(&hash_key).unwrap();
        expected_crc_mac.update(&crc32.to_le_bytes());
        let expected_crc_digest: [u8; 32] = expected_crc_mac.finalize().into_bytes().into();
        let mut expected_folded = [0u8; 4];
        for (i, &byte) in expected_crc_digest.iter().enumerate() {
            expected_folded[i & 3] ^= byte;
        }
        assert_eq!(crc_mac, u32::from_le_bytes(expected_folded));
        assert_ne!(crc_mac, crc32);
        assert_ne!(crc_mac, rar5_hash_mac_crc32(&other_hash_key, crc32));

        let aes_key = [0x3C; 32];
        let iv = [0xC7; 16];
        let plaintext = [0x5A; 32];
        let ciphertext = encrypt_aes256_cbc_nopad(&aes_key, &iv, &plaintext).unwrap();
        assert_eq!(
            decrypt_aes256_cbc_nopad(&aes_key, &iv, &ciphertext).unwrap(),
            plaintext
        );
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
                let unpacked =
                    decompress_bytes(codec, &packed, Some(payload.len())).expect("decompress");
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
            assert_eq!(
                &ref_out,
                s,
                "compress_raw_deflate_into corrupted sample len={}",
                s.len()
            );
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
