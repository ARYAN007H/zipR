#![no_main]

use libfuzzer_sys::fuzz_target;
use zipr_codecs::{
    Blake2spHasher, Crc64Hasher, WinZipAes256Encryptor, blake2sp_hash, crc64_ecma182,
    decode_bcj_arm, decode_bcj_arm64, decode_bcj_x86, decode_delta, decode_ms_szdd,
    decode_rar5_arm, decode_rar5_delta, decode_rar5_e8, decode_unix_compress_z,
    decrypt_rar4_aes128_cbc, decompress_lzfse, decompress_lzms,
};
use zipr_formats::matches_glob;

fuzz_target!(|data: &[u8]| {
    if data.len() < 2 || data.len() > 256 * 1024 {
        return;
    }
    let selector = data[0];
    let payload = &data[1..];

    // Binary/executable & legacy filters must never panic on arbitrary bytes.
    match selector % 12 {
        0 => {
            let mut buf = payload.to_vec();
            decode_bcj_x86(&mut buf, 0);
        }
        1 => {
            let mut buf = payload.to_vec();
            decode_bcj_arm(&mut buf, 0);
        }
        2 => {
            let mut buf = payload.to_vec();
            decode_bcj_arm64(&mut buf, 0);
        }
        3 => {
            let mut buf = payload.to_vec();
            decode_delta(&mut buf, ((selector as usize) & 7) + 1);
        }
        4 => {
            let mut buf = payload.to_vec();
            decode_rar5_e8(&mut buf, 0, (selector & 1) != 0);
        }
        5 => {
            let mut buf = payload.to_vec();
            decode_rar5_arm(&mut buf, 0);
        }
        6 => {
            let mut buf = payload.to_vec();
            decode_rar5_delta(&mut buf, ((selector as usize) & 7) + 1);
        }
        7 => {
            let _ = decode_ms_szdd(payload);
        }
        8 => {
            let _ = decompress_lzms(payload, 4096);
        }
        9 => {
            let _ = decompress_lzfse(payload, 4096);
        }
        10 => {
            if payload.len() <= 256 {
                let salt = [0x42u8; 8];
                let _ = decrypt_rar4_aes128_cbc(payload, "fuzz", &salt);
            }
        }
        _ => {
            let _ = decode_unix_compress_z(payload);
        }
    }

    // Streaming hashers must always match one-shot digests across split boundaries.
    let mid = (selector as usize) % (payload.len() + 1);
    let mut c64 = Crc64Hasher::new();
    c64.update(&payload[..mid]);
    c64.update(&payload[mid..]);
    assert_eq!(c64.finalize(), crc64_ecma182(payload));

    let mut b2sp = Blake2spHasher::new();
    b2sp.update(&payload[..mid]);
    b2sp.update(&payload[mid..]);
    assert_eq!(b2sp.finalize(), blake2sp_hash(payload));

    // WinZip AES-256 CTR roundtrip symmetry check.
    if payload.len() <= 2048 {
        let mut salt = [0xA5u8; 16];
        let n = payload.len().min(16);
        salt[..n].copy_from_slice(&payload[..n]);
        let mut enc = WinZipAes256Encryptor::with_salt(b"fuzz-key", salt);
        let mut ct = payload.to_vec();
        enc.encrypt_in_place(&mut ct);
        let mut dec = WinZipAes256Encryptor::with_salt(b"fuzz-key", salt);
        dec.encrypt_in_place(&mut ct);
        assert_eq!(ct, payload);
    }

    // Glob DP matcher must stay polynomial and never panic on adversarial wildcards.
    let cap = payload.len().min(512);
    if let Ok(s) = std::str::from_utf8(&payload[..cap]) {
        let mut split = (s.len() / 2).min(256);
        while !s.is_char_boundary(split) {
            split -= 1;
        }
        let mut end = s.len().min(split + 256);
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        let _ = matches_glob(&s[..split], &s[split..end]);
    }
});
