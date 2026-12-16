use aes::Aes256;
use argon2::{Algorithm, Argon2, Params, Version};
use cbc::cipher::{BlockDecryptMut, KeyIvInit, block_padding::NoPadding};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit},
};
use hmac::Hmac;
use pbkdf2::pbkdf2;
use sha2::{Digest, Sha256};
use zipr_core::{Result, ZiprError};

type Aes256CbcDec = cbc::Decryptor<Aes256>;

pub fn blake3_hash(data: &[u8]) -> [u8; 32] {
    *blake3::hash(data).as_bytes()
}

pub fn sha256_hash(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

pub fn crc32_hash(data: &[u8]) -> u32 {
    crc32fast::hash(data)
}

/// ECMA-182 64-bit CRC (used by XZ and RAR5).
pub fn crc64_ecma182(data: &[u8]) -> u64 {
    const POLY: u64 = 0xC96C_5795_D787_0F42;
    let mut crc = u64::MAX;
    for &b in data {
        crc ^= b as u64;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (POLY & mask);
        }
    }
    !crc
}

pub fn derive_key_argon2id(password: &str, salt: &[u8; 16]) -> Result<[u8; 32]> {
    let params = Params::new(16 * 1024, 2, 1, Some(32)).map_err(|e| ZiprError::Codec {
        codec: "Argon2id".into(),
        message: e.to_string(),
    })?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; 32];
    argon2
        .hash_password_into(password.as_bytes(), salt, &mut key)
        .map_err(|e| ZiprError::Codec {
            codec: "Argon2id".into(),
            message: e.to_string(),
        })?;
    Ok(key)
}

pub fn encrypt_xchacha20(key: &[u8; 32], nonce: &[u8; 24], plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(key.into());
    cipher
        .encrypt(XNonce::from_slice(nonce), plaintext)
        .map_err(|_| ZiprError::Codec {
            codec: "XChaCha20-Poly1305".into(),
            message: "AEAD encryption failed".into(),
        })
}

pub fn decrypt_xchacha20(key: &[u8; 32], nonce: &[u8; 24], ciphertext: &[u8]) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(key.into());
    cipher
        .decrypt(XNonce::from_slice(nonce), ciphertext)
        .map_err(|_| ZiprError::InvalidPassword)
}

/// PBKDF2-HMAC-SHA256 used in clean-room RAR5 key derivation (RFC 8018).
pub fn derive_rar5_keys(
    password: &str,
    salt: &[u8; 16],
    kdf_count: u8,
) -> ([u8; 32], [u8; 32], [u8; 16]) {
    let iterations = 1u32 << (kdf_count.min(24) as u32);
    let mut dk_key = [0u8; 32];
    let mut dk_hash = [0u8; 32];
    let mut dk_check = [0u8; 16];

    let _ = pbkdf2::<Hmac<Sha256>>(password.as_bytes(), salt, iterations, &mut dk_key);
    let _ = pbkdf2::<Hmac<Sha256>>(&dk_key, salt, 16, &mut dk_hash);
    let _ = pbkdf2::<Hmac<Sha256>>(&dk_hash, salt, 16, &mut dk_check);
    (dk_key, dk_hash, dk_check)
}

pub fn decrypt_aes256_cbc_nopad(
    key: &[u8; 32],
    iv: &[u8; 16],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    if !ciphertext.len().is_multiple_of(16) {
        return Err(ZiprError::Codec {
            codec: "AES-256-CBC".into(),
            message: "ciphertext length is not a 16-byte block multiple".into(),
        });
    }
    let mut buf = ciphertext.to_vec();
    let dec = Aes256CbcDec::new_from_slices(key, iv).map_err(|e| ZiprError::Codec {
        codec: "AES-256-CBC".into(),
        message: e.to_string(),
    })?;
    dec.decrypt_padded_mut::<NoPadding>(&mut buf)
        .map_err(|_| ZiprError::InvalidPassword)?;
    Ok(buf)
}

/// Pure-Rust clean-room BLAKE2s (RFC 7693) + 8-way BLAKE2sp used by RAR5 integrity checksums.
pub fn blake2sp_hash(data: &[u8]) -> [u8; 32] {
    let mut leaf_states: [Blake2sState; 8] = std::array::from_fn(|node_offset| {
        Blake2sState::new(32, 8, 2, node_offset as u64, 0, false)
    });

    let mut pos = 0usize;
    let mut stripe = 0usize;
    while pos < data.len() {
        let end = (pos + 64).min(data.len());
        leaf_states[stripe % 8].update(&data[pos..end]);
        pos = end;
        stripe += 1;
    }

    let leaves = leaf_states.map(|s| s.finalize());

    let mut root = Blake2sState::new(32, 8, 2, 0, 1, true);
    for leaf in &leaves {
        root.update(leaf);
    }
    root.finalize()
}

struct Blake2sState {
    h: [u32; 8],
    t: [u32; 2],
    buf: [u8; 64],
    buflen: usize,
    outlen: usize,
    last_node: bool,
}

const BLAKE2S_IV: [u32; 8] = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];

const SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

impl Blake2sState {
    fn new(
        outlen: usize,
        fanout: u8,
        depth: u8,
        node_offset: u64,
        node_depth: u8,
        last_node: bool,
    ) -> Self {
        let mut h = BLAKE2S_IV;
        // Parameter block words P[0..8] for BLAKE2s (little endian)
        let p0 = (outlen as u32) | ((fanout as u32) << 16) | ((depth as u32) << 24);
        let p2 = (node_offset & 0xFFFF_FFFF) as u32;
        let p3 = ((node_offset >> 32) & 0xFFFF) as u32
            | ((node_depth as u32) << 16)
            | (32u32 << 24);
        h[0] ^= p0;
        h[2] ^= p2;
        h[3] ^= p3;
        Self {
            h,
            t: [0, 0],
            buf: [0; 64],
            buflen: 0,
            outlen,
            last_node,
        }
    }

    fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            if self.buflen == 64 {
                self.inc_counter(64);
                let block = self.buf;
                self.compress(&block, false);
                self.buflen = 0;
            }
            let take = (64 - self.buflen).min(input.len());
            self.buf[self.buflen..self.buflen + take].copy_from_slice(&input[..take]);
            self.buflen += take;
            input = &input[take..];
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        self.inc_counter(self.buflen as u32);
        self.buf[self.buflen..].fill(0);
        let block = self.buf;
        self.compress(&block, true);
        let mut out = [0u8; 32];
        for i in 0..8 {
            out[i * 4..i * 4 + 4].copy_from_slice(&self.h[i].to_le_bytes());
        }
        let _ = self.outlen;
        out
    }

    fn inc_counter(&mut self, inc: u32) {
        let (new_lo, carry) = self.t[0].overflowing_add(inc);
        self.t[0] = new_lo;
        if carry {
            self.t[1] = self.t[1].wrapping_add(1);
        }
    }

    fn compress(&mut self, block: &[u8; 64], is_last: bool) {
        let mut v = [0u32; 16];
        let mut m = [0u32; 16];
        v[0..8].copy_from_slice(&self.h);
        v[8..16].copy_from_slice(&BLAKE2S_IV);
        v[12] ^= self.t[0];
        v[13] ^= self.t[1];
        if is_last {
            v[14] = !v[14];
            if self.last_node {
                v[15] = !v[15];
            }
        }
        for i in 0..16 {
            m[i] = u32::from_le_bytes(block[i * 4..i * 4 + 4].try_into().expect("4 bytes"));
        }

        #[inline(always)]
        fn g(v: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
            v[d] = (v[d] ^ v[a]).rotate_right(16);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(12);
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
            v[d] = (v[d] ^ v[a]).rotate_right(8);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(7);
        }

        for s in &SIGMA {
            g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }

        for i in 0..8 {
            self.h[i] ^= v[i] ^ v[i + 8];
        }
    }
}
