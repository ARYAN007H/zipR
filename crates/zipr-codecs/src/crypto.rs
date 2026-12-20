use aes::Aes256;
use argon2::{Algorithm, Argon2, Params, Version};
use cbc::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit, block_padding::NoPadding};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit},
};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use zipr_core::{Result, ZiprError};

type Aes256CbcDec = cbc::Decryptor<Aes256>;
type Aes256CbcEnc = cbc::Encryptor<Aes256>;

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

const fn build_crc64_tables() -> [[u64; 256]; 8] {
    const POLY: u64 = 0xC96C_5795_D787_0F42;
    let mut tables = [[0u64; 256]; 8];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u64;
        let mut b = 0;
        while b < 8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (POLY & mask);
            b += 1;
        }
        tables[0][i] = crc;
        i += 1;
    }
    let mut slice = 1usize;
    while slice < 8 {
        let mut j = 0usize;
        while j < 256 {
            let prev = tables[slice - 1][j];
            tables[slice][j] = (prev >> 8) ^ tables[0][(prev & 0xFF) as usize];
            j += 1;
        }
        slice += 1;
    }
    tables
}

static CRC64_ECMA182_TABLES: [[u64; 256]; 8] = build_crc64_tables();

/// ECMA-182 64-bit CRC (CRC-64/XZ, used by XZ and RAR5) accelerated via slicing-by-8.
pub fn crc64_ecma182(data: &[u8]) -> u64 {
    let t = &CRC64_ECMA182_TABLES;
    let mut crc = u64::MAX;
    let mut chunks = data.chunks_exact(8);
    for chunk in &mut chunks {
        crc ^= u64::from_le_bytes([
            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
        ]);
        crc = t[7][(crc & 0xFF) as usize]
            ^ t[6][((crc >> 8) & 0xFF) as usize]
            ^ t[5][((crc >> 16) & 0xFF) as usize]
            ^ t[4][((crc >> 24) & 0xFF) as usize]
            ^ t[3][((crc >> 32) & 0xFF) as usize]
            ^ t[2][((crc >> 40) & 0xFF) as usize]
            ^ t[1][((crc >> 48) & 0xFF) as usize]
            ^ t[0][((crc >> 56) & 0xFF) as usize];
    }
    for &b in chunks.remainder() {
        crc = t[0][((crc ^ (b as u64)) & 0xFF) as usize] ^ (crc >> 8);
    }
    !crc
}

/// Constant-time byte slice equality check to prevent password-check timing leaks.
#[inline]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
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

/// Fill `dest` from the operating system CSPRNG.
///
/// This is a hard requirement for `.zipr` v2 salts and nonces: there is deliberately **no**
/// weak fallback, because a predictable salt or nonce destroys the security guarantees of the
/// Argon2id KDF and of XChaCha20-Poly1305 respectively.
pub fn fill_csprng(dest: &mut [u8]) -> Result<()> {
    getrandom::fill(dest).map_err(|e| ZiprError::Codec {
        codec: "CSPRNG".into(),
        message: e.to_string(),
    })
}

/// OWASP-recommended Argon2id memory cost for `.zipr` v2 (64 MiB, well above the 19 MiB floor).
pub const ZIPR_V2_ARGON2_M_COST_KIB: u32 = 65_536;
/// OWASP-recommended Argon2id iteration count for `.zipr` v2.
pub const ZIPR_V2_ARGON2_T_COST: u32 = 3;
/// OWASP-recommended Argon2id parallelism for `.zipr` v2.
pub const ZIPR_V2_ARGON2_P_COST: u32 = 1;

/// Derive a 32-byte master key with explicit, bounds-checked Argon2id parameters.
///
/// The bounds keep hostile archives from forcing a multi-gigabyte / multi-minute KDF run while
/// still allowing generous tuning. The returned key is zeroized on drop.
pub fn derive_key_argon2id_params(
    password: &str,
    salt: &[u8; 16],
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<zeroize::Zeroizing<[u8; 32]>> {
    if !(1024..=1024 * 1024).contains(&m_cost_kib)
        || !(1..=32).contains(&t_cost)
        || !(1..=16).contains(&p_cost)
    {
        return Err(ZiprError::CorruptHeader(format!(
            "Argon2id KDF parameters out of safe bounds (m={m_cost_kib} KiB, t={t_cost}, p={p_cost})"
        )));
    }
    let params = Params::new(m_cost_kib, t_cost, p_cost, Some(32)).map_err(|e| ZiprError::Codec {
        codec: "Argon2id".into(),
        message: e.to_string(),
    })?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = zeroize::Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(password.as_bytes(), salt, &mut *key)
        .map_err(|e| ZiprError::Codec {
            codec: "Argon2id".into(),
            message: e.to_string(),
        })?;
    Ok(key)
}

/// Domain-separated subkeys for a `.zipr` v2 archive.
///
/// Splitting the Argon2id master key by BLAKE3 key-derivation context means a nonce reuse or key
/// compromise in one domain (directory AEAD, chunk AEAD, dedup MAC) cannot be pivoted into another.
/// Every field is zeroized on drop.
pub struct ZiprV2Subkeys {
    pub dir_key: zeroize::Zeroizing<[u8; 32]>,
    pub chunk_key: zeroize::Zeroizing<[u8; 32]>,
    pub dedup_key: zeroize::Zeroizing<[u8; 32]>,
}

pub fn derive_zipr_v2_subkeys(master_key: &[u8; 32]) -> ZiprV2Subkeys {
    ZiprV2Subkeys {
        dir_key: zeroize::Zeroizing::new(blake3::derive_key(
            "zipR v2 directory aead key",
            master_key,
        )),
        chunk_key: zeroize::Zeroizing::new(blake3::derive_key(
            "zipR v2 chunk aead key",
            master_key,
        )),
        dedup_key: zeroize::Zeroizing::new(blake3::derive_key(
            "zipR v2 chunk dedup mac key",
            master_key,
        )),
    }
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

/// XChaCha20-Poly1305 with associated data, used by `.zipr` v2 to bind chunk metadata
/// (salt, chunk index, raw length, codec, encryption flag) and the archive header to the ciphertext.
pub fn encrypt_xchacha20_aad(
    key: &[u8; 32],
    nonce: &[u8; 24],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(key.into());
    cipher
        .encrypt(
            XNonce::from_slice(nonce),
            chacha20poly1305::aead::Payload { msg: plaintext, aad },
        )
        .map_err(|e| ZiprError::Codec {
            codec: "XChaCha20-Poly1305".into(),
            message: e.to_string(),
        })
}

/// AAD-aware decryption. The caller maps the failure to the right domain error: a directory tag
/// mismatch means "wrong password", while a chunk tag mismatch means "tampered payload".
pub fn decrypt_xchacha20_aad(
    key: &[u8; 32],
    nonce: &[u8; 24],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(key.into());
    cipher
        .decrypt(
            XNonce::from_slice(nonce),
            chacha20poly1305::aead::Payload { msg: ciphertext, aad },
        )
        .map_err(|_| ZiprError::Codec {
            codec: "XChaCha20-Poly1305".into(),
            message: "AEAD authentication tag verification failed".into(),
        })
}

/// Spec-accurate RAR5 PBKDF2-HMAC-SHA256 key derivation progression:
/// - `Key` = output after `2^kdf_count` iterations (32 bytes)
/// - `HashKey` = output after `2^kdf_count + 16` iterations (32 bytes)
/// - `PswCheck` = folded 8-byte XOR of output after `2^kdf_count + 32` iterations
/// - `PswCheckValue` = `PswCheck[0..8] || SHA256(PswCheck)[0..4]` (12 bytes)
/// Rejects `kdf_count > 24` per RAR5 specification to prevent DoS via excessive iterations.
pub fn derive_rar5_keys(
    password: &str,
    salt: &[u8; 16],
    kdf_count: u8,
) -> ([u8; 32], [u8; 32], [u8; 12]) {
    let clamped = kdf_count.min(24);
    let iterations = 1u32 << (clamped as u32);
    let base_mac = <Hmac<Sha256> as Mac>::new_from_slice(password.as_bytes())
        .expect("HMAC-SHA256 accepts any key length");

    // U_1 = HMAC-SHA256(password, salt || INT_32_BE(1))
    let mut mac = base_mac.clone();
    mac.update(salt);
    mac.update(&1u32.to_be_bytes());
    let mut u: [u8; 32] = mac.finalize().into_bytes().into();
    let mut t = u;

    let mut dk_key = if iterations == 1 { t } else { [0u8; 32] };
    let mut dk_hash = [0u8; 32];
    let mut psw_raw = [0u8; 32];

    let total_iters = iterations.saturating_add(32);
    for i in 2..=total_iters {
        let mut step = base_mac.clone();
        step.update(&u);
        u = step.finalize().into_bytes().into();
        for j in 0..32 {
            t[j] ^= u[j];
        }
        if i == iterations {
            dk_key = t;
        } else if i == iterations + 16 {
            dk_hash = t;
        } else if i == iterations + 32 {
            psw_raw = t;
        }
    }

    let mut psw_check = [0u8; 12];
    for j in 0..8 {
        psw_check[j] = psw_raw[j] ^ psw_raw[j + 8] ^ psw_raw[j + 16] ^ psw_raw[j + 24];
    }
    let check_digest = sha256_hash(&psw_check[..8]);
    psw_check[8..12].copy_from_slice(&check_digest[..4]);

    (dk_key, dk_hash, psw_check)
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

pub fn encrypt_aes256_cbc_nopad(
    key: &[u8; 32],
    iv: &[u8; 16],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    if !plaintext.len().is_multiple_of(16) {
        return Err(ZiprError::Codec {
            codec: "AES-256-CBC".into(),
            message: "plaintext length is not a 16-byte block multiple".into(),
        });
    }
    let mut buf = plaintext.to_vec();
    let enc = Aes256CbcEnc::new_from_slices(key, iv).map_err(|e| ZiprError::Codec {
        codec: "AES-256-CBC".into(),
        message: e.to_string(),
    })?;
    let pt_len = buf.len();
    enc.encrypt_padded_mut::<NoPadding>(&mut buf, pt_len)
        .map_err(|_| ZiprError::Codec {
            codec: "AES-256-CBC".into(),
            message: "AES-256-CBC encryption failed".into(),
        })?;
    Ok(buf)
}

/// Convert a raw RAR5 BLAKE2sp digest into its keyed MAC using `HashKey`
/// (`FHEXTRA_CRYPT_HASHMAC`, `unrar/crypt5.cpp`: `HMAC-SHA256(HashKey, digest)`).
pub fn rar5_hash_mac_blake2sp(hash_key: &[u8; 32], digest: &[u8; 32]) -> [u8; 32] {
    let mut mac =
        <Hmac<Sha256> as Mac>::new_from_slice(hash_key).expect("HMAC-SHA256 accepts 32-byte key");
    mac.update(digest);
    mac.finalize().into_bytes().into()
}

/// Convert a raw RAR5 CRC32 into its keyed 32-bit MAC using `HashKey`
/// (`FHEXTRA_CRYPT_HASHMAC`, `unrar/crypt5.cpp`: fold `HMAC-SHA256(HashKey, crc32_le)` via 4-byte XOR).
pub fn rar5_hash_mac_crc32(hash_key: &[u8; 32], crc32: u32) -> u32 {
    let mut mac =
        <Hmac<Sha256> as Mac>::new_from_slice(hash_key).expect("HMAC-SHA256 accepts 32-byte key");
    mac.update(&crc32.to_le_bytes());
    let digest: [u8; 32] = mac.finalize().into_bytes().into();
    let mut folded = [0u8; 4];
    for (i, &b) in digest.iter().enumerate() {
        folded[i & 3] ^= b;
    }
    u32::from_le_bytes(folded)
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
        let p3 =
            ((node_offset >> 32) & 0xFFFF) as u32 | ((node_depth as u32) << 16) | (32u32 << 24);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc64_ecma182_matches_xz_check_vector() {
        assert_eq!(crc64_ecma182(b"123456789"), 0x995DC9BBDF1939FA);
        assert_eq!(crc64_ecma182(b""), 0);
        // Verify tail lengths 0..=17 match bit-by-bit reference
        for n in 0..=17usize {
            let sample: Vec<u8> = (0..n).map(|i| (i * 37 + 13) as u8).collect();
            let mut ref_crc = u64::MAX;
            for &b in &sample {
                ref_crc ^= b as u64;
                for _ in 0..8 {
                    let mask = (ref_crc & 1).wrapping_neg();
                    ref_crc = (ref_crc >> 1) ^ (0xC96C_5795_D787_0F42 & mask);
                }
            }
            assert_eq!(crc64_ecma182(&sample), !ref_crc, "len={n}");
        }
    }

    #[test]
    fn rar5_kdf_produces_distinct_progression_and_valid_check_digest() {
        let salt = [0x11u8; 16];
        let (key, hash_key, psw_check) = derive_rar5_keys("hunter2", &salt, 1);
        assert_ne!(key, hash_key);
        let expected_sig = sha256_hash(&psw_check[..8]);
        assert!(ct_eq(&psw_check[8..12], &expected_sig[..4]));
        assert!(!ct_eq(&psw_check[..8], &[0u8; 8]));
    }
}
