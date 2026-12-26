use aes::{Aes128, Aes256};
use argon2::{Algorithm, Argon2, Params, Version};
use cbc::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit, block_padding::NoPadding};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit},
};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use zipr_core::{Result, ZiprError};

type Aes128CbcDec = cbc::Decryptor<Aes128>;
type Aes128CbcEnc = cbc::Encryptor<Aes128>;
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

/// ECMA-182 64-bit CRC (CRC-64/XZ, used by XZ and RAR5) streaming hasher.
#[derive(Clone, Debug)]
pub struct Crc64Hasher {
    crc: u64,
}

impl Default for Crc64Hasher {
    fn default() -> Self {
        Self::new()
    }
}

impl Crc64Hasher {
    pub fn new() -> Self {
        Self { crc: u64::MAX }
    }

    pub fn update(&mut self, data: &[u8]) {
        let t = &CRC64_ECMA182_TABLES;
        let mut crc = self.crc;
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
        self.crc = crc;
    }

    pub fn finalize(self) -> u64 {
        !self.crc
    }
}

/// ECMA-182 64-bit CRC (CRC-64/XZ, used by XZ and RAR5) accelerated via slicing-by-8.
pub fn crc64_ecma182(data: &[u8]) -> u64 {
    let mut hasher = Crc64Hasher::new();
    hasher.update(data);
    hasher.finalize()
}

pub fn sha1_hash(data: &[u8]) -> [u8; 20] {
    use sha1::Digest as _;
    let mut hasher = sha1::Sha1::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Incremental streaming SHA-1 / SHA-256 hasher for container checksum verification
/// without buffering whole files in memory.
pub enum StreamingDigest {
    Sha1(sha1::Sha1),
    Sha256(sha2::Sha256),
}

impl StreamingDigest {
    pub fn sha1() -> Self {
        Self::Sha1(<sha1::Sha1 as sha1::Digest>::new())
    }

    pub fn sha256() -> Self {
        Self::Sha256(<sha2::Sha256 as sha2::Digest>::new())
    }

    pub fn update(&mut self, data: &[u8]) {
        match self {
            Self::Sha1(h) => sha1::Digest::update(h, data),
            Self::Sha256(h) => sha2::Digest::update(h, data),
        }
    }

    pub fn finalize_hex(self) -> String {
        match self {
            Self::Sha1(h) => hex_lower(&sha1::Digest::finalize(h)),
            Self::Sha256(h) => hex_lower(&sha2::Digest::finalize(h)),
        }
    }
}

/// Complete digest bundle produced by a single streaming pass (`zipr hash`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DigestSet {
    pub bytes: u64,
    pub crc32: u32,
    pub crc64: u64,
    pub sha1: [u8; 20],
    pub sha256: [u8; 32],
    pub blake3: [u8; 32],
    pub blake2sp: [u8; 32],
}

/// Format a byte slice as lowercase hexadecimal.
pub fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// Selector for single-algorithm streaming hashing (`hash_reader_single`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashAlgorithm {
    All,
    Crc32,
    Crc64,
    Sha1,
    Sha256,
    Blake3,
    Blake2sp,
}

/// Compute either all 6 digests (when `algo == HashAlgorithm::All`) or only the requested digest
/// in a single streaming pass. Uncomputed fields are zeroed.
pub fn hash_reader_single<R: std::io::Read>(
    reader: &mut R,
    algo: HashAlgorithm,
) -> std::io::Result<DigestSet> {
    if algo == HashAlgorithm::All {
        return hash_reader_all(reader);
    }
    let mut bytes = 0u64;
    let mut buf = vec![0u8; 256 * 1024];
    let mut out = DigestSet {
        bytes: 0,
        crc32: 0,
        crc64: 0,
        sha1: [0u8; 20],
        sha256: [0u8; 32],
        blake3: [0u8; 32],
        blake2sp: [0u8; 32],
    };

    match algo {
        HashAlgorithm::Crc32 => {
            let mut h = crc32fast::Hasher::new();
            loop {
                let n = reader.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                bytes = bytes.saturating_add(n as u64);
                h.update(&buf[..n]);
            }
            out.crc32 = h.finalize();
        }
        HashAlgorithm::Crc64 => {
            let mut h = Crc64Hasher::new();
            loop {
                let n = reader.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                bytes = bytes.saturating_add(n as u64);
                h.update(&buf[..n]);
            }
            out.crc64 = h.finalize();
        }
        HashAlgorithm::Sha1 => {
            let mut h = <sha1::Sha1 as sha1::Digest>::new();
            loop {
                let n = reader.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                bytes = bytes.saturating_add(n as u64);
                sha1::Digest::update(&mut h, &buf[..n]);
            }
            out.sha1 = sha1::Digest::finalize(h).into();
        }
        HashAlgorithm::Sha256 => {
            let mut h = Sha256::new();
            loop {
                let n = reader.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                bytes = bytes.saturating_add(n as u64);
                h.update(&buf[..n]);
            }
            out.sha256 = h.finalize().into();
        }
        HashAlgorithm::Blake3 => {
            let mut h = blake3::Hasher::new();
            loop {
                let n = reader.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                bytes = bytes.saturating_add(n as u64);
                h.update(&buf[..n]);
            }
            out.blake3 = *h.finalize().as_bytes();
        }
        HashAlgorithm::Blake2sp => {
            let mut h = Blake2spHasher::new();
            loop {
                let n = reader.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                bytes = bytes.saturating_add(n as u64);
                h.update(&buf[..n]);
            }
            out.blake2sp = h.finalize();
        }
        HashAlgorithm::All => unreachable!(),
    }
    out.bytes = bytes;
    Ok(out)
}

/// Compute CRC32, ECMA-182 CRC64, SHA-1, SHA-256, BLAKE3, and BLAKE2sp in one streaming pass.
pub fn hash_reader_all<R: std::io::Read>(reader: &mut R) -> std::io::Result<DigestSet> {
    let mut crc32 = crc32fast::Hasher::new();
    let mut crc64 = Crc64Hasher::new();
    let mut sha1 = <sha1::Sha1 as sha1::Digest>::new();
    let mut sha256 = Sha256::new();
    let mut blake3 = blake3::Hasher::new();
    let mut blake2sp = Blake2spHasher::new();
    let mut bytes = 0u64;
    let mut buf = vec![0u8; 256 * 1024];

    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let chunk = &buf[..n];
        bytes = bytes.saturating_add(n as u64);
        crc32.update(chunk);
        crc64.update(chunk);
        sha1::Digest::update(&mut sha1, chunk);
        sha256.update(chunk);
        blake3.update(chunk);
        blake2sp.update(chunk);
    }

    Ok(DigestSet {
        bytes,
        crc32: crc32.finalize(),
        crc64: crc64.finalize(),
        sha1: sha1::Digest::finalize(sha1).into(),
        sha256: sha256.finalize().into(),
        blake3: *blake3.finalize().as_bytes(),
        blake2sp: blake2sp.finalize(),
    })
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
/// Maximum accepted Argon2id memory cost in KiB for untrusted `.zipr` v2 headers (128 MiB).
pub const ZIPR_V2_ARGON2_MAX_M_COST_KIB: u32 = 128 * 1024;
/// Maximum accepted Argon2id iteration count for untrusted `.zipr` v2 headers.
pub const ZIPR_V2_ARGON2_MAX_T_COST: u32 = 8;
/// Maximum accepted Argon2id parallelism for untrusted `.zipr` v2 headers.
pub const ZIPR_V2_ARGON2_MAX_P_COST: u32 = 4;
/// Maximum combined Argon2id work (`m_cost_kib * t_cost`, 512 MiB-passes) for untrusted headers.
pub const ZIPR_V2_ARGON2_MAX_WORK_KIB_PASSES: u64 = 512 * 1024;

/// Derive a 32-byte master key with explicit, bounds-checked Argon2id parameters.
///
/// The bounds keep hostile archives from forcing excessive memory/CPU KDF runs while
/// still allowing reasonable tuning above the v2 defaults. The returned key is zeroized on drop.
pub fn derive_key_argon2id_params(
    password: &str,
    salt: &[u8; 16],
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<zeroize::Zeroizing<[u8; 32]>> {
    let work = u64::from(m_cost_kib).saturating_mul(u64::from(t_cost));
    if !(1024..=ZIPR_V2_ARGON2_MAX_M_COST_KIB).contains(&m_cost_kib)
        || !(1..=ZIPR_V2_ARGON2_MAX_T_COST).contains(&t_cost)
        || !(1..=ZIPR_V2_ARGON2_MAX_P_COST).contains(&p_cost)
        || work > ZIPR_V2_ARGON2_MAX_WORK_KIB_PASSES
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
) -> Result<([u8; 32], [u8; 32], [u8; 12])> {
    if kdf_count > 24 {
        return Err(ZiprError::CorruptHeader(format!(
            "RAR5 KDF iteration count {kdf_count} exceeds spec maximum 24"
        )));
    }
    let iterations = 1u32 << (kdf_count as u32);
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

    Ok((dk_key, dk_hash, psw_check))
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

/// Derive the 16-byte AES-128 key and 16-byte IV for RAR3/RAR4 encryption (`LHD_SALT`).
///
/// Matches the public RAR3/RAR4 KDF specification:
/// - `raw = UTF-16LE(password) || salt[0..8]`
/// - `0x40000` (262,144) iterative SHA-1 updates feeding `raw || round_u24_le`
/// - At every `0x4000` boundary (`i % 0x4000 == 0`), capture `digest[19]` (LSB of SHA-1 `H4`)
///   as `iv[i / 0x4000]`
/// - Final AES-128 key = first 4 SHA-1 32-bit digest words written in little-endian byte order
///
/// Both buffers are wrapped in [`zeroize::Zeroizing`] so key material is wiped on drop.
pub fn derive_rar4_aes128_key_iv(
    password: &str,
    salt: &[u8; 8],
) -> (zeroize::Zeroizing<[u8; 16]>, zeroize::Zeroizing<[u8; 16]>) {
    const HASH_ROUNDS: usize = 0x40000;
    const IV_STEP: usize = HASH_ROUNDS / 16; // 0x4000

    // Encode password as UTF-16LE followed by the 8-byte RAR4 salt.
    let mut material = zeroize::Zeroizing::new(Vec::with_capacity(password.len() * 2 + 8));
    for cu in password.encode_utf16() {
        material.extend_from_slice(&cu.to_le_bytes());
    }
    material.extend_from_slice(salt);

    let mut hasher = <sha1::Sha1 as sha1::Digest>::new();
    let mut iv = zeroize::Zeroizing::new([0u8; 16]);

    for i in 0..HASH_ROUNDS {
        sha1::Digest::update(&mut hasher, material.as_slice());
        let ctr = [
            (i & 0xFF) as u8,
            ((i >> 8) & 0xFF) as u8,
            ((i >> 16) & 0xFF) as u8,
        ];
        sha1::Digest::update(&mut hasher, ctr);
        if i % IV_STEP == 0 {
            let snap = sha1::Digest::finalize(hasher.clone());
            // SHA-1 digest[19] is the least-significant byte of big-endian word H4.
            iv[i / IV_STEP] = snap[19];
        }
    }

    let final_digest = sha1::Digest::finalize(hasher);
    let mut key = zeroize::Zeroizing::new([0u8; 16]);
    for word_idx in 0..4 {
        let base = word_idx * 4;
        let word = u32::from_be_bytes([
            final_digest[base],
            final_digest[base + 1],
            final_digest[base + 2],
            final_digest[base + 3],
        ]);
        key[base..base + 4].copy_from_slice(&word.to_le_bytes());
    }

    (key, iv)
}

/// Decrypt a RAR3/RAR4 AES-128-CBC ciphertext buffer using the archive entry's 8-byte salt.
///
/// The ciphertext must be a non-empty multiple of 16 bytes (or empty for 0-byte entries).
pub fn decrypt_rar4_aes128_cbc(
    ciphertext: &[u8],
    password: &str,
    salt: &[u8; 8],
) -> Result<Vec<u8>> {
    if ciphertext.is_empty() {
        return Ok(Vec::new());
    }
    if !ciphertext.len().is_multiple_of(16) {
        return Err(ZiprError::Codec {
            codec: "RAR4-AES128".into(),
            message: format!(
                "encrypted RAR4 payload length ({}) is not a 16-byte block multiple",
                ciphertext.len()
            ),
        });
    }
    let (key, iv) = derive_rar4_aes128_key_iv(password, salt);
    let mut buf = ciphertext.to_vec();
    let dec = Aes128CbcDec::new_from_slices(&*key, &*iv).map_err(|e| ZiprError::Codec {
        codec: "RAR4-AES128".into(),
        message: e.to_string(),
    })?;
    dec.decrypt_padded_mut::<NoPadding>(&mut buf)
        .map_err(|_| ZiprError::InvalidPassword)?;
    Ok(buf)
}

/// Encrypt a RAR3/RAR4 AES-128-CBC payload (zero-padding to a 16-byte block boundary).
pub fn encrypt_rar4_aes128_cbc(
    plaintext: &[u8],
    password: &str,
    salt: &[u8; 8],
) -> Result<Vec<u8>> {
    if plaintext.is_empty() {
        return Ok(Vec::new());
    }
    let (key, iv) = derive_rar4_aes128_key_iv(password, salt);
    let padded_len = plaintext
        .len()
        .checked_add(15)
        .map(|v| v & !15)
        .ok_or_else(|| ZiprError::Codec {
            codec: "RAR4-AES128".into(),
            message: "RAR4 plaintext length overflow".into(),
        })?;
    let mut buf = vec![0u8; padded_len];
    buf[..plaintext.len()].copy_from_slice(plaintext);
    let enc = Aes128CbcEnc::new_from_slices(&*key, &*iv).map_err(|e| ZiprError::Codec {
        codec: "RAR4-AES128".into(),
        message: e.to_string(),
    })?;
    enc.encrypt_padded_mut::<NoPadding>(&mut buf, padded_len)
        .map_err(|_| ZiprError::Codec {
            codec: "RAR4-AES128".into(),
            message: "RAR4 AES-128-CBC encryption failed".into(),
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

/// Streaming RFC 7693 8-way BLAKE2sp hasher matching `blake2sp_hash` across any chunking.
pub struct Blake2spHasher {
    leaf_states: [Blake2sState; 8],
    stripe: usize,
    block: [u8; 64],
    block_len: usize,
}

impl Default for Blake2spHasher {
    fn default() -> Self {
        Self::new()
    }
}

impl Blake2spHasher {
    pub fn new() -> Self {
        let leaf_states = std::array::from_fn(|node_offset| {
            Blake2sState::new(32, 8, 2, node_offset as u64, 0, node_offset == 7)
        });
        Self {
            leaf_states,
            stripe: 0,
            block: [0u8; 64],
            block_len: 0,
        }
    }

    pub fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            let take = (64 - self.block_len).min(input.len());
            self.block[self.block_len..self.block_len + take].copy_from_slice(&input[..take]);
            self.block_len += take;
            input = &input[take..];
            if self.block_len == 64 {
                self.leaf_states[self.stripe % 8].update(&self.block);
                self.stripe = self.stripe.wrapping_add(1);
                self.block_len = 0;
            }
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        if self.block_len > 0 {
            let tail = self.block;
            self.leaf_states[self.stripe % 8].update(&tail[..self.block_len]);
        }
        let leaves = self.leaf_states.map(|s| s.finalize());
        let mut root = Blake2sState::new(32, 8, 2, 0, 1, true);
        for leaf in &leaves {
            root.update(leaf);
        }
        root.finalize()
    }
}

/// Pure-Rust clean-room BLAKE2s (RFC 7693) + 8-way BLAKE2sp used by RAR5 integrity checksums.
pub fn blake2sp_hash(data: &[u8]) -> [u8; 32] {
    let mut hasher = Blake2spHasher::new();
    hasher.update(data);
    hasher.finalize()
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

/// Streaming WinZip AE-2 (AES-256-CTR + HMAC-SHA1-80) encryptor per the WinZip AES specification.
///
/// Key derivation uses PBKDF2-HMAC-SHA1 (1,000 iterations) to derive a 32-byte AES-256 key,
/// 32-byte HMAC-SHA1 key, and 2-byte password verification value. Counter blocks are 128-bit
/// little-endian integers starting at `1`.
pub struct WinZipAes256Encryptor {
    salt: [u8; 16],
    pw_verify: [u8; 2],
    cipher: Aes256,
    mac: Hmac<sha1::Sha1>,
    nonce_ctr: [u8; 16],
    keystream: [u8; 16],
    ks_pos: usize,
}

impl WinZipAes256Encryptor {
    /// Create a new WinZip AE-2 AES-256 encryptor using a fresh CSPRNG 16-byte salt.
    pub fn new(password: &str) -> Result<Self> {
        if password.is_empty() {
            return Err(ZiprError::Codec {
                codec: "ZIP-AES256".into(),
                message: "password cannot be empty for WinZip AES-256 encryption".into(),
            });
        }
        let mut salt = [0u8; 16];
        fill_csprng(&mut salt)?;
        Ok(Self::with_salt(password.as_bytes(), salt))
    }

    /// Create a WinZip AE-2 AES-256 encryptor with an explicit 16-byte salt.
    pub fn with_salt(password: &[u8], salt: [u8; 16]) -> Self {
        use zeroize::Zeroize;
        let mut dk = [0u8; 66];
        pbkdf2::pbkdf2_hmac::<sha1::Sha1>(password, &salt, 1_000, &mut dk);
        let cipher = <Aes256 as aes::cipher::KeyInit>::new_from_slice(&dk[0..32])
            .expect("32-byte AES-256 key");
        let mac = <Hmac<sha1::Sha1> as Mac>::new_from_slice(&dk[32..64])
            .expect("HMAC-SHA1 accepts 32-byte key");
        let pw_verify = [dk[64], dk[65]];
        dk.zeroize();

        let mut nonce_ctr = [0u8; 16];
        nonce_ctr[0] = 1;
        Self {
            salt,
            pw_verify,
            cipher,
            mac,
            nonce_ctr,
            keystream: [0u8; 16],
            ks_pos: 16,
        }
    }

    /// Returns the 16-byte random salt written before the encrypted payload.
    pub fn salt(&self) -> &[u8; 16] {
        &self.salt
    }

    /// Returns the 2-byte password verification value written immediately after the salt.
    pub fn pw_verify(&self) -> &[u8; 2] {
        &self.pw_verify
    }

    /// Encrypts `data` in place with AES-256-CTR (WinZip LE counter) and feeds the resulting
    /// ciphertext into the HMAC-SHA1 accumulator.
    pub fn encrypt_in_place(&mut self, data: &mut [u8]) {
        use aes::cipher::{BlockEncrypt, generic_array::GenericArray};
        for byte in data.iter_mut() {
            if self.ks_pos == 16 {
                let mut block = GenericArray::clone_from_slice(&self.nonce_ctr);
                self.cipher.encrypt_block(&mut block);
                self.keystream.copy_from_slice(&block);
                for ctr_byte in &mut self.nonce_ctr {
                    let (next, carry) = ctr_byte.overflowing_add(1);
                    *ctr_byte = next;
                    if !carry {
                        break;
                    }
                }
                self.ks_pos = 0;
            }
            *byte ^= self.keystream[self.ks_pos];
            self.ks_pos += 1;
        }
        self.mac.update(data);
    }

    /// Consumes the encryptor and returns the truncated 10-byte HMAC-SHA1-80 authentication tag.
    pub fn finalize_auth_tag(self) -> [u8; 10] {
        let full = self.mac.clone().finalize().into_bytes();
        let mut tag = [0u8; 10];
        tag.copy_from_slice(&full[..10]);
        tag
    }
}

impl Drop for WinZipAes256Encryptor {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.salt.zeroize();
        self.pw_verify.zeroize();
        self.nonce_ctr.zeroize();
        self.keystream.zeroize();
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
        let (key, hash_key, psw_check) = derive_rar5_keys("hunter2", &salt, 1).unwrap();
        assert_ne!(key, hash_key);
        let expected_sig = sha256_hash(&psw_check[..8]);
        assert!(ct_eq(&psw_check[8..12], &expected_sig[..4]));
        assert!(!ct_eq(&psw_check[..8], &[0u8; 8]));
    }

    #[test]
    fn rar5_kdf_rejects_kdf_count_above_spec_max() {
        let salt = [0x22u8; 16];
        for bad in [25u8, 32, u8::MAX] {
            let err = derive_rar5_keys("hunter2", &salt, bad).unwrap_err();
            assert!(
                matches!(err, ZiprError::CorruptHeader(_)),
                "kdf_count={bad} expected CorruptHeader, got {err:?}"
            );
        }
    }

    #[test]
    fn argon2id_params_reject_dos_ceilings_and_allow_defaults() {
        // Default v2 parameters must remain within the tightened acceptance bounds.
        const _: () = assert!(ZIPR_V2_ARGON2_M_COST_KIB <= ZIPR_V2_ARGON2_MAX_M_COST_KIB);
        const _: () = assert!(ZIPR_V2_ARGON2_T_COST <= ZIPR_V2_ARGON2_MAX_T_COST);
        const _: () = assert!(ZIPR_V2_ARGON2_P_COST <= ZIPR_V2_ARGON2_MAX_P_COST);
        const _: () = assert!(
            (ZIPR_V2_ARGON2_M_COST_KIB as u64) * (ZIPR_V2_ARGON2_T_COST as u64)
                <= ZIPR_V2_ARGON2_MAX_WORK_KIB_PASSES
        );

        let salt = [0x33u8; 16];
        for (m, t, p) in [
            (256 * 1024, 32, 16), // audit PoC
            (128 * 1024 + 1, 1, 1),
            (64 * 1024, 9, 1),
            (64 * 1024, 1, 5),
            (128 * 1024, 8, 1), // exceeds combined 512 MiB-pass bound
            (512, 1, 1),
            (4096, 0, 1),
            (4096, 1, 0),
        ] {
            let err = derive_key_argon2id_params("pw", &salt, m, t, p).unwrap_err();
            assert!(
                matches!(err, ZiprError::CorruptHeader(_)),
                "params ({m}, {t}, {p}) expected CorruptHeader, got {err:?}"
            );
        }

        assert!(derive_key_argon2id_params("pw", &salt, 4096, 1, 1).is_ok());
    }

    #[test]
    fn streaming_hashers_match_oneshot_across_chunk_boundaries() {
        let sample: Vec<u8> = (0..1037usize).map(|i| ((i * 73 + 19) & 0xFF) as u8).collect();
        for chunk_size in [1usize, 7, 63, 64, 65, 513, sample.len()] {
            let mut c64 = Crc64Hasher::new();
            let mut b2sp = Blake2spHasher::new();
            for chunk in sample.chunks(chunk_size) {
                c64.update(chunk);
                b2sp.update(chunk);
            }
            assert_eq!(c64.finalize(), crc64_ecma182(&sample), "crc64 chunk={chunk_size}");
            assert_eq!(b2sp.finalize(), blake2sp_hash(&sample), "blake2sp chunk={chunk_size}");
        }

        let mut cursor = std::io::Cursor::new(&sample);
        let digests = hash_reader_all(&mut cursor).unwrap();
        assert_eq!(digests.bytes, sample.len() as u64);
        assert_eq!(digests.crc32, crc32_hash(&sample));
        assert_eq!(digests.crc64, crc64_ecma182(&sample));
        assert_eq!(digests.sha1, sha1_hash(&sample));
        assert_eq!(digests.sha256, sha256_hash(&sample));
        assert_eq!(digests.blake3, blake3_hash(&sample));
        assert_eq!(digests.blake2sp, blake2sp_hash(&sample));
        assert_eq!(
            hex_lower(&digests.sha256).len(),
            64
        );
    }

    #[test]
    fn winzip_aes256_encryptor_is_chunk_invariant_and_symmetric() {
        let sample: Vec<u8> = (0..1000usize).map(|i| ((i * 53 + 7) & 0xFF) as u8).collect();
        let salt = [0x42u8; 16];

        let mut oneshot = WinZipAes256Encryptor::with_salt(b"hunter2", salt);
        let mut ct_oneshot = sample.clone();
        oneshot.encrypt_in_place(&mut ct_oneshot);
        let pw_verify_1 = *oneshot.pw_verify();
        let tag_1 = oneshot.finalize_auth_tag();

        let mut chunked = WinZipAes256Encryptor::with_salt(b"hunter2", salt);
        let mut ct_chunked = sample.clone();
        let mut off = 0usize;
        for step in [1usize, 3, 15, 16, 17, 64, 200, 1000] {
            if off >= ct_chunked.len() {
                break;
            }
            let end = (off + step).min(ct_chunked.len());
            chunked.encrypt_in_place(&mut ct_chunked[off..end]);
            off = end;
        }
        assert_eq!(*chunked.pw_verify(), pw_verify_1);
        assert_eq!(chunked.finalize_auth_tag(), tag_1);
        assert_eq!(ct_chunked, ct_oneshot);
        assert_ne!(ct_oneshot, sample);

        // CTR keystream XOR is symmetric: encrypting ciphertext with same salt restores plaintext.
        let mut dec = WinZipAes256Encryptor::with_salt(b"hunter2", salt);
        dec.encrypt_in_place(&mut ct_oneshot);
        assert_eq!(ct_oneshot, sample);
        assert!(WinZipAes256Encryptor::new("").is_err());
    }

    #[test]
    fn rar4_aes128_cbc_roundtrip_and_wrong_password() {
        let salt = [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0];
        let pt = b"Hello RAR4 AES-128-CBC world!";
        let ct = encrypt_rar4_aes128_cbc(pt, "s3cr3t-pw", &salt).unwrap();
        assert_eq!(ct.len(), 32);
        assert_ne!(&ct[..pt.len()], &pt[..]);

        let dec = decrypt_rar4_aes128_cbc(&ct, "s3cr3t-pw", &salt).unwrap();
        assert_eq!(&dec[..pt.len()], &pt[..]);
        assert!(dec[pt.len()..].iter().all(|&b| b == 0));

        let wrong = decrypt_rar4_aes128_cbc(&ct, "wrong-pw", &salt).unwrap();
        assert_ne!(&wrong[..pt.len()], &pt[..]);

        assert!(decrypt_rar4_aes128_cbc(&[0u8; 15], "pw", &salt).is_err());
        assert_eq!(decrypt_rar4_aes128_cbc(&[], "pw", &salt).unwrap(), Vec::<u8>::new());
    }
}
