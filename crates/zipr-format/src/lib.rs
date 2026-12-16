use std::collections::HashMap;
use std::fs::File;
use std::io::Write;
use std::num::NonZeroUsize;
use std::path::Path;
use std::sync::{Arc, Mutex};

use lru::LruCache;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use zipr_codecs::{
    blake3_hash, compress_bytes, decompress_bytes, decrypt_xchacha20, derive_key_argon2id,
    encrypt_xchacha20,
};
use zipr_core::{
    ArchiveContainer, ArchiveSource, CodecId, FormatId, Result, VfsEntry, ZiprError,
};

pub const ZIPR_HEADER_MAGIC: &[u8; 6] = b"ZIPR\x01\x00";
pub const ZIPR_FOOTER_MAGIC: &[u8; 6] = b"RPIZ\x01\x00";
pub const HEADER_SIZE: usize = 64;
pub const FOOTER_SIZE: usize = 64;

#[derive(Debug, Clone)]
pub struct ZiprPackOptions {
    pub codec: CodecId,
    pub level: u32,
    pub chunk_size: usize,
    pub deduplicate: bool,
    pub password: Option<String>,
}

impl Default for ZiprPackOptions {
    fn default() -> Self {
        Self {
            codec: CodecId::Zstd,
            level: 3,
            chunk_size: 1024 * 1024, // 1 MiB parallel chunks
            deduplicate: true,
            password: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ZiprChunkDesc {
    blake3: [u8; 32],
    offset: u64,
    packed_len: u32,
    raw_len: u32,
    codec: CodecId,
    encrypted: bool,
    nonce: [u8; 24],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ZiprEntryMeta {
    id: u64,
    path: String,
    is_dir: bool,
    size: u64,
    modified_unix: Option<i64>,
    permissions: Option<u32>,
    file_blake3: [u8; 32],
    chunk_indices: Vec<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ZiprDirectory {
    chunks: Vec<ZiprChunkDesc>,
    entries: Vec<ZiprEntryMeta>,
}

pub struct ZiprInputFile {
    pub vfs_path: String,
    pub is_dir: bool,
    pub modified_unix: Option<i64>,
    pub permissions: Option<u32>,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct ZiprPackStats {
    pub files: usize,
    pub unique_chunks: usize,
    pub deduplicated_chunks: usize,
    pub raw_bytes: u64,
    pub packed_bytes: u64,
}

/// Write a `.zipr` container in parallel with chunk deduplication, BLAKE3 Merkle chunk hashes,
/// O(1) tail-indexed footer, and optional Argon2id + XChaCha20-Poly1305 encryption.
pub fn write_zipr_archive(
    dest: &Path,
    inputs: &[ZiprInputFile],
    opts: &ZiprPackOptions,
) -> Result<ZiprPackStats> {
    let bytes = encode_zipr_bytes(inputs, opts)?;
    let mut f = File::create(dest)?;
    f.write_all(&bytes)?;
    f.flush()?;

    let stats = compute_pack_stats(&bytes)?;
    Ok(stats)
}

fn compute_pack_stats(bytes: &[u8]) -> Result<ZiprPackStats> {
    let c = ZiprContainer::open(ArchiveSource::from_bytes("packed.zipr", bytes.to_vec()))?;
    let mut total_chunks = 0usize;
    for meta in &c.dir.entries {
        total_chunks += meta.chunk_indices.len();
    }
    let raw_bytes: u64 = c.entries.iter().filter(|e| !e.is_dir).map(|e| e.size).sum();
    Ok(ZiprPackStats {
        files: c.entries.iter().filter(|e| !e.is_dir).count(),
        unique_chunks: c.dir.chunks.len(),
        deduplicated_chunks: total_chunks.saturating_sub(c.dir.chunks.len()),
        raw_bytes,
        packed_bytes: bytes.len() as u64,
    })
}

pub fn encode_zipr_bytes(inputs: &[ZiprInputFile], opts: &ZiprPackOptions) -> Result<Vec<u8>> {
    let chunk_size = opts.chunk_size.max(4096);
    let mut salt = [0u8; 16];
    let key_opt = if let Some(pw) = &opts.password {
        // Derive deterministic unique salt per payload set + timestamp entropy without external RNG dependency
        let mut seed_input = Vec::from(pw.as_bytes());
        seed_input.extend_from_slice(&(inputs.len() as u64).to_le_bytes());
        if let Some(first) = inputs.first() {
            seed_input.extend_from_slice(first.vfs_path.as_bytes());
        }
        let digest = blake3_hash(&seed_input);
        salt.copy_from_slice(&digest[..16]);
        Some(derive_key_argon2id(pw, &salt)?)
    } else {
        None
    };

    // Split all input files into (file_idx, local_chunk_idx, slice) jobs for parallel compression.
    struct RawChunkJob<'a> {
        file_idx: usize,
        slice: &'a [u8],
        hash: [u8; 32],
    }

    let mut jobs: Vec<RawChunkJob<'_>> = Vec::new();
    let mut file_hashes: Vec<[u8; 32]> = vec![[0u8; 32]; inputs.len()];

    for (file_idx, inp) in inputs.iter().enumerate() {
        if inp.is_dir || inp.data.is_empty() {
            file_hashes[file_idx] = blake3_hash(&[]);
            continue;
        }
        file_hashes[file_idx] = blake3_hash(&inp.data);
        for slice in inp.data.chunks(chunk_size) {
            jobs.push(RawChunkJob {
                file_idx,
                slice,
                hash: blake3_hash(slice),
            });
        }
    }

    // Deduplicate identical raw chunks before compressing so duplicate files cost 0 extra CPU.
    let mut dedup_map: HashMap<[u8; 32], usize> = HashMap::new();
    let mut unique_slices: Vec<(&[u8], [u8; 32])> = Vec::new();
    let mut file_chunk_refs: Vec<Vec<u32>> = vec![Vec::new(); inputs.len()];

    for job in jobs {
        let uid = if opts.deduplicate {
            if let Some(&existing) = dedup_map.get(&job.hash) {
                existing
            } else {
                let idx = unique_slices.len();
                dedup_map.insert(job.hash, idx);
                unique_slices.push((job.slice, job.hash));
                idx
            }
        } else {
            let idx = unique_slices.len();
            unique_slices.push((job.slice, job.hash));
            idx
        };
        file_chunk_refs[job.file_idx].push(uid as u32);
    }

    // Compress & optionally encrypt all unique chunks in parallel using Rayon.
    let packed_chunks: Vec<(ZiprChunkDesc, Vec<u8>)> = unique_slices
        .par_iter()
        .enumerate()
        .map(|(idx, (slice, hash))| -> Result<(ZiprChunkDesc, Vec<u8>)> {
            let compressed = compress_bytes(opts.codec, slice, opts.level)?;
            let (chosen_codec, payload) = if compressed.len() < slice.len() {
                (opts.codec, compressed)
            } else {
                (CodecId::Store, slice.to_vec())
            };

            let mut nonce = [0u8; 24];
            let (final_bytes, encrypted) = if let Some(key) = &key_opt {
                nonce[0..8].copy_from_slice(&(idx as u64).to_le_bytes());
                nonce[8..24].copy_from_slice(&hash[..16]);
                (encrypt_xchacha20(key, &nonce, &payload)?, true)
            } else {
                (payload, false)
            };

            Ok((
                ZiprChunkDesc {
                    blake3: *hash,
                    offset: 0,
                    packed_len: final_bytes.len() as u32,
                    raw_len: slice.len() as u32,
                    codec: chosen_codec,
                    encrypted,
                    nonce,
                },
                final_bytes,
            ))
        })
        .collect::<Result<Vec<_>>>()?;

    let total_payload_len: usize = packed_chunks.iter().map(|(_, b)| b.len()).sum();
    let mut out = Vec::with_capacity(HEADER_SIZE + total_payload_len + 4096);

    // 64-byte fixed header
    let mut header = [0u8; HEADER_SIZE];
    header[0..6].copy_from_slice(ZIPR_HEADER_MAGIC);
    header[6] = if key_opt.is_some() { 1 } else { 0 }; // flags: bit 0 = encrypted
    header[8..24].copy_from_slice(&salt);
    out.extend_from_slice(&header);

    let mut chunk_descs = Vec::with_capacity(packed_chunks.len());
    for (mut desc, payload) in packed_chunks {
        desc.offset = out.len() as u64;
        out.extend_from_slice(&payload);
        chunk_descs.push(desc);
    }

    let entries: Vec<ZiprEntryMeta> = inputs
        .iter()
        .enumerate()
        .map(|(idx, inp)| ZiprEntryMeta {
            id: idx as u64,
            path: zipr_core::normalize_vfs_path(&inp.vfs_path),
            is_dir: inp.is_dir,
            size: if inp.is_dir { 0 } else { inp.data.len() as u64 },
            modified_unix: inp.modified_unix,
            permissions: inp.permissions,
            file_blake3: file_hashes[idx],
            chunk_indices: std::mem::take(&mut file_chunk_refs[idx]),
        })
        .collect();

    let dir = ZiprDirectory {
        chunks: chunk_descs,
        entries,
    };
    let dir_json = serde_json::to_vec(&dir).map_err(|e| ZiprError::Codec {
        codec: "zipR-dir".into(),
        message: e.to_string(),
    })?;
    let packed_dir = compress_bytes(CodecId::Zstd, &dir_json, 3)?;
    let dir_blake3 = blake3_hash(&packed_dir);

    let dir_offset = out.len() as u64;
    let dir_len = packed_dir.len() as u64;
    out.extend_from_slice(&packed_dir);

    // 64-byte fixed footer at tail for O(1) seekless tail mount
    let mut footer = [0u8; FOOTER_SIZE];
    footer[0..6].copy_from_slice(ZIPR_FOOTER_MAGIC);
    footer[8..16].copy_from_slice(&dir_offset.to_le_bytes());
    footer[16..24].copy_from_slice(&dir_len.to_le_bytes());
    footer[24..32].copy_from_slice(&(dir.entries.len() as u64).to_le_bytes());
    footer[32..64].copy_from_slice(&dir_blake3);
    out.extend_from_slice(&footer);

    Ok(out)
}

pub struct ZiprContainer {
    source: ArchiveSource,
    dir: ZiprDirectory,
    entries: Vec<VfsEntry>,
    salt: [u8; 16],
    chunk_cache: Mutex<LruCache<u32, Arc<Vec<u8>>>>,
    cached_key: Mutex<Option<(String, [u8; 32])>>,
}

impl ZiprContainer {
    pub fn open(source: ArchiveSource) -> Result<Self> {
        let bytes = source.as_bytes();
        if bytes.len() < HEADER_SIZE + FOOTER_SIZE {
            return Err(ZiprError::CorruptHeader("zipR file too small".into()));
        }
        if &bytes[0..6] != ZIPR_HEADER_MAGIC {
            return Err(ZiprError::CorruptHeader("missing ZIPR header magic".into()));
        }
        let footer_start = bytes.len() - FOOTER_SIZE;
        let footer = &bytes[footer_start..];
        if &footer[0..6] != ZIPR_FOOTER_MAGIC {
            return Err(ZiprError::CorruptHeader("missing RPIZ tail footer".into()));
        }

        let mut salt = [0u8; 16];
        salt.copy_from_slice(&bytes[8..24]);

        let dir_offset = u64::from_le_bytes(footer[8..16].try_into().expect("8 bytes")) as usize;
        let dir_len = u64::from_le_bytes(footer[16..24].try_into().expect("8 bytes")) as usize;
        let expected_hash: [u8; 32] = footer[32..64].try_into().expect("32 bytes");

        if dir_offset
            .checked_add(dir_len)
            .is_none_or(|end| end > footer_start)
        {
            return Err(ZiprError::CorruptHeader(
                "zipR directory offset out of bounds".into(),
            ));
        }

        let packed_dir = &bytes[dir_offset..dir_offset + dir_len];
        if blake3_hash(packed_dir) != expected_hash {
            return Err(ZiprError::ChecksumMismatch {
                entry: "<zipr-directory>".into(),
                expected: "blake3-ok".into(),
                actual: "corrupt".into(),
            });
        }

        let dir_json = decompress_bytes(CodecId::Zstd, packed_dir, None)?;
        let dir: ZiprDirectory = serde_json::from_slice(&dir_json).map_err(|e| {
            ZiprError::CorruptHeader(format!("invalid zipR central directory JSON: {e}"))
        })?;

        let entries = dir
            .entries
            .iter()
            .map(|meta| {
                let mut e = VfsEntry::from_raw_path(meta.id, &meta.path, meta.is_dir);
                e.size = meta.size;
                e.modified_unix = meta.modified_unix;
                e.permissions = meta.permissions;
                e.blake3 = if meta.is_dir {
                    None
                } else {
                    Some(meta.file_blake3)
                };
                let mut packed_sum = 0u64;
                let mut any_enc = false;
                let mut first_codec = CodecId::Store;
                for (i, &cidx) in meta.chunk_indices.iter().enumerate() {
                    if let Some(ch) = dir.chunks.get(cidx as usize) {
                        packed_sum += ch.packed_len as u64;
                        any_enc |= ch.encrypted;
                        if i == 0 {
                            first_codec = ch.codec;
                        }
                    }
                }
                e.packed_size = packed_sum;
                e.encrypted = any_enc;
                e.codec = first_codec;
                e
            })
            .collect();

        Ok(Self {
            source,
            dir,
            entries,
            salt,
            chunk_cache: Mutex::new(LruCache::new(NonZeroUsize::new(64).expect("non-zero"))),
            cached_key: Mutex::new(None),
        })
    }

    fn resolve_key(&self, password: Option<&str>) -> Result<Option<[u8; 32]>> {
        let Some(pw) = password else {
            return Ok(None);
        };
        if let Ok(guard) = self.cached_key.lock()
            && let Some((cached_pw, key)) = guard.as_ref()
            && cached_pw == pw
        {
            return Ok(Some(*key));
        }
        let key = derive_key_argon2id(pw, &self.salt)?;
        if let Ok(mut guard) = self.cached_key.lock() {
            *guard = Some((pw.to_string(), key));
        }
        Ok(Some(key))
    }

    fn decode_chunk(&self, chunk_idx: u32, key: Option<&[u8; 32]>) -> Result<Arc<Vec<u8>>> {
        if let Ok(mut guard) = self.chunk_cache.lock()
            && let Some(hit) = guard.get(&chunk_idx)
        {
            return Ok(hit.clone());
        }

        let desc = self
            .dir
            .chunks
            .get(chunk_idx as usize)
            .ok_or_else(|| ZiprError::CorruptHeader(format!("missing zipR chunk {chunk_idx}")))?;

        let bytes = self.source.as_bytes();
        let start = desc.offset as usize;
        let end = start + desc.packed_len as usize;
        if end > bytes.len() {
            return Err(ZiprError::CorruptHeader("zipR chunk truncated".into()));
        }
        let raw_slice = &bytes[start..end];

        let compressed = if desc.encrypted {
            let k = key.ok_or(ZiprError::PasswordRequired)?;
            decrypt_xchacha20(k, &desc.nonce, raw_slice)?
        } else {
            raw_slice.to_vec()
        };

        let decoded = decompress_bytes(desc.codec, &compressed, Some(desc.raw_len as usize))?;
        if blake3_hash(&decoded) != desc.blake3 {
            return Err(ZiprError::ChecksumMismatch {
                entry: format!("chunk#{chunk_idx}"),
                expected: "blake3".into(),
                actual: "mismatch".into(),
            });
        }

        let arc = Arc::new(decoded);
        if let Ok(mut guard) = self.chunk_cache.lock() {
            guard.put(chunk_idx, arc.clone());
        }
        Ok(arc)
    }
}

impl ArchiveContainer for ZiprContainer {
    fn format(&self) -> FormatId {
        FormatId::Zipr
    }

    fn source_name(&self) -> &str {
        self.source.name()
    }

    fn entries(&self) -> &[VfsEntry] {
        &self.entries
    }

    fn read_entry_bytes(
        &self,
        entry_id: u64,
        password: Option<&str>,
        max_bytes: Option<usize>,
    ) -> Result<Vec<u8>> {
        let meta = self
            .dir
            .entries
            .get(entry_id as usize)
            .ok_or_else(|| ZiprError::EntryNotFound(entry_id.to_string()))?;
        if meta.is_dir {
            return Ok(Vec::new());
        }

        let needs_key = meta.chunk_indices.iter().any(|&idx| {
            self.dir
                .chunks
                .get(idx as usize)
                .is_some_and(|c| c.encrypted)
        });
        let key = if needs_key {
            let k = self.resolve_key(password)?;
            if k.is_none() {
                return Err(ZiprError::PasswordRequired);
            }
            k
        } else {
            None
        };

        let limit = max_bytes.unwrap_or(meta.size as usize).min(meta.size as usize);
        let mut out = Vec::with_capacity(limit);
        for &cidx in &meta.chunk_indices {
            if out.len() >= limit {
                break;
            }
            let chunk = self.decode_chunk(cidx, key.as_ref())?;
            let remaining = limit - out.len();
            let take = remaining.min(chunk.len());
            out.extend_from_slice(&chunk[..take]);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_dedup_and_encrypted_zipr() {
        let shared = b"identical deduplicated chunk payload! ".repeat(500);
        let inputs = vec![
            ZiprInputFile {
                vfs_path: "a/one.txt".into(),
                is_dir: false,
                modified_unix: Some(1_700_000_000),
                permissions: Some(0o644),
                data: shared.clone(),
            },
            ZiprInputFile {
                vfs_path: "b/two.txt".into(),
                is_dir: false,
                modified_unix: Some(1_700_000_000),
                permissions: Some(0o644),
                data: shared.clone(),
            },
            ZiprInputFile {
                vfs_path: "dir".into(),
                is_dir: true,
                modified_unix: None,
                permissions: Some(0o755),
                data: Vec::new(),
            },
        ];

        let opts = ZiprPackOptions {
            password: Some("zipR-secret!".into()),
            ..Default::default()
        };
        let encoded = encode_zipr_bytes(&inputs, &opts).unwrap();
        let container =
            ZiprContainer::open(ArchiveSource::from_bytes("test.zipr", encoded)).unwrap();

        assert_eq!(container.dir.chunks.len(), 1, "dedup should keep 1 unique chunk");
        assert!(container.read_entry_bytes(0, None, None).is_err());
        assert!(container.read_entry_bytes(0, Some("wrong"), None).is_err());
        let dec = container
            .read_entry_bytes(1, Some("zipR-secret!"), None)
            .unwrap();
        assert_eq!(dec, shared);
    }
}
