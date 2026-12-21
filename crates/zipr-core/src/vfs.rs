use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, Read};
use std::num::NonZeroUsize;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use lru::LruCache;
use memmap2::Mmap;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use crate::error::{Result, ZiprError};
use crate::format::{CodecId, FormatId};

#[derive(Clone)]
pub enum ArchiveSource {
    Mapped {
        mmap: Arc<Mmap>,
        file: Arc<File>,
        name: String,
    },
    Memory {
        data: Arc<Vec<u8>>,
        name: String,
    },
}

impl ArchiveSource {
    pub fn open_file(path: &Path) -> Result<Self> {
        let file = File::open(path)?;
        let len = file.metadata()?.len();
        let name = path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "archive".to_string());
        if len == 0 {
            return Ok(Self::Memory {
                data: Arc::new(Vec::new()),
                name,
            });
        }
        let mmap = unsafe { Mmap::map(&file) }?;
        Ok(Self::Mapped {
            mmap: Arc::new(mmap),
            file: Arc::new(file),
            name,
        })
    }

    pub fn from_bytes(name: impl Into<String>, bytes: Vec<u8>) -> Self {
        Self::Memory {
            data: Arc::new(bytes),
            name: name.into(),
        }
    }

    pub fn from_arc(name: impl Into<String>, data: Arc<Vec<u8>>) -> Self {
        Self::Memory {
            data,
            name: name.into(),
        }
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Mapped { mmap, .. } => mmap.as_ref(),
            Self::Memory { data, .. } => data.as_slice(),
        }
    }

    pub fn len(&self) -> usize {
        self.as_bytes().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn name(&self) -> &str {
        match self {
            Self::Mapped { name, .. } | Self::Memory { name, .. } => name,
        }
    }

    #[inline]
    pub fn advise_sequential(&self) {
        #[cfg(unix)]
        if let Self::Mapped { mmap, .. } = self {
            let _ = mmap.advise(memmap2::Advice::Sequential);
        }
    }

    /// Release clean file-backed mmap pages inside `[offset, offset + len)` so multi-GB
    /// sequential extraction stays bounded under strict `cgroup v2` memory limits.
    #[inline]
    pub fn advise_dontneed(&self, offset: usize, len: usize) {
        #[cfg(unix)]
        if let Self::Mapped { mmap, .. } = self {
            let total = mmap.len();
            if offset >= total || len == 0 {
                return;
            }
            let end = offset.saturating_add(len).min(total);
            // SAFETY: `mmap` is a read-only file-backed mapping, so MADV_DONTNEED only
            // drops clean cached pages (never discards data or alters contents).
            let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
            let page = if page_size > 0 { page_size as usize } else { 4096 };
            let start_aligned = offset.div_ceil(page).saturating_mul(page);
            let end_aligned = (end / page).saturating_mul(page);
            if end_aligned > start_aligned {
                let len_aligned = end_aligned - start_aligned;
                unsafe {
                    libc::madvise(
                        mmap.as_ptr().add(start_aligned) as *mut libc::c_void,
                        len_aligned,
                        libc::MADV_DONTNEED,
                    );
                }
            }
        }
        #[cfg(not(unix))]
        let _ = (offset, len);
    }

    #[inline]
    pub fn source_file(&self) -> Option<&File> {
        match self {
            Self::Mapped { file, .. } => Some(file.as_ref()),
            Self::Memory { .. } => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VfsEntry {
    pub id: u64,
    pub path: String,
    pub name: String,
    pub parent: String,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub symlink_target: Option<String>,
    pub size: u64,
    pub packed_size: u64,
    pub codec: CodecId,
    pub modified_unix: Option<i64>,
    pub permissions: Option<u32>,
    pub crc32: Option<u32>,
    pub blake3: Option<[u8; 32]>,
    pub encrypted: bool,
    pub solid_group: Option<u32>,
    pub data_offset: u64,
    pub data_len: u64,
}

impl VfsEntry {
    pub fn from_raw_path(id: u64, raw_path: &str, is_dir: bool) -> Self {
        let normalized = normalize_vfs_path(raw_path);
        let (parent, name) = match normalized.rsplit_once('/') {
            Some((p, n)) => (p.to_string(), n.to_string()),
            None => (String::new(), normalized.clone()),
        };
        Self {
            id,
            path: normalized,
            name,
            parent,
            is_dir,
            is_symlink: false,
            symlink_target: None,
            size: 0,
            packed_size: 0,
            codec: CodecId::Store,
            modified_unix: None,
            permissions: None,
            crc32: None,
            blake3: None,
            encrypted: false,
            solid_group: None,
            data_offset: 0,
            data_len: 0,
        }
    }

    pub fn compression_ratio(&self) -> f64 {
        if self.size == 0 {
            return 1.0;
        }
        self.packed_size as f64 / self.size as f64
    }
}

pub fn normalize_vfs_path(raw: &str) -> String {
    if !raw.is_empty()
        && !raw.starts_with('/')
        && !raw.ends_with('/')
        && !raw.starts_with("./")
        && !raw.contains('\\')
        && !raw.contains("//")
        && !raw.contains("/./")
        && raw != "."
        && !raw.ends_with("/.")
    {
        return raw.to_string();
    }
    let replaced = raw.replace('\\', "/");
    let trimmed = replaced.trim_matches('/');
    let mut parts = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        parts.push(seg);
    }
    parts.join("/")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConflictPolicy {
    Overwrite,
    Skip,
    Rename,
}

/// Configurable decompression-bomb & resource-exhaustion limits for extraction.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BombLimits {
    /// Optional cap on total extracted bytes across the operation (`None` = unlimited for flat archives).
    pub max_total_bytes: Option<u64>,
    /// Optional cap on total extracted files across the operation (`None` = unlimited for flat archives).
    pub max_total_files: Option<u64>,
    /// Maximum allowed expansion ratio (`uncompressed / compressed`) enforced once an entry
    /// exceeds `ratio_check_min_bytes` (`None` disables ratio check). Default: `Some(250.0)`.
    pub max_compression_ratio: Option<f64>,
    /// Minimum bytes written for a single entry before `max_compression_ratio` is enforced.
    /// Default: 32 MiB (prevents false positives on small highly-compressible files).
    pub ratio_check_min_bytes: u64,
    /// Reject ZIP archives containing overlapping local-file compressed spans (Fifield zip bombs).
    /// Default: `true`.
    pub reject_overlapping_entries: bool,
}

impl Default for BombLimits {
    fn default() -> Self {
        Self {
            max_total_bytes: None,
            max_total_files: None,
            max_compression_ratio: Some(250.0),
            ratio_check_min_bytes: 32 * 1024 * 1024,
            reject_overlapping_entries: true,
        }
    }
}

/// Thread-safe decompression-bomb & resource-exhaustion guard shared across extraction workers.
#[derive(Debug, Default)]
pub struct BombGuard {
    limits: BombLimits,
    total_bytes: AtomicU64,
    total_files: AtomicU64,
}

impl BombGuard {
    pub fn new(limits: BombLimits) -> Self {
        Self {
            limits,
            total_bytes: AtomicU64::new(0),
            total_files: AtomicU64::new(0),
        }
    }

    pub fn limits(&self) -> BombLimits {
        self.limits
    }

    pub fn record_file(&self) -> Result<()> {
        let count = self.total_files.fetch_add(1, Ordering::Relaxed).saturating_add(1);
        if let Some(max_files) = self.limits.max_total_files
            && count > max_files
        {
            return Err(ZiprError::CorruptHeader(format!(
                "extraction bomb limit exceeded: file count {count} > max {max_files}"
            )));
        }
        Ok(())
    }

    pub fn record_bytes(&self, added: u64) -> Result<()> {
        if added == 0 {
            return Ok(());
        }
        let total = self.total_bytes.fetch_add(added, Ordering::Relaxed).saturating_add(added);
        if let Some(max_bytes) = self.limits.max_total_bytes
            && total > max_bytes
        {
            return Err(ZiprError::CorruptHeader(format!(
                "extraction bomb limit exceeded: total bytes {total} > max {max_bytes}"
            )));
        }
        Ok(())
    }

    #[inline]
    pub fn check_ratio(&self, entry_name: &str, written: u64, compressed_size: u64) -> Result<()> {
        let Some(max_ratio) = self.limits.max_compression_ratio else {
            return Ok(());
        };
        if written < self.limits.ratio_check_min_bytes {
            return Ok(());
        }
        let denom = compressed_size.max(1) as f64;
        let ratio = (written as f64) / denom;
        if ratio > max_ratio {
            return Err(ZiprError::CorruptHeader(format!(
                "decompression bomb detected on '{entry_name}': expansion ratio {ratio:.1}x exceeds limit {max_ratio:.1}x ({written} bytes from {compressed_size} compressed bytes; pass --max-ratio 0 to disable for trusted archives)"
            )));
        }
        Ok(())
    }
}

/// Streams bytes from `reader` into `writer` with bounded memory (128 KiB buffer),
/// no 2 GiB size cap, live cancellation checks, decompression-bomb enforcement,
/// and optional incremental CRC32 computation.
///
/// Returns `(bytes_written, crc32_if_computed)`.
#[allow(clippy::too_many_arguments)]
pub fn stream_copy_guarded<R: Read, W: io::Write>(
    mut reader: R,
    mut writer: W,
    entry_name: &str,
    compressed_size: u64,
    max_entry_bytes: Option<u64>,
    compute_crc32: bool,
    cancel_flag: &AtomicBool,
    guard: &BombGuard,
) -> Result<(u64, Option<u32>)> {
    let mut buf = vec![0u8; 128 * 1024];
    let mut hasher = if compute_crc32 {
        Some(crc32fast::Hasher::new())
    } else {
        None
    };
    let mut total_written = 0u64;

    loop {
        if cancel_flag.load(Ordering::Relaxed) {
            return Err(ZiprError::Cancelled);
        }
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        let chunk = &buf[..n];
        let next_total = total_written.saturating_add(n as u64);
        if let Some(limit) = max_entry_bytes
            && next_total > limit
        {
            return Err(ZiprError::CorruptHeader(format!(
                "entry '{entry_name}' decompressed size exceeds declared/configured limit ({limit} bytes)"
            )));
        }
        guard.record_bytes(n as u64)?;
        guard.check_ratio(entry_name, next_total, compressed_size)?;
        if let Some(h) = hasher.as_mut() {
            h.update(chunk);
        }
        writer.write_all(chunk)?;
        total_written = next_total;
    }

    Ok((total_written, hasher.map(|h| h.finalize())))
}

#[derive(Debug, Clone)]
pub struct ExtractOptions {
    pub dest_dir: PathBuf,
    pub password: Option<String>,
    pub conflict: ConflictPolicy,
    pub verify_checksums: bool,
    pub preserve_permissions: bool,
    pub selected_ids: Option<Vec<u64>>,
    pub strip_components: usize,
    pub cancel_flag: Arc<AtomicBool>,
    pub bomb_limits: BombLimits,
}

impl ExtractOptions {
    pub fn new(dest_dir: impl Into<PathBuf>) -> Self {
        Self {
            dest_dir: dest_dir.into(),
            password: None,
            conflict: ConflictPolicy::Skip,
            verify_checksums: true,
            preserve_permissions: cfg!(unix),
            selected_ids: None,
            strip_components: 0,
            cancel_flag: Arc::new(AtomicBool::new(false)),
            bomb_limits: BombLimits::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProgressUpdate {
    pub completed_files: u64,
    pub total_files: u64,
    pub processed_bytes: u64,
    pub total_bytes: u64,
    pub current_entry: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExtractSummary {
    pub files_extracted: u64,
    pub dirs_created: u64,
    pub bytes_written: u64,
    pub skipped: u64,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveStats {
    pub format: FormatId,
    pub entry_count: usize,
    pub file_count: usize,
    pub dir_count: usize,
    pub total_uncompressed: u64,
    pub total_packed: u64,
    pub encrypted_entries: usize,
    pub is_solid: bool,
}

pub trait ArchiveContainer: Send + Sync {
    fn format(&self) -> FormatId;
    fn source_name(&self) -> &str;
    fn entries(&self) -> &[VfsEntry];

    fn stats(&self) -> ArchiveStats {
        let entries = self.entries();
        let mut file_count = 0usize;
        let mut dir_count = 0usize;
        let mut total_uncompressed = 0u64;
        let mut total_packed = 0u64;
        let mut encrypted_entries = 0usize;
        let mut is_solid = false;

        for e in entries {
            if e.is_dir {
                dir_count += 1;
            } else {
                file_count += 1;
                total_uncompressed = total_uncompressed.saturating_add(e.size);
                total_packed = total_packed.saturating_add(e.packed_size);
            }
            if e.encrypted {
                encrypted_entries += 1;
            }
            if e.solid_group.is_some() {
                is_solid = true;
            }
        }

        ArchiveStats {
            format: self.format(),
            entry_count: entries.len(),
            file_count,
            dir_count,
            total_uncompressed,
            total_packed,
            encrypted_entries,
            is_solid,
        }
    }

    fn read_entry_bytes(
        &self,
        entry_id: u64,
        password: Option<&str>,
        max_bytes: Option<usize>,
    ) -> Result<Vec<u8>>;

    fn read_entry_arc(&self, entry_id: u64, password: Option<&str>) -> Result<Arc<Vec<u8>>> {
        Ok(Arc::new(self.read_entry_bytes(entry_id, password, None)?))
    }

    /// Optional zero-copy borrow of an unencrypted Store entry payload backed by mmap/memory.
    fn try_borrow_store_slice(&self, _entry_id: u64) -> Option<&[u8]> {
        None
    }

    /// Zero-disk integrity verification across all non-directory entries.
    /// Returns `(verified_files, verified_bytes)`. Containers should override this
    /// to avoid O(N^2) re-decompression on streaming/solid archives and to run in parallel.
    fn verify_all(&self, password: Option<&str>) -> Result<(u64, u64)> {
        let mut verified_files = 0u64;
        let mut verified_bytes = 0u64;
        for entry in self.entries() {
            if entry.is_dir || entry.is_symlink {
                continue;
            }
            let verify_slice = |data: &[u8]| -> Result<()> {
                if let Some(expected_crc) = entry.crc32 {
                    let actual_crc = crc32fast::hash(data);
                    if actual_crc != expected_crc {
                        return Err(ZiprError::ChecksumMismatch {
                            entry: entry.path.clone(),
                            expected: format!("{expected_crc:08x}"),
                            actual: format!("{actual_crc:08x}"),
                        });
                    }
                }
                if let Some(expected_b3) = entry.blake3 {
                    let actual_b3 = *blake3::hash(data).as_bytes();
                    if actual_b3 != expected_b3 {
                        return Err(ZiprError::ChecksumMismatch {
                            entry: entry.path.clone(),
                            expected: hex_prefix(&expected_b3),
                            actual: hex_prefix(&actual_b3),
                        });
                    }
                }
                Ok(())
            };
            let len = if let Some(slice) = self.try_borrow_store_slice(entry.id) {
                verify_slice(slice)?;
                slice.len() as u64
            } else {
                let data = self.read_entry_bytes(entry.id, password, None)?;
                verify_slice(&data)?;
                data.len() as u64
            };
            verified_files += 1;
            verified_bytes = verified_bytes.saturating_add(len);
        }
        Ok((verified_files, verified_bytes))
    }

    /// High-throughput parallel extraction: deduplicates and pre-creates parent directories
    /// ONCE before launching Rayon worker threads so workers avoid redundant kernel dir locks.
    fn extract_to(
        &self,
        options: &ExtractOptions,
        progress: Option<&flume::Sender<ProgressUpdate>>,
    ) -> Result<ExtractSummary> {
        let start = std::time::Instant::now();
        let (file_targets, dirs_created) = prepare_extract_targets(self.entries(), options)?;

        let total_files = file_targets.len() as u64;
        let total_bytes: u64 = file_targets
            .iter()
            .fold(0u64, |acc, (e, _)| acc.saturating_add(e.size));
        let completed_files = AtomicU64::new(0);
        let processed_bytes = AtomicU64::new(0);
        let skipped = AtomicU64::new(0);
        let files_extracted = AtomicU64::new(0);
        let bomb_guard = BombGuard::new(options.bomb_limits);

        let extract_one = |entry: &VfsEntry, target_ref: &Path| -> Result<()> {
            if options.cancel_flag.load(Ordering::Relaxed) {
                return Err(ZiprError::Cancelled);
            }
            let req_mode = if options.preserve_permissions {
                entry.permissions
            } else {
                None
            };
            let data = self.read_entry_bytes(entry.id, options.password.as_deref(), None)?;
            if options.verify_checksums {
                if let Some(expected_crc) = entry.crc32 {
                    let actual_crc = crc32fast::hash(&data);
                    if actual_crc != expected_crc {
                        return Err(ZiprError::ChecksumMismatch {
                            entry: entry.path.clone(),
                            expected: format!("{expected_crc:08x}"),
                            actual: format!("{actual_crc:08x}"),
                        });
                    }
                }
                if let Some(expected_b3) = entry.blake3 {
                    let actual_b3 = *blake3::hash(&data).as_bytes();
                    if actual_b3 != expected_b3 {
                        return Err(ZiprError::ChecksumMismatch {
                            entry: entry.path.clone(),
                            expected: hex_prefix(&expected_b3),
                            actual: hex_prefix(&actual_b3),
                        });
                    }
                }
            }

            bomb_guard.check_ratio(&entry.path, data.len() as u64, entry.packed_size)?;
            #[cfg_attr(not(unix), allow(unused_variables))]
            let Some(mut opened) =
                open_target_for_policy_checked(target_ref, options.conflict, req_mode)?
            else {
                skipped.fetch_add(1, Ordering::Relaxed);
                return Ok(());
            };
            if let Err(err) = (|| -> Result<()> {
                bomb_guard.record_file()?;
                bomb_guard.record_bytes(data.len() as u64)?;
                std::io::Write::write_all(&mut opened.file, &data)?;
                Ok(())
            })() {
                let created_new = opened.created_new;
                let opened_path = opened.path;
                drop(opened.file);
                if created_new {
                    let _ = fs::remove_file(&opened_path);
                }
                return Err(err);
            }
            let target_file = opened.file;
            #[cfg(unix)]
            let needs_fchmod = opened.needs_fchmod;
            #[cfg(unix)]
            if needs_fchmod
                && let Some(mode) = req_mode
            {
                set_file_permissions_safe(&target_file, mode);
            }
            set_file_mtime_safe(&target_file, entry.modified_unix);

            let done_b = processed_bytes.fetch_add(data.len() as u64, Ordering::Relaxed)
                + data.len() as u64;
            let done_f = completed_files.fetch_add(1, Ordering::Relaxed) + 1;
            files_extracted.fetch_add(1, Ordering::Relaxed);

            if let Some(tx) = progress
                && (done_f.is_multiple_of(64) || done_f == total_files)
            {
                let _ = tx.try_send(ProgressUpdate {
                    completed_files: done_f,
                    total_files,
                    processed_bytes: done_b,
                    total_bytes,
                    current_entry: entry.path.clone(),
                });
            }
            Ok(())
        };

        if has_duplicate_target_paths(&file_targets) {
            for (entry, target_ref) in &file_targets {
                extract_one(entry, target_ref)?;
            }
        } else {
            file_targets
                .par_iter()
                .try_for_each(|(entry, target_ref)| extract_one(entry, target_ref))?;
        }
        restore_dir_mtimes(self.entries(), options);
        Ok(ExtractSummary {
            files_extracted: files_extracted.load(Ordering::Relaxed),
            dirs_created,
            bytes_written: processed_bytes.load(Ordering::Relaxed),
            skipped: skipped.load(Ordering::Relaxed),
            elapsed_ms: start.elapsed().as_millis() as u64,
        })
    }
}

/// Safely creates or truncates a destination file without following pre-existing symlinks.
/// Fast path uses `create_new(true)` (a single `openat` syscall on clean destination folders).
/// On Unix, replacement opens with `O_NOFOLLOW` to close the `symlink_metadata` -> `open` TOCTOU window.
#[inline]
pub fn open_or_replace_safe_file(target: &Path) -> Result<Option<File>> {
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(target)
    {
        Ok(f) => Ok(Some(f)),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            let meta = fs::symlink_metadata(target)?;
            if meta.file_type().is_symlink() || meta.is_dir() {
                return Err(ZiprError::PathTraversal(target.to_path_buf()));
            }
            let mut opts = fs::OpenOptions::new();
            opts.write(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.custom_flags(libc::O_NOFOLLOW);
            }
            match opts.open(target) {
                Ok(f) => Ok(Some(f)),
                #[cfg(unix)]
                Err(err) if err.raw_os_error() == Some(libc::ELOOP) => {
                    Err(ZiprError::PathTraversal(target.to_path_buf()))
                }
                Err(err) => Err(ZiprError::Io(err)),
            }
        }
        Err(e) => Err(ZiprError::Io(e)),
    }
}

/// Atomically opens a destination file according to `ConflictPolicy`, returning both the open
/// handle and the exact path opened (which differs from `target` under `ConflictPolicy::Rename`).
/// Callers can safely unlink the returned path on mid-stream write/checksum errors.
#[inline]
/// Returns the process umask on Linux without mutating process state (thread-safe).
#[cfg(target_os = "linux")]
#[inline]
fn process_umask() -> u32 {
    static UMASK: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    *UMASK.get_or_init(|| {
        let Ok(status) = fs::read_to_string("/proc/self/status") else {
            return 0o777;
        };
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Umask:")
                && let Ok(val) = u32::from_str_radix(rest.trim(), 8)
            {
                return val & 0o777;
            }
        }
        0o777
    })
}

#[inline]
fn make_create_new_opts(safe_mode: u32) -> (fs::OpenOptions, bool) {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        if safe_mode != 0 {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(safe_mode);
            #[cfg(target_os = "linux")]
            let needs_fchmod = (safe_mode & process_umask()) != 0;
            #[cfg(not(target_os = "linux"))]
            let needs_fchmod = true;
            return (opts, needs_fchmod);
        }
        (opts, false)
    }
    #[cfg(not(unix))]
    {
        let _ = safe_mode;
        (opts, false)
    }
}

/// Atomically opens a destination file according to `ConflictPolicy`, applying `mode` directly
/// inside `openat(O_CREAT | O_EXCL, mode)` on Unix when creating a fresh file.
/// Returns `(file, opened_path, needs_fchmod)` where `needs_fchmod` is `false` when every
/// requested permission bit is already satisfied (eliminating a separate `fchmod` syscall).
/// Result of atomically opening an extraction target path.
/// `created_new` is `true` iff this call created the inode (`create_new(true)`), so callers can
/// unconditionally remove newly created partial files on error even under `ConflictPolicy::Overwrite`
/// without deleting pre-existing user files.
#[derive(Debug)]
pub struct OpenedTarget {
    pub file: File,
    pub path: PathBuf,
    pub needs_fchmod: bool,
    pub created_new: bool,
}

#[inline]
pub fn open_target_for_policy_checked(
    target: &Path,
    conflict: ConflictPolicy,
    mode: Option<u32>,
) -> Result<Option<OpenedTarget>> {
    let safe_mode = mode.map(|m| m & 0o777).unwrap_or(0);
    match conflict {
        ConflictPolicy::Overwrite => {
            let (opts, needs_fchmod) = make_create_new_opts(safe_mode);
            match opts.open(target) {
                Ok(file) => Ok(Some(OpenedTarget {
                    file,
                    path: target.to_path_buf(),
                    needs_fchmod,
                    created_new: true,
                })),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    let meta = fs::symlink_metadata(target)?;
                    if meta.file_type().is_symlink() || meta.is_dir() {
                        return Err(ZiprError::PathTraversal(target.to_path_buf()));
                    }
                    let mut rep = fs::OpenOptions::new();
                    rep.write(true).truncate(true);
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::OpenOptionsExt;
                        rep.custom_flags(libc::O_NOFOLLOW);
                    }
                    match rep.open(target) {
                        Ok(file) => Ok(Some(OpenedTarget {
                            file,
                            path: target.to_path_buf(),
                            needs_fchmod: safe_mode != 0,
                            created_new: false,
                        })),
                        #[cfg(unix)]
                        Err(err) if err.raw_os_error() == Some(libc::ELOOP) => {
                            Err(ZiprError::PathTraversal(target.to_path_buf()))
                        }
                        Err(err) => Err(ZiprError::Io(err)),
                    }
                }
                Err(e) => Err(ZiprError::Io(e)),
            }
        }
        ConflictPolicy::Skip => {
            let (opts, needs_fchmod) = make_create_new_opts(safe_mode);
            match opts.open(target) {
                Ok(file) => Ok(Some(OpenedTarget {
                    file,
                    path: target.to_path_buf(),
                    needs_fchmod,
                    created_new: true,
                })),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(None),
                Err(e) => Err(ZiprError::Io(e)),
            }
        }
        ConflictPolicy::Rename => {
            let (opts, needs_fchmod) = make_create_new_opts(safe_mode);
            match opts.open(target) {
                Ok(file) => {
                    return Ok(Some(OpenedTarget {
                        file,
                        path: target.to_path_buf(),
                        needs_fchmod,
                        created_new: true,
                    }));
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(ZiprError::Io(e)),
            }
            let stem = target
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "file".to_string());
            let ext = target
                .extension()
                .map(|s| format!(".{}", s.to_string_lossy()))
                .unwrap_or_default();
            let parent = target.parent().unwrap_or_else(|| Path::new("."));
            for idx in 1..100_000u32 {
                let candidate = parent.join(format!("{stem} ({idx}){ext}"));
                let (cand_opts, cand_needs_fchmod) = make_create_new_opts(safe_mode);
                match cand_opts.open(&candidate) {
                    Ok(file) => {
                        return Ok(Some(OpenedTarget {
                            file,
                            path: candidate,
                            needs_fchmod: cand_needs_fchmod,
                            created_new: true,
                        }));
                    }
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(e) => return Err(ZiprError::Io(e)),
                }
            }
            Err(ZiprError::Io(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("exhausted rename candidates for {}", target.display()),
            )))
        }
    }
}

#[inline]
pub fn open_target_for_policy_with_mode(
    target: &Path,
    conflict: ConflictPolicy,
    mode: Option<u32>,
) -> Result<Option<(File, PathBuf, bool)>> {
    Ok(open_target_for_policy_checked(target, conflict, mode)?
        .map(|o| (o.file, o.path, o.needs_fchmod)))
}

pub fn open_target_for_policy_with_path(
    target: &Path,
    conflict: ConflictPolicy,
) -> Result<Option<(File, PathBuf)>> {
    Ok(open_target_for_policy_with_mode(target, conflict, None)?.map(|(f, p, _)| (f, p)))
}

/// Atomically opens a destination file according to `ConflictPolicy`, eliminating TOCTOU races
/// for `Skip` and `Rename` via `create_new(true)` reservation.
/// Returns `Ok(None)` when `ConflictPolicy::Skip` hits an existing path.
#[inline]
pub fn open_target_for_policy(target: &Path, conflict: ConflictPolicy) -> Result<Option<File>> {
    Ok(open_target_for_policy_with_path(target, conflict)?.map(|(f, _)| f))
}

/// Applies sanitized POSIX permission bits directly via the open file descriptor (`fchmod`)
/// so a symlink swap cannot retarget `chmod`.
#[cfg(unix)]
#[inline]
pub fn set_file_permissions_safe(file: &File, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    let safe_mode = mode & 0o777;
    if safe_mode != 0 {
        let _ = file.set_permissions(fs::Permissions::from_mode(safe_mode));
    }
}

#[cfg(not(unix))]
#[inline]
pub fn set_file_permissions_safe(_file: &File, _mode: u32) {}

/// Restores a file modification timestamp directly via the open file descriptor
/// so symlink swaps cannot retarget metadata updates.
#[inline]

/// Restores directory modification timestamps in reverse depth order after files have been
/// written, so extracting files inside a directory does not clobber its recorded mtime.
/// Never follows symlinks.
pub fn restore_dir_mtimes(entries: &[VfsEntry], options: &ExtractOptions) {
    let filter_set: Option<HashSet<u64>> = options
        .selected_ids
        .as_ref()
        .map(|ids| ids.iter().copied().collect());
    let mut dirs: Vec<(usize, PathBuf, i64)> = Vec::new();
    for entry in entries {
        if !entry.is_dir || entry.is_symlink || entry.path.is_empty() {
            continue;
        }
        if let Some(set) = &filter_set
            && !set.contains(&entry.id)
        {
            continue;
        }
        let Some(mtime) = entry.modified_unix else {
            continue;
        };
        let eff_path = if options.strip_components > 0 {
            let norm = normalize_vfs_path(&entry.path);
            match strip_vfs_components(&norm, options.strip_components) {
                Some(s) => s,
                None => continue,
            }
        } else {
            entry.path.trim_end_matches('/').to_string()
        };
        if eff_path.is_empty() {
            continue;
        }
        let target = if is_clean_rel_vfs(&eff_path) {
            options.dest_dir.join(&eff_path)
        } else {
            match sanitize_extract_path(&options.dest_dir, &eff_path) {
                Ok(p) => p,
                Err(_) => continue,
            }
        };
        let depth = eff_path.bytes().filter(|&b| b == b'/').count();
        dirs.push((depth, target, mtime));
    }
    // Deepest directories first so parent mtimes are restored last.
    dirs.sort_unstable_by(|a, b| b.0.cmp(&a.0));
    for (_, path, mtime) in dirs {
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        #[cfg(unix)]
        {
            if let Ok(f) = fs::File::open(&path) {
                set_file_mtime_safe(&f, Some(mtime));
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
            const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
            if let Ok(f) = fs::OpenOptions::new()
                .access_mode(FILE_WRITE_ATTRIBUTES)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                .open(&path)
            {
                set_file_mtime_safe(&f, Some(mtime));
            }
        }
    }
}

pub fn set_file_mtime_safe(file: &File, modified_unix: Option<i64>) {
    let Some(secs) = modified_unix else {
        return;
    };
    if secs < 0 {
        return;
    }
    let ts = std::time::UNIX_EPOCH.checked_add(std::time::Duration::from_secs(secs as u64));
    if let Some(t) = ts {
        let _ = file.set_modified(t);
    }
}

/// Returns true if two or more extracted entries resolve to the same destination path.
/// Callers serialize extraction in that case to prevent concurrent truncation/interleaving.
#[inline]
pub fn has_duplicate_target_paths(file_targets: &[(&VfsEntry, PathBuf)]) -> bool {
    if file_targets.len() <= 1 {
        return false;
    }
    let mut seen = HashSet::with_capacity(file_targets.len());
    for (_, path) in file_targets {
        if !seen.insert(path.as_path()) {
            return true;
        }
    }
    false
}

/// Safely writes a complete buffer to a destination file without following symlinks.
#[inline]
pub fn write_safe_file(target: &Path, data: &[u8]) -> Result<()> {
    if let Some(mut f) = open_or_replace_safe_file(target)? {
        std::io::Write::write_all(&mut f, data)?;
    }
    Ok(())
}

/// Zero-copy kernel-to-kernel write from a file-backed `ArchiveSource` slice on Linux via
/// `copy_file_range(2)` (avoiding mmap page faults and userspace copies on multi-hundred-MiB
/// archives), falling back seamlessly to `write_all` on other platforms or small entries.
#[inline]
pub fn write_archive_slice_to_file(
    source: &ArchiveSource,
    offset: usize,
    slice: &[u8],
    target_file: &mut File,
) -> Result<()> {
    #[cfg(target_os = "linux")]
    if slice.len() >= 64 * 1024
        && let Some(src_file) = source.source_file()
    {
        use std::os::unix::io::AsRawFd;
        let src_fd = src_file.as_raw_fd();
        let dst_fd = target_file.as_raw_fd();
        let mut src_off = offset as libc::loff_t;
        let mut written = 0usize;
        while written < slice.len() {
            let rem = slice.len() - written;
            let n = unsafe {
                libc::copy_file_range(
                    src_fd,
                    &mut src_off,
                    dst_fd,
                    std::ptr::null_mut(),
                    rem,
                    0,
                )
            };
            if n > 0 {
                written += n as usize;
            } else if n == 0 {
                break;
            } else {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
        }
        if written < slice.len() {
            std::io::Write::write_all(target_file, &slice[written..])?;
        }
        return Ok(());
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (source, offset);
    std::io::Write::write_all(target_file, slice)?;
    Ok(())
}

/// Verifies an existing path inside `dest_dir` is a real directory and never a symlink.
#[inline]
pub fn verify_existing_dir_not_symlink(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(ZiprError::PathTraversal(path.to_path_buf()));
    }
    Ok(())
}

pub struct SolidBlockCache {
    max_bytes: usize,
    current_bytes: AtomicU64,
    cache: Mutex<LruCache<(u64, u32), Arc<Vec<u8>>>>,
}

impl SolidBlockCache {
    pub fn new(max_entries: usize, max_bytes: usize) -> Self {
        let cap = NonZeroUsize::new(max_entries.max(1)).expect("non-zero cache capacity");
        Self {
            max_bytes,
            current_bytes: AtomicU64::new(0),
            cache: Mutex::new(LruCache::new(cap)),
        }
    }

    pub fn get(&self, archive_key: u64, block_id: u32) -> Option<Arc<Vec<u8>>> {
        let mut guard = self.cache.lock().ok()?;
        guard.get(&(archive_key, block_id)).cloned()
    }

    pub fn insert(&self, archive_key: u64, block_id: u32, payload: Arc<Vec<u8>>) {
        let len = payload.len();
        if len > self.max_bytes {
            return;
        }
        if let Ok(mut guard) = self.cache.lock() {
            if let Some(prev) = guard.pop(&(archive_key, block_id)) {
                self.current_bytes
                    .fetch_sub(prev.len() as u64, Ordering::Relaxed);
            }
            while (self.current_bytes.load(Ordering::Relaxed) as usize).saturating_add(len)
                > self.max_bytes
            {
                if let Some((_, evicted)) = guard.pop_lru() {
                    self.current_bytes
                        .fetch_sub(evicted.len() as u64, Ordering::Relaxed);
                } else {
                    break;
                }
            }
            if let Some(prev) = guard.put((archive_key, block_id), payload) {
                self.current_bytes
                    .fetch_sub(prev.len() as u64, Ordering::Relaxed);
            }
            self.current_bytes.fetch_add(len as u64, Ordering::Relaxed);
        }
    }
}

pub struct VfsMountStack {
    layers: Vec<Arc<dyn ArchiveContainer>>,
}

impl VfsMountStack {
    pub fn new(root: Arc<dyn ArchiveContainer>) -> Self {
        Self { layers: vec![root] }
    }

    pub fn push(&mut self, child: Arc<dyn ArchiveContainer>) {
        self.layers.push(child);
    }

    pub fn pop(&mut self) -> bool {
        if self.layers.len() > 1 {
            self.layers.pop();
            true
        } else {
            false
        }
    }

    pub fn pop_to(&mut self, depth: usize) {
        if depth < self.layers.len() {
            self.layers.truncate(depth + 1);
        }
    }

    pub fn current(&self) -> &Arc<dyn ArchiveContainer> {
        self.layers.last().expect("mount stack always has root")
    }

    pub fn breadcrumbs(&self) -> Vec<(usize, String, FormatId)> {
        self.layers
            .iter()
            .enumerate()
            .map(|(i, c)| (i, c.source_name().to_string(), c.format()))
            .collect()
    }
}

#[inline]
pub fn has_unsafe_path_chars(s: &str) -> bool {
    s.chars().any(|c| {
        c == '\0'
            || c < '\x20'
            || c == '\x7F'
            || ('\u{202A}'..='\u{202E}').contains(&c)
            || ('\u{2066}'..='\u{2069}').contains(&c)
    })
}

#[inline]
pub fn is_windows_reserved_segment(seg: &str) -> bool {
    let trimmed = seg.trim_end_matches([' ', '.']);
    if trimmed.is_empty() {
        return true;
    }
    let stem = trimmed.split('.').next().unwrap_or(trimmed);
    let b = stem.as_bytes();
    b.eq_ignore_ascii_case(b"CON")
        || b.eq_ignore_ascii_case(b"PRN")
        || b.eq_ignore_ascii_case(b"AUX")
        || b.eq_ignore_ascii_case(b"NUL")
        || (b.len() == 4
            && (b[..3].eq_ignore_ascii_case(b"COM") || b[..3].eq_ignore_ascii_case(b"LPT"))
            && matches!(b[3], b'1'..=b'9'))
}

#[inline]
fn is_clean_rel_vfs_inner(path: &str, enforce_windows_rules: bool) -> bool {
    if path.is_empty()
        || path.starts_with('/')
        || path.contains('\\')
        || path.contains("//")
        || (enforce_windows_rules && path.contains(':'))
    {
        return false;
    }
    for seg in path.split('/') {
        if seg == "." || seg == ".." {
            return false;
        }
        if enforce_windows_rules && !seg.is_empty() && is_windows_reserved_segment(seg) {
            return false;
        }
    }
    true
}

pub fn sanitize_extract_path_with_windows_rules(
    dest_dir: &Path,
    entry_path: &str,
    enforce_windows_rules: bool,
) -> Result<PathBuf> {
    if has_unsafe_path_chars(entry_path) {
        return Err(ZiprError::PathTraversal(PathBuf::from(entry_path)));
    }
    // Zero-allocation fast path strictly for clean forward-slash Normal segments.
    if is_clean_rel_vfs_inner(entry_path, enforce_windows_rules) {
        return Ok(dest_dir.join(entry_path));
    }
    let normalized = entry_path.replace('\\', "/");
    let rel = Path::new(&normalized);
    let mut clean = PathBuf::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                if enforce_windows_rules {
                    let s = seg.to_string_lossy();
                    let is_win_drive = s.len() >= 2
                        && s.as_bytes()[0].is_ascii_alphabetic()
                        && s.as_bytes()[1] == b':';
                    // Reject Windows drive prefixes, NTFS Alternate Data Streams / colons, and reserved device names.
                    if is_win_drive || s.contains(':') || is_windows_reserved_segment(&s) {
                        return Err(ZiprError::PathTraversal(PathBuf::from(entry_path)));
                    }
                }
                clean.push(seg);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(ZiprError::PathTraversal(PathBuf::from(entry_path)));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(ZiprError::PathTraversal(PathBuf::from(entry_path)));
    }
    Ok(dest_dir.join(clean))
}

pub fn sanitize_extract_path(dest_dir: &Path, entry_path: &str) -> Result<PathBuf> {
    sanitize_extract_path_with_windows_rules(dest_dir, entry_path, cfg!(windows))
}

#[inline]
pub fn is_clean_rel_vfs(path: &str) -> bool {
    !has_unsafe_path_chars(path) && is_clean_rel_vfs_inner(path, cfg!(windows))
}

/// Strips `count` leading path components from a normalized VFS path.
/// Returns `None` if the path has `<= count` components.
pub fn strip_vfs_components(path: &str, count: usize) -> Option<String> {
    if count == 0 {
        return Some(path.to_string());
    }
    let trimmed = path.trim_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    let mut parts = trimmed.split('/').filter(|p| !p.is_empty() && *p != ".");
    for _ in 0..count {
        parts.next()?;
    }
    let rest: Vec<&str> = parts.collect();
    if rest.is_empty() {
        None
    } else {
        Some(rest.join("/"))
    }
}

pub fn prepare_extract_targets<'a>(
    entries: &'a [VfsEntry],
    options: &ExtractOptions,
) -> Result<(Vec<(&'a VfsEntry, PathBuf)>, u64)> {
    fs::create_dir_all(&options.dest_dir)?;

    let filter_set: Option<HashSet<u64>> = options
        .selected_ids
        .as_ref()
        .map(|ids| ids.iter().copied().collect());

    let mut clean_dirs: HashSet<String> = HashSet::new();
    let mut fallback_dirs: HashSet<PathBuf> = HashSet::new();
    let mut file_targets: Vec<(&VfsEntry, PathBuf)> = Vec::with_capacity(entries.len());
    let mut file_rel_paths: Vec<std::borrow::Cow<'a, str>> = Vec::with_capacity(entries.len());

    for entry in entries {
        if let Some(set) = &filter_set
            && !set.contains(&entry.id)
        {
            continue;
        }
        if entry.path.is_empty() || entry.is_symlink {
            continue;
        }
        let eff_path_cow: std::borrow::Cow<'a, str> = if options.strip_components > 0 {
            let norm = normalize_vfs_path(&entry.path);
            let Some(stripped) = strip_vfs_components(&norm, options.strip_components) else {
                continue;
            };
            // Preserve traversal detection on raw entries even when stripping components.
            if entry.path.split(['/', '\\']).any(|seg| seg == "..") {
                return Err(ZiprError::PathTraversal(PathBuf::from(&entry.path)));
            }
            std::borrow::Cow::Owned(stripped)
        } else {
            std::borrow::Cow::Borrowed(entry.path.as_str())
        };
        let eff_path = eff_path_cow.as_ref();

        if is_clean_rel_vfs(eff_path) {
            if entry.is_dir {
                let mut cur = eff_path.trim_end_matches('/');
                while !cur.is_empty() && !clean_dirs.contains(cur) {
                    clean_dirs.insert(cur.to_string());
                    match cur.rfind('/') {
                        Some(pos) => cur = &cur[..pos],
                        None => break,
                    }
                }
            } else {
                if let Some(pos) = eff_path.rfind('/') {
                    let mut cur = &eff_path[..pos];
                    while !cur.is_empty() && !clean_dirs.contains(cur) {
                        clean_dirs.insert(cur.to_string());
                        match cur.rfind('/') {
                            Some(p2) => cur = &cur[..p2],
                            None => break,
                        }
                    }
                }
                let target_path = options.dest_dir.join(eff_path);
                let rel_cow = match eff_path_cow {
                    std::borrow::Cow::Borrowed(s) => std::borrow::Cow::Borrowed(s.trim_end_matches('/')),
                    std::borrow::Cow::Owned(s) => {
                        let trimmed_len = s.trim_end_matches('/').len();
                        let mut owned = s;
                        owned.truncate(trimmed_len);
                        std::borrow::Cow::Owned(owned)
                    }
                };
                file_rel_paths.push(rel_cow);
                file_targets.push((entry, target_path));
            }
        } else {
            let target = sanitize_extract_path(&options.dest_dir, eff_path)?;
            if entry.is_dir {
                fallback_dirs.insert(target);
            } else {
                if let Some(parent) = target.parent() {
                    fallback_dirs.insert(parent.to_path_buf());
                }
                let rel_cow = match eff_path_cow {
                    std::borrow::Cow::Borrowed(s) => std::borrow::Cow::Borrowed(s.trim_end_matches('/')),
                    std::borrow::Cow::Owned(s) => {
                        let trimmed_len = s.trim_end_matches('/').len();
                        let mut owned = s;
                        owned.truncate(trimmed_len);
                        std::borrow::Cow::Owned(owned)
                    }
                };
                file_rel_paths.push(rel_cow);
                file_targets.push((entry, target));
            }
        }
    }

    // Reject intra-archive directory/file path collisions cleanly instead of hitting EISDIR mid-write.
    for ((entry, target), rel) in file_targets.iter().zip(file_rel_paths.iter()) {
        if clean_dirs.contains(rel.as_ref()) || fallback_dirs.contains(target) {
            return Err(ZiprError::CorruptHeader(format!(
                "conflicting file and directory path in archive: {}",
                entry.path
            )));
        }
    }

    let mut dirs_created = 0u64;
    if !clean_dirs.is_empty() {
        let mut sorted: Vec<String> = clean_dirs.into_iter().collect();
        // Lexicographical order guarantees every parent precedes all of its descendants.
        sorted.sort_unstable();
        let mut dir_buf = options.dest_dir.clone();
        for rel in sorted {
            if options.cancel_flag.load(Ordering::Relaxed) {
                return Err(ZiprError::Cancelled);
            }
            dir_buf.clone_from(&options.dest_dir);
            dir_buf.push(rel);
            match fs::create_dir(&dir_buf) {
                Ok(()) => dirs_created += 1,
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    verify_existing_dir_not_symlink(&dir_buf)?;
                }
                Err(e) => return Err(ZiprError::Io(e)),
            }
        }
    }

    if !fallback_dirs.is_empty() {
        // Walk every ancestor component parent-first so a pre-existing symlink anywhere
        // under `dest_dir` is rejected before any child directory is created.
        let mut dirs_vec: Vec<PathBuf> = fallback_dirs.into_iter().collect();
        dirs_vec.sort();
        let mut verified_set: HashSet<PathBuf> = HashSet::new();
        for d in dirs_vec {
            if options.cancel_flag.load(Ordering::Relaxed) {
                return Err(ZiprError::Cancelled);
            }
            let rel = match d.strip_prefix(&options.dest_dir) {
                Ok(r) => r,
                Err(_) => return Err(ZiprError::PathTraversal(d)),
            };
            let mut cur = options.dest_dir.clone();
            for comp in rel.components() {
                cur.push(comp);
                if verified_set.contains(&cur) {
                    continue;
                }
                match fs::create_dir(&cur) {
                    Ok(()) => {
                        dirs_created += 1;
                        verified_set.insert(cur.clone());
                    }
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                        verify_existing_dir_not_symlink(&cur)?;
                        verified_set.insert(cur.clone());
                    }
                    Err(e) => return Err(ZiprError::Io(e)),
                }
            }
        }
    }

    Ok((file_targets, dirs_created))
}

pub fn unique_rename_path(path: &Path) -> PathBuf {
    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    let ext = path
        .extension()
        .map(|s| format!(".{}", s.to_string_lossy()))
        .unwrap_or_default();
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    for idx in 1..10_000 {
        let candidate = parent.join(format!("{stem} ({idx}){ext}"));
        if !candidate.exists() {
            return candidate;
        }
    }
    parent.join(format!("{stem}_copy{ext}"))
}

fn hex_prefix(bytes: &[u8]) -> String {
    bytes.iter().take(8).map(|b| format!("{b:02x}")).collect()
}

pub fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut val = bytes as f64;
    let mut idx = 0usize;
    while val >= 1024.0 && idx + 1 < UNITS.len() {
        val /= 1024.0;
        idx += 1;
    }
    format!("{val:.1} {}", UNITS[idx])
}

pub fn read_to_end_capped<R: Read>(mut reader: R, max_bytes: Option<usize>) -> io::Result<Vec<u8>> {
    match max_bytes {
        Some(limit) => {
            let mut buf = Vec::with_capacity(limit.min(64 * 1024));
            let mut chunk = [0u8; 8192];
            while buf.len() < limit {
                let to_read = (limit - buf.len()).min(chunk.len());
                let n = reader.read(&mut chunk[..to_read])?;
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            Ok(buf)
        }
        None => {
            const DEFAULT_CAP: usize = 2 * 1024 * 1024 * 1024;
            let mut buf = Vec::new();
            let mut limited = reader.take((DEFAULT_CAP as u64).saturating_add(1));
            limited.read_to_end(&mut buf)?;
            if buf.len() > DEFAULT_CAP {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "decompressed stream exceeds 2 GiB safety limit",
                ));
            }
            Ok(buf)
        }
    }
}
