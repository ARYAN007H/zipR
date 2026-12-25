use std::collections::HashMap;
use std::fs;
use std::io::{self, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use walkdir::WalkDir;
use zipr_core::{
    ArchiveSource, BombLimits, ConflictPolicy, DropCacheBufWriter, ExtractOptions, Result,
    VfsEntry, ZiprError, is_clean_rel_vfs, normalize_vfs_path, sanitize_extract_path,
    set_file_mtime_safe, set_file_permissions_safe, should_drop_source_cache,
};
use zipr_format::ZiprPackOptions;

use crate::{
    PackFormat, PackOptions, SevenZPackOptions, ZipPackOptions, ZiprRegistry, matches_glob,
    pack_directory_with_options,
};

static STAGING_SEQ: AtomicU64 = AtomicU64::new(1);

/// Summary returned by atomic archive mutation operations (`delete`, `rename`, `update`).
#[derive(Debug, Clone, Default)]
pub struct MutateSummary {
    pub kept_entries: usize,
    pub removed_entries: usize,
    pub renamed_entries: usize,
    pub updated_entries: usize,
    pub new_packed_bytes: u64,
    pub elapsed_ms: u64,
}

/// Optional settings shared by `delete_entries`, `rename_entries`, and `update_entries`.
#[derive(Debug, Clone)]
pub struct MutateOptions {
    pub password: Option<String>,
    pub level: Option<u32>,
    pub encrypt_header: bool,
    pub exclude_patterns: Vec<String>,
}

impl Default for MutateOptions {
    fn default() -> Self {
        Self {
            password: None,
            level: None,
            encrypt_header: true,
            exclude_patterns: Vec::new(),
        }
    }
}

struct StagingDir {
    path: PathBuf,
}

impl StagingDir {
    fn create(parent: &Path) -> Result<Self> {
        let pid = std::process::id();
        for _ in 0..64 {
            let seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
            let candidate = parent.join(format!(".zipr-stage-{pid}-{seq}"));
            match fs::create_dir(&candidate) {
                Ok(()) => return Ok(Self { path: candidate }),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(ZiprError::Io(e)),
            }
        }
        Err(ZiprError::Io(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not allocate unique staging directory",
        )))
    }
}

impl Drop for StagingDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct StagingFile {
    path: PathBuf,
    committed: bool,
}

fn archive_parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

impl StagingFile {
    fn reserve(target: &Path) -> Result<Self> {
        let parent = archive_parent(target);
        let name = target
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("archive");
        let pid = std::process::id();
        for _ in 0..64 {
            let seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
            let candidate = parent.join(format!(".{name}.zipr-tmp-{pid}-{seq}"));
            match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&candidate)
            {
                Ok(file) => {
                    drop(file);
                    return Ok(Self {
                        path: candidate,
                        committed: false,
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(ZiprError::Io(e)),
            }
        }
        Err(ZiprError::Io(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not allocate unique staging archive path",
        )))
    }

    fn commit(mut self, dest: &Path) -> Result<u64> {
        #[cfg(unix)]
        {
            fs::rename(&self.path, dest)?;
        }
        #[cfg(windows)]
        {
            if dest.exists() {
                let parent = archive_parent(dest);
                let name = dest
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("archive");
                let pid = std::process::id();
                let mut backup_path: Option<PathBuf> = None;
                for _ in 0..64 {
                    let seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
                    let candidate = parent.join(format!(".{name}.zipr-bak-{pid}-{seq}"));
                    match fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&candidate)
                    {
                        Ok(f) => {
                            drop(f);
                            let _ = fs::remove_file(&candidate);
                            backup_path = Some(candidate);
                            break;
                        }
                        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                        Err(e) => return Err(ZiprError::Io(e)),
                    }
                }
                let backup = backup_path.ok_or_else(|| {
                    ZiprError::Io(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "could not allocate unique backup archive path",
                    ))
                })?;
                fs::rename(dest, &backup)?;
                if let Err(err) = fs::rename(&self.path, dest) {
                    let _ = fs::rename(&backup, dest);
                    return Err(ZiprError::Io(err));
                }
                let _ = fs::remove_file(&backup);
            } else {
                fs::rename(&self.path, dest)?;
            }
        }
        #[cfg(not(any(unix, windows)))]
        {
            fs::rename(&self.path, dest)?;
        }
        self.committed = true;
        Ok(fs::metadata(dest)?.len())
    }
}

impl Drop for StagingFile {
    fn drop(&mut self) {
        if !self.committed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn infer_mutable_pack_format(archive_path: &Path, opts: &MutateOptions) -> Result<PackFormat> {
    let lower = archive_path
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if lower.ends_with(".zipr") {
        Ok(PackFormat::Zipr(ZiprPackOptions {
            level: opts.level.unwrap_or(3),
            password: opts.password.clone(),
            ..Default::default()
        }))
    } else if lower.ends_with(".zip") {
        Ok(PackFormat::ZipWithOptions(ZipPackOptions {
            level: opts.level.unwrap_or(6),
            password: opts.password.clone(),
        }))
    } else if lower.ends_with(".7z") {
        Ok(PackFormat::SevenZWithOptions(SevenZPackOptions {
            level: opts.level.unwrap_or(5),
            password: opts.password.clone(),
            encrypt_header: opts.encrypt_header,
        }))
    } else if lower.ends_with(".tar.zst") || lower.ends_with(".tzst") {
        Ok(PackFormat::TarZstd(opts.level.unwrap_or(3)))
    } else if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
        Ok(PackFormat::TarGz(opts.level.unwrap_or(6)))
    } else if lower.ends_with(".tar.xz") || lower.ends_with(".txz") {
        Ok(PackFormat::TarXz(opts.level.unwrap_or(6)))
    } else if lower.ends_with(".tar.bz2") || lower.ends_with(".tbz2") {
        Ok(PackFormat::TarBz2(opts.level.unwrap_or(6)))
    } else if lower.ends_with(".tar") {
        Ok(PackFormat::Tar)
    } else {
        Err(ZiprError::UnsupportedFormat(format!(
            "in-place mutation is only supported for .zipr, .zip, .7z, .tar, and .tar.* archives (got '{}')",
            archive_path.display()
        )))
    }
}

fn validate_new_vfs_path(raw: &str) -> Result<String> {
    let norm = normalize_vfs_path(raw);
    if norm.is_empty() || !is_clean_rel_vfs(&norm) {
        return Err(ZiprError::PathTraversal(PathBuf::from(raw)));
    }
    Ok(norm)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RenameTargetKind {
    File,
    ImplicitDir,
    ExplicitDir,
}

#[derive(Default)]
struct RenameCollisionTracker {
    entries: HashMap<String, RenameTargetKind>,
}

impl RenameCollisionTracker {
    fn insert(&mut self, raw_path: &str, is_dir: bool) -> Result<()> {
        let path = normalize_vfs_path(raw_path);
        if path.is_empty() {
            return Ok(());
        }

        // Every strict ancestor prefix must be a directory (implicit or explicit), never a file.
        let mut prefix = path.as_str();
        while let Some(slash) = prefix.rfind('/') {
            prefix = &prefix[..slash];
            match self.entries.get(prefix).copied() {
                Some(RenameTargetKind::File) => {
                    return Err(ZiprError::Codec {
                        codec: "mutate".into(),
                        message: format!(
                            "rename collision: '{path}' conflicts with file '{prefix}'"
                        ),
                    });
                }
                Some(RenameTargetKind::ImplicitDir | RenameTargetKind::ExplicitDir) => {
                    // Ancestor already marked as a directory; all higher ancestors are too.
                    break;
                }
                None => {
                    self.entries
                        .insert(prefix.to_string(), RenameTargetKind::ImplicitDir);
                }
            }
        }

        match (is_dir, self.entries.get(path.as_str()).copied()) {
            (true, Some(RenameTargetKind::File)) => Err(ZiprError::Codec {
                codec: "mutate".into(),
                message: format!(
                    "rename collision: directory '{path}' conflicts with file '{path}'"
                ),
            }),
            (true, Some(RenameTargetKind::ExplicitDir)) => Err(ZiprError::Codec {
                codec: "mutate".into(),
                message: format!("rename collision: duplicate target directory '{path}'"),
            }),
            (true, Some(RenameTargetKind::ImplicitDir) | None) => {
                self.entries.insert(path, RenameTargetKind::ExplicitDir);
                Ok(())
            }
            (false, Some(RenameTargetKind::File)) => Err(ZiprError::Codec {
                codec: "mutate".into(),
                message: format!("rename collision: duplicate target entry '{path}'"),
            }),
            (false, Some(RenameTargetKind::ImplicitDir | RenameTargetKind::ExplicitDir)) => {
                Err(ZiprError::Codec {
                    codec: "mutate".into(),
                    message: format!(
                        "rename collision: file '{path}' conflicts with directory '{path}'"
                    ),
                })
            }
            (false, None) => {
                self.entries.insert(path, RenameTargetKind::File);
                Ok(())
            }
        }
    }
}

fn ensure_safe_rewrite_encryption(
    pack_format: &PackFormat,
    entries: &[VfsEntry],
    password: Option<&str>,
) -> Result<()> {
    let has_encrypted = entries.iter().any(|e| e.encrypted);
    if !has_encrypted {
        return Ok(());
    }
    match pack_format {
        PackFormat::Zipr(o) if o.password.as_deref().is_some_and(|p| !p.is_empty()) => Ok(()),
        PackFormat::ZipWithOptions(o) if o.password.as_deref().is_some_and(|p| !p.is_empty()) => {
            Ok(())
        }
        PackFormat::SevenZWithOptions(o) if o.password.as_deref().is_some_and(|p| !p.is_empty()) => {
            Ok(())
        }
        _ if password.is_none() => Err(ZiprError::PasswordRequired),
        _ => Err(ZiprError::UnsupportedFormat(
            "refusing to mutate encrypted archive because re-encryption is not yet supported for this format (supported for .zipr, .zip, and .7z)"
                .into(),
        )),
    }
}

fn ensure_no_symlinks(entries: &[VfsEntry]) -> Result<()> {
    if let Some(sym) = entries.iter().find(|e| e.is_symlink) {
        return Err(ZiprError::UnsupportedFormat(format!(
            "refusing to rewrite archive containing symlink '{}' to prevent silent symlink loss",
            sym.path
        )));
    }
    Ok(())
}

fn staging_extract_options(
    dest_dir: &Path,
    password: Option<&str>,
    selected_ids: Option<Vec<u64>>,
) -> ExtractOptions {
    let mut opts = ExtractOptions::new(dest_dir);
    opts.password = password.map(str::to_string);
    opts.conflict = ConflictPolicy::Overwrite;
    opts.verify_checksums = true;
    opts.preserve_permissions = cfg!(unix);
    opts.selected_ids = selected_ids;
    opts.bomb_limits = BombLimits::default();
    opts
}

const RAW_COPY_CHUNK: usize = 256 * 1024;
const ZIP_SIG_LFH: &[u8; 4] = b"PK\x03\x04";
const ZIP_SIG_CDH: &[u8; 4] = b"PK\x01\x02";
const ZIP_SIG_EOCD: &[u8; 4] = b"PK\x05\x06";
const ZIP_SIG_ZIP64_EOCD: &[u8; 4] = b"PK\x06\x06";
const ZIP_SIG_ZIP64_LOC: &[u8; 4] = b"PK\x06\x07";
const ZIP_FLAG_DATA_DESCRIPTOR: u16 = 0x0008;
const ZIP_FLAG_UTF8: u16 = 0x0800;

fn copy_source_range_raw(
    source: &ArchiveSource,
    start: usize,
    len: usize,
    writer: &mut DropCacheBufWriter,
) -> Result<()> {
    let bytes = source.as_bytes();
    let end = start
        .checked_add(len)
        .ok_or_else(|| ZiprError::CorruptHeader("raw archive copy offset overflow".into()))?;
    if end > bytes.len() {
        return Err(ZiprError::CorruptHeader(
            "raw archive copy slice out of bounds".into(),
        ));
    }
    let slice = &bytes[start..end];
    let drop_cache = should_drop_source_cache(source.len(), len);
    for (i, chunk) in slice.chunks(RAW_COPY_CHUNK).enumerate() {
        writer.write_all(chunk)?;
        if drop_cache && (i + 1).is_multiple_of(16) {
            let off = start + (i + 1).saturating_sub(16) * RAW_COPY_CHUNK;
            source.advise_dontneed(off, 16 * RAW_COPY_CHUNK);
        }
    }
    if drop_cache {
        source.advise_dontneed(start, len);
    }
    Ok(())
}

/// Strips Zip64 extended information (`0x0001`) blocks while keeping all other extra fields
/// verbatim (including WinZip AES `0x9901`, NTFS/UT timestamps, UTF-8 names, etc.).
fn strip_zip64_extra(extra: &[u8]) -> (Vec<u8>, Option<&[u8]>) {
    let mut kept = Vec::with_capacity(extra.len());
    let mut zip64_data = None;
    let mut pos = 0usize;
    while pos.checked_add(4).is_some_and(|e| e <= extra.len()) {
        let header_id = u16::from_le_bytes([extra[pos], extra[pos + 1]]);
        let data_len = u16::from_le_bytes([extra[pos + 2], extra[pos + 3]]) as usize;
        let Some(rec_end) = pos.checked_add(4).and_then(|n| n.checked_add(data_len)) else {
            break;
        };
        if rec_end > extra.len() {
            break;
        }
        if header_id == 0x0001 {
            zip64_data = Some(&extra[pos + 4..rec_end]);
        } else {
            kept.extend_from_slice(&extra[pos..rec_end]);
        }
        pos = rec_end;
    }
    (kept, zip64_data)
}

#[derive(Debug)]
struct RawZipEntry {
    version_made_by: u16,
    version_needed: u16,
    flags: u16,
    method: u16,
    dos_time: u16,
    dos_date: u16,
    crc32: u32,
    comp_size: u64,
    raw_size: u64,
    internal_attr: u16,
    external_attr: u32,
    lfh_offset: u64,
    raw_name: Vec<u8>,
    vfs_path: String,
    is_dir: bool,
    is_symlink: bool,
    cd_extra_non_z64: Vec<u8>,
    comment: Vec<u8>,
}

struct ParsedRawZip<'a> {
    entries: Vec<RawZipEntry>,
    archive_comment: &'a [u8],
}

fn parse_raw_zip(bytes: &[u8]) -> Result<ParsedRawZip<'_>> {
    if bytes.len() < 22 {
        return Err(ZiprError::CorruptHeader("ZIP file smaller than EOCD".into()));
    }
    let min_off = bytes.len().saturating_sub(65_557);
    let mut eocd_pos = None;
    let mut p = bytes.len() - 22;
    loop {
        if &bytes[p..p + 4] == ZIP_SIG_EOCD {
            let comment_len = u16::from_le_bytes([bytes[p + 20], bytes[p + 21]]) as usize;
            if p.checked_add(22).and_then(|n| n.checked_add(comment_len)) == Some(bytes.len()) {
                eocd_pos = Some(p);
                break;
            }
        }
        if p <= min_off {
            break;
        }
        p -= 1;
    }
    let eocd = eocd_pos
        .ok_or_else(|| ZiprError::CorruptHeader("ZIP End of Central Directory not found".into()))?;
    let archive_comment = &bytes[eocd + 22..];

    let eocd_disk_no = u16::from_le_bytes([bytes[eocd + 4], bytes[eocd + 5]]);
    let eocd_cd_disk = u16::from_le_bytes([bytes[eocd + 6], bytes[eocd + 7]]);
    let eocd_disk_entries = u16::from_le_bytes([bytes[eocd + 8], bytes[eocd + 9]]);
    let eocd_total_entries = u16::from_le_bytes([bytes[eocd + 10], bytes[eocd + 11]]);
    let eocd_cd_size = u32::from_le_bytes(bytes[eocd + 12..eocd + 16].try_into().expect("4"));
    let eocd_cd_offset = u32::from_le_bytes(bytes[eocd + 16..eocd + 20].try_into().expect("4"));

    if eocd_disk_no != 0 || eocd_cd_disk != 0 || eocd_disk_entries != eocd_total_entries {
        return Err(ZiprError::UnsupportedFormat(
            "multi-disk spanned ZIP mutation is not supported".into(),
        ));
    }

    let needs_zip64 = eocd_total_entries == u16::MAX
        || eocd_cd_size == u32::MAX
        || eocd_cd_offset == u32::MAX;

    let (total_entries, cd_size, cd_offset, cd_region_end) = if eocd >= 20
        && &bytes[eocd - 20..eocd - 16] == ZIP_SIG_ZIP64_LOC
    {
        let loc = eocd - 20;
        let loc_disk = u32::from_le_bytes(bytes[loc + 4..loc + 8].try_into().expect("4"));
        let z64_off = u64::from_le_bytes(bytes[loc + 8..loc + 16].try_into().expect("8"));
        let total_disks = u32::from_le_bytes(bytes[loc + 16..loc + 20].try_into().expect("4"));
        if loc_disk != 0 || total_disks > 1 {
            return Err(ZiprError::UnsupportedFormat(
                "multi-disk Zip64 archive mutation is not supported".into(),
            ));
        }
        let z64_pos = usize::try_from(z64_off)
            .map_err(|_| ZiprError::CorruptHeader("Zip64 EOCD offset overflow".into()))?;
        let z64_hdr_end = z64_pos
            .checked_add(56)
            .filter(|&e| e <= loc)
            .ok_or_else(|| ZiprError::CorruptHeader("Zip64 EOCD out of bounds".into()))?;
        if &bytes[z64_pos..z64_pos + 4] != ZIP_SIG_ZIP64_EOCD {
            return Err(ZiprError::CorruptHeader("invalid Zip64 EOCD signature".into()));
        }
        let z64_disk = u32::from_le_bytes(bytes[z64_pos + 16..z64_pos + 20].try_into().expect("4"));
        let z64_cd_disk =
            u32::from_le_bytes(bytes[z64_pos + 20..z64_pos + 24].try_into().expect("4"));
        let z64_disk_entries =
            u64::from_le_bytes(bytes[z64_pos + 24..z64_pos + 32].try_into().expect("8"));
        let z64_total_entries =
            u64::from_le_bytes(bytes[z64_pos + 32..z64_pos + 40].try_into().expect("8"));
        let z64_cd_size =
            u64::from_le_bytes(bytes[z64_pos + 40..z64_pos + 48].try_into().expect("8"));
        let z64_cd_offset =
            u64::from_le_bytes(bytes[z64_pos + 48..z64_hdr_end].try_into().expect("8"));
        if z64_disk != 0 || z64_cd_disk != 0 || z64_disk_entries != z64_total_entries {
            return Err(ZiprError::UnsupportedFormat(
                "multi-disk Zip64 archive mutation is not supported".into(),
            ));
        }
        (z64_total_entries, z64_cd_size, z64_cd_offset, z64_pos)
    } else if needs_zip64 {
        return Err(ZiprError::CorruptHeader(
            "ZIP archive requires Zip64 EOCD but locator is missing".into(),
        ));
    } else {
        (
            eocd_total_entries as u64,
            eocd_cd_size as u64,
            eocd_cd_offset as u64,
            eocd,
        )
    };

    let cd_start = usize::try_from(cd_offset)
        .map_err(|_| ZiprError::CorruptHeader("ZIP CD offset overflow".into()))?;
    let cd_len = usize::try_from(cd_size)
        .map_err(|_| ZiprError::CorruptHeader("ZIP CD size overflow".into()))?;
    let cd_end = cd_start
        .checked_add(cd_len)
        .filter(|&e| e <= cd_region_end)
        .ok_or_else(|| ZiprError::CorruptHeader("ZIP central directory out of bounds".into()))?;
    let count = usize::try_from(total_entries)
        .map_err(|_| ZiprError::CorruptHeader("ZIP entry count overflow".into()))?;

    let mut entries = Vec::with_capacity(count.min(65_536));
    let mut cur = cd_start;
    for _ in 0..count {
        let fixed_end = cur
            .checked_add(46)
            .filter(|&e| e <= cd_end)
            .ok_or_else(|| ZiprError::CorruptHeader("ZIP CD record truncated".into()))?;
        if &bytes[cur..cur + 4] != ZIP_SIG_CDH {
            return Err(ZiprError::CorruptHeader("invalid ZIP CD record signature".into()));
        }
        let version_made_by = u16::from_le_bytes([bytes[cur + 4], bytes[cur + 5]]);
        let version_needed = u16::from_le_bytes([bytes[cur + 6], bytes[cur + 7]]);
        let flags = u16::from_le_bytes([bytes[cur + 8], bytes[cur + 9]]);
        let method = u16::from_le_bytes([bytes[cur + 10], bytes[cur + 11]]);
        let dos_time = u16::from_le_bytes([bytes[cur + 12], bytes[cur + 13]]);
        let dos_date = u16::from_le_bytes([bytes[cur + 14], bytes[cur + 15]]);
        let crc32 = u32::from_le_bytes(bytes[cur + 16..cur + 20].try_into().expect("4"));
        let comp_u32 = u32::from_le_bytes(bytes[cur + 20..cur + 24].try_into().expect("4"));
        let raw_u32 = u32::from_le_bytes(bytes[cur + 24..cur + 28].try_into().expect("4"));
        let fname_len = u16::from_le_bytes([bytes[cur + 28], bytes[cur + 29]]) as usize;
        let extra_len = u16::from_le_bytes([bytes[cur + 30], bytes[cur + 31]]) as usize;
        let comment_len = u16::from_le_bytes([bytes[cur + 32], bytes[cur + 33]]) as usize;
        let disk_start_u16 = u16::from_le_bytes([bytes[cur + 34], bytes[cur + 35]]);
        let internal_attr = u16::from_le_bytes([bytes[cur + 36], bytes[cur + 37]]);
        let external_attr = u32::from_le_bytes(bytes[cur + 38..cur + 42].try_into().expect("4"));
        let lfh_u32 = u32::from_le_bytes(bytes[cur + 42..fixed_end].try_into().expect("4"));

        let name_end = fixed_end
            .checked_add(fname_len)
            .ok_or_else(|| ZiprError::CorruptHeader("ZIP filename overflow".into()))?;
        let extra_end = name_end
            .checked_add(extra_len)
            .ok_or_else(|| ZiprError::CorruptHeader("ZIP extra overflow".into()))?;
        let rec_end = extra_end
            .checked_add(comment_len)
            .filter(|&e| e <= cd_end)
            .ok_or_else(|| ZiprError::CorruptHeader("ZIP CD record overflow".into()))?;

        let raw_name = bytes[fixed_end..name_end].to_vec();
        let (cd_extra_non_z64, zip64_data) = strip_zip64_extra(&bytes[name_end..extra_end]);
        let comment = bytes[extra_end..rec_end].to_vec();

        let mut raw_size = raw_u32 as u64;
        let mut comp_size = comp_u32 as u64;
        let mut lfh_offset = lfh_u32 as u64;
        let mut disk_start = disk_start_u16 as u32;

        if raw_u32 == u32::MAX
            || comp_u32 == u32::MAX
            || lfh_u32 == u32::MAX
            || disk_start_u16 == u16::MAX
        {
            let z64 = zip64_data.ok_or_else(|| {
                ZiprError::CorruptHeader("ZIP entry requires Zip64 extra field".into())
            })?;
            let mut zpos = 0usize;
            if raw_u32 == u32::MAX {
                let end = zpos
                    .checked_add(8)
                    .filter(|&e| e <= z64.len())
                    .ok_or_else(|| ZiprError::CorruptHeader("Zip64 raw_size truncated".into()))?;
                raw_size = u64::from_le_bytes(z64[zpos..end].try_into().expect("8"));
                zpos = end;
            }
            if comp_u32 == u32::MAX {
                let end = zpos
                    .checked_add(8)
                    .filter(|&e| e <= z64.len())
                    .ok_or_else(|| ZiprError::CorruptHeader("Zip64 comp_size truncated".into()))?;
                comp_size = u64::from_le_bytes(z64[zpos..end].try_into().expect("8"));
                zpos = end;
            }
            if lfh_u32 == u32::MAX {
                let end = zpos
                    .checked_add(8)
                    .filter(|&e| e <= z64.len())
                    .ok_or_else(|| ZiprError::CorruptHeader("Zip64 lfh_offset truncated".into()))?;
                lfh_offset = u64::from_le_bytes(z64[zpos..end].try_into().expect("8"));
                zpos = end;
            }
            if disk_start_u16 == u16::MAX {
                let end = zpos
                    .checked_add(4)
                    .filter(|&e| e <= z64.len())
                    .ok_or_else(|| ZiprError::CorruptHeader("Zip64 disk_start truncated".into()))?;
                disk_start = u32::from_le_bytes(z64[zpos..end].try_into().expect("4"));
            }
        }
        if disk_start != 0 {
            return Err(ZiprError::UnsupportedFormat(
                "multi-disk ZIP entry mutation is not supported".into(),
            ));
        }

        let name_str = String::from_utf8_lossy(&raw_name);
        let is_dir = name_str.ends_with('/') || name_str.ends_with('\\');
        let is_symlink =
            (version_made_by >> 8) == 3 && ((external_attr >> 16) & 0o170000) == 0o120000;
        let vfs_path = normalize_vfs_path(&name_str);

        entries.push(RawZipEntry {
            version_made_by,
            version_needed,
            flags,
            method,
            dos_time,
            dos_date,
            crc32,
            comp_size,
            raw_size,
            internal_attr,
            external_attr,
            lfh_offset,
            raw_name,
            vfs_path,
            is_dir,
            is_symlink,
            cd_extra_non_z64,
            comment,
        });
        cur = rec_end;
    }

    Ok(ParsedRawZip {
        entries,
        archive_comment,
    })
}

enum ZipRawOp<'a> {
    Delete(&'a [String]),
    Rename(&'a [(String, String)]),
}

fn mutate_zip_raw(archive_path: &Path, op: ZipRawOp<'_>, start: Instant) -> Result<MutateSummary> {
    let source = ArchiveSource::open_file(archive_path)?;
    let src_bytes = source.as_bytes();
    let parsed = parse_raw_zip(src_bytes)?;

    if let Some(sym) = parsed.entries.iter().find(|e| e.is_symlink) {
        return Err(ZiprError::UnsupportedFormat(format!(
            "refusing to rewrite archive containing symlink '{}' to prevent silent symlink loss",
            sym.vfs_path
        )));
    }

    let mut plan: Vec<(&RawZipEntry, Vec<u8>, u16)> = Vec::with_capacity(parsed.entries.len());
    let mut removed = 0usize;
    let mut renamed = 0usize;
    let mut kept = 0usize;

    match op {
        ZipRawOp::Delete(patterns) => {
            for e in &parsed.entries {
                if patterns.iter().any(|p| matches_glob(p, &e.vfs_path)) {
                    removed += 1;
                    continue;
                }
                if !e.is_dir {
                    kept += 1;
                }
                plan.push((e, e.raw_name.clone(), e.flags & !ZIP_FLAG_DATA_DESCRIPTOR));
            }
            if removed == 0 {
                return Err(ZiprError::EntryNotFound(patterns.join(", ")));
            }
        }
        ZipRawOp::Rename(pairs) => {
            let mut seen_targets = RenameCollisionTracker::default();
            for e in &parsed.entries {
                let mut target_vfs = e.vfs_path.clone();
                let mut changed = false;
                for (old_p, new_p) in pairs {
                    if e.vfs_path == *old_p {
                        target_vfs = new_p.clone();
                        changed = true;
                        break;
                    } else if let Some(rest) = e
                        .vfs_path
                        .strip_prefix(old_p.as_str())
                        .filter(|r| r.starts_with('/'))
                    {
                        target_vfs = format!("{new_p}{rest}");
                        changed = true;
                        break;
                    }
                }
                if changed {
                    target_vfs = validate_new_vfs_path(&target_vfs)?;
                    let _ = sanitize_extract_path(Path::new("."), &target_vfs)?;
                }
                seen_targets.insert(&target_vfs, e.is_dir)?;
                let mut out_flags = e.flags & !ZIP_FLAG_DATA_DESCRIPTOR;
                let out_name = if changed {
                    renamed += 1;
                    let mut s = target_vfs;
                    if e.is_dir && !s.ends_with('/') {
                        s.push('/');
                    }
                    if !s.is_ascii() {
                        out_flags |= ZIP_FLAG_UTF8;
                    }
                    s.into_bytes()
                } else {
                    e.raw_name.clone()
                };
                if !e.is_dir {
                    kept += 1;
                }
                plan.push((e, out_name, out_flags));
            }
            if renamed == 0 {
                let missing: Vec<&str> = pairs.iter().map(|(o, _)| o.as_str()).collect();
                return Err(ZiprError::EntryNotFound(missing.join(", ")));
            }
        }
    }

    let tmp_out = StagingFile::reserve(archive_path)?;
    let out_file = fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(&tmp_out.path)?;
    let mut writer = DropCacheBufWriter::new(BufWriter::with_capacity(RAW_COPY_CHUNK, out_file));
    let mut cd_buf: Vec<u8> = Vec::with_capacity(plan.len() * 64);
    let mut out_pos: u64 = 0;

    for (entry, out_name, out_flags) in &plan {
        let lfh_off = usize::try_from(entry.lfh_offset)
            .map_err(|_| ZiprError::CorruptHeader("ZIP LFH offset overflow".into()))?;
        let lfh_fixed_end = lfh_off
            .checked_add(30)
            .filter(|&e| e <= src_bytes.len())
            .ok_or_else(|| ZiprError::CorruptHeader("ZIP LFH truncated".into()))?;
        if &src_bytes[lfh_off..lfh_off + 4] != ZIP_SIG_LFH {
            return Err(ZiprError::CorruptHeader("invalid ZIP LFH signature".into()));
        }
        let lfh_name_len =
            u16::from_le_bytes([src_bytes[lfh_off + 26], src_bytes[lfh_off + 27]]) as usize;
        let lfh_extra_len =
            u16::from_le_bytes([src_bytes[lfh_off + 28], src_bytes[lfh_off + 29]]) as usize;
        let lfh_extra_start = lfh_fixed_end
            .checked_add(lfh_name_len)
            .ok_or_else(|| ZiprError::CorruptHeader("ZIP LFH name overflow".into()))?;
        let payload_start = lfh_extra_start
            .checked_add(lfh_extra_len)
            .filter(|&e| e <= src_bytes.len())
            .ok_or_else(|| ZiprError::CorruptHeader("ZIP LFH extra overflow".into()))?;
        let comp_len = usize::try_from(entry.comp_size)
            .map_err(|_| ZiprError::CorruptHeader("ZIP compressed size overflow".into()))?;
        let payload_end = payload_start
            .checked_add(comp_len)
            .filter(|&e| e <= src_bytes.len())
            .ok_or_else(|| ZiprError::CorruptHeader("ZIP payload truncated".into()))?;
        let _ = payload_end;

        let (mut lfh_extra, _) = strip_zip64_extra(&src_bytes[lfh_extra_start..payload_start]);
        let need_lfh_z64 =
            entry.raw_size >= u32::MAX as u64 || entry.comp_size >= u32::MAX as u64;
        if need_lfh_z64 {
            lfh_extra.extend_from_slice(&0x0001u16.to_le_bytes());
            lfh_extra.extend_from_slice(&16u16.to_le_bytes());
            lfh_extra.extend_from_slice(&entry.raw_size.to_le_bytes());
            lfh_extra.extend_from_slice(&entry.comp_size.to_le_bytes());
        }
        let lfh_name_u16 = u16::try_from(out_name.len())
            .map_err(|_| ZiprError::CorruptHeader("ZIP entry name exceeds 65535 bytes".into()))?;
        let lfh_extra_u16 = u16::try_from(lfh_extra.len())
            .map_err(|_| ZiprError::CorruptHeader("ZIP LFH extra exceeds 65535 bytes".into()))?;
        let out_ver_needed = if need_lfh_z64 {
            entry.version_needed.max(45)
        } else {
            entry.version_needed
        };

        let new_lfh_offset = out_pos;
        let mut lfh = [0u8; 30];
        lfh[0..4].copy_from_slice(ZIP_SIG_LFH);
        lfh[4..6].copy_from_slice(&out_ver_needed.to_le_bytes());
        lfh[6..8].copy_from_slice(&out_flags.to_le_bytes());
        lfh[8..10].copy_from_slice(&entry.method.to_le_bytes());
        lfh[10..12].copy_from_slice(&entry.dos_time.to_le_bytes());
        lfh[12..14].copy_from_slice(&entry.dos_date.to_le_bytes());
        lfh[14..18].copy_from_slice(&entry.crc32.to_le_bytes());
        let lfh_comp_u32 = if need_lfh_z64 {
            u32::MAX
        } else {
            entry.comp_size as u32
        };
        let lfh_raw_u32 = if need_lfh_z64 {
            u32::MAX
        } else {
            entry.raw_size as u32
        };
        lfh[18..22].copy_from_slice(&lfh_comp_u32.to_le_bytes());
        lfh[22..26].copy_from_slice(&lfh_raw_u32.to_le_bytes());
        lfh[26..28].copy_from_slice(&lfh_name_u16.to_le_bytes());
        lfh[28..30].copy_from_slice(&lfh_extra_u16.to_le_bytes());

        writer.write_all(&lfh)?;
        writer.write_all(out_name)?;
        writer.write_all(&lfh_extra)?;
        out_pos = out_pos
            .checked_add(30 + out_name.len() as u64 + lfh_extra.len() as u64)
            .ok_or_else(|| ZiprError::CorruptHeader("ZIP output offset overflow".into()))?;

        // Zero-recompression verbatim copy of raw compressed/encrypted payload.
        copy_source_range_raw(&source, payload_start, comp_len, &mut writer)?;
        out_pos = out_pos
            .checked_add(entry.comp_size)
            .ok_or_else(|| ZiprError::CorruptHeader("ZIP output offset overflow".into()))?;

        // Build matching Central Directory header.
        let mut cd_extra = entry.cd_extra_non_z64.clone();
        let mut cd_z64_fields: Vec<u8> = Vec::new();
        let cd_raw_u32 = if entry.raw_size >= u32::MAX as u64 {
            cd_z64_fields.extend_from_slice(&entry.raw_size.to_le_bytes());
            u32::MAX
        } else {
            entry.raw_size as u32
        };
        let cd_comp_u32 = if entry.comp_size >= u32::MAX as u64 {
            cd_z64_fields.extend_from_slice(&entry.comp_size.to_le_bytes());
            u32::MAX
        } else {
            entry.comp_size as u32
        };
        let cd_lfh_u32 = if new_lfh_offset >= u32::MAX as u64 {
            cd_z64_fields.extend_from_slice(&new_lfh_offset.to_le_bytes());
            u32::MAX
        } else {
            new_lfh_offset as u32
        };
        let need_cd_z64 = !cd_z64_fields.is_empty();
        if need_cd_z64 {
            cd_extra.extend_from_slice(&0x0001u16.to_le_bytes());
            cd_extra.extend_from_slice(&(cd_z64_fields.len() as u16).to_le_bytes());
            cd_extra.extend_from_slice(&cd_z64_fields);
        }
        let cd_extra_u16 = u16::try_from(cd_extra.len())
            .map_err(|_| ZiprError::CorruptHeader("ZIP CD extra exceeds 65535 bytes".into()))?;
        let cd_comment_u16 = u16::try_from(entry.comment.len())
            .map_err(|_| ZiprError::CorruptHeader("ZIP CD comment exceeds 65535 bytes".into()))?;
        let cd_ver_needed = if need_cd_z64 {
            out_ver_needed.max(45)
        } else {
            out_ver_needed
        };

        let mut cdh = [0u8; 46];
        cdh[0..4].copy_from_slice(ZIP_SIG_CDH);
        cdh[4..6].copy_from_slice(&entry.version_made_by.to_le_bytes());
        cdh[6..8].copy_from_slice(&cd_ver_needed.to_le_bytes());
        cdh[8..10].copy_from_slice(&out_flags.to_le_bytes());
        cdh[10..12].copy_from_slice(&entry.method.to_le_bytes());
        cdh[12..14].copy_from_slice(&entry.dos_time.to_le_bytes());
        cdh[14..16].copy_from_slice(&entry.dos_date.to_le_bytes());
        cdh[16..20].copy_from_slice(&entry.crc32.to_le_bytes());
        cdh[20..24].copy_from_slice(&cd_comp_u32.to_le_bytes());
        cdh[24..28].copy_from_slice(&cd_raw_u32.to_le_bytes());
        cdh[28..30].copy_from_slice(&lfh_name_u16.to_le_bytes());
        cdh[30..32].copy_from_slice(&cd_extra_u16.to_le_bytes());
        cdh[32..34].copy_from_slice(&cd_comment_u16.to_le_bytes());
        cdh[34..36].copy_from_slice(&0u16.to_le_bytes());
        cdh[36..38].copy_from_slice(&entry.internal_attr.to_le_bytes());
        cdh[38..42].copy_from_slice(&entry.external_attr.to_le_bytes());
        cdh[42..46].copy_from_slice(&cd_lfh_u32.to_le_bytes());
        cd_buf.extend_from_slice(&cdh);
        cd_buf.extend_from_slice(out_name);
        cd_buf.extend_from_slice(&cd_extra);
        cd_buf.extend_from_slice(&entry.comment);
    }

    let cd_offset = out_pos;
    let cd_size = cd_buf.len() as u64;
    let kept_total = plan.len() as u64;
    writer.write_all(&cd_buf)?;
    out_pos = out_pos
        .checked_add(cd_size)
        .ok_or_else(|| ZiprError::CorruptHeader("ZIP output offset overflow".into()))?;

    let need_eocd_z64 = kept_total >= u16::MAX as u64
        || cd_size >= u32::MAX as u64
        || cd_offset >= u32::MAX as u64;
    if need_eocd_z64 {
        let z64_eocd_offset = out_pos;
        let mut z64_eocd = [0u8; 56];
        z64_eocd[0..4].copy_from_slice(ZIP_SIG_ZIP64_EOCD);
        z64_eocd[4..12].copy_from_slice(&44u64.to_le_bytes());
        z64_eocd[12..14].copy_from_slice(&45u16.to_le_bytes());
        z64_eocd[14..16].copy_from_slice(&45u16.to_le_bytes());
        z64_eocd[16..20].copy_from_slice(&0u32.to_le_bytes());
        z64_eocd[20..24].copy_from_slice(&0u32.to_le_bytes());
        z64_eocd[24..32].copy_from_slice(&kept_total.to_le_bytes());
        z64_eocd[32..40].copy_from_slice(&kept_total.to_le_bytes());
        z64_eocd[40..48].copy_from_slice(&cd_size.to_le_bytes());
        z64_eocd[48..56].copy_from_slice(&cd_offset.to_le_bytes());
        writer.write_all(&z64_eocd)?;

        let mut z64_loc = [0u8; 20];
        z64_loc[0..4].copy_from_slice(ZIP_SIG_ZIP64_LOC);
        z64_loc[4..8].copy_from_slice(&0u32.to_le_bytes());
        z64_loc[8..16].copy_from_slice(&z64_eocd_offset.to_le_bytes());
        z64_loc[16..20].copy_from_slice(&1u32.to_le_bytes());
        writer.write_all(&z64_loc)?;
    }

    let comment_u16 = u16::try_from(parsed.archive_comment.len()).unwrap_or(0);
    let kept_u16 = kept_total.min(u16::MAX as u64) as u16;
    let mut eocd = [0u8; 22];
    eocd[0..4].copy_from_slice(ZIP_SIG_EOCD);
    eocd[8..10].copy_from_slice(&kept_u16.to_le_bytes());
    eocd[10..12].copy_from_slice(&kept_u16.to_le_bytes());
    eocd[12..16].copy_from_slice(&(cd_size.min(u32::MAX as u64) as u32).to_le_bytes());
    eocd[16..20].copy_from_slice(&(cd_offset.min(u32::MAX as u64) as u32).to_le_bytes());
    eocd[20..22].copy_from_slice(&comment_u16.to_le_bytes());
    writer.write_all(&eocd)?;
    if comment_u16 > 0 {
        writer.write_all(&parsed.archive_comment[..comment_u16 as usize])?;
    }
    let _ = writer.finish()?;
    let new_packed_bytes = tmp_out.commit(archive_path)?;

    Ok(MutateSummary {
        kept_entries: kept,
        removed_entries: removed,
        renamed_entries: renamed,
        updated_entries: 0,
        new_packed_bytes,
        elapsed_ms: start.elapsed().as_millis() as u64,
    })
}

fn parse_tar_num(field: &[u8]) -> Option<u64> {
    if field.first().is_some_and(|&b| (b & 0x80) != 0) {
        let mut val = (field[0] & 0x7F) as u64;
        for &b in &field[1..] {
            val = val.checked_shl(8)?.checked_add(b as u64)?;
        }
        return Some(val);
    }
    crate::core_archives::parse_tar_octal(field)
}

fn verify_tar_header_checksum(hdr: &[u8; 512]) -> bool {
    let Some(expected) = crate::core_archives::parse_tar_octal(&hdr[148..156]) else {
        return false;
    };
    let mut unsigned_sum: u32 = 8 * (b' ' as u32);
    let mut signed_sum: i32 = 8 * (b' ' as i32);
    for (i, &b) in hdr.iter().enumerate() {
        if (148..156).contains(&i) {
            continue;
        }
        unsigned_sum += b as u32;
        signed_sum += (b as i8) as i32;
    }
    unsigned_sum as u64 == expected || (signed_sum >= 0 && signed_sum as u64 == expected)
}

fn recompute_tar_checksum(hdr: &mut [u8; 512]) {
    hdr[148..156].fill(b' ');
    let sum: u32 = hdr.iter().map(|&b| b as u32).sum();
    let s = format!("{sum:06o}\0 ");
    hdr[148..156].copy_from_slice(s.as_bytes());
}

fn encode_pax_record(key: &str, value: &str) -> Vec<u8> {
    let body = format!(" {key}={value}\n");
    let mut total = body.len() + 1;
    loop {
        let digits = total.to_string().len();
        let next = digits + body.len();
        if next == total {
            break;
        }
        total = next;
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(total.to_string().as_bytes());
    out.extend_from_slice(body.as_bytes());
    out
}

fn build_pax_header_blocks(pax_payload: &[u8]) -> Result<Vec<u8>> {
    let size = pax_payload.len();
    let mut hdr = [0u8; 512];
    let name = b"PaxHeaders.0/renamed";
    hdr[..name.len()].copy_from_slice(name);
    hdr[100..108].copy_from_slice(b"0000644\0");
    hdr[108..116].copy_from_slice(b"0000000\0");
    hdr[116..124].copy_from_slice(b"0000000\0");
    let size_s = format!("{size:011o}\0");
    if size_s.len() != 12 {
        return Err(ZiprError::CorruptHeader("PAX header size overflow".into()));
    }
    hdr[124..136].copy_from_slice(size_s.as_bytes());
    hdr[136..148].copy_from_slice(b"00000000000\0");
    hdr[156] = b'x';
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    recompute_tar_checksum(&mut hdr);

    let pad = (512 - (size % 512)) % 512;
    let mut out = Vec::with_capacity(512 + size + pad);
    out.extend_from_slice(&hdr);
    out.extend_from_slice(pax_payload);
    out.resize(out.len() + pad, 0);
    Ok(out)
}

fn filter_pax_remove_path(pax_data: &[u8]) -> Vec<u8> {
    let mut kept = Vec::new();
    let mut pos = 0usize;
    while pos < pax_data.len() {
        let Some(sp_rel) = pax_data[pos..].iter().position(|&b| b == b' ') else {
            break;
        };
        let Ok(len_str) = std::str::from_utf8(&pax_data[pos..pos + sp_rel]) else {
            break;
        };
        let Ok(rec_len) = len_str.parse::<usize>() else {
            break;
        };
        if rec_len == 0 {
            break;
        }
        let Some(rec_end) = pos.checked_add(rec_len).filter(|&e| e <= pax_data.len()) else {
            break;
        };
        let rec = &pax_data[pos + sp_rel + 1..rec_end];
        if !rec.starts_with(b"path=") {
            kept.extend_from_slice(&pax_data[pos..rec_end]);
        }
        pos = rec_end;
    }
    kept
}

#[derive(Debug)]
struct RawTarEntry {
    meta_blocks: Vec<(usize, usize)>,
    pax_blocks_data: Vec<Vec<u8>>,
    header_offset: usize,
    data_offset: usize,
    data_size: usize,
    padded_size: usize,
    vfs_path: String,
    is_dir: bool,
    is_link: bool,
}

fn parse_raw_tar(bytes: &[u8]) -> Result<(Vec<RawTarEntry>, Vec<(usize, usize)>)> {
    let mut entries = Vec::new();
    let mut global_headers = Vec::new();
    let mut pos = 0usize;
    let mut pending_meta: Vec<(usize, usize)> = Vec::new();
    let mut pending_pax: Vec<Vec<u8>> = Vec::new();
    let mut pax_path: Option<String> = None;
    let mut pax_size: Option<u64> = None;
    let mut gnu_longname: Option<String> = None;

    while pos.checked_add(512).is_some_and(|e| e <= bytes.len()) {
        let hdr: &[u8; 512] = bytes[pos..pos + 512].try_into().expect("512");
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        if !verify_tar_header_checksum(hdr) {
            return Err(ZiprError::CorruptHeader("invalid TAR header checksum".into()));
        }
        let typeflag = hdr[156];
        let raw_size = parse_tar_num(&hdr[124..136])
            .ok_or_else(|| ZiprError::CorruptHeader("invalid TAR entry size".into()))?;
        let eff_size = if typeflag == b'x' || typeflag == b'g' || typeflag == b'L' || typeflag == b'K' {
            raw_size
        } else {
            pax_size.take().unwrap_or(raw_size)
        };
        let data_start = pos
            .checked_add(512)
            .ok_or_else(|| ZiprError::CorruptHeader("TAR offset overflow".into()))?;
        let data_size = usize::try_from(eff_size)
            .map_err(|_| ZiprError::CorruptHeader("TAR entry size overflow".into()))?;
        let padded_size = data_size
            .checked_add(511)
            .map(|n| (n / 512) * 512)
            .ok_or_else(|| ZiprError::CorruptHeader("TAR padded size overflow".into()))?;
        let next = data_start
            .checked_add(padded_size)
            .filter(|&e| e <= bytes.len())
            .ok_or_else(|| ZiprError::CorruptHeader("TAR entry data truncated".into()))?;

        match typeflag {
            b'g' => {
                global_headers.push((pos, next - pos));
            }
            b'x' => {
                let pax_slice = &bytes[data_start..data_start + data_size];
                let _ = crate::core_archives::parse_pax_block(
                    pax_slice,
                    &mut pax_path,
                    &mut pax_size,
                );
                pending_pax.push(pax_slice.to_vec());
                pending_meta.push((pos, next - pos));
            }
            b'L' => {
                let s = String::from_utf8_lossy(&bytes[data_start..data_start + data_size]);
                gnu_longname = Some(s.trim_end_matches('\0').to_string());
                pending_meta.push((pos, next - pos));
            }
            b'K' => {
                pending_meta.push((pos, next - pos));
            }
            _ => {
                let name = if let Some(p) = pax_path.take().or_else(|| gnu_longname.take()) {
                    p
                } else {
                    let name_end = hdr[0..100].iter().position(|&b| b == 0).unwrap_or(100);
                    let base = String::from_utf8_lossy(&hdr[0..name_end]);
                    let prefix_end = hdr[345..500].iter().position(|&b| b == 0).unwrap_or(155);
                    if prefix_end > 0 && &hdr[257..262] == b"ustar" {
                        let prefix = String::from_utf8_lossy(&hdr[345..345 + prefix_end]);
                        format!("{prefix}/{base}")
                    } else {
                        base.into_owned()
                    }
                };
                let vfs_path = normalize_vfs_path(&name);
                let is_dir = typeflag == b'5' || name.ends_with('/');
                let is_link = typeflag == b'2' || typeflag == b'1';
                entries.push(RawTarEntry {
                    meta_blocks: std::mem::take(&mut pending_meta),
                    pax_blocks_data: std::mem::take(&mut pending_pax),
                    header_offset: pos,
                    data_offset: data_start,
                    data_size: if is_dir { 0 } else { data_size },
                    padded_size: if is_dir { 0 } else { padded_size },
                    vfs_path,
                    is_dir,
                    is_link,
                });
            }
        }
        pos = next;
    }

    Ok((entries, global_headers))
}

fn mutate_tar_raw(archive_path: &Path, op: ZipRawOp<'_>, start: Instant) -> Result<MutateSummary> {
    let source = ArchiveSource::open_file(archive_path)?;
    let bytes = source.as_bytes();
    let (entries, global_headers) = parse_raw_tar(bytes)?;

    if let Some(sym) = entries.iter().find(|e| e.is_link) {
        return Err(ZiprError::UnsupportedFormat(format!(
            "refusing to rewrite archive containing symlink '{}' to prevent silent symlink loss",
            sym.vfs_path
        )));
    }

    let mut plan: Vec<(&RawTarEntry, Option<String>)> = Vec::with_capacity(entries.len());
    let mut removed = 0usize;
    let mut renamed = 0usize;
    let mut kept = 0usize;

    match op {
        ZipRawOp::Delete(patterns) => {
            for e in &entries {
                if patterns.iter().any(|p| matches_glob(p, &e.vfs_path)) {
                    removed += 1;
                    continue;
                }
                if !e.is_dir {
                    kept += 1;
                }
                plan.push((e, None));
            }
            if removed == 0 {
                return Err(ZiprError::EntryNotFound(patterns.join(", ")));
            }
        }
        ZipRawOp::Rename(pairs) => {
            let mut seen_targets = RenameCollisionTracker::default();
            for e in &entries {
                let mut target_vfs = e.vfs_path.clone();
                let mut changed = false;
                for (old_p, new_p) in pairs {
                    if e.vfs_path == *old_p {
                        target_vfs = new_p.clone();
                        changed = true;
                        break;
                    } else if let Some(rest) = e
                        .vfs_path
                        .strip_prefix(old_p.as_str())
                        .filter(|r| r.starts_with('/'))
                    {
                        target_vfs = format!("{new_p}{rest}");
                        changed = true;
                        break;
                    }
                }
                if changed {
                    target_vfs = validate_new_vfs_path(&target_vfs)?;
                    let _ = sanitize_extract_path(Path::new("."), &target_vfs)?;
                }
                seen_targets.insert(&target_vfs, e.is_dir)?;
                if changed {
                    renamed += 1;
                }
                if !e.is_dir {
                    kept += 1;
                }
                let out_name = if changed {
                    let mut s = target_vfs;
                    if e.is_dir && !s.ends_with('/') {
                        s.push('/');
                    }
                    Some(s)
                } else {
                    None
                };
                plan.push((e, out_name));
            }
            if renamed == 0 {
                let missing: Vec<&str> = pairs.iter().map(|(o, _)| o.as_str()).collect();
                return Err(ZiprError::EntryNotFound(missing.join(", ")));
            }
        }
    }

    let tmp_out = StagingFile::reserve(archive_path)?;
    let out_file = fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(&tmp_out.path)?;
    let mut writer = DropCacheBufWriter::new(BufWriter::with_capacity(RAW_COPY_CHUNK, out_file));

    for (g_off, g_len) in global_headers {
        copy_source_range_raw(&source, g_off, g_len, &mut writer)?;
    }

    for (entry, maybe_new_name) in &plan {
        if let Some(new_name) = maybe_new_name {
            let mut pax_payload = Vec::new();
            for pax_raw in &entry.pax_blocks_data {
                pax_payload.extend_from_slice(&filter_pax_remove_path(pax_raw));
            }
            let mut hdr = [0u8; 512];
            hdr.copy_from_slice(&bytes[entry.header_offset..entry.header_offset + 512]);
            hdr[0..100].fill(0);
            if &hdr[257..262] == b"ustar" {
                hdr[345..500].fill(0);
            }
            if new_name.len() <= 100 && new_name.is_ascii() {
                hdr[..new_name.len()].copy_from_slice(new_name.as_bytes());
            } else {
                pax_payload.extend_from_slice(&encode_pax_record("path", new_name));
                let fallback_bytes: Vec<u8> = new_name
                    .bytes()
                    .take(100)
                    .map(|b| if b.is_ascii() { b } else { b'_' })
                    .collect();
                hdr[..fallback_bytes.len()].copy_from_slice(&fallback_bytes);
            }
            if !pax_payload.is_empty() {
                let pax_blocks = build_pax_header_blocks(&pax_payload)?;
                writer.write_all(&pax_blocks)?;
            }
            recompute_tar_checksum(&mut hdr);
            writer.write_all(&hdr)?;
        } else {
            for &(m_off, m_len) in &entry.meta_blocks {
                copy_source_range_raw(&source, m_off, m_len, &mut writer)?;
            }
            writer.write_all(&bytes[entry.header_offset..entry.header_offset + 512])?;
        }
        if entry.padded_size > 0 {
            let _ = entry.data_size;
            copy_source_range_raw(&source, entry.data_offset, entry.padded_size, &mut writer)?;
        }
    }

    let trailer = [0u8; 1024];
    writer.write_all(&trailer)?;
    let _ = writer.finish()?;
    let new_packed_bytes = tmp_out.commit(archive_path)?;

    Ok(MutateSummary {
        kept_entries: kept,
        removed_entries: removed,
        renamed_entries: renamed,
        updated_entries: 0,
        new_packed_bytes,
        elapsed_ms: start.elapsed().as_millis() as u64,
    })
}

/// Atomically remove entries matching any glob pattern (exact path, dir prefix, `*`, `**`, `?`).
pub fn delete_archive_entries(
    archive_path: &Path,
    patterns: &[String],
    opts: &MutateOptions,
) -> Result<MutateSummary> {
    let start = Instant::now();
    if patterns.is_empty() {
        return Err(ZiprError::Codec {
            codec: "mutate".into(),
            message: "delete requires at least one entry path or glob pattern".into(),
        });
    }
    let pack_format = infer_mutable_pack_format(archive_path, opts)?;
    match pack_format {
        PackFormat::ZipWithOptions(_) | PackFormat::Zip(_) => {
            return mutate_zip_raw(archive_path, ZipRawOp::Delete(patterns), start);
        }
        PackFormat::Tar => {
            return mutate_tar_raw(archive_path, ZipRawOp::Delete(patterns), start);
        }
        _ => {}
    }
    let registry = ZiprRegistry;
    let container = registry.open_path(archive_path, opts.password.as_deref())?;
    ensure_no_symlinks(container.entries())?;
    ensure_safe_rewrite_encryption(&pack_format, container.entries(), opts.password.as_deref())?;

    let mut removed = 0usize;
    let mut kept = 0usize;
    let mut keep_ids: Vec<u64> = Vec::with_capacity(container.entries().len());
    for entry in container.entries() {
        if patterns.iter().any(|p| matches_glob(p, &entry.path)) {
            removed += 1;
            continue;
        }
        keep_ids.push(entry.id);
        if !entry.is_dir {
            kept += 1;
        }
    }

    if removed == 0 {
        return Err(ZiprError::EntryNotFound(patterns.join(", ")));
    }

    let parent = archive_parent(archive_path);
    let stage = StagingDir::create(parent)?;
    let extract_opts =
        staging_extract_options(&stage.path, opts.password.as_deref(), Some(keep_ids));
    container.extract_to(&extract_opts, None)?;

    let tmp_out = StagingFile::reserve(archive_path)?;
    pack_directory_with_options(&stage.path, &tmp_out.path, pack_format, &PackOptions::default())?;
    let new_packed_bytes = tmp_out.commit(archive_path)?;

    Ok(MutateSummary {
        kept_entries: kept,
        removed_entries: removed,
        renamed_entries: 0,
        updated_entries: 0,
        new_packed_bytes,
        elapsed_ms: start.elapsed().as_millis() as u64,
    })
}

/// Atomically rename entries (`(old_path, new_path)` pairs) inside an archive.
///
/// Supports renaming individual files or entire directory prefixes while blocking traversal and collisions.
pub fn rename_archive_entries(
    archive_path: &Path,
    pairs: &[(String, String)],
    opts: &MutateOptions,
) -> Result<MutateSummary> {
    let start = Instant::now();
    if pairs.is_empty() {
        return Err(ZiprError::Codec {
            codec: "mutate".into(),
            message: "rename requires at least one (old, new) path pair".into(),
        });
    }
    let normalized_pairs: Vec<(String, String)> = pairs
        .iter()
        .map(|(old_raw, new_raw)| {
            let old_norm = normalize_vfs_path(old_raw);
            if old_norm.is_empty() {
                return Err(ZiprError::EntryNotFound(old_raw.clone()));
            }
            let new_norm = validate_new_vfs_path(new_raw)?;
            Ok((old_norm, new_norm))
        })
        .collect::<Result<Vec<_>>>()?;

    let pack_format = infer_mutable_pack_format(archive_path, opts)?;
    match pack_format {
        PackFormat::ZipWithOptions(_) | PackFormat::Zip(_) => {
            return mutate_zip_raw(archive_path, ZipRawOp::Rename(&normalized_pairs), start);
        }
        PackFormat::Tar => {
            return mutate_tar_raw(archive_path, ZipRawOp::Rename(&normalized_pairs), start);
        }
        _ => {}
    }
    let registry = ZiprRegistry;
    let container = registry.open_path(archive_path, opts.password.as_deref())?;
    ensure_no_symlinks(container.entries())?;
    ensure_safe_rewrite_encryption(&pack_format, container.entries(), opts.password.as_deref())?;

    let mut seen_paths = RenameCollisionTracker::default();
    let mut plan: Vec<(&VfsEntry, String)> = Vec::with_capacity(container.entries().len());
    let mut renamed = 0usize;
    let mut kept = 0usize;

    for entry in container.entries() {
        let mut target_vfs = entry.path.clone();
        let mut changed = false;
        for (old_p, new_p) in &normalized_pairs {
            if entry.path == *old_p {
                target_vfs = new_p.clone();
                changed = true;
                break;
            } else if let Some(rest) = entry
                .path
                .strip_prefix(old_p.as_str())
                .filter(|r| r.starts_with('/'))
            {
                target_vfs = format!("{new_p}{rest}");
                changed = true;
                break;
            }
        }
        let target_vfs = validate_new_vfs_path(&target_vfs)?;
        seen_paths.insert(&target_vfs, entry.is_dir)?;
        if changed {
            renamed += 1;
        }
        if !entry.is_dir {
            kept += 1;
        }
        plan.push((entry, target_vfs));
    }

    if renamed == 0 {
        let missing: Vec<&str> = normalized_pairs.iter().map(|(o, _)| o.as_str()).collect();
        return Err(ZiprError::EntryNotFound(missing.join(", ")));
    }

    let parent = archive_parent(archive_path);
    let stage_in = StagingDir::create(parent)?;
    let stage_out = StagingDir::create(parent)?;
    let extract_opts = staging_extract_options(&stage_in.path, opts.password.as_deref(), None);
    container.extract_to(&extract_opts, None)?;

    for (entry, target_vfs) in plan {
        let dst = sanitize_extract_path(&stage_out.path, &target_vfs)?;
        if entry.is_dir {
            fs::create_dir_all(&dst)?;
            continue;
        }
        let src = sanitize_extract_path(&stage_in.path, &entry.path)?;
        if let Some(p) = dst.parent() {
            fs::create_dir_all(p)?;
        }
        fs::rename(&src, &dst)?;
    }

    let tmp_out = StagingFile::reserve(archive_path)?;
    pack_directory_with_options(
        &stage_out.path,
        &tmp_out.path,
        pack_format,
        &PackOptions::default(),
    )?;
    let new_packed_bytes = tmp_out.commit(archive_path)?;

    Ok(MutateSummary {
        kept_entries: kept,
        removed_entries: 0,
        renamed_entries: renamed,
        updated_entries: 0,
        new_packed_bytes,
        elapsed_ms: start.elapsed().as_millis() as u64,
    })
}

/// Atomically add or replace files/directories in an existing archive (creating it if absent).
pub fn update_archive_entries(
    archive_path: &Path,
    sources: &[PathBuf],
    opts: &MutateOptions,
) -> Result<MutateSummary> {
    let start = Instant::now();
    if sources.is_empty() {
        return Err(ZiprError::Codec {
            codec: "mutate".into(),
            message: "update requires at least one source file or directory".into(),
        });
    }
    let pack_format = infer_mutable_pack_format(archive_path, opts)?;
    let parent = archive_parent(archive_path);
    let stage = StagingDir::create(parent)?;
    let mut kept = 0usize;
    let mut updated = 0usize;

    if archive_path.exists() {
        let registry = ZiprRegistry;
        let container = registry.open_path(archive_path, opts.password.as_deref())?;
        ensure_no_symlinks(container.entries())?;
        ensure_safe_rewrite_encryption(&pack_format, container.entries(), opts.password.as_deref())?;
        kept = container.entries().iter().filter(|e| !e.is_dir).count();
        let extract_opts = staging_extract_options(&stage.path, opts.password.as_deref(), None);
        container.extract_to(&extract_opts, None)?;
    }

    for src in sources {
        if !src.exists() {
            return Err(ZiprError::Io(io::Error::new(
                io::ErrorKind::NotFound,
                format!("update source '{}' not found", src.display()),
            )));
        }
        if src.is_file() {
            let name = src
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .ok_or_else(|| ZiprError::PathTraversal(src.clone()))?;
            let vfs = validate_new_vfs_path(&name)?;
            if opts
                .exclude_patterns
                .iter()
                .any(|p| matches_glob(p, &vfs))
            {
                continue;
            }
            let target = sanitize_extract_path(&stage.path, &vfs)?;
            if let Some(p) = target.parent() {
                fs::create_dir_all(p)?;
            }
            let mut reader = BufReader::with_capacity(256 * 1024, fs::File::open(src)?);
            let out_file = fs::File::create(&target)?;
            {
                let mut writer = BufWriter::with_capacity(256 * 1024, &out_file);
                io::copy(&mut reader, &mut writer)?;
                writer.flush()?;
            }
            if let Ok(meta) = fs::metadata(src) {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    set_file_permissions_safe(&out_file, meta.permissions().mode() & 0o777);
                }
                let mtime = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs() as i64);
                set_file_mtime_safe(&out_file, mtime);
            }
            updated += 1;
        } else {
            let mut iter = WalkDir::new(src).into_iter();
            while let Some(res) = iter.next() {
                let entry = res.map_err(|e| {
                    ZiprError::Io(io::Error::other(format!(
                        "failed walking '{}': {e}",
                        src.display()
                    )))
                })?;
                let p = entry.path();
                let rel = p.strip_prefix(src).unwrap_or(p);
                let rel_vfs = normalize_vfs_path(&rel.to_string_lossy());
                if rel_vfs.is_empty() {
                    continue;
                }
                if opts
                    .exclude_patterns
                    .iter()
                    .any(|pat| matches_glob(pat, &rel_vfs))
                {
                    if entry.file_type().is_dir() {
                        iter.skip_current_dir();
                    }
                    continue;
                }
                let ft = entry.file_type();
                if ft.is_symlink() || (!ft.is_file() && !ft.is_dir()) {
                    continue;
                }
                let target = sanitize_extract_path(&stage.path, &rel_vfs)?;
                if ft.is_dir() {
                    fs::create_dir_all(&target)?;
                } else {
                    if let Some(par) = target.parent() {
                        fs::create_dir_all(par)?;
                    }
                    let mut reader = BufReader::with_capacity(256 * 1024, fs::File::open(p)?);
                    let out_file = fs::File::create(&target)?;
                    {
                        let mut writer = BufWriter::with_capacity(256 * 1024, &out_file);
                        io::copy(&mut reader, &mut writer)?;
                        writer.flush()?;
                    }
                    if let Ok(meta) = entry.metadata() {
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::PermissionsExt;
                            set_file_permissions_safe(&out_file, meta.permissions().mode() & 0o777);
                        }
                        let mtime = meta
                            .modified()
                            .ok()
                            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                            .map(|d| d.as_secs() as i64);
                        set_file_mtime_safe(&out_file, mtime);
                    }
                    updated += 1;
                }
            }
        }
    }

    let tmp_out = StagingFile::reserve(archive_path)?;
    pack_directory_with_options(&stage.path, &tmp_out.path, pack_format, &PackOptions::default())?;
    let new_packed_bytes = tmp_out.commit(archive_path)?;

    Ok(MutateSummary {
        kept_entries: kept,
        removed_entries: 0,
        renamed_entries: 0,
        updated_entries: updated,
        new_packed_bytes,
        elapsed_ms: start.elapsed().as_millis() as u64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delete_rename_and_update_zip_and_encrypted_zipr_atomically() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        fs::create_dir_all(src.join("docs")).unwrap();
        fs::write(src.join("keep.txt"), b"original keep").unwrap();
        fs::write(src.join("drop.log"), b"remove me").unwrap();
        fs::write(src.join("docs/guide.md"), b"guide v1").unwrap();

        let zip_path = tmp.path().join("test.zip");
        pack_directory_with_options(&src, &zip_path, PackFormat::Zip(6), &PackOptions::default())
            .unwrap();

        // Delete by glob
        let del = delete_archive_entries(
            &zip_path,
            &["*.log".into()],
            &MutateOptions::default(),
        )
        .unwrap();
        assert_eq!(del.removed_entries, 1);

        // Rename directory prefix
        let ren = rename_archive_entries(
            &zip_path,
            &[("docs".into(), "manual".into())],
            &MutateOptions::default(),
        )
        .unwrap();
        assert!(ren.renamed_entries >= 1);

        // Reject Zip-Slip target and leave archive untouched
        assert!(
            rename_archive_entries(
                &zip_path,
                &[("keep.txt".into(), "../evil.txt".into())],
                &MutateOptions::default(),
            )
            .is_err()
        );

        // Update file
        let new_file = tmp.path().join("extra.txt");
        fs::write(&new_file, b"brand new").unwrap();
        let upd = update_archive_entries(
            &zip_path,
            &[new_file],
            &MutateOptions::default(),
        )
        .unwrap();
        assert_eq!(upd.updated_entries, 1);

        let reg = ZiprRegistry;
        let c = reg.open_path(&zip_path, None).unwrap();
        let mut names: Vec<String> = c
            .entries()
            .iter()
            .filter(|e| !e.is_dir)
            .map(|e| e.path.clone())
            .collect();
        names.sort();
        assert_eq!(names, vec!["extra.txt", "keep.txt", "manual/guide.md"]);

        // Encrypted .zipr must refuse mutation without password and preserve encryption with it
        let enc_path = tmp.path().join("secret.zipr");
        pack_directory_with_options(
            &src,
            &enc_path,
            PackFormat::Zipr(ZiprPackOptions {
                password: Some("hunter2".into()),
                ..Default::default()
            }),
            &PackOptions::default(),
        )
        .unwrap();
        assert!(
            delete_archive_entries(&enc_path, &["*.log".into()], &MutateOptions::default())
                .is_err()
        );
        delete_archive_entries(
            &enc_path,
            &["*.log".into()],
            &MutateOptions {
                password: Some("hunter2".into()),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(reg.open_path(&enc_path, None).is_err());
        let dec = reg.open_path(&enc_path, Some("hunter2")).unwrap();
        assert!(dec.entries().iter().all(|e| !e.path.ends_with(".log")));
    }

    #[test]
    fn rename_rejects_duplicate_target_collision() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("a.txt"), b"alpha").unwrap();
        fs::write(src.join("b.txt"), b"beta").unwrap();

        let tar_path = tmp.path().join("coll.tar");
        pack_directory_with_options(&src, &tar_path, PackFormat::Tar, &PackOptions::default())
            .unwrap();

        let err = rename_archive_entries(
            &tar_path,
            &[("a.txt".into(), "b.txt".into())],
            &MutateOptions::default(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("collision"), "{err}");
    }

    #[test]
    fn mutate_refuses_archive_containing_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let tar_path = tmp.path().join("with_link.tar");
        {
            let file = fs::File::create(&tar_path).unwrap();
            let mut builder = tar::Builder::new(file);

            let mut file_hdr = tar::Header::new_gnu();
            let body = b"hello";
            file_hdr.set_size(body.len() as u64);
            file_hdr.set_mode(0o644);
            file_hdr.set_cksum();
            builder
                .append_data(&mut file_hdr, "hello.txt", &body[..])
                .unwrap();

            let mut link_hdr = tar::Header::new_gnu();
            link_hdr.set_entry_type(tar::EntryType::Symlink);
            link_hdr.set_size(0);
            link_hdr.set_mode(0o777);
            link_hdr.set_cksum();
            builder
                .append_link(&mut link_hdr, "link.txt", "hello.txt")
                .unwrap();

            builder.finish().unwrap();
        }

        let err = delete_archive_entries(
            &tar_path,
            &["hello.txt".into()],
            &MutateOptions::default(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("symlink"), "{err}");

        let err = rename_archive_entries(
            &tar_path,
            &[("hello.txt".into(), "hi.txt".into())],
            &MutateOptions::default(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("symlink"), "{err}");

        let extra = tmp.path().join("extra.txt");
        fs::write(&extra, b"extra").unwrap();
        let err = update_archive_entries(&tar_path, &[extra], &MutateOptions::default())
            .unwrap_err();
        assert!(err.to_string().contains("symlink"), "{err}");
    }

    #[test]
    fn raw_zip_delete_and_rename_preserves_encrypted_entries_without_password() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        fs::create_dir_all(&src).unwrap();
        let keep_a = b"secret alpha payload preserved verbatim!";
        let drop_b = b"secret beta payload to delete";
        let ren_c = b"secret gamma payload to rename verbatim!";
        fs::write(src.join("alpha.txt"), keep_a).unwrap();
        fs::write(src.join("beta.log"), drop_b).unwrap();
        fs::write(src.join("gamma.txt"), ren_c).unwrap();

        let zip_path = tmp.path().join("enc.zip");
        pack_directory_with_options(
            &src,
            &zip_path,
            PackFormat::ZipWithOptions(ZipPackOptions {
                level: 6,
                password: Some("secret123".into()),
            }),
            &PackOptions::default(),
        )
        .unwrap();

        // Delete & rename WITHOUT passing any password!
        let del = delete_archive_entries(&zip_path, &["*.log".into()], &MutateOptions::default())
            .unwrap();
        assert_eq!(del.removed_entries, 1);

        let ren = rename_archive_entries(
            &zip_path,
            &[("gamma.txt".into(), "renamed/gamma_new.txt".into())],
            &MutateOptions::default(),
        )
        .unwrap();
        assert_eq!(ren.renamed_entries, 1);

        // Open and decrypt remaining 2 entries with original password
        let reg = ZiprRegistry;
        let c = reg.open_path(&zip_path, None).unwrap();
        let mut names: Vec<String> = c
            .entries()
            .iter()
            .filter(|e| !e.is_dir)
            .map(|e| e.path.clone())
            .collect();
        names.sort();
        assert_eq!(names, vec!["alpha.txt", "renamed/gamma_new.txt"]);

        let a_id = c.entries().iter().find(|e| e.path == "alpha.txt").unwrap().id;
        let g_id = c
            .entries()
            .iter()
            .find(|e| e.path == "renamed/gamma_new.txt")
            .unwrap()
            .id;
        assert!(c.read_entry_bytes(a_id, None, None).is_err());
        assert_eq!(c.read_entry_bytes(a_id, Some("secret123"), None).unwrap(), keep_a);
        assert_eq!(c.read_entry_bytes(g_id, Some("secret123"), None).unwrap(), ren_c);
    }

    #[test]
    fn raw_zip_rename_keeps_compressed_payload_identical() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        fs::create_dir_all(&src).unwrap();
        let data = b"compressible-payload-for-raw-zip-rename-".repeat(200);
        fs::write(src.join("orig.bin"), &data).unwrap();

        let zip_path = tmp.path().join("raw.zip");
        pack_directory_with_options(&src, &zip_path, PackFormat::Zip(6), &PackOptions::default())
            .unwrap();

        let before = fs::read(&zip_path).unwrap();
        let parsed_before = parse_raw_zip(&before).unwrap();
        let e_before = parsed_before
            .entries
            .iter()
            .find(|e| e.vfs_path == "orig.bin")
            .unwrap();
        let lfh_off = e_before.lfh_offset as usize;
        let fn_len = u16::from_le_bytes([before[lfh_off + 26], before[lfh_off + 27]]) as usize;
        let ex_len = u16::from_le_bytes([before[lfh_off + 28], before[lfh_off + 29]]) as usize;
        let p_start = lfh_off + 30 + fn_len + ex_len;
        let payload_before = before[p_start..p_start + e_before.comp_size as usize].to_vec();

        rename_archive_entries(
            &zip_path,
            &[("orig.bin".into(), "moved/renamed_entry.bin".into())],
            &MutateOptions::default(),
        )
        .unwrap();

        let after = fs::read(&zip_path).unwrap();
        let parsed_after = parse_raw_zip(&after).unwrap();
        let e_after = parsed_after
            .entries
            .iter()
            .find(|e| e.vfs_path == "moved/renamed_entry.bin")
            .unwrap();
        let lfh_off2 = e_after.lfh_offset as usize;
        let fn_len2 = u16::from_le_bytes([after[lfh_off2 + 26], after[lfh_off2 + 27]]) as usize;
        let ex_len2 = u16::from_le_bytes([after[lfh_off2 + 28], after[lfh_off2 + 29]]) as usize;
        let p_start2 = lfh_off2 + 30 + fn_len2 + ex_len2;
        let payload_after = &after[p_start2..p_start2 + e_after.comp_size as usize];
        assert_eq!(payload_before.as_slice(), payload_after);
    }

    #[test]
    fn raw_tar_delete_and_rename_handles_long_pax_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("drop.txt"), b"remove").unwrap();
        fs::write(src.join("short.txt"), b"long-pax-target-content").unwrap();

        let tar_path = tmp.path().join("test.tar");
        pack_directory_with_options(&src, &tar_path, PackFormat::Tar, &PackOptions::default())
            .unwrap();

        let del = delete_archive_entries(&tar_path, &["drop.txt".into()], &MutateOptions::default())
            .unwrap();
        assert_eq!(del.removed_entries, 1);

        let long_path = format!(
            "very/deeply/nested/{}/final_file_name_über.txt",
            "segment_dir_".repeat(12)
        );
        assert!(long_path.len() > 140);
        let ren = rename_archive_entries(
            &tar_path,
            &[("short.txt".into(), long_path.clone())],
            &MutateOptions::default(),
        )
        .unwrap();
        assert_eq!(ren.renamed_entries, 1);

        let reg = ZiprRegistry;
        let c = reg.open_path(&tar_path, None).unwrap();
        let entry = c.entries().iter().find(|e| e.path == long_path).unwrap();
        assert_eq!(
            c.read_entry_bytes(entry.id, None, None).unwrap(),
            b"long-pax-target-content"
        );
        assert!(c.entries().iter().all(|e| e.path != "drop.txt"));
    }

    fn write_tar_entries(writer: &mut dyn Write, entries: &[(&str, bool, &[u8])]) {
        let mut builder = tar::Builder::new(writer);
        for &(name, is_dir, body) in entries {
            let mut hdr = tar::Header::new_gnu();
            if is_dir {
                hdr.set_entry_type(tar::EntryType::Directory);
                hdr.set_size(0);
                hdr.set_mode(0o755);
                hdr.set_cksum();
                builder.append_data(&mut hdr, name, io::empty()).unwrap();
            } else {
                hdr.set_size(body.len() as u64);
                hdr.set_mode(0o644);
                hdr.set_cksum();
                builder.append_data(&mut hdr, name, body).unwrap();
            }
        }
        builder.finish().unwrap();
    }

    fn write_test_tar(path: &Path, entries: &[(&str, bool, &[u8])]) {
        let mut file = fs::File::create(path).unwrap();
        write_tar_entries(&mut file, entries);
    }

    fn write_test_tar_gz(path: &Path, entries: &[(&str, bool, &[u8])]) {
        let file = fs::File::create(path).unwrap();
        let mut enc = flate2::write::GzEncoder::new(file, flate2::Compression::default());
        write_tar_entries(&mut enc, entries);
        enc.finish().unwrap();
    }

    fn write_test_zip_files(path: &Path, entries: &[(&str, &[u8])]) {
        let file = fs::File::create(path).unwrap();
        let mut zw = zip::ZipWriter::new(file);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        for &(name, body) in entries {
            zw.start_file(name, opts).unwrap();
            zw.write_all(body).unwrap();
        }
        zw.finish().unwrap();
    }

    #[test]
    fn rename_collision_tracker_handles_dirs_prefixes_and_normalization() {
        // Explicit dir vs file (both orders, trailing slash normalized)
        let mut t = RenameCollisionTracker::default();
        t.insert("dir/", true).unwrap();
        let err = t.insert("dir", false).unwrap_err();
        assert!(err.to_string().contains("collision"), "{err}");

        let mut t = RenameCollisionTracker::default();
        t.insert("dir", false).unwrap();
        let err = t.insert("dir/", true).unwrap_err();
        assert!(err.to_string().contains("collision"), "{err}");

        // Duplicate explicit dir
        let mut t = RenameCollisionTracker::default();
        t.insert("dir/", true).unwrap();
        let err = t.insert("dir", true).unwrap_err();
        assert!(err.to_string().contains("collision"), "{err}");

        // Implicit dir promoted to explicit dir (file listed before its parent dir)
        let mut t = RenameCollisionTracker::default();
        t.insert("dir/inside.txt", false).unwrap();
        t.insert("dir/", true).unwrap();

        // Deep implicit dir vs file (both orders)
        let mut t = RenameCollisionTracker::default();
        t.insert("a/b/c/d.txt", false).unwrap();
        let err = t.insert("a/b", false).unwrap_err();
        assert!(err.to_string().contains("collision"), "{err}");

        let mut t = RenameCollisionTracker::default();
        t.insert("a/b", false).unwrap();
        let err = t.insert("a/b/c/d.txt", false).unwrap_err();
        assert!(err.to_string().contains("collision"), "{err}");

        // Duplicate file and empty untouched path
        let mut t = RenameCollisionTracker::default();
        t.insert("", true).unwrap();
        t.insert("x.txt", false).unwrap();
        let err = t.insert("x.txt", false).unwrap_err();
        assert!(err.to_string().contains("collision"), "{err}");

        // Valid subtree rename and case-sensitive distinct names
        let mut t = RenameCollisionTracker::default();
        t.insert("new/", true).unwrap();
        t.insert("new/a.txt", false).unwrap();
        t.insert("new/sub/", true).unwrap();
        t.insert("new/sub/b.txt", false).unwrap();
        t.insert("Dir/", true).unwrap();
        t.insert("dir", false).unwrap();
    }

    #[test]
    fn rename_collision_checks_zip_tar_and_generic_archives() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        fs::create_dir_all(src.join("dir")).unwrap();
        fs::create_dir_all(src.join("old/sub")).unwrap();
        fs::create_dir_all(src.join("other_dir")).unwrap();
        fs::write(src.join("a.txt"), b"alpha").unwrap();
        fs::write(src.join("dir/inside.txt"), b"inside").unwrap();
        fs::write(src.join("old/sub/nested.txt"), b"nested").unwrap();
        fs::write(src.join("other_dir/keep.txt"), b"keep").unwrap();

        let reg = ZiprRegistry;

        // 1. Explicit-dir archives across ZIP (raw), TAR (raw), and TAR.GZ (generic).
        for (ext, format) in [
            ("zip", PackFormat::Zip(6)),
            ("tar", PackFormat::Tar),
            ("tar.gz", PackFormat::TarGz(6)),
        ] {
            let arc_path = tmp.path().join(format!("explicit.{ext}"));
            pack_directory_with_options(&src, &arc_path, format, &PackOptions::default()).unwrap();

            let c = reg.open_path(&arc_path, None).unwrap();
            assert!(
                c.entries().iter().any(|e| e.is_dir && e.path == "dir"),
                "{ext}: expected explicit dir entry"
            );
            let before_bytes = fs::read(&arc_path).unwrap();

            for (old_s, new_s) in [
                ("a.txt", "dir"),
                ("a.txt", "dir/"),
                ("dir", "a.txt"),
                ("dir/inside.txt", "a.txt/child.txt"),
                ("other_dir", "dir"),
            ] {
                let err = rename_archive_entries(
                    &arc_path,
                    &[(old_s.into(), new_s.into())],
                    &MutateOptions::default(),
                )
                .unwrap_err();
                assert!(
                    err.to_string().contains("collision"),
                    "{ext}: {old_s} -> {new_s}: {err}"
                );
            }

            // Failed validation must leave destination archive byte-for-byte untouched.
            assert_eq!(fs::read(&arc_path).unwrap(), before_bytes, "{ext}");

            // Normal subtree rename must succeed and remain cleanly extractable.
            let ren = rename_archive_entries(
                &arc_path,
                &[("old".into(), "new".into())],
                &MutateOptions::default(),
            )
            .unwrap();
            assert!(ren.renamed_entries >= 2, "{ext}");

            let out_dir = tmp.path().join(format!("out_{ext}"));
            let c_after = reg.open_path(&arc_path, None).unwrap();
            c_after
                .extract_to(&ExtractOptions::new(&out_dir), None)
                .unwrap();
            assert_eq!(
                fs::read(out_dir.join("new/sub/nested.txt")).unwrap(),
                b"nested",
                "{ext}"
            );
            assert!(!out_dir.join("old").exists(), "{ext}");
        }

        // 2. Implicit-only directory archives (no explicit dir headers) across ZIP, TAR, TAR.GZ.
        let implicit_zip_a = tmp.path().join("implicit_a.zip");
        write_test_zip_files(
            &implicit_zip_a,
            &[("a.txt", &b"alpha"[..]), ("dir/inside.txt", &b"inside"[..])],
        );
        let implicit_zip_b = tmp.path().join("implicit_b.zip");
        write_test_zip_files(
            &implicit_zip_b,
            &[("dir/inside.txt", &b"inside"[..]), ("a.txt", &b"alpha"[..])],
        );
        let implicit_tar_a = tmp.path().join("implicit_a.tar");
        write_test_tar(
            &implicit_tar_a,
            &[
                ("a.txt", false, &b"alpha"[..]),
                ("dir/inside.txt", false, &b"inside"[..]),
            ],
        );
        let implicit_tar_b = tmp.path().join("implicit_b.tar");
        write_test_tar(
            &implicit_tar_b,
            &[
                ("dir/inside.txt", false, &b"inside"[..]),
                ("a.txt", false, &b"alpha"[..]),
            ],
        );
        let implicit_tgz_a = tmp.path().join("implicit_a.tar.gz");
        write_test_tar_gz(
            &implicit_tgz_a,
            &[
                ("a.txt", false, &b"alpha"[..]),
                ("dir/inside.txt", false, &b"inside"[..]),
            ],
        );
        let implicit_tgz_b = tmp.path().join("implicit_b.tar.gz");
        write_test_tar_gz(
            &implicit_tgz_b,
            &[
                ("dir/inside.txt", false, &b"inside"[..]),
                ("a.txt", false, &b"alpha"[..]),
            ],
        );

        for arc_path in [
            implicit_zip_a,
            implicit_zip_b,
            implicit_tar_a,
            implicit_tar_b,
            implicit_tgz_a,
            implicit_tgz_b,
        ] {
            let c = reg.open_path(&arc_path, None).unwrap();
            assert!(
                c.entries().iter().all(|e| !e.is_dir),
                "{}: expected implicit-only dirs",
                arc_path.display()
            );
            let before_bytes = fs::read(&arc_path).unwrap();

            for (old_s, new_s) in [
                ("a.txt", "dir"),
                ("dir/inside.txt", "a.txt/child.txt"),
            ] {
                let err = rename_archive_entries(
                    &arc_path,
                    &[(old_s.into(), new_s.into())],
                    &MutateOptions::default(),
                )
                .unwrap_err();
                assert!(
                    err.to_string().contains("collision"),
                    "{}: {old_s} -> {new_s}: {err}",
                    arc_path.display()
                );
            }
            assert_eq!(fs::read(&arc_path).unwrap(), before_bytes);
        }

        // 3. File listed before its own explicit parent dir must succeed on subtree rename.
        let ordered_tar = tmp.path().join("ordered.tar");
        write_test_tar(
            &ordered_tar,
            &[
                ("old/a.txt", false, &b"alpha"[..]),
                ("old/", true, &b""[..]),
                ("other.txt", false, &b"other"[..]),
            ],
        );
        let ordered_tgz = tmp.path().join("ordered.tar.gz");
        write_test_tar_gz(
            &ordered_tgz,
            &[
                ("old/a.txt", false, &b"alpha"[..]),
                ("old/", true, &b""[..]),
                ("other.txt", false, &b"other"[..]),
            ],
        );
        for arc_path in [ordered_tar, ordered_tgz] {
            let ren = rename_archive_entries(
                &arc_path,
                &[("old".into(), "new".into())],
                &MutateOptions::default(),
            )
            .unwrap();
            assert_eq!(ren.renamed_entries, 2);
            let c = reg.open_path(&arc_path, None).unwrap();
            let entry = c.entries().iter().find(|e| e.path == "new/a.txt").unwrap();
            assert_eq!(c.read_entry_bytes(entry.id, None, None).unwrap(), b"alpha");
        }
    }
}
