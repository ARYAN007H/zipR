use std::collections::HashSet;
use std::fs;
use std::io::{self, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use walkdir::WalkDir;
use zipr_core::{
    BombLimits, ConflictPolicy, ExtractOptions, Result, VfsEntry, ZiprError, is_clean_rel_vfs,
    normalize_vfs_path, sanitize_extract_path, set_file_mtime_safe, set_file_permissions_safe,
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
    let registry = ZiprRegistry;
    let container = registry.open_path(archive_path, opts.password.as_deref())?;
    ensure_no_symlinks(container.entries())?;
    ensure_safe_rewrite_encryption(&pack_format, container.entries(), opts.password.as_deref())?;

    let mut seen_paths: HashSet<String> = HashSet::new();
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
        if !entry.is_dir && !seen_paths.insert(target_vfs.clone()) {
            return Err(ZiprError::Codec {
                codec: "mutate".into(),
                message: format!("rename collision: duplicate target entry '{target_vfs}'"),
            });
        }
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
}
