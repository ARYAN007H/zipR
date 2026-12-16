pub mod core_archives;
pub mod detect;
pub mod disk_fs;
pub mod installers;
pub mod zip_writer;

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{BufReader, Cursor, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use rayon::prelude::*;
use walkdir::WalkDir;
use zipr_codecs::{compress_bytes, compress_gzip, crc32_hash};
use zipr_core::{
    ArchiveContainer, ArchiveSource, CodecId, ConflictPolicy, ExtractOptions, ExtractSummary,
    FormatId, ProgressUpdate, Result, ZiprError, normalize_vfs_path, sanitize_extract_path,
    unique_rename_path,
};
use zipr_format::{ZiprContainer, ZiprInputFile, ZiprPackOptions, ZiprPackStats, write_zipr_archive};
use zipr_rar::open_rar;

pub use detect::{detect_format, is_extractable_nested_archive};

#[derive(Default)]
pub struct ZiprRegistry;

impl ZiprRegistry {
    pub fn open_path(&self, path: &Path, password: Option<&str>) -> Result<Arc<dyn ArchiveContainer>> {
        let source = ArchiveSource::open_file(path)?;
        self.open_source(source, password)
    }

    pub fn open_source(
        &self,
        source: ArchiveSource,
        password: Option<&str>,
    ) -> Result<Arc<dyn ArchiveContainer>> {
        let format = detect_format(source.as_bytes(), Some(source.name()))?;
        match format {
            FormatId::Zipr => Ok(Arc::new(ZiprContainer::open(source)?)),
            FormatId::Zip => Ok(Arc::new(core_archives::ZipContainer::open(source)?)),
            FormatId::SevenZ => Ok(Arc::new(core_archives::SevenZContainer::open(
                source, password,
            )?)),
            FormatId::Tar => Ok(Arc::new(core_archives::TarContainer::open(source)?)),
            FormatId::Rar4 | FormatId::Rar5 => Ok(Arc::from(open_rar(source)?)),
            FormatId::Xz
            | FormatId::Lzma
            | FormatId::Gzip
            | FormatId::Bzip2
            | FormatId::Zstd
            | FormatId::Brotli
            | FormatId::Lz4
            | FormatId::CompressZ
            | FormatId::Base64
            | FormatId::Split => Ok(Arc::new(core_archives::SingleStreamContainer::open(
                format, source,
            )?)),
            FormatId::Wim
            | FormatId::Cab
            | FormatId::Chm
            | FormatId::MsiCom
            | FormatId::Nsis
            | FormatId::Ar
            | FormatId::Deb
            | FormatId::Rpm
            | FormatId::Cpio
            | FormatId::Arj
            | FormatId::Lzh
            | FormatId::Xar
            | FormatId::Mslz
            | FormatId::Ihex
            | FormatId::Swf
            | FormatId::Flv
            | FormatId::Elf
            | FormatId::Pe
            | FormatId::MachO
            | FormatId::Mub => Ok(Arc::new(installers::InstallerContainer::open(
                format, source,
            )?)),
            FormatId::Iso
            | FormatId::Udf
            | FormatId::Gpt
            | FormatId::Mbr
            | FormatId::Apm
            | FormatId::Fat
            | FormatId::Ntfs
            | FormatId::Ext
            | FormatId::Hfs
            | FormatId::Apfs
            | FormatId::SquashFs
            | FormatId::CramFs
            | FormatId::Dmg
            | FormatId::Sparse
            | FormatId::Vhd
            | FormatId::Vhdx
            | FormatId::Vdi
            | FormatId::Vmdk
            | FormatId::Qcow2
            | FormatId::Uefi
            | FormatId::Avb
            | FormatId::Lvm
            | FormatId::Lp => Ok(Arc::new(disk_fs::DiskImageContainer::open(format, source)?)),
        }
    }

    /// Ultra-fast parallel recursive archive extraction:
    /// Unpacks outer container entries across Rayon threads AND recursively opens/unpacks
    /// any nested archives directly in-memory without writing temporary archives to disk!
    pub fn extract_recursive(
        &self,
        source: ArchiveSource,
        options: &ExtractOptions,
        max_depth: usize,
        progress: Option<&flume::Sender<ProgressUpdate>>,
    ) -> Result<ExtractSummary> {
        let start = Instant::now();
        fs::create_dir_all(&options.dest_dir)?;

        let lower_name = source.name().to_ascii_lowercase();
        if (lower_name.ends_with(".tar.gz") || lower_name.ends_with(".tgz"))
            && source.as_bytes().starts_with(b"\x1F\x8B")
            && let Some(sum) =
                self.try_stream_tar_gz(&source, options, max_depth, progress, start)?
        {
            return Ok(sum);
        }

        let root = self.open_source(source, options.password.as_deref())?;
        let files_extracted = AtomicU64::new(0);
        let dirs_created = AtomicU64::new(0);
        let bytes_written = AtomicU64::new(0);
        let skipped = AtomicU64::new(0);

        self.extract_layer_parallel(
            root.as_ref(),
            &options.dest_dir,
            options,
            0,
            max_depth,
            &files_extracted,
            &dirs_created,
            &bytes_written,
            &skipped,
            progress,
        )?;

        Ok(ExtractSummary {
            files_extracted: files_extracted.load(Ordering::Relaxed),
            dirs_created: dirs_created.load(Ordering::Relaxed),
            bytes_written: bytes_written.load(Ordering::Relaxed),
            skipped: skipped.load(Ordering::Relaxed),
            elapsed_ms: start.elapsed().as_millis() as u64,
        })
    }

    /// Streams `.tar.gz` / `.tgz` directly through `zlib-rs` without allocating an intermediate
    /// whole-archive TAR buffer in memory, overlapping decompression with parallel disk writes.
    fn try_stream_tar_gz(
        &self,
        source: &ArchiveSource,
        options: &ExtractOptions,
        max_depth: usize,
        progress: Option<&flume::Sender<ProgressUpdate>>,
        start: Instant,
    ) -> Result<Option<ExtractSummary>> {
        let reader = BufReader::with_capacity(
            256 * 1024,
            flate2::read::MultiGzDecoder::new(Cursor::new(source.as_bytes())),
        );
        let mut tar = tar::Archive::new(reader);
        let Ok(iter) = tar.entries() else {
            return Ok(None);
        };

        struct TarWriteItem {
            target: PathBuf,
            data: Vec<u8>,
            mode: Option<u32>,
            vfs_path: String,
        }

        let stem = strip_nested_ext(source.name());
        let stem_tar = stem.strip_suffix(".tar").unwrap_or(&stem).to_string();
        let base_dest = options.dest_dir.join(stem_tar);
        fs::create_dir_all(&base_dest)?;

        let mut created_dirs: HashSet<PathBuf> = HashSet::new();
        created_dirs.insert(base_dest.clone());

        let files_extracted = AtomicU64::new(0);
        let dirs_created = AtomicU64::new(1);
        let bytes_written = AtomicU64::new(0);
        let skipped = AtomicU64::new(0);
        let first_err: Mutex<Option<ZiprError>> = Mutex::new(None);
        let aborted = AtomicBool::new(false);

        const POOL_CAP: usize = 64;
        let (tx, rx) = flume::bounded::<TarWriteItem>(POOL_CAP);
        let (pool_tx, pool_rx) = flume::bounded::<Vec<u8>>(POOL_CAP);
        let workers = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(2)
            .saturating_sub(1)
            .max(1);

        std::thread::scope(|s| {
            for _ in 0..workers {
                let rx_w = rx.clone();
                let pool_tx_w = pool_tx.clone();
                let files_ref = &files_extracted;
                let bytes_ref = &bytes_written;
                let err_ref = &first_err;
                let abort_ref = &aborted;
                let preserve_perms = options.preserve_permissions;
                s.spawn(move || {
                    while let Ok(mut item) = rx_w.recv() {
                        if abort_ref.load(Ordering::Relaxed) {
                            continue;
                        }
                        let res = (|| -> Result<()> {
                            let mut f = File::create(&item.target)?;
                            f.write_all(&item.data)?;
                            #[cfg(unix)]
                            if preserve_perms
                                && let Some(mode) = item.mode
                            {
                                use std::os::unix::fs::PermissionsExt;
                                let safe_mode = mode & 0o777;
                                if safe_mode != 0 {
                                    let _ = fs::set_permissions(
                                        &item.target,
                                        fs::Permissions::from_mode(safe_mode),
                                    );
                                }
                            }
                            let n = item.data.len() as u64;
                            let done_b = bytes_ref.fetch_add(n, Ordering::Relaxed) + n;
                            let done_f = files_ref.fetch_add(1, Ordering::Relaxed) + 1;
                            if let Some(p_tx) = progress
                                && done_f.is_multiple_of(128)
                            {
                                let _ = p_tx.try_send(ProgressUpdate {
                                    completed_files: done_f,
                                    total_files: 0,
                                    processed_bytes: done_b,
                                    total_bytes: 0,
                                    current_entry: item.vfs_path,
                                });
                            }
                            Ok(())
                        })();
                        if item.data.capacity() <= 4 * 1024 * 1024 {
                            item.data.clear();
                            let _ = pool_tx_w.try_send(item.data);
                        }
                        if let Err(e) = res {
                            abort_ref.store(true, Ordering::Relaxed);
                            if let Ok(mut g) = err_ref.lock()
                                && g.is_none()
                            {
                                *g = Some(e);
                            }
                        }
                    }
                });
            }
            drop(pool_tx);

            let prod_res: Result<()> = (|| {
                for item_res in iter {
                    if options.cancel_flag.load(Ordering::Relaxed) {
                        return Err(ZiprError::Cancelled);
                    }
                    if aborted.load(Ordering::Relaxed) {
                        break;
                    }
                    let mut entry =
                        item_res.map_err(|e| ZiprError::CorruptHeader(format!("TAR entry: {e}")))?;
                    let path_cow = entry
                        .path()
                        .map_err(|e| ZiprError::CorruptHeader(format!("TAR path: {e}")))?;
                    let vfs_path = normalize_vfs_path(&path_cow.to_string_lossy());
                    if vfs_path.is_empty() {
                        continue;
                    }
                    let target_base = sanitize_extract_path(&base_dest, &vfs_path)?;
                    if entry.header().entry_type().is_dir() {
                        if !created_dirs.contains(&target_base) {
                            fs::create_dir_all(&target_base)?;
                            let mut cur = target_base.as_path();
                            while cur != base_dest {
                                created_dirs.insert(cur.to_path_buf());
                                match cur.parent() {
                                    Some(p) => cur = p,
                                    None => break,
                                }
                            }
                            dirs_created.fetch_add(1, Ordering::Relaxed);
                        }
                        continue;
                    }
                    if !entry.header().entry_type().is_file() {
                        continue;
                    }

                    if let Some(parent) = target_base.parent()
                        && !created_dirs.contains(parent)
                    {
                        fs::create_dir_all(parent)?;
                        let mut cur = parent;
                        while cur != base_dest {
                            created_dirs.insert(cur.to_path_buf());
                            match cur.parent() {
                                Some(p) => cur = p,
                                None => break,
                            }
                        }
                        dirs_created.fetch_add(1, Ordering::Relaxed);
                    }

                    let target = if options.conflict != ConflictPolicy::Overwrite
                        && target_base.exists()
                    {
                        match options.conflict {
                            ConflictPolicy::Skip => {
                                skipped.fetch_add(1, Ordering::Relaxed);
                                continue;
                            }
                            ConflictPolicy::Rename => unique_rename_path(&target_base),
                            ConflictPolicy::Overwrite => target_base,
                        }
                    } else {
                        target_base
                    };

                    let raw_size = entry.size();
                    let mode = entry.header().mode().ok();
                    let mut buf = pool_rx.try_recv().unwrap_or_default();
                    buf.clear();
                    if raw_size <= 16 * 1024 * 1024 {
                        let len = raw_size as usize;
                        buf.resize(len, 0);
                        entry.read_exact(&mut buf)?;
                    } else {
                        buf.reserve(64 * 1024);
                        entry.read_to_end(&mut buf)?;
                    }

                    if max_depth > 0
                        && looks_like_archive_ext(&vfs_path)
                        && is_extractable_nested_archive(&vfs_path, &buf).is_some()
                    {
                        let nested_src = ArchiveSource::from_bytes(vfs_path.clone(), buf);
                        let nested_opts = ExtractOptions {
                            dest_dir: target
                                .parent()
                                .unwrap_or(&base_dest)
                                .join(strip_nested_ext(&vfs_path)),
                            password: options.password.clone(),
                            conflict: options.conflict,
                            verify_checksums: options.verify_checksums,
                            preserve_permissions: options.preserve_permissions,
                            selected_ids: None,
                            cancel_flag: options.cancel_flag.clone(),
                        };
                        let sum = self.extract_recursive(
                            nested_src,
                            &nested_opts,
                            max_depth - 1,
                            None,
                        )?;
                        files_extracted.fetch_add(sum.files_extracted, Ordering::Relaxed);
                        dirs_created.fetch_add(sum.dirs_created, Ordering::Relaxed);
                        bytes_written.fetch_add(sum.bytes_written, Ordering::Relaxed);
                        skipped.fetch_add(sum.skipped, Ordering::Relaxed);
                        continue;
                    }

                    if tx
                        .send(TarWriteItem {
                            target,
                            data: buf,
                            mode,
                            vfs_path,
                        })
                        .is_err()
                    {
                        break;
                    }
                }
                Ok(())
            })();

            drop(tx);
            if let Err(e) = prod_res {
                aborted.store(true, Ordering::Relaxed);
                if let Ok(mut g) = first_err.lock()
                    && g.is_none()
                {
                    *g = Some(e);
                }
            }
        });

        if let Some(err) = first_err.into_inner().ok().flatten() {
            return Err(err);
        }

        Ok(Some(ExtractSummary {
            files_extracted: files_extracted.load(Ordering::Relaxed),
            dirs_created: dirs_created.load(Ordering::Relaxed),
            bytes_written: bytes_written.load(Ordering::Relaxed),
            skipped: skipped.load(Ordering::Relaxed),
            elapsed_ms: start.elapsed().as_millis() as u64,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    fn extract_layer_parallel(
        &self,
        container: &dyn ArchiveContainer,
        layer_dest: &Path,
        options: &ExtractOptions,
        depth: usize,
        max_depth: usize,
        files_extracted: &AtomicU64,
        dirs_created: &AtomicU64,
        bytes_written: &AtomicU64,
        skipped: &AtomicU64,
        progress: Option<&flume::Sender<ProgressUpdate>>,
    ) -> Result<()> {
        let entries = container.entries();

        // Pre-create unique parent directories locally (zero cross-thread mutex contention).
        let mut unique_dirs: HashSet<PathBuf> = HashSet::new();
        let mut work_items: Vec<(usize, PathBuf)> = Vec::with_capacity(entries.len());

        for (idx, e) in entries.iter().enumerate() {
            if e.path.is_empty() {
                continue;
            }
            let target = sanitize_extract_path(layer_dest, &e.path)?;
            if e.is_dir {
                unique_dirs.insert(target);
            } else {
                if let Some(p) = target.parent() {
                    unique_dirs.insert(p.to_path_buf());
                }
                work_items.push((idx, target));
            }
        }

        if !unique_dirs.is_empty() {
            let mut dirs_vec: Vec<PathBuf> = unique_dirs.into_iter().collect();
            dirs_vec.sort_by_key(|p| std::cmp::Reverse(p.as_os_str().len()));
            let mut created_local: HashSet<PathBuf> = HashSet::new();
            let mut count = 0u64;
            for d in dirs_vec {
                if !created_local.contains(&d) {
                    fs::create_dir_all(&d)?;
                    let mut cur = d.as_path();
                    while cur != layer_dest {
                        created_local.insert(cur.to_path_buf());
                        match cur.parent() {
                            Some(p) => cur = p,
                            None => break,
                        }
                    }
                    count += 1;
                }
            }
            dirs_created.fetch_add(count, Ordering::Relaxed);
        }

        let total_files = work_items.len() as u64;

        work_items.par_iter().try_for_each(|(idx, target)| -> Result<()> {
            if options.cancel_flag.load(Ordering::Relaxed) {
                return Err(ZiprError::Cancelled);
            }
            let entry = &entries[*idx];
            let data = container.read_entry_arc(entry.id, options.password.as_deref())?;

            if options.verify_checksums {
                if let Some(expected_crc) = entry.crc32 {
                    let actual_crc = crc32_hash(&data);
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
                            expected: "blake3".into(),
                            actual: "mismatch".into(),
                        });
                    }
                }
            }

            if depth < max_depth && is_extractable_nested_archive(&entry.name, &data).is_some() {
                let nested_src = ArchiveSource::from_arc(entry.name.clone(), Arc::clone(&data));
                if let Ok(nested) = self.open_source(nested_src, options.password.as_deref()) {
                    let nested_dir_name = strip_nested_ext(&entry.name);
                    let nested_dest = target
                        .parent()
                        .unwrap_or(layer_dest)
                        .join(nested_dir_name);
                    fs::create_dir_all(&nested_dest)?;
                    let sub_has_archives = (depth + 1 < max_depth)
                        && nested
                            .entries()
                            .iter()
                            .any(|e| !e.is_dir && looks_like_archive_ext(&e.name));
                    if !sub_has_archives && nested.entries().len() >= 8 {
                        let sub_opts = ExtractOptions {
                            dest_dir: nested_dest,
                            password: options.password.clone(),
                            conflict: options.conflict,
                            verify_checksums: options.verify_checksums,
                            preserve_permissions: options.preserve_permissions,
                            selected_ids: None,
                            cancel_flag: options.cancel_flag.clone(),
                        };
                        let sum = nested.extract_to(&sub_opts, None)?;
                        files_extracted.fetch_add(sum.files_extracted, Ordering::Relaxed);
                        dirs_created.fetch_add(sum.dirs_created, Ordering::Relaxed);
                        bytes_written.fetch_add(sum.bytes_written, Ordering::Relaxed);
                        skipped.fetch_add(sum.skipped, Ordering::Relaxed);
                        return Ok(());
                    }
                    return self.extract_layer_parallel(
                        nested.as_ref(),
                        &nested_dest,
                        options,
                        depth + 1,
                        max_depth,
                        files_extracted,
                        dirs_created,
                        bytes_written,
                        skipped,
                        progress,
                    );
                }
                if options.conflict == ConflictPolicy::Skip && target.exists() {
                    skipped.fetch_add(1, Ordering::Relaxed);
                    return Ok(());
                }
                write_fast_file(target, &data)?;
                bytes_written.fetch_add(data.len() as u64, Ordering::Relaxed);
                files_extracted.fetch_add(1, Ordering::Relaxed);
                return Ok(());
            }

            if options.conflict == ConflictPolicy::Skip && target.exists() {
                skipped.fetch_add(1, Ordering::Relaxed);
                return Ok(());
            }

            write_fast_file(target, &data)?;
            let done_b =
                bytes_written.fetch_add(data.len() as u64, Ordering::Relaxed) + data.len() as u64;
            let done_f = files_extracted.fetch_add(1, Ordering::Relaxed) + 1;

            if depth == 0
                && let Some(tx) = progress
                && (done_f.is_multiple_of(128) || done_f == total_files)
            {
                let _ = tx.try_send(ProgressUpdate {
                    completed_files: done_f,
                    total_files,
                    processed_bytes: done_b,
                    total_bytes: 0,
                    current_entry: entry.path.clone(),
                });
            }
            Ok(())
        })?;

        Ok(())
    }
}

#[inline]
fn write_fast_file(path: &Path, data: &[u8]) -> Result<()> {
    match fs::write(path, data) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(path, data)?;
            Ok(())
        }
        Err(e) => Err(ZiprError::Io(e)),
    }
}

fn strip_nested_ext(name: &str) -> String {
    match name.rsplit_once('.') {
        Some((stem, _)) if !stem.is_empty() => stem.to_string(),
        _ => format!("{name}_extracted"),
    }
}

#[inline]
fn looks_like_archive_ext(name: &str) -> bool {
    let Some((_, ext)) = name.rsplit_once('.') else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "zip" | "zipx" | "zipr" | "7z" | "rar" | "tar" | "gz" | "tgz" | "xz" | "txz" | "zst"
            | "tzst" | "bz2" | "tbz2" | "tbz"
    )
}

#[derive(Debug, Clone)]
pub enum PackFormat {
    Zipr(ZiprPackOptions),
    Zip,
    SevenZ,
    Tar,
    TarZstd,
    TarGz,
}

#[derive(Debug, Clone)]
pub struct PackSummary {
    pub files: usize,
    pub raw_bytes: u64,
    pub packed_bytes: u64,
    pub elapsed_ms: u64,
}

pub fn pack_directory(src: &Path, dest: &Path, format: PackFormat) -> Result<PackSummary> {
    let start = Instant::now();
    let base = if src.is_file() {
        src.parent().unwrap_or_else(|| Path::new("."))
    } else {
        src
    };

    struct WalkItem {
        path: PathBuf,
        vfs_path: String,
        is_dir: bool,
    }

    let walk_items: Vec<WalkItem> = WalkDir::new(src)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter_map(|entry| {
            let path = entry.path();
            let rel = path.strip_prefix(base).unwrap_or(path);
            let rel_str = normalize_vfs_path(&rel.to_string_lossy());
            if rel_str.is_empty() {
                return None;
            }
            Some(WalkItem {
                path: path.to_path_buf(),
                vfs_path: rel_str,
                is_dir: entry.file_type().is_dir(),
            })
        })
        .collect();

    // Read all files in parallel across Rayon cores before compression.
    let collected: Vec<ZiprInputFile> = walk_items
        .into_par_iter()
        .map(|item| -> Result<ZiprInputFile> {
            let data = if item.is_dir {
                Vec::new()
            } else {
                fs::read(&item.path)?
            };
            Ok(ZiprInputFile {
                vfs_path: item.vfs_path,
                is_dir: item.is_dir,
                modified_unix: None,
                permissions: None,
                data,
            })
        })
        .collect::<Result<Vec<_>>>()?;

    let raw_bytes: u64 = collected
        .iter()
        .filter(|f| !f.is_dir)
        .map(|f| f.data.len() as u64)
        .sum();
    let file_count = collected.iter().filter(|f| !f.is_dir).count();

    match format {
        PackFormat::Zipr(opts) => {
            let stats: ZiprPackStats = write_zipr_archive(dest, &collected, &opts)?;
            Ok(PackSummary {
                files: stats.files,
                raw_bytes: stats.raw_bytes,
                packed_bytes: stats.packed_bytes,
                elapsed_ms: start.elapsed().as_millis() as u64,
            })
        }
        PackFormat::Zip => {
            let packed_bytes = zip_writer::write_zip_parallel(dest, &collected, 6)?;
            Ok(PackSummary {
                files: file_count,
                raw_bytes,
                packed_bytes,
                elapsed_ms: start.elapsed().as_millis() as u64,
            })
        }
        PackFormat::SevenZ => {
            let mut sz = sevenz_rust2::ArchiveWriter::create(dest).map_err(|e| ZiprError::Codec {
                codec: "7z".into(),
                message: e.to_string(),
            })?;
            for item in &collected {
                if !item.is_dir {
                    let mut ae = sevenz_rust2::ArchiveEntry::new_file(&item.vfs_path);
                    ae.size = item.data.len() as u64;
                    sz.push_archive_entry(ae, Some(Cursor::new(&item.data)))
                        .map_err(|e| ZiprError::Codec {
                            codec: "7z".into(),
                            message: e.to_string(),
                        })?;
                }
            }
            sz.finish().map_err(|e| ZiprError::Codec {
                codec: "7z".into(),
                message: e.to_string(),
            })?;
            let packed_bytes = fs::metadata(dest)?.len();
            Ok(PackSummary {
                files: file_count,
                raw_bytes,
                packed_bytes,
                elapsed_ms: start.elapsed().as_millis() as u64,
            })
        }
        PackFormat::Tar | PackFormat::TarZstd | PackFormat::TarGz => {
            let mut tar_buf = Vec::new();
            {
                let mut builder = tar::Builder::new(&mut tar_buf);
                for item in &collected {
                    if !item.is_dir {
                        let mut hdr = tar::Header::new_gnu();
                        hdr.set_size(item.data.len() as u64);
                        hdr.set_mode(0o644);
                        hdr.set_cksum();
                        builder.append_data(&mut hdr, &item.vfs_path, Cursor::new(&item.data))?;
                    }
                }
                builder.finish()?;
            }
            let out_bytes = match format {
                PackFormat::Tar => tar_buf,
                PackFormat::TarZstd => compress_bytes(CodecId::Zstd, &tar_buf, 3)?,
                PackFormat::TarGz => compress_gzip(&tar_buf, 6)?,
                _ => unreachable!(),
            };
            fs::write(dest, &out_bytes)?;
            Ok(PackSummary {
                files: file_count,
                raw_bytes,
                packed_bytes: out_bytes.len() as u64,
                elapsed_ms: start.elapsed().as_millis() as u64,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pack_and_open_zip_7z_zipr_tar() {
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src");
        fs::create_dir_all(src_dir.join("sub")).unwrap();
        let payload = b"hello zipR integration test! ".repeat(50);
        fs::write(src_dir.join("sub/file.txt"), &payload).unwrap();

        let reg = ZiprRegistry::default();

        for (ext, fmt) in [
            ("zipr", PackFormat::Zipr(ZiprPackOptions::default())),
            ("zip", PackFormat::Zip),
            ("7z", PackFormat::SevenZ),
            ("tar", PackFormat::Tar),
        ] {
            let out = tmp.path().join(format!("test.{ext}"));
            pack_directory(&src_dir, &out, fmt).unwrap();
            let opened = reg.open_path(&out, None).unwrap();
            assert!(!opened.entries().is_empty());
            let first_file = opened.entries().iter().find(|e| !e.is_dir).unwrap().id;
            let got = opened.read_entry_bytes(first_file, None, None).unwrap();
            assert_eq!(got, payload, "mismatch on .{ext}");

            let ext_dir = tmp.path().join(format!("out_{ext}"));
            let sum = opened
                .extract_to(&ExtractOptions::new(&ext_dir), None)
                .unwrap();
            assert_eq!(sum.files_extracted, 1, "extract count mismatch on .{ext}");
            let disk = fs::read(ext_dir.join("sub/file.txt")).unwrap();
            assert_eq!(disk, payload, "extracted bytes mismatch on .{ext}");
        }
    }

    #[test]
    fn extract_iso_synthetic() {
        let mut img = vec![0u8; 64 * 2048];
        let pvd = 16 * 2048;
        img[pvd] = 1;
        img[pvd + 1..pvd + 6].copy_from_slice(b"CD001");
        img[pvd + 156] = 34;
        img[pvd + 156 + 2..pvd + 156 + 6].copy_from_slice(&20u32.to_le_bytes());
        img[pvd + 156 + 10..pvd + 156 + 14].copy_from_slice(&2048u32.to_le_bytes());

        let term = 17 * 2048;
        img[term] = 255;
        img[term + 1..term + 6].copy_from_slice(b"CD001");

        // Root directory at LBA 20 containing "README.TXT;1" pointing to LBA 25
        let dir = 20 * 2048;
        let name = b"README.TXT;1";
        let rec_len = (33 + name.len()) as u8;
        img[dir] = rec_len;
        img[dir + 2..dir + 6].copy_from_slice(&25u32.to_le_bytes());
        img[dir + 10..dir + 14].copy_from_slice(&13u32.to_le_bytes());
        img[dir + 32] = name.len() as u8;
        img[dir + 33..dir + 33 + name.len()].copy_from_slice(name);

        let file_lba = 25 * 2048;
        img[file_lba..file_lba + 13].copy_from_slice(b"ISO-9660-OK!\n");

        let reg = ZiprRegistry::default();
        let opened = reg
            .open_source(ArchiveSource::from_bytes("disc.iso", img), None)
            .unwrap();
        assert_eq!(opened.format(), FormatId::Iso);
        assert_eq!(opened.entries().len(), 1);
        assert_eq!(opened.entries()[0].name, "README.TXT");
        let bytes = opened.read_entry_bytes(0, None, None).unwrap();
        assert_eq!(bytes, b"ISO-9660-OK!\n");
    }

    #[test]
    fn extract_recursive_tar_gz_streaming() {
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src");
        fs::create_dir_all(src_dir.join("nested")).unwrap();
        let payload = b"streaming tar.gz payload line\n".repeat(400);
        fs::write(src_dir.join("nested/alpha.txt"), &payload).unwrap();
        fs::write(src_dir.join("beta.txt"), b"second file").unwrap();

        let tgz_path = tmp.path().join("bundle.tar.gz");
        pack_directory(&src_dir, &tgz_path, PackFormat::TarGz).unwrap();

        let out_dir = tmp.path().join("out");
        let reg = ZiprRegistry::default();
        let src = ArchiveSource::open_file(&tgz_path).unwrap();
        let sum = reg
            .extract_recursive(src, &ExtractOptions::new(&out_dir), 4, None)
            .unwrap();
        assert_eq!(sum.files_extracted, 2);
        assert_eq!(fs::read(out_dir.join("bundle/nested/alpha.txt")).unwrap(), payload);
        assert_eq!(fs::read(out_dir.join("bundle/beta.txt")).unwrap(), b"second file");
    }
}
