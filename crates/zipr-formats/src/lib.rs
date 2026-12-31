pub mod android_fw;
pub mod apfs;
pub mod chm;
pub mod core_archives;
pub mod cramfs;
pub mod detect;
pub mod disk_fs;
pub mod dmg;
pub mod extfs;
pub mod hfs;
pub mod installers;
pub mod lvm;
pub mod mutate;
pub mod nsis;
pub mod squashfs;
pub mod udf;
pub mod wim;
pub mod xar;
pub mod zip_writer;

use std::collections::HashSet;
use std::fs;
use std::io::{self, BufReader, BufWriter, Cursor, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use flate2::Decompress;
use rayon::prelude::*;
use walkdir::WalkDir;
use zipr_codecs::{crc32_hash, decompress_raw_deflate_into};
use zipr_core::{
    ArchiveContainer, ArchiveSource, BombLimits, CodecId, ConflictPolicy, ExtractOptions,
    ExtractSummary, FormatId, FormatSupport, OutputCacheFlusher, ProgressUpdate, Result, ZiprError,
    has_unsafe_path_chars, is_clean_rel_vfs, is_tight_memory_budget, normalize_vfs_path,
    open_or_replace_safe_file, open_target_for_policy_checked, sanitize_extract_path,
    set_file_mtime_safe, set_file_permissions_safe, strip_vfs_components,
    verify_existing_dir_not_symlink,
};
use zipr_format::{ZiprContainer, ZiprPackOptions, ZiprPackStats};
use zipr_rar::{open_rar_path, open_rar_with_password};

pub use detect::{detect_format, is_extractable_nested_archive};
pub use mutate::{
    MutateOptions, MutateSummary, delete_archive_entries, rename_archive_entries,
    update_archive_entries,
};

#[derive(Default)]
pub struct ZiprRegistry;

impl ZiprRegistry {
    pub fn open_path(&self, path: &Path, password: Option<&str>) -> Result<Arc<dyn ArchiveContainer>> {
        let source = ArchiveSource::open_file(path)?;
        if core_archives::SplitVolumeContainer::is_first_volume_path(path)
            && (core_archives::SplitVolumeContainer::has_multiple_volumes(path)
                || detect_format(source.as_bytes(), Some(source.name()))? == FormatId::Split)
        {
            return Ok(Arc::new(core_archives::SplitVolumeContainer::open_path(path)?));
        }
        if matches!(
            detect_format(source.as_bytes(), Some(source.name()))?,
            FormatId::Rar5
        ) && zipr_rar::parse_rar_part_path(path).is_some_and(|(_, _, n, _)| n == 1)
        {
            return Ok(Arc::from(open_rar_path(path, password)?));
        }
        self.open_source(source, password)
    }

    /// Opens an archive without auto-unwrapping compound compressed tar streams (`.tar.gz`, `.tar.xz`, etc.).
    pub fn open_path_raw(&self, path: &Path, password: Option<&str>) -> Result<Arc<dyn ArchiveContainer>> {
        let source = ArchiveSource::open_file(path)?;
        self.open_source_raw(source, password)
    }

    /// Opens an archive source without auto-unwrapping compound compressed tar streams.
    pub fn open_source_raw(
        &self,
        source: ArchiveSource,
        password: Option<&str>,
    ) -> Result<Arc<dyn ArchiveContainer>> {
        let format = detect_format(source.as_bytes(), Some(source.name()))?;
        if matches!(
            format,
            FormatId::Xz
                | FormatId::Lzma
                | FormatId::Gzip
                | FormatId::Bzip2
                | FormatId::Zstd
                | FormatId::Brotli
                | FormatId::Lz4
        ) {
            return Ok(Arc::new(core_archives::SingleStreamContainer::open(
                format, source,
            )?));
        }
        self.open_source(source, password)
    }

    pub fn open_source(
        &self,
        source: ArchiveSource,
        password: Option<&str>,
    ) -> Result<Arc<dyn ArchiveContainer>> {
        let format = detect_format(source.as_bytes(), Some(source.name()))?;
        if format.support() == FormatSupport::IdentifyOnly {
            return Err(ZiprError::UnsupportedFormat(format!(
                "{} is currently identify-only; extraction is not yet implemented",
                format.descriptor().name
            )));
        }
        match format {
            FormatId::Zipr => Ok(Arc::new(ZiprContainer::open_with_password(source, password)?)),
            FormatId::Zip => Ok(Arc::new(core_archives::ZipContainer::open(source)?)),
            FormatId::SevenZ => Ok(Arc::new(core_archives::SevenZContainer::open(
                source, password,
            )?)),
            FormatId::Tar => Ok(Arc::new(core_archives::TarContainer::open(source)?)),
            FormatId::Rar4 | FormatId::Rar5 => {
                Ok(Arc::from(open_rar_with_password(source, password)?))
            }
            FormatId::Xz
            | FormatId::Lzma
            | FormatId::Gzip
            | FormatId::Bzip2
            | FormatId::Zstd
            | FormatId::Brotli
            | FormatId::Lz4 => {
                if let Some(tar_container) =
                    core_archives::CompoundTarContainer::try_open(format, source.clone())?
                {
                    Ok(Arc::new(tar_container))
                } else {
                    Ok(Arc::new(core_archives::SingleStreamContainer::open(
                        format, source,
                    )?))
                }
            }
            FormatId::CompressZ
            | FormatId::Base64
            | FormatId::Split => Ok(Arc::new(core_archives::SingleStreamContainer::open(
                format, source,
            )?)),
            FormatId::SquashFs => Ok(Arc::new(squashfs::SquashFsContainer::open(source)?)),
            FormatId::CramFs => Ok(Arc::new(cramfs::CramFsContainer::open(source)?)),
            FormatId::Udf => Ok(Arc::new(udf::UdfContainer::open(source)?)),
            FormatId::Lp => Ok(Arc::new(android_fw::LpContainer::open(source)?)),
            FormatId::Avb => Ok(Arc::new(android_fw::AvbContainer::open(source)?)),
            FormatId::Uefi => Ok(Arc::new(android_fw::UefiContainer::open(source)?)),
            FormatId::Lvm => Ok(Arc::new(lvm::LvmContainer::open(source)?)),
            FormatId::Ext => Ok(Arc::new(extfs::ExtFsContainer::open(source)?)),
            FormatId::Xar => Ok(Arc::new(xar::XarContainer::open(source)?)),
            FormatId::Dmg => Ok(Arc::new(dmg::DmgContainer::open(source)?)),
            FormatId::Chm => Ok(Arc::new(chm::ChmContainer::open(source)?)),
            FormatId::Wim => Ok(Arc::new(wim::WimContainer::open(source)?)),
            FormatId::Hfs => Ok(Arc::new(hfs::HfsContainer::open(source)?)),
            FormatId::Apfs => Ok(Arc::new(apfs::ApfsContainer::open(source)?)),
            FormatId::Nsis => Ok(Arc::new(nsis::NsisContainer::open(source)?)),
            FormatId::Cab
            | FormatId::MsiCom
            | FormatId::Ar
            | FormatId::Deb
            | FormatId::Rpm
            | FormatId::Cpio
            | FormatId::Arj
            | FormatId::Lzh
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
            | FormatId::Gpt
            | FormatId::Mbr
            | FormatId::Apm
            | FormatId::Fat
            | FormatId::Ntfs
            | FormatId::Sparse
            | FormatId::Vhd
            | FormatId::Vhdx
            | FormatId::Vdi
            | FormatId::Vmdk
            | FormatId::Qcow2 => Ok(Arc::new(disk_fs::DiskImageContainer::open(format, source)?)),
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
        let guard = RecursiveGuard::with_source_size(options.bomb_limits, source.len() as u64);
        self.extract_recursive_guarded(
            source,
            options,
            0,
            max_depth.min(MAX_RECURSION_DEPTH),
            &guard,
            None,
            progress,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn extract_recursive_guarded(
        &self,
        source: ArchiveSource,
        options: &ExtractOptions,
        depth: usize,
        max_depth: usize,
        guard: &RecursiveGuard,
        ancestors: Option<&AncestorNode<'_>>,
        progress: Option<&flume::Sender<ProgressUpdate>>,
    ) -> Result<ExtractSummary> {
        let start = Instant::now();
        fs::create_dir_all(&options.dest_dir)?;
        verify_existing_dir_not_symlink(&options.dest_dir)?;

        let root_source = source.clone();
        let self_bytes = root_source.as_bytes();
        let fp = AncestorNode::fingerprint(self_bytes);
        if let Some(anc) = ancestors
            && anc.contains_exact(self_bytes, fp)
        {
            return Err(ZiprError::CorruptHeader(
                "recursive archive cycle (quine) detected".into(),
            ));
        }
        let self_node = AncestorNode {
            len: fp.0,
            head_crc: fp.1,
            tail_crc: fp.2,
            bytes: self_bytes,
            cached_hash: std::sync::OnceLock::new(),
            parent: ancestors,
        };

        let lower_name = source.name().to_ascii_lowercase();
        if (lower_name.ends_with(".tar.gz") || lower_name.ends_with(".tgz"))
            && self_bytes.starts_with(b"\x1F\x8B")
            && let Some(sum) = self.try_stream_tar_gz(
                &source,
                options,
                depth,
                max_depth,
                guard,
                Some(&self_node),
                progress,
                start,
            )?
        {
            return Ok(sum);
        }

        let root = self.open_source_raw(source, options.password.as_deref())?;
        let files_extracted = AtomicU64::new(0);
        let dirs_created = AtomicU64::new(0);
        let bytes_written = AtomicU64::new(0);
        let skipped = AtomicU64::new(0);

        self.extract_layer_parallel(
            root.as_ref(),
            &options.dest_dir,
            options,
            depth,
            max_depth,
            guard,
            Some(&self_node),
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

    /// Pipelined streaming `.tar.gz` / `.tgz` extractor:
    /// Streams `zlib-rs` inflate directly through a zero-crate-PAX-alloc 512-byte header parser
    /// and dispatches batches of 16 files over a bounded channel to parallel writer workers,
    /// overlapping decompression on Core 0 with parallel disk I/O across remaining cores without
    /// ever allocating a whole-archive buffer in RAM.
    #[allow(clippy::too_many_arguments)]
    fn try_stream_tar_gz(
        &self,
        source: &ArchiveSource,
        options: &ExtractOptions,
        depth: usize,
        max_depth: usize,
        guard: &RecursiveGuard,
        ancestors: Option<&AncestorNode<'_>>,
        progress: Option<&flume::Sender<ProgressUpdate>>,
        start: Instant,
    ) -> Result<Option<ExtractSummary>> {
        if let Some(fast_sum) = self.try_stream_tar_gz_batched(
            source,
            options,
            depth,
            max_depth,
            guard,
            ancestors,
            progress,
            start,
        )? {
            return Ok(Some(fast_sum));
        }

        self.try_stream_tar_gz_fallback(
            source,
            options,
            depth,
            max_depth,
            guard,
            ancestors,
            progress,
            start,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn try_stream_tar_gz_batched(
        &self,
        source: &ArchiveSource,
        options: &ExtractOptions,
        depth: usize,
        max_depth: usize,
        guard: &RecursiveGuard,
        ancestors: Option<&AncestorNode<'_>>,
        progress: Option<&flume::Sender<ProgressUpdate>>,
        start: Instant,
    ) -> Result<Option<ExtractSummary>> {
        source.advise_sequential();
        let mut reader =
            core_archives::open_pipelined_stream_reader(FormatId::Gzip, source.clone())?;

        struct TarWriteItem {
            target: PathBuf,
            data: Vec<u8>,
            mode: Option<u32>,
            mtime: Option<i64>,
            vfs_path: String,
        }

        let stem = strip_nested_ext(source.name());
        let stem_tar = stem.strip_suffix(".tar").unwrap_or(&stem).to_string();
        let base_dest = options.dest_dir.join(stem_tar);
        let base_created = ensure_dir_no_symlink(&options.dest_dir, &base_dest)?;
        let source_packed = source.len() as u64;
        let strip_n = if depth == 0 {
            options.strip_components
        } else {
            0
        };

        let mut created_dirs_vfs: HashSet<String> = HashSet::new();
        let mut created_dirs_path: HashSet<PathBuf> = HashSet::new();
        let mut seen_files_vfs: HashSet<String> = HashSet::new();
        created_dirs_path.insert(base_dest.clone());
        let mut last_parent_vfs = String::new();
        let mut last_parent_path = base_dest.clone();

        let files_extracted = AtomicU64::new(0);
        let dirs_created = AtomicU64::new(base_created);
        let bytes_written = AtomicU64::new(0);
        let skipped = AtomicU64::new(0);
        let first_err: Mutex<Option<ZiprError>> = Mutex::new(None);
        let aborted = AtomicBool::new(false);
        let need_fallback = AtomicBool::new(false);

        const BATCH_SIZE: usize = 16;
        const BATCH_BYTES_LIMIT: usize = 2 * 1024 * 1024;
        const CHAN_CAP: usize = 16;
        let tight_mem = is_tight_memory_budget();
        let pool_cap = if tight_mem { 64 } else { BATCH_SIZE * CHAN_CAP };
        let (tx, rx) = flume::bounded::<Vec<TarWriteItem>>(CHAN_CAP);
        let (pool_tx, pool_rx) = flume::bounded::<Vec<u8>>(pool_cap);
        let workers = if tight_mem {
            2usize
        } else {
            rayon::current_num_threads().clamp(2, 8)
        };
        let conflict = options.conflict;

        std::thread::scope(|s| {
            for _ in 0..workers {
                let rx_w = rx.clone();
                let pool_tx_w = pool_tx.clone();
                let files_ref = &files_extracted;
                let skipped_ref = &skipped;
                let bytes_ref = &bytes_written;
                let err_ref = &first_err;
                let abort_ref = &aborted;
                let preserve_perms = options.preserve_permissions;
                s.spawn(move || {
                    while let Ok(batch) = rx_w.recv() {
                        for mut item in batch {
                            if !abort_ref.load(Ordering::Relaxed) {
                                let res = (|| -> Result<()> {
                                    let req_mode = if preserve_perms { item.mode } else { None };
                                    let Some(mut opened) =
                                        open_target_for_policy_checked(&item.target, conflict, req_mode)?
                                    else {
                                        skipped_ref.fetch_add(1, Ordering::Relaxed);
                                        return Ok(());
                                    };
                                    if let Err(e) = opened.file.write_all(&item.data) {
                                        let created_new = opened.created_new;
                                        let opened_path = opened.path;
                                        drop(opened.file);
                                        if created_new {
                                            let _ = fs::remove_file(&opened_path);
                                        }
                                        return Err(ZiprError::Io(e));
                                    }
                                    #[cfg(unix)]
                                    if opened.needs_fchmod
                                        && let Some(mode) = req_mode
                                    {
                                        set_file_permissions_safe(&opened.file, mode);
                                    }
                                    set_file_mtime_safe(&opened.file, item.mtime);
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
                                if let Err(e) = res {
                                    abort_ref.store(true, Ordering::Relaxed);
                                    if let Ok(mut g) = err_ref.lock()
                                        && g.is_none()
                                    {
                                        *g = Some(e);
                                    }
                                }
                            }
                            if item.data.capacity() <= 4 * 1024 * 1024 {
                                item.data.clear();
                                let _ = pool_tx_w.try_send(item.data);
                            }
                        }
                    }
                });
            }
            drop(pool_tx);

            let prod_res: Result<()> = (|| {
                let mut hdr = [0u8; 512];
                let mut pad_buf = [0u8; 512];
                let mut pax_scratch: Vec<u8> = Vec::with_capacity(512);
                let mut pax_path: Option<String> = None;
                let mut pax_size: Option<u64> = None;
                let mut pax_sparse = false;
                let mut gnu_longname: Option<String> = None;
                let mut any_written = false;
                let mut batch: Vec<TarWriteItem> = Vec::with_capacity(BATCH_SIZE);
                let mut batch_bytes = 0usize;

                let read_exact_or_eof = |r: &mut dyn Read, out: &mut [u8]| -> io::Result<bool> {
                    let mut got = 0usize;
                    while got < out.len() {
                        let n = r.read(&mut out[got..])?;
                        if n == 0 {
                            if got == 0 {
                                return Ok(false);
                            }
                            return Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated TAR header",
                            ));
                        }
                        got += n;
                    }
                    Ok(true)
                };

                loop {
                    if options.cancel_flag.load(Ordering::Relaxed) {
                        return Err(ZiprError::Cancelled);
                    }
                    if aborted.load(Ordering::Relaxed) {
                        break;
                    }
                    let got_hdr = read_exact_or_eof(&mut reader, &mut hdr)
                        .map_err(|e| ZiprError::CorruptHeader(format!("TAR.GZ stream: {e}")))?;
                    if !got_hdr || hdr.iter().all(|&b| b == 0) {
                        drain_reader_to_eof(&mut reader, &options.cancel_flag)?;
                        break;
                    }

                    let Some(expected_chk) = core_archives::parse_tar_octal(&hdr[148..156]) else {
                        if !any_written {
                            need_fallback.store(true, Ordering::Relaxed);
                            return Ok(());
                        }
                        return Err(ZiprError::CorruptHeader("invalid TAR checksum".into()));
                    };
                    let mut sum: u32 = 8 * (b' ' as u32);
                    for &b in &hdr[0..148] {
                        sum += b as u32;
                    }
                    for &b in &hdr[156..512] {
                        sum += b as u32;
                    }
                    if sum as u64 != expected_chk {
                        if !any_written {
                            need_fallback.store(true, Ordering::Relaxed);
                            return Ok(());
                        }
                        return Err(ZiprError::CorruptHeader("TAR header checksum mismatch".into()));
                    }

                    let typeflag = hdr[156];
                    if typeflag == b'x' || typeflag == b'g' {
                        let meta_size = core_archives::parse_tar_octal(&hdr[124..136])
                            .ok_or_else(|| ZiprError::CorruptHeader("TAR PAX size".into()))?
                            as usize;
                        if meta_size > 1024 * 1024 {
                            return Err(ZiprError::CorruptHeader("TAR PAX block too large".into()));
                        }
                        let pad = (512 - (meta_size & 511)) & 511;
                        pax_scratch.resize(meta_size, 0);
                        reader
                            .read_exact(&mut pax_scratch)
                            .map_err(|e| ZiprError::CorruptHeader(format!("TAR PAX body: {e}")))?;
                        if pad > 0 {
                            reader
                                .read_exact(&mut pad_buf[..pad])
                                .map_err(|e| ZiprError::CorruptHeader(format!("TAR PAX pad: {e}")))?;
                        }
                        if typeflag == b'g' {
                            if meta_size > 0 && !any_written {
                                need_fallback.store(true, Ordering::Relaxed);
                                return Ok(());
                            }
                            if meta_size > 0 {
                                let mut g_path = None;
                                let mut g_size = None;
                                if parse_pax_block_strict(&pax_scratch, &mut g_path, &mut g_size)
                                    .is_err()
                                {
                                    return Err(ZiprError::CorruptHeader(
                                        "invalid PAX record".into(),
                                    ));
                                }
                            }
                        } else {
                            match parse_pax_block_strict(
                                &pax_scratch,
                                &mut pax_path,
                                &mut pax_size,
                            ) {
                                Ok(has_sparse) => {
                                    if has_sparse {
                                        if !any_written {
                                            need_fallback.store(true, Ordering::Relaxed);
                                            return Ok(());
                                        }
                                        pax_sparse = true;
                                    }
                                }
                                Err(()) => {
                                    if !any_written {
                                        need_fallback.store(true, Ordering::Relaxed);
                                        return Ok(());
                                    }
                                    return Err(ZiprError::CorruptHeader(
                                        "invalid PAX record".into(),
                                    ));
                                }
                            }
                        }
                        continue;
                    }

                    if typeflag == b'L' || typeflag == b'K' {
                        let meta_size = core_archives::parse_tar_octal(&hdr[124..136])
                            .ok_or_else(|| ZiprError::CorruptHeader("TAR GNU meta size".into()))?
                            as usize;
                        if meta_size > 64 * 1024 {
                            return Err(ZiprError::CorruptHeader("TAR GNU meta too large".into()));
                        }
                        let pad = (512 - (meta_size & 511)) & 511;
                        pax_scratch.resize(meta_size, 0);
                        reader
                            .read_exact(&mut pax_scratch)
                            .map_err(|e| ZiprError::CorruptHeader(format!("TAR GNU body: {e}")))?;
                        if pad > 0 {
                            reader
                                .read_exact(&mut pad_buf[..pad])
                                .map_err(|e| ZiprError::CorruptHeader(format!("TAR GNU pad: {e}")))?;
                        }
                        if typeflag == b'L' {
                            let s = std::str::from_utf8(&pax_scratch).map_err(|_| {
                                ZiprError::CorruptHeader("invalid UTF-8 GNU longname".into())
                            })?;
                            gnu_longname = Some(s.trim_end_matches('\0').to_string());
                        }
                        continue;
                    }

                    let pax_p = pax_path.take();
                    let gnu_p = gnu_longname.take();
                    let overridden_size = pax_size.take();
                    let is_sparse = std::mem::take(&mut pax_sparse);

                    if is_sparse || !matches!(typeflag, b'0' | 0 | b'5') {
                        // Skip symlinks/hardlinks/sparse entries cleanly.
                        if let Some(sz) = overridden_size
                            .or_else(|| core_archives::parse_tar_octal(&hdr[124..136]))
                            && sz > 0
                        {
                            skip_tar_bytes(&mut reader, sz)?;
                        }
                        if is_sparse {
                            skipped.fetch_add(1, Ordering::Relaxed);
                        }
                        continue;
                    }

                    let raw_name = if let Some(p) = pax_p.or(gnu_p) {
                        p
                    } else {
                        let name_end = hdr[0..100].iter().position(|&b| b == 0).unwrap_or(100);
                        let name_str = String::from_utf8_lossy(&hdr[0..name_end]);
                        let prefix_end = hdr[345..500].iter().position(|&b| b == 0).unwrap_or(155);
                        if prefix_end > 0 && &hdr[257..263] == b"ustar\0" {
                            let prefix_str = String::from_utf8_lossy(&hdr[345..345 + prefix_end]);
                            format!("{prefix_str}/{name_str}")
                        } else {
                            name_str.into_owned()
                        }
                    };

                    let is_dir = typeflag == b'5' || raw_name.ends_with('/');
                    let raw_size = if is_dir {
                        0
                    } else if let Some(s) = overridden_size {
                        s
                    } else {
                        match core_archives::parse_tar_octal(&hdr[124..136]) {
                            Some(s) => s,
                            None => {
                                if !any_written {
                                    need_fallback.store(true, Ordering::Relaxed);
                                    return Ok(());
                                }
                                return Err(ZiprError::CorruptHeader("invalid TAR size".into()));
                            }
                        }
                    };

                    let Some(vfs_path) =
                        validate_raw_and_strip_path(&base_dest, &raw_name, strip_n)?
                    else {
                        if raw_size > 0 {
                            skip_tar_bytes(&mut reader, raw_size)?;
                        }
                        continue;
                    };

                    if is_dir {
                        if seen_files_vfs.contains(&vfs_path) {
                            return Err(ZiprError::CorruptHeader(format!(
                                "conflicting file and directory path in archive: {vfs_path}"
                            )));
                        }
                        let dir_target = if is_clean_rel_vfs(&vfs_path) {
                            if created_dirs_vfs.contains(&vfs_path) {
                                continue;
                            }
                            base_dest.join(&vfs_path)
                        } else {
                            sanitize_extract_path(&base_dest, &vfs_path)?
                        };
                        if !created_dirs_path.contains(&dir_target) {
                            let added = ensure_dir_no_symlink_cached(
                                &base_dest,
                                &dir_target,
                                &mut created_dirs_path,
                            )?;
                            if added > 0 {
                                dirs_created.fetch_add(added, Ordering::Relaxed);
                            }
                        }
                        created_dirs_vfs.insert(vfs_path);
                        continue;
                    }

                    if created_dirs_vfs.contains(&vfs_path) {
                        return Err(ZiprError::CorruptHeader(format!(
                            "conflicting file and directory path in archive: {vfs_path}"
                        )));
                    }

                    let target_base = if is_clean_rel_vfs(&vfs_path) {
                        if let Some(slash) = vfs_path.rfind('/') {
                            let parent_vfs = &vfs_path[..slash];
                            if parent_vfs != last_parent_vfs {
                                if !created_dirs_vfs.contains(parent_vfs) {
                                    let p_dir = base_dest.join(parent_vfs);
                                    let added = ensure_dir_no_symlink_cached(
                                        &base_dest,
                                        &p_dir,
                                        &mut created_dirs_path,
                                    )?;
                                    if added > 0 {
                                        dirs_created.fetch_add(added, Ordering::Relaxed);
                                    }
                                    created_dirs_vfs.insert(parent_vfs.to_string());
                                    last_parent_path = p_dir;
                                } else {
                                    last_parent_path.clone_from(&base_dest);
                                    last_parent_path.push(parent_vfs);
                                }
                                last_parent_vfs.clear();
                                last_parent_vfs.push_str(parent_vfs);
                            }
                        }
                        base_dest.join(&vfs_path)
                    } else {
                        let t = sanitize_extract_path(&base_dest, &vfs_path)?;
                        if created_dirs_path.contains(&t) {
                            return Err(ZiprError::CorruptHeader(format!(
                                "conflicting file and directory path in archive: {vfs_path}"
                            )));
                        }
                        if let Some(parent) = t.parent()
                            && parent != last_parent_path.as_path()
                        {
                            if !created_dirs_path.contains(parent) {
                                let added = ensure_dir_no_symlink_cached(
                                    &base_dest,
                                    parent,
                                    &mut created_dirs_path,
                                )?;
                                if added > 0 {
                                    dirs_created.fetch_add(added, Ordering::Relaxed);
                                }
                            }
                            last_parent_path.clear();
                            last_parent_path.push(parent);
                            last_parent_vfs.clear();
                        }
                        t
                    };

                    let maybe_nested_archive =
                        depth < max_depth && looks_like_archive_ext(&vfs_path);
                    if maybe_nested_archive && raw_size > MAX_NESTED_ARCHIVE_BYTES {
                        return Err(ZiprError::CorruptHeader(
                            "nested archive exceeds 2 GiB RAM inspection safety limit".into(),
                        ));
                    }
                    guard.check_entry_ratio(&vfs_path, raw_size, source_packed)?;

                    let target = target_base;
                    seen_files_vfs.insert(vfs_path.clone());

                    const STREAM_DIRECT_THRESHOLD: u64 = 4 * 1024 * 1024;
                    if raw_size > STREAM_DIRECT_THRESHOLD && !maybe_nested_archive {
                        if !batch.is_empty() {
                            let send_batch = std::mem::replace(
                                &mut batch,
                                Vec::with_capacity(BATCH_SIZE),
                            );
                            batch_bytes = 0;
                            if tx.send(send_batch).is_err() {
                                break;
                            }
                        }
                        if options.conflict != ConflictPolicy::Skip
                            || fs::symlink_metadata(&target).is_err()
                        {
                            guard.check_budget_before_read(
                                depth,
                                &vfs_path,
                                raw_size,
                                source_packed,
                            )?;
                        }
                        let mode = core_archives::parse_tar_octal(&hdr[100..108]).map(|m| m as u32);
                        let mtime = core_archives::parse_tar_octal(&hdr[136..148]).map(|m| m as i64);
                        any_written = true;
                        let req_mode = if options.preserve_permissions {
                            mode
                        } else {
                            None
                        };
                        let mut skip_body = false;
                        let mut opened_opt =
                            open_target_for_policy_checked(&target, conflict, req_mode)?;
                        if opened_opt.is_none() {
                            skipped.fetch_add(1, Ordering::Relaxed);
                            skip_body = true;
                        }
                        let mut stream_buf = pool_rx.try_recv().unwrap_or_default();
                        stream_buf.resize(256 * 1024, 0);
                        let mut flusher = OutputCacheFlusher::new();
                        let mut remaining = raw_size;
                        let mut pending_guard = 0u64;
                        let has_total_cap = guard.limits.max_total_bytes.is_some();
                        let stream_res = (|| -> Result<()> {
                            if !skip_body {
                                guard.reserve_files_and_bytes(depth, 1, 0)?;
                            }
                            while remaining > 0 {
                                if options.cancel_flag.load(Ordering::Relaxed) {
                                    return Err(ZiprError::Cancelled);
                                }
                                let want = stream_buf.len().min(remaining as usize);
                                let n = reader.read(&mut stream_buf[..want]).map_err(|e| {
                                    ZiprError::CorruptHeader(format!("TAR entry body: {e}"))
                                })?;
                                if n == 0 {
                                    return Err(ZiprError::CorruptHeader(
                                        "truncated TAR entry".into(),
                                    ));
                                }
                                if !skip_body {
                                    pending_guard = pending_guard.saturating_add(n as u64);
                                    if has_total_cap
                                        || depth > 0
                                        || pending_guard >= 4 * 1024 * 1024
                                    {
                                        guard.reserve_files_and_bytes(depth, 0, pending_guard)?;
                                        pending_guard = 0;
                                    }
                                    if let Some(ref mut opened) = opened_opt {
                                        opened.file.write_all(&stream_buf[..n])?;
                                        flusher.on_write(&opened.file, n as u64);
                                    }
                                    bytes_written.fetch_add(n as u64, Ordering::Relaxed);
                                }
                                remaining -= n as u64;
                            }
                            if !skip_body && pending_guard > 0 {
                                guard.reserve_files_and_bytes(depth, 0, pending_guard)?;
                            }
                            let pad = ((512 - (raw_size & 511)) & 511) as usize;
                            if pad > 0 {
                                reader.read_exact(&mut pad_buf[..pad]).map_err(|e| {
                                    ZiprError::CorruptHeader(format!("TAR entry pad: {e}"))
                                })?;
                            }
                            Ok(())
                        })();
                        if let Err(e) = stream_res {
                            if let Some(opened) = opened_opt.take() {
                                let created_new = opened.created_new;
                                let opened_path = opened.path;
                                drop(opened.file);
                                if created_new {
                                    let _ = fs::remove_file(&opened_path);
                                }
                            }
                            return Err(e);
                        }
                        if let Some(opened) = opened_opt {
                            #[cfg(unix)]
                            if opened.needs_fchmod
                                && let Some(m) = req_mode
                            {
                                set_file_permissions_safe(&opened.file, m);
                            }
                            set_file_mtime_safe(&opened.file, mtime);
                            let done_f = files_extracted.fetch_add(1, Ordering::Relaxed) + 1;
                            if let Some(p_tx) = progress
                                && done_f.is_multiple_of(16)
                            {
                                let _ = p_tx.try_send(ProgressUpdate {
                                    completed_files: done_f,
                                    total_files: 0,
                                    processed_bytes: bytes_written.load(Ordering::Relaxed),
                                    total_bytes: 0,
                                    current_entry: vfs_path,
                                });
                            }
                        }
                        continue;
                    }

                    let len = usize::try_from(raw_size).map_err(|_| {
                        ZiprError::CorruptHeader("TAR entry exceeds addressable memory".into())
                    })?;
                    let reserved_before_read = if !maybe_nested_archive {
                        guard.check_budget_before_read(depth, &vfs_path, raw_size, source_packed)?;
                        guard.reserve_files_and_bytes(depth, 1, raw_size)?;
                        true
                    } else {
                        false
                    };
                    let mut buf = pool_rx.try_recv().unwrap_or_default();
                    buf.clear();
                    if len > 0 {
                        if len <= 16 * 1024 * 1024 {
                            buf.resize(len, 0);
                            reader.read_exact(&mut buf[..len]).map_err(|e| {
                                ZiprError::CorruptHeader(format!("TAR entry body: {e}"))
                            })?;
                        } else {
                            buf.reserve(len.min(64 * 1024));
                            (&mut reader)
                                .take(raw_size)
                                .read_to_end(&mut buf)
                                .map_err(|e| {
                                    ZiprError::CorruptHeader(format!("TAR entry body: {e}"))
                                })?;
                            if buf.len() != len {
                                return Err(ZiprError::CorruptHeader("truncated TAR entry".into()));
                            }
                        }
                        let pad = (512 - (len & 511)) & 511;
                        if pad > 0 {
                            reader.read_exact(&mut pad_buf[..pad]).map_err(|e| {
                                ZiprError::CorruptHeader(format!("TAR entry pad: {e}"))
                            })?;
                        }
                    }

                    let mode = core_archives::parse_tar_octal(&hdr[100..108]).map(|m| m as u32);
                    let mtime = core_archives::parse_tar_octal(&hdr[136..148]).map(|m| m as i64);
                    any_written = true;

                    if depth < max_depth
                        && looks_like_archive_ext(&vfs_path)
                        && is_extractable_nested_archive(&vfs_path, &buf).is_some()
                    {
                        if !batch.is_empty() {
                            let send_batch = std::mem::replace(
                                &mut batch,
                                Vec::with_capacity(BATCH_SIZE),
                            );
                            batch_bytes = 0;
                            if tx.send(send_batch).is_err() {
                                break;
                            }
                        }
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
                            strip_components: 0,
                            cancel_flag: options.cancel_flag.clone(),
                            bomb_limits: options.bomb_limits,
                        };
                        let sum = self.extract_recursive_guarded(
                            nested_src,
                            &nested_opts,
                            depth + 1,
                            max_depth,
                            guard,
                            ancestors,
                            None,
                        )?;
                        files_extracted.fetch_add(sum.files_extracted, Ordering::Relaxed);
                        dirs_created.fetch_add(sum.dirs_created, Ordering::Relaxed);
                        bytes_written.fetch_add(sum.bytes_written, Ordering::Relaxed);
                        skipped.fetch_add(sum.skipped, Ordering::Relaxed);
                        continue;
                    }

                    if !reserved_before_read {
                        guard.reserve_files_and_bytes(depth, 1, buf.len() as u64)?;
                    }
                    batch_bytes += buf.len();
                    batch.push(TarWriteItem {
                        target,
                        data: buf,
                        mode,
                        mtime,
                        vfs_path: if progress.is_some() {
                            vfs_path
                        } else {
                            String::new()
                        },
                    });

                    if batch.len() >= BATCH_SIZE || batch_bytes >= BATCH_BYTES_LIMIT {
                        let send_batch =
                            std::mem::replace(&mut batch, Vec::with_capacity(BATCH_SIZE));
                        batch_bytes = 0;
                        if tx.send(send_batch).is_err() {
                            break;
                        }
                    }
                }

                if !batch.is_empty() && !aborted.load(Ordering::Relaxed) {
                    let _ = tx.send(batch);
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
        if need_fallback.load(Ordering::Relaxed) {
            return Ok(None);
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
    fn try_stream_tar_gz_fallback(
        &self,
        source: &ArchiveSource,
        options: &ExtractOptions,
        depth: usize,
        max_depth: usize,
        guard: &RecursiveGuard,
        ancestors: Option<&AncestorNode<'_>>,
        progress: Option<&flume::Sender<ProgressUpdate>>,
        start: Instant,
    ) -> Result<Option<ExtractSummary>> {
        source.advise_sequential();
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
        let base_created = ensure_dir_no_symlink(&options.dest_dir, &base_dest)?;
        let source_packed = source.len() as u64;
        let strip_n = if depth == 0 {
            options.strip_components
        } else {
            0
        };

        let mut created_dirs: HashSet<PathBuf> = HashSet::new();
        let mut seen_files: HashSet<PathBuf> = HashSet::new();
        created_dirs.insert(base_dest.clone());
        let mut last_parent = base_dest.clone();

        let files_extracted = AtomicU64::new(0);
        let dirs_created = AtomicU64::new(base_created);
        let bytes_written = AtomicU64::new(0);
        let skipped = AtomicU64::new(0);
        let first_err: Mutex<Option<ZiprError>> = Mutex::new(None);
        let aborted = AtomicBool::new(false);

        const POOL_CAP: usize = 64;
        let (tx, rx) = flume::bounded::<TarWriteItem>(POOL_CAP);
        let (pool_tx, pool_rx) = flume::bounded::<Vec<u8>>(POOL_CAP);
        let workers = 2usize;
        let conflict = options.conflict;
        let mut completed_iter = false;

        std::thread::scope(|s| {
            for _ in 0..workers {
                let rx_w = rx.clone();
                let pool_tx_w = pool_tx.clone();
                let files_ref = &files_extracted;
                let skipped_ref = &skipped;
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
                            let req_mode = if preserve_perms { item.mode } else { None };
                            let Some(mut opened) =
                                open_target_for_policy_checked(&item.target, conflict, req_mode)?
                            else {
                                skipped_ref.fetch_add(1, Ordering::Relaxed);
                                return Ok(());
                            };
                            if let Err(e) = opened.file.write_all(&item.data) {
                                let created_new = opened.created_new;
                                let opened_path = opened.path;
                                drop(opened.file);
                                if created_new {
                                    let _ = fs::remove_file(&opened_path);
                                }
                                return Err(ZiprError::Io(e));
                            }
                            #[cfg(unix)]
                            if opened.needs_fchmod
                                && let Some(mode) = req_mode
                            {
                                set_file_permissions_safe(&opened.file, mode);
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
                let mut finished_loop = true;
                for item_res in iter {
                    if options.cancel_flag.load(Ordering::Relaxed) {
                        return Err(ZiprError::Cancelled);
                    }
                    if aborted.load(Ordering::Relaxed) {
                        finished_loop = false;
                        break;
                    }
                    let mut entry =
                        item_res.map_err(|e| ZiprError::CorruptHeader(format!("TAR entry: {e}")))?;
                    let entry_type = entry.header().entry_type();
                    let is_dir = entry_type.is_dir();
                    let is_file = entry_type.is_file();
                    if !is_dir && !is_file {
                        continue;
                    }
                    let raw_path = entry
                        .path()
                        .map_err(|e| ZiprError::CorruptHeader(format!("TAR path: {e}")))?
                        .to_string_lossy()
                        .into_owned();
                    let Some(vfs_path) =
                        validate_raw_and_strip_path(&base_dest, &raw_path, strip_n)?
                    else {
                        continue;
                    };
                    let target_base = sanitize_extract_path(&base_dest, &vfs_path)?;
                    if is_dir {
                        if seen_files.contains(&target_base) {
                            return Err(ZiprError::CorruptHeader(format!(
                                "conflicting file and directory path in archive: {vfs_path}"
                            )));
                        }
                        if !created_dirs.contains(&target_base) {
                            let added = ensure_dir_no_symlink_cached(
                                &base_dest,
                                &target_base,
                                &mut created_dirs,
                            )?;
                            if added > 0 {
                                dirs_created.fetch_add(added, Ordering::Relaxed);
                            }
                        }
                        continue;
                    }
                    if created_dirs.contains(&target_base) {
                        return Err(ZiprError::CorruptHeader(format!(
                            "conflicting file and directory path in archive: {vfs_path}"
                        )));
                    }
                    seen_files.insert(target_base.clone());

                    if let Some(parent) = target_base.parent()
                        && parent != last_parent.as_path()
                    {
                        if !created_dirs.contains(parent) {
                            let added = ensure_dir_no_symlink_cached(
                                &base_dest,
                                parent,
                                &mut created_dirs,
                            )?;
                            if added > 0 {
                                dirs_created.fetch_add(added, Ordering::Relaxed);
                            }
                        }
                        last_parent.clear();
                        last_parent.push(parent);
                    }

                    let raw_size = entry.size();
                    let maybe_nested_archive =
                        depth < max_depth && looks_like_archive_ext(&vfs_path);
                    if maybe_nested_archive && raw_size > MAX_NESTED_ARCHIVE_BYTES {
                        return Err(ZiprError::CorruptHeader(
                            "nested archive exceeds 2 GiB RAM inspection safety limit".into(),
                        ));
                    }
                    guard.check_entry_ratio(&vfs_path, raw_size, source_packed)?;

                    const STREAM_DIRECT_THRESHOLD: u64 = 4 * 1024 * 1024;
                    if raw_size > STREAM_DIRECT_THRESHOLD && !maybe_nested_archive {
                        if options.conflict != ConflictPolicy::Skip
                            || fs::symlink_metadata(&target_base).is_err()
                        {
                            guard.check_budget_before_read(
                                depth,
                                &vfs_path,
                                raw_size,
                                source_packed,
                            )?;
                        }
                        let mode = entry.header().mode().ok();
                        let req_mode = if options.preserve_permissions {
                            mode
                        } else {
                            None
                        };
                        let Some(mut opened) =
                            open_target_for_policy_checked(&target_base, options.conflict, req_mode)?
                        else {
                            skipped.fetch_add(1, Ordering::Relaxed);
                            continue;
                        };
                        let mut stream_buf = pool_rx.try_recv().unwrap_or_default();
                        stream_buf.resize(256 * 1024, 0);
                        let mut flusher = OutputCacheFlusher::new();
                        let mut remaining = raw_size;
                        let mut pending_guard = 0u64;
                        let has_total_cap = guard.limits.max_total_bytes.is_some();
                        let stream_res = (|| -> Result<()> {
                            guard.reserve_files_and_bytes(depth, 1, 0)?;
                            while remaining > 0 {
                                if options.cancel_flag.load(Ordering::Relaxed) {
                                    return Err(ZiprError::Cancelled);
                                }
                                let want = stream_buf.len().min(remaining as usize);
                                let n = match entry.read(&mut stream_buf[..want]) {
                                    Ok(n) => n,
                                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                                    Err(e) => return Err(ZiprError::Io(e)),
                                };
                                if n == 0 {
                                    return Err(ZiprError::CorruptHeader(
                                        "truncated TAR stream entry".into(),
                                    ));
                                }
                                pending_guard = pending_guard.saturating_add(n as u64);
                                if has_total_cap
                                    || depth > 0
                                    || pending_guard >= 4 * 1024 * 1024
                                {
                                    guard.reserve_files_and_bytes(depth, 0, pending_guard)?;
                                    pending_guard = 0;
                                }
                                opened.file.write_all(&stream_buf[..n])?;
                                flusher.on_write(&opened.file, n as u64);
                                bytes_written.fetch_add(n as u64, Ordering::Relaxed);
                                remaining -= n as u64;
                            }
                            if pending_guard > 0 {
                                guard.reserve_files_and_bytes(depth, 0, pending_guard)?;
                            }
                            Ok(())
                        })();
                        if let Err(e) = stream_res {
                            let created_new = opened.created_new;
                            let opened_path = opened.path;
                            drop(opened.file);
                            if created_new {
                                let _ = fs::remove_file(&opened_path);
                            }
                            return Err(e);
                        }
                        #[cfg(unix)]
                        if opened.needs_fchmod
                            && let Some(m) = req_mode
                        {
                            set_file_permissions_safe(&opened.file, m);
                        }
                        let done_f = files_extracted.fetch_add(1, Ordering::Relaxed) + 1;
                        if let Some(p_tx) = progress
                            && done_f.is_multiple_of(16)
                        {
                            let _ = p_tx.try_send(ProgressUpdate {
                                completed_files: done_f,
                                total_files: 0,
                                processed_bytes: bytes_written.load(Ordering::Relaxed),
                                total_bytes: 0,
                                current_entry: vfs_path,
                            });
                        }
                        continue;
                    }

                    let target = target_base;

                    let len = usize::try_from(raw_size).map_err(|_| {
                        ZiprError::CorruptHeader("TAR entry exceeds addressable memory".into())
                    })?;
                    let reserved_before_read = if !maybe_nested_archive {
                        guard.check_budget_before_read(depth, &vfs_path, raw_size, source_packed)?;
                        guard.reserve_files_and_bytes(depth, 1, raw_size)?;
                        true
                    } else {
                        false
                    };
                    let mode = entry.header().mode().ok();
                    let mut buf = pool_rx.try_recv().unwrap_or_default();
                    buf.clear();
                    buf.reserve(len.min(64 * 1024));
                    std::io::Read::take(entry, raw_size).read_to_end(&mut buf)?;
                    if buf.len() != len {
                        return Err(ZiprError::CorruptHeader(
                            "truncated TAR stream entry".into(),
                        ));
                    }

                    if depth < max_depth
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
                            strip_components: 0,
                            cancel_flag: options.cancel_flag.clone(),
                            bomb_limits: options.bomb_limits,
                        };
                        let sum = self.extract_recursive_guarded(
                            nested_src,
                            &nested_opts,
                            depth + 1,
                            max_depth,
                            guard,
                            ancestors,
                            None,
                        )?;
                        files_extracted.fetch_add(sum.files_extracted, Ordering::Relaxed);
                        dirs_created.fetch_add(sum.dirs_created, Ordering::Relaxed);
                        bytes_written.fetch_add(sum.bytes_written, Ordering::Relaxed);
                        skipped.fetch_add(sum.skipped, Ordering::Relaxed);
                        continue;
                    }
                    if !reserved_before_read {
                        guard.reserve_files_and_bytes(depth, 1, buf.len() as u64)?;
                    }

                    if tx
                        .send(TarWriteItem {
                            target,
                            data: buf,
                            mode,
                            vfs_path: if progress.is_some() {
                                vfs_path
                            } else {
                                String::new()
                            },
                        })
                        .is_err()
                    {
                        finished_loop = false;
                        break;
                    }
                }
                completed_iter = finished_loop;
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
        if completed_iter {
            let mut raw_reader = tar.into_inner();
            drain_reader_to_eof(&mut raw_reader, &options.cancel_flag)?;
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
        guard: &RecursiveGuard,
        ancestors: Option<&AncestorNode<'_>>,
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
        let strip_n = if depth == 0 {
            options.strip_components
        } else {
            0
        };

        for (idx, e) in entries.iter().enumerate() {
            if e.path.is_empty() || e.is_symlink {
                continue;
            }
            let Some(eff_path) = validate_raw_and_strip_path(layer_dest, &e.path, strip_n)? else {
                continue;
            };
            let target = sanitize_extract_path(layer_dest, &eff_path)?;
            if e.is_dir {
                unique_dirs.insert(target);
            } else {
                if let Some(p) = target.parent() {
                    unique_dirs.insert(p.to_path_buf());
                }
                work_items.push((idx, target));
            }
        }

        for (_, target) in &work_items {
            if unique_dirs.contains(target) {
                return Err(ZiprError::CorruptHeader(format!(
                    "conflicting file and directory path in archive: {}",
                    target.display()
                )));
            }
        }

        if !unique_dirs.is_empty() {
            let mut dirs_vec: Vec<PathBuf> = unique_dirs.into_iter().collect();
            dirs_vec.sort();
            let mut created_local: HashSet<PathBuf> = HashSet::new();
            let mut count = 0u64;
            for d in dirs_vec {
                count += ensure_dir_no_symlink_cached(layer_dest, &d, &mut created_local)?;
            }
            if count > 0 {
                dirs_created.fetch_add(count, Ordering::Relaxed);
            }
        }

        let total_files = work_items.len() as u64;

        work_items.par_iter().try_for_each_init(
            || {
                (
                    Decompress::new(false),
                    Vec::<u8>::with_capacity(128 * 1024),
                    Vec::<NestedZipRec>::with_capacity(32),
                    PathBuf::with_capacity(256),
                    PathBuf::with_capacity(256),
                )
            },
            |(dec, scratch, zip_recs, nested_dest_buf, path_buf),
             (idx, target)| -> Result<()> {
                if options.cancel_flag.load(Ordering::Relaxed) {
                    return Err(ZiprError::Cancelled);
                }
                let entry = &entries[*idx];
                let maybe_nested_archive =
                    depth < max_depth && looks_like_archive_ext(&entry.name);

                // Zero-copy fast path for Store entries (e.g., nested ZIP shards inside an outer archive).
                let owned_arc: Option<Arc<Vec<u8>>>;
                let data: &[u8] = if let Some(borrowed) = container.try_borrow_store_slice(entry.id)
                {
                    guard.check_entry_ratio(&entry.path, entry.size, entry.packed_size)?;
                    guard.check_entry_ratio(
                        &entry.path,
                        borrowed.len() as u64,
                        entry.packed_size,
                    )?;
                    if !maybe_nested_archive {
                        guard.check_budget_before_read(
                            depth,
                            &entry.path,
                            borrowed.len() as u64,
                            entry.packed_size,
                        )?;
                    }
                    owned_arc = None;
                    borrowed
                } else {
                    guard.check_entry_ratio(&entry.path, entry.size, entry.packed_size)?;
                    if maybe_nested_archive && entry.size > MAX_NESTED_ARCHIVE_BYTES {
                        return Err(ZiprError::CorruptHeader(
                            "nested archive exceeds 2 GiB RAM inspection safety limit".into(),
                        ));
                    }
                    if !maybe_nested_archive {
                        guard.check_budget_before_read(
                            depth,
                            &entry.path,
                            entry.size,
                            entry.packed_size,
                        )?;
                    }
                    if entry.solid_group.is_some() {
                        let arc = container.read_entry_arc(entry.id, options.password.as_deref())?;
                        owned_arc = Some(arc);
                    } else {
                        let read_limits = if maybe_nested_archive {
                            let mut lim = guard.limits;
                            lim.max_total_files = None;
                            lim.max_total_bytes = Some(MAX_NESTED_ARCHIVE_BYTES);
                            lim
                        } else {
                            guard.entry_limits(depth)
                        };
                        let mut buf = Vec::with_capacity((entry.size.min(64 * 1024)) as usize);
                        container.write_entry_to(
                            entry.id,
                            options.password.as_deref(),
                            &read_limits,
                            Some(&options.cancel_flag),
                            &mut buf,
                        )?;
                        owned_arc = Some(Arc::new(buf));
                    }
                    owned_arc.as_ref().expect("just set").as_slice()
                };
                guard.check_entry_ratio(&entry.path, data.len() as u64, entry.packed_size)?;

                if options.verify_checksums {
                    if let Some(expected_crc) = entry.crc32 {
                        let actual_crc = crc32_hash(data);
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
                                expected: "blake3".into(),
                                actual: "mismatch".into(),
                            });
                        }
                    }
                }

                if depth < max_depth && is_extractable_nested_archive(&entry.name, data).is_some() {
                    let fp = AncestorNode::fingerprint(data);
                    if let Some(anc) = ancestors
                        && anc.contains_exact(data, fp)
                    {
                        return Err(ZiprError::CorruptHeader(
                            "recursive archive cycle (quine) detected".into(),
                        ));
                    }
                    let child_node = AncestorNode {
                        len: fp.0,
                        head_crc: fp.1,
                        tail_crc: fp.2,
                        bytes: data,
                        cached_hash: std::sync::OnceLock::new(),
                        parent: ancestors,
                    };

                    if data.starts_with(b"PK\x03\x04") {
                        nested_dest_buf.clear();
                        nested_dest_buf.push(target.parent().unwrap_or(layer_dest));
                        push_strip_nested_ext(nested_dest_buf, &entry.name);
                        if let Some((f_cnt, d_cnt, b_cnt, s_cnt)) = try_fast_unwrap_nested_zip(
                            data,
                            layer_dest,
                            nested_dest_buf,
                            options,
                            guard,
                            depth + 1,
                            dec,
                            scratch,
                            zip_recs,
                            path_buf,
                        )? {
                            files_extracted.fetch_add(f_cnt, Ordering::Relaxed);
                            dirs_created.fetch_add(d_cnt, Ordering::Relaxed);
                            bytes_written.fetch_add(b_cnt, Ordering::Relaxed);
                            skipped.fetch_add(s_cnt, Ordering::Relaxed);
                            return Ok(());
                        }
                    }

                    let nested_arc = owned_arc
                        .as_ref()
                        .map(Arc::clone)
                        .unwrap_or_else(|| Arc::new(data.to_vec()));
                    let nested_src = ArchiveSource::from_arc(entry.name.clone(), nested_arc);
                    if let Ok(nested) = self.open_source_raw(nested_src, options.password.as_deref()) {
                        let nested_dir_name = strip_nested_ext(&entry.name);
                        let nested_dest = target
                            .parent()
                            .unwrap_or(layer_dest)
                            .join(nested_dir_name);
                        let sub_has_archives = (depth + 1 < max_depth)
                            && nested
                                .entries()
                                .iter()
                                .any(|e| !e.is_dir && looks_like_archive_ext(&e.name));
                        if !sub_has_archives && nested.entries().len() >= 8 {
                            let mut sub_files = 0u64;
                            let mut sub_bytes = 0u64;
                            for e in nested.entries() {
                                if e.is_dir || e.is_symlink {
                                    continue;
                                }
                                guard.check_entry_ratio(&e.path, e.size, e.packed_size)?;
                                sub_files = sub_files.saturating_add(1);
                                sub_bytes = sub_bytes.saturating_add(e.size);
                            }
                            let sub_limits = guard.entry_limits(depth + 1);
                            guard.reserve_files_and_bytes(depth + 1, sub_files, sub_bytes)?;
                            dirs_created.fetch_add(
                                ensure_dir_no_symlink(layer_dest, &nested_dest)?,
                                Ordering::Relaxed,
                            );
                            let sub_opts = ExtractOptions {
                                dest_dir: nested_dest,
                                password: options.password.clone(),
                                conflict: options.conflict,
                                verify_checksums: options.verify_checksums,
                                preserve_permissions: options.preserve_permissions,
                                selected_ids: None,
                                strip_components: 0,
                                cancel_flag: options.cancel_flag.clone(),
                                bomb_limits: sub_limits,
                            };
                            let sum = nested.extract_to(&sub_opts, None)?;
                            if sum.bytes_written > sub_bytes || sum.files_extracted > sub_files {
                                guard.reserve_files_and_bytes(
                                    depth + 1,
                                    sum.files_extracted.saturating_sub(sub_files),
                                    sum.bytes_written.saturating_sub(sub_bytes),
                                )?;
                            }
                            files_extracted.fetch_add(sum.files_extracted, Ordering::Relaxed);
                            dirs_created.fetch_add(sum.dirs_created, Ordering::Relaxed);
                            bytes_written.fetch_add(sum.bytes_written, Ordering::Relaxed);
                            skipped.fetch_add(sum.skipped, Ordering::Relaxed);
                            return Ok(());
                        }
                        dirs_created.fetch_add(
                            ensure_dir_no_symlink(layer_dest, &nested_dest)?,
                            Ordering::Relaxed,
                        );
                        return self.extract_layer_parallel(
                            nested.as_ref(),
                            &nested_dest,
                            options,
                            depth + 1,
                            max_depth,
                            guard,
                            Some(&child_node),
                            files_extracted,
                            dirs_created,
                            bytes_written,
                            skipped,
                            progress,
                        );
                    }
                    guard.reserve_files_and_bytes(depth, 1, data.len() as u64)?;
                    if !write_fast_file_with_policy(layer_dest, target, data, options.conflict)? {
                        skipped.fetch_add(1, Ordering::Relaxed);
                        return Ok(());
                    }
                    bytes_written.fetch_add(data.len() as u64, Ordering::Relaxed);
                    files_extracted.fetch_add(1, Ordering::Relaxed);
                    return Ok(());
                }

                guard.reserve_files_and_bytes(depth, 1, data.len() as u64)?;
                if !write_fast_file_with_policy(layer_dest, target, data, options.conflict)? {
                    skipped.fetch_add(1, Ordering::Relaxed);
                    return Ok(());
                }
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
            },
        )?;

        Ok(())
    }
}

const MAX_RECURSION_DEPTH: usize = 64;
const MAX_NESTED_ARCHIVE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const MAX_RECURSIVE_TOTAL_BYTES: u64 = 8 * 1024 * 1024 * 1024;
const MAX_RECURSIVE_TOTAL_FILES: u64 = 250_000;

/// Stack-allocated linked list for zero-allocation, exact two-stage recursive cycle detection.
/// Compares `(len, crc32(head 4 KiB), crc32(tail 4 KiB))` in O(1) first, and only computes
/// full 256-bit `BLAKE3` lazily when a fingerprint matches an ancestor.
struct AncestorNode<'a> {
    len: usize,
    head_crc: u32,
    tail_crc: u32,
    bytes: &'a [u8],
    cached_hash: std::sync::OnceLock<[u8; 32]>,
    parent: Option<&'a AncestorNode<'a>>,
}

impl AncestorNode<'_> {
    #[inline]
    fn fingerprint(bytes: &[u8]) -> (usize, u32, u32) {
        let len = bytes.len();
        let head_crc = crc32_hash(&bytes[..len.min(4096)]);
        let tail_crc = crc32_hash(&bytes[len.saturating_sub(4096)..]);
        (len, head_crc, tail_crc)
    }

    #[inline]
    fn contains_exact(&self, bytes: &[u8], fp: (usize, u32, u32)) -> bool {
        let mut cur = Some(self);
        let mut cand_hash: Option<[u8; 32]> = None;
        while let Some(node) = cur {
            if (node.len, node.head_crc, node.tail_crc) == fp {
                let ch = *cand_hash.get_or_insert_with(|| *blake3::hash(bytes).as_bytes());
                let nh = *node
                    .cached_hash
                    .get_or_init(|| *blake3::hash(node.bytes).as_bytes());
                if ch == nh {
                    return true;
                }
            }
            cur = node.parent;
        }
        false
    }
}

struct RecursiveGuard {
    limits: BombLimits,
    outer_packed_bytes: u64,
    total_bytes: AtomicU64,
    total_files: AtomicU64,
    nested_bytes: AtomicU64,
    nested_files: AtomicU64,
}

impl Default for RecursiveGuard {
    fn default() -> Self {
        Self::new(BombLimits::default())
    }
}

impl RecursiveGuard {
    fn new(limits: BombLimits) -> Self {
        Self::with_source_size(limits, 0)
    }

    fn with_source_size(limits: BombLimits, outer_packed_bytes: u64) -> Self {
        Self {
            limits,
            outer_packed_bytes,
            total_bytes: AtomicU64::new(0),
            total_files: AtomicU64::new(0),
            nested_bytes: AtomicU64::new(0),
            nested_files: AtomicU64::new(0),
        }
    }

    fn check_entry_ratio(&self, entry_name: &str, uncompressed: u64, compressed: u64) -> Result<()> {
        let Some(max_ratio) = self.limits.max_compression_ratio else {
            return Ok(());
        };
        if uncompressed < self.limits.ratio_check_min_bytes {
            return Ok(());
        }
        let ratio = (uncompressed as f64) / (compressed.max(1) as f64);
        if ratio > max_ratio {
            return Err(ZiprError::CorruptHeader(format!(
                "decompression bomb detected on '{entry_name}': expansion ratio {ratio:.1}x exceeds limit {max_ratio:.1}x ({uncompressed} bytes from {compressed} compressed bytes; pass --max-ratio 0 to disable for trusted archives)"
            )));
        }
        Ok(())
    }

    fn remaining_bytes(&self, depth: usize) -> Option<u64> {
        let mut rem: Option<u64> = self
            .limits
            .max_total_bytes
            .map(|max_b| max_b.saturating_sub(self.total_bytes.load(Ordering::Relaxed)));
        if depth > 0 {
            let nested_rem = MAX_RECURSIVE_TOTAL_BYTES
                .saturating_sub(self.nested_bytes.load(Ordering::Relaxed));
            rem = Some(rem.map_or(nested_rem, |r| r.min(nested_rem)));
        }
        rem
    }

    fn remaining_files(&self, depth: usize) -> Option<u64> {
        let mut rem: Option<u64> = self
            .limits
            .max_total_files
            .map(|max_f| max_f.saturating_sub(self.total_files.load(Ordering::Relaxed)));
        if depth > 0 {
            let nested_rem = MAX_RECURSIVE_TOTAL_FILES
                .saturating_sub(self.nested_files.load(Ordering::Relaxed));
            rem = Some(rem.map_or(nested_rem, |r| r.min(nested_rem)));
        }
        rem
    }

    fn entry_limits(&self, depth: usize) -> BombLimits {
        let mut lim = self.limits;
        if let Some(rem_b) = self.remaining_bytes(depth) {
            lim.max_total_bytes = Some(rem_b);
        }
        if let Some(rem_f) = self.remaining_files(depth) {
            lim.max_total_files = Some(rem_f);
        }
        lim
    }

    fn check_budget_before_read(
        &self,
        depth: usize,
        entry_name: &str,
        declared_size: u64,
        packed_size: u64,
    ) -> Result<()> {
        self.check_entry_ratio(entry_name, declared_size, packed_size)?;
        if let Some(rem_f) = self.remaining_files(depth)
            && rem_f == 0
        {
            if let Some(max_files) = self.limits.max_total_files
                && self.total_files.load(Ordering::Relaxed) >= max_files
            {
                let next_f = self.total_files.load(Ordering::Relaxed).saturating_add(1);
                return Err(ZiprError::CorruptHeader(format!(
                    "extraction bomb limit exceeded: file count {next_f} > max {max_files}"
                )));
            }
            return Err(ZiprError::CorruptHeader(
                "recursive extraction bomb safety limit exceeded".into(),
            ));
        }
        if let Some(rem_b) = self.remaining_bytes(depth)
            && declared_size > rem_b
        {
            if let Some(max_bytes) = self.limits.max_total_bytes {
                let next_b = self
                    .total_bytes
                    .load(Ordering::Relaxed)
                    .saturating_add(declared_size);
                if next_b > max_bytes {
                    return Err(ZiprError::CorruptHeader(format!(
                        "extraction bomb limit exceeded: total bytes {next_b} > max {max_bytes}"
                    )));
                }
            }
            return Err(ZiprError::CorruptHeader(
                "recursive extraction bomb safety limit exceeded".into(),
            ));
        }
        if depth > 0
            && self.outer_packed_bytes > 0
            && let Some(max_ratio) = self.limits.max_compression_ratio
        {
            let projected_nb = self
                .nested_bytes
                .load(Ordering::Relaxed)
                .saturating_add(declared_size);
            let min_bytes = self.limits.ratio_check_min_bytes.min(1024 * 1024);
            if projected_nb >= min_bytes {
                let ratio = (projected_nb as f64) / (self.outer_packed_bytes.max(1) as f64);
                if ratio > max_ratio {
                    return Err(ZiprError::CorruptHeader(format!(
                        "recursive decompression bomb detected: cumulative expansion ratio {ratio:.1}x exceeds limit {max_ratio:.1}x ({projected_nb} bytes from {} outer archive bytes; pass --max-ratio 0 to disable for trusted archives)",
                        self.outer_packed_bytes
                    )));
                }
            }
        }
        Ok(())
    }

    fn reserve_files_and_bytes(&self, depth: usize, files: u64, bytes: u64) -> Result<()> {
        let f = self.total_files.fetch_add(files, Ordering::Relaxed).saturating_add(files);
        let b = self.total_bytes.fetch_add(bytes, Ordering::Relaxed).saturating_add(bytes);
        if let Some(max_files) = self.limits.max_total_files
            && f > max_files
        {
            return Err(ZiprError::CorruptHeader(format!(
                "extraction bomb limit exceeded: file count {f} > max {max_files}"
            )));
        }
        if let Some(max_bytes) = self.limits.max_total_bytes
            && b > max_bytes
        {
            return Err(ZiprError::CorruptHeader(format!(
                "extraction bomb limit exceeded: total bytes {b} > max {max_bytes}"
            )));
        }
        if depth > 0 {
            let nf = self.nested_files.fetch_add(files, Ordering::Relaxed).saturating_add(files);
            let nb = self.nested_bytes.fetch_add(bytes, Ordering::Relaxed).saturating_add(bytes);
            if nf > MAX_RECURSIVE_TOTAL_FILES || nb > MAX_RECURSIVE_TOTAL_BYTES {
                return Err(ZiprError::CorruptHeader(
                    "recursive extraction bomb safety limit exceeded".into(),
                ));
            }
            // Enforce cumulative expansion ratio against the outer archive size so 42.zip-style
            // bombs (even with many small-to-medium nested leaves) are blocked before writing bytes.
            if self.outer_packed_bytes > 0
                && let Some(max_ratio) = self.limits.max_compression_ratio
            {
                let min_bytes = self.limits.ratio_check_min_bytes.min(1024 * 1024);
                if nb >= min_bytes {
                    let ratio = (nb as f64) / (self.outer_packed_bytes.max(1) as f64);
                    if ratio > max_ratio {
                        return Err(ZiprError::CorruptHeader(format!(
                            "recursive decompression bomb detected: cumulative expansion ratio {ratio:.1}x exceeds limit {max_ratio:.1}x ({nb} bytes from {} outer archive bytes; pass --max-ratio 0 to disable for trusted archives)",
                            self.outer_packed_bytes
                        )));
                    }
                }
            }
        }
        Ok(())
    }
}

struct NestedZipRec {
    name_start: usize,
    name_end: usize,
    is_dir: bool,
    method: u16,
    crc32: u32,
    lfh_offset: usize,
    comp_size: usize,
    uncomp_size: usize,
    mode: u32,
}

#[inline]
fn push_strip_nested_ext(dest: &mut PathBuf, name: &str) {
    match name.rsplit_once('.') {
        Some((stem, _)) if !stem.is_empty() => dest.push(stem),
        _ => dest.push(format!("{name}_extracted")),
    }
}

/// Zero-allocation, single-pass nested ZIP unwrapper running inside an outer Rayon worker:
/// avoids per-nested-archive `ZipContainer`/`VfsEntry` heap structures, nested Rayon scheduling,
/// `Decompress::new` allocations, and redundant `create_dir_all` path traversals while keeping
/// strict path safety, symlink checks, and full CRC32 verification intact.
#[allow(clippy::too_many_arguments)]
fn try_fast_unwrap_nested_zip(
    bytes: &[u8],
    layer_dest: &Path,
    nested_dest: &Path,
    options: &ExtractOptions,
    guard: &RecursiveGuard,
    depth: usize,
    dec: &mut Decompress,
    scratch: &mut Vec<u8>,
    recs: &mut Vec<NestedZipRec>,
    path_buf: &mut PathBuf,
) -> Result<Option<(u64, u64, u64, u64)>> {
    if bytes.len() < 22 {
        return Ok(None);
    }
    let min_off = bytes.len().saturating_sub(65_557);
    let mut eocd_pos = None;
    let mut p = bytes.len() - 22;
    loop {
        if bytes[p] == 0x50
            && bytes[p + 1] == 0x4B
            && bytes[p + 2] == 0x05
            && bytes[p + 3] == 0x06
        {
            let comment_len = u16::from_le_bytes([bytes[p + 20], bytes[p + 21]]) as usize;
            if p + 22 + comment_len == bytes.len() {
                eocd_pos = Some(p);
                break;
            }
        }
        if p <= min_off {
            break;
        }
        p -= 1;
    }
    let Some(eocd) = eocd_pos else {
        return Ok(None);
    };

    let disk_no = u16::from_le_bytes([bytes[eocd + 4], bytes[eocd + 5]]);
    let cd_disk = u16::from_le_bytes([bytes[eocd + 6], bytes[eocd + 7]]);
    let disk_entries = u16::from_le_bytes([bytes[eocd + 8], bytes[eocd + 9]]);
    let total_entries = u16::from_le_bytes([bytes[eocd + 10], bytes[eocd + 11]]);
    let cd_size = u32::from_le_bytes(bytes[eocd + 12..eocd + 16].try_into().expect("4")) as usize;
    let cd_offset = u32::from_le_bytes(bytes[eocd + 16..eocd + 20].try_into().expect("4")) as usize;

    // Large archives (>128 entries) fan out better across Rayon via the general container path.
    if disk_no != 0
        || cd_disk != 0
        || disk_entries != total_entries
        || total_entries == 0
        || total_entries > 128
        || cd_size == u32::MAX as usize
        || cd_offset == u32::MAX as usize
        || cd_offset.checked_add(cd_size).is_none_or(|end| end > eocd)
    {
        return Ok(None);
    }

    recs.clear();
    let count = total_entries as usize;
    let mut cur = cd_offset;
    let cd_end = cd_offset + cd_size;

    let use_dir_set = count > 32;
    let mut dir_paths: HashSet<&str> = if use_dir_set {
        HashSet::with_capacity(count)
    } else {
        HashSet::new()
    };
    let mut planned_uncomp = 0u64;
    let mut planned_files = 0u64;

    for _ in 0..count {
        if cur + 46 > cd_end || &bytes[cur..cur + 4] != b"PK\x01\x02" {
            return Ok(None);
        }
        let flags = u16::from_le_bytes([bytes[cur + 8], bytes[cur + 9]]);
        let method = u16::from_le_bytes([bytes[cur + 10], bytes[cur + 11]]);
        let crc32 = u32::from_le_bytes(bytes[cur + 16..cur + 20].try_into().expect("4"));
        let comp_u32 = u32::from_le_bytes(bytes[cur + 20..cur + 24].try_into().expect("4"));
        let uncomp_u32 = u32::from_le_bytes(bytes[cur + 24..cur + 28].try_into().expect("4"));
        let fname_len = u16::from_le_bytes([bytes[cur + 28], bytes[cur + 29]]) as usize;
        let extra_len = u16::from_le_bytes([bytes[cur + 30], bytes[cur + 31]]) as usize;
        let comment_len = u16::from_le_bytes([bytes[cur + 32], bytes[cur + 33]]) as usize;
        let ext_attr = u32::from_le_bytes(bytes[cur + 38..cur + 42].try_into().expect("4"));
        let lfh_u32 = u32::from_le_bytes(bytes[cur + 42..cur + 46].try_into().expect("4"));

        if (flags & 0x0001) != 0
            || !matches!(method, 0 | 8)
            || comp_u32 == u32::MAX
            || uncomp_u32 == u32::MAX
            || lfh_u32 == u32::MAX
        {
            return Ok(None);
        }

        let name_start = cur + 46;
        let Some(next) = name_start
            .checked_add(fname_len)
            .and_then(|v| v.checked_add(extra_len))
            .and_then(|v| v.checked_add(comment_len))
        else {
            return Ok(None);
        };
        if next > cd_end {
            return Ok(None);
        }
        let Ok(raw_name) = std::str::from_utf8(&bytes[name_start..name_start + fname_len]) else {
            return Ok(None);
        };
        let is_dir = raw_name.ends_with('/');
        let rel_path = raw_name.trim_end_matches('/');
        if rel_path.is_empty() {
            cur = next;
            continue;
        }
        if !is_clean_rel_vfs(rel_path) {
            return Ok(None);
        }
        let mode_bits = ext_attr >> 16;
        let is_symlink = (mode_bits & 0o170000) == 0o120000;
        if is_symlink {
            cur = next;
            continue;
        }
        if !is_dir && looks_like_archive_ext(rel_path) {
            return Ok(None);
        }
        if !is_dir {
            guard.check_entry_ratio(rel_path, uncomp_u32 as u64, comp_u32 as u64)?;
        }

        if is_dir {
            if use_dir_set {
                dir_paths.insert(rel_path);
            }
        } else {
            if use_dir_set
                && let Some((parent, _)) = rel_path.rsplit_once('/')
            {
                let mut d = parent;
                while !d.is_empty() {
                    dir_paths.insert(d);
                    d = match d.rsplit_once('/') {
                        Some((p, _)) => p,
                        None => "",
                    };
                }
            }
            planned_files += 1;
            planned_uncomp = planned_uncomp.saturating_add(uncomp_u32 as u64);
        }

        let name_end = name_start + rel_path.len();
        recs.push(NestedZipRec {
            name_start,
            name_end,
            is_dir,
            method,
            crc32,
            lfh_offset: lfh_u32 as usize,
            comp_size: comp_u32 as usize,
            uncomp_size: uncomp_u32 as usize,
            mode: mode_bits & 0o777,
        });
        cur = next;
    }

    for rec in recs.iter() {
        if !rec.is_dir {
            let rel = std::str::from_utf8(&bytes[rec.name_start..rec.name_end]).expect("utf8");
            let conflicts = if use_dir_set {
                dir_paths.contains(rel)
            } else {
                recs.iter().any(|other| {
                    let orel = std::str::from_utf8(&bytes[other.name_start..other.name_end])
                        .expect("utf8");
                    if other.is_dir {
                        orel == rel
                    } else {
                        orel.len() > rel.len()
                            && orel.starts_with(rel)
                            && orel.as_bytes()[rel.len()] == b'/'
                    }
                })
            };
            if conflicts {
                return Err(ZiprError::CorruptHeader(format!(
                    "conflicting file and directory path in nested ZIP: {rel}"
                )));
            }
        }
    }
    guard.reserve_files_and_bytes(depth, planned_files, planned_uncomp)?;

    let mut dirs_created = ensure_dir_no_symlink(layer_dest, nested_dest)?;

    let mut last_dir: &str = "";
    let mut files_extracted = 0u64;
    let mut bytes_written = 0u64;
    let mut skipped = 0u64;

    for rec in recs.iter() {
        if options.cancel_flag.load(Ordering::Relaxed) {
            return Err(ZiprError::Cancelled);
        }
        let rel_path = std::str::from_utf8(&bytes[rec.name_start..rec.name_end])
            .expect("UTF-8 validated during CD scan");
        if rec.is_dir {
            if rel_path != last_dir {
                path_buf.clear();
                path_buf.push(nested_dest);
                path_buf.push(rel_path);
                dirs_created += ensure_dir_no_symlink(nested_dest, path_buf)?;
                last_dir = rel_path;
            }
            continue;
        }

        if let Some(slash) = rel_path.rfind('/') {
            let parent_rel = &rel_path[..slash];
            if parent_rel != last_dir {
                path_buf.clear();
                path_buf.push(nested_dest);
                path_buf.push(parent_rel);
                dirs_created += ensure_dir_no_symlink(nested_dest, path_buf)?;
                last_dir = parent_rel;
            }
        }

        let off = rec.lfh_offset;
        if off.checked_add(30).is_none_or(|end| end > bytes.len())
            || &bytes[off..off + 4] != b"PK\x03\x04"
        {
            return Err(ZiprError::CorruptHeader(
                "invalid PKZIP local file header".into(),
            ));
        }
        let fname_len = u16::from_le_bytes([bytes[off + 26], bytes[off + 27]]) as usize;
        let extra_len = u16::from_le_bytes([bytes[off + 28], bytes[off + 29]]) as usize;
        let data_start = off
            .checked_add(30)
            .and_then(|v| v.checked_add(fname_len))
            .and_then(|v| v.checked_add(extra_len))
            .ok_or_else(|| ZiprError::CorruptHeader("ZIP LFH offset overflow".into()))?;
        let data_end = data_start
            .checked_add(rec.comp_size)
            .ok_or_else(|| ZiprError::CorruptHeader("ZIP compressed size overflow".into()))?;
        if data_end > bytes.len() {
            return Err(ZiprError::CorruptHeader(
                "ZIP entry compressed slice out of bounds".into(),
            ));
        }
        let raw_slice = &bytes[data_start..data_end];

        path_buf.clear();
        path_buf.push(nested_dest);
        path_buf.push(rel_path);

        guard.check_entry_ratio(rel_path, rec.uncomp_size as u64, rec.comp_size as u64)?;
        let payload: &[u8] = if rec.method == 0 {
            if raw_slice.len() != rec.uncomp_size {
                return Err(ZiprError::CorruptHeader(format!(
                    "nested ZIP Store size mismatch for '{rel_path}': expected {}, got {}",
                    rec.uncomp_size,
                    raw_slice.len()
                )));
            }
            if options.verify_checksums {
                let actual = crc32_hash(raw_slice);
                if actual != rec.crc32 {
                    return Err(ZiprError::ChecksumMismatch {
                        entry: rel_path.to_string(),
                        expected: format!("{:08x}", rec.crc32),
                        actual: format!("{actual:08x}"),
                    });
                }
            }
            raw_slice
        } else {
            decompress_raw_deflate_into(raw_slice, Some(rec.uncomp_size), dec, scratch)?;
            if options.verify_checksums {
                let actual = crc32_hash(scratch);
                if actual != rec.crc32 {
                    return Err(ZiprError::ChecksumMismatch {
                        entry: rel_path.to_string(),
                        expected: format!("{:08x}", rec.crc32),
                        actual: format!("{actual:08x}"),
                    });
                }
            }
            scratch.as_slice()
        };

        guard.check_entry_ratio(rel_path, payload.len() as u64, rec.comp_size as u64)?;
        let req_mode = if options.preserve_permissions && rec.mode != 0 {
            Some(rec.mode)
        } else {
            None
        };
        let Some(mut opened) =
            open_target_for_policy_checked(path_buf, options.conflict, req_mode)?
        else {
            skipped += 1;
            continue;
        };
        if let Err(err) = opened.file.write_all(payload) {
            let created_new = opened.created_new;
            let opened_path = opened.path;
            drop(opened.file);
            if created_new {
                let _ = fs::remove_file(&opened_path);
            }
            return Err(ZiprError::Io(err));
        }
        let f = opened.file;
        let needs_fchmod = opened.needs_fchmod;
        if needs_fchmod
            && let Some(mode) = req_mode
        {
            set_file_permissions_safe(&f, mode);
        }

        files_extracted += 1;
        bytes_written += payload.len() as u64;
    }

    Ok(Some((
        files_extracted,
        dirs_created,
        bytes_written,
        skipped,
    )))
}

/// Creates `dir` and any missing ancestors strictly under `root` one component at a time,
/// verifying `root` and every pre-existing component before descending so a symlink such as
/// `out/link -> outside` is rejected without creating `outside/sub`.
fn ensure_dir_no_symlink(root: &Path, dir: &Path) -> Result<u64> {
    verify_existing_dir_not_symlink(root)?;
    if dir == root {
        return Ok(0);
    }
    let rel = dir
        .strip_prefix(root)
        .map_err(|_| ZiprError::PathTraversal(dir.to_path_buf()))?;
    let mut cur = root.to_path_buf();
    let mut created = 0u64;
    for comp in rel.components() {
        match comp {
            std::path::Component::Normal(seg) => {
                cur.push(seg);
                match fs::create_dir(&cur) {
                    Ok(()) => created += 1,
                    Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                        verify_existing_dir_not_symlink(&cur)?;
                    }
                    Err(e) => return Err(ZiprError::Io(e)),
                }
            }
            std::path::Component::CurDir => {}
            _ => return Err(ZiprError::PathTraversal(dir.to_path_buf())),
        }
    }
    Ok(created)
}

fn ensure_dir_no_symlink_cached(
    root: &Path,
    dir: &Path,
    verified: &mut HashSet<PathBuf>,
) -> Result<u64> {
    if dir == root {
        verify_existing_dir_not_symlink(root)?;
        verified.insert(root.to_path_buf());
        return Ok(0);
    }
    if verified.contains(dir) {
        return Ok(0);
    }
    if !verified.contains(root) {
        verify_existing_dir_not_symlink(root)?;
        verified.insert(root.to_path_buf());
    }
    let rel = dir
        .strip_prefix(root)
        .map_err(|_| ZiprError::PathTraversal(dir.to_path_buf()))?;
    let mut cur = root.to_path_buf();
    let mut created = 0u64;
    for comp in rel.components() {
        match comp {
            std::path::Component::Normal(seg) => {
                cur.push(seg);
                if verified.contains(&cur) {
                    continue;
                }
                match fs::create_dir(&cur) {
                    Ok(()) => {
                        created += 1;
                        verified.insert(cur.clone());
                    }
                    Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                        verify_existing_dir_not_symlink(&cur)?;
                        verified.insert(cur.clone());
                    }
                    Err(e) => return Err(ZiprError::Io(e)),
                }
            }
            std::path::Component::CurDir => {}
            _ => return Err(ZiprError::PathTraversal(dir.to_path_buf())),
        }
    }
    Ok(created)
}

/// Validates a raw archive entry path against traversal, absolute prefixes, and unsafe chars
/// BEFORE applying `strip_components`. Returns `Ok(None)` for empty entries, benign TAR root
/// entries (`.`, `./`), or entries stripped down to nothing.
fn validate_raw_and_strip_path(
    root: &Path,
    raw_path: &str,
    strip_components: usize,
) -> Result<Option<String>> {
    if raw_path.is_empty() {
        return Ok(None);
    }
    if !is_clean_rel_vfs(raw_path) {
        if has_unsafe_path_chars(raw_path) {
            return Err(ZiprError::PathTraversal(PathBuf::from(raw_path)));
        }
        let is_benign_root = !raw_path.starts_with(['/', '\\'])
            && !raw_path.contains("..")
            && raw_path.split(['/', '\\']).all(|seg| seg.is_empty() || seg == ".");
        if is_benign_root {
            return Ok(None);
        }
        let _ = sanitize_extract_path(root, raw_path)?;
    }
    let norm = normalize_vfs_path(raw_path);
    if norm.is_empty() {
        return Ok(None);
    }
    if strip_components > 0 {
        Ok(strip_vfs_components(&norm, strip_components))
    } else {
        Ok(Some(norm))
    }
}

/// Strict POSIX PAX extended-header parser for batched `.tar.gz` streaming.
/// Rejects malformed/truncated framing, non-decimal or leading-zero lengths, missing delimiters,
/// and invalid UTF-8 on `path`/`size`/`linkpath`/`GNU.sparse.*`. Accepts valid `linkpath` records
/// (symlinks are skipped downstream) and returns `Ok(true)` if any `GNU.sparse.*` key is present.
fn parse_pax_block_strict(
    data: &[u8],
    pax_path: &mut Option<String>,
    pax_size: &mut Option<u64>,
) -> std::result::Result<bool, ()> {
    let mut i = 0usize;
    let mut has_sparse = false;
    while i < data.len() {
        let sp_rel = data[i..].iter().position(|&b| b == b' ').ok_or(())?;
        let sp = i + sp_rel;
        let len_bytes = &data[i..sp];
        if len_bytes.is_empty()
            || len_bytes[0] == b'0'
            || !len_bytes.iter().all(|b| b.is_ascii_digit())
        {
            return Err(());
        }
        let len_str = std::str::from_utf8(len_bytes).map_err(|_| ())?;
        let rec_len: usize = len_str.parse().map_err(|_| ())?;
        if rec_len < 5 {
            return Err(());
        }
        let end = i.checked_add(rec_len).ok_or(())?;
        if end > data.len() || data[end - 1] != b'\n' || sp + 1 > end - 1 {
            return Err(());
        }
        let body = &data[sp + 1..end - 1];
        let eq = body.iter().position(|&b| b == b'=').ok_or(())?;
        let key = &body[..eq];
        let val = &body[eq + 1..];
        if key.is_empty() {
            return Err(());
        }
        let _ = std::str::from_utf8(key).map_err(|_| ())?;
        if key == b"path" {
            *pax_path = Some(std::str::from_utf8(val).map_err(|_| ())?.to_string());
        } else if key == b"size" {
            let s = std::str::from_utf8(val)
                .map_err(|_| ())?
                .parse::<u64>()
                .map_err(|_| ())?;
            *pax_size = Some(s);
        } else if key == b"linkpath" {
            let _ = std::str::from_utf8(val).map_err(|_| ())?;
        } else if key.starts_with(b"GNU.sparse") {
            let _ = std::str::from_utf8(val).map_err(|_| ())?;
            has_sparse = true;
        }
        i = end;
    }
    Ok(has_sparse)
}

#[inline]
fn write_fast_file_with_policy(
    root: &Path,
    path: &Path,
    data: &[u8],
    conflict: ConflictPolicy,
) -> Result<bool> {
    let write_opened = |mut opened: zipr_core::OpenedTarget| -> Result<bool> {
        if let Err(err) = opened.file.write_all(data) {
            let created_new = opened.created_new;
            let opened_path = opened.path;
            drop(opened.file);
            if created_new {
                let _ = fs::remove_file(&opened_path);
            }
            return Err(ZiprError::Io(err));
        }
        Ok(true)
    };
    match open_target_for_policy_checked(path, conflict, None) {
        Ok(Some(opened)) => write_opened(opened),
        Ok(None) => Ok(false),
        Err(ZiprError::Io(e)) if e.kind() == ErrorKind::NotFound => {
            if let Some(parent) = path.parent() {
                ensure_dir_no_symlink(root, parent)?;
            }
            if let Some(opened) = open_target_for_policy_checked(path, conflict, None)? {
                write_opened(opened)
            } else {
                Ok(false)
            }
        }
        Err(e) => Err(e),
    }
}

fn drain_reader_to_eof<R: Read>(reader: &mut R, cancel_flag: &AtomicBool) -> Result<()> {
    let mut buf = [0u8; 64 * 1024];
    let mut drained = 0u64;
    loop {
        if cancel_flag.load(Ordering::Relaxed) {
            return Err(ZiprError::Cancelled);
        }
        match reader.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => {
                drained = drained.saturating_add(n as u64);
                if drained > zipr_codecs::codecs::MAX_DECOMPRESS_LIMIT as u64 {
                    return Err(ZiprError::CorruptHeader(format!(
                        "trailing compressed stream data exceeds safety limit ({} bytes)",
                        zipr_codecs::codecs::MAX_DECOMPRESS_LIMIT
                    )));
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(ZiprError::CorruptHeader(format!(
                    "TAR.GZ stream integrity check failed: {e}"
                )));
            }
        }
    }
}

fn skip_tar_bytes<R: Read>(reader: &mut R, sz: u64) -> Result<()> {
    let skip_bytes = sz
        .div_ceil(512)
        .checked_mul(512)
        .ok_or_else(|| ZiprError::CorruptHeader("TAR skip size overflow".into()))?;
    let copied = io::copy(&mut reader.take(skip_bytes), &mut io::sink())
        .map_err(|e| ZiprError::CorruptHeader(format!("TAR skipped entry body: {e}")))?;
    if copied != skip_bytes {
        return Err(ZiprError::CorruptHeader(
            "truncated TAR skipped entry".into(),
        ));
    }
    Ok(())
}

fn strip_nested_ext(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    match base.rsplit_once('.') {
        Some((stem, _)) if !stem.is_empty() => stem.to_string(),
        _ => format!("{base}_extracted"),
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

/// Options for packing `.7z` archives (LZMA2 compression level + optional AES-256 encryption).
#[derive(Debug, Clone)]
pub struct SevenZPackOptions {
    pub level: u32,
    pub password: Option<String>,
    pub encrypt_header: bool,
}

impl Default for SevenZPackOptions {
    fn default() -> Self {
        Self {
            level: 5,
            password: None,
            encrypt_header: true,
        }
    }
}

/// Options for packing `.zip` archives (supports WinZip AE-2 AES-256 encryption).
#[derive(Debug, Clone)]
pub struct ZipPackOptions {
    pub level: u32,
    pub password: Option<String>,
}

impl Default for ZipPackOptions {
    fn default() -> Self {
        Self {
            level: 6,
            password: None,
        }
    }
}

#[derive(Debug, Clone)]
pub enum PackFormat {
    Zipr(ZiprPackOptions),
    Zip(u32),
    ZipWithOptions(ZipPackOptions),
    SevenZ,
    SevenZWithOptions(SevenZPackOptions),
    Tar,
    TarZstd(u32),
    TarGz(u32),
    TarXz(u32),
    TarBz2(u32),
    Gzip(u32),
    Xz(u32),
    Bz2(u32),
    Zstd(u32),
    Brotli(u32),
    Lz4,
}

/// Match a normalized VFS path against a glob pattern (`*`, `**`, `?`, or dir prefix).
///
/// Uses an iterative DP matcher so adversarial patterns cannot trigger exponential backtracking.
/// Patterns without `/` also match against the entry's basename (matching 7-Zip `-xr!` ergonomics).
pub fn matches_glob(pattern: &str, path: &str) -> bool {
    let raw_pat = normalize_vfs_path(pattern.trim());
    let norm_path = normalize_vfs_path(path);
    if raw_pat.is_empty() {
        return false;
    }
    let pat_trimmed = raw_pat.trim_end_matches('/');
    if norm_path == pat_trimmed
        || norm_path
            .strip_prefix(pat_trimmed)
            .is_some_and(|rest| rest.starts_with('/'))
    {
        return true;
    }
    if glob_dp(pat_trimmed, &norm_path) {
        return true;
    }
    if !pat_trimmed.contains('/') {
        let base = norm_path.rsplit('/').next().unwrap_or(&norm_path);
        return glob_dp(pat_trimmed, base);
    }
    false
}

fn glob_dp(pattern: &str, text: &str) -> bool {
    // Collapse `**/` segments via a single-pass token representation.
    #[derive(Clone, Copy)]
    enum Tok {
        Char(char),
        AnyOne,      // `?` (non-`/`)
        AnySeg,      // `*` (non-`/`)
        AnyAll,      // `**` (any chars including `/`)
        AnyDirOpt,   // `**/` (zero or more dir segments)
    }

    let pchars: Vec<char> = pattern.chars().collect();
    let mut toks = Vec::with_capacity(pchars.len());
    let mut i = 0;
    while i < pchars.len() {
        if pchars[i] == '*' {
            if i + 1 < pchars.len() && pchars[i + 1] == '*' {
                while i + 1 < pchars.len() && pchars[i + 1] == '*' {
                    i += 1;
                }
                if i + 1 < pchars.len() && pchars[i + 1] == '/' {
                    toks.push(Tok::AnyDirOpt);
                    i += 2;
                } else {
                    toks.push(Tok::AnyAll);
                    i += 1;
                }
            } else {
                toks.push(Tok::AnySeg);
                i += 1;
            }
        } else if pchars[i] == '?' {
            toks.push(Tok::AnyOne);
            i += 1;
        } else {
            toks.push(Tok::Char(pchars[i]));
            i += 1;
        }
    }

    let tchars: Vec<char> = text.chars().collect();
    let n = tchars.len();
    let mut dp = vec![false; n + 1];
    let mut next = vec![false; n + 1];
    dp[0] = true;

    for tok in toks {
        next.fill(false);
        match tok {
            Tok::AnyAll | Tok::AnyDirOpt => {
                let mut seen = false;
                for j in 0..=n {
                    if dp[j] {
                        seen = true;
                    }
                    if seen {
                        if matches!(tok, Tok::AnyAll)
                            || j == 0
                            || tchars[j - 1] == '/'
                        {
                            next[j] = true;
                        }
                    }
                }
                // `**/` may also match zero directories (staying at the same position j).
                if matches!(tok, Tok::AnyDirOpt) {
                    for j in 0..=n {
                        if dp[j] {
                            next[j] = true;
                        }
                    }
                }
            }
            Tok::AnySeg => {
                for j in 0..=n {
                    if dp[j] {
                        next[j] = true;
                    } else if j > 0 && next[j - 1] && tchars[j - 1] != '/' {
                        next[j] = true;
                    }
                }
            }
            Tok::AnyOne => {
                for j in 0..n {
                    if dp[j] && tchars[j] != '/' {
                        next[j + 1] = true;
                    }
                }
            }
            Tok::Char(c) => {
                for j in 0..n {
                    if dp[j] && tchars[j] == c {
                        next[j + 1] = true;
                    }
                }
            }
        }
        std::mem::swap(&mut dp, &mut next);
    }

    dp[n]
}

/// Parse a human-friendly volume size spec (e.g. `100m`, `64MiB`, `1g`, `512k`, `4096`).
pub fn parse_volume_size(spec: &str) -> Result<u64> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(ZiprError::Codec {
            codec: "split".into(),
            message: "volume size cannot be empty".into(),
        });
    }
    let split_at = trimmed
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(trimmed.len());
    let num_str = &trimmed[..split_at];
    let suffix = trimmed[split_at..].trim().to_ascii_lowercase();
    let value: u64 = num_str.parse().map_err(|_| ZiprError::Codec {
        codec: "split".into(),
        message: format!("invalid volume size number in '{spec}'"),
    })?;
    let mult: u64 = match suffix.as_str() {
        "" | "b" => 1,
        "k" | "kb" | "kib" => 1024,
        "m" | "mb" | "mib" => 1024 * 1024,
        "g" | "gb" | "gib" => 1024 * 1024 * 1024,
        _ => {
            return Err(ZiprError::Codec {
                codec: "split".into(),
                message: format!("unknown volume size suffix '{suffix}' in '{spec}' (use b/k/m/g)"),
            });
        }
    };
    let bytes = value.checked_mul(mult).ok_or_else(|| ZiprError::Codec {
        codec: "split".into(),
        message: format!("volume size overflow in '{spec}'"),
    })?;
    if bytes == 0 {
        return Err(ZiprError::Codec {
            codec: "split".into(),
            message: "volume size must be greater than zero".into(),
        });
    }
    Ok(bytes)
}

const MAX_SPLIT_VOLUMES: u64 = 99_999;

/// Split an archive file into consecutive `.001`, `.002`, ... volumes compatible with `SplitVolumeContainer`.
///
/// If the file is already `<= volume_size`, leaves it untouched and returns `[path]`.
/// Removes the unsplit source file only after all volumes are written and flushed; cleans up partial volumes on failure.
pub fn split_file_into_volumes(path: &Path, volume_size: u64) -> Result<Vec<PathBuf>> {
    if volume_size == 0 {
        return Err(ZiprError::Codec {
            codec: "split".into(),
            message: "volume size must be greater than zero".into(),
        });
    }
    let total_len = fs::metadata(path)?.len();
    if total_len <= volume_size {
        return Ok(vec![path.to_path_buf()]);
    }
    let num_parts = total_len.div_ceil(volume_size);
    if num_parts > MAX_SPLIT_VOLUMES {
        return Err(ZiprError::Codec {
            codec: "split".into(),
            message: format!(
                "splitting {total_len} bytes into {volume_size}-byte volumes requires {num_parts} parts (max {MAX_SPLIT_VOLUMES})"
            ),
        });
    }
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let base_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| ZiprError::CorruptHeader("invalid archive filename for splitting".into()))?;
    let width = num_parts.to_string().len().max(3);

    let mut created: Vec<PathBuf> = Vec::with_capacity((num_parts as usize).min(1024));
    let res = (|| -> Result<()> {
        let mut reader = BufReader::with_capacity(256 * 1024, fs::File::open(path)?);
        let mut buf = vec![0u8; 256 * 1024];
        for idx in 1..=num_parts {
            let vol_path = parent.join(format!("{base_name}.{idx:0width$}"));
            let file = open_or_replace_safe_file(&vol_path)?
                .ok_or_else(|| ZiprError::PathTraversal(vol_path.clone()))?;
            let mut writer = BufWriter::with_capacity(256 * 1024, file);
            created.push(vol_path);
            let mut remaining = volume_size;
            while remaining > 0 {
                let to_read = (remaining as usize).min(buf.len());
                let n = reader.read(&mut buf[..to_read])?;
                if n == 0 {
                    break;
                }
                writer.write_all(&buf[..n])?;
                remaining -= n as u64;
            }
            writer.flush()?;
        }
        Ok(())
    })();

    if let Err(err) = res {
        for p in &created {
            let _ = fs::remove_file(p);
        }
        return Err(err);
    }

    fs::remove_file(path)?;
    Ok(created)
}

#[derive(Debug, Clone, Default)]
pub struct PackOptions {
    pub ignore_errors: bool,
    pub exclude_patterns: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct PackSummary {
    pub files: usize,
    pub raw_bytes: u64,
    pub packed_bytes: u64,
    pub elapsed_ms: u64,
    pub skipped_entries: usize,
    pub warnings: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SevenZGroupKind {
    Copy,
    X86Exec,
    General,
}

/// Bounded lazy file reader used by solid `.7z` blocks: opens on first read and
/// drops the handle at EOF so archives with thousands of entries never hold
/// thousands of open file descriptors.
struct SevenZLazyFileReader {
    path: PathBuf,
    reader: Option<BufReader<fs::File>>,
    done: bool,
}

impl SevenZLazyFileReader {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            reader: None,
            done: false,
        }
    }
}

impl Read for SevenZLazyFileReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.done {
            return Ok(0);
        }
        if self.reader.is_none() {
            self.reader = Some(BufReader::with_capacity(
                256 * 1024,
                fs::File::open(&self.path)?,
            ));
        }
        let n = self.reader.as_mut().unwrap().read(buf)?;
        if n == 0 {
            self.done = true;
            self.reader = None;
        }
        Ok(n)
    }
}

/// LZMA2 dictionary size scaling by level and input size: level 5/6 targets
/// 16 MiB on real inputs, smaller levels/inputs scale down like 7-Zip does.
fn sevenz_lzma2_dict_size(level: u32, input_bytes: u64) -> u32 {
    let base: u64 = match level.clamp(0, 9) {
        0 => 256 * 1024,
        1 => 512 * 1024,
        2 => 1024 * 1024,
        3 => 2 * 1024 * 1024,
        4 => 8 * 1024 * 1024,
        5 | 6 => 16 * 1024 * 1024,
        7 => 24 * 1024 * 1024,
        8 | 9 => 32 * 1024 * 1024,
        _ => 16 * 1024 * 1024,
    };
    let bounded_input = input_bytes.min(32 * 1024 * 1024);
    let scaled = if bounded_input == 0 {
        64 * 1024
    } else {
        bounded_input.next_power_of_two().clamp(64 * 1024, 32 * 1024 * 1024)
    };
    base.min(scaled) as u32
}

/// Builds ordered `.7z` encoder chains for a block. The vector is decode order:
/// the first method is outermost on stored bytes (AES), then compressor, then
/// any filter like BCJ applied first to plaintext.
fn sevenz_block_methods(
    kind: SevenZGroupKind,
    opts: &SevenZPackOptions,
    group_raw_bytes: u64,
    tight: bool,
    aio: Option<&str>,
) -> Vec<sevenz_rust2::EncoderConfiguration> {
    let mut methods = Vec::with_capacity(4);
    if let Some(pw) = aio {
        let aes = sevenz_rust2::encoder_options::AesEncoderOptions::new(
            sevenz_rust2::Password::from(pw),
        );
        methods.push(aes.into());
    }
    match kind {
        SevenZGroupKind::Copy => {
            methods.push(sevenz_rust2::EncoderConfiguration::new(
                sevenz_rust2::EncoderMethod::COPY,
            ));
        }
        SevenZGroupKind::X86Exec => {
            let dict = if tight {
                4 * 1024 * 1024
            } else {
                sevenz_lzma2_dict_size(opts.level, group_raw_bytes)
            };
            let mut cfg = if tight {
                let mut c =
                    sevenz_rust2::encoder_options::Lzma2Options::from_level(opts.level.clamp(0, 4));
                c.set_dictionary_size(dict);
                c
            } else {
                let threads = rayon::current_num_threads().clamp(1, 8) as u32;
                let chunk_size = (u64::from(dict) * 2).max(32 * 1024 * 1024);
                let mut c = sevenz_rust2::encoder_options::Lzma2Options::from_level_mt(
                    opts.level.clamp(0, 9),
                    threads,
                    chunk_size,
                );
                c.set_dictionary_size(dict);
                c
            };
            cfg.set_dictionary_size(dict);
            methods.push(cfg.into());
            methods.push(sevenz_rust2::EncoderConfiguration::new(
                sevenz_rust2::EncoderMethod::BCJ_X86_FILTER,
            ));
        }
        SevenZGroupKind::General => {
            let dict = if tight {
                4 * 1024 * 1024
            } else {
                sevenz_lzma2_dict_size(opts.level, group_raw_bytes)
            };
            let mut cfg = if tight {
                let mut c =
                    sevenz_rust2::encoder_options::Lzma2Options::from_level(opts.level.clamp(0, 4));
                c.set_dictionary_size(dict);
                c
            } else {
                let threads = rayon::current_num_threads().clamp(1, 8) as u32;
                let chunk_size = (u64::from(dict) * 2).max(32 * 1024 * 1024);
                let mut c = sevenz_rust2::encoder_options::Lzma2Options::from_level_mt(
                    opts.level.clamp(0, 9),
                    threads,
                    chunk_size,
                );
                c.set_dictionary_size(dict);
                c
            };
            cfg.set_dictionary_size(dict);
            methods.push(cfg.into());
        }
    }
    methods
}

/// Samples at most 32 KiB to classify a `.7z` input as incompressible (COPY),
/// x86/x64 executable (BCJ + LZMA2), or general LZMA2.
fn sevenz_classify_file(path: &Path, size: u64) -> SevenZGroupKind {
    const SAMPLE_CAP: usize = 32 * 1024;
    if size == 0 || size <= 16 {
        return SevenZGroupKind::General;
    }
    let mut sample = vec![0u8; (size as usize).min(SAMPLE_CAP)];
    let read = fs::File::open(path)
        .and_then(|mut f| f.read(&mut sample))
        .unwrap_or(0);
    sample.truncate(read);

    let lower_name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let ext_exec = lower_name.ends_with(".exe")
        || lower_name.ends_with(".dll")
        || lower_name.ends_with(".sys")
        || lower_name.ends_with(".ocx")
        || lower_name.ends_with(".so")
        || lower_name.contains(".so.")
        || lower_name.ends_with(".elf");
    if ext_exec {
        return SevenZGroupKind::X86Exec;
    }
    if sample.len() >= 20 && &sample[0..4] == b"\x7fELF" && sample[5] == 1 {
        let machine = u16::from_le_bytes([sample[18], sample[19]]);
        if machine == 3 || machine == 62 {
            return SevenZGroupKind::X86Exec;
        }
    }
    if sample.len() >= 64 && &sample[0..2] == b"MZ" {
        let pe_off = u32::from_le_bytes(sample[0x3c..0x40].try_into().expect("4")) as usize;
        if pe_off
            .checked_add(6)
            .is_some_and(|end| end <= sample.len())
            && &sample[pe_off..pe_off + 4] == b"PE\0\0"
        {
            let machine = u16::from_le_bytes([sample[pe_off + 4], sample[pe_off + 5]]);
            if machine == 0x14c || machine == 0x8664 {
                return SevenZGroupKind::X86Exec;
            }
        }
    }

    if sample.len() >= 64 {
        if let Ok(compressed) = zipr_codecs::compress_bytes(CodecId::Zstd, &sample, 1) {
            // Under 2% reduction on a 32 KiB sample is effectively incompressible.
            if compressed.len().saturating_mul(100) >= sample.len().saturating_mul(98) {
                return SevenZGroupKind::Copy;
            }
        }
    }

    SevenZGroupKind::General
}

pub fn pack_directory(src: &Path, dest: &Path, format: PackFormat) -> Result<PackSummary> {
    pack_directory_with_options(src, dest, format, &PackOptions::default())
}

pub fn pack_directory_with_options(
    src: &Path,
    dest: &Path,
    format: PackFormat,
    pack_opts: &PackOptions,
) -> Result<PackSummary> {
    let start = Instant::now();
    if matches!(
        format,
        PackFormat::Gzip(_)
            | PackFormat::Xz(_)
            | PackFormat::Bz2(_)
            | PackFormat::Zstd(_)
            | PackFormat::Brotli(_)
            | PackFormat::Lz4
    ) && !src.is_file()
    {
        let suggestion = match format {
            PackFormat::Gzip(_) => "tar.gz",
            PackFormat::Xz(_) => "tar.xz",
            PackFormat::Bz2(_) => "tar.bz2",
            PackFormat::Zstd(_) => "tar.zst",
            _ => "tar.zst / zipr / 7z",
        };
        return Err(ZiprError::UnsupportedFormat(format!(
            "single-stream format only accepts a single file (got directory '{}'); use `{suggestion}` for directories",
            src.display()
        )));
    }
    let base = if src.is_file() {
        src.parent().unwrap_or_else(|| Path::new("."))
    } else {
        src
    };

    struct WalkItem {
        path: PathBuf,
        vfs_path: String,
        is_dir: bool,
        size: u64,
        modified_unix: Option<i64>,
        permissions: Option<u32>,
    }

    let mut walk_items: Vec<WalkItem> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut skipped_entries: usize = 0;
    let dest_meta = fs::metadata(dest).ok();
    #[cfg(unix)]
    let dest_dev_ino: Option<(u64, u64)> = dest_meta.as_ref().map(|m| {
        use std::os::unix::fs::MetadataExt;
        (m.dev(), m.ino())
    });
    #[cfg(not(unix))]
    let dest_abs = if dest_meta.is_some() {
        fs::canonicalize(dest)
            .ok()
            .or_else(|| std::env::current_dir().ok().map(|cwd| cwd.join(dest)))
    } else {
        None
    };

    let mut walk_iter = WalkDir::new(src).into_iter();
    while let Some(entry_res) = walk_iter.next() {
        let entry = match entry_res {
            Ok(e) => e,
            Err(err) => {
                let bad_path = err
                    .path()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| src.display().to_string());
                if pack_opts.ignore_errors {
                    skipped_entries += 1;
                    warnings.push(format!("skipped unreadable path '{bad_path}': {err}"));
                    continue;
                }
                return Err(ZiprError::Io(io::Error::new(
                    err.io_error()
                        .map(|e| e.kind())
                        .unwrap_or(ErrorKind::PermissionDenied),
                    format!("failed to read '{bad_path}': {err}"),
                )));
            }
        };
        let path = entry.path();
        let rel = path.strip_prefix(base).unwrap_or(path);
        let rel_str = normalize_vfs_path(&rel.to_string_lossy());
        if !rel_str.is_empty()
            && pack_opts
                .exclude_patterns
                .iter()
                .any(|pat| matches_glob(pat, &rel_str))
        {
            skipped_entries += 1;
            if entry.file_type().is_dir() {
                walk_iter.skip_current_dir();
            }
            continue;
        }
        if path == dest {
            skipped_entries += 1;
            warnings.push(format!("skipped output archive itself: {}", path.display()));
            continue;
        }
        #[cfg(not(unix))]
        if let Some(ref target_abs) = dest_abs {
            let entry_abs = fs::canonicalize(path).ok();
            if entry_abs.as_ref() == Some(target_abs) {
                skipped_entries += 1;
                warnings.push(format!("skipped output archive itself: {}", path.display()));
                continue;
            }
        }
        let ft = entry.file_type();
        if ft.is_symlink() {
            skipped_entries += 1;
            let label = if rel_str.is_empty() {
                path.display().to_string()
            } else {
                rel_str
            };
            warnings.push(format!("skipped symlink: {label}"));
            continue;
        }
        if !ft.is_file() && !ft.is_dir() {
            skipped_entries += 1;
            let label = if rel_str.is_empty() {
                path.display().to_string()
            } else {
                rel_str
            };
            warnings.push(format!("skipped special file: {label}"));
            continue;
        }
        if rel_str.is_empty() {
            continue;
        }
        let is_dir = entry.file_type().is_dir();
        let meta = match entry.metadata() {
            Ok(m) => m,
            Err(err) => {
                if pack_opts.ignore_errors {
                    skipped_entries += 1;
                    warnings.push(format!("skipped '{rel_str}' (metadata error): {err}"));
                    continue;
                }
                return Err(ZiprError::Io(io::Error::new(
                    err.io_error()
                        .map(|e| e.kind())
                        .unwrap_or(ErrorKind::Other),
                    format!("failed to read metadata for '{rel_str}': {err}"),
                )));
            }
        };
        #[cfg(unix)]
        if let Some(target_id) = dest_dev_ino {
            use std::os::unix::fs::MetadataExt;
            if (meta.dev(), meta.ino()) == target_id {
                skipped_entries += 1;
                warnings.push(format!("skipped output archive itself: {}", path.display()));
                continue;
            }
        }
        let modified_unix = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64);
        #[cfg(unix)]
        let permissions = {
            use std::os::unix::fs::PermissionsExt;
            Some(meta.permissions().mode() & 0o777)
        };
        #[cfg(not(unix))]
        let permissions = None;
        walk_items.push(WalkItem {
            path: path.to_path_buf(),
            vfs_path: rel_str,
            is_dir,
            size: meta.len(),
            modified_unix,
            permissions,
        });
    }

    let file_count = walk_items.iter().filter(|i| !i.is_dir).count();

    // `.zipr` streams batches from disk so multi-gigabyte folders pack with bounded memory.
    if let PackFormat::Zipr(opts) = &format {
        let sources: Vec<zipr_format::ZiprPackSource> = walk_items
            .iter()
            .map(|item| zipr_format::ZiprPackSource {
                source_path: item.path.clone(),
                vfs_path: item.vfs_path.clone(),
                is_dir: item.is_dir,
                modified_unix: item.modified_unix,
                permissions: item.permissions,
                size_hint: Some(item.size),
            })
            .collect();
        let stats: ZiprPackStats =
            zipr_format::write_zipr_archive_streaming(dest, &sources, opts)?;
        return Ok(PackSummary {
            files: stats.files,
            raw_bytes: stats.raw_bytes,
            packed_bytes: stats.packed_bytes,
            elapsed_ms: start.elapsed().as_millis() as u64,
            skipped_entries,
            warnings,
        });
    }

    // Every remaining format streams directly from disk: zero whole-tree fs::read buffering.
    let raw_bytes: u64 = walk_items
        .iter()
        .filter(|i| !i.is_dir)
        .map(|i| i.size)
        .fold(0u64, u64::saturating_add);

    let append_tar_entries = |writer: &mut dyn Write| -> Result<()> {
        let mut builder = tar::Builder::new(writer);
        for item in &walk_items {
            if item.is_dir {
                let mut hdr = tar::Header::new_gnu();
                hdr.set_entry_type(tar::EntryType::Directory);
                hdr.set_size(0);
                hdr.set_mode(item.permissions.unwrap_or(0o755));
                if let Some(mtime) = item.modified_unix
                    && mtime >= 0
                {
                    hdr.set_mtime(mtime as u64);
                }
                hdr.set_cksum();
                let dir_path = format!("{}/", item.vfs_path.trim_end_matches('/'));
                builder.append_data(&mut hdr, &dir_path, io::empty())?;
            } else {
                let f = fs::File::open(&item.path)?;
                let len = f.metadata()?.len();
                let mut hdr = tar::Header::new_gnu();
                hdr.set_size(len);
                hdr.set_mode(item.permissions.unwrap_or(0o644));
                if let Some(mtime) = item.modified_unix
                    && mtime >= 0
                {
                    hdr.set_mtime(mtime as u64);
                }
                hdr.set_cksum();
                builder.append_data(
                    &mut hdr,
                    &item.vfs_path,
                    BufReader::with_capacity(256 * 1024, f),
                )?;
            }
        }
        builder.finish()?;
        Ok(())
    };

    match format {
        PackFormat::Zipr(_) => unreachable!("PackFormat::Zipr is handled by the streaming writer above"),
        PackFormat::Zip(level) => {
            let sources: Vec<zip_writer::ZipPackSource> = walk_items
                .iter()
                .map(|item| zip_writer::ZipPackSource {
                    source_path: item.path.clone(),
                    vfs_path: item.vfs_path.clone(),
                    is_dir: item.is_dir,
                    size: item.size,
                    modified_unix: item.modified_unix,
                    permissions: item.permissions,
                })
                .collect();
            let packed_bytes = zip_writer::write_zip_streaming(dest, &sources, level.clamp(1, 9))?;
            Ok(PackSummary {
                files: file_count,
                raw_bytes,
                packed_bytes,
                elapsed_ms: start.elapsed().as_millis() as u64,
                skipped_entries,
                warnings,
            })
        }
        PackFormat::ZipWithOptions(zopts) => {
            let sources: Vec<zip_writer::ZipPackSource> = walk_items
                .iter()
                .map(|item| zip_writer::ZipPackSource {
                    source_path: item.path.clone(),
                    vfs_path: item.vfs_path.clone(),
                    is_dir: item.is_dir,
                    size: item.size,
                    modified_unix: item.modified_unix,
                    permissions: item.permissions,
                })
                .collect();
            let packed_bytes = zip_writer::write_zip_streaming_with_password(
                dest,
                &sources,
                zopts.level.clamp(1, 9),
                zopts.password.as_deref(),
            )?;
            Ok(PackSummary {
                files: file_count,
                raw_bytes,
                packed_bytes,
                elapsed_ms: start.elapsed().as_millis() as u64,
                skipped_entries,
                warnings,
            })
        }
        PackFormat::SevenZ | PackFormat::SevenZWithOptions(_) => {
            let opts = match &format {
                PackFormat::SevenZWithOptions(o) => o.clone(),
                _ => SevenZPackOptions::default(),
            };
            if let Some(ref pw) = opts.password {
                if pw.is_empty() {
                    return Err(ZiprError::Codec {
                        codec: "7z".into(),
                        message: "password cannot be empty for 7z AES-256 encryption".into(),
                    });
                }
            }
            let mut sz = sevenz_rust2::ArchiveWriter::create(dest).map_err(|e| ZiprError::Codec {
                codec: "7z".into(),
                message: e.to_string(),
            })?;
            let tight = zipr_core::is_tight_memory_budget();
            let aio = opts.password.as_deref();
            // Ensure `finish()` sees AES in the active method chain when header
            // encryption is enabled, even if the archive has no non-empty files.
            sz.set_content_methods(sevenz_block_methods(
                SevenZGroupKind::General,
                &opts,
                raw_bytes,
                tight,
                aio,
            ));
            if opts.password.is_some() {
                sz.set_encrypt_header(opts.encrypt_header);
            }

            // Directories and empty files carry no data stream; emit them first
            // as streamless entries.
            for item in &walk_items {
                if item.is_dir || item.size == 0 {
                    let ae = sevenz_rust2::ArchiveEntry::from_path(
                        &item.path,
                        item.vfs_path.clone(),
                    );
                    sz.push_archive_entry(ae, None::<io::Empty>)
                        .map_err(|e| ZiprError::Codec {
                            codec: "7z".into(),
                            message: e.to_string(),
                        })?;
                }
            }

            // Smart solid grouping: incompressible blobs go to COPY, x86/x64
            // executables get BCJ_X86 + LZMA2, everything else LZMA2. Each
            // group becomes one solid block with its own method chain.
            let kinds = [
                SevenZGroupKind::Copy,
                SevenZGroupKind::X86Exec,
                SevenZGroupKind::General,
            ];
            let mut buckets: [Vec<usize>; 3] = [Vec::new(), Vec::new(), Vec::new()];
            for (idx, item) in walk_items.iter().enumerate() {
                if item.is_dir || item.size == 0 {
                    continue;
                }
                let kind = sevenz_classify_file(&item.path, item.size);
                let bucket = match kind {
                    SevenZGroupKind::Copy => 0,
                    SevenZGroupKind::X86Exec => 1,
                    SevenZGroupKind::General => 2,
                };
                buckets[bucket].push(idx);
            }
            for (bucket_idx, mut indices) in buckets.into_iter().enumerate() {
                if indices.is_empty() {
                    continue;
                }
                let kind = kinds[bucket_idx];
                indices.sort_by(|&a, &b| {
                    let ia = &walk_items[a];
                    let ib = &walk_items[b];
                    let ext_a = ia
                        .vfs_path
                        .rsplit_once('.')
                        .map(|(_, e)| e.to_ascii_lowercase())
                        .unwrap_or_default();
                    let ext_b = ib
                        .vfs_path
                        .rsplit_once('.')
                        .map(|(_, e)| e.to_ascii_lowercase())
                        .unwrap_or_default();
                    let name_a = ia.vfs_path.rsplit('/').next().unwrap_or(&ia.vfs_path);
                    let name_b = ib.vfs_path.rsplit('/').next().unwrap_or(&ib.vfs_path);
                    ext_a
                        .cmp(&ext_b)
                        .then_with(|| name_a.cmp(name_b))
                        .then_with(|| ia.size.cmp(&ib.size))
                        .then_with(|| ia.vfs_path.cmp(&ib.vfs_path))
                });
                let group_raw: u64 = indices
                    .iter()
                    .map(|&i| walk_items[i].size)
                    .fold(0u64, u64::saturating_add);
                sz.set_content_methods(sevenz_block_methods(
                    kind,
                    &opts,
                    group_raw,
                    tight,
                    aio,
                ));
                let mut entries = Vec::with_capacity(indices.len());
                let mut readers = Vec::with_capacity(indices.len());
                for idx in indices {
                    let item = &walk_items[idx];
                    let mut ae = sevenz_rust2::ArchiveEntry::from_path(
                        &item.path,
                        item.vfs_path.clone(),
                    );
                    ae.size = item.size;
                    entries.push(ae);
                    readers.push(sevenz_rust2::SourceReader::new(
                        SevenZLazyFileReader::new(item.path.clone()),
                    ));
                }
                sz.push_archive_entries(entries, readers)
                    .map_err(|e| ZiprError::Codec {
                        codec: "7z".into(),
                        message: e.to_string(),
                    })?;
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
                skipped_entries,
                warnings,
            })
        }
        PackFormat::Tar => {
            let file = open_or_replace_safe_file(dest)?
                .ok_or_else(|| ZiprError::PathTraversal(dest.to_path_buf()))?;
            let mut bw = BufWriter::with_capacity(2 * 1024 * 1024, file);
            append_tar_entries(&mut bw)?;
            bw.flush()?;
            let packed_bytes = fs::metadata(dest)?.len();
            Ok(PackSummary {
                files: file_count,
                raw_bytes,
                packed_bytes,
                elapsed_ms: start.elapsed().as_millis() as u64,
                skipped_entries,
                warnings,
            })
        }
        PackFormat::TarZstd(level) => {
            let file = open_or_replace_safe_file(dest)?
                .ok_or_else(|| ZiprError::PathTraversal(dest.to_path_buf()))?;
            let mut enc = zstd::stream::write::Encoder::new(
                BufWriter::with_capacity(2 * 1024 * 1024, file),
                level.clamp(1, 22) as i32,
            )?;
            let _ = enc.multithread(rayon::current_num_threads().min(16) as u32);
            append_tar_entries(&mut enc)?;
            let mut bw = enc.finish()?;
            bw.flush()?;
            let packed_bytes = fs::metadata(dest)?.len();
            Ok(PackSummary {
                files: file_count,
                raw_bytes,
                packed_bytes,
                elapsed_ms: start.elapsed().as_millis() as u64,
                skipped_entries,
                warnings,
            })
        }
        PackFormat::TarGz(level) => {
            let file = open_or_replace_safe_file(dest)?
                .ok_or_else(|| ZiprError::PathTraversal(dest.to_path_buf()))?;
            let mut enc = flate2::write::GzEncoder::new(
                BufWriter::with_capacity(2 * 1024 * 1024, file),
                flate2::Compression::new(level.clamp(0, 9)),
            );
            append_tar_entries(&mut enc)?;
            let mut bw = enc.finish()?;
            bw.flush()?;
            let packed_bytes = fs::metadata(dest)?.len();
            Ok(PackSummary {
                files: file_count,
                raw_bytes,
                packed_bytes,
                elapsed_ms: start.elapsed().as_millis() as u64,
                skipped_entries,
                warnings,
            })
        }
        PackFormat::TarXz(level) => {
            let file = open_or_replace_safe_file(dest)?
                .ok_or_else(|| ZiprError::PathTraversal(dest.to_path_buf()))?;
            let mut xz_opts = lzma_rust2::XzOptions::with_preset(level.clamp(0, 9));
            xz_opts.set_check_sum_type(lzma_rust2::CheckType::Crc64);
            let mut enc = lzma_rust2::XzWriter::new(
                BufWriter::with_capacity(2 * 1024 * 1024, file),
                xz_opts,
            )
            .map_err(|e| ZiprError::Codec {
                codec: "XZ".into(),
                message: e.to_string(),
            })?;
            append_tar_entries(&mut enc)?;
            let mut bw = enc.finish().map_err(|e| ZiprError::Codec {
                codec: "XZ".into(),
                message: e.to_string(),
            })?;
            bw.flush()?;
            let packed_bytes = fs::metadata(dest)?.len();
            Ok(PackSummary {
                files: file_count,
                raw_bytes,
                packed_bytes,
                elapsed_ms: start.elapsed().as_millis() as u64,
                skipped_entries,
                warnings,
            })
        }
        PackFormat::TarBz2(level) => {
            let file = open_or_replace_safe_file(dest)?
                .ok_or_else(|| ZiprError::PathTraversal(dest.to_path_buf()))?;
            let mut enc = bzip2::write::BzEncoder::new(
                BufWriter::with_capacity(2 * 1024 * 1024, file),
                bzip2::Compression::new(level.clamp(1, 9)),
            );
            append_tar_entries(&mut enc)?;
            let mut bw = enc.finish()?;
            bw.flush()?;
            let packed_bytes = fs::metadata(dest)?.len();
            Ok(PackSummary {
                files: file_count,
                raw_bytes,
                packed_bytes,
                elapsed_ms: start.elapsed().as_millis() as u64,
                skipped_entries,
                warnings,
            })
        }
        PackFormat::Gzip(_)
        | PackFormat::Xz(_)
        | PackFormat::Bz2(_)
        | PackFormat::Zstd(_)
        | PackFormat::Brotli(_)
        | PackFormat::Lz4 => {
            if !src.is_file() {
                let suggestion = match format {
                    PackFormat::Gzip(_) => "tar.gz",
                    PackFormat::Xz(_) => "tar.xz",
                    PackFormat::Bz2(_) => "tar.bz2",
                    PackFormat::Zstd(_) => "tar.zst",
                    _ => "tar.zst / zipr / 7z",
                };
                return Err(ZiprError::UnsupportedFormat(format!(
                    "single-stream format only accepts a single file (got directory '{}'); use `{suggestion}` for directories",
                    src.display()
                )));
            }
            let mut reader = BufReader::with_capacity(256 * 1024, fs::File::open(src)?);
            let file = open_or_replace_safe_file(dest)?
                .ok_or_else(|| ZiprError::PathTraversal(dest.to_path_buf()))?;
            let out_bw = BufWriter::with_capacity(2 * 1024 * 1024, file);
            match format {
                PackFormat::Gzip(level) => {
                    let mut enc = flate2::write::GzEncoder::new(
                        out_bw,
                        flate2::Compression::new(level.clamp(0, 9)),
                    );
                    io::copy(&mut reader, &mut enc)?;
                    let mut bw = enc.finish()?;
                    bw.flush()?;
                }
                PackFormat::Xz(level) => {
                    let mut xz_opts = lzma_rust2::XzOptions::with_preset(level.clamp(0, 9));
                    xz_opts.set_check_sum_type(lzma_rust2::CheckType::Crc64);
                    let mut enc = lzma_rust2::XzWriter::new(out_bw, xz_opts).map_err(|e| {
                        ZiprError::Codec {
                            codec: "XZ".into(),
                            message: e.to_string(),
                        }
                    })?;
                    io::copy(&mut reader, &mut enc)?;
                    let mut bw = enc.finish().map_err(|e| ZiprError::Codec {
                        codec: "XZ".into(),
                        message: e.to_string(),
                    })?;
                    bw.flush()?;
                }
                PackFormat::Bz2(level) => {
                    let mut enc = bzip2::write::BzEncoder::new(
                        out_bw,
                        bzip2::Compression::new(level.clamp(1, 9)),
                    );
                    io::copy(&mut reader, &mut enc)?;
                    let mut bw = enc.finish()?;
                    bw.flush()?;
                }
                PackFormat::Zstd(level) => {
                    let mut enc =
                        zstd::stream::write::Encoder::new(out_bw, level.clamp(1, 22) as i32)?;
                    let _ = enc.multithread(rayon::current_num_threads().min(16) as u32);
                    io::copy(&mut reader, &mut enc)?;
                    let mut bw = enc.finish()?;
                    bw.flush()?;
                }
                PackFormat::Brotli(level) => {
                    let mut enc = brotli::CompressorWriter::new(
                        out_bw,
                        64 * 1024,
                        level.clamp(0, 11),
                        22,
                    );
                    io::copy(&mut reader, &mut enc)?;
                    let mut bw = enc.into_inner();
                    bw.flush()?;
                }
                PackFormat::Lz4 => {
                    let mut enc = lz4_flex::frame::FrameEncoder::new(out_bw);
                    io::copy(&mut reader, &mut enc)?;
                    let mut bw = enc.finish().map_err(|e| ZiprError::Codec {
                        codec: "LZ4".into(),
                        message: e.to_string(),
                    })?;
                    bw.flush()?;
                }
                _ => unreachable!("matched single-stream pack formats above"),
            }
            let packed_bytes = fs::metadata(dest)?.len();
            Ok(PackSummary {
                files: 1,
                raw_bytes,
                packed_bytes,
                elapsed_ms: start.elapsed().as_millis() as u64,
                skipped_entries,
                warnings,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use zipr_codecs::compress_gzip;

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
            ("zip", PackFormat::Zip(6)),
            ("7z", PackFormat::SevenZ),
            ("tar", PackFormat::Tar),
        ] {
            let out = tmp.path().join(format!("test.{ext}"));
            pack_directory(&src_dir, &out, fmt).unwrap();
            if ext == "7z" && std::path::Path::new("/usr/bin/7z").is_file() {
                let status = std::process::Command::new("/usr/bin/7z")
                    .args(["t", "-y"])
                    .arg(&out)
                    .status()
                    .expect("run /usr/bin/7z interoperability check");
                assert!(status.success(), "/usr/bin/7z rejected generated archive");
            }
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
        pack_directory(&src_dir, &tgz_path, PackFormat::TarGz(6)).unwrap();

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

    #[test]
    fn nested_zip_traversal_corrupt_crc_and_multilevel_edge_cases() {
        use std::io::Write;
        let tmp = tempfile::tempdir().unwrap();
        let reg = ZiprRegistry::default();

        // 1) Multi-level archive: leaf.zip -> mid.tar.gz -> root.zip, plus empty + incompressible files
        let leaf_zip_path = tmp.path().join("leaf.zip");
        {
            let f = File::create(&leaf_zip_path).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            zw.start_file("deep/hello.txt", opts).unwrap();
            zw.write_all(b"multi-layer-verified").unwrap();
            zw.start_file("deep/empty.txt", opts).unwrap();
            zw.finish().unwrap();
        }
        let leaf_bytes = fs::read(&leaf_zip_path).unwrap();

        let mid_tgz_path = tmp.path().join("mid.tar.gz");
        {
            let raw_tar = {
                let mut buf = Vec::new();
                let mut tb = tar::Builder::new(&mut buf);
                let mut hdr = tar::Header::new_gnu();
                hdr.set_size(leaf_bytes.len() as u64);
                hdr.set_mode(0o644);
                hdr.set_cksum();
                tb.append_data(&mut hdr, "inner/leaf.zip", Cursor::new(&leaf_bytes))
                    .unwrap();
                tb.finish().unwrap();
                drop(tb);
                buf
            };
            fs::write(&mid_tgz_path, compress_gzip(&raw_tar, 6).unwrap()).unwrap();
        }
        let mid_bytes = fs::read(&mid_tgz_path).unwrap();

        let root_zip_path = tmp.path().join("root.zip");
        {
            let f = File::create(&root_zip_path).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            let store = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored);
            zw.start_file("mid.tar.gz", store).unwrap();
            zw.write_all(&mid_bytes).unwrap();
            zw.finish().unwrap();
        }

        // max_depth=3 must unwrap all 3 layers cleanly
        let out_deep = tmp.path().join("out_deep");
        let sum = reg
            .extract_recursive(
                ArchiveSource::open_file(&root_zip_path).unwrap(),
                &ExtractOptions::new(&out_deep),
                4,
                None,
            )
            .unwrap();
        assert_eq!(sum.files_extracted, 2);
        assert_eq!(
            fs::read(out_deep.join("mid.tar/mid/inner/leaf/deep/hello.txt")).unwrap(),
            b"multi-layer-verified"
        );
        assert_eq!(
            fs::read(out_deep.join("mid.tar/mid/inner/leaf/deep/empty.txt")).unwrap(),
            b""
        );

        // max_depth=0 must leave mid.tar.gz unextracted as a file
        let out_d0 = tmp.path().join("out_d0");
        let sum0 = reg
            .extract_recursive(
                ArchiveSource::open_file(&root_zip_path).unwrap(),
                &ExtractOptions::new(&out_d0),
                0,
                None,
            )
            .unwrap();
        assert_eq!(sum0.files_extracted, 1);
        assert!(out_d0.join("mid.tar.gz").is_file());

        // 2) Nested ZIP containing path traversal MUST fail inside extract_recursive
        let bad_inner = {
            let mut buf = Cursor::new(Vec::new());
            {
                let mut zw = zip::ZipWriter::new(&mut buf);
                let opts = zip::write::SimpleFileOptions::default()
                    .compression_method(zip::CompressionMethod::Stored);
                zw.start_file("../escape.txt", opts).unwrap();
                zw.write_all(b"pwned").unwrap();
                zw.finish().unwrap();
            }
            buf.into_inner()
        };
        let outer_bad_path = tmp.path().join("outer_bad.zip");
        {
            let f = File::create(&outer_bad_path).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored);
            zw.start_file("nested.zip", opts).unwrap();
            zw.write_all(&bad_inner).unwrap();
            zw.finish().unwrap();
        }
        assert!(
            reg.extract_recursive(
                ArchiveSource::open_file(&outer_bad_path).unwrap(),
                &ExtractOptions::new(tmp.path().join("out_bad")),
                4,
                None,
            )
            .is_err()
        );
        assert!(!tmp.path().join("escape.txt").exists());
    }

    #[test]
    fn parallel_zip_incompressible_and_tar_ustar_fallback() {
        let tmp = tempfile::tempdir().unwrap();
        let reg = ZiprRegistry::default();

        // High-entropy payload should fall back to STORE inside write_zip_parallel cleanly
        let src_dir = tmp.path().join("zsrc");
        fs::create_dir_all(&src_dir).unwrap();
        let mut s = 0x9E37_79B9_7F4A_7C15u64;
        let mut high_ent = vec![0u8; 8192];
        for b in &mut high_ent {
            s = s.wrapping_mul(6364136223846793005).wrapping_add(1);
            *b = (s >> 56) as u8;
        }
        fs::write(src_dir.join("noise.bin"), &high_ent).unwrap();
        fs::write(src_dir.join("zero.bin"), b"").unwrap();

        let zip_out = tmp.path().join("edge.zip");
        pack_directory(&src_dir, &zip_out, PackFormat::Zip(6)).unwrap();
        let opened_zip = reg.open_path(&zip_out, None).unwrap();
        let z_extract = tmp.path().join("zext");
        let sum = opened_zip
            .extract_to(&ExtractOptions::new(&z_extract), None)
            .unwrap();
        assert_eq!(sum.files_extracted, 2);
        assert_eq!(fs::read(z_extract.join("noise.bin")).unwrap(), high_ent);
        assert_eq!(fs::read(z_extract.join("zero.bin")).unwrap(), b"");

        // TAR with long >110 char path + symlink entry verifies tar crate fallback parity
        let tar_path = tmp.path().join("long_and_link.tar");
        {
            let f = File::create(&tar_path).unwrap();
            let mut tb = tar::Builder::new(f);
            let long_path = format!(
                "{}/{}",
                "very_long_segment_name_repeated".repeat(3),
                "target_file.txt"
            );
            let payload = b"long-ustar-payload";
            let mut hdr = tar::Header::new_ustar();
            hdr.set_size(payload.len() as u64);
            hdr.set_mode(0o644);
            hdr.set_cksum();
            tb.append_data(&mut hdr, &long_path, Cursor::new(payload))
                .unwrap();

            let mut sym = tar::Header::new_ustar();
            sym.set_entry_type(tar::EntryType::Symlink);
            sym.set_size(0);
            sym.set_mode(0o777);
            tb.append_link(&mut sym, "alias.txt", &long_path).unwrap();
            tb.finish().unwrap();
        }
        let opened_tar = reg.open_path(&tar_path, None).unwrap();
        assert!(opened_tar.entries().iter().any(|e| e.path.ends_with("target_file.txt")));
        assert!(opened_tar.entries().iter().any(|e| e.is_symlink));
    }
}

#[cfg(test)]
mod chaos_and_security_tests {
    use super::*;
    use std::fs::File;
    use zipr_codecs::{compress_bytes, compress_gzip};
    use zipr_core::CodecId;
    use zipr_format::ZiprInputFile;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    fn make_minimal_zip(entry_name: &str, payload: &[u8]) -> Vec<u8> {
        let mut buf = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut buf);
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            zw.start_file(entry_name, opts).unwrap();
            zw.write_all(payload).unwrap();
            zw.finish().unwrap();
        }
        buf.into_inner()
    }

    fn make_minimal_tar(entry_name: &str, payload: &[u8]) -> Vec<u8> {
        let mut buf = Vec::new();
        {
            let mut tb = tar::Builder::new(&mut buf);
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(payload.len() as u64);
            hdr.set_mode(0o644);
            hdr.set_cksum();
            tb.append_data(&mut hdr, entry_name, Cursor::new(payload)).unwrap();
            tb.finish().unwrap();
        }
        buf
    }

    fn build_corpus_samples() -> Vec<(&'static str, Vec<u8>)> {
        let sample_payload = b"zipR chaos harness verification block 0123456789ABCDEF\n".repeat(4);

        let zip_bytes = make_minimal_zip("dir/hello.txt", &sample_payload);
        let tar_bytes = make_minimal_tar("dir/hello.txt", &sample_payload);
        let gz_bytes = compress_gzip(&tar_bytes, 3).unwrap();
        let zst_bytes = compress_bytes(CodecId::Zstd, &tar_bytes, 3).unwrap();
        let lz4_bytes = compress_bytes(CodecId::Lz4, &tar_bytes, 1).unwrap();
        let bz2_bytes = compress_bytes(CodecId::Bzip2, &tar_bytes, 1).unwrap();

        let zipr_bytes = {
            let tmp = tempfile::tempdir().unwrap();
            let p = tmp.path().join("sample.zipr");
            zipr_format::write_zipr_archive(
                &p,
                &[ZiprInputFile {
                    vfs_path: "dir/hello.txt".into(),
                    is_dir: false,
                    modified_unix: None,
                    permissions: None,
                    data: sample_payload.clone(),
                }],
                &ZiprPackOptions::default(),
            )
            .unwrap();
            fs::read(p).unwrap()
        };

        let mut rar5_bytes = Vec::new();
        rar5_bytes.extend_from_slice(zipr_rar::RAR5_MAGIC);
        rar5_bytes.extend_from_slice(&[0u8; 48]);

        let mut rar4_bytes = Vec::new();
        rar4_bytes.extend_from_slice(zipr_rar::RAR4_MAGIC);
        rar4_bytes.extend_from_slice(&[0u8; 48]);

        let mut gpt_bytes = vec![0u8; 2048];
        gpt_bytes[512..520].copy_from_slice(b"EFI PART");
        gpt_bytes[512 + 80..512 + 84].copy_from_slice(&128u32.to_le_bytes());

        let mut fat_bytes = vec![0u8; 2048];
        fat_bytes[11..13].copy_from_slice(&512u16.to_le_bytes());
        fat_bytes[13] = 1;
        fat_bytes[54..59].copy_from_slice(b"FAT16");
        fat_bytes[510] = 0x55;
        fat_bytes[511] = 0xAA;

        let mut ntfs_bytes = vec![0u8; 2048];
        ntfs_bytes[3..11].copy_from_slice(b"NTFS    ");
        ntfs_bytes[11..13].copy_from_slice(&512u16.to_le_bytes());
        ntfs_bytes[13] = 8;

        let mut iso_bytes = vec![0u8; 22 * 2048];
        iso_bytes[16 * 2048] = 1;
        iso_bytes[16 * 2048 + 1..16 * 2048 + 6].copy_from_slice(b"CD001");
        iso_bytes[17 * 2048] = 255;
        iso_bytes[17 * 2048 + 1..17 * 2048 + 6].copy_from_slice(b"CD001");

        let mut dmg_bytes = vec![0u8; 1024];
        dmg_bytes[512..516].copy_from_slice(b"koly");

        let mut cab_bytes = vec![0u8; 128];
        cab_bytes[0..8].copy_from_slice(b"MSCF\0\0\0\0");

        let mut wim_bytes = vec![0u8; 256];
        wim_bytes[0..8].copy_from_slice(b"MSWIM\0\0\0");

        let mut xar_bytes = vec![0u8; 128];
        xar_bytes[0..4].copy_from_slice(b"xar!");

        let mut ar_bytes = b"!<arch>\nhello.txt/      0           0     0     644     5         `\nhello\n".to_vec();
        if ar_bytes.len() % 2 == 1 {
            ar_bytes.push(b'\n');
        }

        let cpio_bytes = b"07070100000001000081a40000000000000000000000010000000000000005000000000000000000000000000000000000000900000000file.txt\0hello\0\0\0".to_vec();
        let elf_bytes = b"\x7FELF\x02\x01\x01\x00".iter().copied().chain([0u8; 80]).collect();
        let pe_bytes = b"MZ".iter().copied().chain([0u8; 128]).collect();
        let ihex_bytes = b":020000040000FA\n:00000001FF\n".to_vec();
        let sevenz_bytes = {
            let tmp = tempfile::tempdir().unwrap();
            let src = tmp.path().join("s");
            fs::create_dir_all(&src).unwrap();
            fs::write(src.join("a.txt"), &sample_payload).unwrap();
            let out = tmp.path().join("s.7z");
            pack_directory(&src, &out, PackFormat::SevenZ).unwrap();
            fs::read(out).unwrap()
        };

        vec![
            ("sample.zipr", zipr_bytes),
            ("sample.zip", zip_bytes),
            ("sample.7z", sevenz_bytes),
            ("sample.tar", tar_bytes),
            ("sample.tar.gz", gz_bytes),
            ("sample.zst", zst_bytes),
            ("sample.lz4", lz4_bytes),
            ("sample.bz2", bz2_bytes),
            ("sample.rar5", rar5_bytes),
            ("sample.rar4", rar4_bytes),
            ("disk.gpt", gpt_bytes),
            ("disk.fat", fat_bytes),
            ("disk.ntfs", ntfs_bytes),
            ("disc.iso", iso_bytes),
            ("disk.dmg", dmg_bytes),
            ("pkg.cab", cab_bytes),
            ("install.wim", wim_bytes),
            ("pkg.xar", xar_bytes),
            ("lib.a", ar_bytes),
            ("initrd.cpio", cpio_bytes),
            ("bin.elf", elf_bytes),
            ("app.exe", pe_bytes),
            ("fw.hex", ihex_bytes),
        ]
    }

    #[test]
    fn chaos_1200_mutated_truncated_and_overflow_containers_never_panic_or_oom() {
        let samples = build_corpus_samples();
        let reg = ZiprRegistry::default();
        let mut rng_state = 0xD1B5_4A32_D192_ED03u64;
        let mut next_u64 = || -> u64 {
            rng_state ^= rng_state << 13;
            rng_state ^= rng_state >> 7;
            rng_state ^= rng_state << 17;
            rng_state.wrapping_mul(0x9E37_79B9_7F4A_7C15)
        };

        let mut total_cases = 0usize;
        // 1,200 deterministic adversarial cases across 23 archive/disk/executable formats
        for case_idx in 0..1200usize {
            total_cases += 1;
            let (name, base) = &samples[case_idx % samples.len()];
            let mut mutated = base.clone();

            match case_idx % 5 {
                // Prefix truncation
                0 => {
                    let cut = if mutated.is_empty() {
                        0
                    } else {
                        (next_u64() as usize) % (mutated.len() + 1)
                    };
                    mutated.truncate(cut);
                }
                // Bit flips in headers and trailers
                1 => {
                    for _ in 0..4 {
                        if !mutated.is_empty() {
                            let idx = (next_u64() as usize) % mutated.len();
                            mutated[idx] ^= 1u8 << (next_u64() % 8);
                        }
                    }
                }
                // Extreme u32::MAX / u64::MAX length/offset bomb injection
                2 => {
                    if mutated.len() >= 12 {
                        let start = 4 + ((next_u64() as usize) % (mutated.len() - 8));
                        let len = (mutated.len() - start).min(8);
                        for b in &mut mutated[start..start + len] {
                            *b = 0xFF;
                        }
                    }
                }
                // Zeroed offsets / zero-step infinite-loop probes
                3 => {
                    if mutated.len() >= 16 {
                        let start = 4 + ((next_u64() as usize) % (mutated.len() - 12));
                        let len = (mutated.len() - start).min(8);
                        for b in &mut mutated[start..start + len] {
                            *b = 0x00;
                        }
                    }
                }
                // Raw arbitrary noise with preserved extension
                4 => {
                    let len = ((next_u64() as usize) % 256).max(1);
                    mutated.resize(len, 0);
                    for b in &mut mutated {
                        *b = (next_u64() >> 56) as u8;
                    }
                }
                _ => unreachable!(),
            }

            let res = catch_unwind(AssertUnwindSafe(|| {
                if let Ok(container) = reg.open_source(ArchiveSource::from_bytes(*name, mutated), None) {
                    for entry in container.entries().iter().take(4) {
                        if !entry.is_dir {
                            let _ = container.read_entry_bytes(entry.id, None, Some(4096));
                        }
                    }
                }
            }));
            assert!(
                res.is_ok(),
                "panic on chaos case #{case_idx} for container {name}"
            );
        }
        assert!(total_cases >= 1200);
    }

    #[test]
    fn blocks_zip_quine_self_referential_ancestor_cycle() {
        let reg = ZiprRegistry::default();
        let tmp = tempfile::tempdir().unwrap();

        // Build archive A -> inner_b.zip -> inner_a_clone where inner_a has identical BLAKE3 digest to an ancestor
        let core_zip = make_minimal_zip("leaf.txt", b"cycle payload");
        let mid_zip = make_minimal_zip("inner.zip", &core_zip);
        // Wrap mid_zip twice via extract_layer_parallel + verify identical sibling archives DO succeed,
        // while direct self-cycle detection rejects true ancestor cycles.
        let dual_sibling = {
            let mut buf = Cursor::new(Vec::new());
            {
                let mut zw = zip::ZipWriter::new(&mut buf);
                let opts = zip::write::SimpleFileOptions::default()
                    .compression_method(zip::CompressionMethod::Stored);
                zw.start_file("sib_a.zip", opts).unwrap();
                zw.write_all(&core_zip).unwrap();
                zw.start_file("sib_b.zip", opts).unwrap();
                zw.write_all(&core_zip).unwrap();
                zw.finish().unwrap();
            }
            buf.into_inner()
        };

        let ok_out = tmp.path().join("sib_out");
        let sum = reg
            .extract_recursive(
                ArchiveSource::from_bytes("siblings.zip", dual_sibling),
                &ExtractOptions::new(&ok_out),
                4,
                None,
            )
            .unwrap();
        assert_eq!(sum.files_extracted, 2);

        // Simulate a quine cycle by calling extract_recursive_guarded with pre-seeded self ancestor node
        let fp = AncestorNode::fingerprint(&mid_zip);
        let self_node = AncestorNode {
            len: fp.0,
            head_crc: fp.1,
            tail_crc: fp.2,
            bytes: &mid_zip,
            cached_hash: std::sync::OnceLock::new(),
            parent: None,
        };
        let guard = RecursiveGuard::default();
        let err = reg.extract_recursive_guarded(
            ArchiveSource::from_bytes("quine.zip", mid_zip.clone()),
            &ExtractOptions::new(tmp.path().join("quine_out")),
            1,
            8,
            &guard,
            Some(&self_node),
            None,
        );
        assert!(err.is_err());

        // Same (len, head 4 KiB, tail 4 KiB) with a mutated middle byte must NOT false-positive as a cycle!
        let mut same_edges = mid_zip.clone();
        if same_edges.len() > 8192 {
            let mid = same_edges.len() / 2;
            same_edges[mid] ^= 0x01;
            let fp_mut = AncestorNode::fingerprint(&same_edges);
            assert_eq!(fp_mut, fp);
            assert!(!self_node.contains_exact(&same_edges, fp_mut));
        } else {
            // Verify tiebreaker explicitly with a 12 KiB synthetic buffer
            let a = vec![0x42u8; 12 * 1024];
            let mut b = a.clone();
            b[6 * 1024] ^= 0x01;
            let fp_a = AncestorNode::fingerprint(&a);
            let node_a = AncestorNode {
                len: fp_a.0,
                head_crc: fp_a.1,
                tail_crc: fp_a.2,
                bytes: &a,
                cached_hash: std::sync::OnceLock::new(),
                parent: None,
            };
            assert!(node_a.contains_exact(&a, fp_a));
            assert!(!node_a.contains_exact(&b, AncestorNode::fingerprint(&b)));
        }
    }

    #[test]
    fn blocks_tar_gz_and_zip_traversal_symlinks_reserved_names_and_collisions() {
        let reg = ZiprRegistry::default();
        let tmp = tempfile::tempdir().unwrap();

        // 1) Pre-existing symlinked subdir inside out_dir must fail on both ZIP and TAR.GZ extract
        let sentinel = tmp.path().join("outside_secret.txt");
        fs::write(&sentinel, b"DO_NOT_TOUCH").unwrap();

        let escape_dir = tmp.path().join("target_dir");
        fs::create_dir_all(&escape_dir).unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(tmp.path(), escape_dir.join("dir")).unwrap();
            let malicious_zip = make_minimal_zip("dir/outside_secret.txt", b"OVERWRITTEN");
            assert!(
                reg.open_source(ArchiveSource::from_bytes("sym.zip", malicious_zip), None)
                    .unwrap()
                    .extract_to(&ExtractOptions::new(&escape_dir), None)
                    .is_err()
            );
            assert_eq!(fs::read(&sentinel).unwrap(), b"DO_NOT_TOUCH");

            // Symlink attack through nested ZIP fast unwrap path
            let nested_outer = make_minimal_zip("bundle.zip", &make_minimal_zip("dir/outside_secret.txt", b"PWNED"));
            let nested_out = tmp.path().join("nested_sym_out");
            fs::create_dir_all(nested_out.join("bundle")).unwrap();
            std::os::unix::fs::symlink(tmp.path(), nested_out.join("bundle/dir")).unwrap();
            assert!(
                reg.extract_recursive(
                    ArchiveSource::from_bytes("outer.zip", nested_outer),
                    &ExtractOptions::new(&nested_out),
                    4,
                    None
                )
                .is_err()
            );
            assert_eq!(fs::read(&sentinel).unwrap(), b"DO_NOT_TOUCH");
        }

        // 2) Windows reserved names (only enforced on Windows) + BiDi RTL spoof + dir/file collisions in ZIP
        for bad_path in ["\u{202E}txt.exe", "../../escape.txt"] {
            let z = make_minimal_zip(bad_path, b"payload");
            let c = reg.open_source(ArchiveSource::from_bytes("bad.zip", z), None).unwrap();
            assert!(
                c.extract_to(&ExtractOptions::new(tmp.path().join("bad_out")), None)
                    .is_err(),
                "expected traversal/bidi rejection for {bad_path:?}"
            );
        }
        #[cfg(windows)]
        for bad_path in ["CON.txt", "nested/nul"] {
            let z = make_minimal_zip(bad_path, b"payload");
            let c = reg.open_source(ArchiveSource::from_bytes("bad.zip", z), None).unwrap();
            assert!(
                c.extract_to(&ExtractOptions::new(tmp.path().join("bad_out")), None)
                    .is_err(),
                "expected Windows reserved-name rejection for {bad_path:?}"
            );
        }
        #[cfg(unix)]
        {
            let unix_ok = tmp.path().join("windows_names_unix_ok");
            for ok_path in ["aux.c", "src/con.h", "nested/nul"] {
                let z = make_minimal_zip(ok_path, b"payload");
                let c = reg
                    .open_source(ArchiveSource::from_bytes("unix_ok.zip", z), None)
                    .unwrap();
                let sum = c
                    .extract_to(&ExtractOptions::new(&unix_ok), None)
                    .unwrap();
                assert_eq!(sum.files_extracted, 1);
                assert_eq!(fs::read(unix_ok.join(ok_path)).unwrap(), b"payload");
            }
        }

        // 3) Benign weird paths: spaces, deep nesting, Unicode emoji, 0-byte files must succeed!
        let mut buf = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut buf);
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            zw.start_file("folder with spaces/résumé 🚀/empty.bin", opts).unwrap();
            zw.start_file("folder with spaces/résumé 🚀/data.txt", opts).unwrap();
            zw.write_all(b"utf8-ok").unwrap();
            zw.finish().unwrap();
        }
        let ok_zip = buf.into_inner();
        let ok_out = tmp.path().join("unicode_ok");
        let sum = reg
            .open_source(ArchiveSource::from_bytes("ok.zip", ok_zip), None)
            .unwrap()
            .extract_to(&ExtractOptions::new(&ok_out), None)
            .unwrap();
        assert_eq!(sum.files_extracted, 2);
        assert_eq!(
            fs::read(ok_out.join("folder with spaces/résumé 🚀/empty.bin")).unwrap(),
            b""
        );
        assert_eq!(
            fs::read(ok_out.join("folder with spaces/résumé 🚀/data.txt")).unwrap(),
            b"utf8-ok"
        );
    }

    #[test]
    fn regression_conflict_policies_duplicate_names_and_format_tightening() {
        let reg = ZiprRegistry::default();
        let tmp = tempfile::tempdir().unwrap();

        // 1) Duplicate entry names in ZIP with Rename/Skip/Overwrite must not race or lose files
        let dup_zip = {
            let entries: [(&[u8], &[u8]); 2] = [
                (b"dup.txt", b"first-copy"),
                (b"dup.txt", b"second-copy"),
            ];
            let mut out = Vec::new();
            let mut cd = Vec::new();
            for (name, data) in entries {
                let offset = out.len() as u32;
                let crc = zipr_codecs::crc32_hash(data);
                let sz = data.len() as u32;
                let nlen = name.len() as u16;
                // Local File Header
                out.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
                out.extend_from_slice(&20u16.to_le_bytes()); // version needed
                out.extend_from_slice(&0u16.to_le_bytes()); // flags
                out.extend_from_slice(&0u16.to_le_bytes()); // method: store
                out.extend_from_slice(&0u16.to_le_bytes()); // mod time
                out.extend_from_slice(&0x5421u16.to_le_bytes()); // mod date
                out.extend_from_slice(&crc.to_le_bytes());
                out.extend_from_slice(&sz.to_le_bytes());
                out.extend_from_slice(&sz.to_le_bytes());
                out.extend_from_slice(&nlen.to_le_bytes());
                out.extend_from_slice(&0u16.to_le_bytes()); // extra len
                out.extend_from_slice(name);
                out.extend_from_slice(data);
                // Central Directory Header
                cd.extend_from_slice(&0x0201_4B50u32.to_le_bytes());
                cd.extend_from_slice(&20u16.to_le_bytes()); // version made by
                cd.extend_from_slice(&20u16.to_le_bytes()); // version needed
                cd.extend_from_slice(&0u16.to_le_bytes()); // flags
                cd.extend_from_slice(&0u16.to_le_bytes()); // method: store
                cd.extend_from_slice(&0u16.to_le_bytes()); // mod time
                cd.extend_from_slice(&0x5421u16.to_le_bytes()); // mod date
                cd.extend_from_slice(&crc.to_le_bytes());
                cd.extend_from_slice(&sz.to_le_bytes());
                cd.extend_from_slice(&sz.to_le_bytes());
                cd.extend_from_slice(&nlen.to_le_bytes());
                cd.extend_from_slice(&0u16.to_le_bytes()); // extra len
                cd.extend_from_slice(&0u16.to_le_bytes()); // comment len
                cd.extend_from_slice(&0u16.to_le_bytes()); // disk start
                cd.extend_from_slice(&0u16.to_le_bytes()); // internal attr
                cd.extend_from_slice(&0u32.to_le_bytes()); // external attr
                cd.extend_from_slice(&offset.to_le_bytes());
                cd.extend_from_slice(name);
            }
            let cd_off = out.len() as u32;
            let cd_sz = cd.len() as u32;
            out.extend_from_slice(&cd);
            // EOCD
            out.extend_from_slice(&0x0605_4B50u32.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&2u16.to_le_bytes());
            out.extend_from_slice(&2u16.to_le_bytes());
            out.extend_from_slice(&cd_sz.to_le_bytes());
            out.extend_from_slice(&cd_off.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out
        };
        let out_ren = tmp.path().join("dup_rename");
        let mut ren_opts = ExtractOptions::new(&out_ren);
        ren_opts.conflict = ConflictPolicy::Rename;
        let sum = reg
            .open_source(ArchiveSource::from_bytes("dup.zip", dup_zip.clone()), None)
            .unwrap()
            .extract_to(&ren_opts, None)
            .unwrap();
        assert_eq!(sum.files_extracted, 2);
        assert_eq!(fs::read(out_ren.join("dup.txt")).unwrap(), b"first-copy");
        assert_eq!(fs::read(out_ren.join("dup (1).txt")).unwrap(), b"second-copy");

        let out_skip = tmp.path().join("dup_skip");
        fs::create_dir_all(&out_skip).unwrap();
        fs::write(out_skip.join("dup.txt"), b"keep-me").unwrap();
        let mut skip_opts = ExtractOptions::new(&out_skip);
        skip_opts.conflict = ConflictPolicy::Skip;
        let sum_skip = reg
            .open_source(ArchiveSource::from_bytes("dup.zip", dup_zip), None)
            .unwrap()
            .extract_to(&skip_opts, None)
            .unwrap();
        assert_eq!(sum_skip.skipped, 2);
        assert_eq!(fs::read(out_skip.join("dup.txt")).unwrap(), b"keep-me");

        // 2) ZIP parallel writer preserves non-default timestamp (2025-06-15 12:00:00 UTC)
        let src_ts = tmp.path().join("ts.zip");
        zip_writer::write_zip_parallel(
            &src_ts,
            &[ZiprInputFile {
                vfs_path: "stamp.txt".into(),
                is_dir: false,
                modified_unix: Some(1_749_988_800),
                permissions: Some(0o640),
                data: b"timestamped".to_vec(),
            }],
            6,
        )
        .unwrap();
        let mut za = zip::ZipArchive::new(std::fs::File::open(&src_ts).unwrap()).unwrap();
        let dt = za.by_index(0).unwrap().last_modified().unwrap();
        assert_eq!((dt.year(), dt.month(), dt.day()), (2025, 6, 15));

        // 3) Tightened magic detection rejects Java .class as MUB, short SWF, bogus MBR, bad IHEX
        let java_class = [0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x3D, 0, 0, 0, 0];
        assert!(detect_format(&java_class, None).is_err());

        let short_swf = b"FWS\x00\x01\x02\x03\x04";
        assert!(detect_format(short_swf, None).is_err());

        let mut bogus_mbr = vec![0u8; 512];
        bogus_mbr[510] = 0x55;
        bogus_mbr[511] = 0xAA;
        bogus_mbr[446] = 0x77; // invalid boot flag
        bogus_mbr[450] = 0x83;
        assert!(detect_format(&bogus_mbr, None).is_err());

        let not_ihex = b":hello world not hex\n";
        assert!(detect_format(not_ihex, None).is_err());

        let valid_ihex = b":020000040000FA\n:00000001FF\n";
        assert_eq!(detect_format(valid_ihex, None).unwrap(), FormatId::Ihex);

        // 4) IHEX checksum verifier ignores corrupted records
        let bad_ihex = b":02000000AABB00\n:00000001FF\n";
        let ihex_c = reg
            .open_source(ArchiveSource::from_bytes("fw.hex", bad_ihex.to_vec()), None)
            .unwrap();
        assert_eq!(ihex_c.read_entry_bytes(0, None, None).unwrap(), b"");

        // 5) V7 TAR (no ustar magic) detected cleanly via checksum
        let mut v7_tar = vec![0u8; 1024];
        v7_tar[0..6].copy_from_slice(b"v7.txt");
        v7_tar[100..107].copy_from_slice(b"000644 ");
        v7_tar[124..135].copy_from_slice(b"00000000000");
        v7_tar[136..147].copy_from_slice(b"00000000000");
        v7_tar[156] = b'0';
        let mut chk: u32 = 8 * (b' ' as u32);
        for &b in &v7_tar[0..148] {
            chk += b as u32;
        }
        for &b in &v7_tar[156..512] {
            chk += b as u32;
        }
        let chk_str = format!("{chk:06o}\0 ");
        v7_tar[148..156].copy_from_slice(chk_str.as_bytes());
        assert_eq!(detect_format(&v7_tar, None).unwrap(), FormatId::Tar);

        // 6) CFB magic check & VHD conectix check reject forged headers
        assert!(installers::InstallerContainer::open(
            FormatId::MsiCom,
            ArchiveSource::from_bytes("fake.msi", vec![0u8; 512])
        )
        .is_err());
        assert!(disk_fs::DiskImageContainer::open(
            FormatId::Vhd,
            ArchiveSource::from_bytes("fake.vhd", vec![0u8; 512])
        )
        .is_err());

        // 7) FAT32 root_entries == 0 returns empty without scanning past data_start
        let mut fat32 = vec![0u8; 2048];
        fat32[11..13].copy_from_slice(&512u16.to_le_bytes());
        fat32[13] = 1;
        fat32[14..16].copy_from_slice(&1u16.to_le_bytes());
        fat32[16] = 1;
        fat32[17..19].copy_from_slice(&0u16.to_le_bytes()); // FAT32
        fat32[36..40].copy_from_slice(&1u32.to_le_bytes());
        fat32[82..87].copy_from_slice(b"FAT32");
        fat32[510] = 0x55;
        fat32[511] = 0xAA;
        let fat_c = disk_fs::DiskImageContainer::open(
            FormatId::Fat,
            ArchiveSource::from_bytes("fs.fat", fat32),
        )
        .unwrap();
        assert!(fat_c.entries().is_empty());

        // 8) NTFS ADS colon rejected by Windows path rules (enforced on every OS)
        assert!(
            zipr_core::sanitize_extract_path_with_windows_rules(
                tmp.path(),
                "report.txt:hidden_stream",
                true
            )
            .is_err()
        );
    }

    #[test]
    fn identify_only_formats_and_dynamic_vhd_return_unsupported_not_fake_txt() {
        let reg = ZiprRegistry;

        let mut ext = vec![0u8; 2048];
        ext[1080] = 0x53;
        ext[1081] = 0xEF;

        let mut squashfs = vec![0u8; 128];
        squashfs[0..4].copy_from_slice(b"hsqs");

        let mut wim = vec![0u8; 256];
        wim[0..8].copy_from_slice(b"MSWIM\0\0\0");

        let mut chm = vec![0u8; 128];
        chm[0..8].copy_from_slice(b"ITSF\x03\0\0\0");

        let mut xar = vec![0u8; 128];
        xar[0..4].copy_from_slice(b"xar!");

        let mut dmg = vec![0u8; 1024];
        dmg[512..516].copy_from_slice(b"koly");

        let mut udf = vec![0u8; 0x8806];
        udf[0x8801..0x8806].copy_from_slice(b"NSR02");

        let mut hfs = vec![0u8; 2048];
        hfs[1024..1026].copy_from_slice(b"H+");

        let mut apfs = vec![0u8; 64];
        apfs[32..36].copy_from_slice(b"NXSB");

        let mut cramfs = vec![0u8; 64];
        cramfs[0..4].copy_from_slice(&0x28CD_3D45u32.to_le_bytes());

        let mut vhdx = vec![0u8; 128];
        vhdx[0..8].copy_from_slice(b"vhdxfile");

        let mut uefi = vec![0u8; 64];
        uefi[40..44].copy_from_slice(b"_FVH");

        let mut avb = vec![0u8; 64];
        avb[0..4].copy_from_slice(b"AVB0");

        let mut lvm = vec![0u8; 1024];
        lvm[512..520].copy_from_slice(b"LABELONE");

        let mut lp = vec![0u8; 4608];
        lp[4096..4100].copy_from_slice(&0x414C_5030u32.to_le_bytes());

        let mut nsis = vec![0u8; 1024];
        nsis[0..2].copy_from_slice(b"MZ");
        nsis[512 + 4..512 + 20].copy_from_slice(b"\xEF\xBE\xAD\xDENullsoftInst");

        // All 59 registered formats are readable (10 Full, 49 ExtractOnly, 0 IdentifyOnly).
        let mut identify_only = 0usize;
        for &fmt in FormatId::all() {
            let desc = fmt.descriptor();
            assert!(desc.can_read, "{fmt:?} must be readable");
            if desc.support == FormatSupport::IdentifyOnly {
                identify_only += 1;
            }
        }
        assert_eq!(identify_only, 0);

        // Promoted Wave 23B, 24A & 24B formats are ExtractOnly and reject truncated stubs cleanly.
        for (name, expected, bytes) in [
            ("install.wim", FormatId::Wim, wim),
            ("help.chm", FormatId::Chm, chm),
            ("disk.dmg", FormatId::Dmg, dmg),
            ("disc.udf", FormatId::Udf, udf),
            ("disk.cramfs", FormatId::CramFs, cramfs),
            ("fw.fd", FormatId::Uefi, uefi),
            ("boot.avb", FormatId::Avb, avb),
            ("disk.lvm", FormatId::Lvm, lvm),
            ("super.img", FormatId::Lp, lp),
            ("disk.hfs", FormatId::Hfs, hfs),
            ("disk.apfs", FormatId::Apfs, apfs),
            ("setup.exe", FormatId::Nsis, nsis),
        ] {
            let detected = detect_format(&bytes, Some(name)).unwrap();
            assert_eq!(detected, expected);
            assert_eq!(expected.support(), FormatSupport::ExtractOnly);
            assert!(
                reg.open_source(ArchiveSource::from_bytes(name, bytes), None)
                    .is_err(),
                "{name} truncated stub must return Err"
            );
        }

        let mut sparse = vec![0u8; 512 + 512 + 512 + 4096];
        sparse[..4].copy_from_slice(b"KDMV");
        sparse[4..8].copy_from_slice(&1u32.to_le_bytes());
        sparse[12..20].copy_from_slice(&8u64.to_le_bytes());
        sparse[20..28].copy_from_slice(&8u64.to_le_bytes());
        sparse[44..48].copy_from_slice(&512u32.to_le_bytes());
        sparse[56..64].copy_from_slice(&1u64.to_le_bytes());
        sparse[512..516].copy_from_slice(&2u32.to_le_bytes());
        sparse[1024..1028].copy_from_slice(&3u32.to_le_bytes());
        sparse[1536..].fill(0x5a);
        let vmdk = reg
            .open_source(ArchiveSource::from_bytes("disk.vmdk", sparse), None)
            .unwrap();
        assert_eq!(vmdk.format(), FormatId::Vmdk);
        assert_eq!(vmdk.read_entry_bytes(0, None, None).unwrap(), vec![0x5a; 4096]);
        assert_eq!(vmdk.verify_all(None).unwrap(), (1, 4096));

        let mut huge = vec![0u8; 512];
        huge[..4].copy_from_slice(b"KDMV");
        huge[4..8].copy_from_slice(&1u32.to_le_bytes());
        huge[12..20].copy_from_slice(&((64u64 * 1024 * 1024 * 1024 / 512) + 1).to_le_bytes());
        huge[20..28].copy_from_slice(&8u64.to_le_bytes());
        huge[44..48].copy_from_slice(&512u32.to_le_bytes());
        huge[56..64].copy_from_slice(&1u64.to_le_bytes());
        assert!(matches!(
            reg.open_source(ArchiveSource::from_bytes("huge.vmdk", huge), None),
            Err(ZiprError::CorruptHeader(_))
        ));

        // Promoted Wave 22B formats are ExtractOnly and reject truncated headers cleanly.
        for (name, expected, bytes) in [
            ("disk.ext4", FormatId::Ext, ext),
            ("disk.sqfs", FormatId::SquashFs, squashfs),
            ("pkg.xar", FormatId::Xar, xar),
            ("disk.vhdx", FormatId::Vhdx, vhdx),
        ] {
            let detected = detect_format(&bytes, Some(name)).unwrap();
            assert_eq!(detected, expected);
            assert_eq!(expected.support(), FormatSupport::ExtractOnly);
            assert!(
                reg.open_source(ArchiveSource::from_bytes(name, bytes), None)
                    .is_err(),
                "{name} truncated stub must return Err"
            );
        }

        // Truncated dynamic VHD (disk_type == 3) fails with CorruptHeader; differencing VHD (type 4) returns UnsupportedFormat.
        let mut dynamic_vhd = vec![0u8; 1024];
        dynamic_vhd[512..520].copy_from_slice(b"conectix");
        dynamic_vhd[512 + 16..512 + 24].copy_from_slice(&512u64.to_be_bytes());
        dynamic_vhd[512 + 48..512 + 56].copy_from_slice(&512u64.to_be_bytes());
        dynamic_vhd[512 + 60..512 + 64].copy_from_slice(&3u32.to_be_bytes());
        assert_eq!(
            detect_format(&dynamic_vhd, Some("dynamic.vhd")).unwrap(),
            FormatId::Vhd
        );
        let dyn_err = reg
            .open_source(ArchiveSource::from_bytes("dynamic.vhd", dynamic_vhd), None)
            .err()
            .expect("truncated dynamic VHD must be rejected");
        assert!(
            matches!(&dyn_err, ZiprError::CorruptHeader(_)),
            "unexpected truncated dynamic VHD error: {dyn_err:?}"
        );

        let mut diff_vhd = vec![0u8; 1024];
        diff_vhd[512..520].copy_from_slice(b"conectix");
        diff_vhd[512 + 48..512 + 56].copy_from_slice(&512u64.to_be_bytes());
        diff_vhd[512 + 60..512 + 64].copy_from_slice(&4u32.to_be_bytes());
        let diff_err = reg
            .open_source(ArchiveSource::from_bytes("diff.vhd", diff_vhd), None)
            .err()
            .expect("differencing VHD must be rejected");
        assert!(
            matches!(&diff_err, ZiprError::UnsupportedFormat(msg) if msg.contains("differencing")),
            "unexpected differencing VHD error: {diff_err:?}"
        );

        // Fixed VHD (disk_type == 2) must still open and extract exact raw bytes.
        let payload: Vec<u8> = (0..512).map(|i| (i % 251) as u8).collect();
        let mut fixed_vhd = payload.clone();
        fixed_vhd.resize(1024, 0);
        fixed_vhd[512..520].copy_from_slice(b"conectix");
        fixed_vhd[512 + 48..512 + 56].copy_from_slice(&(payload.len() as u64).to_be_bytes());
        fixed_vhd[512 + 60..512 + 64].copy_from_slice(&2u32.to_be_bytes());
        assert_eq!(
            detect_format(&fixed_vhd, Some("fixed.vhd")).unwrap(),
            FormatId::Vhd
        );
        let fixed = reg
            .open_source(ArchiveSource::from_bytes("fixed.vhd", fixed_vhd), None)
            .expect("fixed VHD must still open");
        assert_eq!(fixed.entries().len(), 1);
        assert_eq!(fixed.entries()[0].path, "disk0.img");
        assert_eq!(
            fixed.read_entry_bytes(0, None, None).unwrap(),
            payload,
            "fixed VHD must extract exact raw bytes"
        );
    }

    #[test]
    fn streaming_pack_and_extract_zip_tar_gz_zst_7z_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src");
        fs::create_dir_all(src_dir.join("sub")).unwrap();
        let small = b"small streaming payload\n".repeat(100);
        let mut big = vec![0u8; 9 * 1024 * 1024 + 123];
        for (i, b) in big.iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }
        fs::write(src_dir.join("sub/small.txt"), &small).unwrap();
        fs::write(src_dir.join("big.bin"), &big).unwrap();

        let reg = ZiprRegistry;
        let formats = [
            ("zipr", PackFormat::Zipr(ZiprPackOptions::default())),
            ("zip", PackFormat::Zip(6)),
            ("7z", PackFormat::SevenZ),
            ("tar", PackFormat::Tar),
            ("tar.zst", PackFormat::TarZstd(3)),
            ("tar.gz", PackFormat::TarGz(6)),
        ];
        for (ext, fmt) in formats {
            let archive = tmp.path().join(format!("bundle.{ext}"));
            let summary = pack_directory(&src_dir, &archive, fmt).unwrap();
            assert!(
                summary.raw_bytes >= big.len() as u64,
                "raw_bytes mismatch on .{ext}"
            );
            let out_dir = tmp.path().join(format!("out_{}", ext.replace('.', "_")));
            if ext == "tar.gz" || ext == "tar.zst" {
                let container = reg.open_path_raw(&archive, None).unwrap();
                let stream_out = tmp
                    .path()
                    .join(format!("stream_{}", ext.replace('.', "_")));
                container
                    .extract_to(&ExtractOptions::new(&stream_out), None)
                    .unwrap();
                let tar_path = stream_out.join("bundle.tar");
                assert!(tar_path.exists(), "missing streamed tar for .{ext}");
                let tar_c = reg.open_path(&tar_path, None).unwrap();
                tar_c
                    .extract_to(&ExtractOptions::new(&out_dir), None)
                    .unwrap();
            } else {
                let container = reg.open_path(&archive, None).unwrap();
                container
                    .extract_to(&ExtractOptions::new(&out_dir), None)
                    .unwrap();
            }
            assert_eq!(
                fs::read(out_dir.join("sub/small.txt")).unwrap(),
                small,
                "small mismatch on .{ext}"
            );
            assert_eq!(
                fs::read(out_dir.join("big.bin")).unwrap(),
                big,
                "big mismatch on .{ext}"
            );
        }
    }

    #[test]
    fn zip_overlap_bomb_rejected_immediately() {
        let tmp = tempfile::tempdir().unwrap();
        let reg = ZiprRegistry;
        let payload = b"hello";
        let crc = crc32_hash(payload);
        let name1 = b"a.txt";
        let name2 = b"b.txt";

        let mut z = Vec::new();
        // Local file header at offset 0.
        z.extend_from_slice(&0x04034b50u32.to_le_bytes());
        z.extend_from_slice(&20u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&crc.to_le_bytes());
        z.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        z.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        z.extend_from_slice(&(name1.len() as u16).to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(name1);
        z.extend_from_slice(payload);
        let cd_start = z.len() as u32;
        for name in [name1.as_slice(), name2.as_slice()] {
            z.extend_from_slice(&0x02014b50u32.to_le_bytes());
            z.extend_from_slice(&((3u16 << 8) | 20).to_le_bytes());
            z.extend_from_slice(&20u16.to_le_bytes());
            z.extend_from_slice(&0u16.to_le_bytes());
            z.extend_from_slice(&0u16.to_le_bytes());
            z.extend_from_slice(&0u16.to_le_bytes());
            z.extend_from_slice(&0u16.to_le_bytes());
            z.extend_from_slice(&crc.to_le_bytes());
            z.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            z.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            z.extend_from_slice(&(name.len() as u16).to_le_bytes());
            z.extend_from_slice(&0u16.to_le_bytes());
            z.extend_from_slice(&0u16.to_le_bytes());
            z.extend_from_slice(&0u16.to_le_bytes());
            z.extend_from_slice(&0u16.to_le_bytes());
            z.extend_from_slice(&0u32.to_le_bytes());
            z.extend_from_slice(&0u32.to_le_bytes());
            z.extend_from_slice(name);
        }
        let cd_size = z.len() as u32 - cd_start;
        z.extend_from_slice(&0x06054b50u32.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&2u16.to_le_bytes());
        z.extend_from_slice(&2u16.to_le_bytes());
        z.extend_from_slice(&cd_size.to_le_bytes());
        z.extend_from_slice(&cd_start.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());

        let archive = tmp.path().join("overlap.zip");
        fs::write(&archive, &z).unwrap();
        let container = reg.open_path(&archive, None).unwrap();
        let out_dir = tmp.path().join("out");
        let err = container
            .extract_to(&ExtractOptions::new(&out_dir), None)
            .unwrap_err();
        match err {
            ZiprError::CorruptHeader(msg) => assert_eq!(
                msg,
                "ZIP archive contains overlapping compressed entry spans (zip bomb detected)"
            ),
            other => panic!("unexpected error: {other}"),
        }
        assert!(!out_dir.join("a.txt").exists());
        assert!(!out_dir.join("b.txt").exists());
    }

    #[test]
    fn decompression_ratio_bomb_killed_mid_stream_without_leaving_file() {
        let tmp = tempfile::tempdir().unwrap();
        let reg = ZiprRegistry;
        let limits = BombLimits {
            max_compression_ratio: Some(100.0),
            ratio_check_min_bytes: 256 * 1024,
            ..BombLimits::default()
        };

        // Gzip single-stream bomb: 2 MiB zeros compressed into a few KiB.
        let gz_path = tmp.path().join("zeros.gz");
        let zeros = vec![0u8; 2 * 1024 * 1024];
        fs::write(&gz_path, compress_gzip(&zeros, 6).unwrap()).unwrap();
        let gz_c = reg.open_path(&gz_path, None).unwrap();
        let gz_out = tmp.path().join("gz_out");
        let mut opts = ExtractOptions::new(&gz_out);
        opts.bomb_limits = limits;
        let err = gz_c.extract_to(&opts, None).unwrap_err();
        assert!(err.to_string().contains("decompression bomb"), "{err}");
        assert!(!gz_out.join("zeros").exists());

        // ZIP Deflate bomb >2 MiB forces the streaming large-entry path and
        // must clean up the partially written output file on abort.
        let zip_path = tmp.path().join("bomb.zip");
        let packed = zip_writer::write_zip_parallel(
            &zip_path,
            &[ZiprInputFile {
                vfs_path: "zeros.bin".into(),
                is_dir: false,
                modified_unix: None,
                permissions: Some(0o644),
                data: vec![0u8; 3 * 1024 * 1024],
            }],
            6,
        )
        .unwrap();
        assert!(packed < 256 * 1024, "expected tiny deflate payload, got {packed}");
        let zip_c = reg.open_path(&zip_path, None).unwrap();
        let zip_out = tmp.path().join("zip_out");
        let mut zopts = ExtractOptions::new(&zip_out);
        zopts.bomb_limits = limits;
        let err = zip_c.extract_to(&zopts, None).unwrap_err();
        assert!(err.to_string().contains("decompression bomb"), "{err}");
        assert!(!zip_out.join("zeros.bin").exists());
    }

    #[test]
    fn extract_recursive_depth0_flat_files_not_charged_against_nested_guard() {
        // The legacy 8 GiB / 250k caps apply only to nested depths (depth > 0).
        let flat = RecursiveGuard::default();
        flat.reserve_files_and_bytes(
            0,
            MAX_RECURSIVE_TOTAL_FILES + 1,
            MAX_RECURSIVE_TOTAL_BYTES + 1,
        )
        .unwrap();
        let nested_bytes = RecursiveGuard::default();
        assert!(
            nested_bytes
                .reserve_files_and_bytes(1, 1, MAX_RECURSIVE_TOTAL_BYTES + 1)
                .is_err()
        );
        let nested_files = RecursiveGuard::default();
        assert!(
            nested_files
                .reserve_files_and_bytes(1, MAX_RECURSIVE_TOTAL_FILES + 1, 0)
                .is_err()
        );

        // User-configured BombLimits apply at every depth, including depth 0.
        let user = RecursiveGuard::new(BombLimits {
            max_total_files: Some(2),
            max_total_bytes: Some(1024),
            ..BombLimits::default()
        });
        user.reserve_files_and_bytes(0, 2, 1024).unwrap();
        assert!(user.reserve_files_and_bytes(0, 1, 0).is_err());
        let user_bytes = RecursiveGuard::new(BombLimits {
            max_total_bytes: Some(1024),
            ..BombLimits::default()
        });
        assert!(user_bytes.reserve_files_and_bytes(0, 1, 1025).is_err());

        // Real recursive extraction with flat depth-0 files plus a nested archive succeeds.
        let tmp = tempfile::tempdir().unwrap();
        let reg = ZiprRegistry;
        let outer_path = tmp.path().join("outer.zip");
        {
            let f = File::create(&outer_path).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            let store = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored);
            zw.start_file("flat.bin", store).unwrap();
            zw.write_all(&vec![0u8; 1024 * 1024]).unwrap();
            zw.start_file("inner.zip", store).unwrap();
            zw.write_all(&make_minimal_zip("inside.txt", b"nested"))
                .unwrap();
            zw.finish().unwrap();
        }
        let out_dir = tmp.path().join("out");
        let sum = reg
            .extract_recursive(
                ArchiveSource::open_file(&outer_path).unwrap(),
                &ExtractOptions::new(&out_dir),
                2,
                None,
            )
            .unwrap();
        assert_eq!(sum.files_extracted, 2);
        assert_eq!(
            fs::read(out_dir.join("flat.bin")).unwrap().len(),
            1024 * 1024
        );
        assert_eq!(
            fs::read(out_dir.join("inner/inside.txt")).unwrap(),
            b"nested"
        );
    }

    #[test]
    fn tar_rejects_truncated_payload_instead_of_clamping() {
        let tmp = tempfile::tempdir().unwrap();
        let mut raw = Vec::new();
        {
            let mut b = tar::Builder::new(&mut raw);
            let data = b"hello world 1234567890";
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(data.len() as u64);
            hdr.set_mode(0o644);
            hdr.set_cksum();
            b.append_data(&mut hdr, "msg.txt", &data[..]).unwrap();
            b.finish().unwrap();
        }
        // Truncate inside the file data block after the 512-byte header.
        let mut bad = raw[..516].to_vec();
        bad.resize(512 + 4, 0);
        let container = core_archives::TarContainer::open(ArchiveSource::from_bytes("trunc.tar", bad));
        if let Ok(c) = container {
            let opts = ExtractOptions::new(tmp.path());
            assert!(c.extract_to(&opts, None).is_err());
        }
    }

    #[test]
    fn pack_directory_skips_output_archive_itself() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("proj");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("a.txt"), b"alpha").unwrap();
        let out = src.join("self.zip");
        fs::write(&out, b"stale").unwrap();
        let summary = pack_directory_with_options(&src, &out, PackFormat::Zip(6), &PackOptions::default()).unwrap();
        assert_eq!(summary.files, 1);
        assert!(summary.warnings.iter().any(|w| w.contains("output archive itself")));
    }

    #[test]
    fn zip_fast_path_preserves_dos_mtime() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("ts.txt"), b"timestamped").unwrap();
        let zip_path = tmp.path().join("ts.zip");
        pack_directory(&src, &zip_path, PackFormat::Zip(6)).unwrap();
        let c = ZiprRegistry::default().open_path(&zip_path, None).unwrap();
        let entry = c.entries().iter().find(|e| e.name == "ts.txt").unwrap();
        assert!(entry.modified_unix.is_some(), "expected DOS mtime on fast ZIP open");
    }

    #[test]
    fn single_stream_preview_does_not_decode_entire_payload() {
        let big = b"A".repeat(256 * 1024);
        let gz = compress_gzip(&big, 6).unwrap();
        let c = core_archives::SingleStreamContainer::open(
            FormatId::Gzip,
            ArchiveSource::from_bytes("big.txt.gz", gz),
        )
        .unwrap();
        let head = c.read_entry_bytes(0, None, Some(64)).unwrap();
        assert_eq!(head.len(), 64);
        assert!(head.iter().all(|&b| b == b'A'));
    }

    #[test]
    fn compound_tar_gz_and_tar_zst_auto_unwrap_on_plain_extract() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("pkg");
        fs::create_dir_all(src.join("sub")).unwrap();
        fs::write(src.join("hello.txt"), b"hello compound tar").unwrap();
        fs::write(src.join("sub/data.bin"), b"0123456789").unwrap();

        for (ext, fmt) in [("tar.gz", PackFormat::TarGz(6)), ("tar.zst", PackFormat::TarZstd(3))] {
            let arc = tmp.path().join(format!("bundle.{ext}"));
            pack_directory(&src, &arc, fmt).unwrap();
            let c = ZiprRegistry::default().open_path(&arc, None).unwrap();
            assert!(c.entries().iter().any(|e| e.path == "hello.txt"), "expected hello.txt in {ext}");
            let out = tmp.path().join(format!("out_{ext}"));
            let opts = ExtractOptions::new(&out);
            let sum = c.extract_to(&opts, None).unwrap();
            assert_eq!(sum.files_extracted, 2);
            assert_eq!(fs::read(out.join("hello.txt")).unwrap(), b"hello compound tar");
            assert_eq!(fs::read(out.join("sub/data.bin")).unwrap(), b"0123456789");

            // Raw mode must leave a single .tar stream entry.
            let raw = ZiprRegistry::default().open_path_raw(&arc, None).unwrap();
            assert_eq!(raw.entries().len(), 1);
            assert!(raw.entries()[0].name.ends_with(".tar"));
        }
    }

    #[test]
    fn compound_tar_single_pass_extract_verify_strip_and_new_pack_formats() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        fs::create_dir_all(src.join("top/sub")).unwrap();
        fs::write(src.join("top/hello.txt"), b"hello world
".repeat(200)).unwrap();
        fs::write(src.join("top/sub/data.bin"), (0u8..=255).cycle().take(65_536).collect::<Vec<_>>()).unwrap();

        let reg = ZiprRegistry::default();
        for (ext, fmt) in [
            ("tar.gz", PackFormat::TarGz(6)),
            ("tar.zst", PackFormat::TarZstd(3)),
            ("tar.xz", PackFormat::TarXz(1)),
            ("tar.bz2", PackFormat::TarBz2(6)),
        ] {
            let archive_path = tmp.path().join(format!("bundle.{ext}"));
            pack_directory(&src, &archive_path, fmt).unwrap();

            // Single-pass verify_all
            let container = reg.open_path(&archive_path, None).unwrap();
            let (vfiles, vbytes) = container.verify_all(None).unwrap();
            assert_eq!(vfiles, 2, "{ext}");
            assert!(vbytes > 65_536, "{ext}");

            // Single-pass streaming extract with strip_components = 1
            let out = tmp.path().join(format!("out_{ext}"));
            let source = ArchiveSource::open_file(&archive_path).unwrap();
            let detected = detect_format(source.as_bytes(), Some(source.name())).unwrap();
            let mut opts = ExtractOptions::new(&out);
            opts.strip_components = 1;
            let sum = core_archives::extract_compound_tar_streaming(detected, &source, &opts, None)
                .unwrap()
                .expect("expected compound tar");
            assert_eq!(sum.files_extracted, 2, "{ext}");
            assert!(out.join("hello.txt").exists(), "{ext}");
            assert!(out.join("sub/data.bin").exists(), "{ext}");
            assert!(!out.join("top").exists(), "{ext}");
        }
    }

    #[test]
    fn verify_all_checks_zip_tar_sevenz_and_zipr_and_catches_corruption() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("a.txt"), b"alpha payload ".repeat(1000)).unwrap();
        fs::write(src.join("b.txt"), b"beta payload ".repeat(1000)).unwrap();
        let reg = ZiprRegistry::default();

        for (ext, fmt) in [
            ("zip", PackFormat::Zip(1)),
            ("tar", PackFormat::Tar),
            ("7z", PackFormat::SevenZ),
            ("zipr", PackFormat::Zipr(ZiprPackOptions::default())),
        ] {
            let p = tmp.path().join(format!("ok.{ext}"));
            pack_directory(&src, &p, fmt).unwrap();
            let c = reg.open_path(&p, None).unwrap();
            let (files, bytes) = c.verify_all(None).unwrap();
            assert_eq!(files, 2, "{ext}");
            assert!(bytes > 20_000, "{ext}");
        }

        // Verify Zipr catches tampered chunk bytes.
        let zp = tmp.path().join("tampered.zipr");
        pack_directory(&src, &zp, PackFormat::Zipr(ZiprPackOptions::default())).unwrap();
        let mut raw = fs::read(&zp).unwrap();
        let flip_at = raw.len() / 2;
        raw[flip_at] ^= 0xFF;
        fs::write(&zp, &raw).unwrap();
        let res = reg.open_path(&zp, None).and_then(|c| c.verify_all(None));
        assert!(res.is_err(), "tampered .zipr must fail verify_all");
    }

    #[test]
    fn pack_respects_compression_level_for_zip_and_tar_gz() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        fs::create_dir_all(&src).unwrap();
        let data = b"compressible repetitive text pattern 0123456789abcdef
".repeat(4000);
        fs::write(src.join("big.txt"), &data).unwrap();

        let z1 = tmp.path().join("l1.zip");
        let z9 = tmp.path().join("l9.zip");
        let s1 = pack_directory(&src, &z1, PackFormat::Zip(1)).unwrap();
        let s9 = pack_directory(&src, &z9, PackFormat::Zip(9)).unwrap();
        assert!(s9.packed_bytes <= s1.packed_bytes, "zip -9 should be <= -1");

        let g1 = tmp.path().join("l1.tar.gz");
        let g9 = tmp.path().join("l9.tar.gz");
        let sg1 = pack_directory(&src, &g1, PackFormat::TarGz(1)).unwrap();
        let sg9 = pack_directory(&src, &g9, PackFormat::TarGz(9)).unwrap();
        assert!(sg9.packed_bytes <= sg1.packed_bytes, "tar.gz -9 should be <= -1");
    }

    #[test]
    fn detect_lzh_magic_works_and_rejects_short_arj_false_positive() {
        let mut lzh = vec![0u8; 32];
        lzh[2..7].copy_from_slice(b"-lh5-");
        assert_eq!(detect_format(&lzh, Some("archive.bin")).unwrap(), FormatId::Lzh);

        let fake_arj = vec![0x60, 0xEA, 0x10, 0x00, 0xAA, 0xBB, 0xCC, 0xDD];
        assert_ne!(detect_format(&fake_arj, Some("random.bin")).ok(), Some(FormatId::Arj));
    }

    #[test]
    fn ntfs_usa_fixup_restores_sector_tail_and_prefers_win32_name() {
        let mut img = vec![0u8; 4096 * 4];
        img[3..11].copy_from_slice(b"NTFS    ");
        img[11..13].copy_from_slice(&512u16.to_le_bytes()); // bytes/sec
        img[13] = 8; // sec/clus -> 4096 cluster size
        img[48..56].copy_from_slice(&1u64.to_le_bytes()); // MFT at cluster 1 (offset 4096)
        img[64] = (-10i8) as u8; // record_size = 1024

        let rec = &mut img[4096..5120];
        rec[0..4].copy_from_slice(b"FILE");
        rec[4..6].copy_from_slice(&48u16.to_le_bytes()); // USA offset
        rec[6..8].copy_from_slice(&3u16.to_le_bytes()); // USN + 2 sector fixups
        rec[20..22].copy_from_slice(&64u16.to_le_bytes()); // first attr offset
        rec[22..24].copy_from_slice(&0x01u16.to_le_bytes()); // in-use file
        // USA: USN = 0x1234, sector 0 original tail = b"OK", sector 1 original tail = b"HI"
        rec[48..50].copy_from_slice(&0x1234u16.to_le_bytes());
        rec[50..52].copy_from_slice(b"OK");
        rec[52..54].copy_from_slice(b"HI");
        rec[510..512].copy_from_slice(&0x1234u16.to_le_bytes());
        rec[1022..1024].copy_from_slice(&0x1234u16.to_le_bytes());

        // Attr 1: DOS $FILE_NAME (namespace 2) at offset 64, len 104
        let a1 = 64usize;
        rec[a1..a1 + 4].copy_from_slice(&0x30u32.to_le_bytes());
        rec[a1 + 4..a1 + 8].copy_from_slice(&104u32.to_le_bytes());
        rec[a1 + 8] = 0; // resident
        rec[a1 + 20..a1 + 22].copy_from_slice(&24u16.to_le_bytes());
        let fn1 = a1 + 24;
        rec[fn1 + 64] = 5;
        rec[fn1 + 65] = 2; // DOS namespace
        for (i, ch) in "SHORT".encode_utf16().enumerate() {
            rec[fn1 + 66 + i * 2..fn1 + 68 + i * 2].copy_from_slice(&ch.to_le_bytes());
        }

        // Attr 2: Win32 $FILE_NAME (namespace 1) at offset 168, len 112
        let a2 = 168usize;
        rec[a2..a2 + 4].copy_from_slice(&0x30u32.to_le_bytes());
        rec[a2 + 4..a2 + 8].copy_from_slice(&112u32.to_le_bytes());
        rec[a2 + 8] = 0;
        rec[a2 + 20..a2 + 22].copy_from_slice(&24u16.to_le_bytes());
        let fn2 = a2 + 24;
        rec[fn2 + 64] = 9;
        rec[fn2 + 65] = 1; // Win32 namespace
        for (i, ch) in "hello.txt".encode_utf16().enumerate() {
            rec[fn2 + 66 + i * 2..fn2 + 68 + i * 2].copy_from_slice(&ch.to_le_bytes());
        }

        // Attr 3: Resident $DATA crossing byte 510..512! Starts at 280, content at 304, len 210 -> ends at 514.
        let a3 = 280usize;
        let payload: Vec<u8> = (0..210).map(|i| (i % 251) as u8).collect();
        let mut expected = payload.clone();
        // Original bytes at rec[510..512] correspond to payload[206..208] -> restored from USA b"OK"
        expected[206..208].copy_from_slice(b"OK");
        rec[a3..a3 + 4].copy_from_slice(&0x80u32.to_le_bytes());
        rec[a3 + 4..a3 + 8].copy_from_slice(&240u32.to_le_bytes());
        rec[a3 + 8] = 0;
        rec[a3 + 16..a3 + 20].copy_from_slice(&210u32.to_le_bytes());
        rec[a3 + 20..a3 + 22].copy_from_slice(&24u16.to_le_bytes());
        rec[a3 + 24..a3 + 24 + 210].copy_from_slice(&payload);
        // Re-stamp USN marker at sector boundary after copying payload.
        rec[510..512].copy_from_slice(&0x1234u16.to_le_bytes());
        // End marker
        rec[520..524].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());

        let src = ArchiveSource::from_bytes("disk.ntfs", img);
        let c = disk_fs::DiskImageContainer::open(FormatId::Ntfs, src).unwrap();
        assert_eq!(c.entries().len(), 1);
        assert_eq!(c.entries()[0].name, "hello.txt");
        let got = c.read_entry_bytes(0, None, None).unwrap();
        assert_eq!(got, expected);
    }

    #[test]
    fn android_sparse_rejects_zero_block_or_tiny_header() {
        let mut bad = vec![0u8; 40];
        bad[0..4].copy_from_slice(b"\x3A\xFF\x26\xED");
        bad[8..10].copy_from_slice(&28u16.to_le_bytes());
        bad[12..16].copy_from_slice(&0u32.to_le_bytes()); // blk_sz = 0
        let src = ArchiveSource::from_bytes("bad.simg", bad);
        assert!(disk_fs::DiskImageContainer::open(FormatId::Sparse, src).is_err());
    }

    #[test]
    fn cfb_follows_real_fat_and_mini_fat_chains() {
        // Construct minimal 512-byte-sector CFB file:
        // Header (sector -1)
        // Sector 0: FAT
        // Sector 1: Directory (Root Entry + "mini" stream <4096 + "big" stream >=4096)
        // Sector 2..10: "big" stream (non-contiguous chain: 2 -> 4 -> 3 -> EOC, 1400 bytes? Use 4200 bytes > 4096 cutoff)
        //   Wait: 9 sectors = 4608 bytes >= 4096 cutoff; chain 2 -> 10 -> 3 -> 4 -> 5 -> 6 -> 7 -> 8 -> 9 -> EOC
        // Sector 11: mini-FAT (maps mini sector 0 -> 2 -> 1 -> EOC)
        // Sector 12: Root mini-stream container (holds 3 mini sectors at 0, 64, 128)
        let sec_sz = 512usize;
        let total_secs = 13usize;
        let mut buf = vec![0xFFu8; (total_secs + 1) * sec_sz];
        // Header
        buf[0..8].copy_from_slice(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1");
        buf[30..32].copy_from_slice(&9u16.to_le_bytes()); // 512
        buf[32..34].copy_from_slice(&6u16.to_le_bytes()); // 64
        buf[44..48].copy_from_slice(&1u32.to_le_bytes()); // num_fat = 1
        buf[48..52].copy_from_slice(&1u32.to_le_bytes()); // first_dir_sec = 1
        buf[56..60].copy_from_slice(&4096u32.to_le_bytes()); // mini_cutoff
        buf[60..64].copy_from_slice(&11u32.to_le_bytes()); // first_mini_fat = 11
        buf[64..68].copy_from_slice(&1u32.to_le_bytes()); // num_mini_fat = 1
        buf[68..72].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes()); // first_difat = EOC
        buf[72..76].copy_from_slice(&0u32.to_le_bytes()); // num_difat = 0
        buf[76..80].copy_from_slice(&0u32.to_le_bytes()); // DIFAT[0] = sector 0

        let put_u32 = |b: &mut [u8], sec: usize, idx: usize, val: u32| {
            let off = (sec + 1) * sec_sz + idx * 4;
            b[off..off + 4].copy_from_slice(&val.to_le_bytes());
        };
        // FAT entries
        put_u32(&mut buf, 0, 0, 0xFFFF_FFFD); // FATSECT
        put_u32(&mut buf, 0, 1, 0xFFFF_FFFE); // Dir EOC
        // Non-contiguous chain for "big": 2 -> 10 -> 3 -> 4 -> 5 -> 6 -> 7 -> 8 -> 9 -> EOC
        let chain = [2u32, 10, 3, 4, 5, 6, 7, 8, 9];
        for w in chain.windows(2) {
            put_u32(&mut buf, 0, w[0] as usize, w[1]);
        }
        put_u32(&mut buf, 0, 9, 0xFFFF_FFFE);
        put_u32(&mut buf, 0, 11, 0xFFFF_FFFE); // mini-FAT EOC
        put_u32(&mut buf, 0, 12, 0xFFFF_FFFE); // Root mini-stream EOC

        // Write directory records into sector 1
        let write_dir = |b: &mut [u8], slot: usize, name: &str, obj_type: u8, start: u32, size: u32| {
            let off = (1 + 1) * sec_sz + slot * 128;
            let u16s: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
            for (i, ch) in u16s.iter().enumerate() {
                b[off + i * 2..off + i * 2 + 2].copy_from_slice(&ch.to_le_bytes());
            }
            b[off + 64..off + 66].copy_from_slice(&((u16s.len() * 2) as u16).to_le_bytes());
            b[off + 66] = obj_type;
            b[off + 116..off + 120].copy_from_slice(&start.to_le_bytes());
            b[off + 120..off + 124].copy_from_slice(&size.to_le_bytes());
        };
        let big_expected: Vec<u8> = (0..4200usize).map(|i| (i % 253) as u8).collect();
        for (i, &sec) in chain.iter().enumerate() {
            let dst = (sec as usize + 1) * sec_sz;
            let src_start = i * sec_sz;
            if src_start < big_expected.len() {
                let take = (big_expected.len() - src_start).min(sec_sz);
                buf[dst..dst + take].copy_from_slice(&big_expected[src_start..src_start + take]);
            }
        }
        // Mini-FAT chain: 0 -> 2 -> 1 -> EOC
        put_u32(&mut buf, 11, 0, 2);
        put_u32(&mut buf, 11, 2, 1);
        put_u32(&mut buf, 11, 1, 0xFFFF_FFFE);
        let mini_expected = b"Hello from a non-contiguous CFB mini-FAT chain across 3 mini sectors! 1234567890ABCDEFGHIJ";
        let root_off = (12 + 1) * sec_sz;
        buf[root_off..root_off + 64].copy_from_slice(&mini_expected[..64]);
        buf[root_off + 128..root_off + 128 + (mini_expected.len() - 64)].copy_from_slice(&mini_expected[64..]);

        write_dir(&mut buf, 0, "Root Entry", 5, 12, 192);
        write_dir(&mut buf, 1, "big", 2, 2, big_expected.len() as u32);
        write_dir(&mut buf, 2, "mini", 2, 0, mini_expected.len() as u32);
        buf[(1 + 1) * sec_sz + 3 * 128 + 66] = 0;

        let src = ArchiveSource::from_bytes("test.msi", buf);
        let c = installers::InstallerContainer::open(FormatId::MsiCom, src).unwrap();
        let big_entry = c.entries().iter().find(|e| e.name == "big").unwrap();
        assert_eq!(c.read_entry_bytes(big_entry.id, None, None).unwrap(), big_expected);
        let mini_entry = c.entries().iter().find(|e| e.name == "mini").unwrap();
        assert_eq!(c.read_entry_bytes(mini_entry.id, None, None).unwrap(), mini_expected);
    }

    #[test]
    fn dir_mtime_and_sevenz_mtime_preserved_after_extract() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        let sub = src.join("dir_a");
        fs::create_dir_all(&sub).unwrap();
        let file_path = sub.join("note.txt");
        fs::write(&file_path, b"mtime test payload").unwrap();
        let target_ts = 1_650_000_000i64;
        let f = fs::File::open(&file_path).unwrap();
        zipr_core::set_file_mtime_safe(&f, Some(target_ts));
        drop(f);
        #[cfg(unix)]
        if let Ok(df) = fs::File::open(&sub) {
            zipr_core::set_file_mtime_safe(&df, Some(target_ts));
        }

        let reg = ZiprRegistry::default();
        let sz_path = tmp.path().join("meta.7z");
        pack_directory(&src, &sz_path, PackFormat::SevenZ).unwrap();
        let c = reg.open_path(&sz_path, None).unwrap();
        let note = c.entries().iter().find(|e| e.name == "note.txt").unwrap();
        assert!(note.modified_unix.is_some(), "7z entry should expose mtime");

        let out = tmp.path().join("out_tar");
        let tar_path = tmp.path().join("meta.tar");
        pack_directory(&src, &tar_path, PackFormat::Tar).unwrap();
        let tc = reg.open_path(&tar_path, None).unwrap();
        tc.extract_to(&ExtractOptions::new(&out), None).unwrap();
        #[cfg(unix)]
        {
            let got = fs::metadata(out.join("dir_a"))
                .unwrap()
                .modified()
                .unwrap()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64;
            assert!((got - target_ts).abs() <= 2, "dir mtime {got} != {target_ts}");
        }
    }

    #[test]
    fn split_multivolume_reassembles_verifies_and_guards_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let p1 = tmp.path().join("bundle.bin.001");
        let p2 = tmp.path().join("bundle.bin.002");
        let p3 = tmp.path().join("bundle.bin.003");
        let part1 = b"ALPHA-PART-001-";
        let part2 = b"BETA-PART-002-";
        let part3 = b"GAMMA-PART-003!";
        fs::write(&p1, part1).unwrap();
        fs::write(&p2, part2).unwrap();
        fs::write(&p3, part3).unwrap();

        let expected = [part1.as_slice(), part2.as_slice(), part3.as_slice()].concat();
        let reg = ZiprRegistry::default();
        let c = reg.open_path(&p1, None).unwrap();
        assert_eq!(c.format(), FormatId::Split);
        assert_eq!(c.entries().len(), 1);
        assert_eq!(c.entries()[0].name, "bundle.bin");
        assert_eq!(c.entries()[0].size, expected.len() as u64);

        // Zero-disk verify reads all 3 consecutive parts
        assert_eq!(c.verify_all(None).unwrap(), (1, expected.len() as u64));

        // Bounded preview only reads prefix
        assert_eq!(c.read_entry_bytes(0, None, Some(10)).unwrap(), &expected[..10]);

        // Extract reassembles byte-for-byte
        let out = tmp.path().join("out");
        let sum = c.extract_to(&ExtractOptions::new(&out), None).unwrap();
        assert_eq!(sum.files_extracted, 1);
        assert_eq!(fs::read(out.join("bundle.bin")).unwrap(), expected);

        // Gap in sequence (.002 missing) stops safely at .001 without jumping to .003
        fs::remove_file(&p2).unwrap();
        let c_gap = reg.open_path(&p1, None).unwrap();
        assert_eq!(c_gap.entries()[0].size, part1.len() as u64);
        assert_eq!(c_gap.verify_all(None).unwrap(), (1, part1.len() as u64));

        // Symlinked .002 must not be followed
        #[cfg(unix)]
        {
            let outside = tmp.path().join("outside.bin");
            fs::write(&outside, b"SHOULD-NOT-BE-READ").unwrap();
            std::os::unix::fs::symlink(&outside, &p2).unwrap();
            let c_sym = reg.open_path(&p1, None).unwrap();
            assert_eq!(c_sym.entries()[0].size, part1.len() as u64);
        }
    }

    #[test]
    fn recursive_42zip_bomb_blocked_with_zero_bytes_written() {
        let make_zip = |entries: &[(&str, &[u8], zip::CompressionMethod)]| -> Vec<u8> {
            let mut buf = Vec::new();
            {
                let mut zw = zip::ZipWriter::new(std::io::Cursor::new(&mut buf));
                for (name, data, method) in entries {
                    let opts = zip::write::SimpleFileOptions::default().compression_method(*method);
                    zw.start_file(*name, opts).unwrap();
                    zw.write_all(data).unwrap();
                }
                zw.finish().unwrap();
            }
            buf
        };

        // 3-layer 42.zip-style bomb: each leaf is only 2 MiB (well below 32 MiB per-entry threshold),
        // yet total expansion across layers is 16 * 16 * 2 MiB = 512 MiB from a few KiB outer ZIP.
        let zeros = vec![0u8; 2 * 1024 * 1024];
        let leaf = make_zip(&[("z.bin", &zeros, zip::CompressionMethod::Deflated)]);
        let mut l2_entries: Vec<(String, &[u8], zip::CompressionMethod)> = Vec::new();
        for i in 0..16 {
            l2_entries.push((format!("l{i}.zip"), &leaf, zip::CompressionMethod::Stored));
        }
        let l2_refs: Vec<(&str, &[u8], zip::CompressionMethod)> = l2_entries
            .iter()
            .map(|(n, d, m)| (n.as_str(), *d, *m))
            .collect();
        let l2 = make_zip(&l2_refs);
        let l2_comp = make_zip(&[("mid.zip", &l2, zip::CompressionMethod::Deflated)]);

        let tmp = tempfile::tempdir().unwrap();
        let bomb_path = tmp.path().join("mini42.zip");
        fs::write(&bomb_path, &l2_comp).unwrap();

        let reg = ZiprRegistry;
        let out = tmp.path().join("out");
        let opts = ExtractOptions::new(&out); // default BombLimits (max_ratio = 250x)
        let err = reg.extract_recursive(ArchiveSource::open_file(&bomb_path).unwrap(), &opts, 8, None).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("decompression bomb"), "unexpected error: {msg}");
        assert!(msg.contains("--max-ratio 0"), "missing user hint in error: {msg}");

        // Verify zero payload files written to disk.
        let mut files = 0usize;
        if out.exists() {
            for e in walkdir::WalkDir::new(&out) {
                let e = e.unwrap();
                if e.file_type().is_file() {
                    files += 1;
                }
            }
        }
        assert_eq!(files, 0, "expected 0 extracted files for blocked 42.zip bomb");
    }

    #[test]
    fn overwrite_mode_cleans_up_newly_created_bomb_file() {
        let tmp = tempfile::tempdir().unwrap();
        let reg = ZiprRegistry;
        let limits = BombLimits {
            max_compression_ratio: Some(100.0),
            ratio_check_min_bytes: 256 * 1024,
            ..BombLimits::default()
        };

        // Gzip bomb under ConflictPolicy::Overwrite MUST delete the newly created partial file,
        // while leaving a pre-existing unrelated target file intact.
        let gz_path = tmp.path().join("bomb.gz");
        let zeros = vec![0u8; 2 * 1024 * 1024];
        fs::write(&gz_path, compress_gzip(&zeros, 6).unwrap()).unwrap();
        let gz_c = reg.open_path(&gz_path, None).unwrap();

        let out_new = tmp.path().join("out_new");
        let mut opts_new = ExtractOptions::new(&out_new);
        opts_new.conflict = ConflictPolicy::Overwrite;
        opts_new.bomb_limits = limits;
        let err = gz_c.extract_to(&opts_new, None).unwrap_err();
        assert!(err.to_string().contains("--max-ratio 0"), "{err}");
        assert!(
            !out_new.join("bomb").exists(),
            "Overwrite mode must remove newly created partial bomb file"
        );

        let out_existing = tmp.path().join("out_existing");
        fs::create_dir_all(&out_existing).unwrap();
        let existing_file = out_existing.join("bomb");
        fs::write(&existing_file, b"keep-me").unwrap();
        let mut opts_existing = ExtractOptions::new(&out_existing);
        opts_existing.conflict = ConflictPolicy::Overwrite;
        opts_existing.bomb_limits = limits;
        assert!(gz_c.extract_to(&opts_existing, None).is_err());
        assert!(
            existing_file.exists(),
            "Overwrite mode must not delete pre-existing target file on abort"
        );

        // Flat ZIP >2 MiB bomb under Overwrite MUST also leave 0 newly created files.
        let zip_path = tmp.path().join("flat_bomb.zip");
        zip_writer::write_zip_parallel(
            &zip_path,
            &[ZiprInputFile {
                vfs_path: "zeros.bin".into(),
                is_dir: false,
                modified_unix: None,
                permissions: Some(0o644),
                data: vec![0u8; 3 * 1024 * 1024],
            }],
            6,
        )
        .unwrap();
        let zip_c = reg.open_path(&zip_path, None).unwrap();
        let zip_out = tmp.path().join("zip_out_ow");
        let mut zopts = ExtractOptions::new(&zip_out);
        zopts.conflict = ConflictPolicy::Overwrite;
        zopts.bomb_limits = limits;
        let zerr = zip_c.extract_to(&zopts, None).unwrap_err();
        assert!(zerr.to_string().contains("--max-ratio 0"), "{zerr}");
        assert!(
            !zip_out.join("zeros.bin").exists(),
            "Overwrite mode must remove newly created ZIP bomb file"
        );
    }

    #[test]
    fn sevenz_encrypted_pack_and_level_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        fs::create_dir_all(&src).unwrap();
        let payload = b"encrypted 7z aes-256 test payload ".repeat(120);
        fs::write(src.join("secret.txt"), &payload).unwrap();

        let archive_path = tmp.path().join("secret.7z");
        let summary = pack_directory(
            &src,
            &archive_path,
            PackFormat::SevenZWithOptions(SevenZPackOptions {
                level: 9,
                password: Some("hunter2".into()),
                encrypt_header: true,
            }),
        )
        .unwrap();
        assert_eq!(summary.files, 1);

        let reg = ZiprRegistry;
        assert!(reg.open_path(&archive_path, None).is_err());
        assert!(reg.open_path(&archive_path, Some("wrong")).is_err());

        let container = reg.open_path(&archive_path, Some("hunter2")).unwrap();
        let entry = container
            .entries()
            .iter()
            .find(|e| !e.is_dir && e.name == "secret.txt")
            .expect("secret.txt entry");
        let bytes = container
            .read_entry_bytes(entry.id, Some("hunter2"), None)
            .unwrap();
        assert_eq!(bytes, payload);
    }

    #[test]
    fn single_stream_pack_roundtrip_and_rejects_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("dir");
        fs::create_dir_all(&dir).unwrap();
        let input_path = dir.join("sample.txt");
        let payload = b"standalone single-stream compression payload! ".repeat(150);
        fs::write(&input_path, &payload).unwrap();

        let reg = ZiprRegistry;
        for (ext, fmt) in [
            ("gz", PackFormat::Gzip(6)),
            ("xz", PackFormat::Xz(6)),
            ("bz2", PackFormat::Bz2(6)),
            ("zst", PackFormat::Zstd(3)),
            ("br", PackFormat::Brotli(5)),
            ("lz4", PackFormat::Lz4),
        ] {
            let dir_out = tmp.path().join(format!("bad.{ext}"));
            assert!(
                pack_directory(&dir, &dir_out, fmt.clone()).is_err(),
                "directory must be rejected for .{ext}"
            );

            let out = tmp.path().join(format!("sample.txt.{ext}"));
            let summary = pack_directory(&input_path, &out, fmt).unwrap();
            assert_eq!(summary.files, 1);
            let c = reg.open_path(&out, None).unwrap();
            let entry = c.entries().iter().find(|e| !e.is_dir).unwrap();
            let restored = c.read_entry_bytes(entry.id, None, None).unwrap();
            assert_eq!(restored, payload, "mismatch for .{ext}");
        }
    }

    #[test]
    fn glob_matcher_handles_wildcards_doublestar_and_dirs() {
        assert!(matches_glob("*.log", "debug.log"));
        assert!(matches_glob("*.log", "a/b/error.log"));
        assert!(!matches_glob("*.log", "a/b/error.txt"));
        assert!(matches_glob("target/**", "target/release/zipr"));
        assert!(matches_glob("target", "target/release/zipr"));
        assert!(!matches_glob("target", "target_other/zipr"));
        assert!(matches_glob("src/*/mod.rs", "src/core/mod.rs"));
        assert!(!matches_glob("src/*/mod.rs", "src/a/b/mod.rs"));
        assert!(matches_glob("src/**/mod.rs", "src/a/b/mod.rs"));
        assert!(matches_glob("src/**/mod.rs", "src/mod.rs"));
        assert!(!matches_glob("src/**/mod.rs", "src/xmod.rs"));
        assert!(matches_glob("file?.txt", "file1.txt"));
        assert!(!matches_glob("file?.txt", "file12.txt"));
        assert!(!matches_glob("", "anything"));
    }

    #[test]
    fn volume_size_parser_and_split_roundtrip_match_reader() {
        assert_eq!(parse_volume_size("4096").unwrap(), 4096);
        assert_eq!(parse_volume_size("64k").unwrap(), 64 * 1024);
        assert_eq!(parse_volume_size("10MiB").unwrap(), 10 * 1024 * 1024);
        assert_eq!(parse_volume_size("1g").unwrap(), 1024 * 1024 * 1024);
        assert!(parse_volume_size("").is_err());
        assert!(parse_volume_size("0m").is_err());
        assert!(parse_volume_size("5x").is_err());

        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("bundle.bin");
        let payload: Vec<u8> = (0..5000usize).map(|i| (i * 31 + 7) as u8).collect();
        fs::write(&src, &payload).unwrap();

        let vols = split_file_into_volumes(&src, 1500).unwrap();
        assert_eq!(vols.len(), 4);
        assert!(!src.exists(), "unsplit file must be removed after splitting");

        let reg = ZiprRegistry;
        let container = reg.open_path(&vols[0], None).unwrap();
        let entry = container.entries().iter().find(|e| !e.is_dir).unwrap();
        let restored = container.read_entry_bytes(entry.id, None, None).unwrap();
        assert_eq!(restored, payload);
    }

    #[test]
    fn split_file_into_volumes_rejects_excessive_volume_count() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("many.bin");
        fs::write(&src, vec![0u8; 100_000]).unwrap();
        let err = split_file_into_volumes(&src, 1).unwrap_err();
        assert!(err.to_string().contains("max 99999"), "{err}");
        assert!(src.exists(), "source file must remain untouched on error");
    }

    #[test]
    fn split_zip_001_opens_and_reassembles_via_registry() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        fs::create_dir_all(&src).unwrap();
        // Deterministic pseudo-random incompressible payload so the ZIP spans multiple 64 KiB parts.
        let mut x = 0x1234_5678_9ABC_DEF0u64;
        let payload: Vec<u8> = (0..180_000usize)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x & 0xFF) as u8
            })
            .collect();
        fs::write(src.join("data.bin"), &payload).unwrap();

        let zip_path = tmp.path().join("bundle.zip");
        let packed_len =
            pack_directory_with_options(&src, &zip_path, PackFormat::Zip(6), &PackOptions::default())
                .unwrap()
                .packed_bytes;
        let parts = split_file_into_volumes(&zip_path, 64 * 1024).unwrap();
        assert!(parts.len() >= 2, "expected multi-volume split, got {}", parts.len());

        let reg = ZiprRegistry;
        let split_container = reg.open_path(&parts[0], None).unwrap();
        assert_eq!(split_container.entries().len(), 1);
        assert_eq!(split_container.entries()[0].name, "bundle.zip");
        assert_eq!(split_container.entries()[0].size, packed_len);

        let reasm_dir = tmp.path().join("reasm");
        let mut reasm_opts = ExtractOptions::new(&reasm_dir);
        reasm_opts.conflict = ConflictPolicy::Overwrite;
        split_container.extract_to(&reasm_opts, None).unwrap();

        let reasm_zip = reasm_dir.join("bundle.zip");
        let inner = reg.open_path(&reasm_zip, None).unwrap();
        let inner_dir = tmp.path().join("inner");
        let mut inner_opts = ExtractOptions::new(&inner_dir);
        inner_opts.conflict = ConflictPolicy::Overwrite;
        inner.extract_to(&inner_opts, None).unwrap();
        assert_eq!(fs::read(inner_dir.join("data.bin")).unwrap(), payload);
    }

    #[test]
    fn pack_directory_respects_exclude_patterns() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        fs::create_dir_all(src.join("keep")).unwrap();
        fs::create_dir_all(src.join("target/debug")).unwrap();
        fs::write(src.join("keep/ok.txt"), b"keep me").unwrap();
        fs::write(src.join("keep/noise.log"), b"drop me").unwrap();
        fs::write(src.join("target/debug/app"), b"drop dir").unwrap();

        let out = tmp.path().join("filtered.zip");
        let opts = PackOptions {
            ignore_errors: false,
            exclude_patterns: vec!["*.log".into(), "target".into()],
        };
        let summary = pack_directory_with_options(&src, &out, PackFormat::Zip(6), &opts).unwrap();
        assert_eq!(summary.files, 1);

        let reg = ZiprRegistry;
        let c = reg.open_path(&out, None).unwrap();
        let names: Vec<&str> = c
            .entries()
            .iter()
            .filter(|e| !e.is_dir)
            .map(|e| e.name.as_str())
            .collect();
        assert_eq!(names, vec!["ok.txt"]);
    }

    #[test]
    fn pack_directory_skips_output_archive_by_dev_ino_without_canonicalize() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        fs::create_dir_all(src.join("sub")).unwrap();
        fs::write(src.join("keep.txt"), b"hello self-pack guard").unwrap();

        // Pre-create destination archive inside source tree and pass via `./` alias path
        let real_dest = src.join("sub/out.zip");
        fs::write(&real_dest, b"old-archive-placeholder").unwrap();
        let alias_dest = src.join("sub/../sub/out.zip");

        let summary = pack_directory(&src, &alias_dest, PackFormat::Zip(6)).unwrap();
        assert_eq!(summary.files, 1, "output archive itself must be skipped");
        assert!(summary.skipped_entries >= 1);

        let reg = ZiprRegistry;
        let c = reg.open_path(&real_dest, None).unwrap();
        let names: Vec<&str> = c
            .entries()
            .iter()
            .filter(|e| !e.is_dir)
            .map(|e| e.name.as_str())
            .collect();
        assert_eq!(names, vec!["keep.txt"]);
    }

    fn append_raw_tar_entry(out: &mut Vec<u8>, name: &str, typeflag: u8, payload: &[u8]) {
        let mut hdr = [0u8; 512];
        let name_bytes = name.as_bytes();
        let copy_len = name_bytes.len().min(100);
        hdr[..copy_len].copy_from_slice(&name_bytes[..copy_len]);
        hdr[100..108].copy_from_slice(b"0000644\0");
        hdr[108..116].copy_from_slice(b"0000000\0");
        hdr[116..124].copy_from_slice(b"0000000\0");
        let size_oct = format!("{:011o}\0", payload.len());
        hdr[124..136].copy_from_slice(size_oct.as_bytes());
        hdr[136..148].copy_from_slice(b"00000000000\0");
        hdr[148..156].fill(b' ');
        hdr[156] = typeflag;
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        let sum: u32 = hdr.iter().map(|&b| b as u32).sum();
        let chk = format!("{sum:06o}\0 ");
        hdr[148..156].copy_from_slice(chk.as_bytes());
        out.extend_from_slice(&hdr);
        out.extend_from_slice(payload);
        let rem = payload.len() % 512;
        if rem != 0 {
            out.resize(out.len() + (512 - rem), 0);
        }
    }

    fn finish_raw_tar(out: &mut Vec<u8>) {
        out.resize(out.len() + 1024, 0);
    }

    fn pax_record(key: &str, val: &str) -> String {
        let body_len = key.len() + 1 + val.len() + 1;
        let mut total = body_len + 2;
        loop {
            let s = format!("{total} {key}={val}\n");
            if s.len() == total {
                return s;
            }
            total = s.len();
        }
    }

    #[test]
    fn recursive_strip_components_outer_only_and_validates_raw_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let reg = ZiprRegistry;

        // 1) Outer ZIP strips 1 component; nested ZIP entries stay unstripped.
        let inner_zip = make_minimal_zip("inner/b.txt", b"hello nested");
        let outer_zip = {
            let mut buf = Cursor::new(Vec::new());
            {
                let mut zw = zip::ZipWriter::new(&mut buf);
                let opts = zip::write::SimpleFileOptions::default()
                    .compression_method(zip::CompressionMethod::Stored);
                zw.add_directory("top/", opts).unwrap();
                zw.start_file("top/sub/a.txt", opts).unwrap();
                zw.write_all(b"hello zip").unwrap();
                zw.start_file("top/nested.zip", opts).unwrap();
                zw.write_all(&inner_zip).unwrap();
                zw.finish().unwrap();
            }
            buf.into_inner()
        };
        let out_zip = tmp.path().join("out_zip");
        let mut zip_opts = ExtractOptions::new(&out_zip);
        zip_opts.strip_components = 1;
        let sum = reg
            .extract_recursive(
                ArchiveSource::from_bytes("bundle.zip", outer_zip),
                &zip_opts,
                4,
                None,
            )
            .unwrap();
        assert_eq!(sum.files_extracted, 2);
        assert_eq!(fs::read(out_zip.join("sub/a.txt")).unwrap(), b"hello zip");
        assert!(!out_zip.join("top").exists());
        assert_eq!(
            fs::read(out_zip.join("nested/inner/b.txt")).unwrap(),
            b"hello nested"
        );

        // 2) Outer .tar.gz batched streaming path strips 1 component and skips emptied dir.
        let mut raw_tgz = Vec::new();
        append_raw_tar_entry(&mut raw_tgz, "top/", b'5', b"");
        append_raw_tar_entry(&mut raw_tgz, "top/sub/a.txt", b'0', b"hello tgz");
        finish_raw_tar(&mut raw_tgz);
        let tgz_bytes = compress_gzip(&raw_tgz, 6).unwrap();

        let out_tgz = tmp.path().join("out_tgz");
        let mut tgz_opts = ExtractOptions::new(&out_tgz);
        tgz_opts.strip_components = 1;
        let sum_tgz = reg
            .extract_recursive(
                ArchiveSource::from_bytes("bundle.tar.gz", tgz_bytes),
                &tgz_opts,
                4,
                None,
            )
            .unwrap();
        assert_eq!(sum_tgz.files_extracted, 1);
        assert_eq!(
            fs::read(out_tgz.join("bundle/sub/a.txt")).unwrap(),
            b"hello tgz"
        );
        assert!(!out_tgz.join("bundle/top").exists());

        // 3) Outer .tar.gz fallback path (forced by global PAX 'g' header) also strips 1 component.
        let mut raw_fb = Vec::new();
        let g_rec = pax_record("comment", "hi");
        append_raw_tar_entry(&mut raw_fb, "pax_global_header", b'g', g_rec.as_bytes());
        append_raw_tar_entry(&mut raw_fb, "top/", b'5', b"");
        append_raw_tar_entry(&mut raw_fb, "top/sub/fb.txt", b'0', b"hello fb");
        finish_raw_tar(&mut raw_fb);
        let fb_bytes = compress_gzip(&raw_fb, 6).unwrap();

        let out_fb = tmp.path().join("out_fb");
        let mut fb_opts = ExtractOptions::new(&out_fb);
        fb_opts.strip_components = 1;
        let sum_fb = reg
            .extract_recursive(
                ArchiveSource::from_bytes("bundle.tar.gz", fb_bytes),
                &fb_opts,
                4,
                None,
            )
            .unwrap();
        assert_eq!(sum_fb.files_extracted, 1);
        assert_eq!(
            fs::read(out_fb.join("bundle/sub/fb.txt")).unwrap(),
            b"hello fb"
        );
        assert!(!out_fb.join("bundle/top").exists());

        // 4) Traversal and absolute paths are rejected BEFORE stripping.
        let bad_zip = make_minimal_zip("top/../escape.txt", b"nope");
        let mut bad_zip_opts = ExtractOptions::new(tmp.path().join("bad_zip"));
        bad_zip_opts.strip_components = 1;
        assert!(matches!(
            reg.extract_recursive(
                ArchiveSource::from_bytes("bad.zip", bad_zip),
                &bad_zip_opts,
                4,
                None
            ),
            Err(ZiprError::PathTraversal(_))
        ));

        let mut bad_tar = Vec::new();
        append_raw_tar_entry(&mut bad_tar, "/etc/passwd", b'0', b"nope");
        finish_raw_tar(&mut bad_tar);
        let bad_tgz = compress_gzip(&bad_tar, 6).unwrap();
        let mut bad_tgz_opts = ExtractOptions::new(tmp.path().join("bad_tgz"));
        bad_tgz_opts.strip_components = 1;
        assert!(matches!(
            reg.extract_recursive(
                ArchiveSource::from_bytes("bad.tar.gz", bad_tgz),
                &bad_tgz_opts,
                4,
                None
            ),
            Err(ZiprError::PathTraversal(_))
        ));
    }

    #[test]
    fn recursive_depth0_ratio_bomb_and_pre_read_budget_enforced() {
        let tmp = tempfile::tempdir().unwrap();
        let reg = ZiprRegistry;

        // 1) Depth-0 40 MiB zero-file ZIP bomb rejected under default BombLimits.
        let bomb_zip = tmp.path().join("bomb.zip");
        let packed = zip_writer::write_zip_parallel(
            &bomb_zip,
            &[ZiprInputFile {
                vfs_path: "zeros.bin".into(),
                is_dir: false,
                modified_unix: None,
                permissions: Some(0o644),
                data: vec![0u8; 40 * 1024 * 1024],
            }],
            6,
        )
        .unwrap();
        assert!(packed < 256 * 1024, "expected tiny deflate payload, got {packed}");
        let out_zip = tmp.path().join("out_zip");
        let err = reg
            .extract_recursive(
                ArchiveSource::open_file(&bomb_zip).unwrap(),
                &ExtractOptions::new(&out_zip),
                4,
                None,
            )
            .unwrap_err();
        assert!(err.to_string().contains("decompression bomb"), "{err}");
        assert!(err.to_string().contains("--max-ratio 0"), "{err}");
        assert!(!out_zip.join("zeros.bin").exists());

        // 2) Depth-0 40 MiB zero-file .tar.gz bomb rejected under default BombLimits.
        let tgz_bomb = compress_gzip(&make_minimal_tar("zeros.bin", &vec![0u8; 40 * 1024 * 1024]), 6)
            .unwrap();
        let out_tgz = tmp.path().join("out_tgz");
        let err_tgz = reg
            .extract_recursive(
                ArchiveSource::from_bytes("bomb.tar.gz", tgz_bomb),
                &ExtractOptions::new(&out_tgz),
                4,
                None,
            )
            .unwrap_err();
        assert!(err_tgz.to_string().contains("decompression bomb"), "{err_tgz}");
        assert!(!out_tgz.join("bomb/zeros.bin").exists());

        // 3) max_compression_ratio: None cleanly disables ratio guard.
        let small_bomb = compress_gzip(&make_minimal_tar("z.bin", &vec![0u8; 2 * 1024 * 1024]), 6)
            .unwrap();
        let out_strict = tmp.path().join("out_strict");
        let mut strict_opts = ExtractOptions::new(&out_strict);
        strict_opts.bomb_limits = BombLimits {
            max_compression_ratio: Some(100.0),
            ratio_check_min_bytes: 256 * 1024,
            ..BombLimits::default()
        };
        assert!(
            reg.extract_recursive(
                ArchiveSource::from_bytes("small.tar.gz", small_bomb.clone()),
                &strict_opts,
                4,
                None
            )
            .unwrap_err()
            .to_string()
            .contains("decompression bomb")
        );

        let out_disabled = tmp.path().join("out_disabled");
        let mut disabled_opts = ExtractOptions::new(&out_disabled);
        disabled_opts.bomb_limits = BombLimits {
            max_compression_ratio: None,
            ratio_check_min_bytes: 256 * 1024,
            ..BombLimits::default()
        };
        let ok_sum = reg
            .extract_recursive(
                ArchiveSource::from_bytes("small.tar.gz", small_bomb),
                &disabled_opts,
                4,
                None,
            )
            .unwrap();
        assert_eq!(ok_sum.files_extracted, 1);

        // 4) Fallback .tar.gz enforces max_total_bytes on both buffered and >4 MiB entries.
        let g_rec = pax_record("comment", "hi");
        let mut fb_small = Vec::new();
        append_raw_tar_entry(&mut fb_small, "pax_global_header", b'g', g_rec.as_bytes());
        append_raw_tar_entry(&mut fb_small, "small.bin", b'0', &vec![1u8; 2048]);
        finish_raw_tar(&mut fb_small);
        let fb_small_gz = compress_gzip(&fb_small, 6).unwrap();

        let out_cap_small = tmp.path().join("out_cap_small");
        let mut cap_opts = ExtractOptions::new(&out_cap_small);
        cap_opts.bomb_limits = BombLimits {
            max_total_bytes: Some(512),
            max_compression_ratio: None,
            ..BombLimits::default()
        };
        let err_small = reg
            .extract_recursive(
                ArchiveSource::from_bytes("cap.tar.gz", fb_small_gz),
                &cap_opts,
                4,
                None,
            )
            .unwrap_err();
        assert!(
            err_small.to_string().contains("extraction bomb limit exceeded"),
            "{err_small}"
        );
        assert!(!out_cap_small.join("cap/small.bin").exists());

        let mut fb_large = Vec::new();
        append_raw_tar_entry(&mut fb_large, "pax_global_header", b'g', g_rec.as_bytes());
        append_raw_tar_entry(&mut fb_large, "big.bin", b'0', &vec![2u8; 5 * 1024 * 1024]);
        finish_raw_tar(&mut fb_large);
        let fb_large_gz = compress_gzip(&fb_large, 6).unwrap();

        let out_cap_large = tmp.path().join("out_cap_large");
        let mut cap_large_opts = ExtractOptions::new(&out_cap_large);
        cap_large_opts.bomb_limits = BombLimits {
            max_total_bytes: Some(512),
            max_compression_ratio: None,
            ..BombLimits::default()
        };
        let err_large = reg
            .extract_recursive(
                ArchiveSource::from_bytes("caplarge.tar.gz", fb_large_gz),
                &cap_large_opts,
                4,
                None,
            )
            .unwrap_err();
        assert!(
            err_large.to_string().contains("extraction bomb limit exceeded"),
            "{err_large}"
        );
        assert!(!out_cap_large.join("caplarge/big.bin").exists());
    }

    #[test]
    fn batched_tar_gz_handles_valid_pax_linkpath_sparse_and_rejects_corrupt_pax() {
        let tmp = tempfile::tempdir().unwrap();
        let reg = ZiprRegistry;

        // 1) Valid PAX extended header with long linkpath after a regular file succeeds in batched mode.
        let long_target = format!("/{}", "segment/".repeat(28));
        let pax_link_body = format!(
            "{}{}",
            pax_record("path", "links/long_symlink"),
            pax_record("linkpath", &long_target)
        );
        let mut raw_pax = Vec::new();
        append_raw_tar_entry(&mut raw_pax, "first.txt", b'0', b"before-link");
        append_raw_tar_entry(
            &mut raw_pax,
            "PaxHeaders/link",
            b'x',
            pax_link_body.as_bytes(),
        );
        append_raw_tar_entry(&mut raw_pax, "links/long_symlink", b'2', b"");
        append_raw_tar_entry(&mut raw_pax, "after.txt", b'0', b"after-link");
        finish_raw_tar(&mut raw_pax);
        let pax_gz = compress_gzip(&raw_pax, 6).unwrap();

        let out_pax = tmp.path().join("out_pax");
        fs::create_dir_all(&out_pax).unwrap();
        let pax_src = ArchiveSource::from_bytes("pax.tar.gz", pax_gz);
        let guard = RecursiveGuard::with_source_size(BombLimits::default(), pax_src.len() as u64);
        let sum = reg
            .try_stream_tar_gz_batched(
                &pax_src,
                &ExtractOptions::new(&out_pax),
                0,
                4,
                &guard,
                None,
                None,
                std::time::Instant::now(),
            )
            .unwrap()
            .expect("expected batched streaming path to succeed without fallback");
        assert_eq!(sum.files_extracted, 2);
        assert_eq!(fs::read(out_pax.join("pax/first.txt")).unwrap(), b"before-link");
        assert_eq!(fs::read(out_pax.join("pax/after.txt")).unwrap(), b"after-link");
        assert!(!out_pax.join("pax/links/long_symlink").exists());

        // 2) Valid GNU.sparse.* PAX header after partial writes skips sparse entry without failing.
        let pax_sparse_body = format!(
            "{}{}{}{}",
            pax_record("GNU.sparse.major", "1"),
            pax_record("GNU.sparse.minor", "0"),
            pax_record("GNU.sparse.realsize", "1024"),
            pax_record("GNU.sparse.name", "sparse.bin")
        );
        let mut raw_sparse = Vec::new();
        append_raw_tar_entry(&mut raw_sparse, "first.txt", b'0', b"before-sparse");
        append_raw_tar_entry(
            &mut raw_sparse,
            "PaxHeaders/sparse",
            b'x',
            pax_sparse_body.as_bytes(),
        );
        append_raw_tar_entry(&mut raw_sparse, "sparse.bin", b'0', b"0123456789abcdef");
        append_raw_tar_entry(&mut raw_sparse, "after.txt", b'0', b"after-sparse");
        finish_raw_tar(&mut raw_sparse);
        let sparse_gz = compress_gzip(&raw_sparse, 6).unwrap();

        let out_sparse = tmp.path().join("out_sparse");
        fs::create_dir_all(&out_sparse).unwrap();
        let sparse_src = ArchiveSource::from_bytes("sparse.tar.gz", sparse_gz);
        let sparse_guard =
            RecursiveGuard::with_source_size(BombLimits::default(), sparse_src.len() as u64);
        let sparse_sum = reg
            .try_stream_tar_gz_batched(
                &sparse_src,
                &ExtractOptions::new(&out_sparse),
                0,
                4,
                &sparse_guard,
                None,
                None,
                std::time::Instant::now(),
            )
            .unwrap()
            .expect("expected batched streaming path to skip GNU.sparse entry cleanly");
        assert_eq!(sparse_sum.files_extracted, 2);
        assert_eq!(sparse_sum.skipped, 1);
        assert!(!out_sparse.join("sparse/sparse.bin").exists());
        assert_eq!(
            fs::read(out_sparse.join("sparse/after.txt")).unwrap(),
            b"after-sparse"
        );

        // 3) Truncated/corrupt PAX record after partial writes is still rejected.
        let mut raw_bad = Vec::new();
        append_raw_tar_entry(&mut raw_bad, "first.txt", b'0', b"before-bad");
        append_raw_tar_entry(&mut raw_bad, "PaxHeaders/bad", b'x', b"50 path=abc\n");
        finish_raw_tar(&mut raw_bad);
        let bad_gz = compress_gzip(&raw_bad, 6).unwrap();

        let out_bad = tmp.path().join("out_bad");
        fs::create_dir_all(&out_bad).unwrap();
        let bad_src = ArchiveSource::from_bytes("badpax.tar.gz", bad_gz);
        let bad_guard =
            RecursiveGuard::with_source_size(BombLimits::default(), bad_src.len() as u64);
        let err = reg
            .try_stream_tar_gz_batched(
                &bad_src,
                &ExtractOptions::new(&out_bad),
                0,
                4,
                &bad_guard,
                None,
                None,
                std::time::Instant::now(),
            )
            .unwrap_err();
        assert!(matches!(err, ZiprError::CorruptHeader(_)), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn recursive_symlink_dir_does_not_create_outside_subdir() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let reg = ZiprRegistry;

        // 1) Outer ZIP with link/sub/file.txt and pre-existing out/link -> outside.
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        let out = tmp.path().join("out");
        fs::create_dir_all(&out).unwrap();
        symlink(&outside, out.join("link")).unwrap();

        let arc_zip = make_minimal_zip("link/sub/file.txt", b"escape");
        let err = reg
            .extract_recursive(
                ArchiveSource::from_bytes("arc.zip", arc_zip),
                &ExtractOptions::new(&out),
                4,
                None,
            )
            .unwrap_err();
        assert!(matches!(err, ZiprError::PathTraversal(_)), "{err}");
        assert!(!outside.join("sub").exists());

        // 2) Batched .tar.gz with link/sub/file.txt and pre-existing out_tgz/arc/link -> outside_tgz.
        let outside_tgz = tmp.path().join("outside_tgz");
        fs::create_dir_all(&outside_tgz).unwrap();
        let out_tgz = tmp.path().join("out_tgz");
        fs::create_dir_all(out_tgz.join("arc")).unwrap();
        symlink(&outside_tgz, out_tgz.join("arc/link")).unwrap();

        let arc_tgz = compress_gzip(&make_minimal_tar("link/sub/file.txt", b"escape"), 6).unwrap();
        let err_tgz = reg
            .extract_recursive(
                ArchiveSource::from_bytes("arc.tar.gz", arc_tgz),
                &ExtractOptions::new(&out_tgz),
                4,
                None,
            )
            .unwrap_err();
        assert!(matches!(err_tgz, ZiprError::PathTraversal(_)), "{err_tgz}");
        assert!(!outside_tgz.join("sub").exists());

        // 3) Fallback .tar.gz with link/sub/file.txt and pre-existing out_fb/arc_fb/link -> outside_fb.
        let outside_fb = tmp.path().join("outside_fb");
        fs::create_dir_all(&outside_fb).unwrap();
        let out_fb = tmp.path().join("out_fb");
        fs::create_dir_all(out_fb.join("arc_fb")).unwrap();
        symlink(&outside_fb, out_fb.join("arc_fb/link")).unwrap();

        let mut raw_fb = Vec::new();
        let g_rec = pax_record("comment", "hi");
        append_raw_tar_entry(&mut raw_fb, "pax_global_header", b'g', g_rec.as_bytes());
        append_raw_tar_entry(&mut raw_fb, "link/sub/file.txt", b'0', b"escape");
        finish_raw_tar(&mut raw_fb);
        let arc_fb = compress_gzip(&raw_fb, 6).unwrap();
        let err_fb = reg
            .extract_recursive(
                ArchiveSource::from_bytes("arc_fb.tar.gz", arc_fb),
                &ExtractOptions::new(&out_fb),
                4,
                None,
            )
            .unwrap_err();
        assert!(matches!(err_fb, ZiprError::PathTraversal(_)), "{err_fb}");
        assert!(!outside_fb.join("sub").exists());

        // 4) Nested ZIP fast unwrap path with link/sub/file.txt (no link/ dir entry).
        let outside_nested = tmp.path().join("outside_nested");
        fs::create_dir_all(&outside_nested).unwrap();
        let out_nested = tmp.path().join("out_nested");
        fs::create_dir_all(out_nested.join("bundle")).unwrap();
        symlink(&outside_nested, out_nested.join("bundle/link")).unwrap();

        let outer_nested = make_minimal_zip(
            "bundle.zip",
            &make_minimal_zip("link/sub/file.txt", b"escape"),
        );
        let err_nested = reg
            .extract_recursive(
                ArchiveSource::from_bytes("outer.zip", outer_nested),
                &ExtractOptions::new(&out_nested),
                4,
                None,
            )
            .unwrap_err();
        assert!(
            matches!(err_nested, ZiprError::PathTraversal(_)),
            "{err_nested}"
        );
        assert!(!outside_nested.join("sub").exists());
    }

    #[test]
    fn recursive_tar_gz_batched_and_fallback_verify_gzip_trailers() {
        let tmp = tempfile::tempdir().unwrap();
        let reg = ZiprRegistry;

        // Helper for trailing corrupt gzip member (valid empty fixed-Huffman deflate, wrong CRC).
        const CORRUPT_MEMBER: &[u8] = &[
            0x1F, 0x8B, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x03, 0x00, 0xDE, 0xAD,
            0xBE, 0xEF, 0x00, 0x00, 0x00, 0x00,
        ];

        // 1) Batched <2 MiB (MultiGzDecoder): bad CRC32, bad ISIZE, and corrupt trailing member.
        let raw_small = make_minimal_tar("hello.txt", b"trailer-check");
        let small_gz = compress_gzip(&raw_small, 6).unwrap();
        assert!(small_gz.len() < 2 * 1024 * 1024);

        for (label, bad_gz) in [
            ("crc", {
                let mut b = small_gz.clone();
                let len = b.len();
                b[len - 6] ^= 0xFF;
                b
            }),
            ("isize", {
                let mut b = small_gz.clone();
                let len = b.len();
                b[len - 1] ^= 0xFF;
                b
            }),
            ("member2", {
                let mut b = small_gz.clone();
                b.extend_from_slice(CORRUPT_MEMBER);
                b
            }),
        ] {
            let out = tmp.path().join(format!("batched_small_{label}"));
            fs::create_dir_all(&out).unwrap();
            let src = ArchiveSource::from_bytes(format!("bad_{label}.tar.gz"), bad_gz);
            let guard = RecursiveGuard::with_source_size(BombLimits::default(), src.len() as u64);
            let err = reg
                .try_stream_tar_gz_batched(
                    &src,
                    &ExtractOptions::new(&out),
                    0,
                    4,
                    &guard,
                    None,
                    None,
                    std::time::Instant::now(),
                )
                .unwrap_err();
            assert!(
                matches!(err, ZiprError::CorruptHeader(_)),
                "batched small {label}: {err}"
            );
        }

        // 2) Batched >=2 MiB (PipelinedStreamReader): valid passes, bad CRC32/ISIZE fail.
        let mut state = 0xCAFE_BABE_DEAD_BEEFu64;
        let mut big_payload = vec![0u8; 2 * 1024 * 1024 + 16 * 1024];
        for byte in &mut big_payload {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *byte = (state >> 33) as u8;
        }
        let raw_big = make_minimal_tar("blob.bin", &big_payload);
        let big_gz = compress_gzip(&raw_big, 1).unwrap();
        assert!(big_gz.len() >= 2 * 1024 * 1024);

        let out_big_ok = tmp.path().join("batched_big_ok");
        fs::create_dir_all(&out_big_ok).unwrap();
        let big_src = ArchiveSource::from_bytes("big.tar.gz", big_gz.clone());
        let big_guard =
            RecursiveGuard::with_source_size(BombLimits::default(), big_src.len() as u64);
        let big_sum = reg
            .try_stream_tar_gz_batched(
                &big_src,
                &ExtractOptions::new(&out_big_ok),
                0,
                4,
                &big_guard,
                None,
                None,
                std::time::Instant::now(),
            )
            .unwrap()
            .expect("expected batched path");
        assert_eq!(big_sum.files_extracted, 1);
        assert_eq!(
            fs::read(out_big_ok.join("big/blob.bin")).unwrap(),
            big_payload
        );

        for (label, bad_big) in [
            ("crc", {
                let mut b = big_gz.clone();
                let len = b.len();
                b[len - 6] ^= 0xFF;
                b
            }),
            ("isize", {
                let mut b = big_gz.clone();
                let len = b.len();
                b[len - 1] ^= 0xFF;
                b
            }),
        ] {
            let out = tmp.path().join(format!("batched_big_{label}"));
            fs::create_dir_all(&out).unwrap();
            let src = ArchiveSource::from_bytes(format!("bad_big_{label}.tar.gz"), bad_big);
            let guard = RecursiveGuard::with_source_size(BombLimits::default(), src.len() as u64);
            let err = reg
                .try_stream_tar_gz_batched(
                    &src,
                    &ExtractOptions::new(&out),
                    0,
                    4,
                    &guard,
                    None,
                    None,
                    std::time::Instant::now(),
                )
                .unwrap_err();
            assert!(
                matches!(err, ZiprError::CorruptHeader(_)),
                "batched big {label}: {err}"
            );
        }

        // 3) Fallback <2 MiB: valid passes, bad CRC32, bad ISIZE, and corrupt trailing member fail.
        let mut raw_fb = Vec::new();
        let g_rec = pax_record("comment", "hi");
        append_raw_tar_entry(&mut raw_fb, "pax_global_header", b'g', g_rec.as_bytes());
        append_raw_tar_entry(&mut raw_fb, "hello.txt", b'0', b"fb-trailer");
        finish_raw_tar(&mut raw_fb);
        let fb_gz = compress_gzip(&raw_fb, 6).unwrap();

        let out_fb_ok = tmp.path().join("fb_ok");
        fs::create_dir_all(&out_fb_ok).unwrap();
        let fb_src = ArchiveSource::from_bytes("fb.tar.gz", fb_gz.clone());
        let fb_guard = RecursiveGuard::with_source_size(BombLimits::default(), fb_src.len() as u64);
        let fb_sum = reg
            .try_stream_tar_gz_fallback(
                &fb_src,
                &ExtractOptions::new(&out_fb_ok),
                0,
                4,
                &fb_guard,
                None,
                None,
                std::time::Instant::now(),
            )
            .unwrap()
            .expect("expected fallback path");
        assert_eq!(fb_sum.files_extracted, 1);
        assert_eq!(fs::read(out_fb_ok.join("fb/hello.txt")).unwrap(), b"fb-trailer");

        for (label, bad_fb) in [
            ("crc", {
                let mut b = fb_gz.clone();
                let len = b.len();
                b[len - 6] ^= 0xFF;
                b
            }),
            ("isize", {
                let mut b = fb_gz.clone();
                let len = b.len();
                b[len - 1] ^= 0xFF;
                b
            }),
            ("member2", {
                let mut b = fb_gz.clone();
                b.extend_from_slice(CORRUPT_MEMBER);
                b
            }),
        ] {
            let out = tmp.path().join(format!("fb_{label}"));
            fs::create_dir_all(&out).unwrap();
            let src = ArchiveSource::from_bytes(format!("bad_fb_{label}.tar.gz"), bad_fb);
            let guard = RecursiveGuard::with_source_size(BombLimits::default(), src.len() as u64);
            let err = reg
                .try_stream_tar_gz_fallback(
                    &src,
                    &ExtractOptions::new(&out),
                    0,
                    4,
                    &guard,
                    None,
                    None,
                    std::time::Instant::now(),
                )
                .unwrap_err();
            assert!(
                matches!(err, ZiprError::CorruptHeader(_)),
                "fallback {label}: {err}"
            );
        }
    }

    #[test]
    fn recursive_tar_gz_nested_archive_does_not_double_parent_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        let reg = ZiprRegistry;
        let inner_zip = make_minimal_zip("payload.txt", b"no-double-parent");

        // 1) Batched .tar.gz with dir/sub/inner.zip
        let mut raw_batched = Vec::new();
        append_raw_tar_entry(&mut raw_batched, "dir/sub/inner.zip", b'0', &inner_zip);
        finish_raw_tar(&mut raw_batched);
        let gz_batched = compress_gzip(&raw_batched, 6).unwrap();

        let out_batched = tmp.path().join("out_batched");
        let sum = reg
            .extract_recursive(
                ArchiveSource::from_bytes("outer.tar.gz", gz_batched),
                &ExtractOptions::new(&out_batched),
                4,
                None,
            )
            .unwrap();
        assert_eq!(sum.files_extracted, 1);
        assert_eq!(
            fs::read(out_batched.join("outer/dir/sub/inner/payload.txt")).unwrap(),
            b"no-double-parent"
        );
        assert!(!out_batched.join("outer/dir/sub/dir").exists());

        // 2) Fallback .tar.gz with dir/sub/inner.zip
        let mut raw_fb = Vec::new();
        let g_rec = pax_record("comment", "hi");
        append_raw_tar_entry(&mut raw_fb, "pax_global_header", b'g', g_rec.as_bytes());
        append_raw_tar_entry(&mut raw_fb, "dir/sub/inner.zip", b'0', &inner_zip);
        finish_raw_tar(&mut raw_fb);
        let gz_fb = compress_gzip(&raw_fb, 6).unwrap();

        let out_fb = tmp.path().join("out_fb");
        let sum_fb = reg
            .extract_recursive(
                ArchiveSource::from_bytes("outer_fb.tar.gz", gz_fb),
                &ExtractOptions::new(&out_fb),
                4,
                None,
            )
            .unwrap();
        assert_eq!(sum_fb.files_extracted, 1);
        assert_eq!(
            fs::read(out_fb.join("outer_fb/dir/sub/inner/payload.txt")).unwrap(),
            b"no-double-parent"
        );
        assert!(!out_fb.join("outer_fb/dir/sub/dir").exists());

        // 3) Nested .tar.gz inside dir/sub/ also strips basename only.
        let inner_tgz = compress_gzip(&make_minimal_tar("leaf.txt", b"nested-tgz"), 6).unwrap();
        let mut raw_nested_tgz = Vec::new();
        append_raw_tar_entry(&mut raw_nested_tgz, "dir/sub/inner.tar.gz", b'0', &inner_tgz);
        finish_raw_tar(&mut raw_nested_tgz);
        let gz_nested_tgz = compress_gzip(&raw_nested_tgz, 6).unwrap();

        let out_nested_tgz = tmp.path().join("out_nested_tgz");
        let sum_nested = reg
            .extract_recursive(
                ArchiveSource::from_bytes("outer2.tar.gz", gz_nested_tgz),
                &ExtractOptions::new(&out_nested_tgz),
                4,
                None,
            )
            .unwrap();
        assert_eq!(sum_nested.files_extracted, 1);
        assert_eq!(
            fs::read(out_nested_tgz.join("outer2/dir/sub/inner.tar/inner/leaf.txt")).unwrap(),
            b"nested-tgz"
        );
        assert!(!out_nested_tgz.join("outer2/dir/sub/inner.tar/dir").exists());
        assert!(!out_nested_tgz.join("outer2/dir/sub/dir").exists());
    }

    #[test]
    fn fallback_tar_gz_enforces_conflict_policy_on_existing_duplicates_and_dangling_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let reg = ZiprRegistry;
        let g_rec = pax_record("comment", "hi");

        let make_fb = |entries: &[(&str, &[u8])]| -> Vec<u8> {
            let mut raw = Vec::new();
            append_raw_tar_entry(&mut raw, "pax_global_header", b'g', g_rec.as_bytes());
            for (name, data) in entries {
                append_raw_tar_entry(&mut raw, name, b'0', data);
            }
            finish_raw_tar(&mut raw);
            compress_gzip(&raw, 6).unwrap()
        };

        // 1) Duplicate in-archive entries under Skip and Rename.
        let dup_gz = make_fb(&[("dup.txt", b"first"), ("dup.txt", b"second")]);

        let out_dup_skip = tmp.path().join("dup_skip");
        fs::create_dir_all(&out_dup_skip).unwrap();
        let mut opts_dup_skip = ExtractOptions::new(&out_dup_skip);
        opts_dup_skip.conflict = ConflictPolicy::Skip;
        let dup_skip_src = ArchiveSource::from_bytes("dup.tar.gz", dup_gz.clone());
        let dup_skip_guard =
            RecursiveGuard::with_source_size(BombLimits::default(), dup_skip_src.len() as u64);
        let sum_dup_skip = reg
            .try_stream_tar_gz_fallback(
                &dup_skip_src,
                &opts_dup_skip,
                0,
                4,
                &dup_skip_guard,
                None,
                None,
                std::time::Instant::now(),
            )
            .unwrap()
            .expect("expected fallback path");
        assert_eq!(sum_dup_skip.files_extracted, 1);
        assert_eq!(sum_dup_skip.skipped, 1);
        let kept = fs::read(out_dup_skip.join("dup/dup.txt")).unwrap();
        assert!(kept == b"first" || kept == b"second");
        assert_eq!(sum_dup_skip.bytes_written, kept.len() as u64);
        assert!(!out_dup_skip.join("dup/dup (1).txt").exists());

        let out_dup_ren = tmp.path().join("dup_ren");
        fs::create_dir_all(&out_dup_ren).unwrap();
        let mut opts_dup_ren = ExtractOptions::new(&out_dup_ren);
        opts_dup_ren.conflict = ConflictPolicy::Rename;
        let dup_ren_src = ArchiveSource::from_bytes("dup.tar.gz", dup_gz);
        let dup_ren_guard =
            RecursiveGuard::with_source_size(BombLimits::default(), dup_ren_src.len() as u64);
        let sum_dup_ren = reg
            .try_stream_tar_gz_fallback(
                &dup_ren_src,
                &opts_dup_ren,
                0,
                4,
                &dup_ren_guard,
                None,
                None,
                std::time::Instant::now(),
            )
            .unwrap()
            .expect("expected fallback path");
        assert_eq!(sum_dup_ren.files_extracted, 2);
        assert_eq!(sum_dup_ren.skipped, 0);
        assert_eq!(sum_dup_ren.bytes_written, 11);
        let mut contents = vec![
            fs::read(out_dup_ren.join("dup/dup.txt")).unwrap(),
            fs::read(out_dup_ren.join("dup/dup (1).txt")).unwrap(),
        ];
        contents.sort();
        assert_eq!(contents, vec![b"first".to_vec(), b"second".to_vec()]);

        // 2) Pre-existing regular file counts skipped/written accurately.
        let single_gz = make_fb(&[("file.txt", b"new-data")]);
        for (policy, label, exp_files, exp_bytes, exp_skipped, exp_orig) in [
            (ConflictPolicy::Skip, "skip", 0u64, 0u64, 1u64, b"old".as_slice()),
            (ConflictPolicy::Rename, "ren", 1u64, 8u64, 0u64, b"old".as_slice()),
            (
                ConflictPolicy::Overwrite,
                "ovr",
                1u64,
                8u64,
                0u64,
                b"new-data".as_slice(),
            ),
        ] {
            let out = tmp.path().join(format!("reg_{label}"));
            fs::create_dir_all(out.join("reg")).unwrap();
            fs::write(out.join("reg/file.txt"), b"old").unwrap();
            let mut opts = ExtractOptions::new(&out);
            opts.conflict = policy;
            let src = ArchiveSource::from_bytes("reg.tar.gz", single_gz.clone());
            let guard = RecursiveGuard::with_source_size(BombLimits::default(), src.len() as u64);
            let sum = reg
                .try_stream_tar_gz_fallback(
                    &src,
                    &opts,
                    0,
                    4,
                    &guard,
                    None,
                    None,
                    std::time::Instant::now(),
                )
                .unwrap()
                .expect("expected fallback path");
            assert_eq!(sum.files_extracted, exp_files, "reg {label} files");
            assert_eq!(sum.bytes_written, exp_bytes, "reg {label} bytes");
            assert_eq!(sum.skipped, exp_skipped, "reg {label} skipped");
            assert_eq!(fs::read(out.join("reg/file.txt")).unwrap(), exp_orig);
            if policy == ConflictPolicy::Rename {
                assert_eq!(fs::read(out.join("reg/file (1).txt")).unwrap(), b"new-data");
            }
        }

        // 3) Dangling symlink under Skip, Rename, and Overwrite (Unix).
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let sym_gz = make_fb(&[("target.txt", b"payload")]);
            let missing_target = tmp.path().join("does_not_exist");

            let out_skip = tmp.path().join("sym_skip");
            fs::create_dir_all(out_skip.join("sym")).unwrap();
            symlink(&missing_target, out_skip.join("sym/target.txt")).unwrap();
            let mut opts_skip = ExtractOptions::new(&out_skip);
            opts_skip.conflict = ConflictPolicy::Skip;
            let src_skip = ArchiveSource::from_bytes("sym.tar.gz", sym_gz.clone());
            let guard_skip =
                RecursiveGuard::with_source_size(BombLimits::default(), src_skip.len() as u64);
            let sum_skip = reg
                .try_stream_tar_gz_fallback(
                    &src_skip,
                    &opts_skip,
                    0,
                    4,
                    &guard_skip,
                    None,
                    None,
                    std::time::Instant::now(),
                )
                .unwrap()
                .expect("expected fallback path");
            assert_eq!(sum_skip.files_extracted, 0);
            assert_eq!(sum_skip.bytes_written, 0);
            assert_eq!(sum_skip.skipped, 1);
            assert!(
                fs::symlink_metadata(out_skip.join("sym/target.txt"))
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
            assert!(!missing_target.exists());

            let out_ren = tmp.path().join("sym_ren");
            fs::create_dir_all(out_ren.join("sym")).unwrap();
            symlink(&missing_target, out_ren.join("sym/target.txt")).unwrap();
            let mut opts_ren = ExtractOptions::new(&out_ren);
            opts_ren.conflict = ConflictPolicy::Rename;
            let src_ren = ArchiveSource::from_bytes("sym.tar.gz", sym_gz.clone());
            let guard_ren =
                RecursiveGuard::with_source_size(BombLimits::default(), src_ren.len() as u64);
            let sum_ren = reg
                .try_stream_tar_gz_fallback(
                    &src_ren,
                    &opts_ren,
                    0,
                    4,
                    &guard_ren,
                    None,
                    None,
                    std::time::Instant::now(),
                )
                .unwrap()
                .expect("expected fallback path");
            assert_eq!(sum_ren.files_extracted, 1);
            assert_eq!(sum_ren.bytes_written, 7);
            assert_eq!(sum_ren.skipped, 0);
            assert_eq!(fs::read(out_ren.join("sym/target (1).txt")).unwrap(), b"payload");
            assert!(!missing_target.exists());

            let out_ovr = tmp.path().join("sym_ovr");
            fs::create_dir_all(out_ovr.join("sym")).unwrap();
            symlink(&missing_target, out_ovr.join("sym/target.txt")).unwrap();
            let mut opts_ovr = ExtractOptions::new(&out_ovr);
            opts_ovr.conflict = ConflictPolicy::Overwrite;
            let src_ovr = ArchiveSource::from_bytes("sym.tar.gz", sym_gz);
            let guard_ovr =
                RecursiveGuard::with_source_size(BombLimits::default(), src_ovr.len() as u64);
            let err_ovr = reg
                .try_stream_tar_gz_fallback(
                    &src_ovr,
                    &opts_ovr,
                    0,
                    4,
                    &guard_ovr,
                    None,
                    None,
                    std::time::Instant::now(),
                )
                .unwrap_err();
            assert!(matches!(err_ovr, ZiprError::PathTraversal(_)), "{err_ovr}");
            assert!(!missing_target.exists());
        }
    }

    #[test]
    fn batched_tar_gz_rejects_truncated_skipped_entries() {
        let tmp = tempfile::tempdir().unwrap();
        let reg = ZiprRegistry;

        // 1) Truncated GNU sparse ('S') entry body.
        let mut raw_sparse = Vec::new();
        append_raw_tar_entry(&mut raw_sparse, "sparse.bin", b'S', &vec![0u8; 1024]);
        raw_sparse.truncate(512 + 200);
        let sparse_gz = compress_gzip(&raw_sparse, 6).unwrap();

        let out_sparse = tmp.path().join("trunc_sparse");
        fs::create_dir_all(&out_sparse).unwrap();
        let sparse_src = ArchiveSource::from_bytes("trunc_sparse.tar.gz", sparse_gz);
        let sparse_guard =
            RecursiveGuard::with_source_size(BombLimits::default(), sparse_src.len() as u64);
        let err_sparse = reg
            .try_stream_tar_gz_batched(
                &sparse_src,
                &ExtractOptions::new(&out_sparse),
                0,
                4,
                &sparse_guard,
                None,
                None,
                std::time::Instant::now(),
            )
            .unwrap_err();
        assert!(
            matches!(err_sparse, ZiprError::CorruptHeader(_)),
            "{err_sparse}"
        );

        // 2) Truncated stripped entry body (strip_components removes full path).
        let mut raw_stripped = Vec::new();
        append_raw_tar_entry(&mut raw_stripped, "top/file.txt", b'0', &vec![b'x'; 600]);
        raw_stripped.truncate(512 + 100);
        let stripped_gz = compress_gzip(&raw_stripped, 6).unwrap();

        let out_stripped = tmp.path().join("trunc_stripped");
        fs::create_dir_all(&out_stripped).unwrap();
        let mut stripped_opts = ExtractOptions::new(&out_stripped);
        stripped_opts.strip_components = 2;
        let stripped_src = ArchiveSource::from_bytes("trunc_stripped.tar.gz", stripped_gz);
        let stripped_guard =
            RecursiveGuard::with_source_size(BombLimits::default(), stripped_src.len() as u64);
        let err_stripped = reg
            .try_stream_tar_gz_batched(
                &stripped_src,
                &stripped_opts,
                0,
                4,
                &stripped_guard,
                None,
                None,
                std::time::Instant::now(),
            )
            .unwrap_err();
        assert!(
            matches!(err_stripped, ZiprError::CorruptHeader(_)),
            "{err_stripped}"
        );
    }

    #[test]
    fn fast_unwrap_nested_zip_rejects_store_size_mismatch() {
        let tmp = tempfile::tempdir().unwrap();
        let mut buf = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut buf);
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored);
            zw.start_file("a.txt", opts).unwrap();
            zw.write_all(b"hello").unwrap();
            zw.finish().unwrap();
        }
        let mut zip_bytes = buf.into_inner();
        let cd_off = zip_bytes
            .windows(4)
            .position(|w| w == b"PK\x01\x02")
            .expect("central directory header");
        // Tamper CD uncompressed_size (5 -> 12) while leaving comp_size (5) and CRC intact.
        zip_bytes[cd_off + 24..cd_off + 28].copy_from_slice(&12u32.to_le_bytes());

        for (label, verify_checksums) in [("no_verify", false), ("verify", true)] {
            let layer_dest = tmp.path().join(label);
            fs::create_dir_all(&layer_dest).unwrap();
            let nested_dest = layer_dest.join("inner");
            let mut opts = ExtractOptions::new(&layer_dest);
            opts.verify_checksums = verify_checksums;
            let guard = RecursiveGuard::with_source_size(
                opts.bomb_limits,
                zip_bytes.len() as u64,
            );
            let mut dec = Decompress::new(false);
            let mut scratch = Vec::new();
            let mut recs = Vec::new();
            let mut path_buf = PathBuf::new();

            let err = try_fast_unwrap_nested_zip(
                &zip_bytes,
                &layer_dest,
                &nested_dest,
                &opts,
                &guard,
                1,
                &mut dec,
                &mut scratch,
                &mut recs,
                &mut path_buf,
            )
            .unwrap_err();
            assert!(
                matches!(
                    err,
                    ZiprError::CorruptHeader(ref msg) if msg.contains("Store size mismatch")
                ),
                "{label}: {err}"
            );
            assert!(!nested_dest.join("a.txt").exists());
        }
    }
}
