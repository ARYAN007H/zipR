use std::path::PathBuf;
use std::time::Instant;

use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};
use rayon::prelude::*;
use zipr_codecs::{DigestSet, HashAlgorithm, hash_reader_single, hex_lower, run_live_benchmark};
use zipr_core::{
    ArchiveSource, CodecId, ConflictPolicy, ExtractOptions, FormatId, FormatSupport,
    IntegrationConfig, IntegrationOptions, IntegrationReport, IntegrationStatus, PreviewKind,
    ZIPR_VERSION, classify_preview, human_size,
};
use zipr_format::ZiprPackOptions;
use zipr_formats::{
    MutateOptions, PackFormat, PackOptions, SevenZPackOptions, ZipPackOptions, ZiprRegistry,
    delete_archive_entries, detect_format, matches_glob, pack_directory_with_options,
    parse_volume_size, rename_archive_entries, split_file_into_volumes, update_archive_entries,
};

#[derive(Parser)]
#[command(
    name = "zipr",
    version,
    about = "zipR — Ultra-fast parallel Rust archive manager (full 7-Zip parity + clean-room RAR4/RAR5 + .zipr)",
    after_help = "Quick aliases (7-Zip style):
  zipr x archive.zip              Extract into current directory (alias: e)
  zipr x archive.rar -o ./out     Extract into ./out
  zipr a ./folder backup.zip      Pack auto-detecting format from extension (aliases: add, c)
  zipr u backup.zip ./new_files   Add/replace entries atomically (alias: update)
  zipr d backup.zip '*.log'       Delete entries by path or glob (alias: rm)
  zipr rn backup.zip old new      Rename an entry or directory prefix
  zipr l archive.7z               List entries (alias: ls)
  zipr t archive.zipr             Verify integrity checksums (aliases: test, v)
  zipr p archive.zipr path/file   Preview an entry (alias: cat)
  zipr h file_or_dir              Compute CRC32/CRC64/SHA-1/SHA-256/BLAKE3/BLAKE2sp
  zipr b                          Run codec benchmark
  zipr f                          List all supported formats
  zipr setup                      Register OS integration, context menu, and PATH
  zipr setup --status             Inspect current OS integration status
  zipr setup --uninstall          Remove zipR OS integration"
)]
struct Cli {
    #[arg(long, global = true, help = "Limit worker threads (useful for low-RAM or low-end devices)")]
    threads: Option<usize>,
    #[command(subcommand)]
    command: Commands,
}

const MAX_PASSWORD_STDIN_BYTES: usize = 4096;
const MAX_BENCH_MB: usize = 1024;
const MIB_BYTES: usize = 1024 * 1024;

fn resolve_password_from_reader<R: std::io::BufRead>(reader: R) -> Result<String> {
    use std::io::{BufRead, Read};

    let mut buf = Vec::new();
    // Allow up to 2 extra bytes for trailing CRLF on an exact MAX_PASSWORD_STDIN_BYTES password
    // while keeping stdin reads strictly bounded and avoiding mid-UTF-8 truncation on oversize input.
    let read = reader
        .take((MAX_PASSWORD_STDIN_BYTES as u64).saturating_add(2))
        .read_until(b'\n', &mut buf)?;
    if read == 0 {
        anyhow::bail!("--password-stdin reached EOF without reading a password");
    }
    if buf.last() == Some(&b'\n') {
        buf.pop();
        if buf.last() == Some(&b'\r') {
            buf.pop();
        }
    }
    if buf.len() > MAX_PASSWORD_STDIN_BYTES {
        anyhow::bail!(
            "--password-stdin exceeds the {MAX_PASSWORD_STDIN_BYTES}-byte safety limit"
        );
    }
    if buf.is_empty() {
        anyhow::bail!("--password-stdin received an empty password");
    }
    String::from_utf8(buf).map_err(|e| anyhow::anyhow!("--password-stdin is not valid UTF-8: {e}"))
}

fn resolve_password(password: Option<String>, password_stdin: bool) -> Result<Option<String>> {
    if !password_stdin {
        return Ok(password);
    }
    let stdin = std::io::stdin();
    let pw = resolve_password_from_reader(stdin.lock())?;
    Ok(Some(pw))
}

fn resolve_bench_bytes(mb: usize) -> Result<usize> {
    if mb > MAX_BENCH_MB {
        anyhow::bail!(
            "--mb {mb} exceeds the maximum supported benchmark size of {MAX_BENCH_MB} MiB"
        );
    }
    mb.max(1)
        .checked_mul(MIB_BYTES)
        .ok_or_else(|| anyhow::anyhow!("--mb {mb} overflows byte count calculation"))
}

fn validate_extract_mode(
    recursive: bool,
    stdout: bool,
    strip_components: usize,
    entries: &[String],
    exclude: &[String],
) -> Result<()> {
    if recursive && (!entries.is_empty() || !exclude.is_empty()) {
        anyhow::bail!("--recursive cannot be combined with entry filters or --exclude");
    }
    if stdout && recursive {
        anyhow::bail!("--stdout cannot be combined with --recursive");
    }
    if stdout && strip_components > 0 {
        anyhow::bail!("--stdout cannot be combined with --strip-components");
    }
    Ok(())
}

fn resolve_conflict_choice(
    overwrite: bool,
    skip_existing: bool,
    conflict: Option<ConflictChoice>,
    is_interactive: bool,
    stdout: bool,
) -> Result<ConflictChoice> {
    let chosen = if overwrite {
        ConflictChoice::Overwrite
    } else if skip_existing {
        ConflictChoice::Skip
    } else if let Some(c) = conflict {
        c
    } else if is_interactive {
        ConflictChoice::Ask
    } else {
        ConflictChoice::Skip
    };
    if !stdout && chosen == ConflictChoice::Ask && !is_interactive {
        anyhow::bail!(
            "--conflict ask requires an interactive terminal (stdin and stderr must be TTYs); use --conflict skip, overwrite, or rename"
        );
    }
    Ok(chosen)
}

fn check_extract_target_conflict(dest: &std::path::Path, eff_path: &str) -> Result<bool> {
    let target = zipr_core::sanitize_extract_path(dest, eff_path)?;
    let rel = target
        .strip_prefix(dest)
        .map_err(|_| zipr_core::ZiprError::PathTraversal(target.clone()))?;
    let mut cur = dest.to_path_buf();
    let mut components = rel.components().peekable();
    while let Some(comp) = components.next() {
        cur.push(comp);
        if components.peek().is_some() {
            match zipr_core::verify_existing_dir_not_symlink(&cur) {
                Ok(()) => {}
                Err(zipr_core::ZiprError::Io(e))
                    if e.kind() == std::io::ErrorKind::NotFound =>
                {
                    return Ok(false);
                }
                Err(e) => return Err(e.into()),
            }
        }
    }
    // Stat the normalized `cur` path (without any trailing slash) so dangling symlinks
    // are reported as conflicts and symlinks themselves are never followed.
    match std::fs::symlink_metadata(&cur) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

fn map_preview_result<T>(
    result: zipr_core::Result<T>,
    on_ok: impl FnOnce(T) -> Result<PreviewKind>,
) -> Result<PreviewKind> {
    match result {
        Ok(val) => on_ok(val),
        Err(zipr_core::ZiprError::PasswordRequired | zipr_core::ZiprError::InvalidPassword) => {
            Ok(PreviewKind::Encrypted)
        }
        Err(e) => Err(e.into()),
    }
}

fn load_preview_kind(
    registry: &ZiprRegistry,
    archive: &std::path::Path,
    entry: &str,
    password: Option<&str>,
    max_bytes: usize,
) -> Result<PreviewKind> {
    let src = ArchiveSource::open_file(archive)?;
    let b = src.as_bytes();
    let is_zipr = b.len() >= zipr_format::HEADER_SIZE + zipr_format::FOOTER_SIZE
        && ((&b[0..6] == zipr_format::ZIPR_HEADER_MAGIC
            && &b[b.len() - 64..b.len() - 58] == zipr_format::ZIPR_FOOTER_MAGIC)
            || (&b[0..6] == zipr_format::ZIPR_HEADER_MAGIC_V2
                && &b[b.len() - 64..b.len() - 58] == zipr_format::ZIPR_FOOTER_MAGIC_V2));
    if is_zipr {
        let res = zipr_format::ZiprContainer::read_single_entry_fast(
            &src,
            entry,
            password,
            Some(max_bytes),
        );
        map_preview_result(res, |opt| {
            let (found, data) = opt.ok_or_else(|| {
                anyhow::anyhow!("Entry '{}' not found", sanitize_terminal_text(entry, false))
            })?;
            Ok(classify_preview(&found.name, found.size, &data, max_bytes))
        })
    } else {
        let open_res = registry.open_source(src, password);
        map_preview_result(open_res, |container| {
            let found = container
                .entries()
                .iter()
                .find(|e| e.path == entry || e.name == entry)
                .ok_or_else(|| {
                    anyhow::anyhow!("Entry '{}' not found", sanitize_terminal_text(entry, false))
                })?;
            let read_res = container.read_entry_bytes(found.id, password, Some(max_bytes));
            map_preview_result(read_res, |data| {
                Ok(classify_preview(&found.name, found.size, &data, max_bytes))
            })
        })
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum OutFormat {
    Zipr,
    Zip,
    #[value(name = "7z")]
    SevenZ,
    Tar,
    #[value(name = "tar.zst")]
    TarZst,
    #[value(name = "tar.gz")]
    TarGz,
    #[value(name = "tar.xz")]
    TarXz,
    #[value(name = "tar.bz2")]
    TarBz2,
    Gz,
    Xz,
    Bz2,
    Zst,
    Br,
    Lz4,
}

#[derive(Clone, Copy, ValueEnum, PartialEq, Eq)]
enum HashAlgo {
    All,
    Crc32,
    Crc64,
    Sha1,
    Sha256,
    Blake3,
    Blake2sp,
}

#[derive(Clone, Copy, ValueEnum, PartialEq, Eq)]
enum ConflictChoice {
    Ask,
    Skip,
    Overwrite,
    Rename,
}

#[derive(Clone, Copy, ValueEnum)]
enum ZiprCodecChoice {
    Zstd,
    Lz4,
    Store,
}

impl OutFormat {
    fn label(self) -> &'static str {
        match self {
            OutFormat::Zipr => "zipr",
            OutFormat::Zip => "zip",
            OutFormat::SevenZ => "7z",
            OutFormat::Tar => "tar",
            OutFormat::TarZst => "tar.zst",
            OutFormat::TarGz => "tar.gz",
            OutFormat::TarXz => "tar.xz",
            OutFormat::TarBz2 => "tar.bz2",
            OutFormat::Gz => "gz",
            OutFormat::Xz => "xz",
            OutFormat::Bz2 => "bz2",
            OutFormat::Zst => "zst",
            OutFormat::Br => "br",
            OutFormat::Lz4 => "lz4",
        }
    }
}

fn infer_out_format(dest: &std::path::Path) -> Result<OutFormat> {
    let lower = dest
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if lower.ends_with(".tar.zst") || lower.ends_with(".tzst") {
        Ok(OutFormat::TarZst)
    } else if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
        Ok(OutFormat::TarGz)
    } else if lower.ends_with(".tar.xz") || lower.ends_with(".txz") {
        Ok(OutFormat::TarXz)
    } else if lower.ends_with(".tar.bz2") || lower.ends_with(".tbz2") {
        Ok(OutFormat::TarBz2)
    } else if lower.ends_with(".tar.lz4") || lower.ends_with(".tar.br") {
        anyhow::bail!(
            "cannot infer output format from '{}'; compound format is not supported (pass --format explicitly to override)",
            dest.display()
        )
    } else if lower.ends_with(".zipr") {
        Ok(OutFormat::Zipr)
    } else if lower.ends_with(".zip") {
        Ok(OutFormat::Zip)
    } else if lower.ends_with(".7z") {
        Ok(OutFormat::SevenZ)
    } else if lower.ends_with(".tar") {
        Ok(OutFormat::Tar)
    } else if lower.ends_with(".gz") {
        Ok(OutFormat::Gz)
    } else if lower.ends_with(".xz") {
        Ok(OutFormat::Xz)
    } else if lower.ends_with(".bz2") {
        Ok(OutFormat::Bz2)
    } else if lower.ends_with(".zst") {
        Ok(OutFormat::Zst)
    } else if lower.ends_with(".br") {
        Ok(OutFormat::Br)
    } else if lower.ends_with(".lz4") {
        Ok(OutFormat::Lz4)
    } else {
        anyhow::bail!(
            "cannot infer output format from '{}' (supported: .zipr, .zip, .7z, .tar, .tar.zst/.tzst, .tar.gz/.tgz, .tar.xz/.txz, .tar.bz2/.tbz2, .gz, .xz, .bz2, .zst, .br, .lz4); pass --format explicitly",
            dest.display()
        )
    }
}

fn build_pack_format(
    format: OutFormat,
    codec: ZiprCodecChoice,
    password: Option<String>,
    level: Option<u32>,
    no_dedup: bool,
    no_dict: bool,
    encrypt_header: bool,
) -> Result<PackFormat> {
    if password.is_some()
        && !matches!(format, OutFormat::Zipr | OutFormat::Zip | OutFormat::SevenZ)
    {
        anyhow::bail!(
            "password encryption is not yet supported when packing `{}` archives (supported for `zipr`, `zip`, and `7z`); refusing to write an unencrypted archive",
            format.label()
        );
    }
    if matches!(format, OutFormat::Zip | OutFormat::SevenZ)
        && password.as_deref().is_some_and(str::is_empty)
    {
        anyhow::bail!(
            "password cannot be empty when encrypting a `{}` archive",
            format.label()
        );
    }
    if !matches!(format, OutFormat::Zipr) && !matches!(codec, ZiprCodecChoice::Zstd) {
        eprintln!(
            "warning: --codec is only configurable for --format zipr; ignoring for `{}`",
            format.label()
        );
    }
    if matches!(format, OutFormat::Tar | OutFormat::Lz4)
        && let Some(lv) = level
    {
        eprintln!(
            "warning: --level {lv} is not configurable for --format {}; using default",
            format.label()
        );
    }
    let chosen_codec = match codec {
        ZiprCodecChoice::Zstd => CodecId::Zstd,
        ZiprCodecChoice::Lz4 => CodecId::Lz4,
        ZiprCodecChoice::Store => CodecId::Store,
    };
    Ok(match format {
        OutFormat::Zipr => PackFormat::Zipr(ZiprPackOptions {
            codec: chosen_codec,
            level: level.unwrap_or(3),
            deduplicate: !no_dedup,
            use_zstd_dict: !no_dict,
            password,
            ..Default::default()
        }),
        OutFormat::Zip => match password {
            Some(pw) => PackFormat::ZipWithOptions(ZipPackOptions {
                level: level.unwrap_or(6),
                password: Some(pw),
            }),
            None => PackFormat::Zip(level.unwrap_or(6)),
        },
        OutFormat::SevenZ => PackFormat::SevenZWithOptions(SevenZPackOptions {
            level: level.unwrap_or(5),
            password,
            encrypt_header,
        }),
        OutFormat::Tar => PackFormat::Tar,
        OutFormat::TarZst => PackFormat::TarZstd(level.unwrap_or(3)),
        OutFormat::TarGz => PackFormat::TarGz(level.unwrap_or(6)),
        OutFormat::TarXz => PackFormat::TarXz(level.unwrap_or(6)),
        OutFormat::TarBz2 => PackFormat::TarBz2(level.unwrap_or(6)),
        OutFormat::Gz => PackFormat::Gzip(level.unwrap_or(6)),
        OutFormat::Xz => PackFormat::Xz(level.unwrap_or(6)),
        OutFormat::Bz2 => PackFormat::Bz2(level.unwrap_or(6)),
        OutFormat::Zst => PackFormat::Zstd(level.unwrap_or(3)),
        OutFormat::Br => PackFormat::Brotli(level.unwrap_or(5)),
        OutFormat::Lz4 => PackFormat::Lz4,
    })
}

#[derive(Subcommand)]
enum Commands {
    /// List entries inside any supported archive or disk image
    #[command(visible_aliases = ["l", "ls"])]
    List {
        archive: PathBuf,
        #[arg(short, long, conflicts_with = "password_stdin")]
        password: Option<String>,
        #[arg(long, help = "Read password from stdin instead of command-line args")]
        password_stdin: bool,
        #[arg(long)]
        json: bool,
        #[arg(long, help = "Identify format and capability tier without opening entries")]
        identify: bool,
    },
    /// Extract entries in parallel using Rayon & SIMD codecs
    #[command(visible_aliases = ["x", "e"])]
    Extract {
        archive: PathBuf,
        #[arg(short = 'o', long = "out", default_value = ".")]
        dest: PathBuf,
        #[arg(short, long, conflicts_with = "password_stdin")]
        password: Option<String>,
        #[arg(long, help = "Read password from stdin instead of command-line args")]
        password_stdin: bool,
        #[arg(short, long, help = "Recursively unpack nested archives in-memory")]
        recursive: bool,
        #[arg(long, default_value_t = 8)]
        max_depth: usize,
        #[arg(long, help = "Skip CRC32/BLAKE3 verification for maximum raw throughput")]
        no_verify: bool,
        #[arg(long, help = "Maximum total uncompressed bytes to extract")]
        max_bytes: Option<u64>,
        #[arg(long, help = "Maximum total files to extract")]
        max_files: Option<u64>,
        #[arg(
            long,
            default_value_t = 250.0,
            help = "Maximum allowed expansion ratio (uncompressed/compressed); <= 0 disables"
        )]
        max_ratio: f64,
        #[arg(
            long,
            value_enum,
            conflicts_with_all = ["overwrite", "skip_existing"],
            help = "How to handle existing files: ask, skip, overwrite, or rename (default: ask on TTY, skip otherwise)"
        )]
        conflict: Option<ConflictChoice>,
        #[arg(short = 'y', long, conflicts_with = "skip_existing", help = "Overwrite existing files without prompting")]
        overwrite: bool,
        #[arg(short = 'n', long = "skip-existing", help = "Skip existing files without overwriting")]
        skip_existing: bool,
        #[arg(long, help = "Do not auto-unwrap compound compressed tar archives (.tar.gz, .tar.xz, etc.)")]
        no_unwrap_tar: bool,
        #[arg(long, default_value_t = 0, help = "Strip N leading path components from extracted entry paths")]
        strip_components: usize,
        #[arg(short = 'x', long = "exclude", value_name = "GLOB", help = "Exclude entries matching glob pattern (repeatable)")]
        exclude: Vec<String>,
        #[arg(long, help = "Stream matched file contents directly to stdout (no files written to disk)")]
        stdout: bool,
        #[arg(value_name = "ENTRY", help = "Optional entry paths, directory prefixes, or @listfile to extract")]
        entries: Vec<String>,
    },
    /// Pack a file or directory into .zipr, .zip, .7z, .tar, .tar.*, or single-stream (.gz/.xz/.bz2/.zst/.br/.lz4)
    #[command(visible_aliases = ["a", "add", "c"])]
    Pack {
        source: PathBuf,
        dest: PathBuf,
        #[arg(short, long, value_enum, help = "Output format (auto-detected from destination extension)")]
        format: Option<OutFormat>,
        #[arg(long, value_enum, default_value = "zstd")]
        codec: ZiprCodecChoice,
        #[arg(short, long, conflicts_with = "password_stdin")]
        password: Option<String>,
        #[arg(long, help = "Read password from stdin instead of command-line args")]
        password_stdin: bool,
        #[arg(long, help = "Disable metadata header encryption for password-protected .7z archives")]
        no_encrypt_header: bool,
        #[arg(short, long, help = "Compression level (format-specific default if omitted)")]
        level: Option<u32>,
        #[arg(short = 'x', long = "exclude", value_name = "GLOB", help = "Exclude files/directories matching glob pattern (repeatable)")]
        exclude: Vec<String>,
        #[arg(short = 'v', long = "volume-size", value_name = "SIZE", help = "Split output into volumes (e.g. 100m, 1g, 512k)")]
        volume_size: Option<String>,
        #[arg(long)]
        no_dedup: bool,
        #[arg(long, help = "Disable Zstd dictionary training for small .zipr files")]
        no_dict: bool,
        #[arg(long, help = "Warn and continue when directories or metadata cannot be read")]
        ignore_errors: bool,
    },
    /// Instant preview of an entry (syntax language / hex / executable summary)
    #[command(visible_aliases = ["p", "cat"])]
    Preview {
        archive: PathBuf,
        entry: String,
        #[arg(short, long, conflicts_with = "password_stdin")]
        password: Option<String>,
        #[arg(long, help = "Read password from stdin instead of command-line args")]
        password_stdin: bool,
        #[arg(long, default_value_t = 65536)]
        max_bytes: usize,
        #[arg(long, help = "Write raw entry bytes to stdout without preview formatting")]
        stdout: bool,
    },
    /// Verify archive integrity checksums across all entries in parallel
    #[command(visible_aliases = ["t", "test", "v"])]
    Verify {
        archive: PathBuf,
        #[arg(short, long, conflicts_with = "password_stdin")]
        password: Option<String>,
        #[arg(long, help = "Read password from stdin instead of command-line args")]
        password_stdin: bool,
        #[arg(
            long,
            default_value_t = 250.0,
            help = "Maximum allowed expansion ratio (uncompressed/compressed); <= 0 disables"
        )]
        max_ratio: f64,
    },
    /// Run live multi-codec compression/decompression throughput benchmark
    #[command(visible_alias = "b")]
    Bench {
        #[arg(long, default_value_t = 8)]
        mb: usize,
    },
    /// Display all supported archive, installer, and filesystem formats
    #[command(visible_alias = "f")]
    Formats {
        #[arg(long)]
        json: bool,
    },
    /// Compute checksums/hashes (CRC32, CRC64, SHA-1, SHA-256, BLAKE3, BLAKE2sp) for files, directories, or stdin ('-')
    #[command(visible_alias = "h")]
    Hash {
        #[arg(required = true, help = "Files, directories, or '-' for stdin")]
        paths: Vec<PathBuf>,
        #[arg(long, value_enum, default_value = "sha256", help = "Hash algorithm to display")]
        algo: HashAlgo,
        #[arg(long, help = "Emit structured JSON output")]
        json: bool,
    },
    /// Atomically remove entries matching paths or glob patterns from an archive
    #[command(visible_aliases = ["d", "rm"])]
    Delete {
        archive: PathBuf,
        #[arg(required = true, value_name = "PATTERN", help = "Entry paths, dir prefixes, globs, or @listfile to remove")]
        patterns: Vec<String>,
        #[arg(short, long, conflicts_with = "password_stdin")]
        password: Option<String>,
        #[arg(long, help = "Read password from stdin instead of command-line args")]
        password_stdin: bool,
        #[arg(short, long, help = "Compression level when rewriting the archive")]
        level: Option<u32>,
        #[arg(long, help = "Disable metadata header encryption when rewriting encrypted .7z archives")]
        no_encrypt_header: bool,
    },
    /// Atomically rename an entry or directory prefix inside an archive
    #[command(visible_aliases = ["rn", "mv"])]
    Rename {
        archive: PathBuf,
        #[arg(value_name = "OLD", help = "Existing entry path or directory prefix")]
        old_path: String,
        #[arg(value_name = "NEW", help = "New sanitized entry path or directory prefix")]
        new_path: String,
        #[arg(short, long, conflicts_with = "password_stdin")]
        password: Option<String>,
        #[arg(long, help = "Read password from stdin instead of command-line args")]
        password_stdin: bool,
        #[arg(short, long, help = "Compression level when rewriting the archive")]
        level: Option<u32>,
        #[arg(long, help = "Disable metadata header encryption when rewriting encrypted .7z archives")]
        no_encrypt_header: bool,
    },
    /// Atomically add or replace files/directories inside an archive (creating it if absent)
    #[command(visible_alias = "u")]
    Update {
        archive: PathBuf,
        #[arg(required = true, value_name = "SOURCE", help = "Files or directories to add or replace")]
        sources: Vec<PathBuf>,
        #[arg(short, long, conflicts_with = "password_stdin")]
        password: Option<String>,
        #[arg(long, help = "Read password from stdin instead of command-line args")]
        password_stdin: bool,
        #[arg(short, long, help = "Compression level when rewriting the archive")]
        level: Option<u32>,
        #[arg(short = 'x', long = "exclude", value_name = "GLOB", help = "Exclude source entries matching glob pattern (repeatable)")]
        exclude: Vec<String>,
        #[arg(long, help = "Disable metadata header encryption when rewriting encrypted .7z archives")]
        no_encrypt_header: bool,
    },
    /// Configure zero-admin OS integration, context menus, file associations, and PATH
    #[command(visible_aliases = ["integrate", "install-integration"])]
    Setup {
        #[arg(
            long,
            conflicts_with_all = ["status", "uninstall"],
            help = "Skip right-click context menu integration"
        )]
        no_context_menu: bool,
        #[arg(
            long,
            conflicts_with_all = ["status", "uninstall"],
            help = "Skip file association / Open With registration"
        )]
        no_assoc: bool,
        #[arg(
            long,
            conflicts_with_all = ["status", "uninstall"],
            help = "Skip adding install directory to user PATH"
        )]
        no_path: bool,
        #[arg(
            long,
            conflicts_with_all = ["status", "uninstall"],
            help = "Skip desktop entry, MIME XML, and icon registration (Linux)"
        )]
        no_desktop: bool,
        #[arg(
            long,
            conflicts_with = "uninstall",
            help = "Print current OS integration status without modifying the system"
        )]
        status: bool,
        #[arg(
            long,
            conflicts_with = "status",
            help = "Remove all zipR OS integration"
        )]
        uninstall: bool,
        #[arg(
            long,
            help = "Emit structured JSON output (status for --status, report for install/uninstall)"
        )]
        json: bool,
        #[arg(
            short = 'y',
            long,
            help = "Accepted for non-interactive installer scripts (default is already non-interactive)"
        )]
        yes: bool,
    },
}

const MAX_LISTFILE_BYTES: u64 = 16 * 1024 * 1024;

fn open_listfile(list_path: &str) -> Result<std::fs::File> {
    #[cfg(all(
        unix,
        any(
            all(
                any(target_os = "linux", target_os = "android"),
                any(
                    target_arch = "x86_64",
                    target_arch = "x86",
                    target_arch = "aarch64",
                    target_arch = "arm",
                    target_arch = "riscv64",
                    target_arch = "powerpc64",
                    target_arch = "s390x",
                )
            ),
            target_vendor = "apple",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd",
            target_os = "dragonfly",
        )
    ))]
    {
        use std::os::unix::fs::OpenOptionsExt;

        #[cfg(any(target_os = "linux", target_os = "android"))]
        const O_NONBLOCK: i32 = 0o4000;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        const O_NONBLOCK: i32 = 0x0004;

        // Pass O_NONBLOCK so FIFOs do not block inside open(2) before fstat(2) rejects them.
        return std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(O_NONBLOCK)
            .open(list_path)
            .map_err(Into::into);
    }

    #[allow(unreachable_code)]
    {
        // Fallback without a platform-specific O_NONBLOCK constant: pre-check via stat(2)
        // so pre-existing FIFOs/devices fail without blocking inside open().
        let pre_meta = std::fs::metadata(list_path)?;
        if !pre_meta.is_file() {
            anyhow::bail!("listfile '{list_path}' is not a regular file");
        }
        std::fs::File::open(list_path).map_err(Into::into)
    }
}

fn read_listfile_bounded(list_path: &str, max_bytes: u64) -> Result<String> {
    use std::io::Read;

    const MIB: u64 = 1024 * 1024;
    let file = open_listfile(list_path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        anyhow::bail!("listfile '{list_path}' is not a regular file");
    }
    let len = meta.len();
    if len > max_bytes {
        if max_bytes >= MIB && max_bytes.is_multiple_of(MIB) {
            anyhow::bail!(
                "listfile '{list_path}' is {len} bytes, exceeding the {} MiB safety limit",
                max_bytes / MIB
            );
        }
        anyhow::bail!(
            "listfile '{list_path}' is {len} bytes, exceeding the {max_bytes}-byte safety limit"
        );
    }
    let cap = usize::try_from(len.min(max_bytes))
        .unwrap_or(0)
        .saturating_add(1);
    let mut buf = Vec::with_capacity(cap);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        if max_bytes >= MIB && max_bytes.is_multiple_of(MIB) {
            anyhow::bail!(
                "listfile '{list_path}' exceeds the {} MiB safety limit",
                max_bytes / MIB
            );
        }
        anyhow::bail!("listfile '{list_path}' exceeds the {max_bytes}-byte safety limit");
    }
    String::from_utf8(buf)
        .map_err(|e| anyhow::anyhow!("listfile '{list_path}' is not valid UTF-8: {e}"))
}

fn expand_listfile_args(items: &[String]) -> Result<Vec<String>> {
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        if let Some(list_path) = item.strip_prefix('@') {
            if list_path.is_empty() {
                anyhow::bail!("listfile path after '@' cannot be empty");
            }
            let content = read_listfile_bounded(list_path, MAX_LISTFILE_BYTES)?;
            for line in content.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                out.push(trimmed.to_string());
            }
        } else {
            out.push(item.clone());
        }
    }
    Ok(out)
}

fn remaining_bomb_limits(
    base: zipr_core::BombLimits,
    files_extracted: u64,
    bytes_written: u64,
    pass_has_files: bool,
    pass_has_nonzero_file: bool,
) -> Result<zipr_core::BombLimits> {
    let mut rem = base;
    if let Some(max_files) = base.max_total_files {
        let remaining_files = max_files.checked_sub(files_extracted).ok_or_else(|| {
            zipr_core::ZiprError::CorruptHeader(format!(
                "extraction bomb limit exceeded: file count {files_extracted} > max {max_files}"
            ))
        })?;
        if pass_has_files && remaining_files == 0 {
            return Err(zipr_core::ZiprError::CorruptHeader(format!(
                "extraction bomb limit exceeded: file count {} > max {max_files}",
                files_extracted.saturating_add(1)
            ))
            .into());
        }
        rem.max_total_files = Some(remaining_files);
    }
    if let Some(max_bytes) = base.max_total_bytes {
        let remaining_bytes = max_bytes.checked_sub(bytes_written).ok_or_else(|| {
            zipr_core::ZiprError::CorruptHeader(format!(
                "extraction bomb limit exceeded: total bytes {bytes_written} > max {max_bytes}"
            ))
        })?;
        if pass_has_nonzero_file && remaining_bytes == 0 {
            return Err(zipr_core::ZiprError::CorruptHeader(format!(
                "extraction bomb limit exceeded: total bytes {} > max {max_bytes}",
                bytes_written.saturating_add(1)
            ))
            .into());
        }
        rem.max_total_bytes = Some(remaining_bytes);
    }
    Ok(rem)
}

fn run_conflict_ask_passes(
    container: &dyn zipr_core::ArchiveContainer,
    base_opts: &ExtractOptions,
    clean_ids: Vec<u64>,
    overwrite_ids: Vec<u64>,
    rename_ids: Vec<u64>,
    initial_skipped: u64,
) -> Result<zipr_core::ExtractSummary> {
    let mut total = zipr_core::ExtractSummary {
        skipped: initial_skipped,
        ..Default::default()
    };
    let t_start = Instant::now();
    for (policy, ids) in [
        (ConflictPolicy::Skip, clean_ids),
        (ConflictPolicy::Overwrite, overwrite_ids),
        (ConflictPolicy::Rename, rename_ids),
    ] {
        if ids.is_empty() {
            continue;
        }
        let id_set: std::collections::HashSet<u64> = ids.iter().copied().collect();
        let mut pass_has_files = false;
        let mut pass_has_nonzero_file = false;
        for e in container.entries() {
            if id_set.contains(&e.id) && !e.is_dir && !e.is_symlink {
                pass_has_files = true;
                if e.size > 0 {
                    pass_has_nonzero_file = true;
                    break;
                }
            }
        }
        let mut pass_opts = base_opts.clone();
        pass_opts.bomb_limits = remaining_bomb_limits(
            base_opts.bomb_limits,
            total.files_extracted,
            total.bytes_written,
            pass_has_files,
            pass_has_nonzero_file,
        )?;
        pass_opts.conflict = policy;
        pass_opts.selected_ids = Some(ids);
        let s = container.extract_to(&pass_opts, None)?;
        total.files_extracted = total.files_extracted.saturating_add(s.files_extracted);
        total.dirs_created = total.dirs_created.saturating_add(s.dirs_created);
        total.bytes_written = total.bytes_written.saturating_add(s.bytes_written);
        total.skipped = total.skipped.saturating_add(s.skipped);
    }
    total.elapsed_ms = t_start.elapsed().as_millis() as u64;
    Ok(total)
}

fn collect_hash_files(root: &std::path::Path, out: &mut Vec<PathBuf>) -> Result<()> {
    let meta = std::fs::symlink_metadata(root)?;
    if meta.file_type().is_symlink() {
        return Ok(());
    }
    if meta.is_file() {
        out.push(root.to_path_buf());
        return Ok(());
    }
    if meta.is_dir() {
        let mut entries: Vec<_> = std::fs::read_dir(root)?.collect::<std::io::Result<Vec<_>>>()?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            collect_hash_files(&entry.path(), out)?;
        }
    }
    Ok(())
}

fn format_digest_value(d: &DigestSet, algo: HashAlgo) -> String {
    match algo {
        HashAlgo::Crc32 => format!("{:08x}", d.crc32),
        HashAlgo::Crc64 => format!("{:016x}", d.crc64),
        HashAlgo::Sha1 => hex_lower(&d.sha1),
        HashAlgo::Sha256 => hex_lower(&d.sha256),
        HashAlgo::Blake3 => hex_lower(&d.blake3),
        HashAlgo::Blake2sp => hex_lower(&d.blake2sp),
        HashAlgo::All => format!(
            "crc32={:08x} crc64={:016x} sha1={} sha256={} blake3={} blake2sp={}",
            d.crc32,
            d.crc64,
            hex_lower(&d.sha1),
            hex_lower(&d.sha256),
            hex_lower(&d.blake3),
            hex_lower(&d.blake2sp),
        ),
    }
}

fn sanitize_terminal_text(s: &str, preserve_newlines: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        let is_bidi = ('\u{202A}'..='\u{202E}').contains(&c) || ('\u{2066}'..='\u{2069}').contains(&c);
        let is_c1 = ('\u{0080}'..='\u{009F}').contains(&c);
        if is_bidi
            || is_c1
            || c == '\x7F'
            || (c < '\x20' && (!preserve_newlines || (c != '\n' && c != '\t')))
        {
            if c == '\x1b' {
                out.push_str("\\x1b");
            } else {
                out.push('?');
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn resolve_max_ratio(max_ratio: f64) -> Result<Option<f64>> {
    if max_ratio.is_nan() {
        anyhow::bail!("--max-ratio must not be NaN");
    }
    if max_ratio > 0.0 {
        Ok(Some(max_ratio))
    } else {
        Ok(None)
    }
}

fn installed_label(installed: bool) -> &'static str {
    if installed {
        "installed"
    } else {
        "not installed"
    }
}

fn format_integration_status(status: &IntegrationStatus) -> String {
    use std::fmt::Write;

    let mut out = String::new();
    let cli = status.cli_path.as_deref().map_or_else(
        || "not found".to_string(),
        |p| sanitize_terminal_text(&p.display().to_string(), false),
    );
    let gui = status.gui_path.as_deref().map_or_else(
        || "not found".to_string(),
        |p| sanitize_terminal_text(&p.display().to_string(), false),
    );
    let desktop = if status.platform == "windows" {
        "n/a"
    } else {
        installed_label(status.desktop_entry)
    };
    let in_path = if status.in_path { "yes" } else { "no" };

    let _ = writeln!(out, "zipR OS integration status");
    let _ = writeln!(
        out,
        "  {:<18} {}",
        "Platform:",
        sanitize_terminal_text(status.platform, false)
    );
    let _ = writeln!(out, "  {:<18} {cli}", "CLI binary:");
    let _ = writeln!(out, "  {:<18} {gui}", "GUI binary:");
    let _ = writeln!(
        out,
        "  {:<18} {}",
        "Context menu:",
        installed_label(status.context_menu)
    );
    let _ = writeln!(
        out,
        "  {:<18} {}",
        "File associations:",
        installed_label(status.file_associations)
    );
    let _ = writeln!(out, "  {:<18} {desktop}", "Desktop entry:");
    let _ = writeln!(out, "  {:<18} {in_path}", "In PATH:");

    if !status.details.is_empty() {
        let _ = writeln!(out, "Details:");
        for detail in &status.details {
            let _ = writeln!(out, "  - {}", sanitize_terminal_text(detail, false));
        }
    }

    out
}

fn format_integration_report(report: &IntegrationReport, uninstalled: bool) -> String {
    use std::fmt::Write;

    let mut out = String::new();
    let heading = if uninstalled {
        "zipR OS integration removed"
    } else {
        "zipR OS integration complete"
    };
    let _ = writeln!(out, "{heading}");

    if report.actions.is_empty() {
        let empty_note = if uninstalled {
            "(no integration artifacts were found)"
        } else {
            "(no changes applied)"
        };
        let _ = writeln!(out, "  {empty_note}");
    } else {
        for action in &report.actions {
            let _ = writeln!(out, "  ✓ {}", sanitize_terminal_text(action, false));
        }
    }

    if !report.warnings.is_empty() {
        let _ = writeln!(out, "Warnings:");
        for warning in &report.warnings {
            let _ = writeln!(out, "  ! {}", sanitize_terminal_text(warning, false));
        }
    }

    if !uninstalled {
        if !report.status.details.is_empty() {
            let _ = writeln!(out, "Details:");
            for detail in &report.status.details {
                let _ = writeln!(out, "  - {}", sanitize_terminal_text(detail, false));
            }
        }
        let _ = writeln!(out, "Check status: zipr setup --status");
        let _ = writeln!(out, "Undo anytime: zipr setup --uninstall");
    }

    out
}

fn save_integration_config_best_effort(opts: &IntegrationOptions) {
    let cfg = IntegrationConfig {
        prompted: true,
        version: ZIPR_VERSION.to_string(),
        context_menu: opts.context_menu,
        file_associations: opts.file_associations,
        add_to_path: opts.add_to_path,
        desktop_entry: opts.desktop_entry,
    };
    if let Err(err) = cfg.save() {
        eprintln!(
            "warning: could not save integration config: {}",
            sanitize_terminal_text(&err.to_string(), false)
        );
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    if let Some(threads) = cli.threads {
        let count = threads.max(1);
        let _ = rayon::ThreadPoolBuilder::new()
            .num_threads(count)
            .build_global();
    }
    let registry = ZiprRegistry::default();

    match cli.command {
        Commands::List {
            archive,
            password,
            password_stdin,
            json,
            identify,
        } => {
            let password = resolve_password(password, password_stdin)?;
            if identify {
                let source = ArchiveSource::open_file(&archive)?;
                let fmt = detect_format(source.as_bytes(), Some(source.name()))?;
                let desc = fmt.descriptor();
                if json {
                    println!("{}", serde_json::to_string_pretty(&desc)?);
                } else {
                    println!(
                        "{} ({}) [{}]",
                        sanitize_terminal_text(source.name(), false),
                        desc.name,
                        desc.support.label()
                    );
                    println!("Category: {:?}", desc.category);
                    println!("Extensions: {}", desc.extensions.join(", "));
                    println!("Notes: {}", desc.notes);
                }
                return Ok(());
            }
            let container = registry.open_path(&archive, password.as_deref())?;
            if json {
                let stats = container.stats();
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "stats": stats,
                        "entries": container.entries(),
                    }))?
                );
            } else {
                let stats = container.stats();
                println!(
                    "{} ({}) — {} entries ({} files, {} dirs), {} -> {}",
                    sanitize_terminal_text(container.source_name(), false),
                    stats.format.descriptor().name,
                    stats.entry_count,
                    stats.file_count,
                    stats.dir_count,
                    human_size(stats.total_packed),
                    human_size(stats.total_uncompressed),
                );
                println!("{:<10} {:<10} {:<10} PATH", "SIZE", "PACKED", "CODEC");
                for e in container.entries() {
                    let kind = if e.is_dir { "<DIR>" } else { "" };
                    println!(
                        "{:<10} {:<10} {:<10} {}{}",
                        if e.is_dir {
                            "-".into()
                        } else {
                            human_size(e.size)
                        },
                        if e.is_dir {
                            kind.into()
                        } else {
                            human_size(e.packed_size)
                        },
                        e.codec.label(),
                        sanitize_terminal_text(&e.path, false),
                        if e.encrypted { " [ENC]" } else { "" }
                    );
                }
            }
        }
        Commands::Extract {
            archive,
            dest,
            password,
            password_stdin,
            recursive,
            max_depth,
            no_verify,
            max_bytes,
            max_files,
            max_ratio,
            conflict,
            overwrite,
            skip_existing,
            no_unwrap_tar,
            strip_components,
            exclude,
            stdout,
            entries,
        } => {
            use std::io::{IsTerminal, Write};
            validate_extract_mode(recursive, stdout, strip_components, &entries, &exclude)?;
            let is_interactive =
                std::io::stdin().is_terminal() && std::io::stderr().is_terminal();
            let chosen = resolve_conflict_choice(
                overwrite,
                skip_existing,
                conflict,
                is_interactive,
                stdout,
            )?;
            let max_compression_ratio = resolve_max_ratio(max_ratio)?;
            let entries = expand_listfile_args(&entries)?;
            let mut opts = ExtractOptions::new(&dest);
            opts.password = resolve_password(password, password_stdin)?;
            opts.conflict = match chosen {
                ConflictChoice::Overwrite => ConflictPolicy::Overwrite,
                ConflictChoice::Rename => ConflictPolicy::Rename,
                ConflictChoice::Skip | ConflictChoice::Ask => ConflictPolicy::Skip,
            };
            opts.verify_checksums = !no_verify;
            opts.strip_components = strip_components;
            opts.bomb_limits.max_total_bytes = max_bytes;
            opts.bomb_limits.max_total_files = max_files;
            opts.bomb_limits.max_compression_ratio = max_compression_ratio;

            if stdout {
                let container = if no_unwrap_tar {
                    registry.open_path_raw(&archive, opts.password.as_deref())?
                } else {
                    registry.open_path(&archive, opts.password.as_deref())?
                };
                let needles: Vec<String> = entries
                    .iter()
                    .map(|p| zipr_core::normalize_vfs_path(p))
                    .collect();
                let mut out_lock =
                    std::io::BufWriter::with_capacity(256 * 1024, std::io::stdout().lock());
                let mut matched_any = false;
                let mut total_written = 0u64;
                let mut total_files = 0u64;
                for e in container.entries() {
                    if e.is_dir || e.is_symlink {
                        continue;
                    }
                    if !needles.is_empty()
                        && !needles.iter().any(|n| {
                            e.path == *n
                                || e.path
                                    .strip_prefix(n.as_str())
                                    .is_some_and(|rest| rest.starts_with('/'))
                        })
                    {
                        continue;
                    }
                    if exclude.iter().any(|pat| matches_glob(pat, &e.path)) {
                        continue;
                    }
                    matched_any = true;
                    total_files = total_files.saturating_add(1);
                    if let Some(max_f) = opts.bomb_limits.max_total_files
                        && total_files > max_f
                    {
                        anyhow::bail!(
                            "extraction bomb limit exceeded: file count {total_files} > max {max_f}"
                        );
                    }
                    let mut entry_limits = opts.bomb_limits;
                    if let Some(max_b) = opts.bomb_limits.max_total_bytes {
                        let rem = max_b.checked_sub(total_written).ok_or_else(|| {
                            anyhow::anyhow!(
                                "extraction bomb limit exceeded: total bytes {total_written} > max {max_b}"
                            )
                        })?;
                        entry_limits.max_total_bytes = Some(rem);
                    }
                    let written = container.write_entry_to(
                        e.id,
                        opts.password.as_deref(),
                        &entry_limits,
                        None,
                        &mut out_lock,
                    )?;
                    total_written = total_written.saturating_add(written);
                }
                out_lock.flush()?;
                if !matched_any {
                    anyhow::bail!("no archive entries matched filter for --stdout");
                }
                return Ok(());
            }

            let summary = if recursive {
                let src = ArchiveSource::open_file(&archive)?;
                registry.extract_recursive(src, &opts, max_depth, None)?
            } else if !no_unwrap_tar
                && entries.is_empty()
                && exclude.is_empty()
                && chosen != ConflictChoice::Ask
            {
                let src = ArchiveSource::open_file(&archive)?;
                let detected = detect_format(src.as_bytes(), Some(src.name()))?;
                if let Some(sum) = zipr_formats::core_archives::extract_compound_tar_streaming(
                    detected, &src, &opts, None,
                )? {
                    sum
                } else {
                    let container = registry.open_source_raw(src, opts.password.as_deref())?;
                    container.extract_to(&opts, None)?
                }
            } else {
                let container = if no_unwrap_tar {
                    registry.open_path_raw(&archive, opts.password.as_deref())?
                } else {
                    registry.open_path(&archive, opts.password.as_deref())?
                };
                if !entries.is_empty() || !exclude.is_empty() {
                    let needles: Vec<String> = entries
                        .iter()
                        .map(|p| zipr_core::normalize_vfs_path(p))
                        .collect();
                    let matched: Vec<u64> = container
                        .entries()
                        .iter()
                        .filter(|e| {
                            let included = needles.is_empty()
                                || needles.iter().any(|n| {
                                    e.path == *n
                                        || e.path
                                            .strip_prefix(n.as_str())
                                            .is_some_and(|rest| rest.starts_with('/'))
                                });
                            let excluded =
                                exclude.iter().any(|pat| matches_glob(pat, &e.path));
                            included && !excluded
                        })
                        .map(|e| e.id)
                        .collect();
                    if matched.is_empty() {
                        anyhow::bail!(
                            "no archive entries matched filter (include={}, exclude={})",
                            entries.join(", "),
                            exclude.join(", ")
                        );
                    }
                    opts.selected_ids = Some(matched);
                }
                if chosen == ConflictChoice::Ask && is_interactive {
                    let selected_filter: Option<std::collections::HashSet<u64>> =
                        opts.selected_ids.as_ref().map(|v| v.iter().copied().collect());
                    let mut overwrite_ids = Vec::new();
                    let mut rename_ids = Vec::new();
                    let mut skip_ids = Vec::new();
                    let mut clean_ids = Vec::new();
                    let mut sticky: Option<ConflictPolicy> = None;

                    for e in container.entries() {
                        if let Some(ref fset) = selected_filter
                            && !fset.contains(&e.id)
                        {
                            continue;
                        }
                        if e.is_dir {
                            clean_ids.push(e.id);
                            continue;
                        }
                        if e.is_symlink {
                            continue;
                        }
                        let eff_path = if opts.strip_components > 0 {
                            let norm = zipr_core::normalize_vfs_path(&e.path);
                            match zipr_core::strip_vfs_components(&norm, opts.strip_components) {
                                Some(s) => s,
                                None => continue,
                            }
                        } else {
                            e.path.clone()
                        };
                        if opts.strip_components > 0
                            && e.path.split(['/', '\\']).any(|seg| seg == "..")
                        {
                            return Err(
                                zipr_core::ZiprError::PathTraversal(PathBuf::from(&e.path)).into(),
                            );
                        }
                        if !check_extract_target_conflict(&dest, &eff_path)? {
                            clean_ids.push(e.id);
                            continue;
                        }
                        let decision = if let Some(pol) = sticky {
                            pol
                        } else {
                            eprint!(
                                "Replace '{}'? [y]es / [n]o / [A]ll / [N]one / [r]ename / [R]ename all: ",
                                sanitize_terminal_text(&eff_path, false)
                            );
                            let _ = std::io::stderr().flush();
                            let mut ans = String::new();
                            let _ = std::io::stdin().read_line(&mut ans);
                            match ans.trim() {
                                "y" | "yes" | "Y" => ConflictPolicy::Overwrite,
                                "A" | "all" => {
                                    sticky = Some(ConflictPolicy::Overwrite);
                                    ConflictPolicy::Overwrite
                                }
                                "N" | "none" => {
                                    sticky = Some(ConflictPolicy::Skip);
                                    ConflictPolicy::Skip
                                }
                                "r" | "rename" => ConflictPolicy::Rename,
                                "R" => {
                                    sticky = Some(ConflictPolicy::Rename);
                                    ConflictPolicy::Rename
                                }
                                _ => ConflictPolicy::Skip,
                            }
                        };
                        match decision {
                            ConflictPolicy::Overwrite => overwrite_ids.push(e.id),
                            ConflictPolicy::Rename => rename_ids.push(e.id),
                            ConflictPolicy::Skip => skip_ids.push(e.id),
                        }
                    }

                    run_conflict_ask_passes(
                        container.as_ref(),
                        &opts,
                        clean_ids,
                        overwrite_ids,
                        rename_ids,
                        skip_ids.len() as u64,
                    )?
                } else {
                    container.extract_to(&opts, None)?
                }
            };

            println!(
                "Extracted {} files ({} dirs, {}, {} skipped) in {} ms",
                summary.files_extracted,
                summary.dirs_created,
                human_size(summary.bytes_written),
                summary.skipped,
                summary.elapsed_ms
            );
        }
        Commands::Pack {
            source,
            dest,
            format,
            codec,
            password,
            password_stdin,
            no_encrypt_header,
            level,
            exclude,
            volume_size,
            no_dedup,
            no_dict,
            ignore_errors,
        } => {
            if !source.exists() && dest.exists() {
                anyhow::bail!(
                    "source '{}' does not exist, but destination '{}' does. Note: zipR uses <SOURCE> <DEST>, e.g. `zipr a {} {}`",
                    source.display(),
                    dest.display(),
                    dest.display(),
                    source.display()
                );
            }
            let vol_bytes = match volume_size.as_deref() {
                Some(spec) => Some(parse_volume_size(spec)?),
                None => None,
            };
            let password = resolve_password(password, password_stdin)?;
            let format = match format {
                Some(f) => f,
                None => infer_out_format(&dest)?,
            };
            let fmt = build_pack_format(
                format,
                codec,
                password,
                level,
                no_dedup,
                no_dict,
                !no_encrypt_header,
            )?;
            let summary = pack_directory_with_options(
                &source,
                &dest,
                fmt,
                &PackOptions {
                    ignore_errors,
                    exclude_patterns: exclude,
                },
            )?;
            for w in &summary.warnings {
                eprintln!("warning: {}", sanitize_terminal_text(w, false));
            }
            if summary.skipped_entries > 0 {
                eprintln!("Skipped {} entries during pack", summary.skipped_entries);
            }
            if let Some(vb) = vol_bytes {
                let vols = split_file_into_volumes(&dest, vb)?;
                println!(
                    "Packed {} files ({} -> {}) across {} volume(s) in {} ms",
                    summary.files,
                    human_size(summary.raw_bytes),
                    human_size(summary.packed_bytes),
                    vols.len(),
                    summary.elapsed_ms
                );
            } else {
                println!(
                    "Packed {} files ({} -> {}) in {} ms",
                    summary.files,
                    human_size(summary.raw_bytes),
                    human_size(summary.packed_bytes),
                    summary.elapsed_ms
                );
            }
        }
        Commands::Preview {
            archive,
            entry,
            password,
            password_stdin,
            max_bytes,
            stdout,
        } => {
            let password = resolve_password(password, password_stdin)?;
            if stdout {
                let container = registry.open_path(&archive, password.as_deref())?;
                let f = container
                    .entries()
                    .iter()
                    .find(|e| e.path == entry || e.name == entry)
                    .ok_or_else(|| {
                        anyhow::anyhow!("Entry '{}' not found", sanitize_terminal_text(&entry, false))
                    })?;
                use std::io::Write;
                let limits = zipr_core::BombLimits::default();
                let mut out_lock =
                    std::io::BufWriter::with_capacity(256 * 1024, std::io::stdout().lock());
                container.write_entry_to(
                    f.id,
                    password.as_deref(),
                    &limits,
                    None,
                    &mut out_lock,
                )?;
                out_lock.flush()?;
                return Ok(());
            }
            match load_preview_kind(
                &registry,
                &archive,
                &entry,
                password.as_deref(),
                max_bytes,
            )? {
                PreviewKind::Code {
                    language,
                    text,
                    line_count,
                    ..
                } => {
                    println!("[Code: {language} | {line_count} lines]");
                    println!("{}", sanitize_terminal_text(&text, true));
                }
                PreviewKind::Markdown { raw, .. } => {
                    println!("[Markdown Preview]");
                    println!("{}", sanitize_terminal_text(&raw, true));
                }
                PreviewKind::Image { mime, bytes } => {
                    println!("[Image: {mime} | {} bytes]", bytes.len());
                }
                PreviewKind::HexDump {
                    total_size,
                    slice,
                    executable,
                } => {
                    println!("[Binary/Hex | {total_size} bytes]");
                    if let Some(exe) = executable {
                        println!(
                            "Executable: {} {} {}-bit {} sections={:?}",
                            exe.kind, exe.arch, exe.bits, exe.endianness, exe.section_count
                        );
                    }
                    for line in zipr_core::format_hex_lines(&slice[..slice.len().min(256)], 0) {
                        println!("{line}");
                    }
                }
                PreviewKind::NestedArchiveHint { extension, bytes } => {
                    println!(
                        "[Nested Archive .{extension} | {} buffered bytes]",
                        bytes.len()
                    );
                }
                PreviewKind::Encrypted => println!("[Encrypted entry — provide --password]"),
                PreviewKind::Directory { path } => {
                    println!("[Directory: {}]", sanitize_terminal_text(&path, false))
                }
            }
        }
        Commands::Verify {
            archive,
            password,
            password_stdin,
            max_ratio,
        } => {
            let t0 = Instant::now();
            let password = resolve_password(password, password_stdin)?;
            let container = registry.open_path(&archive, password.as_deref())?;
            let limits = zipr_core::BombLimits {
                max_compression_ratio: resolve_max_ratio(max_ratio)?,
                ..zipr_core::BombLimits::default()
            };
            // Zero-disk verification: single-pass / parallel across container implementations.
            let (verified_files, verified_bytes) =
                container.verify_all_with_limits(password.as_deref(), &limits)?;
            println!(
                "Verified {} files ({}) with 0 checksum errors (in-memory, 0 bytes written to disk) in {} ms",
                verified_files,
                human_size(verified_bytes),
                t0.elapsed().as_millis()
            );
        }
        Commands::Bench { mb } => {
            let sample_bytes = resolve_bench_bytes(mb)?;
            let effective_mb = sample_bytes / MIB_BYTES;
            println!("Running live SIMD codec benchmark ({effective_mb} MiB payload)...");
            let rows = run_live_benchmark(sample_bytes)?;
            println!(
                "{:<10} {:>14} {:>16} {:>10} {:>12}",
                "CODEC", "COMPRESS", "DECOMPRESS", "RATIO", "PACKED"
            );
            for r in rows {
                println!(
                    "{:<10} {:>11.1} MB/s {:>13.1} MB/s {:>9.1}% {:>12}",
                    r.codec.label(),
                    r.compress_mb_s,
                    r.decompress_mb_s,
                    r.ratio * 100.0,
                    human_size(r.compressed_bytes as u64)
                );
            }
        }
        Commands::Formats { json } => {
            let descs: Vec<_> = FormatId::all().iter().map(|f| f.descriptor()).collect();
            if json {
                println!("{}", serde_json::to_string_pretty(&descs)?);
            } else {
                let full_count = descs
                    .iter()
                    .filter(|d| d.support == FormatSupport::Full)
                    .count();
                let extract_only_count = descs
                    .iter()
                    .filter(|d| d.support == FormatSupport::ExtractOnly)
                    .count();
                let identify_only_count = descs
                    .iter()
                    .filter(|d| d.support == FormatSupport::IdentifyOnly)
                    .count();
                println!(
                    "zipR Format Matrix ({} recognized: {} full, {} extract-only, {} identify-only):",
                    descs.len(),
                    full_count,
                    extract_only_count,
                    identify_only_count
                );
                for d in descs {
                    println!(
                        "  {:<28} [{:<12}] [{:?}] {}",
                        d.name,
                        d.support.label(),
                        d.category,
                        d.extensions.join(", ")
                    );
                }
            }
        }
        Commands::Hash { paths, algo, json } => {
            let hash_algo = match algo {
                HashAlgo::All => HashAlgorithm::All,
                HashAlgo::Crc32 => HashAlgorithm::Crc32,
                HashAlgo::Crc64 => HashAlgorithm::Crc64,
                HashAlgo::Sha1 => HashAlgorithm::Sha1,
                HashAlgo::Sha256 => HashAlgorithm::Sha256,
                HashAlgo::Blake3 => HashAlgorithm::Blake3,
                HashAlgo::Blake2sp => HashAlgorithm::Blake2sp,
            };
            let raw_paths: Vec<String> = paths
                .iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect();
            let expanded = expand_listfile_args(&raw_paths)?;
            let mut results: Vec<(String, DigestSet)> = Vec::new();
            let mut file_paths: Vec<PathBuf> = Vec::new();
            let mut hash_stdin = false;
            for p_str in expanded {
                if p_str == "-" {
                    hash_stdin = true;
                } else {
                    collect_hash_files(&PathBuf::from(p_str), &mut file_paths)?;
                }
            }
            if hash_stdin {
                let stdin = std::io::stdin();
                let mut lock = stdin.lock();
                results.push(("-".to_string(), hash_reader_single(&mut lock, hash_algo)?));
            }
            let mut hashed_files: Vec<(String, DigestSet)> = file_paths
                .par_iter()
                .map(|p| -> Result<(String, DigestSet)> {
                    let mut f = std::fs::File::open(p)?;
                    let digest = hash_reader_single(&mut f, hash_algo)?;
                    Ok((p.to_string_lossy().into_owned(), digest))
                })
                .collect::<Result<Vec<_>>>()?;
            hashed_files.sort_by(|a, b| a.0.cmp(&b.0));
            results.extend(hashed_files);

            if json {
                let rows: Vec<_> = results
                    .iter()
                    .map(|(path, d)| match algo {
                        HashAlgo::All => serde_json::json!({
                            "path": path,
                            "bytes": d.bytes,
                            "crc32": format!("{:08x}", d.crc32),
                            "crc64": format!("{:016x}", d.crc64),
                            "sha1": hex_lower(&d.sha1),
                            "sha256": hex_lower(&d.sha256),
                            "blake3": hex_lower(&d.blake3),
                            "blake2sp": hex_lower(&d.blake2sp),
                        }),
                        HashAlgo::Crc32 => serde_json::json!({
                            "path": path,
                            "bytes": d.bytes,
                            "crc32": format!("{:08x}", d.crc32),
                        }),
                        HashAlgo::Crc64 => serde_json::json!({
                            "path": path,
                            "bytes": d.bytes,
                            "crc64": format!("{:016x}", d.crc64),
                        }),
                        HashAlgo::Sha1 => serde_json::json!({
                            "path": path,
                            "bytes": d.bytes,
                            "sha1": hex_lower(&d.sha1),
                        }),
                        HashAlgo::Sha256 => serde_json::json!({
                            "path": path,
                            "bytes": d.bytes,
                            "sha256": hex_lower(&d.sha256),
                        }),
                        HashAlgo::Blake3 => serde_json::json!({
                            "path": path,
                            "bytes": d.bytes,
                            "blake3": hex_lower(&d.blake3),
                        }),
                        HashAlgo::Blake2sp => serde_json::json!({
                            "path": path,
                            "bytes": d.bytes,
                            "blake2sp": hex_lower(&d.blake2sp),
                        }),
                    })
                    .collect();
                println!("{}", serde_json::to_string_pretty(&rows)?);
            } else {
                for (path, d) in &results {
                    println!(
                        "{}  {}",
                        format_digest_value(d, algo),
                        sanitize_terminal_text(path, false)
                    );
                }
            }
        }
        Commands::Delete {
            archive,
            patterns,
            password,
            password_stdin,
            level,
            no_encrypt_header,
        } => {
            let expanded = expand_listfile_args(&patterns)?;
            let password = resolve_password(password, password_stdin)?;
            let summary = delete_archive_entries(
                &archive,
                &expanded,
                &MutateOptions {
                    password,
                    level,
                    encrypt_header: !no_encrypt_header,
                    exclude_patterns: Vec::new(),
                },
            )?;
            println!(
                "Deleted {} entries ({} files kept, new size {}) in {} ms",
                summary.removed_entries,
                summary.kept_entries,
                human_size(summary.new_packed_bytes),
                summary.elapsed_ms
            );
        }
        Commands::Rename {
            archive,
            old_path,
            new_path,
            password,
            password_stdin,
            level,
            no_encrypt_header,
        } => {
            let password = resolve_password(password, password_stdin)?;
            let summary = rename_archive_entries(
                &archive,
                &[(old_path, new_path)],
                &MutateOptions {
                    password,
                    level,
                    encrypt_header: !no_encrypt_header,
                    exclude_patterns: Vec::new(),
                },
            )?;
            println!(
                "Renamed {} entries ({} files kept, new size {}) in {} ms",
                summary.renamed_entries,
                summary.kept_entries,
                human_size(summary.new_packed_bytes),
                summary.elapsed_ms
            );
        }
        Commands::Update {
            archive,
            sources,
            password,
            password_stdin,
            level,
            exclude,
            no_encrypt_header,
        } => {
            let password = resolve_password(password, password_stdin)?;
            let summary = update_archive_entries(
                &archive,
                &sources,
                &MutateOptions {
                    password,
                    level,
                    encrypt_header: !no_encrypt_header,
                    exclude_patterns: exclude,
                },
            )?;
            println!(
                "Updated {} entries ({} previous files kept, new size {}) in {} ms",
                summary.updated_entries,
                summary.kept_entries,
                human_size(summary.new_packed_bytes),
                summary.elapsed_ms
            );
        }
        Commands::Setup {
            no_context_menu,
            no_assoc,
            no_path,
            no_desktop,
            status,
            uninstall,
            json,
            yes: _,
        } => {
            if status {
                let current = zipr_core::integration_status();
                if json {
                    println!("{}", serde_json::to_string_pretty(&current)?);
                } else {
                    print!("{}", format_integration_status(&current));
                }
            } else if uninstall {
                let report = zipr_core::remove_integration()?;
                save_integration_config_best_effort(&IntegrationOptions {
                    context_menu: false,
                    file_associations: false,
                    add_to_path: false,
                    desktop_entry: false,
                });
                if json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    print!("{}", format_integration_report(&report, true));
                }
            } else {
                let opts = IntegrationOptions {
                    context_menu: !no_context_menu,
                    file_associations: !no_assoc,
                    add_to_path: !no_path,
                    desktop_entry: !no_desktop,
                };
                let report = zipr_core::apply_integration(&opts)?;
                save_integration_config_best_effort(&opts);
                if json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    print!("{}", format_integration_report(&report, false));
                }
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        OutFormat, ZiprCodecChoice, build_pack_format, infer_out_format, sanitize_terminal_text,
    };
    use std::path::Path;
    use zipr_formats::PackFormat;

    #[test]
    fn pack_rejects_password_for_unsupported_formats() {
        for format in [
            OutFormat::Tar,
            OutFormat::TarZst,
            OutFormat::TarGz,
            OutFormat::TarXz,
            OutFormat::TarBz2,
            OutFormat::Gz,
            OutFormat::Xz,
            OutFormat::Bz2,
            OutFormat::Zst,
            OutFormat::Br,
            OutFormat::Lz4,
        ] {
            for pw in [Some("secret".to_string()), Some(String::new())] {
                assert!(
                    build_pack_format(format, ZiprCodecChoice::Zstd, pw, Some(3), false, false, true)
                        .is_err(),
                    "must reject password for {:?}",
                    format.label()
                );
            }
        }
        for format in [OutFormat::Zip, OutFormat::SevenZ] {
            assert!(
                build_pack_format(
                    format,
                    ZiprCodecChoice::Zstd,
                    Some(String::new()),
                    Some(5),
                    false,
                    false,
                    true
                )
                .is_err(),
                "must reject empty password for {}",
                format.label()
            );
        }
    }

    #[test]
    fn pack_accepts_password_for_zipr_and_sevenz_and_none_for_all() {
        let zipr = build_pack_format(
            OutFormat::Zipr,
            ZiprCodecChoice::Zstd,
            Some("secret".into()),
            Some(3),
            false,
            false,
            true,
        )
        .unwrap();
        match zipr {
            PackFormat::Zipr(opts) => assert_eq!(opts.password.as_deref(), Some("secret")),
            _ => panic!("expected Zipr pack format"),
        }

        let zp = build_pack_format(
            OutFormat::Zip,
            ZiprCodecChoice::Zstd,
            Some("secret".into()),
            Some(6),
            false,
            false,
            true,
        )
        .unwrap();
        match zp {
            PackFormat::ZipWithOptions(opts) => {
                assert_eq!(opts.password.as_deref(), Some("secret"));
                assert_eq!(opts.level, 6);
            }
            _ => panic!("expected ZipWithOptions pack format"),
        }

        let sz = build_pack_format(
            OutFormat::SevenZ,
            ZiprCodecChoice::Zstd,
            Some("secret".into()),
            Some(9),
            false,
            false,
            true,
        )
        .unwrap();
        match sz {
            PackFormat::SevenZWithOptions(opts) => {
                assert_eq!(opts.password.as_deref(), Some("secret"));
                assert_eq!(opts.level, 9);
                assert!(opts.encrypt_header);
            }
            _ => panic!("expected SevenZWithOptions pack format"),
        }

        for format in [
            OutFormat::Zipr,
            OutFormat::Zip,
            OutFormat::SevenZ,
            OutFormat::Tar,
            OutFormat::TarZst,
            OutFormat::TarGz,
            OutFormat::TarXz,
            OutFormat::TarBz2,
            OutFormat::Gz,
            OutFormat::Xz,
            OutFormat::Bz2,
            OutFormat::Zst,
            OutFormat::Br,
            OutFormat::Lz4,
        ] {
            assert!(
                build_pack_format(format, ZiprCodecChoice::Lz4, None, Some(5), true, false, true).is_ok(),
                "must accept no password for {:?}",
                format.label()
            );
        }
    }

    #[test]
    fn infers_compound_and_single_stream_formats() {
        assert_eq!(infer_out_format(Path::new("a.tar.gz")).unwrap().label(), "tar.gz");
        assert_eq!(infer_out_format(Path::new("a.tar.xz")).unwrap().label(), "tar.xz");
        assert_eq!(infer_out_format(Path::new("a.tar.bz2")).unwrap().label(), "tar.bz2");
        assert_eq!(infer_out_format(Path::new("a.tar.zst")).unwrap().label(), "tar.zst");
        assert_eq!(infer_out_format(Path::new("a.gz")).unwrap().label(), "gz");
        assert_eq!(infer_out_format(Path::new("a.xz")).unwrap().label(), "xz");
        assert_eq!(infer_out_format(Path::new("a.bz2")).unwrap().label(), "bz2");
        assert_eq!(infer_out_format(Path::new("a.zst")).unwrap().label(), "zst");
        assert_eq!(infer_out_format(Path::new("a.br")).unwrap().label(), "br");
        assert_eq!(infer_out_format(Path::new("a.lz4")).unwrap().label(), "lz4");
        assert_eq!(infer_out_format(Path::new("a.7z")).unwrap().label(), "7z");
        assert_eq!(infer_out_format(Path::new("a.zip")).unwrap().label(), "zip");
        assert_eq!(infer_out_format(Path::new("a.zipr")).unwrap().label(), "zipr");
        assert_eq!(infer_out_format(Path::new("a.ZIPR")).unwrap().label(), "zipr");
        assert!(infer_out_format(Path::new("out.rar")).is_err());
        assert!(infer_out_format(Path::new("out.tar.lz4")).is_err());
        assert!(infer_out_format(Path::new("out.tar.br")).is_err());
        assert!(infer_out_format(Path::new("backup")).is_err());
        assert!(infer_out_format(Path::new("")).is_err());
    }

    #[test]
    fn neutralizes_ansi_bidi_and_c0_sequences() {
        let malicious = "\x1b[31mRED\x1b]0;pwned\x07\u{202E}\u{009B}exe.txt\nline2\tcol";
        let single_line = sanitize_terminal_text(malicious, false);
        assert!(!single_line.contains('\x1b'));
        assert!(!single_line.contains('\x07'));
        assert!(!single_line.contains('\u{202E}'));
        assert!(!single_line.contains('\u{009B}'));
        assert!(!single_line.contains('\n'));
        assert_eq!(single_line, "\\x1b[31mRED\\x1b]0;pwned???exe.txt?line2?col");

        let multi_line = sanitize_terminal_text("ok\n\t\x1b[2Jclear\u{009D}", true);
        assert!(multi_line.contains('\n'));
        assert!(multi_line.contains('\t'));
        assert!(!multi_line.contains('\x1b'));
        assert!(!multi_line.contains('\u{009D}'));
        assert!(multi_line.contains("\\x1b[2Jclear?"));
    }

    #[test]
    fn expands_listfiles_ignoring_blanks_and_comments() {
        let tmp = tempfile::tempdir().unwrap();
        let lf = tmp.path().join("include.txt");
        std::fs::write(
            &lf,
            "# comment line\n\n  src/main.rs  \ndocs/my file with spaces.md\n# trailing\n",
        )
        .unwrap();
        let expanded = super::expand_listfile_args(&[
            "direct/a.txt".into(),
            format!("@{}", lf.display()),
        ])
        .unwrap();
        assert_eq!(
            expanded,
            vec![
                "direct/a.txt",
                "src/main.rs",
                "docs/my file with spaces.md",
            ]
        );
        assert!(super::expand_listfile_args(&["@".into()]).is_err());
    }

    struct TestContainer {
        entries: Vec<zipr_core::VfsEntry>,
        payloads: Vec<Vec<u8>>,
    }

    impl zipr_core::ArchiveContainer for TestContainer {
        fn format(&self) -> zipr_core::FormatId {
            zipr_core::FormatId::Zip
        }

        fn source_name(&self) -> &str {
            "test.zip"
        }

        fn entries(&self) -> &[zipr_core::VfsEntry] {
            &self.entries
        }

        fn read_entry_bytes(
            &self,
            entry_id: u64,
            _password: Option<&str>,
            max_bytes: Option<usize>,
        ) -> zipr_core::Result<Vec<u8>> {
            let idx = usize::try_from(entry_id)
                .map_err(|_| zipr_core::ZiprError::EntryNotFound(entry_id.to_string()))?;
            let data = self
                .payloads
                .get(idx)
                .ok_or_else(|| zipr_core::ZiprError::EntryNotFound(entry_id.to_string()))?;
            let end = max_bytes.map_or(data.len(), |m| data.len().min(m));
            Ok(data[..end].to_vec())
        }
    }

    fn make_file_entry(id: u64, path: &str, size: usize) -> zipr_core::VfsEntry {
        let mut e = zipr_core::VfsEntry::from_raw_path(id, path, false);
        e.size = size as u64;
        e.packed_size = size as u64;
        e
    }

    #[test]
    fn remaining_bomb_limits_handles_zero_and_exhaustion() {
        let base = zipr_core::BombLimits {
            max_total_files: Some(1),
            max_total_bytes: Some(20),
            max_compression_ratio: Some(42.0),
            ratio_check_min_bytes: 1024,
            reject_overlapping_entries: false,
        };

        // Remaining 0 files must reject a pass containing files, never act as unlimited.
        let err = super::remaining_bomb_limits(base, 1, 10, true, true).unwrap_err();
        assert!(err.to_string().contains("file count 2 > max 1"), "{err}");

        // Remaining 0 files allows a directory-only pass and preserves Some(0) + other fields.
        let rem = super::remaining_bomb_limits(base, 1, 10, false, false).unwrap();
        assert_eq!(rem.max_total_files, Some(0));
        assert_eq!(rem.max_total_bytes, Some(10));
        assert_eq!(rem.max_compression_ratio, Some(42.0));
        assert_eq!(rem.ratio_check_min_bytes, 1024);
        assert!(!rem.reject_overlapping_entries);

        // Remaining 0 bytes rejects non-zero file pass but allows zero-byte file pass.
        let err = super::remaining_bomb_limits(base, 0, 20, true, true).unwrap_err();
        assert!(err.to_string().contains("total bytes 21 > max 20"), "{err}");
        let rem = super::remaining_bomb_limits(base, 0, 20, true, false).unwrap();
        assert_eq!(rem.max_total_bytes, Some(0));

        // Underflow protection when extracted count/bytes already exceed the configured cap.
        assert!(super::remaining_bomb_limits(base, 2, 0, false, false).is_err());
        assert!(super::remaining_bomb_limits(base, 0, 21, false, false).is_err());

        // None remains unlimited.
        let unlimited = zipr_core::BombLimits {
            max_total_files: None,
            max_total_bytes: None,
            ..zipr_core::BombLimits::default()
        };
        let rem = super::remaining_bomb_limits(unlimited, 100, 100_000, true, true).unwrap();
        assert_eq!(rem.max_total_files, None);
        assert_eq!(rem.max_total_bytes, None);
    }

    #[test]
    fn conflict_ask_enforces_aggregate_bomb_limits_across_passes() {
        let container = TestContainer {
            entries: vec![
                make_file_entry(0, "clean.txt", 10),
                make_file_entry(1, "exist.txt", 10),
                make_file_entry(2, "rename.txt", 10),
                zipr_core::VfsEntry::from_raw_path(3, "sub", true),
                make_file_entry(4, "empty.txt", 0),
                make_file_entry(5, "big15.txt", 15),
                make_file_entry(6, "big20.txt", 20),
            ],
            payloads: vec![
                b"0123456789".to_vec(),
                b"abcdefghij".to_vec(),
                b"klmnopqrst".to_vec(),
                Vec::new(),
                Vec::new(),
                vec![b'x'; 15],
                vec![b'y'; 20],
            ],
        };

        // 1) max_total_files = 1 rejects Overwrite pass after Skip pass extracted 1 file
        //    and leaves the pre-existing file untouched.
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("exist.txt"), b"ORIGINAL!!").unwrap();
        let mut opts = zipr_core::ExtractOptions::new(tmp.path());
        opts.verify_checksums = false;
        opts.preserve_permissions = false;
        opts.bomb_limits.max_total_files = Some(1);
        let err = super::run_conflict_ask_passes(
            &container,
            &opts,
            vec![3, 0],
            vec![1],
            vec![],
            0,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("extraction bomb limit exceeded"),
            "unexpected error: {err}"
        );
        assert!(err.to_string().contains("file count 2 > max 1"), "{err}");
        assert_eq!(
            std::fs::read(tmp.path().join("exist.txt")).unwrap(),
            b"ORIGINAL!!"
        );

        // 2) max_total_files = 1 rejects Rename pass after Overwrite pass extracted 1 file.
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("exist.txt"), b"OLD1").unwrap();
        std::fs::write(tmp.path().join("rename.txt"), b"OLD2").unwrap();
        let mut opts = zipr_core::ExtractOptions::new(tmp.path());
        opts.verify_checksums = false;
        opts.preserve_permissions = false;
        opts.bomb_limits.max_total_files = Some(1);
        let err = super::run_conflict_ask_passes(
            &container,
            &opts,
            vec![],
            vec![1],
            vec![2],
            0,
        )
        .unwrap_err();
        assert!(err.to_string().contains("file count 2 > max 1"), "{err}");
        assert!(!tmp.path().join("rename (1).txt").exists());

        // 3) max_total_files = 0 allows directory creation only, rejects any file pass.
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("exist.txt"), b"KEEP").unwrap();
        let mut opts = zipr_core::ExtractOptions::new(tmp.path());
        opts.verify_checksums = false;
        opts.preserve_permissions = false;
        opts.bomb_limits.max_total_files = Some(0);
        let err = super::run_conflict_ask_passes(
            &container,
            &opts,
            vec![3],
            vec![1],
            vec![],
            0,
        )
        .unwrap_err();
        assert!(err.to_string().contains("file count 1 > max 0"), "{err}");
        assert!(tmp.path().join("sub").is_dir());
        assert_eq!(std::fs::read(tmp.path().join("exist.txt")).unwrap(), b"KEEP");

        // 4) max_total_bytes = 20 rejects partial-remaining Overwrite pass (15 + 10 > 20).
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("exist.txt"), b"OLD").unwrap();
        let mut opts = zipr_core::ExtractOptions::new(tmp.path());
        opts.verify_checksums = false;
        opts.preserve_permissions = false;
        opts.bomb_limits.max_total_bytes = Some(20);
        let err = super::run_conflict_ask_passes(
            &container,
            &opts,
            vec![5],
            vec![1],
            vec![],
            0,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("extraction bomb limit exceeded"),
            "{err}"
        );
        assert!(err.to_string().contains("total bytes"), "{err}");

        // 5) max_total_bytes = 20 exhausted by pass 1 rejects non-zero pass 2 without truncating.
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("exist.txt"), b"KEEP-BYTES").unwrap();
        let mut opts = zipr_core::ExtractOptions::new(tmp.path());
        opts.verify_checksums = false;
        opts.preserve_permissions = false;
        opts.bomb_limits.max_total_bytes = Some(20);
        let err = super::run_conflict_ask_passes(
            &container,
            &opts,
            vec![6],
            vec![1],
            vec![],
            0,
        )
        .unwrap_err();
        assert!(err.to_string().contains("total bytes 21 > max 20"), "{err}");
        assert_eq!(
            std::fs::read(tmp.path().join("exist.txt")).unwrap(),
            b"KEEP-BYTES"
        );

        // 6) max_total_bytes = 20 exhausted by pass 1 still allows a 0-byte file pass.
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("empty.txt"), b"OLD").unwrap();
        let mut opts = zipr_core::ExtractOptions::new(tmp.path());
        opts.verify_checksums = false;
        opts.preserve_permissions = false;
        opts.bomb_limits.max_total_bytes = Some(20);
        let sum = super::run_conflict_ask_passes(
            &container,
            &opts,
            vec![6],
            vec![4],
            vec![],
            0,
        )
        .unwrap();
        assert_eq!(sum.files_extracted, 2);
        assert_eq!(sum.bytes_written, 20);
        assert_eq!(std::fs::read(tmp.path().join("empty.txt")).unwrap(), b"");

        // 7) All three passes succeed when aggregate fits inside both limits.
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("exist.txt"), b"OLD1").unwrap();
        std::fs::write(tmp.path().join("rename.txt"), b"OLD2").unwrap();
        let mut opts = zipr_core::ExtractOptions::new(tmp.path());
        opts.verify_checksums = false;
        opts.preserve_permissions = false;
        opts.bomb_limits.max_total_files = Some(3);
        opts.bomb_limits.max_total_bytes = Some(30);
        let sum = super::run_conflict_ask_passes(
            &container,
            &opts,
            vec![0],
            vec![1],
            vec![2],
            2,
        )
        .unwrap();
        assert_eq!(sum.files_extracted, 3);
        assert_eq!(sum.bytes_written, 30);
        assert_eq!(sum.skipped, 2);
        assert_eq!(
            std::fs::read(tmp.path().join("clean.txt")).unwrap(),
            b"0123456789"
        );
        assert_eq!(
            std::fs::read(tmp.path().join("exist.txt")).unwrap(),
            b"abcdefghij"
        );
        assert_eq!(
            std::fs::read(tmp.path().join("rename.txt")).unwrap(),
            b"OLD2"
        );
        assert_eq!(
            std::fs::read(tmp.path().join("rename (1).txt")).unwrap(),
            b"klmnopqrst"
        );
    }

    #[test]
    fn listfile_rejects_directories_oversize_and_invalid_utf8() {
        let tmp = tempfile::tempdir().unwrap();
        let err = super::expand_listfile_args(&[format!("@{}", tmp.path().display())]).unwrap_err();
        assert!(
            err.to_string().contains("not a regular file"),
            "unexpected error for directory: {err}"
        );

        let exact = tmp.path().join("exact.txt");
        std::fs::write(&exact, b"0123456789abcdef").unwrap();
        assert_eq!(
            super::read_listfile_bounded(exact.to_str().unwrap(), 16).unwrap(),
            "0123456789abcdef"
        );

        let over = tmp.path().join("over.txt");
        std::fs::write(&over, b"0123456789abcdefX").unwrap();
        let err = super::read_listfile_bounded(over.to_str().unwrap(), 16).unwrap_err();
        assert!(err.to_string().contains("safety limit"), "{err}");

        let bad_utf8 = tmp.path().join("bad_utf8.txt");
        std::fs::write(&bad_utf8, [0xffu8, 0xfe]).unwrap();
        let err = super::read_listfile_bounded(bad_utf8.to_str().unwrap(), 16).unwrap_err();
        assert!(err.to_string().contains("not valid UTF-8"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn listfile_rejects_fifo_and_dev_zero_without_blocking() {
        let dev_zero = Path::new("/dev/zero");
        if dev_zero.exists() {
            let err =
                super::expand_listfile_args(&[format!("@{}", dev_zero.display())]).unwrap_err();
            assert!(
                err.to_string().contains("not a regular file"),
                "unexpected error for /dev/zero: {err}"
            );
        }

        let tmp = tempfile::tempdir().unwrap();
        let fifo = tmp.path().join("pipe.list");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo should be available on unix");
        assert!(status.success(), "mkfifo failed with status {status}");
        let err = super::expand_listfile_args(&[format!("@{}", fifo.display())]).unwrap_err();
        assert!(
            err.to_string().contains("not a regular file"),
            "unexpected error for FIFO: {err}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn listfile_caps_zero_length_procfs_read() {
        let proc_stat = Path::new("/proc/self/stat");
        if proc_stat.exists() {
            let err = super::read_listfile_bounded(proc_stat.to_str().unwrap(), 4).unwrap_err();
            assert!(
                err.to_string().contains("safety limit"),
                "expected safety limit error for /proc/self/stat, got: {err}"
            );
        }
    }

    #[test]
    fn resolves_max_ratio_flags() {
        assert_eq!(super::resolve_max_ratio(250.0).unwrap(), Some(250.0));
        assert_eq!(super::resolve_max_ratio(0.0).unwrap(), None);
        assert_eq!(super::resolve_max_ratio(-5.0).unwrap(), None);
        assert_eq!(
            super::resolve_max_ratio(f64::INFINITY).unwrap(),
            Some(f64::INFINITY)
        );
        assert!(super::resolve_max_ratio(f64::NAN).is_err());
    }

    #[test]
    fn resolves_bench_bytes_bounds() {
        assert_eq!(super::resolve_bench_bytes(0).unwrap(), 1024 * 1024);
        assert_eq!(super::resolve_bench_bytes(1).unwrap(), 1024 * 1024);
        assert_eq!(super::resolve_bench_bytes(8).unwrap(), 8 * 1024 * 1024);
        assert_eq!(
            super::resolve_bench_bytes(super::MAX_BENCH_MB).unwrap(),
            super::MAX_BENCH_MB * 1024 * 1024
        );
        assert!(super::resolve_bench_bytes(super::MAX_BENCH_MB + 1).is_err());
        assert!(super::resolve_bench_bytes(usize::MAX).is_err());
    }

    #[test]
    fn validates_extract_mode_conflicts() {
        let entry = vec!["a.txt".to_string()];
        let excl = vec!["*.log".to_string()];

        assert!(super::validate_extract_mode(true, false, 0, &[], &[]).is_ok());
        assert!(super::validate_extract_mode(false, true, 0, &entry, &excl).is_ok());
        assert!(super::validate_extract_mode(false, false, 2, &entry, &excl).is_ok());

        let err = super::validate_extract_mode(true, false, 0, &entry, &[]).unwrap_err();
        assert!(err.to_string().contains("--recursive"), "{err}");
        assert!(super::validate_extract_mode(true, false, 0, &[], &excl).is_err());

        let err = super::validate_extract_mode(true, true, 0, &[], &[]).unwrap_err();
        assert!(err.to_string().contains("--stdout"), "{err}");
        let err = super::validate_extract_mode(false, true, 1, &[], &[]).unwrap_err();
        assert!(err.to_string().contains("--strip-components"), "{err}");
    }

    #[test]
    fn resolves_conflict_choice_for_tty_and_non_tty() {
        use super::ConflictChoice;

        assert!(matches!(
            super::resolve_conflict_choice(false, false, None, false, false),
            Ok(ConflictChoice::Skip)
        ));
        assert!(matches!(
            super::resolve_conflict_choice(false, false, None, true, false),
            Ok(ConflictChoice::Ask)
        ));
        assert!(matches!(
            super::resolve_conflict_choice(false, false, Some(ConflictChoice::Ask), true, false),
            Ok(ConflictChoice::Ask)
        ));
        let err = super::resolve_conflict_choice(
            false,
            false,
            Some(ConflictChoice::Ask),
            false,
            false,
        )
        .err()
        .expect("explicit --conflict ask must fail when non-TTY");
        assert!(err.to_string().contains("--conflict ask"), "{err}");
        assert!(matches!(
            super::resolve_conflict_choice(false, false, Some(ConflictChoice::Ask), false, true),
            Ok(ConflictChoice::Ask)
        ));
        assert!(matches!(
            super::resolve_conflict_choice(true, false, None, false, false),
            Ok(ConflictChoice::Overwrite)
        ));
        assert!(matches!(
            super::resolve_conflict_choice(false, true, None, true, false),
            Ok(ConflictChoice::Skip)
        ));
        assert!(matches!(
            super::resolve_conflict_choice(false, false, Some(ConflictChoice::Rename), false, false),
            Ok(ConflictChoice::Rename)
        ));
    }

    #[test]
    fn resolves_password_from_reader_bounds_and_line_endings() {
        let err = super::resolve_password_from_reader(b"".as_slice()).unwrap_err();
        assert!(err.to_string().contains("EOF"), "{err}");

        let err = super::resolve_password_from_reader(b"\n".as_slice()).unwrap_err();
        assert!(err.to_string().contains("empty"), "{err}");

        let err = super::resolve_password_from_reader(b"\r\n".as_slice()).unwrap_err();
        assert!(err.to_string().contains("empty"), "{err}");

        assert_eq!(
            super::resolve_password_from_reader(b"secret\n".as_slice()).unwrap(),
            "secret"
        );
        assert_eq!(
            super::resolve_password_from_reader(b"secret\r\n".as_slice()).unwrap(),
            "secret"
        );
        assert_eq!(
            super::resolve_password_from_reader(b"secret".as_slice()).unwrap(),
            "secret"
        );
        assert_eq!(
            super::resolve_password_from_reader(b"first\nsecond\n".as_slice()).unwrap(),
            "first"
        );
        assert_eq!(
            super::resolve_password_from_reader(b"secret\r\r\n".as_slice()).unwrap(),
            "secret\r"
        );

        let exact = vec![b'a'; super::MAX_PASSWORD_STDIN_BYTES];
        let exact_str = "a".repeat(super::MAX_PASSWORD_STDIN_BYTES);
        assert_eq!(
            super::resolve_password_from_reader(exact.as_slice()).unwrap(),
            exact_str
        );

        let mut exact_lf = exact.clone();
        exact_lf.push(b'\n');
        assert_eq!(
            super::resolve_password_from_reader(exact_lf.as_slice()).unwrap(),
            exact_str
        );

        let mut exact_crlf = exact.clone();
        exact_crlf.extend_from_slice(b"\r\n");
        assert_eq!(
            super::resolve_password_from_reader(exact_crlf.as_slice()).unwrap(),
            exact_str
        );

        let over = vec![b'a'; super::MAX_PASSWORD_STDIN_BYTES + 1];
        let err = super::resolve_password_from_reader(over.as_slice()).unwrap_err();
        assert!(err.to_string().contains("safety limit"), "{err}");

        let mut over_lf = over;
        over_lf.push(b'\n');
        let err = super::resolve_password_from_reader(over_lf.as_slice()).unwrap_err();
        assert!(err.to_string().contains("safety limit"), "{err}");

        let mut exact_lone_cr = exact.clone();
        exact_lone_cr.push(b'\r');
        let err = super::resolve_password_from_reader(exact_lone_cr.as_slice()).unwrap_err();
        assert!(err.to_string().contains("safety limit"), "{err}");

        let mut over_utf8 = exact;
        over_utf8.extend_from_slice("éé".as_bytes());
        let err = super::resolve_password_from_reader(over_utf8.as_slice()).unwrap_err();
        assert!(err.to_string().contains("safety limit"), "{err}");

        let err = super::resolve_password_from_reader(b"\xff\xfe\n".as_slice()).unwrap_err();
        assert!(err.to_string().contains("UTF-8"), "{err}");
    }

    #[test]
    fn check_extract_target_conflict_handles_missing_and_regular_paths() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("exists.txt"), b"data").unwrap();
        std::fs::create_dir(tmp.path().join("dir")).unwrap();

        assert!(!super::check_extract_target_conflict(tmp.path(), "missing.txt").unwrap());
        assert!(!super::check_extract_target_conflict(tmp.path(), "newdir/file.txt").unwrap());
        assert!(super::check_extract_target_conflict(tmp.path(), "exists.txt").unwrap());
        assert!(super::check_extract_target_conflict(tmp.path(), "dir").unwrap());
        assert!(super::check_extract_target_conflict(tmp.path(), "exists.txt/child.txt").is_err());
        assert!(super::check_extract_target_conflict(tmp.path(), "../escape.txt").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn check_extract_target_conflict_detects_dangling_and_parent_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret.txt"), b"nope").unwrap();
        std::fs::write(tmp.path().join("real.txt"), b"ok").unwrap();

        std::os::unix::fs::symlink(tmp.path().join("does_not_exist"), tmp.path().join("dangling"))
            .unwrap();
        std::os::unix::fs::symlink(tmp.path().join("real.txt"), tmp.path().join("link")).unwrap();
        std::os::unix::fs::symlink(outside.path(), tmp.path().join("sub_link")).unwrap();

        assert!(super::check_extract_target_conflict(tmp.path(), "dangling").unwrap());
        assert!(super::check_extract_target_conflict(tmp.path(), "dangling/").unwrap());
        assert!(super::check_extract_target_conflict(tmp.path(), "link").unwrap());
        assert!(super::check_extract_target_conflict(tmp.path(), "sub_link/secret.txt").is_err());
        assert!(super::check_extract_target_conflict(tmp.path(), "dangling/child.txt").is_err());
    }

    #[test]
    fn maps_preview_password_errors_to_encrypted_kind() {
        let ok = super::map_preview_result(Ok(b"fn main() {}\n".to_vec()), |data| {
            Ok(zipr_core::classify_preview("main.rs", data.len() as u64, &data, 1024))
        })
        .unwrap();
        assert!(!matches!(ok, zipr_core::PreviewKind::Encrypted));

        for err in [
            zipr_core::ZiprError::PasswordRequired,
            zipr_core::ZiprError::InvalidPassword,
        ] {
            let mapped = super::map_preview_result(
                Err::<Vec<u8>, _>(err),
                |_| unreachable!("error arm must map to PreviewKind::Encrypted"),
            )
            .unwrap();
            assert!(matches!(mapped, zipr_core::PreviewKind::Encrypted));
        }

        let other = super::map_preview_result(
            Err::<Vec<u8>, _>(zipr_core::ZiprError::CorruptHeader("boom".into())),
            |_| unreachable!("non-password error must propagate"),
        );
        assert!(other.is_err());
    }

    #[test]
    fn parses_setup_subcommand_aliases_and_flags() {
        use clap::{CommandFactory, Parser};

        match super::Cli::try_parse_from(["zipr", "setup"]).unwrap().command {
            super::Commands::Setup {
                no_context_menu,
                no_assoc,
                no_path,
                no_desktop,
                status,
                uninstall,
                json,
                yes,
            } => {
                assert!(!no_context_menu);
                assert!(!no_assoc);
                assert!(!no_path);
                assert!(!no_desktop);
                assert!(!status);
                assert!(!uninstall);
                assert!(!json);
                assert!(!yes);
            }
            _ => panic!("expected Setup subcommand"),
        }

        match super::Cli::try_parse_from([
            "zipr",
            "integrate",
            "--no-context-menu",
            "--no-assoc",
            "--no-path",
            "--no-desktop",
            "--json",
            "-y",
        ])
        .unwrap()
        .command
        {
            super::Commands::Setup {
                no_context_menu,
                no_assoc,
                no_path,
                no_desktop,
                status,
                uninstall,
                json,
                yes,
            } => {
                assert!(no_context_menu);
                assert!(no_assoc);
                assert!(no_path);
                assert!(no_desktop);
                assert!(!status);
                assert!(!uninstall);
                assert!(json);
                assert!(yes);
            }
            _ => panic!("expected Setup subcommand via integrate alias"),
        }

        match super::Cli::try_parse_from(["zipr", "install-integration", "--yes"])
            .unwrap()
            .command
        {
            super::Commands::Setup {
                no_context_menu,
                no_assoc,
                no_path,
                no_desktop,
                status,
                uninstall,
                json,
                yes,
            } => {
                assert!(!no_context_menu);
                assert!(!no_assoc);
                assert!(!no_path);
                assert!(!no_desktop);
                assert!(!status);
                assert!(!uninstall);
                assert!(!json);
                assert!(yes);
            }
            _ => panic!("expected Setup subcommand via install-integration alias"),
        }

        match super::Cli::try_parse_from(["zipr", "setup", "--status", "--json"])
            .unwrap()
            .command
        {
            super::Commands::Setup {
                status,
                uninstall,
                json,
                ..
            } => {
                assert!(status);
                assert!(!uninstall);
                assert!(json);
            }
            _ => panic!("expected Setup subcommand with --status"),
        }

        match super::Cli::try_parse_from(["zipr", "setup", "--uninstall", "--json", "-y"])
            .unwrap()
            .command
        {
            super::Commands::Setup {
                status,
                uninstall,
                json,
                yes,
                ..
            } => {
                assert!(!status);
                assert!(uninstall);
                assert!(json);
                assert!(yes);
            }
            _ => panic!("expected Setup subcommand with --uninstall"),
        }

        let conflicting_cases: &[&[&str]] = &[
            &["zipr", "setup", "--status", "--uninstall"],
            &["zipr", "setup", "--status", "--no-context-menu"],
            &["zipr", "setup", "--status", "--no-assoc"],
            &["zipr", "setup", "--status", "--no-path"],
            &["zipr", "setup", "--status", "--no-desktop"],
            &["zipr", "setup", "--uninstall", "--no-context-menu"],
            &["zipr", "setup", "--uninstall", "--no-assoc"],
            &["zipr", "setup", "--uninstall", "--no-path"],
            &["zipr", "setup", "--uninstall", "--no-desktop"],
        ];
        for bad_args in conflicting_cases {
            assert!(
                super::Cli::try_parse_from(bad_args.iter().copied()).is_err(),
                "expected conflict error for {bad_args:?}"
            );
        }

        let help = super::Cli::command().render_help().to_string();
        assert!(help.contains("zipr setup"));
        assert!(help.contains("zipr setup --status"));
        assert!(help.contains("zipr setup --uninstall"));
    }

    #[test]
    fn formats_integration_status_and_reports() {
        use std::path::PathBuf;

        let linux_status = zipr_core::IntegrationStatus {
            platform: "linux",
            context_menu: true,
            file_associations: false,
            desktop_entry: true,
            in_path: true,
            cli_path: Some(PathBuf::from("/home/user/.local/bin/zipr")),
            gui_path: None,
            details: vec!["Desktop entry: /tmp/zipr.desktop\x1b[31m".into()],
        };
        let rendered = super::format_integration_status(&linux_status);
        assert!(rendered.contains("linux"));
        assert!(rendered.contains("/home/user/.local/bin/zipr"));
        assert!(rendered.contains("not found"));
        assert!(rendered.contains("Context menu:      installed"));
        assert!(rendered.contains("File associations: not installed"));
        assert!(rendered.contains("Desktop entry:     installed"));
        assert!(rendered.contains("In PATH:           yes"));
        assert!(rendered.contains("Desktop entry: /tmp/zipr.desktop\\x1b[31m"));
        assert!(!rendered.contains('\x1b'));

        let windows_status = zipr_core::IntegrationStatus {
            platform: "windows",
            context_menu: false,
            file_associations: true,
            desktop_entry: false,
            in_path: false,
            cli_path: None,
            gui_path: Some(PathBuf::from("C:\\Tools\\zipr-gui.exe")),
            details: Vec::new(),
        };
        let win_rendered = super::format_integration_status(&windows_status);
        assert!(win_rendered.contains("Desktop entry:     n/a"));
        assert!(win_rendered.contains("In PATH:           no"));
        assert!(!win_rendered.contains("Details:"));

        let install_report = zipr_core::IntegrationReport {
            actions: vec!["Installed desktop entry".into()],
            warnings: vec!["update-desktop-database missing".into()],
            status: linux_status.clone(),
        };
        let install_text = super::format_integration_report(&install_report, false);
        assert!(install_text.contains("zipR OS integration complete"));
        assert!(install_text.contains("✓ Installed desktop entry"));
        assert!(install_text.contains("! update-desktop-database missing"));
        assert!(install_text.contains("Details:"));
        assert!(install_text.contains("zipr setup --status"));
        assert!(install_text.contains("zipr setup --uninstall"));

        let empty_install = zipr_core::IntegrationReport {
            actions: Vec::new(),
            warnings: Vec::new(),
            status: windows_status,
        };
        let empty_install_text = super::format_integration_report(&empty_install, false);
        assert!(empty_install_text.contains("(no changes applied)"));
        assert!(!empty_install_text.contains("Warnings:"));
        assert!(!empty_install_text.contains("Details:"));

        let uninstall_report = zipr_core::IntegrationReport {
            actions: vec!["Removed desktop entry".into()],
            warnings: vec!["manual step required".into()],
            status: linux_status,
        };
        let uninstall_text = super::format_integration_report(&uninstall_report, true);
        assert!(uninstall_text.contains("zipR OS integration removed"));
        assert!(uninstall_text.contains("✓ Removed desktop entry"));
        assert!(uninstall_text.contains("! manual step required"));
        assert!(!uninstall_text.contains("Undo anytime:"));

        let empty_uninstall = zipr_core::IntegrationReport {
            actions: Vec::new(),
            warnings: Vec::new(),
            status: uninstall_report.status,
        };
        let empty_uninstall_text = super::format_integration_report(&empty_uninstall, true);
        assert!(empty_uninstall_text.contains("(no integration artifacts were found)"));
    }
}

