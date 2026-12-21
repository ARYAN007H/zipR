use std::path::PathBuf;
use std::time::Instant;

use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};
use zipr_codecs::run_live_benchmark;
use zipr_core::{
    ArchiveSource, CodecId, ConflictPolicy, ExtractOptions, FormatId, FormatSupport, PreviewKind,
    classify_preview, human_size,
};
use zipr_format::ZiprPackOptions;
use zipr_formats::{PackFormat, PackOptions, ZiprRegistry, detect_format, pack_directory_with_options};

#[derive(Parser)]
#[command(
    name = "zipr",
    version,
    about = "zipR — Ultra-fast parallel Rust archive manager (full 7-Zip parity + clean-room RAR4/RAR5 + .zipr)",
    after_help = "Quick aliases (7-Zip style):
  zipr x archive.zip              Extract into current directory (alias: e)
  zipr x archive.rar -o ./out     Extract into ./out
  zipr a ./folder backup.zip      Pack auto-detecting format from extension (aliases: add, c)
  zipr l archive.7z               List entries (alias: ls)
  zipr t archive.zipr             Verify integrity checksums (aliases: test, v)
  zipr p archive.zipr path/file   Preview an entry (alias: cat)
  zipr b                          Run codec benchmark
  zipr f                          List all supported formats"
)]
struct Cli {
    #[arg(long, global = true, help = "Limit worker threads (useful for low-RAM or low-end devices)")]
    threads: Option<usize>,
    #[command(subcommand)]
    command: Commands,
}

fn resolve_password(password: Option<String>, password_stdin: bool) -> Result<Option<String>> {
    if !password_stdin {
        return Ok(password);
    }
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    while line.ends_with(['\n', '\r']) {
        line.pop();
    }
    Ok(Some(line))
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
        }
    }
}

fn infer_out_format(dest: &std::path::Path) -> OutFormat {
    let lower = dest
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if lower.ends_with(".tar.zst") || lower.ends_with(".tzst") {
        OutFormat::TarZst
    } else if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
        OutFormat::TarGz
    } else if lower.ends_with(".tar.xz") || lower.ends_with(".txz") {
        OutFormat::TarXz
    } else if lower.ends_with(".tar.bz2") || lower.ends_with(".tbz2") {
        OutFormat::TarBz2
    } else if lower.ends_with(".zip") {
        OutFormat::Zip
    } else if lower.ends_with(".7z") {
        OutFormat::SevenZ
    } else if lower.ends_with(".tar") {
        OutFormat::Tar
    } else {
        OutFormat::Zipr
    }
}

fn build_pack_format(
    format: OutFormat,
    codec: ZiprCodecChoice,
    password: Option<String>,
    level: Option<u32>,
    no_dedup: bool,
) -> Result<PackFormat> {
    if password.is_some() && !matches!(format, OutFormat::Zipr) {
        anyhow::bail!(
            "password encryption is not yet supported when packing `{}` archives (only `zipr` supports encrypted packing); refusing to write an unencrypted archive",
            format.label()
        );
    }
    if !matches!(format, OutFormat::Zipr) && !matches!(codec, ZiprCodecChoice::Zstd) {
        eprintln!(
            "warning: --codec is only configurable for --format zipr; ignoring for `{}`",
            format.label()
        );
    }
    if matches!(format, OutFormat::SevenZ | OutFormat::Tar)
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
            password,
            ..Default::default()
        }),
        OutFormat::Zip => PackFormat::Zip(level.unwrap_or(6)),
        OutFormat::SevenZ => PackFormat::SevenZ,
        OutFormat::Tar => PackFormat::Tar,
        OutFormat::TarZst => PackFormat::TarZstd(level.unwrap_or(3)),
        OutFormat::TarGz => PackFormat::TarGz(level.unwrap_or(6)),
        OutFormat::TarXz => PackFormat::TarXz(level.unwrap_or(6)),
        OutFormat::TarBz2 => PackFormat::TarBz2(level.unwrap_or(6)),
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
        #[arg(value_name = "ENTRY", help = "Optional entry paths or directory prefixes to extract")]
        entries: Vec<String>,
    },
    /// Pack a file or directory into .zipr, .zip, .7z, .tar, .tar.zst, .tar.gz, .tar.xz, or .tar.bz2
    #[command(visible_aliases = ["a", "add", "c"])]
    Pack {
        source: PathBuf,
        dest: PathBuf,
        #[arg(short, long, value_enum, help = "Output format (auto-detected from destination extension; defaults to zipr)")]
        format: Option<OutFormat>,
        #[arg(long, value_enum, default_value = "zstd")]
        codec: ZiprCodecChoice,
        #[arg(short, long, conflicts_with = "password_stdin")]
        password: Option<String>,
        #[arg(long, help = "Read password from stdin instead of command-line args")]
        password_stdin: bool,
        #[arg(short, long, help = "Compression level (format-specific default if omitted)")]
        level: Option<u32>,
        #[arg(long)]
        no_dedup: bool,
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
    },
    /// Verify archive integrity checksums across all entries in parallel
    #[command(visible_aliases = ["t", "test", "v"])]
    Verify {
        archive: PathBuf,
        #[arg(short, long, conflicts_with = "password_stdin")]
        password: Option<String>,
        #[arg(long, help = "Read password from stdin instead of command-line args")]
        password_stdin: bool,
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
            entries,
        } => {
            use std::io::IsTerminal;
            let mut opts = ExtractOptions::new(&dest);
            opts.password = resolve_password(password, password_stdin)?;
            let chosen = if overwrite {
                ConflictChoice::Overwrite
            } else if skip_existing {
                ConflictChoice::Skip
            } else if let Some(c) = conflict {
                c
            } else if std::io::stdin().is_terminal() && std::io::stderr().is_terminal() {
                ConflictChoice::Ask
            } else {
                ConflictChoice::Skip
            };
            opts.conflict = match chosen {
                ConflictChoice::Overwrite => ConflictPolicy::Overwrite,
                ConflictChoice::Rename => ConflictPolicy::Rename,
                ConflictChoice::Skip => ConflictPolicy::Skip,
                ConflictChoice::Ask => ConflictPolicy::Skip,
            };
            opts.verify_checksums = !no_verify;
            opts.strip_components = strip_components;
            opts.bomb_limits.max_total_bytes = max_bytes;
            opts.bomb_limits.max_total_files = max_files;
            opts.bomb_limits.max_compression_ratio = if max_ratio > 0.0 {
                Some(max_ratio)
            } else {
                None
            };

            let summary = if recursive {
                let src = ArchiveSource::open_file(&archive)?;
                registry.extract_recursive(src, &opts, max_depth, None)?
            } else if !no_unwrap_tar && entries.is_empty() && chosen != ConflictChoice::Ask {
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
                if !entries.is_empty() {
                    let needles: Vec<String> = entries
                        .iter()
                        .map(|p| zipr_core::normalize_vfs_path(p))
                        .collect();
                    let matched: Vec<u64> = container
                        .entries()
                        .iter()
                        .filter(|e| {
                            needles.iter().any(|n| {
                                e.path == *n
                                    || e.path
                                        .strip_prefix(n.as_str())
                                        .is_some_and(|rest| rest.starts_with('/'))
                            })
                        })
                        .map(|e| e.id)
                        .collect();
                    if matched.is_empty() {
                        anyhow::bail!("no archive entries matched filter: {}", entries.join(", "));
                    }
                    opts.selected_ids = Some(matched);
                }
                if chosen == ConflictChoice::Ask
                    && std::io::stdin().is_terminal()
                    && std::io::stderr().is_terminal()
                {
                    use std::io::Write;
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
                        let exists = zipr_core::sanitize_extract_path(&dest, &eff_path)
                            .map(|p| p.exists())
                            .unwrap_or(false);
                        if !exists {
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

                    let mut total = zipr_core::ExtractSummary {
                        skipped: skip_ids.len() as u64,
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
                        let mut pass_opts = opts.clone();
                        pass_opts.conflict = policy;
                        pass_opts.selected_ids = Some(ids);
                        let s = container.extract_to(&pass_opts, None)?;
                        total.files_extracted += s.files_extracted;
                        total.dirs_created += s.dirs_created;
                        total.bytes_written += s.bytes_written;
                        total.skipped += s.skipped;
                    }
                    total.elapsed_ms = t_start.elapsed().as_millis() as u64;
                    total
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
            level,
            no_dedup,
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
            let password = resolve_password(password, password_stdin)?;
            let format = format.unwrap_or_else(|| infer_out_format(&dest));
            let fmt = build_pack_format(format, codec, password, level, no_dedup)?;
            let summary = pack_directory_with_options(
                &source,
                &dest,
                fmt,
                &PackOptions { ignore_errors },
            )?;
            for w in &summary.warnings {
                eprintln!("warning: {}", sanitize_terminal_text(w, false));
            }
            if summary.skipped_entries > 0 {
                eprintln!("Skipped {} entries during pack", summary.skipped_entries);
            }
            println!(
                "Packed {} files ({} -> {}) in {} ms",
                summary.files,
                human_size(summary.raw_bytes),
                human_size(summary.packed_bytes),
                summary.elapsed_ms
            );
        }
        Commands::Preview {
            archive,
            entry,
            password,
            password_stdin,
            max_bytes,
        } => {
            let password = resolve_password(password, password_stdin)?;
            let container = registry.open_path(&archive, password.as_deref())?;
            let found = container
                .entries()
                .iter()
                .find(|e| e.path == entry || e.name == entry)
                .ok_or_else(|| anyhow::anyhow!("Entry '{}' not found", sanitize_terminal_text(&entry, false)))?;
            let data = container.read_entry_bytes(found.id, password.as_deref(), Some(max_bytes))?;
            match classify_preview(&found.name, found.size, &data, max_bytes) {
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
        } => {
            let t0 = Instant::now();
            let password = resolve_password(password, password_stdin)?;
            let container = registry.open_path(&archive, password.as_deref())?;
            // Zero-disk verification: single-pass / parallel across container implementations.
            let (verified_files, verified_bytes) = container.verify_all(password.as_deref())?;
            println!(
                "Verified {} files ({}) with 0 checksum errors (in-memory, 0 bytes written to disk) in {} ms",
                verified_files,
                human_size(verified_bytes),
                t0.elapsed().as_millis()
            );
        }
        Commands::Bench { mb } => {
            println!("Running live SIMD codec benchmark ({mb} MiB payload)...");
            let rows = run_live_benchmark(mb.max(1) * 1024 * 1024)?;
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
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{OutFormat, ZiprCodecChoice, build_pack_format, sanitize_terminal_text};
    use zipr_formats::PackFormat;

    #[test]
    fn pack_rejects_password_for_non_zipr_formats() {
        for format in [
            OutFormat::Zip,
            OutFormat::SevenZ,
            OutFormat::Tar,
            OutFormat::TarZst,
            OutFormat::TarGz,
            OutFormat::TarXz,
            OutFormat::TarBz2,
        ] {
            for pw in [Some("secret".to_string()), Some(String::new())] {
                assert!(
                    build_pack_format(format, ZiprCodecChoice::Zstd, pw, Some(3), false).is_err(),
                    "must reject password for {:?}",
                    format.label()
                );
            }
        }
    }

    #[test]
    fn pack_accepts_password_for_zipr_and_none_for_all() {
        let zipr = build_pack_format(
            OutFormat::Zipr,
            ZiprCodecChoice::Zstd,
            Some("secret".into()),
            Some(3),
            false,
        )
        .unwrap();
        match zipr {
            PackFormat::Zipr(opts) => assert_eq!(opts.password.as_deref(), Some("secret")),
            _ => panic!("expected Zipr pack format"),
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
        ] {
            assert!(
                build_pack_format(format, ZiprCodecChoice::Lz4, None, Some(5), true).is_ok(),
                "must accept no password for {:?}",
                format.label()
            );
        }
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
}

