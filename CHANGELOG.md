# Changelog

All notable changes to **zipR** by **ARYAN007H**.

## `0.1.0` (Latest `main` — Waves 1–20)

### Recent Highlights (Waves 15–20)
- **Wave 20 (Low-RAM Output Cache & Streaming Input Advise)**: Added pipelined Linux `OutputCacheFlusher` (`sync_file_range` + `POSIX_FADV_DONTNEED`, auto-tuning aggressively inside tight cgroup v2 memory limits) + `DropCacheBufWriter` + `AdvisingSliceReader` for streaming compressed `.zip` entries + cached `page_size`, keeping both input `mmap` and dirty output cache bounded under strict `MemoryMax=128M, MemorySwapMax=0` limits with zero overhead on normal 1 GiB workloads. Added CLI `after_help` alias guide and swapped-argument hint on `zipr a`.
- **Wave 19 (SSD-Speed Parallel Pipelines & 7-Zip-Style CLI Aliases)**: Added parallel 1 MiB independent-block Deflate for large `.zip` files (fixed 1 MiB/batch `spare_pool` leak, dropping `RssAnon` `335.1 → 14.9 MiB`), parallel multi-chunk `.zipr` extraction with single-pass `file_blake3` (`2.50 GiB` JSONL extract `7.83s → 2.36s` / `1,086.5 MiB/s`), zero-copy `Store` chunks, page-aligned `MADV_DONTNEED`, and short aliases (`x`/`e`, `a`/`add`/`c`, `l`/`ls`, `t`/`test`/`v`, `p`/`cat`, `b`, `f`) with extension-based format auto-detection.
- **Wave 18 (Zip-Bomb Hardening & `ZRL4` Raw LZ4 Blocks)**: Blocked recursive `42.zip` bombs (0 bytes written), cleaned up newly created partial bomb files even under `-y`, added `--max-ratio 0` guidance, and introduced `ZRL4` raw LZ4 block chunks in `.zipr` (`5.8×` faster JSON extract vs legacy frame format).
- **Waves 15–17 (Syscall/Cache Speedups, Split Volumes & Fuzzing)**: Eliminated `ConflictPolicy::Skip` `statx` probes + Linux `fchmod`, parallelized 3,000-file `.tar` extraction (`0.127s → 0.058s`), added 32 MiB shared-chunk pre-decode cache, zero-copy mmap `Store`, multi-volume `.001+` split assembly, honest RAR4 `m1..m5` diagnostics, and standalone `fuzz/` targets.

## `0.1.0` (Waves 1–13)

### New Features & Performance
- **Zero-disk `verify_all`**: Added container-specific streaming/parallel integrity verification across `CompoundTarContainer`, `SingleStreamContainer`, `TarContainer`, `ZipContainer` (Rayon CRC32 + cached `ZipArchive`), `SevenZContainer` (single-pass per solid block), and `ZiprContainer` (parallel unique-chunk AEAD/BLAKE3 + multi-chunk file BLAKE3).
- **Single-pass `CompoundTarContainer`**: Unified `.tar.gz`, `.tar.xz`, `.tar.zst`, and `.tar.bz2` streaming extraction with `PrefixedReader`, bounded `flume::bounded(8)` background decode thread (>= 2 MiB), symlink-safe directory cache, `BombGuard`, permissions, mtimes, and `--no-unwrap-tar`.
- **`.zipr` v2 Authenticated Encryption**: Added `ZIPR\x02\x00`/`RPIZ\x02\x00` with Argon2id (default 64 MiB, header-stored params bounded 1–256 MiB), derived subkeys, keyed BLAKE3, and XChaCha20-Poly1305 AEAD.
- **Expanded CLI & Low-RAM Controls**: Added `--threads`, `--password-stdin`, `--strip-components`, `--no-unwrap-tar`, entry filters, `--format tar.xz` / `tar.bz2`, working `-l`/`--level` across `zip`, `tar.zst`, `tar.gz`, `tar.xz`, and `tar.bz2`, plus per-file TTY conflict prompts (`[y/n/A/N/r/R]`).
- **Format & Metadata Accuracy**:
  - Full CFB/MSI DIFAT + FAT + mini-FAT chain traversal with cycle detection, 64-bit v4 stream sizes, `MsiMiniChain` extraction, and removal of the 1,024-entry cap.
  - NTFS parser reads true `record_size`, applies USA sector fixups, raises record limit to 65,536, and prefers Win32/POSIX `$FILE_NAME` over DOS 8.3 names.
  - Fixed LZH magic detection, tightened ARJ validation, and validated Android sparse headers.
  - Added reverse-depth symlink-safe `restore_dir_mtimes` (Unix + Windows `FILE_FLAG_BACKUP_SEMANTICS`), 7z `NtTime` parsing, and Unix extension mode bits (`0x8000`).
- **Async GPUI Desktop Workbench (`zipr-app`)**: Moved extract, verify, 4 MiB benchmark, preview (with stale-selection guard), and nested diving off the UI thread; replaced temp extract path with `<archive_parent>/<stem>`; added conflict toggle, `Verify` button, live `Cmd/Ctrl+F` search, and `Cmd/Ctrl+K` command palette.
- **Real-Tool Interop CI Suite**: Added `scripts/interop_test.sh` verifying zipR end-to-end against real `zip`, `unzip`, `tar`, `gzip`, `xz`, `zstd`, `bzip2`, `7z`, and `rar` (RAR5).

### Security & Hardening
- Safe `ConflictPolicy::Skip` default, OS-gated attributes, Windows mtime restoration, and `open_target_for_policy_with_path` across ZIP Store & Deflate <= 2 MiB paths.
- Partial-file cleanup on failed/interrupted extractions and symlink-safe `fallback_dirs`.
- Path sanitization blocking Zip Slip (`..`), leading roots, drive/UNC prefixes, NTFS ADS (`:`), control bytes, Unicode BiDi overrides, and Windows reserved device names.
- Header pre-allocations capped at `64 MiB`, in-memory single-buffer decode capped at `2 GiB`, LZMA mem limit `256 MiB`, LZMA2 dictionary clamped to `128 MiB`, Argon2id capped at `256 MiB`, and RAR5 `kdf_count <= 24`.
- Recursive bomb & quine defense via `RecursiveGuard` (per-branch BLAKE3 cycle detection, depth/file/byte limits).
- Terminal escape neutralization in `zipr list` and `zipr preview`.

### Benchmarks & Docs
- Updated verified CI receipt to Run [`#50701470139`](https://github.com/ARYAN007H/zipR/actions/runs/50701470139) (`111bdaa`, `AMD EPYC 9V45`, 4 vCPU): `1.00 GiB .tar` at **`7,820.7 MiB/s` (`0.131s`)**, `1.00 GiB .zip` at **`2,577.5 MiB/s` (`0.397s`)**, `solid_random_seek_100x` at **`3.3 ms` (`460.42×`)**.
- Refreshed `README.md`, `ARCHITECTURE.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `walkthrough.md`, and the GitHub Pages site (`docs/`).
