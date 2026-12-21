# Changelog

All notable changes to **zipR** by **ARYAN007H**.

## `0.1.0` (Latest `main` — Waves 1–13)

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
