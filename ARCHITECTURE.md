# zipR Architecture

zipR is a modular 7-crate Rust workspace engineered for parallel throughput, bounded memory usage on low-end hardware, and safe extraction of untrusted archives.

Author: **ARYAN007H**

## Workspace Layout

1. **`zipr-core`**
   - `ArchiveSource`: Lock-free memory-mapped (`memmap2`) or streaming backing store.
   - `ArchiveContainer` trait: `list`, `read_entry_bytes`, `extract_to`, and zero-disk `verify_all` (with fast container-specific overrides).
   - `ExtractOptions`: `strip_components`, `ConflictPolicy` (`Ask`, `Skip`, `Overwrite`, `Rename`), `BombGuard` byte/file limits, optional entry filters, and permission/mtime restoration.
   - Safety layer: `sanitize_extract_path`, `verify_existing_dir_not_symlink`, `open_target_for_policy_with_path`, Unix `O_NOFOLLOW`, descriptor-bound `fchmod`, reverse-depth symlink-safe `restore_dir_mtimes` (Unix + Windows `FILE_FLAG_BACKUP_SEMANTICS`), and partial-file cleanup on errors.
   - `SolidBlockCache` for single-pass solid archive reads without quadratic re-decompression.

2. **`zipr-codecs`**
   - Codecs: `zlib-rs` (via `flate2`), `zstd`, `lzma-rust2`, `bzip2`, `brotli`, `lz4_flex`, plus BCJ/Delta/LZW/SZDD filters.
   - Integrity & Crypto: `blake3` (plain + keyed), ECMA-182 CRC64, RFC 7693 BLAKE2sp, Argon2id (`derive_key_argon2id_params`, safe bounds `1 MiB..=256 MiB`, default `64 MiB` for `.zipr` v2), and `XChaCha20-Poly1305` (with AAD support).
   - Memory safety: `MAX_PREALLOC_CAP = 64 MiB` for header-driven `Vec::with_capacity`, `MAX_DECOMPRESS_LIMIT = 2 GiB` for in-memory single-buffer helpers, LZMA mem limit `256 MiB`, LZMA2 dictionary clamped to `128 MiB`.

3. **`zipr-format` (`.zipr` Container)**
   - **Plaintext v1**: 64-byte header `ZIPR\x01\x00`, footer `RPIZ\x01\x00`.
   - **Authenticated v2**: 64-byte header `ZIPR\x02\x00` (carrying Argon2id cost params), footer `RPIZ\x02\x00`, derived subkeys from Argon2id master key, keyed BLAKE3 chunk/file digests, and XChaCha20-Poly1305 AEAD chunks and directory.
   - **O(1) Tail Index**: Compact binary `ZDIR` directory index (`chunk_table` + `entry_table`) enables single-chunk tail-seek previews and parallel unique-chunk `verify_all` without touching disk.

4. **`zipr-rar` (Clean-Room)**
   - Clean-room **RAR4** and **RAR5** parsers implemented from public specifications.
   - RAR5 supports multi-file extraction, CRC32/BLAKE2sp verification, and constant-time single-pass PBKDF2-HMAC-SHA256 (`kdf_count <= 24`, including `kdf_count = 0` fix).
   - RAR4 currently supports Store (`m0`); compressed methods (`m1..m5`) return explicit errors rather than guessing or emitting corrupt output.

5. **`zipr-formats` (59 Formats + Pipelines)**
   - Multi-layer magic-byte detector identifying 59 formats (40 extractable, 19 identify-only).
   - **`CompoundTarContainer`**: Single-pass `PrefixedReader` pipeline for `.tar.gz`, `.tar.xz`, `.tar.zst`, and `.tar.bz2`, spawning a bounded `flume::bounded(8)` background decode thread for streams >= 2 MiB (`--no-unwrap-tar` disables unwrapping).
   - **Container optimizations**: Cached `ZipArchive` + parallel Rayon CRC32 `verify_all` for ZIP; single-pass solid-block `verify_all`, `NtTime`, and Unix mode bits for 7z; full DIFAT + FAT + mini-FAT chain traversal (with cycle detection, 64-bit v4 sizes, and `MsiMiniChain` extraction) for CFB/MSI; real `record_size`, USA sector fixups, 65,536-record ceiling, and Win32/POSIX `$FILE_NAME` preference for NTFS; fixed LZH magic, tightened ARJ checks, and validated Android sparse headers.
   - **Recursive extraction**: In-memory nested ZIP unwrap (`try_fast_unwrap_nested_zip`) guarded by `RecursiveGuard` (per-branch BLAKE3 ancestor cycle detection, depth/file/byte ceilings).

6. **`zipr-cli`**
   - Subcommands: `list`, `extract`, `pack`, `preview`, `verify`, `bench`, `formats`.
   - Global `--threads` control for low-RAM/low-end hardware, `--password-stdin`, `--strip-components`, `--no-unwrap-tar`, entry path/prefix filters, `--level` wired across `zip`/`tar.zst`/`tar.gz`/`tar.xz`/`tar.bz2`, and per-file TTY conflict prompt (`[y]es / [n]o / [A]ll / [N]one / [r]ename / [R]ename all`).

7. **`zipr-app` (`zipr-gui`)**
   - Built with `gpui` + `gpui-component` using virtualized `uniform_list` rows.
   - All heavy I/O (extract, zero-disk `verify_all`, 4 MiB benchmark, entry preview with stale-selection guard, nested archive diving) runs asynchronously off the UI thread via `cx.spawn` + `cx.background_executor()`.
   - Defaults extraction output to `<archive_parent>/<stem>` with top-bar conflict toggle (`Skip`/`Overwrite`/`Rename`), live `Cmd/Ctrl+F` search, and `Cmd/Ctrl+K` command palette overlay.
