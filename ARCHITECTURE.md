# zipR Architecture

zipR is a modular 7-crate Rust workspace engineered for parallel throughput, bounded memory usage on low-end hardware, and safe extraction of untrusted archives.

Author: **ARYAN007H**

## Workspace Layout

1. **`zipr-core`**
   - `ArchiveSource`: Lock-free memory-mapped (`memmap2`) or streaming backing store.
   - `ArchiveContainer` trait: `list`, `read_entry_bytes`, `extract_to`, and zero-disk `verify_all` (with fast container-specific overrides).
   - `ExtractOptions`: `strip_components`, `ConflictPolicy` (`Ask`, `Skip`, `Overwrite`, `Rename`), `BombGuard` byte/file limits, optional entry filters, and permission/mtime restoration.
   - Safety layer: `sanitize_extract_path`, `verify_existing_dir_not_symlink`, `open_target_for_policy_checked`, `open_target_for_policy_atomic` / `create_atomic_temp_file` (atomic temp-file replacement for `ConflictPolicy::Overwrite`), Unix `O_NOFOLLOW`, descriptor-bound `fchmod`, BiDi control rejection (`U+061C`, `U+200E..U+200F`, `U+202A..U+202E`, `U+2066..U+2069`), reverse-depth symlink-safe `restore_dir_mtimes` (Unix + Windows `FILE_FLAG_BACKUP_SEMANTICS`), and partial-file cleanup on errors.
   - `SolidBlockCache` for single-pass solid archive reads without quadratic re-decompression.
   - `integration`: Zero-admin cross-platform OS integration (`apply_integration`, `remove_integration`, `integration_status`, `IntegrationConfig`, `discover_binaries`) supporting Linux (XDG `.desktop`, MIME XML, Dolphin/Nemo/Nautilus/Caja menus, PATH), macOS (Finder Quick Actions `.workflow` bundles, `lsregister`, PATH), and Windows (`HKCU\Software\Classes` cascaded `zipR` submenu, `RegisteredApplications`/`Capabilities`, PowerShell user `PATH`).

2. **`zipr-codecs`**
   - Codecs: `zlib-rs` (via `flate2`), `zstd` (including dictionary-aware `ZstdBulkCompressor` / `ZstdBulkDecompressor`), `lzma-rust2`, `bzip2`, `brotli`, `lz4_flex`, clean-room **LZX / XPRESS / LZMS / LZFSE / LZVN**, plus BCJ/Delta/LZW/SZDD filters.
   - Integrity & Crypto: `blake3` (plain + keyed), ECMA-182 CRC64, RFC 7693 BLAKE2sp, Argon2id (`derive_key_argon2id_params`, safe bounds `m=1 MiB..=128 MiB`, `t=1..=8`, `p=1..=4`, `m_cost_kib * t_cost <= 512 MiB-passes`, default `64 MiB` / `t=3` / `p=1` for `.zipr` v2), WinZip AES-256, RAR4 AES-128-CBC, and `XChaCha20-Poly1305` (with AAD support).
   - Memory safety: `MAX_PREALLOC_CAP = 64 MiB` for header-driven `Vec::with_capacity`, `MAX_DECOMPRESS_LIMIT = 2 GiB` for in-memory single-buffer helpers (including LZX/XPRESS/LZMS/LZFSE), LZMA mem limit `256 MiB`, LZMA2 dictionary clamped to `4 KiB..=128 MiB`.

3. **`zipr-format` (`.zipr` Container)**
   - **Plaintext v1**: 64-byte header `ZIPR\x01\x00`, footer `RPIZ\x01\x00`.
   - **Authenticated v2**: 64-byte header `ZIPR\x02\x00` (carrying Argon2id cost params), footer `RPIZ\x02\x00`, derived subkeys from Argon2id master key, keyed BLAKE3 chunk/file digests, full MAC verification, and XChaCha20-Poly1305 AEAD chunks and directory.
   - **Bounded Zstd Dictionary**: `FLAG_ZSTD_DICT = 0x04` trains a bounded dictionary (up to 64 KiB trained, 128 KiB stored, 256 KiB decode cap) for small `.zipr` payloads with a net-win savings gate (`--no-dict` disables).
   - **O(1) Tail Index & Bomb Caps**: Compact binary `ZDIR` directory index (`chunk_table` + `entry_table`) enables single-chunk tail-seek previews and parallel unique-chunk `verify_all` without touching disk; decompressed directory and single-chunk uncompressed lengths are capped at `64 MiB` (`MAX_ZIPR_DIR_BYTES`, `MAX_ZIPR_CHUNK_RAW_LEN`).

4. **`zipr-rar` (Clean-Room)**
   - Clean-room **RAR4** and **RAR5** parsers implemented from public specifications.
   - RAR4 supports Store (`m0`) and compressed methods (`m1..m5`) LZ/PPMd/VM filter decompression, solid chains, streaming `extract_to`/`verify_all`, and AES-128-CBC decryption.
   - RAR5 supports multi-volume/multi-file extraction, CRC32/BLAKE2sp verification, and constant-time single-pass PBKDF2-HMAC-SHA256 (`kdf_count <= 24`, including `kdf_count = 0` fix).

5. **`zipr-formats` (59 Formats + Pipelines)**
   - Multi-layer magic-byte detector covering **59 formats** (**10 full read+write, 49 extract-only, 0 identify-only**).
   - **`CompoundTarContainer`**: Single-pass `PrefixedReader` pipeline for `.tar.gz`, `.tar.xz`, `.tar.zst`, and `.tar.bz2`, spawning a bounded `flume::bounded(12)` background decode thread for streams >= 2 MiB (`--no-unwrap-tar` disables unwrapping).
   - **Container optimizations**: Cached `ZipArchive` + parallel Rayon CRC32 `verify_all` + WinZip AE-2 (AES-256) for ZIP; smart solid `COPY` / `BCJ_X86 + LZMA2` / `LZMA2` blocks, single-pass solid-block `verify_all`, AES-256 + header encryption, `NtTime`, and Unix mode bits for 7z; atomic zero-recompress archive mutation (`delete`/`rename`/`update`); full DIFAT + FAT + mini-FAT chain traversal (with cycle detection, 64-bit v4 sizes, and `MsiMiniChain` extraction) for CFB/MSI; real `record_size`, USA sector fixups, sparse runs, 65,536-record ceiling, and Win32/POSIX `$FILE_NAME` preference for NTFS; clean-room streaming parsers for `SquashFS v4`, `EXT2/3/4`, `XAR`, `VHD`, `VHDX`, `VDI`, `VMDK`, `QCOW2`, `DMG`, `CHM`, `WIM`, `CramFS`, `UDF`, `Android LP/AVB`, `UEFI FV`, `LVM2`, `HFS+`, `APFS`, and `NSIS`.
   - **Recursive extraction**: In-memory nested ZIP unwrap (`try_fast_unwrap_nested_zip`) guarded by `RecursiveGuard` (two-stage fingerprint + lazy BLAKE3 ancestor cycle detection, depth `<= 64`, files `<= 250,000`, bytes `<= 8 GiB`, nested archive inspection `<= 2 GiB`).

6. **`zipr-cli`**
   - Subcommands (with 7-Zip-style short aliases): `setup` (`integrate`/`install-integration`), `list` (`l`/`ls`), `extract` (`x`/`e`), `pack` (`a`/`add`/`c`), `preview` (`p`/`cat`), `verify` (`t`/`test`/`v`), `bench` (`b`), `formats` (`f`), `hash` (`h`), `delete` (`d`/`rm`), `rename` (`rn`/`mv`), `update` (`u`).
   - Global `--threads` control for low-RAM/low-end hardware, `--password-stdin` (capped at 4096 B), `--strip-components`, `--no-unwrap-tar`, `--no-dict`, `--stdout`, `--max-ratio`, `--conflict`, `-x`/`--exclude`, `-v`/`--volume-size`, `--ignore-errors`, `--no-encrypt-header`, `--identify`, bounded `@listfile` reads (capped at `16 MiB`), `bench --mb` cap (`1024 MiB`), `--level` across `zip`/`tar.zst`/`tar.gz`/`tar.xz`/`tar.bz2`, and per-file TTY conflict prompt (`[y]es / [n]o / [A]ll / [N]one / [r]ename / [R]ename all`).

7. **`zipr-app` (`zipr-gui`)**
   - Built with `gpui` + `gpui-component` using virtualized `uniform_list` rows.
   - All heavy I/O (extract, zero-disk `verify_all`, 4 MiB benchmark, directory navigation, entry preview with stale-selection guard and syntax-highlight caching, nested archive diving) runs asynchronously off the UI thread via `cx.spawn` + `cx.background_executor()`.
   - First-run OS integration & permissions modal (toggle right-click context menu, file associations, CLI `PATH`, desktop entry; persists choice in `IntegrationConfig`), top-bar **Setup** button, Command Palette entry, and headless `--setup`/`--uninstall` flags.
   - Supports unlocking header-encrypted archives, multi-entry extract selection, default extraction output `<archive_parent>/<stem>`, top-bar conflict toggle (`Skip`/`Overwrite`/`Rename`), live `Cmd/Ctrl+F` search, and `Cmd/Ctrl+K` command palette overlay.
