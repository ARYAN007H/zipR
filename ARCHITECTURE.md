# zipR Architecture

zipR is a modular 7-crate Rust workspace engineered for parallel throughput, bounded memory usage under tight cgroup limits, and safe extraction of untrusted archives.

Author: **ARYAN007H** · Verified `main` baseline: Run [`#50826532573`](https://github.com/ARYAN007H/zipR/actions/runs/50826532573) (`bd873c3`) & Low-RAM Cgroup Run [`#50825744917`](https://github.com/ARYAN007H/zipR/actions/runs/50825744917) (`36296c5`).

## Workspace Layout

1. **`zipr-core`**
   - `ArchiveSource`: Lock-free memory-mapped (`memmap2`) or streaming backing store with cached page size and `MADV_DONTNEED` advisory eviction (`should_drop_source_cache`).
   - `ArchiveContainer` trait: `list`, `read_entry_bytes`, `extract_to`, and zero-disk `verify_all` (with fast container-specific overrides).
   - **Low-RAM streaming primitives**:
     - `OutputCacheFlusher`: Pipelined Linux `sync_file_range` + `POSIX_FADV_DONTNEED` cache eviction that auto-tunes aggressively inside tight cgroup v2 memory budgets (`is_tight_memory_budget`).
     - `DropCacheBufWriter`: Wraps `BufWriter<File>` so userspace buffers flush before page-cache eviction.
     - `AdvisingSliceReader`: Streams compressed slices from mmap with page-aligned `MADV_DONTNEED` as data is consumed.
   - `OpenedTarget { file, path, created_new }`: Tracks whether a destination file was freshly created so bomb/checksum failures unlink only newly created partial files even under overwrite policies.
   - Safety layer: `sanitize_extract_path`, `verify_existing_dir_not_symlink`, `open_target_for_policy_with_path`, Unix `O_NOFOLLOW`, descriptor-bound `fchmod`, reverse-depth symlink-safe `restore_dir_mtimes` (Unix + Windows `FILE_FLAG_BACKUP_SEMANTICS`), and `SolidBlockCache`.

2. **`zipr-codecs`**
   - Codecs: `zlib-rs` (via `flate2`), `zstd`, `lzma-rust2`, `bzip2`, `brotli`, `lz4_flex`, plus BCJ/Delta/LZW/SZDD filters.
   - **`ZRL4` Raw LZ4 Blocks**: Non-frame raw LZ4 block format (`ZIPR_LZ4_BLOCK_MAGIC = b"ZRL4"`) eliminates frame headers, linked-block history buffers, and redundant XXH32 hashing for BLAKE3-authenticated `.zipr` chunks. Decompression validates both `MAX_DECOMPRESS_LIMIT` and the theoretical LZ4 expansion bound (`len * 256 + 4096`) *before* allocating `out`.
   - Integrity & Crypto: `blake3` (plain + keyed), ECMA-182 CRC64, RFC 7693 BLAKE2sp, Argon2id (`derive_key_argon2id_params`, bounded `1 MiB..=256 MiB`, default `64 MiB` for `.zipr` v2), WinZip AES-256 (AE-2) streaming cipher with `Drop` zeroization, AES-256 `.7z` encryption (`--no-encrypt-header`), and `XChaCha20-Poly1305` (with AAD support).
   - Memory safety: `MAX_PREALLOC_CAP = 64 MiB` for header-driven `Vec::with_capacity`, `MAX_DECOMPRESS_LIMIT = 2 GiB` for in-memory single-buffer helpers, LZMA mem limit `256 MiB`, LZMA2 dictionary clamped to `128 MiB`.

3. **`zipr-format` (`.zipr` Container)**
   - **Plaintext v1**: 64-byte header `ZIPR\x01\x00`, footer `RPIZ\x01\x00`.
   - **Authenticated v2**: 64-byte header `ZIPR\x02\x00` (carrying Argon2id cost params), footer `RPIZ\x02\x00`, derived subkeys from Argon2id master key, keyed BLAKE3 chunk/file digests, and XChaCha20-Poly1305 AEAD chunks and directory.
   - **Parallel Pipelines & O(1) Tail Index**: Compact binary `ZDIR` directory index (`chunk_table` + `entry_table`) enables single-chunk tail-seek previews, zero-copy `Store` chunks, parallel multi-chunk extraction with single-pass `file_blake3` and `OutputCacheFlusher`, and parallel unique-chunk zero-disk `verify_all`.

4. **`zipr-rar` (Clean-Room)**
   - Clean-room **RAR4** and **RAR5** parsers implemented strictly from public specifications.
   - RAR5 supports multi-file extraction, CRC32/BLAKE2sp verification, and constant-time single-pass PBKDF2-HMAC-SHA256 (`kdf_count <= 24`, including `kdf_count = 0`).
   - RAR4 supports Store (`m0`); compressed methods (`m1..m5`) return explicit unsupported errors rather than emitting corrupt output.

5. **`zipr-formats` (59 Formats: 10 Full · 32 Extract-only · 17 Identify-only)**
   - Multi-layer magic-byte detector synced with `docs/data/formats.json`:
     - **Full (10)**: `Zipr`, `SevenZ` (with AES-256 + header encryption), `Zip` (parallel Deflate + WinZip AES-256 AE-2), `Tar`, `Gzip`, `Zstd`, plus single-stream read/write `Xz`, `Bzip2`, `Brotli`, `Lz4`.
     - **Extract-only (32)**: Single-stream codecs (`Lzma`, `CompressZ`, `Base64`), `Split` (`.001+` auto-routing & `-v` creation), `Rar4` (`m0`), `Rar5`, installers/packages (`Cab`, `MsiCom`/`CFB` with full DIFAT+FAT+mini-FAT & 64-bit v4 sizes, `Ar`, `Deb`, `Rpm`, `Cpio`, `Arj`, `Lzh`, `Mslz`), binaries (`Ihex`, `Swf`, `Flv`, `Elf`, `Pe`, `MachO`, `Mub`), and streaming disk/fs images (`Sparse`, `Iso`, `Gpt`, `Mbr`, `Apm`, `Fat`, `Ntfs` with real `record_size` + USA fixups, Fixed & Dynamic `Vhd`, `Qcow2`, `Vdi`).
     - **Identify-only (17)**: `Wim`, `Chm`, `Nsis`, `Xar`, `Dmg`, `Udf`, `Ext`, `Hfs`, `Apfs`, `SquashFs`, `CramFs`, `Vhdx`, `Vmdk`, `Uefi`, `Avb`, `Lvm`, `Lp`.
   - **Streaming `DiskImageContainer::extract_to`**: Handles QCOW2 v2/v3 (with `incompatible_features` & alignment checks), VDI v1.1, Dynamic & Fixed VHD, and Android Sparse with a `256 MiB` in-memory cap, `64 GiB` virtual ceiling, `BombGuard`, and `cancel_flag`.
   - **Safe Archive Mutation (`mutate.rs`)**: `delete`, `rename`, and `update` via streaming staging, atomic `create_new` reservation, and explicit symlink refusal.
   - **`CompoundTarContainer`**: Single-pass `PrefixedReader` pipeline for `.tar.gz`, `.tar.xz`, `.tar.zst`, and `.tar.bz2`, spawning a bounded `flume::bounded(8)` background decode thread for streams >= 2 MiB (`--no-unwrap-tar` disables unwrapping).
   - **Parallel `.zip`**: Cached `ZipArchive` + Rayon CRC32 `verify_all`, parallel 1 MiB independent-block Deflate writer (with O(1)-RAM streaming WinZip AES-256 AE-2 option), and `AdvisingSliceReader` + `DropCacheBufWriter` streaming extract path.
   - **Recursive extraction**: In-memory nested ZIP unwrap (`try_fast_unwrap_nested_zip`) guarded by `RecursiveGuard` (per-branch BLAKE3 ancestor cycle detection, depth/file/byte ceilings).

6. **`zipr-cli`**
   - Subcommands with 7-Zip-style aliases: `list` (`l`/`ls`), `extract` (`x`/`e`), `pack` (`a`/`add`/`c`), `preview` (`p`/`cat`), `verify` (`t`/`test`/`v`), `hash` (`h`), `delete`/`rename`/`update`, `bench` (`b`), `formats` (`f`).
   - Extension-based format auto-detection, swapped-argument hint on `zipr a`, `after_help` alias guide, global `--threads`, `--password-stdin`, `--no-encrypt-header`, `-x`/`--exclude` globs, `-v` volume splits + `.001+` auto-routing, `@listfile` (`16 MiB` cap), `--stdout`, `--strip-components`, `--no-unwrap-tar`, `--max-ratio` (default bomb cap, `0` to disable), `--level` across `zip`/`tar.zst`/`tar.gz`/`tar.xz`/`tar.bz2`, and per-file TTY conflict prompt (`[y/n/A/N/r/R]`).

7. **`zipr-app` (`zipr-gui`)**
   - Built with `gpui` + `gpui-component` using virtualized `uniform_list` rows.
   - Off-thread `cx.spawn` + `background_executor()` execution for extract, zero-disk `verify_all`, 4 MiB benchmark, preview (with stale-selection guard), nested archive diving, multi-select, cancel, and zeroized password modal.
   - Clickable `NAME`, `SIZE`, `PACKED`, and `CODEC` sort headers, `<archive_parent>/<stem>` default extract dir, top-bar conflict toggle, green verified/extracted status highlighting, live `Cmd/Ctrl+F` search, and `Cmd/Ctrl+K` command palette.
