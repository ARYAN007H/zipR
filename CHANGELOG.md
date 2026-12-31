# Changelog

All notable changes to **zipR** by **ARYAN007H**.

## `0.2.1` (Dec 2026)

### Wave 3 Stability & Parser Hardening (`#125`–`#132`)
- **NTFS & Android Sparse (`#125` / `#117`)**: Skipped named NTFS Alternate Data Streams (ADS) and rejected truncated or inconsistent Android sparse images.
- **XAR, WIM & NSIS (`#126` / `#124`)**: Hardened XAR path limits, WIM open-time guards and zero-length entry handling, and NSIS parser bounds.
- **Compound TAR, Conflict Policy & Store ZIP (`#127` / `#118`)**: Drained `.tar.gz` trailers, fixed nested directory creation, enforced fallback `ConflictPolicy`, handled short-read skips, and fixed Store ZIP size accounting.
- **AVB, Android LP, UEFI & Atomic ZIP (`#128` / `#119`)**: Fixed AVB integer overflow, Android LP OOM/ratio/preview guards, UEFI LZMA/raw size caps, and atomic ZIP writes.
- **Compound TAR & 7z Solid Cap (`#129` / `#122`)**: Hardened compound-tar `dest_dir` handling, `.7z` verify/extract paths, and solid-block decompression caps.
- **APFS, CramFS, EXT & UDF (`#130` / `#120`)**: Hardened against DAG/symlink OOM, cross-entry bombs, 32-bit overflow, and preview issues.
- **RAR4 & RAR5 (`#131` / `#121`)**: Enforced solid-replay `BombGuard`, duplicate-target sequencing, RAR4 truncation/split/`LHD_LARGE` handling, and RAR5 short-LZSS/crypt/filter/preview fixes.
- **LVM2, CHM & DMG (`#132` / `#123`)**: Bounded LVM2 recursion/runs, guarded CHM/DMG decode, and fixed base64/PMGL/RAW/cast edge cases.

### Cross-Platform Native Packaging, Installers & Setup
- Added one-command desktop & CLI integration (`zipr setup`, `--no-path`, `--status`, `--uninstall`) plus a first-run permission modal in `zipr-app`.
- Added native installers and packaging scripts: Debian `.deb` (`packaging/linux/build_deb.sh`), macOS `arm64` `.dmg` app bundle (`packaging/macos/build_app.sh` + `Info.plist.template`), Windows `x64` Inno Setup wizard (`packaging/windows/zipr.iss`, per-user zero-UAC default), and one-command Windows PowerShell installer (`packaging/windows/install.ps1`).
- Updated `install.sh` to install `zipR.app` directly from the macOS `.dmg` (falling back to `.zip`), clear quarantine attributes best-effort, link `zipr` into `${INSTALL_DIR}`, and invoke `zipr setup` unless `ZIPR_NO_SETUP=1`.
- Added pure-stdlib brand icon assets (`packaging/zipr.svg`, `packaging/generate_icons.py` emitting multi-size `.ico`, `.png`, and macOS `.iconset`) and automated cross-platform release workflow (`.github/workflows/release.yml`).
- Bumped workspace version to `0.2.1` and refreshed `README.md`, `ARCHITECTURE.md`, `SECURITY.md`, `walkthrough.md`, `server.js`, and GitHub Pages (`docs/`, including `docs/data/benchmarks.json` from Release CI Run [`#52931701780`](https://github.com/ARYAN007H/zipR/actions/runs/52931701780)) with native download links, Unix/Windows install tabs, and verified `v0.2.1` benchmarks (`925.04×` solid tail seek, `8.57×` 400-file `.zip`, `5.58×` 1 GiB `.zip`, `5.07×` `.zipr` extract).

### Earlier Post-`v0.2.0` Hardening (`#83`–`#116`)

### Security, Crypto & Integrity
- Tightened `.zipr` v2 Argon2id header bounds (`m <= 128 MiB`, `t <= 8`, `p <= 4`, `m_cost_kib * t_cost <= 512 MiB-passes`), capped `.zipr` directory/chunk bombs at `64 MiB`, enforced full MAC verification, added atomic temp-file overwrites (`open_target_for_policy_atomic`), and rejected additional BiDi controls (`U+061C`, `U+200E`, `U+200F`) (#85 / #116).
- Fixed BLAKE2sp RFC 7693 `last_node` flag on leaf 7 (#87).
- Fixed WinZip AE-2 CRC handling, `.tar.gz` trailer verification, PAX key parsing, 7z empty `BombGuard` & size checks (#94 / #115), and real `.zipr` size reporting plus mmap page release & `BombLimits` in `verify`/`list` (#91).

### Codecs, Parsers & Mutation
- Fixed BCJ x86 Bra86 state, XPRESS-Huffman extended length ordering, LZMS LE16/x86 decoding, EOF overreads, Unix `.Z` truncation (#108 / #113), and LZFSE `bvx1` header/FseInStream/literal padding (#102).
- Hardened RAR bitstream EOF/vint handling, `rar29` filter/PPMd/Rar20/EOB/SubAllocator safety (#107 / #112), and RAR solid-chain dir-skip/stored-window & `BombGuard` conflict ordering (#95).
- Hardened SquashFS (layout dedup, bounded `block_sizes`/hops, early preview stop, #111), HFS+ (TN1150 offsets, repeated-extent `BombGuard`, preview cap, #109), NTFS sparse runs & IHEX/SWF/SZDD/FLV bounds + streaming `verify_all` (#98), sparse `packed_size` / streaming guards / UDF extent length / XAR size & hash (#96), and LVM2/CHM/DMG bounds (#83 / #89).
- Fixed recursive `strip_components`, depth-0 ratio guard, PAX linkpath/sparse handling, symlink-safe dir creation (#92 / #101), and directory/parent-prefix tracking in `mutate` rename collision checks (#99).

### CLI & Desktop App (`zipr-app`)
- Bounded `bench --mb` (`1024 MiB`), `--password-stdin` (`4096 B`), and `@listfile` reads (`16 MiB`); enforced `BombGuard` across `--conflict ask` passes; rejected unsupported flag combos; hardened conflict prompts & preview (#90, #104 / #114).
- Added unlock flow for CLI header-encrypted archives, async directory navigation & preview, extract selection, and syntax-highlight caching in `zipr-app` (#103 / #110).

## `0.2.0` (Waves 21–26 — Dec 2026)

### New Features, Formats & Compression Ratio
- **Wave 26 (`.zipr` Zstd Dictionary Training & `.7z` Smart Solid Groups)**: Added bounded Zstd dictionary training (`FLAG_ZSTD_DICT = 0x04`, net-win gate requiring `dict.len() + 4 KiB` and >=3% savings, encrypted inside v2 `ZDIR`, plus `--no-dict` CLI opt-out; `-52.3%` size on repetitive small JSON corpora). Rewrote `.7z` packing into smart solid blocks (`COPY` for incompressible data, `BCJ_X86 + LZMA2` for x86/x64 ELF/PE executables, `LZMA2` for general content) with lazy file descriptors and preserved AES-256 + header encryption.
- **Wave 25 (Roofline Performance Push)**: Added zero-copy Deflate paths, multi-threaded `.7z` encoding, pipelined `.zip`/`.tar.gz` extraction with CRC offload, and O(1) `.zipr` fast-tail preview.
- **Waves 22b–24b (Clean-Room Codecs & Streaming Disk/FS/Installer Parsers)**: Added clean-room **LZX**, **XPRESS**, **LZMS**, and **LZFSE/LZVN** codecs plus streaming parsers for **SquashFS v4**, **EXT2/3/4**, **XAR (`.pkg`)**, **VHDX**, **VMDK**, **DMG**, **CHM**, **WIM**, **CramFS**, **UDF**, **Android LP/AVB**, **UEFI FV**, **LVM2**, **HFS+**, **APFS**, and **NSIS**.
- **Wave 23a & 24b (Clean-Room RAR4 Decompression)**: Implemented full **RAR4 `m1..m5`** LZ/PPMd/filter decompression, solid chains, streaming `extract_to`/`verify_all`, and **RAR4 AES-128** decryption.
- **Waves 21–22a (Encryption, Mutation & Streaming `--stdout`)**: Added **WinZip AE-2 (AES-256)** and **7z AES-256** encryption, streaming **QCOW2/VDI/VHD**, zero-recompress atomic ZIP/TAR mutation (`delete`/`rename`/`update`), streaming `--stdout` (`write_entry_to`), RAR5 multi-volume verification, low-RAM `.zipr` packing, CLI/GUI parity, and zero-warning hardening.

### Updated CI Benchmarks & Pages
- Refreshed verified CI receipt to Run [`#51789246569`](https://github.com/ARYAN007H/zipR/actions/runs/51789246569) (`4f10845`, `Intel(R) Xeon(R) 6975P-C`, 4 vCPU, `zipr 0.2.0`, Waves 1–26): solid tail seek at **`2.2 ms` (`927.54×`)**, O(1) tail preview at **`0.002s` (`29.65×`)**, nested `.zip` unwrap at **`0.454s` (`23.53×`)**, `.zip` pack at **`0.071s` (`21.31×`)**, `.zipr` dedup pack at **`0.046s` (`11.24×`)**, `1.00 GiB .zip` at **`1,732.2 MiB/s` (`0.591s`, `5.56×`)**, and `1.00 GiB .tar` at **`7,292.5 MiB/s` (`0.140s`, `2.16×`)**.
- Updated GitHub Pages (`docs/index.html`) to the interactive zipper showcase with fixed proportional race lanes, verified `v0.2.0` benchmarks & caveats, and exact `10 full / 49 extract-only` format matrix.

## `0.1.0` (Waves 1–20)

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
