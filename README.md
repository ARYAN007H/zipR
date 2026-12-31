# zipR

High-speed, parallel archive engine and desktop workbench built in **Rust + GPUI** by **ARYAN007H**.

<p align="center">
  <img src="./docs/assets/zipr-terminal-demo.gif" alt="zipR v0.2.1 terminal workflow: pack with Zstd dictionary, list, zero-disk verify, preview, and extract" width="760" />
</p>

<p align="center">
  <img src="./docs/assets/zipr-bench-demo.gif" alt="zipR v0.2.1 live SIMD codec benchmark and 59-format matrix" width="760" />
</p>

## Install (`v0.2.1`)

### One-command install (SHA-256 verified, installs CLI + GUI)

**Linux (`x86_64`) & macOS (`arm64`):**

```sh
curl -fsSL https://raw.githubusercontent.com/ARYAN007H/zipR/main/install.sh | sh
```

- On macOS, installs `zipR.app` from the `.dmg` into `/Applications` (or `~/Applications`), links `zipr` into `~/.local/bin`, and clears quarantine metadata best-effort (falling back to `.zip` if needed).
- Supports `ZIPR_VERSION=v0.2.1`, `ZIPR_INSTALL_DIR=/custom/bin`, and `ZIPR_NO_SETUP=1`.

**Windows (`x86_64`, PowerShell, zero UAC):**

```powershell
irm https://raw.githubusercontent.com/ARYAN007H/zipR/main/packaging/windows/install.ps1 | iex
```

- Extracts to `%LOCALAPPDATA%\Programs\zipR`, creates a Start Menu shortcut, verifies SHA-256, and runs `zipr.exe setup` (unless `$env:ZIPR_NO_SETUP = '1'`).
- Supports `$env:ZIPR_VERSION = 'v0.2.1'` and `$env:ZIPR_INSTALL_DIR`.

### Native installers & portable downloads

Download directly from the [`v0.2.1` GitHub Release](https://github.com/ARYAN007H/zipR/releases/tag/v0.2.1):

| Platform | Native installer | Portable archive |
| --- | --- | --- |
| **Linux (`x86_64`)** | `zipr_0.2.1_amd64.deb` | `zipr-x86_64-unknown-linux-gnu.zip` |
| **macOS (`arm64`)** | `zipR-0.2.1-arm64.dmg` | `zipr-aarch64-apple-darwin.zip` |
| **Windows (`x86_64`)** | `zipR-0.2.1-x64-setup.exe` | `zipr-x86_64-pc-windows-msvc.zip` |

Verify every download against `SHA256SUMS.txt` on the release page.

### One-command desktop & shell integration

```bash
zipr setup               # Register file associations, context menu, and PATH
zipr setup --no-path     # Register desktop integration without modifying PATH
zipr setup --status      # Inspect current registration state
zipr setup --uninstall   # Cleanly remove desktop integration and PATH entry
```

## Architecture

zipR is organized as a 7-crate Rust workspace:

- `zipr-core`: Memory-mapped `ArchiveSource`, `VfsEntry`, `ArchiveContainer` (including zero-disk `verify_all`), parallel `extract_to` with symlink-safe pre-deduplicated directory creation, `SolidBlockCache`, `BombGuard`, Zip-Slip/BiDi/ADS/reserved-name path sanitization, OS-gated metadata restoration (including reverse-depth directory `mtime`s), preview classification, and zero-admin cross-platform OS integration (`integration.rs`).
- `zipr-codecs`: SIMD `zlib-rs` (via `flate2`), `zstd` (including dictionary-aware bulk contexts), `lzma-rust2`, `bzip2`, `brotli`, `lz4_flex`, clean-room **LZX / XPRESS / LZMS / LZFSE / LZVN**, BCJ/Delta/LZW/SZDD filters, BLAKE3 (plain and keyed), ECMA-182 CRC64, RFC 7693 BLAKE2sp, Argon2id (bounded 1–128 MiB, `t <= 8`, `p <= 4`, work `<= 512 MiB`-passes), and XChaCha20-Poly1305 AEAD.
- `zipr-format`: Native `.zipr` chunk-indexed container format with an O(1) tail directory (`ZIPR\x01\x00`/`RPIZ\x01\x00` plaintext v1, and `ZIPR\x02\x00`/`RPIZ\x02\x00` authenticated v2 using Argon2id subkeys, keyed BLAKE3, and XChaCha20-Poly1305 AAD), bounded Zstd dictionary training (`FLAG_ZSTD_DICT`, opt-out via `--no-dict`), 64 MiB directory/chunk decompression caps, full MAC verification, atomic writes, parallel chunk compression, deduplication, and zero-disk unique-chunk verification.
- `zipr-rar`: Clean-room **RAR4** (`m0..m5` LZ/PPMd/filter decompression, solid chains, AES-128) and **RAR5** parser/extractor written strictly from public format specifications.
- `zipr-formats`: Multi-layer format detector and container implementations covering **59 formats** (10 full read+write, 49 extract-only, 0 identify-only), including:
  - ZIP (O(1) pre-indexed offset table + parallel Rayon `verify_all` + WinZip AE-2 encryption), 7z (smart solid `COPY` / `BCJ_X86 + LZMA2` / `LZMA2` blocks, AES-256 encryption, `NtTime` & Unix mode bits), TAR, atomic zero-recompress archive mutation (`delete`/`rename`/`update`), and single-pass pipelined `CompoundTarContainer` (`.tar.gz`, `.tar.xz`, `.tar.zst`, `.tar.bz2`, bounded background decode thread for streams >= 2 MiB).
  - Single-stream codecs (`XZ`/multi-stream, `LZMA`, `GZ`, `BZ2`, `ZSTD`, `BR`, `LZ4`, `.Z`).
  - Installers & packages (`CAB`, `CFB`/`MSI` with full DIFAT + FAT + mini-FAT traversal and 64-bit v4 sizes, `AR`/`DEB`, `RPM`, `CPIO`, `ARJ`, `LZH`, `MSLZ`, `CHM`, `WIM`, `XAR`, `NSIS`).
  - Disk images, filesystems & binaries (`ISO-9660+Joliet`, `UDF`, `Android Sparse/LP/AVB`, `SquashFS v4`, `CramFS`, `EXT2/3/4`, `HFS+`, `APFS`, `LVM2`, `UEFI FV`, `DMG`, `VHD`, `VHDX`, `VDI`, `VMDK`, `QCOW2`, `NTFS` with USA fixups and Win32/POSIX names, `ELF`, `PE`, `Mach-O`, `MUB`, `IHEX`, `SWF`, `FLV`).
- `zipr-cli`: High-throughput CLI (`setup`, `list`, `extract`, `pack`, `preview`, `verify`, `bench`, `formats`, `hash`, `delete`, `rename`, `update`).
- `zipr-app`: Dark Obsidian **GPUI** desktop workbench (`zipr-gui`) with first-run OS integration/permissions modal (right-click context menus, file associations, CLI `PATH`, desktop entry), `--setup`/`--uninstall` flags, off-thread `cx.spawn` + `background_executor` extraction/navigation/preview, unlock flow for header-encrypted archives, zero-disk `verify_all`, preview (with stale-selection guard and syntax-highlight caching), extract selection, nested archive diving, default sibling extract dir (`<parent>/<stem>`), conflict toggle (`Skip`/`Overwrite`/`Rename`), live `Cmd/Ctrl+F` search, and `Cmd/Ctrl+K` command palette.

## CLI Usage

```bash
# 7-Zip-style short aliases work everywhere (full subcommand names also work)
zipr x archive.zip                                 # Extract into current dir (aliases: extract, e)
zipr x archive.rar -o ./out                        # Extract into ./out
zipr a ./folder backup.zip                         # Pack; format auto-detected from extension (aliases: pack, add, c)
zipr a ./folder release.tar.xz -l 6                # Auto-detects tar.xz and applies level 6
zipr a ./folder out.zipr --codec zstd              # Pack .zipr (BLAKE3 dedup + Zstd or LZ4 ZRL4)
zipr u backup.zip ./new_files                      # Add/replace entries atomically (alias: update)
zipr d backup.zip '*.log'                          # Delete entries by path or glob (alias: rm)
zipr rn backup.zip old new                         # Rename an entry or directory prefix (alias: mv)
zipr l archive.7z                                  # List entries (aliases: list, ls)
zipr t archive.zip                                 # Zero-disk integrity verify (aliases: verify, test, v)
zipr p backup.zipr path/to/file.txt                # Instant entry preview (aliases: preview, cat)
zipr h file_or_dir                                 # Checksums: CRC32/CRC64/SHA-1/SHA-256/BLAKE3/BLAKE2sp (alias: hash)
zipr b                                             # Live SIMD codec benchmark (alias: bench)
zipr f                                             # Inspect all 59 recognized formats (alias: formats)

# Power flags
zipr x -r --strip-components 1 -o ./out release.tar.gz src/ docs/
zipr x --no-unwrap-tar -o ./out release.tar.gz
zipr x --stdout archive.zip path/to/file.txt > file.txt
zipr a ./folder out.zipr --no-dict
zipr --threads 2 x -o ./out archive.7z
printf '%s' "$ARCHIVE_PW" | zipr t --password-stdin secret.zipr
```

> **Note:** On `zipr a` / `pack`, arguments are `<SOURCE> <DEST>` (if swapped, zipR prints a direct hint). High-ratio archives intentionally exceeding the default bomb cap can be extracted with `--max-ratio 0`.

## Verified Multi-Domain Benchmarks (`zipR 0.2.1` — Run `#52931701780`)

Measured in GitHub Actions (`ubuntu-latest`, `Intel(R) Xeon(R) 6975P-C`, 4 logical cores — Run [`#52931701780`](https://github.com/ARYAN007H/zipR/actions/runs/52931701780), commit `7e18e45`, `zipr 0.2.1`, Waves 1–26 + Stability Waves 1–3) using [`benchmarks/run_suite.py`](./benchmarks/run_suite.py):

| Domain | Workload | Baseline | Baseline Time | zipR (`#52931701780`) | Speedup | Verification |
| --- | --- | --- | --- | --- | --- | --- |
| **Solid Tail Seek** | 2,800 unique files (350.1 MiB, `-ms=4g`) | `7-Zip 26.00` | `1.9822s` | **`0.0021s`** | **925.04×** | 131,107 B byte-exact |
| **1.00 GiB `.zip` Sustained** | 16 × 64 MiB Deflate shards (1,024 MiB) | `7-Zip 26.00` | `3.298s` (`310.5 MiB/s`) | **`0.591s`** (**`1,732.3 MiB/s`**) | **5.58×** | 16 files + CRC32 verified |
| **1.00 GiB `.tar` Sustained** | 16 × 64 MiB POSIX TAR shards (1,024 MiB) | `7-Zip 26.00` | `0.338s` (`3,029.4 MiB/s`) | **`0.145s`** (**`7,069.7 MiB/s`**) | **2.33×** | 16 files / 1,073,741,824 B |
| Mainstream `.zip` Extract | 400 Deflate files (293.1 MiB raw) | `7-Zip 26.00` | `0.425s` | **`0.050s`** | **8.57×** | 400 files + CRC32 verified |
| Mainstream `.zip` Pack | 3,000 source files (155.3 MiB, Deflate) | `7-Zip 26.00` | `1.522s` | **`0.078s`** | **19.48×** | Passed `7z t` (1.96 MiB) |
| Clean-Room RAR5 Extract | 300 files (210.2 MiB, `-ma5 -m3`) | `unrar 7.20` | `0.158s` | **`0.037s`** | **4.32×** | 300 files + CRC32/BLAKE2sp |
| Mainstream `.tar.gz` Extract | 1,500 files (258.7 MiB POSIX tarball) | `GNU tar + gzip` | `0.186s` | **`0.082s`** | **2.26×** | 1,500 files extracted |
| Nested `.zip` Unwrap | 5,000 nested ZIPs -> 10,000 files (351.6 MiB) | `7-Zip 26.00` | `10.623s` | **`0.473s`** | **22.47×** | Byte-for-byte match |
| O(1) Tail Preview | Seek & decode 1 entry from 2,000-file archive | `7-Zip 26.00` | `0.056s` | **`0.002s`** | **28.10×** | Single chunk tail seek |
| `.zipr` Dedup Pack | 2,000 files (85.7 MiB, 50% dedup, Zstd) | `7-Zip 26.00` | `0.569s` | **`0.076s`** | **7.54×** | `.zipr` 204.8 KiB vs `.7z` 31.2 KiB |
| `.zipr` Full Extract | 2,000 files (85.7 MiB, BLAKE3 verified) | `7-Zip 26.00` | `0.143s` | **`0.028s`** | **5.07×** | 2,000 files + BLAKE3 verified |
| Zero-Copy Mmap `.tar` | 3,000 files (155.3 MiB POSIX TAR) | `7-Zip 26.00` | `0.101s` | **`0.042s`** | **2.42×** | Parallel + `fchmod` fast path |

*Methodology & runner note:* Benchmarks run in warm page cache on a shared 4-vCPU CI runner (`Intel(R) Xeon(R) 6975P-C`; earlier runs used `AMD EPYC 7763` / `9V45`). `Solid Tail Seek` compares `.zipr`'s O(1) tail index against a single-block solid `.7z` (`-ms=4g`). `Nested .zip Unwrap` invokes `7z` once per inner zip, whereas `zipR` unwraps in-memory in one process. `Mainstream .zip Pack` runs `zipR` at Deflate level 6 and `7z -mmt=on` at its default level (output sizes not compared). On `.zipr` Dedup Pack, `.7z` remains smaller (`31.2 KiB` vs `204.8 KiB`).

### Hardware Measurements & Syscall Profile (`#52931701780`)

- **Process spawn floor:** `0.676 ms` min / `0.713 ms` median (`zipr --version ×10`).
- **Native SIMD codec ceilings (16 MiB payload):** `Deflate (zlib-rs)` `3,790.6 MB/s` dec / `3,467.9 MB/s` enc · `Zstd` `3,072.0 MB/s` dec / `5,657.5 MB/s` enc · `LZ4` `1,714.2 MB/s` dec / `2,730.6 MB/s` enc · `Brotli` `1,607.0 MB/s` dec / `286.6 MB/s` enc · `LZMA2` `328.0 MB/s` dec / `138.1 MB/s` enc · `CRC32` `2.65 GiB/s`.
- **Kernel VFS & write ceiling:** `page_cache_write` `4.02 GiB/s`, `memcpy` `2.37 GiB/s`, `deflate_1core` `738.2 MiB/s`, empty-file create+close `15.43 µs` 1-core.
- **Syscall profile (`strace -f -c`):** `2,436` vs `16,284` calls on 400 `.zip` files (**6.68× fewer**); `12,942` vs `45,293` calls on 3,000 `.tar` files (**3.50× fewer**).

Reproduce locally:

```bash
cargo build --release -p zipr-cli
python3 benchmarks/run_suite.py --zipr ./target/release/zipr
bash scripts/interop_test.sh ./target/release/zipr
```

## Documentation & Verification

- **Real-tool interoperability (`scripts/interop_test.sh`):** Verified in CI against real `zip`, `unzip`, `tar`, `gzip`, `xz`, `zstd`, `bzip2`, `7z`, and `rar` (RAR5).
- **Project Documentation:** [`ARCHITECTURE.md`](./ARCHITECTURE.md) · [`SECURITY.md`](./SECURITY.md) · [`CONTRIBUTING.md`](./CONTRIBUTING.md) · [`CHANGELOG.md`](./CHANGELOG.md)

## License & Author

Created and maintained by **ARYAN007H**. Dual-licensed under **MIT OR Apache-2.0**.
