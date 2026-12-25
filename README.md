# zipR

High-speed, parallel archive engine and desktop workbench built in **Rust + GPUI** by **ARYAN007H**.

## Architecture

zipR is organized as a 7-crate Rust workspace:

- `zipr-core`: Memory-mapped `ArchiveSource`, `VfsEntry`, `ArchiveContainer` (including zero-disk `verify_all`), parallel `extract_to` with symlink-safe pre-deduplicated directory creation, `SolidBlockCache`, `BombGuard`, Zip-Slip/BiDi/ADS/reserved-name path sanitization, OS-gated metadata restoration (including reverse-depth directory `mtime`s), and preview classification.
- `zipr-codecs`: SIMD `zlib-rs` (via `flate2`), `zstd` (including dictionary-aware bulk contexts), `lzma-rust2`, `bzip2`, `brotli`, `lz4_flex`, clean-room **LZX / XPRESS / LZMS / LZFSE / LZVN**, BCJ/Delta/LZW/SZDD filters, BLAKE3 (plain and keyed), ECMA-182 CRC64, RFC 7693 BLAKE2sp, Argon2id (bounded 1–256 MiB), and XChaCha20-Poly1305 AEAD.
- `zipr-format`: Native `.zipr` chunk-indexed container format with an O(1) tail directory (`ZIPR\x01\x00`/`RPIZ\x01\x00` plaintext v1, and `ZIPR\x02\x00`/`RPIZ\x02\x00` authenticated v2 using Argon2id subkeys, keyed BLAKE3, and XChaCha20-Poly1305 AAD), bounded Zstd dictionary training (`FLAG_ZSTD_DICT`, opt-out via `--no-dict`), parallel chunk compression, deduplication, and zero-disk unique-chunk verification.
- `zipr-rar`: Clean-room **RAR4** (`m0..m5` LZ/PPMd/filter decompression, solid chains, AES-128) and **RAR5** parser/extractor written strictly from public format specifications.
- `zipr-formats`: Multi-layer format detector and container implementations recognizing **59 formats**, including:
  - ZIP (O(1) pre-indexed offset table + parallel Rayon `verify_all` + WinZip AE-2 encryption), 7z (smart solid `COPY` / `BCJ_X86 + LZMA2` / `LZMA2` blocks, AES-256 encryption, `NtTime` & Unix mode bits), TAR, atomic zero-recompress archive mutation (`delete`/`rename`/`update`), and single-pass pipelined `CompoundTarContainer` (`.tar.gz`, `.tar.xz`, `.tar.zst`, `.tar.bz2`, bounded background decode thread for streams >= 2 MiB).
  - Single-stream codecs (`XZ`/multi-stream, `LZMA`, `GZ`, `BZ2`, `ZSTD`, `BR`, `LZ4`, `.Z`).
  - Installers & packages (`CAB`, `CFB`/`MSI` with full DIFAT + FAT + mini-FAT traversal and 64-bit v4 sizes, `AR`/`DEB`, `RPM`, `CPIO`, `ARJ`, `LZH`, `MSLZ`, `CHM`, `WIM`, `XAR`, `NSIS`).
  - Disk images, filesystems & binaries (`ISO-9660+Joliet`, `UDF`, `Android Sparse/LP/AVB`, `SquashFS v4`, `CramFS`, `EXT2/3/4`, `HFS+`, `APFS`, `LVM2`, `UEFI FV`, `DMG`, `VHD`, `VHDX`, `VDI`, `VMDK`, `QCOW2`, `NTFS` with USA fixups and Win32/POSIX names, `ELF`, `PE`, `Mach-O`, `MUB`, `IHEX`, `SWF`, `FLV`).
- `zipr-cli`: High-throughput CLI (`list`, `extract`, `pack`, `preview`, `verify`, `bench`, `formats`).
- `zipr-app`: Dark Obsidian **GPUI** desktop workbench (`zipr-gui`) with off-thread `cx.spawn` + `background_executor` extraction, zero-disk `verify_all`, preview (with stale-selection guard), nested archive diving, default sibling extract dir (`<parent>/<stem>`), conflict toggle (`Skip`/`Overwrite`/`Rename`), live `Cmd/Ctrl+F` search, and `Cmd/Ctrl+K` command palette.

## CLI Usage

```bash
# 7-Zip-style short aliases work everywhere (full subcommand names also work)
zipr x archive.zip                                 # Extract into current dir (aliases: extract, e)
zipr x archive.rar -o ./out                        # Extract into ./out
zipr a ./folder backup.zip                         # Pack; format auto-detected from extension (aliases: pack, add, c)
zipr a ./folder release.tar.xz -l 6                # Auto-detects tar.xz and applies level 6
zipr a ./folder out.zipr --codec zstd              # Pack .zipr (BLAKE3 dedup + Zstd or LZ4 ZRL4)
zipr l archive.7z                                  # List entries (aliases: list, ls)
zipr t archive.zip                                 # Zero-disk integrity verify (aliases: verify, test, v)
zipr p backup.zipr path/to/file.txt                # Instant entry preview (aliases: preview, cat)
zipr b                                             # Live SIMD codec benchmark (alias: bench)
zipr f                                             # Inspect all 59 recognized formats (alias: formats)

# Power flags
zipr x -r --strip-components 1 -o ./out release.tar.gz src/ docs/
zipr x --no-unwrap-tar -o ./out release.tar.gz
zipr --threads 2 x -o ./out archive.7z
printf '%s' "$ARCHIVE_PW" | zipr t --password-stdin secret.zipr
```

> **Note:** On `zipr a` / `pack`, arguments are `<SOURCE> <DEST>` (if swapped, zipR prints a direct hint). High-ratio archives intentionally exceeding the default bomb cap can be extracted with `--max-ratio 0`.

## Verified Multi-Domain Benchmarks (`zipR 0.2.0` pre-release — Run `#51638651097`)

Measured in GitHub Actions (`ubuntu-latest`, `AMD EPYC 7763`, 4 logical cores — Run [`#51638651097`](https://github.com/ARYAN007H/zipR/actions/runs/51638651097), commit `1ce6c30`, Waves 1–25) using [`benchmarks/run_suite.py`](./benchmarks/run_suite.py):

| Domain | Workload | Baseline | Baseline Time | zipR (`#51638651097`) | Speedup | Verification |
| --- | --- | --- | --- | --- | --- | --- |
| **Solid Tail Seek** | 2,800 unique files (350.1 MiB, `-ms=4g`) | `7-Zip 26.00` | `2.2092s` | **`0.0029s`** | **759.93×** | 131,107 B byte-exact |
| **1.00 GiB `.zip` Sustained** | 16 × 64 MiB Deflate shards (1,024 MiB) | `7-Zip 26.00` | `4.203s` (`243.6 MiB/s`) | **`0.708s`** (**`1,446.7 MiB/s`**) | **5.94×** | 16 files + CRC32 verified |
| **1.00 GiB `.tar` Sustained** | 16 × 64 MiB POSIX TAR shards (1,024 MiB) | `7-Zip 26.00` | `0.401s` (`2,556.7 MiB/s`) | **`0.171s`** (**`5,993.1 MiB/s`**) | **2.34×** | 16 files / 1,073,741,824 B |
| Mainstream `.zip` Extract | 400 Deflate files (293.1 MiB raw) | `7-Zip 26.00` | `0.366s` | **`0.083s`** | **4.42×** | 400 files + CRC32 verified |
| Mainstream `.zip` Pack | 3,000 source files (155.3 MiB, Deflate) | `7-Zip 26.00` | `1.769s` | **`0.118s`** | **14.98×** | Passed `7z t` |
| Clean-Room RAR5 Extract | 300 files (210.2 MiB, `-ma5 -m3`) | `unrar 7.20` | `0.234s` | **`0.056s`** | **4.17×** | 300 files + CRC32/BLAKE2sp |
| Mainstream `.tar.gz` Extract | 1,500 files (258.7 MiB POSIX tarball) | `GNU tar + gzip` | `0.337s` | **`0.109s`** | **3.09×** | 1,500 files extracted |
| Nested `.zip` Unwrap | 5,000 nested ZIPs -> 10,000 files (351.6 MiB) | `7-Zip 26.00` | `17.085s` | **`0.800s`** | **21.36×** | Byte-for-byte match |
| O(1) Tail Preview | Seek & decode 1 entry from 2,000-file archive | `7-Zip 26.00` | `0.087s` | **`0.004s`** | **21.80×** | Single chunk tail seek |
| `.zipr` Dedup Pack | 2,000 files (85.7 MiB, 50% dedup, Zstd) | `7-Zip 26.00` | `0.646s` | **`0.052s`** | **12.48×** | `.zipr` 209.7 KiB vs `.7z` 31.4 KiB |
| `.zipr` Full Extract | 2,000 files (85.7 MiB, BLAKE3 verified) | `7-Zip 26.00` | `0.265s` | **`0.093s`** | **2.86×** | 2,000 files + BLAKE3 verified |
| Zero-Copy Mmap `.tar` | 3,000 files (155.3 MiB POSIX TAR) | `7-Zip 26.00` | `0.285s` | **`0.076s`** | **3.74×** | Parallel + `fchmod` fast path |

*Runner note:* Run `#51638651097` executed on `AMD EPYC 7763` (whereas earlier `#50701470139` ran on `AMD EPYC 9V45`). Always compare absolute elapsed times alongside same-run baseline numbers.

### Hardware Measurements & Syscall Profile (`#51638651097`)

- **Process spawn floor:** `1.089 ms` min / `1.123 ms` median (`zipr --version ×10`).
- **Native SIMD codec ceilings (16 MiB payload):** `Deflate (zlib-rs)` `2,210.3 MB/s` dec / `2,964.9 MB/s` enc · `Zstd` `1,924.1 MB/s` dec / `4,087.1 MB/s` enc · `LZ4` `1,409.6 MB/s` dec / `2,200.3 MB/s` enc · `CRC32` `3.64 GiB/s`.
- **Kernel VFS & write ceiling:** `page_cache_write` `3.46 GiB/s`, `memcpy` `1.70 GiB/s`, empty-file create+close `43.82 µs` 1-core.
- **Syscall profile (`strace -f -c`):** `2,345` vs `16,284` calls on 400 `.zip` files (**6.94× fewer**); `13,054` vs `45,293` calls on 3,000 `.tar` files (**3.47× fewer**).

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
