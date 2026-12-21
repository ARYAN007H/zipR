# zipR

High-speed, parallel archive engine and desktop workbench built in **Rust + GPUI** by **ARYAN007H**.

## Architecture

zipR is organized as a 7-crate Rust workspace:

- `zipr-core`: Memory-mapped `ArchiveSource`, `VfsEntry`, `ArchiveContainer` (including zero-disk `verify_all`), parallel `extract_to` with symlink-safe pre-deduplicated directory creation, `SolidBlockCache`, `BombGuard`, Zip-Slip/BiDi/ADS/reserved-name path sanitization, OS-gated metadata restoration (including reverse-depth directory `mtime`s), and preview classification.
- `zipr-codecs`: SIMD `zlib-rs` (via `flate2`), `zstd`, `lzma-rust2`, `bzip2`, `brotli`, `lz4_flex`, BCJ/Delta/LZW/SZDD filters, BLAKE3 (plain and keyed), ECMA-182 CRC64, RFC 7693 BLAKE2sp, Argon2id (bounded 1–256 MiB), and XChaCha20-Poly1305 AEAD.
- `zipr-format`: Native `.zipr` chunk-indexed container format with an O(1) tail directory (`ZIPR\x01\x00`/`RPIZ\x01\x00` plaintext v1, and `ZIPR\x02\x00`/`RPIZ\x02\x00` authenticated v2 using Argon2id subkeys, keyed BLAKE3, and XChaCha20-Poly1305 AAD), parallel chunk compression, deduplication, and zero-disk unique-chunk verification.
- `zipr-rar`: Clean-room **RAR4** (Store `m0`; compressed `m1..m5` currently return an explicit error) and **RAR5** parser/extractor written strictly from public format specifications.
- `zipr-formats`: Multi-layer format detector and container implementations recognizing **59 formats** (40 extractable, 19 identify-only), including:
  - ZIP (O(1) pre-indexed offset table + parallel Rayon `verify_all`), 7z (solid-block cache, single-pass `verify_all`, `NtTime` & Unix mode bits), TAR, and single-pass pipelined `CompoundTarContainer` (`.tar.gz`, `.tar.xz`, `.tar.zst`, `.tar.bz2`, bounded background decode thread for streams >= 2 MiB).
  - Single-stream codecs (`XZ`/multi-stream, `LZMA`, `GZ`, `BZ2`, `ZSTD`, `BR`, `LZ4`, `.Z`).
  - Installers & packages (`CAB`, `CFB`/`MSI` with full DIFAT + FAT + mini-FAT traversal and 64-bit v4 sizes, `AR`/`DEB`, `RPM`, `CPIO`, `ARJ`, `LZH`, `MSLZ`).
  - Disk images & binaries (`ISO-9660+Joliet`, `Android Sparse`, `VHD`, `NTFS` with USA fixups and Win32/POSIX names, `ELF`, `PE`, `Mach-O`, `MUB`, `IHEX`, `SWF`, `FLV`).
  - Identify-only: `WIM`, `CHM`, `NSIS`, `XAR`, `DMG`, `UDF`, `EXT`, `HFS+`, `APFS`, `SquashFS`, `CramFS`, `VHDX`, `VDI`, `VMDK`, `QCOW2`, `UEFI`, `AVB`, `LVM`, `LP`.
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

## Verified Multi-Domain Benchmarks (`zipR 0.1.0`)

Measured in GitHub Actions (`ubuntu-latest`, 4 logical cores — Run [`#50814246649`](https://github.com/ARYAN007H/zipR/actions/runs/50814246649), commit `0ec2f8a`) using [`benchmarks/run_suite.py`](./benchmarks/run_suite.py):

| Domain | Workload | Baseline | Baseline Time | zipR (`#50814246649`) | Speedup | Verification |
| --- | --- | --- | --- | --- | --- | --- |
| **Solid Tail Seek** | 2,800 unique files (350.1 MiB, `-ms=4g`) | `7-Zip 26.00` | `1.5316s` | **`0.0033s`** | **460.42×** | 131,107 B byte-exact |
| **1.00 GiB `.zip` Sustained** | 16 × 64 MiB Deflate shards (1,024 MiB) | `7-Zip 26.00` | `3.375s` (`303.4 MiB/s`) | **`0.527s`** (**`1,944.2 MiB/s`**) | **6.41×** | 16 files + CRC32 verified |
| **1.00 GiB `.tar` Sustained** | 16 × 64 MiB POSIX TAR shards (1,024 MiB) | `7-Zip 26.00` | `0.312s` (`3,282.1 MiB/s`) | **`0.140s`** (**`7,313.3 MiB/s`**) | **2.23×** | 16 files / 1,073,741,824 B |
| Mainstream `.zip` Extract | 400 Deflate files (293.1 MiB raw) | `7-Zip 26.00` | `0.285s` | **`0.057s`** | **5.00×** | 400 files + CRC32 verified |
| Mainstream `.zip` Pack | 3,000 source files (155.3 MiB, Deflate) | `7-Zip 26.00` | `1.444s` | **`0.103s`** | **13.97×** | Passed `7z t` |
| Clean-Room RAR5 Extract | 300 files (210.2 MiB, `-ma5 -m3`) | `unrar 7.20` | `0.162s` | **`0.057s`** | **2.86×** | 300 files + CRC32/BLAKE2sp |
| Mainstream `.tar.gz` Extract | 1,500 files (258.7 MiB POSIX tarball) | `GNU tar + gzip` | `0.277s` | **`0.091s`** | **3.06×** | 1,500 files extracted |
| Nested `.zip` Unwrap | 5,000 nested ZIPs -> 10,000 files (351.6 MiB) | `7-Zip 26.00` | `15.266s` | **`2.436s`** | **6.27×** | Byte-for-byte match |
| O(1) Tail Preview | Seek & decode 1 entry from 2,000-file archive | `7-Zip 26.00` | `0.050s` | **`0.003s`** | **14.81×** | Single chunk tail seek |
| `.zipr` Dedup Pack | 2,000 files (85.7 MiB, 50% dedup, Zstd) | `7-Zip 26.00` | `0.470s` | **`0.055s`** | **8.61×** | `.zipr` 209.6 KiB vs `.7z` 30.8 KiB |
| `.zipr` Full Extract | 2,000 files (85.7 MiB, BLAKE3 verified) | `7-Zip 26.00` | `0.206s` | **`0.132s`** | **1.56×** | 2,000 files + BLAKE3 verified |
| Zero-Copy Mmap `.tar` | 3,000 files (155.3 MiB POSIX TAR) | `7-Zip 26.00` | `0.214s` | **`0.058s`** | **3.71×** | Parallel + `fchmod` fast path |

*Runner note:* Earlier published numbers (`#50375641984`) ran on `AMD EPYC 9V74`, whereas `#50701470139` ran on `AMD EPYC 9V45`. Always compare absolute elapsed times alongside same-run baseline numbers. Note also that `.zipr` v2 packing (`0.110s` vs earlier `0.069s`) reflects stronger authenticated metadata handling / runner variance, and `.7z` remains smaller on highly compressible corpora (`30.8 KiB` vs `209.6 KiB`).

### Hardware Measurements & Syscall Profile (`#50701470139`)

- **Process spawn floor:** `0.825 ms` min / `0.880 ms` median (`zipr --version ×10`).
- **Native SIMD codec ceilings (16 MiB payload):** `Deflate (zlib-rs)` `20,741.2 MB/s` dec / `5,622.3 MB/s` enc · `Zstd` `1,855.5 MB/s` dec / `5,676.0 MB/s` enc · `LZ4` `2,146.1 MB/s` dec / `3,626.1 MB/s` enc · `CRC32` `6.71 GiB/s`.
- **Kernel VFS & write ceiling:** `page_cache_write` `4.73 GiB/s`, `memcpy` `2.63 GiB/s`, empty-file create+close `28.71 µs` 1-core.
- **Syscall profile (`strace -f -c`):** `3,215` vs `16,284` calls on 400 `.zip` files (**5.06× fewer**); `18,642` vs `45,293` calls on 3,000 `.tar` files (**2.43× fewer**), including per-file `statx`, fd-bound `fchmod`, and `utimensat` safety/timestamp restoration.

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
