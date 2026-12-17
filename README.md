# zipR

High-speed, parallel archive manager built in **Rust + GPUI**, designed as a modern replacement for legacy archive tools.

## Architecture

zipR is organized as a 7-crate Rust workspace:

- `zipr-core`: Lock-free `ArchiveSource` (memory-mapped I/O), `VfsEntry`, `ArchiveContainer`, parallel `extract_to` with pre-deduplicated directory creation, `SolidBlockCache`, Zip-Slip path sanitization, and preview classification.
- `zipr-codecs`: SIMD `zlib-rs` (via `flate2`), `zstd`, `lzma-rust2`, `bzip2`, `brotli`, `lz4_flex`, BCJ/Delta/LZW/SZDD filters, BLAKE3, ECMA-182 CRC64, RFC 7693 BLAKE2sp, Argon2id, and XChaCha20-Poly1305.
- `zipr-format`: Native `.zipr` chunk-indexed container format featuring an O(1) tail directory (`RPIZ\x01\x00`), parallel chunk compression, BLAKE3 chunk deduplication and verification, and Argon2id + XChaCha20-Poly1305 encryption.
- `zipr-rar`: Clean-room **RAR4** and **RAR5** parser/extractor written strictly from public format specifications (independent of UnRAR licensing).
- `zipr-formats`: Multi-layer detector and container implementations covering **59 formats** (ZIP with O(1) pre-indexed offset table, 7z with solid-block cache, TAR, XZ/LZMA/GZ/BZ2/ZSTD/BR/LZ4/.Z, WIM/CAB/CHM/MSI/NSIS/AR/DEB/RPM/CPIO/ARJ/LZH/XAR, ELF/PE/Mach-O/MUB/IHEX/SWF/FLV, ISO-9660+Joliet/UDF/GPT/MBR/APM/FAT/NTFS/EXT/HFS+/APFS/SquashFS/CramFS/DMG/Sparse/VHD/VHDX/VDI/VMDK/QCOW2/UEFI/AVB/LVM/LP) plus in-memory parallel recursive nested extraction (`extract -r`).
- `zipr-cli`: High-throughput CLI (`list`, `extract`, `pack`, `preview`, `verify`, `bench`, `formats`).
- `zipr-app`: Zed-inspired dark Obsidian **GPUI** workbench (`gpui` + `gpui-component`) with virtualized file table (`uniform_list`), recursive VFS mount breadcrumbs, and split-pane instant previews.

## CLI Usage

```bash
# List archive or disk image contents
zipr list archive.zip

# Parallel extraction (with recursive in-memory nested archive unwrap)
zipr extract -r -o ./out huge_nested.zip

# Pack into .zipr with Zstd + BLAKE3 deduplication
zipr pack ./folder out.zipr --format zipr

# Inspect supported formats (59 total)
zipr formats
```

## Verified Multi-Domain Benchmarks (`zipR 0.1.0` vs Baselines)

Measured in GitHub Actions (`ubuntu-latest`, `Intel(R) Xeon(R) 6975P-C`, 4 logical cores — [Run #49934629367](https://github.com/ARYAN007H/zipR/actions/runs/49934629367)) using [`benchmarks/run_suite.py`](./benchmarks/run_suite.py):

| Domain | Workload | Baseline | Baseline Time | zipR 0.1.0 | Speedup | Verification |
| --- | --- | --- | --- | --- | --- | --- |
| Mainstream `.zip` Extract | 400 Deflate files (293.1 MiB raw) | `7-Zip 26.00` | `0.454s` | `0.080s` | **5.68x** | CRC32 verified |
| Mainstream `.zip` Pack | 3,000 source files (155.3 MiB, Deflate) | `7-Zip 26.00` | `1.441s` | `0.085s` | **16.87x** | Passed `7z t` |
| Clean-Room RAR5 Extract | 300 files (210.2 MiB, `-ma5 -m3`) | `unrar 7.20` | `0.157s` | `0.077s` | **2.04x** | CRC32 / BLAKE2sp |
| Mainstream `.tar.gz` Extract | 1,500 files (258.7 MiB POSIX tarball) | `GNU tar + gzip` | `0.164s` | `0.129s` | **1.27x** | Slab-streamed |
| Nested `.zip` Unwrap | 5,000 nested ZIPs -> 10,000 files (351.6 MiB) | `7-Zip 26.00` | `11.058s` | `0.455s` | **24.30x** | Byte-for-byte |
| O(1) Tail Preview | Seek & decode 1 entry from 2,000-file archive | `7-Zip 26.00` | `0.051s` | `0.002s` | **22.95x** | O(1) tail index |
| `.zipr` Dedup Packing | 2,000 files (85.7 MiB, 50% dedup, Zstd) | `7-Zip 26.00` | `0.497s` | `0.043s` | **11.60x** | `.zipr` 209.2 KiB |
| `.zipr` Full Extraction | 2,000 files (85.7 MiB, BLAKE3 verified) | `7-Zip 26.00` | `0.129s` | `0.048s` | **2.65x** | 256-bit BLAKE3 OK |
| Zero-Copy Mmap `.tar` | 3,000 files (155.3 MiB POSIX TAR) | `7-Zip 26.00` | `0.127s` | `0.083s` | **1.53x** | Byte-exact |

Reproduce locally:

```bash
cargo build --release -p zipr-cli
python3 benchmarks/run_suite.py --zipr ./target/release/zipr
```

## CI & Builds

GitHub Actions (`.github/workflows/ci.yml`) runs core/format/clean-room RAR tests, executes `benchmarks/run_suite.py` against `p7zip-full`, compiles release binaries (`zipr` + `zipr-gui`) for Linux, macOS, and Windows, and deploys the static landing page in `docs/` via `.github/workflows/pages.yml`.
