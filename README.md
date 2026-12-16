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

## Verified Multi-Domain Benchmarks (`zipR 0.1.0` vs `7-Zip 26.00`)

Measured in GitHub Actions (`ubuntu-latest`, `AMD EPYC 9V45`, 4 logical cores — [Run #49918384569](https://github.com/ARYAN007H/zipR/actions/runs/49918384569)) using [`benchmarks/run_suite.py`](./benchmarks/run_suite.py):

| Domain | Workload | 7-Zip 26.00 | zipR 0.1.0 | Speedup | Verification |
| --- | --- | --- | --- | --- | --- |
| Single-File Random Preview | Seek & decode 1 entry from 2,000-file archive | `0.040s` | `0.003s` | **14.76x** | O(1) tail index |
| `.zipr` Dedup Packing | 2,000 files (78.5 MiB raw, 50% dedup, Zstd) | `0.569s` | `0.055s` | **10.33x** | `.zipr` 190.8 KiB |
| Parallel ZIP Creation | 3,000 source files (97.6 MiB raw, Deflate) | `0.631s` | `0.069s` | **9.18x** | Passed `7z t` |
| Nested Archive Unwrap | 5,000 nested ZIPs -> 10,000 files (351.6 MiB) | `13.550s` | `1.548s` | **8.75x** | 10,000 files matched |
| `.zipr` Full Extraction | 2,000 files (78.5 MiB raw, BLAKE3 verified) | `0.171s` | `0.090s` | **1.89x** | 256-bit BLAKE3 OK |
| Flat Multi-File ZIP Extract | 4,000 Deflate files (130.2 MiB raw) | `0.244s` | `0.145s` | **1.69x** | CRC32 verified |
| Zero-Copy Mmap TAR Extract | 3,000 files (97.6 MiB POSIX TAR) | `0.157s` | `0.124s` | **1.27x** | Byte-exact |

Reproduce locally:

```bash
cargo build --release -p zipr-cli
python3 benchmarks/run_suite.py --zipr ./target/release/zipr
```

## CI & Builds

GitHub Actions (`.github/workflows/ci.yml`) runs core/format/clean-room RAR tests, executes `benchmarks/run_suite.py` against `p7zip-full`, compiles release binaries (`zipr` + `zipr-gui`) for Linux, macOS, and Windows, and deploys the static landing page in `docs/` via `.github/workflows/pages.yml`.
