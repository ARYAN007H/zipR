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

Measured in GitHub Actions (`ubuntu-latest`, `AMD EPYC 9V74`, 4 logical cores — Before [`c04e085` (#49934629367)](https://github.com/ARYAN007H/zipR/actions/runs/49934629367) vs After [`1e4dc5d` (#50071657736)](https://github.com/ARYAN007H/zipR/actions/runs/50071657736)) using [`benchmarks/run_suite.py`](./benchmarks/run_suite.py):

| Domain | Workload | Baseline | Baseline Time | zipR Before (`c04e085`) | zipR After (`1e4dc5d`) | Speedup | Verification |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **Solid Tail Seek (`>100x`)** | 2,800 unique files (350.1 MiB raw, `-ms=4g`) tail preview | `7-Zip 26.00` | `1.8511s` | *O(N) baseline* | **`0.0038s`** | **490.79x** | 131,107 B byte-exact |
| **1.00 GiB `.zip` Endurance** | 16 × 64 MiB Deflate shards (1,073,741,824 B) | `7-Zip 26.00` | `3.374s` (`303.5 MiB/s`) | — | **`1.055s`** (**`970.7 MiB/s`**) | **3.20x** | 1 GiB + CRC32 verified |
| **1.00 GiB `.tar` Endurance** | 16 × 64 MiB POSIX TAR shards (1,073,741,824 B) | `7-Zip 26.00` | `0.300s` (`3417.3 MiB/s`) | — | **`0.133s`** (**`7715.5 MiB/s`**) | **2.26x** | Symlink-safe `copy_file_range` |
| Mainstream `.zip` Extract | 400 Deflate files (293.1 MiB raw) | `7-Zip 26.00` | `0.448s` | `0.080s` | **`0.056s`** | **7.94x** | CRC32 verified |
| Mainstream `.zip` Pack | 3,000 source files (155.3 MiB, Deflate) | `7-Zip 26.00` | `1.452s` | `0.085s` | **`0.101s`** | **14.44x** | Passed `7z t` |
| Clean-Room RAR5 Extract | 300 files (210.2 MiB, `-ma5 -m3`) | `unrar 7.20` | `0.161s` | `0.077s` | **`0.031s`** | **5.23x** | CRC32 / BLAKE2sp |
| Mainstream `.tar.gz` Extract | 1,500 files (258.7 MiB POSIX tarball) | `GNU tar + gzip` | `0.267s` | `0.129s` | **`0.074s`** | **3.60x** | Pipelined `zlib-rs` + batch writers |
| Nested `.zip` Unwrap | 5,000 nested ZIPs -> 10,000 files (351.6 MiB) | `7-Zip 26.00` | `15.005s` | `0.455s` | **`1.763s`** | **8.51x** | Byte-for-byte |
| O(1) Tail Preview | Seek & decode 1 entry from 2,000-file archive | `7-Zip 26.00` | `0.051s` | `0.002s` | **`0.003s`** | **15.39x** | O(1) tail index |
| `.zipr` Dedup Packing | 2,000 files (85.7 MiB, 50% dedup, Zstd) | `7-Zip 26.00` | `0.485s` | `0.043s` | **`0.067s`** | **7.22x** | `.zipr` 209.2 KiB |
| `.zipr` Full Extraction | 2,000 files (85.7 MiB, BLAKE3 verified) | `7-Zip 26.00` | `0.203s` | `0.048s` | **`0.153s`** | **1.33x** | 256-bit BLAKE3 OK |
| Zero-Copy Mmap `.tar` | 3,000 files (155.3 MiB POSIX TAR) | `7-Zip 26.00` | `0.192s` | `0.083s` | **`0.122s`** | **1.57x** | Byte-exact |

### Empirical Physical Hardware & OS Floor Proof

Measured via `strace -f -c` and micro-process timing on the 4-core CI VM (`50071657736`):

- **Why `>100x` IS Physically Real (`490.79x`):** `.zipr` places a tail-indexed binary directory + independent chunk table (`RPIZ\x01\x00`), giving **$O(1)$ random access** (`3.8 ms`, including `0.840 ms` min / `0.865 ms` median process spawn floor) vs `.7z` solid LZMA2 streaming (`1.8511 s`, **$O(N)$**).
- **Why Uniform Non-Solid / Single-Stream Workloads Hit an Amdahl/VFS Ceiling (`< 100x`):**
  - **Kernel VFS Syscalls (`tar_3000_syscalls`):** Writing 3,000 files from `.tar` requires `O(files)` `openat`/`write`/`close`/`mkdir` syscalls. `zipR` cuts total syscalls **4.7×** (`9,639` syscalls / `1` error / `0.1690 s` kernel time vs 7-Zip's `45,293` syscalls / `8,477` errors / `0.3835 s`), and `1,936` vs `16,284` syscalls (**8.41× fewer**) on 400 `.zip` files.
  - **Single-Stream DEFLATE (RFC 1952 `.tar.gz`):** Single-member gzip lacks chunk boundaries, bounding CPU parallelism by Amdahl's Law ($S_{\max} = \frac{1}{(1-p) + p/N}$ with $N=4$). Overlap between streaming `zlib-rs` decode and batched disk writers achieves **`3.60x`** (`0.074s` vs GNU `tar + gzip` `0.267s`).

Reproduce locally:

```bash
cargo build --release -p zipr-cli
python3 benchmarks/run_suite.py --zipr ./target/release/zipr
```

## Security, Adversarial Chaos Testing & Documentation

- **1,200+ Adversarial Chaos Cases (`chaos_1200_mutated_truncated_and_overflow_containers_never_panic_or_oom`):** Truncations, header bit flips, `u32::MAX` length bombs, zero-step parser probes, and raw noise across 23 binary containers verified with zero panics and zero OOMs (`32/32` Rust workspace test suites passing).
- **Extraction & Terminal Safety:** Cross-platform Zip-Slip, Windows drive-letter (`C:`), Windows reserved name (`CON`/`NUL`/`COM1`), Unicode BiDi spoof (`U+202E`), destination symlink escape (`O_CREAT | O_EXCL` + `symlink_metadata`), recursive quine cycles (`BLAKE3` ancestor guard + 8 GiB / 250k cap), and ANSI terminal escape sanitization.
- **Project Documentation:** [`ARCHITECTURE.md`](./ARCHITECTURE.md) · [`SECURITY.md`](./SECURITY.md) · [`CONTRIBUTING.md`](./CONTRIBUTING.md) · [`CHANGELOG.md`](./CHANGELOG.md)

## CI & Builds

GitHub Actions (`.github/workflows/ci.yml`) runs unit/chaos/security suites across core/format/clean-room RAR/CLI crates, executes `benchmarks/run_suite.py` (including 1.00 GiB sustained tests) against `p7zip-full`, `unrar`, `tar`, and `strace`, compiles release binaries (`zipr` + `zipr-gui`) for Linux, macOS, and Windows, and deploys `docs/` via `.github/workflows/pages.yml`.
