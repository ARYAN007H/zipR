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

Measured in GitHub Actions (`ubuntu-latest`, `AMD EPYC 9V74`, 4 logical cores — Before [`c04e085` (#49934629367)](https://github.com/ARYAN007H/zipR/actions/runs/49934629367) vs After [`e9ef09a` (#50058029031)](https://github.com/ARYAN007H/zipR/actions/runs/50058029031)) using [`benchmarks/run_suite.py`](./benchmarks/run_suite.py):

| Domain | Workload | Baseline | Baseline Time | zipR Before (`c04e085`) | zipR After (`e9ef09a`) | Speedup | Verification |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **Solid Tail Seek (`>100x`)** | 2,800 unique files (350.1 MiB raw, `-ms=4g`) tail preview | `7-Zip 26.00` | `1.8866s` | *O(N) baseline* | **`0.0037s`** | **503.67x** | 131,107 B byte-exact |
| **1.00 GiB `.zip` Endurance** | 16 × 64 MiB Deflate shards (1,073,741,824 B) | `7-Zip 26.00` | `3.377s` (`303.2 MiB/s`) | — | **`1.590s`** (**`643.9 MiB/s`**) | **2.12x** | 1 GiB + CRC32 verified |
| 1.00 GiB `.tar` Endurance | 16 × 64 MiB POSIX TAR shards (1,073,741,824 B) | `7-Zip 26.00` | `0.586s` (`1746.4 MiB/s`) | — | `1.284s` (`797.5 MiB/s`) | `0.46x` | Symlink/collision-safe mmap |
| Mainstream `.zip` Extract | 400 Deflate files (293.1 MiB raw) | `7-Zip 26.00` | `0.649s` | `0.080s` | **`0.052s`** | **12.49x** | CRC32 verified |
| Mainstream `.zip` Pack | 3,000 source files (155.3 MiB, Deflate) | `7-Zip 26.00` | `1.561s` | `0.085s` | **`0.104s`** | **14.99x** | Passed `7z t` |
| Clean-Room RAR5 Extract | 300 files (210.2 MiB, `-ma5 -m3`) | `unrar 7.20` | `0.161s` | `0.077s` | **`0.043s`** | **3.76x** | CRC32 / BLAKE2sp |
| Mainstream `.tar.gz` Extract | 1,500 files (258.7 MiB POSIX tarball) | `GNU tar + gzip` | `0.264s` | `0.129s` | **`0.239s`** | **1.11x** | Pipelined `zlib-rs` |
| Nested `.zip` Unwrap | 5,000 nested ZIPs -> 10,000 files (351.6 MiB) | `7-Zip 26.00` | `14.943s` | `0.455s` | **`2.406s`** | **6.21x** | Byte-for-byte |
| O(1) Tail Preview | Seek & decode 1 entry from 2,000-file archive | `7-Zip 26.00` | `0.050s` | `0.002s` | **`0.003s`** | **14.85x** | O(1) tail index |
| `.zipr` Dedup Packing | 2,000 files (85.7 MiB, 50% dedup, Zstd) | `7-Zip 26.00` | `0.592s` | `0.043s` | **`0.067s`** | **8.79x** | `.zipr` 209.2 KiB |
| `.zipr` Full Extraction | 2,000 files (85.7 MiB, BLAKE3 verified) | `7-Zip 26.00` | `0.432s` | `0.048s` | **`0.091s`** | **4.76x** | 256-bit BLAKE3 OK |
| Zero-Copy Mmap `.tar` | 3,000 files (155.3 MiB POSIX TAR) | `7-Zip 26.00` | `0.199s` | `0.083s` | **`0.137s`** | **1.45x** | Byte-exact |

### Empirical Physical Hardware & OS Floor Proof

Measured via `strace -f -c` and micro-process timing on the 4-core CI VM (`50058029031`):

- **Why `>100x` IS Physically Real (`503.67x`):** `.zipr` places a tail-indexed binary directory + independent chunk table (`RPIZ\x01\x00`), giving **$O(1)$ random access** (`3.7 ms`, including `0.875 ms` min / `0.891 ms` median process spawn floor) vs `.7z` solid LZMA2 streaming (`1.8866 s`, **$O(N)$**).
- **Why Uniform Non-Solid / Single-Stream Workloads Hit an Amdahl/VFS Ceiling (`< 100x`):**
  - **Kernel VFS Syscalls (`tar_3000_syscalls`):** Writing 3,000 files from `.tar` requires `O(files)` `openat`/`write`/`close`/`mkdir` syscalls. `zipR` cuts total syscalls **4.7×** (`9,639` syscalls / `1` error / `0.1479 s` kernel time vs 7-Zip's `45,293` syscalls / `8,477` errors / `0.3976 s`), and `2,013` vs `16,284` syscalls (**8.09× fewer**) on 400 `.zip` files.
  - **Single-Stream DEFLATE (RFC 1952 `.tar.gz`):** Single-member gzip lacks chunk boundaries, bounding CPU parallelism by Amdahl's Law ($S_{\max} = \frac{1}{(1-p) + p/N}$ with $N=4$).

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
