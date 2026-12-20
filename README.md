# zipR

High-speed, parallel archive manager built in **Rust + GPUI**, designed as a modern replacement for legacy archive tools.

## Architecture

zipR is organized as a 7-crate Rust workspace:

- `zipr-core`: Lock-free `ArchiveSource` (memory-mapped I/O), `VfsEntry`, `ArchiveContainer`, parallel `extract_to` with pre-deduplicated directory creation, `SolidBlockCache`, Zip-Slip path sanitization, and preview classification.
- `zipr-codecs`: SIMD `zlib-rs` (via `flate2`), `zstd`, `lzma-rust2`, `bzip2`, `brotli`, `lz4_flex`, BCJ/Delta/LZW/SZDD filters, BLAKE3, ECMA-182 CRC64, RFC 7693 BLAKE2sp, Argon2id, and XChaCha20-Poly1305.
- `zipr-format`: Native `.zipr` chunk-indexed container format featuring an O(1) tail directory (`RPIZ\x01\x00`), parallel chunk compression, BLAKE3 chunk deduplication and verification, and Argon2id + XChaCha20-Poly1305 encryption.
- `zipr-rar`: Clean-room **RAR4** and **RAR5** parser/extractor written strictly from public format specifications (independent of UnRAR licensing).
- `zipr-formats`: Multi-layer detector plus container implementations recognizing **59 formats: 40 extractable (6 packable) and 19 identify-only** (ZIP with O(1) pre-indexed offset table, 7z with solid-block cache, TAR, XZ/LZMA/GZ/BZ2/ZSTD/BR/LZ4/.Z, CAB/MSI/AR/DEB/RPM/CPIO/ARJ/LZH/MSLZ, ELF/PE/Mach-O/MUB/IHEX/SWF/FLV, ISO-9660+Joliet/Sparse/VHD, while WIM/CHM/NSIS/XAR/DMG/UDF/EXT/HFS+/APFS/SquashFS/CramFS/VHDX/VDI/VMDK/QCOW2/UEFI/AVB/LVM/LP are identify-only) plus in-memory parallel recursive nested extraction (`extract -r`).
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

# Inspect recognized formats (59 total: 40 extractable / 6 packable, 19 identify-only)
zipr formats
```

## Verified Multi-Domain Benchmarks (`zipR 0.1.0` vs Baselines)

Measured in GitHub Actions (`ubuntu-latest`, `AMD EPYC 9V74`, 4 logical cores — Run [`#50375641984`](https://github.com/ARYAN007H/zipR/actions/runs/50375641984)) using [`benchmarks/run_suite.py`](./benchmarks/run_suite.py):

| Domain | Workload | Baseline | Baseline Time | zipR (`#50375641984`) | Speedup | Floor $T_{\min}$ | Ceiling $S_{\max}$ | Verification |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **Solid Tail Seek (`>100×`)** | 2,800 unique files (350.1 MiB, `-ms=4g`) | `7-Zip 26.00` | `1.8499s` | **`0.0042s`** | **441.75×** | `0.0009s` | `2,144.97×` | 131,107 B byte-exact |
| **1.00 GiB `.zip` Endurance** | 16 × 64 MiB Deflate shards (1,024 MiB) | `7-Zip 26.00` | `3.375s` (`303.4 MiB/s`) | **`0.614s`** (**`1,668.1 MiB/s`**) | **5.50×** | `0.193s` | `17.46×` | 1 GiB + CRC32 verified |
| **1.00 GiB `.tar` Endurance** | 16 × 64 MiB POSIX TAR shards (1,024 MiB) | `7-Zip 26.00` | `0.312s` (`3,278.9 MiB/s`) | **`0.192s`** (**`5,320.3 MiB/s`**) | **1.62×** | `0.192s` | `1.62×` | Kernel `copy_file_range` |
| Mainstream `.zip` Extract | 400 Deflate files (293.1 MiB raw) | `7-Zip 26.00` | `0.610s` | **`0.073s`** | **8.35×** | `0.056s` | `10.91×` | 76.6% of hardware floor |
| Mainstream `.zip` Pack | 3,000 source files (155.3 MiB, Deflate) | `7-Zip 26.00` | `1.454s` | **`0.099s`** | **14.65×** | `0.030s` | `48.42×` | Passed `7z t` |
| Clean-Room RAR5 Extract | 300 files (210.2 MiB, `-ma5 -m3`) | `unrar (RARLAB)` | `0.332s` | **`0.048s`** | **6.87×** | `0.040s` | `8.23×` | 84.1% of hardware floor |
| Mainstream `.tar.gz` Extract | 1,500 files (258.7 MiB POSIX tarball) | `GNU tar + gzip` | `0.266s` | **`0.084s`** | **3.15×** | `0.050s` | `5.38×` | RFC 1952 sequential floor |
| Nested `.zip` Unwrap | 5,000 nested ZIPs -> 10,000 files (351.6 MiB) | `7-Zip 26.00` | `15.749s` | **`2.411s`** | **6.53×** | `0.079s` | `199.95×` | Byte-for-byte |
| O(1) Tail Preview | Seek & decode 1 entry from 2,000-file archive | `7-Zip 26.00` | `0.052s` | **`0.003s`** | **15.35×** | `0.0008s` | `61.36×` | Process spawn floor |
| `.zipr` Dedup Packing | 2,000 files (85.7 MiB, 50% dedup, Zstd) | `7-Zip 26.00` | `0.611s` | **`0.069s`** | **8.89×** | `0.017s` | `36.06×` | `.zipr` 209.2 KiB |
| `.zipr` Full Extraction | 2,000 files (85.7 MiB, BLAKE3 verified) | `7-Zip 26.00` | `0.205s` | **`0.151s`** | **1.36×** | `0.017s` | `12.10×` | Single-chunk transitive BLAKE3 |
| Zero-Copy Mmap `.tar` | 3,000 files (155.3 MiB POSIX TAR) | `7-Zip 26.00` | `0.262s` | **`0.121s`** | **2.17×** | `0.030s` | `8.73×` | 4.7× fewer syscalls |

### Empirical Hardware Ceilings & Mathematical Proof (`#50375641984`)

Measured directly on the 4-core AMD EPYC 9V74 CI runner via `zipr bench --mb 16`, `strace -f -c`, and kernel I/O probes:

- **Process spawn floor:** `0.838 ms` min / `0.856 ms` median (`zipr --version ×10`).
- **Native SIMD codec ceilings (1 core):** `Deflate (zlib-rs)` `15,381.1 MB/s` dec / `3,996.2 MB/s` enc · `Zstd` `1,395.3 MB/s` dec / `3,854.5 MB/s` enc · `CRC32` `4.11 GiB/s`.
- **Kernel VFS & write ceiling:** `copy_file_range` / page-cache write `5,320.3 MiB/s` (`5.20 GiB/s`), empty-file create+close `31.17 µs` 1-core (`7.79 µs`/core amortized on 4 cores).
- **Syscall reduction (`strace -f -c`):** `1,925` vs `16,284` calls on 400 `.zip` files (**8.46× fewer**); `9,639` vs `45,293` calls on 3,000 `.tar` files (**4.70× fewer**).
- **Why `>100×` IS Real (`441.75×`):** `.zipr` uses a tail-indexed binary directory (`RPIZ\x01\x00`), collapsing **$O(N_{\text{solid}})$** stream scanning (`1.8499s`) to **$O(1)$** chunk seek (`0.0042s`).
- **Why Streaming & Multi-File Formats Cannot Reach `100×`:** On non-solid and single-member streams, every implementation must pay $T_{\min} = T_{\text{spawn}} + \max(B/W_{\text{cache}}, N \cdot t_{\text{vfs}}/C, B/R_{\text{codec}})$. With `T_min` strictly measured, `1.00 GiB .tar` already sits at **100%** of measured `copy_file_range` bandwidth (`1.62×` max), `RAR5` at **84.1%** (`8.23×` max), and `.zip` extract at **76.6%** (`10.91×` max).

Reproduce locally:

```bash
cargo build --release -p zipr-cli
python3 benchmarks/run_suite.py --zipr ./target/release/zipr
```

## Security, Cross-Tool Verification & Documentation

- **1,200+ Adversarial Chaos Cases + 9/9 Live Cross-Tool CLI Checks:** Verified against Unicode/emoji/space paths, duplicate ZIP entry names, bitflipped Central Directory CRC32 rejection (`zipr verify`), Zip Slip traversal (`../escaped.txt`), symlink directory escapes, `7z` solid + empty entries, concatenated multi-stream `.xz`, streaming `.tar.gz` with random payloads, and `.zipr` pack/verify/extract round-trips.
- **Hardening Highlights:** `O_NOFOLLOW` safe file creation on Unix, fd-based `fchmod` permission restore, atomic `create_new` reservation for `ConflictPolicy::Skip`/`Rename`, constant-time `ct_eq` password checks, spec-accurate RAR5 single-pass PBKDF2-HMAC-SHA256 (`kdf_count <= 24`, fixed `kdf_count=0` key capture), strict raw Deflate `Status::StreamEnd` enforcement (with `zlib-rs 0.6.10` `BufError` headroom retry), RFC 1952 `FHCRC` validation, ANSI/BiDi/C0/C1 terminal neutralization, and NTFS ADS (`:`) path rejection.
- **Project Documentation:** [`ARCHITECTURE.md`](./ARCHITECTURE.md) · [`SECURITY.md`](./SECURITY.md) · [`CONTRIBUTING.md`](./CONTRIBUTING.md) · [`CHANGELOG.md`](./CHANGELOG.md)

## CI & Builds

GitHub Actions (`.github/workflows/ci.yml`) runs unit/chaos/security suites across core/codecs/format/clean-room RAR/formats/CLI crates, executes `benchmarks/run_suite.py` (including 1.00 GiB sustained tests, hardware roofline proofs, and 9/9 live cross-tool edge-case checks) against `p7zip-full`, `unrar`, `tar`, and `strace`, compiles release binaries (`zipr` + `zipr-gui`) for Linux, macOS, and Windows, and deploys `docs/` via `.github/workflows/pages.yml`.
