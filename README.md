# zipR

High-speed, parallel, low-RAM archive engine and desktop workbench built in **Rust + GPUI** by **ARYAN007H**.

## Install

**One-line install (Linux `x86_64` and macOS `arm64`, SHA-256 verified):**

```sh
curl -fsSL https://raw.githubusercontent.com/ARYAN007H/zipR/main/install.sh | sh
```

Pin a release or custom directory with `ZIPR_VERSION=v0.1.0` and `ZIPR_INSTALL_DIR=/usr/local/bin`.

**From source (Cargo):**

```sh
cargo install --git https://github.com/ARYAN007H/zipR.git zipr-cli
```

**Prebuilt GitHub Releases (`v0.1.0`):**

- Linux `x86_64`: `zipr-x86_64-unknown-linux-gnu.zip`
- macOS `arm64`: `zipr-aarch64-apple-darwin.zip`
- Windows `x86_64`: `zipr-x86_64-pc-windows-msvc.zip`
- Checksums: `SHA256SUMS.txt` · Benchmark artifact: `benchmark-receipt.zip`

Download directly from [`github.com/ARYAN007H/zipR/releases/latest`](https://github.com/ARYAN007H/zipR/releases/latest).

## Format Coverage (59 Recognized · Zero Fake Stubs)

| Tier | Count | Formats |
| --- | ---: | --- |
| **Full (Read + Write)** | **10** | `.zipr` (v1/v2 AEAD, `ZRL4` LZ4 / Zstd), `.7z` (AES-256 + header encryption), `.zip` (parallel Deflate + WinZip AES-256 AE-2), `.tar`, `.gz`, `.zst`, `.xz`, `.bz2`, `.br`, `.lz4` |
| **Extract-only** | **32** | `.lzma`, `.Z`, Base64/PEM, split `.001+` (plus `-v` creation), clean-room **RAR4** (Store `m0`; `m1..m5` return explicit error) & **RAR5**, `CAB`, `CFB`/`MSI`, `AR`, `DEB`, `RPM`, `CPIO`, `ARJ`, `LZH`, `MSLZ`, `IHEX`, `SWF`, `FLV`, Android Sparse, `ELF`, `PE`, `Mach-O`, `MUB`, `ISO-9660`, `GPT`, `MBR`, `APM`, `FAT12/16/32`, `NTFS`, Fixed & Dynamic `VHD`, `QCOW2`, `VDI` |
| **Identify-only** | **17** | `WIM`, `CHM`, `NSIS`, `XAR`, `DMG`, `UDF`, `EXT2/3/4`, `HFS+`, `APFS`, `SquashFS`, `CramFS`, `VHDX`, `VMDK`, `UEFI`, `AVB`, `LVM2`, Android `LP` |

The full machine-readable registry lives in [`docs/data/formats.json`](./docs/data/formats.json), synced directly from `FormatId::support()` in [`crates/zipr-core/src/format.rs`](./crates/zipr-core/src/format.rs).

## CLI Quickstart

7-Zip-style short aliases work everywhere alongside full subcommand names:

```bash
zipr x archive.zip                                 # Extract into current dir (aliases: extract, e)
zipr x archive.rar -o ./out                        # Extract into ./out
zipr a ./folder backup.zip                         # Pack; format auto-detected (aliases: pack, add, c)
zipr a ./folder release.tar.xz -l 6                # Auto-detects tar.xz and applies level 6
zipr a ./folder out.zipr --codec zstd              # Pack .zipr (BLAKE3 dedup + Zstd or LZ4 ZRL4)
zipr l archive.7z                                  # List entries (aliases: list, ls)
zipr t archive.zip                                 # Zero-disk integrity verify (aliases: verify, test, v)
zipr p backup.zipr path/to/file.txt                # O(1) tail-seek entry preview (aliases: preview, cat)
zipr h archive.zip                                 # Hash entries (alias: hash)
zipr b                                             # Live SIMD codec benchmark (alias: bench)
zipr f                                             # Inspect all 59 recognized formats (alias: formats)
zipr delete archive.zip stale.log                  # Atomic archive mutation (delete / rename / update)

# Power & safety flags
zipr x -r --strip-components 1 -o ./out release.tar.gz src/ docs/
zipr x --no-unwrap-tar -o ./out release.tar.gz
zipr x --stdout archive.zip path/to/file > out.bin # Stream single entry to stdout
zipr a ./folder backup.zip -x "*.tmp" -v 64m       # Exclude globs + split .001+ volumes
zipr a @files.txt backup.7z --no-encrypt-header    # @listfile (16 MiB cap) + AES-256 .7z
zipr --threads 2 x -o ./out archive.7z
zipr x --max-ratio 0 -o ./out high_ratio.zip       # Explicitly override default bomb cap
printf '%s' "$ARCHIVE_PW" | zipr t --password-stdin secret.zipr
```

> **Note:** On `zipr a` / `pack`, arguments are `<SOURCE> <DEST>` (if swapped, zipR prints a direct hint).

## Verified Multi-Domain Benchmarks (`zipR 0.1.0`)

Measured in GitHub Actions (`ubuntu-latest`, `AMD EPYC 9V74`, 4 logical cores — Run [`#50826532573`](https://github.com/ARYAN007H/zipR/actions/runs/50826532573), commit `bd873c3`) using [`benchmarks/run_suite.py`](./benchmarks/run_suite.py):

| Domain | Workload | Baseline | Baseline Time | zipR (`#50826532573`) | Speedup | Verification |
| --- | --- | --- | ---: | ---: | ---: | --- |
| **Solid Tail Seek** | 2,800 unique files (350.1 MiB, `-ms=4g`) | `7-Zip 26.00` | `2.0404s` | **`0.0046s`** | **446.70×** | 131,107 B byte-exact |
| **1.00 GiB `.zip` Sustained** | 16 × 64 MiB Deflate shards (1,024 MiB) | `7-Zip 26.00` | `3.931s` (`260.5 MiB/s`) | **`0.660s`** (**`1,552.5 MiB/s`**) | **5.96×** | 16 files + CRC32 verified |
| **1.00 GiB `.tar` Sustained** | 16 × 64 MiB POSIX TAR shards (1,024 MiB) | `7-Zip 26.00` | `0.361s` (`2,836.6 MiB/s`) | **`0.162s`** (**`6,321.7 MiB/s`**) | **2.23×** | 16 files / 1,073,741,824 B |
| Mainstream `.zip` Extract | 400 Deflate files (293.1 MiB raw) | `7-Zip 26.00` | `0.323s` | **`0.063s`** | **5.15×** | 400 files + CRC32 verified |
| Mainstream `.zip` Pack | 3,000 source files (155.3 MiB, Deflate) | `7-Zip 26.00` | `1.589s` | **`0.118s`** | **13.51×** | Passed `7z t` (1.96 MiB) |
| Clean-Room RAR5 Extract | 300 files (210.2 MiB, `-ma5 -m3`) | `unrar 7.20` | `0.183s` | **`0.055s`** | **3.35×** | 300 files + CRC32/BLAKE2sp |
| Mainstream `.tar.gz` Extract | 1,500 files (258.7 MiB POSIX tarball) | `GNU tar + gzip` | `0.316s` | **`0.102s`** | **3.10×** | 1,500 files extracted |
| Nested `.zip` Unwrap | 5,000 nested ZIPs → 10,000 files (351.6 MiB) | `7-Zip 26.00` | `17.362s` | **`2.011s`** | **8.63×** | 10,000 files byte-for-byte |
| O(1) Tail Preview | Seek & decode 1 entry from 2,000-file archive | `7-Zip 26.00` | `0.059s` | **`0.004s`** | **15.85×** | Single chunk tail seek |
| `.zipr` Dedup Pack | 2,000 files (85.7 MiB, 50% dedup, Zstd) | `7-Zip 26.00` | `0.537s` | **`0.056s`** | **9.51×** | `.zipr` 209.6 KiB vs `.7z` 31.3 KiB |
| `.zipr` Full Extract | 2,000 files (85.7 MiB, BLAKE3 verified) | `7-Zip 26.00` | `0.219s` | **`0.141s`** | **1.55×** | 2,000 files + BLAKE3 verified |
| Zero-Copy Mmap `.tar` | 3,000 files (155.3 MiB POSIX TAR) | `7-Zip 26.00` | `0.280s` | **`0.061s`** | **4.58×** | Parallel + `fchmod` fast path |

**Methodology note:** The multi-domain suite above uses a deterministic synthetic Rust/JSON corpus for repeatable cross-tool regression tracking. On highly compressible corpora, solid `.7z` (LZMA2) packs smaller than chunk-indexed `.zipr` (Zstd) — `31.3 KiB` vs `209.6 KiB` — the trade-off that enables `.zipr`'s O(1) tail seek and parallel random access. Cross-tool edge cases: **9/9 passed**.

### 2.50 GiB Low-RAM Cgroup Benchmark (`MemoryMax=128M, MemorySwapMax=0`)

Measured in GitHub Actions Run [`#50825744917`](https://github.com/ARYAN007H/zipR/actions/runs/50825744917) (Wave 20, `36296c5`) under hard systemd cgroup v2 caps with zero swap, verifying `OutputCacheFlusher`, `DropCacheBufWriter`, and `AdvisingSliceReader`:

| Dataset (2.50 GiB) | Format & Op | Mode | Time | Throughput | `RssAnon` | `RssFile` | `VmHWM` |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| JSONL | `.zip` (l6, 4t) Pack | Unrestricted | `8.94s` | `286.5 MiB/s` | `14.9 MiB` | `4.9 MiB` | `19.7 MiB` |
| JSONL | `.zip` (l6, 4t) Extract | Unrestricted | `7.88s` | `325.0 MiB/s` | `1.0 MiB` | `21.5 MiB` | `23.4 MiB` |
| JSONL | `.zip` (l6, 4t) Extract | **128M Cgroup** | `23.33s` | `109.7 MiB/s` | **`0.8 MiB`** | `4.8 MiB` | **`5.6 MiB`** |
| JSONL | `.zipr` (Zstd l1, 4t) Pack | Unrestricted | `2.12s` | `1,205.2 MiB/s` | `40.6 MiB` | `5.4 MiB` | `46.0 MiB` |
| JSONL | `.zipr` (Zstd l1, 4t) Extract | Unrestricted | `3.24s` | `790.9 MiB/s` | `16.9 MiB` | `16.3 MiB` | `33.2 MiB` |
| JSONL | `.zipr` (Zstd l1, 4t) Extract | **128M Cgroup** | `22.69s` | `112.8 MiB/s` | **`0.8 MiB`** | `4.8 MiB` | **`5.6 MiB`** |
| Random | `.zipr` (Zstd l1, 4t) Pack | Unrestricted | `10.67s` | `240.0 MiB/s` | `41.1 MiB` | `5.3 MiB` | `46.7 MiB` |
| Random | `.zipr` (Zstd l1, 4t) Extract | **128M Cgroup** | `20.52s` | `124.8 MiB/s` | **`0.8 MiB`** | `4.8 MiB` | **`5.5 MiB`** |
| Random | `.zip` (l6, 4t) Pack | Unrestricted | `2.06s` | `1,244.2 MiB/s` | `4.4 MiB` | `4.9 MiB` | `9.4 MiB` |
| Random | `.zip` (l6, 4t) Extract | **128M Cgroup** | `23.31s` | `109.8 MiB/s` | **`0.8 MiB`** | `4.8 MiB` | **`5.6 MiB`** |

### Hardware Measurements & Syscall Profile (`#50826532573`)

- **Process spawn floor:** `1.043 ms` min / `1.106 ms` median (`zipr --version ×10`).
- **Native SIMD codec ceilings (16 MiB payload):**
  - `Deflate (zlib-rs)`: `3,486.6 MB/s` enc / `3,921.1 MB/s` dec (`111.3 KB`, `0.7%`)
  - `Zstd`: `3,301.4 MB/s` enc / `1,602.8 MB/s` dec (`1.6 KB`, `0.0%`)
  - `LZ4`: `2,258.5 MB/s` enc / `1,537.4 MB/s` dec (`64.6 KB`, `0.4%`)
  - `Brotli`: `410.2 MB/s` enc / `1,519.5 MB/s` dec (`94 B`, `0.0%`)
  - `LZMA2`: `92.2 MB/s` enc / `336.9 MB/s` dec (`2.6 KB`, `0.0%`)
  - `BZip2`: `7.2 MB/s` enc / `164.0 MB/s` dec (`8.1 KB`, `0.0%`)
- **Runner roofline:** `memcpy` `1.96 GiB/s`, `CRC32` `3.63 GiB/s`, Python `zlib` 1-core `666.6 MiB/s`, empty-file create+close `34.5 µs`, sequential page-cache write `4.25 GiB/s`.
- **Syscall profile (`strace -f -c`):**
  - `3,000 .tar` files: **`12,951`** vs `45,293` calls (**3.50× fewer**; errors `5` vs `8,477`).
  - `400 .zip` files: **`2,350`** vs `16,284` calls (**6.93× fewer**; errors `4` vs `789`).

## Architecture Overview

zipR is organized as a 7-crate Rust workspace:

- `zipr-core`: Memory-mapped `ArchiveSource`, `VfsEntry`, `ArchiveContainer`, `OpenedTarget`, `OutputCacheFlusher`, `DropCacheBufWriter`, `AdvisingSliceReader`, `SolidBlockCache`, `BombGuard`, path sanitization, and OS-gated metadata restoration.
- `zipr-codecs`: SIMD `zlib-rs`, `zstd`, `lzma-rust2`, `bzip2`, `brotli`, `lz4_flex` (including `ZRL4` raw LZ4 blocks with pre-allocation bounds), BCJ/Delta/LZW/SZDD filters, BLAKE3, CRC32/CRC64, BLAKE2sp, Argon2id (`1–256 MiB`), and XChaCha20-Poly1305 AEAD.
- `zipr-format`: Native `.zipr` chunk-indexed container format (`v1` plaintext, `v2` authenticated AEAD) with O(1) tail directory, parallel chunk compression/extraction, BLAKE3 dedup, and zero-disk unique-chunk verification.
- `zipr-rar`: Clean-room **RAR4** (Store `m0`; `m1..m5` explicitly rejected) and **RAR5** parser/extractor written from public specifications.
- `zipr-formats`: Multi-layer detector and container implementations across 59 formats (10 Full, 32 Extract-only, 17 Identify-only), streaming `DiskImageContainer` (`QCOW2`, `VDI`, Fixed & Dynamic `VHD`, Android Sparse), safe archive mutation (`delete`/`rename`/`update`), pipelined `CompoundTarContainer`, parallel `.zip` Deflate writer/reader, and `RecursiveGuard` nested unwrap.
- `zipr-cli`: High-throughput CLI with 7-Zip-style aliases (including `h`/`hash`), extension-based auto-detection, `--threads`, `--password-stdin`, `--no-encrypt-header`, `-x`/`--exclude` globs, `-v` volume splits, `@listfile` (`16 MiB` cap), `--stdout`, `--strip-components`, `--no-unwrap-tar`, and `--max-ratio`.
- `zipr-app`: Dark Obsidian **GPUI** desktop workbench (`zipr-gui`) with off-thread extract/verify/preview/benchmark, multi-select, cancel, zeroized password modal, clickable `NAME`/`SIZE`/`PACKED`/`CODEC` sorting, live `Cmd/Ctrl+F` search, and `Cmd/Ctrl+K` command palette.

## Reproduce & Verify Locally

```bash
cargo build --release -p zipr-cli
python3 benchmarks/run_suite.py --zipr ./target/release/zipr
bash scripts/interop_test.sh ./target/release/zipr
```

- **Real-tool interoperability (`scripts/interop_test.sh`):** Verified in CI against real `zip`, `unzip`, `tar`, `gzip`, `xz`, `zstd`, `bzip2`, `7z`, and `rar` (RAR5).
- **Docs:** [`ARCHITECTURE.md`](./ARCHITECTURE.md) · [`SECURITY.md`](./SECURITY.md) · [`CONTRIBUTING.md`](./CONTRIBUTING.md) · [`CHANGELOG.md`](./CHANGELOG.md) · [`walkthrough.md`](./walkthrough.md)

## License & Author

Created and maintained by **ARYAN007H**. Dual-licensed under **MIT OR Apache-2.0**.
