# zipR — Production Hardening & Benchmark Walkthrough

Author: **ARYAN007H**
Latest Verified Benchmark Receipt: `4f10845` (`v0.2.0`, GitHub Actions Run [`#51789246569`](https://github.com/ARYAN007H/zipR/actions/runs/51789246569))
Latest `main`: `3b466f2` (post-`v0.2.0` security & parser hardening PRs `#87`–`#116`)

## Summary of Engineering Milestones

- **Waves 8–13 (`v0.1.0` hardening)**: Zero-disk `verify_all`, single-pass `CompoundTarContainer`, `--strip-components`, `--level`, NTFS USA fixups, CFB/MSI DIFAT+FAT+mini-FAT chains, reverse-depth `restore_dir_mtimes`, async GPUI workbench, and `scripts/interop_test.sh`.
- **Waves 14–20 (`v0.1.0` speed & safety)**: Low-RAM output cache flushing, parallel 1 MiB Deflate, multi-chunk `.zipr` extract, `ZRL4` raw LZ4 blocks, recursive `42.zip` bomb defense, multi-volume `.001+` split assembly, 7-Zip-style CLI aliases, and standalone `fuzz/` targets.
- **Waves 21–26 (`v0.2.0` release)**: WinZip AE-2 & 7z AES-256 encryption, atomic archive mutation (`delete`/`rename`/`update`), streaming `--stdout`, clean-room RAR4 `m1..m5` + solid chains + AES-128, clean-room LZX/XPRESS/LZMS/LZFSE/LZVN codecs, streaming disk/FS/installer parsers (all 59 formats extractable, 0 identify-only stubs), Zstd dictionary training (`FLAG_ZSTD_DICT`), and smart solid `.7z` blocks.
- **Post-`v0.2.0` Hardening (`#87`–`#116`)**: Tightened `.zipr` v2 Argon2id bounds (`1–128 MiB`, `t <= 8`, `p <= 4`, work `<= 512 MiB`-passes), 64 MiB dir/chunk caps, full MAC checks, atomic overwrites, expanded BiDi filtering, BLAKE2sp leaf-7 `last_node` fix, WinZip AE-2 CRC & `.tar.gz` trailer verification, BCJ/XPRESS-Huffman/LZMS/LZFSE/.Z/RAR29/SquashFS/HFS+/NTFS/LVM2/CHM/DMG/UDF/XAR parser bounds, CLI flag/`@listfile`/`--conflict ask`/`bench --mb`/`--password-stdin` hardening, and `zipr-app` header-encrypted unlock & async nav/preview/highlight caching.

## Verified Multi-Domain Benchmarks (`zipR 0.2.0` — Run `#51789246569`)

Measured on `ubuntu-latest` (`Intel(R) Xeon(R) 6975P-C`, 4 logical cores) using [`benchmarks/run_suite.py`](./benchmarks/run_suite.py) (commit `4f10845`). Earlier `v0.1.0` runs (`#50375641984`, `#50701470139`) ran on `AMD EPYC` runners.

| Workload | Baseline | Baseline Time | zipR (`#51789246569`) | Speedup | Verification |
| --- | --- | --- | --- | --- | --- |
| Solid Tail Seek (2,800 files) | `7-Zip 26.00` | `2.0085s` | **`0.0022s`** | **927.54×** | 131,107 B byte-exact |
| 1.00 GiB `.zip` Extract | `7-Zip 26.00` | `3.286s` (`311.6 MiB/s`) | **`0.591s`** (**`1,732.2 MiB/s`**) | **5.56×** | 16 files + CRC32 verified |
| 1.00 GiB `.tar` Extract | `7-Zip 26.00` | `0.303s` (`3,381.4 MiB/s`) | **`0.140s`** (**`7,292.5 MiB/s`**) | **2.16×** | 16 files / 1,073,741,824 B |
| Normal `.zip` Extract (400) | `7-Zip 26.00` | `0.219s` | **`0.073s`** | **3.02×** | 400 files + CRC32 verified |
| Normal `.zip` Pack (3,000) | `7-Zip 26.00` | `1.518s` | **`0.071s`** | **21.31×** | Passed `7z t` |
| RAR5 Extract (300) | `unrar 7.20` | `0.152s` | **`0.036s`** | **4.27×** | 300 files + CRC32/BLAKE2sp |
| `.tar.gz` Extract (1,500) | `GNU tar + gzip` | `0.167s` | **`0.078s`** | **2.14×** | 1,500 files extracted |
| Nested `.zip` Unwrap | `7-Zip 26.00` | `10.678s` | **`0.454s`** | **23.53×** | Byte-for-byte match |
| O(1) Tail Preview | `7-Zip 26.00` | `0.051s` | **`0.002s`** | **29.65×** | Single chunk tail seek |
| `.zipr` Dedup Pack (2,000) | `7-Zip 26.00` | `0.515s` | **`0.046s`** | **11.24×** | `.zipr` 204.8 KiB vs `.7z` 30.8 KiB |
| `.zipr` Extract (2,000) | `7-Zip 26.00` | `0.143s` | **`0.060s`** | **2.38×** | 2,000 files + BLAKE3 verified |
| Mmap `.tar` Extract (3,000) | `7-Zip 26.00` | `0.101s` | **`0.040s`** | **2.50×** | Parallel + `fchmod` fast path |

## Known Honest Scope Boundaries

- **Format write support**: All 59 recognized formats support extraction (`10` `Full` read+write, `49` `ExtractOnly`, `0` `IdentifyOnly`).
- **`.zipr` vs `.7z` size**: On the 50% dedup corpus in Run `#51789246569`, solid LZMA2 `.7z` packs smaller (`30.8 KiB`) than chunk-indexed `.zipr` (`204.8 KiB`) — the trade-off that gives `.zipr` O(1) tail seek and parallel random access.
- **Benchmark environment**: Warm page cache on shared 4-vCPU CI runners (`Intel(R) Xeon(R) 6975P-C`); earlier runs used `AMD EPYC` CPUs, so cross-run wall-clock times should be read alongside same-run baseline speedups.
