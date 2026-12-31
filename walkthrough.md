# zipR — Production Hardening & Benchmark Walkthrough

Author: **ARYAN007H**
Latest Verified Benchmark Receipt: `7e18e45` (`v0.2.1`, GitHub Actions Run [`#52931701780`](https://github.com/ARYAN007H/zipR/actions/runs/52931701780))
Latest `main`: `7e18e45` (`v0.2.1` release: Waves 1–3 hardening PRs `#87`–`#132` + cross-platform desktop/CLI integration `#133`–`#136`)

## Summary of Engineering Milestones

- **Waves 8–13 (`v0.1.0` hardening)**: Zero-disk `verify_all`, single-pass `CompoundTarContainer`, `--strip-components`, `--level`, NTFS USA fixups, CFB/MSI DIFAT+FAT+mini-FAT chains, reverse-depth `restore_dir_mtimes`, async GPUI workbench, and `scripts/interop_test.sh`.
- **Waves 14–20 (`v0.1.0` speed & safety)**: Low-RAM output cache flushing, parallel 1 MiB Deflate, multi-chunk `.zipr` extract, `ZRL4` raw LZ4 blocks, recursive `42.zip` bomb defense, multi-volume `.001+` split assembly, 7-Zip-style CLI aliases, and standalone `fuzz/` targets.
- **Waves 21–26 (`v0.2.0` release)**: WinZip AE-2 & 7z AES-256 encryption, atomic archive mutation (`delete`/`rename`/`update`), streaming `--stdout`, clean-room RAR4 `m1..m5` + solid chains + AES-128, clean-room LZX/XPRESS/LZMS/LZFSE/LZVN codecs, streaming disk/FS/installer parsers (all 59 formats extractable, 0 identify-only stubs), Zstd dictionary training (`FLAG_ZSTD_DICT`), and smart solid `.7z` blocks.
- **Post-`v0.2.0` Hardening (`#87`–`#116`)**: Tightened `.zipr` v2 Argon2id bounds (`1–128 MiB`, `t <= 8`, `p <= 4`, work `<= 512 MiB`-passes), 64 MiB dir/chunk caps, full MAC checks, atomic overwrites, expanded BiDi filtering, BLAKE2sp leaf-7 `last_node` fix, WinZip AE-2 CRC & `.tar.gz` trailer verification, BCJ/XPRESS-Huffman/LZMS/LZFSE/.Z/RAR29/SquashFS/HFS+/NTFS/LVM2/CHM/DMG/UDF/XAR parser bounds, CLI flag/`@listfile`/`--conflict ask`/`bench --mb`/`--password-stdin` hardening, and `zipr-app` header-encrypted unlock & async nav/preview/highlight caching.
- **Wave 3 Stability Hardening & `v0.2.1` Release (`#125`–`#136`)**: Closed `#117`–`#124` (NTFS ADS & Android sparse consistency, XAR/WIM/NSIS limits, recursive `.tar.gz` trailer drain & conflict policy, P0 AVB overflow & atomic `zip_writer`, compound-tar symlink check & 7z `BombGuard`, CramFS/UDF/APFS/EXT DAG/hardlink/BombGuard fixes, P0 LVM2 recursion cap & CHM/DMG streaming/base64, RAR4/5 solid-replay `BombGuard` & dup-target race fix). Added shared zero-admin OS integration (`zipr-core/src/integration.rs`), `zipr setup` CLI, GUI first-run permission modal + `--setup`/`--uninstall`, native `.deb`/`.dmg`/`-setup.exe`/`install.ps1`, and tag-triggered `.github/workflows/release.yml`.

## Verified Multi-Domain Benchmarks (`zipR 0.2.1` — Run `#52931701780`)

Measured on `ubuntu-latest` (`Intel(R) Xeon(R) 6975P-C`, 4 logical cores) using [`benchmarks/run_suite.py`](./benchmarks/run_suite.py) (commit `7e18e45`). Earlier runs (`#50375641984`, `#50701470139`, `#51789246569`) reflect `v0.1.0` and `v0.2.0`.

| Workload | Baseline | Baseline Time | zipR (`#52931701780`) | Speedup | Verification |
| --- | --- | --- | --- | --- | --- |
| Solid Tail Seek (2,800 files) | `7-Zip 26.00` | `1.9822s` | **`0.0021s`** | **925.04×** | 131,107 B byte-exact |
| 1.00 GiB `.zip` Extract | `7-Zip 26.00` | `3.298s` (`310.5 MiB/s`) | **`0.591s`** (**`1,732.3 MiB/s`**) | **5.58×** | 16 files + CRC32 verified |
| 1.00 GiB `.tar` Extract | `7-Zip 26.00` | `0.338s` (`3,029.4 MiB/s`) | **`0.145s`** (**`7,069.7 MiB/s`**) | **2.33×** | 16 files / 1,073,741,824 B |
| Normal `.zip` Extract (400) | `7-Zip 26.00` | `0.425s` | **`0.050s`** | **8.57×** | 400 files + CRC32 verified |
| Normal `.zip` Pack (3,000) | `7-Zip 26.00` | `1.522s` | **`0.078s`** | **19.48×** | Passed `7z t` (1.96 MiB) |
| RAR5 Extract (300) | `unrar 7.20` | `0.158s` | **`0.037s`** | **4.32×** | 300 files + CRC32/BLAKE2sp |
| `.tar.gz` Extract (1,500) | `GNU tar + gzip` | `0.186s` | **`0.082s`** | **2.26×** | 1,500 files extracted |
| Nested `.zip` Unwrap | `7-Zip 26.00` | `10.623s` | **`0.473s`** | **22.47×** | Byte-for-byte match |
| O(1) Tail Preview | `7-Zip 26.00` | `0.056s` | **`0.002s`** | **28.10×** | Single chunk tail seek |
| `.zipr` Dedup Pack (2,000) | `7-Zip 26.00` | `0.569s` | **`0.076s`** | **7.54×** | `.zipr` 204.8 KiB vs `.7z` 31.2 KiB |
| `.zipr` Extract (2,000) | `7-Zip 26.00` | `0.143s` | **`0.028s`** | **5.07×** | 2,000 files + BLAKE3 verified |
| Mmap `.tar` Extract (3,000) | `7-Zip 26.00` | `0.101s` | **`0.042s`** | **2.42×** | Parallel + `fchmod` fast path |

## Known Honest Scope Boundaries

- **Format write support**: All 59 recognized formats support extraction (`10` `Full` read+write, `49` `ExtractOnly`, `0` `IdentifyOnly`).
- **`.zipr` vs `.7z` size**: On the 50% dedup corpus in Run `#52931701780`, solid LZMA2 `.7z` packs smaller (`31.2 KiB`) than chunk-indexed `.zipr` (`204.8 KiB`) — the trade-off that gives `.zipr` O(1) tail seek and parallel random access.
- **Benchmark environment**: Warm page cache on shared 4-vCPU CI runners (`Intel(R) Xeon(R) 6975P-C`); earlier runs used `AMD EPYC` CPUs, so cross-run wall-clock times should be read alongside same-run baseline speedups.
