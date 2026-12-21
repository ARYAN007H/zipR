# zipR — Production Hardening & Benchmark Walkthrough

Author: **ARYAN007H**
Latest Verified `main`: `111bdaa` (GitHub Actions Run [`#50701470139`](https://github.com/ARYAN007H/zipR/actions/runs/50701470139))

## Summary of Engineering Waves (Waves 8–13)

| PR | Commit | Scope |
| --- | --- | --- |
| PR #33 | `4d39a94` | Symlink-safe `fallback_dirs`, `BombGuard` parity, partial-file cleanup, TAR/ZIP/pack fixes |
| PR #34 | `8f997dd` | Zero-disk verify foundations, low-RAM caps, CLI filters/`--password-stdin`/`--threads`, O(N) `ZipArchive` cache |
| PR #35 | `42a70fb` | `CompoundTarContainer` & `--no-unwrap-tar` |
| PR #39 | `0cef91a` | Container-specific fast zero-disk `verify_all`, single-pass pipelined `extract_compound_tar_streaming`, `--strip-components`, working `--level` across `zip`/`tar.zst`/`tar.gz`/`tar.xz`/`tar.bz2` |
| PR #41 | `ef7109e` | NTFS real `record_size` + USA fixups + Win32/POSIX names; LZH/ARJ/Android Sparse fixes; full CFB/MSI DIFAT+FAT+mini-FAT & `MsiMiniChain`; reverse-depth `restore_dir_mtimes` + 7z `NtTime`/Unix mode; per-file CLI conflict prompt `[y/n/A/N/r/R]` |
| PR #42 | `9fe0000` | Async off-thread GPUI desktop workbench (`extract`, `verify_all`, benchmark, preview with stale-selection guard, nested dive), `<parent>/<stem>` default extract dir, conflict toggle, `Cmd/Ctrl+F` search, `Cmd/Ctrl+K` command palette |
| PR #43 | `111bdaa` | Real-tool end-to-end interop suite (`scripts/interop_test.sh`) verified in CI against `zip`, `unzip`, `tar`, `gzip`, `xz`, `zstd`, `bzip2`, `7z`, and `rar` (RAR5) |

## Benchmark Progression (`#50375641984` on EPYC 9V74 vs `#50701470139` on EPYC 9V45)

*Note: CI runner CPU generation changed between runs (`EPYC 9V74` -> `EPYC 9V45`), so both raw zipR elapsed times and same-run baseline speedups are reported.*

| Workload | Old zipR (`#50375641984`) | New zipR (`#50701470139`) | Time / Throughput Change | Same-Run Baseline (`#50701470139`) | Speedup (`#50701470139`) |
| --- | --- | --- | --- | --- | --- |
| 1.00 GiB `.zip` Extract | `0.614s` (`1,668.1 MiB/s`) | **`0.397s`** (**`2,577.5 MiB/s`**) | **+54.5% MiB/s** (`-35.3%` time) | `2.962s` (`7-Zip 26.00`) | **7.46×** |
| 1.00 GiB `.tar` Extract | `0.192s` (`5,320.3 MiB/s`) | **`0.131s`** (**`7,820.7 MiB/s`**) | **+47.0% MiB/s** (`-31.8%` time) | `0.270s` (`7-Zip 26.00`) | **2.06×** |
| Solid Tail Seek (2,800 files) | `0.0042s` (`441.75×`) | **`0.0033s`** | `-21.4%` time | `1.5316s` (`7-Zip 26.00`) | **460.42×** |
| Nested `.zip` Unwrap | `2.411s` (`6.53×`) | **`1.456s`** | **-39.6% time** | `13.047s` (`7-Zip 26.00`) | **8.96×** |
| Normal `.zip` Pack (3,000) | `0.099s` (`14.65×`) | **`0.076s`** | **-23.2% time** | `1.047s` (`7-Zip 26.00`) | **13.71×** |
| Normal `.zip` Extract (400) | `0.073s` (`8.35×`) | **`0.057s`** | **-21.9% time** | `0.248s` (`7-Zip 26.00`) | **4.32×** |
| `.tar.gz` Extract (1,500) | `0.084s` (`3.15×`) | **`0.068s`** | **-19.0% time** | `0.236s` (`GNU tar + gzip`) | **3.46×** |
| `.zipr` Extract (2,000) | `0.151s` (`1.36×`) | **`0.140s`** | `-7.3%` time | `0.183s` (`7-Zip 26.00`) | **1.30×** |
| RAR5 Extract (300) | `0.048s` (`6.87×`) | **`0.048s`** | Unchanged | `0.285s` (`unrar 7.20`) | **5.99×** |
| O(1) Tail Preview | `0.003s` (`15.35×`) | **`0.003s`** | Unchanged | `0.045s` (`7-Zip 26.00`) | **14.26×** |
| Mmap `.tar` Extract (3,000) | `0.121s` (`2.17×`) | `0.127s` | `+5.0%` time (variance + mtime/fchmod) | `0.181s` (`7-Zip 26.00`) | **1.42×** |
| `.zipr` Dedup Pack (2,000) | `0.069s` (`8.89×`) | `0.110s` | Regression (`+59.4%` time — v2 auth metadata / runner variance) | `0.399s` (`7-Zip 26.00`) | **3.63×** |

## Known Honest Scope Boundaries

- **RAR4 compressed methods (`m1..m5`)**: Store (`m0`) is supported; compressed RAR3/4 methods return explicit unsupported errors rather than faking output.
- **Identify-only formats**: 19 of the 59 recognized formats (including `WIM`, `CHM`, `NSIS`, `DMG`, `UDF`, `EXT`, `APFS`, `SquashFS`, `QCOW2`, etc.) are detected and classified without full extraction.
- **`.zipr` vs `.7z` size**: On repetitive text corpora, `.7z` (solid LZMA2) packs smaller (`30.8 KiB`) than chunk-indexed `.zipr` (Zstd, `209.6 KiB`) — the trade-off that gives `.zipr` O(1) tail seek and parallel random access.
