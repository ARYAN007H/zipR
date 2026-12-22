# zipR — Production Hardening & Benchmark Walkthrough

Author: **ARYAN007H**
Verified `main` Benchmark Receipt: Run [`#50826532573`](https://github.com/ARYAN007H/zipR/actions/runs/50826532573) (`bd873c3`, `AMD EPYC 9V74`, 4 vCPU)
Verified Low-RAM Cgroup Receipt: Run [`#50825744917`](https://github.com/ARYAN007H/zipR/actions/runs/50825744917) (`36296c5`, `MemoryMax=128M, MemorySwapMax=0`)

## Summary of Engineering Waves

| Wave / PR | Focus |
| --- | --- |
| Waves 8–13 (PRs #33–#43) | Symlink safety, `BombGuard`, zero-disk `verify_all`, `CompoundTarContainer`, CFB/MSI & NTFS hardening, reverse-depth `restore_dir_mtimes`, async GPUI workbench, real-tool `scripts/interop_test.sh` |
| Waves 15–17 | Eliminated `ConflictPolicy::Skip` `statx` probes + Linux `fchmod`, parallel `.tar` extraction, 32 MiB shared-chunk cache, zero-copy `Store`, split `.001+` volumes, honest RAR4 `m1..m5` diagnostics, standalone `fuzz/` targets |
| Wave 18 | Blocked recursive `42.zip` bombs (0 B written), `OpenedTarget { created_new }` cleanup even under `-y`, `--max-ratio 0` guidance, `ZRL4` raw LZ4 blocks in `.zipr` |
| Wave 19 | Parallel 1 MiB independent-block Deflate writer for `.zip`, parallel multi-chunk `.zipr` extract with single-pass `file_blake3`, `MADV_DONTNEED`, 7-Zip-style CLI aliases (`x`/`a`/`l`/`t`/`p`/`b`/`f`) |
| Wave 20 | `OutputCacheFlusher` (`sync_file_range` + `POSIX_FADV_DONTNEED`), `DropCacheBufWriter`, `AdvisingSliceReader`, cgroup v2 auto-tuning (`VmHWM 5.5–5.6 MiB` at `2.50 GiB` in `128M` cgroup) |
| Wave 21 (`f0ff1b0`) & Overhaul (`#55`) | WinZip AES-256 (AE-2) & `.7z` encryption, streaming QCOW2/VDI/Dynamic VHD (`256 MiB` cap, `64 GiB` virtual ceiling), archive mutation (`delete`/`rename`/`update`), single-stream R/W (`10/32/17`), `-x`/`-v`/`@listfile`/`--stdout`/`zipr hash`, GPUI multi-select/cancel/zeroized password modal, 8 `cargo-fuzz` targets, zero warnings, `ZRL4` pre-alloc guard, `install.sh`, `run_suite.py`, `119` Rust + `5` site tests, redesigned GitHub Pages |

## Verified Multi-Domain Benchmarks (`#50826532573` · `AMD EPYC 9V74`, 4 vCPU)

| Workload | Baseline | Baseline Time | zipR (`#50826532573`) | Speedup |
| --- | --- | ---: | ---: | ---: |
| Solid Tail Seek (2,800 files) | `7-Zip 26.00` | `2.0404s` | **`0.0046s`** | **446.70×** |
| 1.00 GiB `.zip` Extract | `7-Zip 26.00` | `3.931s` (`260.5 MiB/s`) | **`0.660s`** (**`1,552.5 MiB/s`**) | **5.96×** |
| 1.00 GiB `.tar` Extract | `7-Zip 26.00` | `0.361s` (`2,836.6 MiB/s`) | **`0.162s`** (**`6,321.7 MiB/s`**) | **2.23×** |
| Normal `.zip` Extract (400) | `7-Zip 26.00` | `0.323s` | **`0.063s`** | **5.15×** |
| Normal `.zip` Pack (3,000) | `7-Zip 26.00` | `1.589s` | **`0.118s`** | **13.51×** |
| Clean-Room RAR5 Extract (300) | `unrar 7.20` | `0.183s` | **`0.055s`** | **3.35×** |
| `.tar.gz` Extract (1,500) | `GNU tar + gzip` | `0.316s` | **`0.102s`** | **3.10×** |
| Nested `.zip` Unwrap (10,000) | `7-Zip 26.00` | `17.362s` | **`2.011s`** | **8.63×** |
| O(1) Tail Preview | `7-Zip 26.00` | `0.059s` | **`0.004s`** | **15.85×** |
| `.zipr` Dedup Pack (2,000) | `7-Zip 26.00` | `0.537s` | **`0.056s`** | **9.51×** |
| `.zipr` Extract (2,000) | `7-Zip 26.00` | `0.219s` | **`0.141s`** | **1.55×** |
| Mmap `.tar` Extract (3,000) | `7-Zip 26.00` | `0.280s` | **`0.061s`** | **4.58×** |

Syscalls (`strace -f -c`): **`12,951` vs `45,293`** on 3,000 `.tar` files (**3.50× fewer**); **`2,350` vs `16,284`** on 400 `.zip` files (**6.93× fewer**). Edge cases: **9/9 passed**.

## 2.50 GiB Low-RAM Cgroup Proof (`#50825744917` · `MemoryMax=128M, MemorySwapMax=0`)

| Dataset | Format & Op | Mode | Time | Throughput | `RssAnon` | `VmHWM` |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| JSONL | `.zip` (l6, 4t) Extract | 128M Cgroup | `23.33s` | `109.7 MiB/s` | `0.8 MiB` | **`5.6 MiB`** |
| JSONL | `.zipr` (Zstd l1, 4t) Extract | 128M Cgroup | `22.69s` | `112.8 MiB/s` | `0.8 MiB` | **`5.6 MiB`** |
| Random | `.zipr` (Zstd l1, 4t) Extract | 128M Cgroup | `20.52s` | `124.8 MiB/s` | `0.8 MiB` | **`5.5 MiB`** |
| Random | `.zip` (l6, 4t) Extract | 128M Cgroup | `23.31s` | `109.8 MiB/s` | `0.8 MiB` | **`5.6 MiB`** |

*Full 10-run matrix (including unrestricted packs/extracts) is recorded in [`docs/data/benchmarks.json`](./docs/data/benchmarks.json).*

## Known Honest Scope Boundaries

- **RAR4 compressed methods (`m1..m5`)**: Store (`m0`) is supported; compressed RAR3/4 methods return explicit unsupported errors rather than faking output.
- **VHD**: Both Fixed and Dynamic `conectix` VHD images are extractable (streaming, `256 MiB` in-memory cap, `64 GiB` virtual ceiling).
- **Identify-only formats (17 / 59)**: `WIM`, `CHM`, `NSIS`, `XAR`, `DMG`, `UDF`, `EXT`, `HFS+`, `APFS`, `SquashFS`, `CramFS`, `VHDX`, `VMDK`, `UEFI`, `AVB`, `LVM`, and `LP` are detected and classified without extraction.
- **`.zipr` vs `.7z` size**: On repetitive synthetic text corpora, solid `.7z` (LZMA2) packs smaller (`31.3 KiB`) than chunk-indexed `.zipr` (Zstd, `209.6 KiB`) — the trade-off enabling `.zipr`'s O(1) tail seek and parallel random access.
- **Roofline model note**: Two rows (`normal_zip_extract`, `tar_1gib_extract`) carry `model_valid: false` in `per_format_bounds` because single-threaded Python 4 MiB sequential writes measured `4.25 GiB/s` while parallel Rust extraction exceeded that single-core estimate.
