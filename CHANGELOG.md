# Changelog

## `0.1.0` — Production Hardening, 1 GiB Endurance Suite & Reimagined Docs

### Security & Reliability
- Hardened `zipr-core` path sanitization against Unicode BiDi overrides, C0/ESC control bytes, and Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`).
- Enforced symlink-safe extraction (`verify_existing_dir_not_symlink`, `open_or_replace_safe_file`, `write_safe_file`) across `zipr-core`, `zipr-format`, `zipr-rar`, `zipr-formats` parallel layers, nested ZIP unwrap, and streaming `.tar.gz`.
- Bounded all untrusted header pre-allocations (`<= 64 MiB`) and decompression stream limits (`<= 2 GiB` per entry).
- Added checked integer/offset arithmetic and zero-step forward-progress loop exits across RAR4/RAR5, FAT, NTFS, GPT, MBR, ISO, DMG, Android Sparse, AR/DEB, CPIO, CAB, XAR, WIM, ARJ, CFB/MSI, IHEX, and FLV parsers.
- Added `RecursiveGuard` with per-branch `BLAKE3` ancestor tracking (stopping ZIP quines while preserving duplicate sibling archives) and `8 GiB` / `250,000` file recursive bomb limits.
- Neutralized terminal ANSI escape / control sequences in `zipr list` and `zipr preview`.
- Added 1,200+ deterministic chaos/fuzz/attack tests in `crates/zipr-formats` alongside unit tests across all crates.

### Benchmarks & Docs
- Added verifiable `1.00 GiB` (1,024 MiB) sustained `.zip` and `.tar` extraction benchmark workloads to `benchmarks/run_suite.py`.
- Added `SECURITY.md`, `CONTRIBUTING.md`, `ARCHITECTURE.md`, `CHANGELOG.md`, and `walkthrough.md`.
- Updated `server.js` to load CI receipt metadata dynamically from `docs/data/benchmarks.json`.
- Reimagined the GitHub Pages presentation site (`docs/`).
