# Contributing to zipR

Thank you for helping improve zipR! Every optimization, parser addition, and UI refinement must remain verifiable, cross-platform, and hardened against malformed inputs.

## Workspace Structure

- `crates/zipr-core`: Memory-mapped `ArchiveSource`, `VfsEntry`, `ArchiveContainer`, parallel `extract_to`, `SolidBlockCache`, path sanitization, symlink-safe file helpers, and preview classification.
- `crates/zipr-codecs`: Hardware-accelerated `zlib-rs` Deflate/Gzip/Zlib, Zstd, LZ4, Brotli, Bzip2, LZMA/LZMA2, BCJ/Delta filters, BLAKE3, CRC32/CRC64, BLAKE2sp, Argon2id, and XChaCha20-Poly1305.
- `crates/zipr-format`: Native `.zipr` chunk-indexed container format (`RPIZ\x01\x00` tail index).
- `crates/zipr-rar`: Clean-room RAR4 and RAR5 specification-based decoder.
- `crates/zipr-formats`: Format detector and 59-format container/filesystem/executable readers + parallel recursive extraction.
- `crates/zipr-cli`: High-throughput CLI (`zipr`).
- `crates/zipr-app`: Zed-inspired GPUI desktop workbench (`zipr-gui`).
- `benchmarks/`: Deterministic multi-domain benchmark harness (`run_suite.py`).
- `docs/`: Static GitHub Pages showcase + interactive simulator (`npm test`).

## Development Workflow

### Running Rust Tests

```bash
cargo test -p zipr-core -p zipr-codecs -p zipr-format -p zipr-rar -p zipr-formats -p zipr-cli
```

Run desktop workbench state tests:

```bash
cargo test -p zipr-app
```

### Running Benchmarks

Every performance claim in documentation or the website must be reproducible using:

```bash
cargo build --release -p zipr-cli
python3 benchmarks/run_suite.py --zipr ./target/release/zipr
```

Do not alter dataset sizes mid-comparison to inflate speedups, and always confirm parity counts and checksums between baseline tools (`7z`, `unrar`, `tar`) and `zipr`.

### GitHub Pages & UI Checks

```bash
npm run lint
npm test
```

## Pull Request Checklist

1. Any new or modified binary parser checks header lengths with checked arithmetic, bounds `Vec::with_capacity` hints, and checks loop offsets for strictly positive forward progress.
2. Additions include unit or chaos regression coverage verifying zero panics on truncated/overflowed headers and path traversal payloads.
3. No unverified external assets or placeholder telemetry are added to `docs/`.
4. Code compiles cleanly across Linux (`x86_64`), macOS (`aarch64`), and Windows (`x86_64`).
