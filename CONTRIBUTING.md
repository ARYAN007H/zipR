# Contributing to zipR

Thank you for contributing to **zipR** (created and maintained by **ARYAN007H**). Every optimization, parser fix, and UI change must remain verifiable, cross-platform, memory-safe on low-RAM hardware, and hardened against malformed inputs.

## Workspace Structure

- `crates/zipr-core`: Memory-mapped `ArchiveSource`, `VfsEntry`, `ArchiveContainer`, `OpenedTarget`, `OutputCacheFlusher`, `DropCacheBufWriter`, `AdvisingSliceReader`, `SolidBlockCache`, `BombGuard`, path sanitization, symlink-safe helpers, and preview classification.
- `crates/zipr-codecs`: `zlib-rs` Deflate/Gzip/Zlib, Zstd, LZ4 (including `ZRL4` raw blocks), Brotli, Bzip2, LZMA/LZMA2, BCJ/Delta/LZW/SZDD filters, BLAKE3, CRC32/CRC64, BLAKE2sp, Argon2id, and XChaCha20-Poly1305 AEAD.
- `crates/zipr-format`: Native `.zipr` chunk-indexed container format (`v1` plaintext + `v2` AEAD).
- `crates/zipr-rar`: Clean-room RAR4 (`m0`) and RAR5 specification-based decoder.
- `crates/zipr-formats`: Format detector and container readers for 59 formats (10 Full, 32 Extract-only, 17 Identify-only), streaming `DiskImageContainer`, safe archive mutation (`delete`/`rename`/`update`), pipelined `CompoundTarContainer`, and parallel recursive extraction.
- `crates/zipr-cli`: High-throughput CLI (`zipr`) with 7-Zip-style aliases.
- `crates/zipr-app`: GPUI desktop workbench (`zipr-gui`).
- `benchmarks/`: Deterministic multi-domain benchmark harness (`run_suite.py`).
- `scripts/interop_test.sh`: Real-tool end-to-end interoperability suite (`zip`, `unzip`, `tar`, `gzip`, `xz`, `zstd`, `bzip2`, `7z`, `rar`).
- `install.sh`: SHA-256-verifying POSIX installer for Linux `x86_64` and macOS `arm64`.
- `docs/`: Static GitHub Pages site (`npm test`), backed by `docs/data/benchmarks.json` and `docs/data/formats.json`.

## Development Workflow

### Compiler Checks & Rust Tests

The workspace targets zero compiler and manifest warnings across all targets:

```bash
cargo check --workspace --all-targets
cargo test --workspace
```

### Real-Tool Interoperability Test

```bash
cargo build --release -p zipr-cli
bash scripts/interop_test.sh ./target/release/zipr
```

### Running Benchmarks

Every performance claim in Markdown docs or `docs/` must come verbatim from `benchmarks/run_suite.py` (with the exact CI run ID, commit SHA, and CPU model noted):

```bash
cargo build --release -p zipr-cli
python3 benchmarks/run_suite.py --zipr ./target/release/zipr --json-out ./ci-results.json
```

When running in CI, pass `--ci-run-id`, `--ci-url`, and `--git-sha` (or rely on GitHub Actions env vars) so receipts remain traceable. Do not skew datasets mid-comparison or hide model contradictions — report `model_valid`, absolute times, baseline versions, and runner specs honestly.

### Script & Site Checks

```bash
sh -n install.sh
python3 -m py_compile benchmarks/run_suite.py
npm run lint
npm test
```

## Pull Request Checklist

1. Any binary parser validates lengths with checked arithmetic, caps `Vec::with_capacity` hints (`MAX_PREALLOC_CAP`), bounds raw block expansions (such as `ZRL4`) before allocation, and guarantees strictly positive loop progress.
2. Additions include regression tests covering truncated/overflowed headers, symlink escapes, and path traversal payloads where relevant.
3. Extraction paths respect `ConflictPolicy`, `BombGuard`, `OpenedTarget { created_new }` partial-file cleanup, and OS-gated metadata restoration.
4. Changes to `FormatId::support()` or `FormatId::descriptor()` keep `docs/data/formats.json` in exact sync (10 Full / 32 ExtractOnly / 17 IdentifyOnly; 42 readable, 10 writable).
5. `cargo check --workspace --all-targets` stays warning-free and all 119 Rust workspace tests + 5 Pages/site tests pass across Linux (`x86_64`), macOS (`aarch64`), and Windows (`x86_64`).
