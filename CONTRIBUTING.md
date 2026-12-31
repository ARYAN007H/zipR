# Contributing to zipR

Thank you for contributing to **zipR** (created and maintained by **ARYAN007H**). Every optimization, parser fix, and UI change must remain verifiable, cross-platform, memory-safe on low-RAM hardware, and hardened against malformed inputs.

## Workspace Structure

- `crates/zipr-core`: Memory-mapped `ArchiveSource`, `VfsEntry`, `ArchiveContainer` (including `verify_all`), parallel `extract_to`, `SolidBlockCache`, `BombGuard`, path sanitization, symlink-safe file/dir helpers, and preview classification.
- `crates/zipr-codecs`: `zlib-rs` Deflate/Gzip/Zlib, Zstd, LZ4, Brotli, Bzip2, LZMA/LZMA2, clean-room LZX/XPRESS/LZMS/LZFSE/LZVN, BCJ/Delta/LZW/SZDD filters, BLAKE3 (plain + keyed), CRC32/CRC64, BLAKE2sp, Argon2id, and XChaCha20-Poly1305 AEAD.
- `crates/zipr-format`: Native `.zipr` chunk-indexed container format (`v1` plaintext + `v2` AEAD).
- `crates/zipr-rar`: Clean-room RAR4 and RAR5 specification-based decoder.
- `crates/zipr-formats`: Format detector, 59-format container/filesystem/executable readers (10 full read+write, 49 extract-only), single-pass `CompoundTarContainer`, atomic archive mutation, and parallel recursive extraction.
- `crates/zipr-cli`: High-throughput CLI (`zipr`).
- `crates/zipr-app`: GPUI desktop workbench (`zipr-gui`).
- `fuzz/`: Standalone `cargo-fuzz` libFuzzer targets (excluded from the main workspace).
- `benchmarks/`: Deterministic multi-domain benchmark harness (`run_suite.py`).
- `scripts/interop_test.sh`: Real-tool end-to-end interoperability suite (`zip`, `unzip`, `tar`, `gzip`, `xz`, `zstd`, `bzip2`, `7z`, `rar`).
- `packaging/` & `.github/workflows/release.yml`: Native cross-platform installers (Linux `.deb`, macOS `.dmg`/`.app`, Windows Inno Setup `-setup.exe` + `install.ps1`), pure-stdlib icon generator, and tag-triggered release pipeline.
- `docs/`: Static GitHub Pages site (`npm test`).

## Development Workflow

### Running Rust Tests

```bash
cargo test -p zipr-core -p zipr-codecs -p zipr-format -p zipr-rar -p zipr-formats -p zipr-cli
cargo test -p zipr-app
```

### Real-Tool Interoperability Test

```bash
cargo build --release -p zipr-cli
bash scripts/interop_test.sh ./target/release/zipr
```

### Running Benchmarks

Every performance claim in docs or `docs/` must come verbatim from `benchmarks/run_suite.py` (with the exact CI run ID and CPU model noted):

```bash
cargo build --release -p zipr-cli
python3 benchmarks/run_suite.py --zipr ./target/release/zipr
```

Never skew datasets mid-comparison or hide regressions. Report absolute times, throughput, baseline versions, and runner specs honestly.

### GitHub Pages & Site Checks

```bash
npm run lint
npm test
```

## Pull Request Checklist

1. Any binary parser validates lengths with checked arithmetic, caps `Vec::with_capacity` hints (`MAX_PREALLOC_CAP`), and guarantees strictly positive loop progress.
2. Additions include regression tests covering truncated/overflowed headers, symlink escapes, and path traversal payloads where relevant.
3. Extraction paths respect `ConflictPolicy`, `BombGuard`, partial-file cleanup, and OS-gated metadata restoration.
4. No unverified external assets, fake telemetry, or hardcoded credentials are committed.
5. CI passes across Linux (`x86_64`), macOS (`aarch64`), and Windows (`x86_64`).
