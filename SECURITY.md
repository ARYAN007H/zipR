# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` (`main`) | Yes |

## Reporting a Vulnerability

Please report suspected security issues via GitHub Security Advisories (`https://github.com/ARYAN007H/zipR/security/advisories/new`) or by opening a minimal issue without publishing weaponized exploit payloads if advisory access is unavailable.

Include:
- Affected crate, parser, or CLI subcommand
- Minimal malformed archive or step-by-step reproduction
- Observed behavior (crash, memory spike, unexpected path write, or hang)

## Defensive Architecture & Safeguards

zipR assumes every archive, disk image, installer, and executable header is hostile untrusted input:

1. **Filesystem Confinement & Symlink Safety**
   - `sanitize_extract_path` and `is_clean_rel_vfs` block parent traversals (`..`), leading roots, UNC/drive prefixes, NTFS Alternate Data Stream colons (`:`), NUL/control bytes, Unicode BiDi override characters (`U+202A..U+202E`, `U+2066..U+2069`), and Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`).
   - Archive symlink entries are skipped during extraction and `pack_directory`; directory `fallback_dirs` and `restore_dir_mtimes` verify targets are not symlinks before mutating metadata.
   - File writes go through `open_or_replace_safe_file`, `open_target_for_policy_with_path`, or `write_safe_file` using `symlink_metadata` plus Unix `O_NOFOLLOW`, and permissions restore via fd-bound `fchmod`.
   - `ConflictPolicy::Skip` is the safe default; `Skip` and `Rename` reserve destinations atomically (`create_new(true)`).
   - `OpenedTarget { created_new }` tracks newly created files so partial outputs from failed, corrupt, or bomb-aborted extractions are reliably unlinked — even under `-y` / overwrite policies — without deleting pre-existing user files.

2. **Authenticated `.zipr` v2, WinZip AES-256 (AE-2), and `.7z` Encryption**
   - Encrypted `.zipr` archives use format v2 (`ZIPR\x02\x00` / `RPIZ\x02\x00`) with Argon2id (default `64 MiB` memory cost, `t=3`, `p=1`, header parameters strictly bounded to `1 MiB..=256 MiB` to block KDF memory-exhaustion DoS).
   - Separate subkeys are derived from the Argon2id master key for keyed BLAKE3 chunk/file digests and `XChaCha20-Poly1305` AEAD (with associated data binding header/metadata).
   - ZIP packing supports O(1)-RAM streaming WinZip AES-256 (AE-2) with `Drop` secret zeroization; `.7z` packing supports AES-256 with optional header encryption (`--no-encrypt-header`).
   - Archive mutation (`delete`/`rename`/`update`) uses streaming staging, atomic `create_new` reservation, and explicit symlink refusal; `@listfile` input is capped at `16 MiB`.
   - Disk image extraction (`QCOW2`, `VDI`, Dynamic & Fixed `VHD`, Android Sparse) enforces a `256 MiB` in-memory cap, `64 GiB` virtual ceiling, QCOW2 v3 `incompatible_features` & alignment checks, `BombGuard`, and `cancel_flag`.
   - Continuous parser hardening runs across 8 `cargo-fuzz` targets (`fuzz_core_archives`, `fuzz_detect`, `fuzz_disk_fs`, `fuzz_filters_crypto`, `fuzz_installers`, `fuzz_rar4`, `fuzz_rar5`, `fuzz_zipr`).
   - RAR5 password checks use constant-time `ct_eq`, spec-accurate single-pass PBKDF2-HMAC-SHA256 key progression (including `kdf_count = 0`), and reject `kdf_count > 24`.
   - CLI supports `--password-stdin` (and GPUI uses a zeroized password modal) so secrets never appear in process argument lists (`ps`/shell history).

3. **Bounded Memory, `ZRL4` Pre-Allocation Guard & Header Integrity**
   - Untrusted header sizes (`Zip`, `Zipr`, `7z`, `RAR5`, `CAB`, `CFB/MSI`, `Gzip`, `Zstd`, `LZMA/LZMA2`, `Bzip2`, `LZ4`, `Brotli`) are capped (`MAX_PREALLOC_CAP = 64 MiB`) prior to `Vec::with_capacity`.
   - Raw `ZRL4` LZ4 block decompression enforces both `MAX_DECOMPRESS_LIMIT` and the mathematical maximum expansion bound (`block_input.len() * 256 + 4096`) *before* resizing the output buffer, blocking tiny crafted chunks claiming huge uncompressed sizes (e.g., 512 MiB on `preview` or `verify`).
   - In-memory single-buffer decode helpers cap outputs at `MAX_DECOMPRESS_LIMIT = 2 GiB` via `Read::take(limit + 1)`, while streaming extractors (`OutputCacheFlusher` + `DropCacheBufWriter` + `AdvisingSliceReader`, `CompoundTarContainer` with `flume::bounded(8)`) stay inside `MemoryMax=128M, MemorySwapMax=0` cgroup v2 caps (`VmHWM <= 5.6 MiB` verified in Run `#50825744917`).
   - `LZMA` reader memory is capped at `256 MiB` and `LZMA2` dictionary size is clamped to `4 KiB..=128 MiB`.
   - Strict raw Deflate `Status::StreamEnd` enforcement, RFC 1952 `FHCRC` checks, concatenated multi-stream `.xz` decoding, NTFS USA sector fixups, and CFB/MSI DIFAT/FAT/mini-FAT cycle detection harden parser paths against malformed inputs and infinite loops.
   - Zero-disk `verify_all` validates CRC32 / BLAKE3 / AEAD digests straight to a sink without writing untrusted bytes to disk.

4. **Zip-Bomb & Recursive Quine Protection**
   - `BombGuard` blocks classic/recursive bombs (including `42.zip`, verified 0 bytes written to disk), with explicit `--max-ratio 0` override for legitimate high-ratio archives.
   - `extract_recursive` enforces aggregate depth (`<= 64`), extracted file count (`<= 250,000`), and expanded byte (`<= 8 GiB`) limits.
   - Per-branch ancestor BLAKE3 hashing blocks recursive archive loops (ZIP quines) while permitting legitimate duplicate sibling archives.

5. **Supply-Chain & Installer Integrity**
   - `install.sh` verifies every downloaded GitHub Release archive against `SHA256SUMS.txt` using `sha256sum` or `shasum -a 256` and aborts immediately on missing or mismatched checksums.

6. **Terminal Escape Neutralization**
   - `zipr list` and `zipr preview` strip ANSI ESC sequences, C0/C1 control codes (`U+0080..U+009F`), and BiDi overrides before printing entry names or preview text.
