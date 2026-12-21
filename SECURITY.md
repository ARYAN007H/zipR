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
   - `ConflictPolicy::Skip` is the safe default; `Skip` and `Rename` reserve destinations atomically (`create_new(true)`). Partial output files are cleaned up on extraction failure.

2. **Authenticated `.zipr` v2 Cryptography & KDF Bounds**
   - Encrypted `.zipr` archives use format v2 (`ZIPR\x02\x00` / `RPIZ\x02\x00`) with Argon2id (default `64 MiB` memory cost, `t=3`, `p=1`, header parameters strictly bounded to `1 MiB..=256 MiB` to block KDF memory-exhaustion DoS).
   - Separate subkeys are derived from the Argon2id master key for keyed BLAKE3 chunk/file digests and `XChaCha20-Poly1305` AEAD (with associated data binding header/metadata).
   - RAR5 password checks use constant-time `ct_eq`, spec-accurate single-pass PBKDF2-HMAC-SHA256 key progression (including `kdf_count = 0`), and reject `kdf_count > 24`.
   - CLI supports `--password-stdin` so secrets never appear in process argument lists (`ps`/shell history).

3. **Bounded Memory, Decompression & Header Integrity**
   - Untrusted header sizes (`Zip`, `Zipr`, `7z`, `RAR5`, `CAB`, `CFB/MSI`, `Gzip`, `Zstd`, `LZMA/LZMA2`, `Bzip2`, `LZ4`, `Brotli`) are capped (`MAX_PREALLOC_CAP = 64 MiB`) prior to `Vec::with_capacity`.
   - In-memory single-buffer decode helpers cap outputs at `MAX_DECOMPRESS_LIMIT = 2 GiB` via `Read::take(limit + 1)`, while streaming extractors (including `CompoundTarContainer` with bounded `flume::bounded(8)` backpressure) handle large archives safely under configurable `BombGuard` byte/file limits.
   - `LZMA` reader memory is capped at `256 MiB` and `LZMA2` dictionary size is clamped to `4 KiB..=128 MiB`.
   - Strict raw Deflate `Status::StreamEnd` enforcement, RFC 1952 `FHCRC` checks, concatenated multi-stream `.xz` decoding, NTFS USA sector fixups, and CFB/MSI DIFAT/FAT/mini-FAT cycle detection harden parser paths against malformed inputs and infinite loops.
   - Zero-disk `verify_all` validates CRC32 / BLAKE3 / AEAD digests straight to a sink without writing untrusted bytes to disk.

4. **Recursive Bomb & Quine Protection**
   - `extract_recursive` enforces aggregate depth (`<= 64`), extracted file count (`<= 250,000`), and expanded byte (`<= 8 GiB`) limits.
   - Per-branch ancestor BLAKE3 hashing blocks recursive archive loops (ZIP quines) while permitting legitimate duplicate sibling archives.

5. **Terminal Escape Neutralization**
   - `zipr list` and `zipr preview` strip ANSI ESC sequences, C0/C1 control codes (`U+0080..U+009F`), and BiDi overrides before printing entry names or preview text.
