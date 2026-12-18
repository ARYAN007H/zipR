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
   - Archive symlink entries are ignored during extraction and skipped during `pack_directory`.
   - Every directory verification (`verify_existing_dir_not_symlink`) and file write (`open_or_replace_safe_file`, `open_target_for_policy`, `write_safe_file`) uses `symlink_metadata` plus Unix `O_NOFOLLOW` so pre-existing symlinks cannot divert writes outside `dest_dir`.
   - Permissions are restored via descriptor-bound `fchmod` (`set_file_permissions_safe`) instead of path-based `chmod`, eliminating post-close symlink races.
   - `ConflictPolicy::Skip` and `ConflictPolicy::Rename` reserve destinations atomically (`create_new(true)`), and duplicate target paths serialize safely without losing entries.

2. **Bounded Decompression, Cryptography & Header Integrity**
   - Untrusted header sizes (`Zip`, `Zipr`, `7z`, `RAR5`, `CAB`, `MsiCom`, `Gzip`, `Zstd`, `LZMA/LZMA2`, `Bzip2`, `LZ4`, `Brotli`) are capped (`MAX_PREALLOC_CAP = 64 MiB`) prior to `Vec::with_capacity`.
   - Stream decoders enforce `MAX_DECOMPRESS_LIMIT` (`2 GiB` per entry) using `Read::take(limit + 1)`, strict raw Deflate `Status::StreamEnd` verification, RFC 1952 `FHCRC` header CRC16 checks, and concatenated multi-stream `.xz` decoding.
   - RAR5 password verification uses constant-time `ct_eq`, spec-accurate single-pass PBKDF2-HMAC-SHA256 key progression (including `kdf_count = 0` fix), and rejects `kdf_count > 24` to prevent KDF DoS.
   - Checked arithmetic (`checked_add`, `checked_mul`, `saturating_add`, `usize::try_from`) prevents integer wrap-around and infinite forward loops across TAR, RAR4/RAR5, AR/DEB, CPIO, XAR, WIM, ARJ, CFB, ISO-9660, GPT, MBR, FAT, NTFS, DMG, VHD, IHEX, SWF, FLV, and Android sparse images.

3. **Recursive Bomb & Quine Protection**
   - `extract_recursive` caps depth (`<= 64`), total extracted files (`<= 250,000`), and total expanded bytes (`<= 8 GiB`).
   - Per-branch ancestor BLAKE3 hashing detects and rejects recursive archive loops (ZIP quines) while allowing legitimate duplicate sibling archives.

4. **Terminal Escape Neutralization**
   - `zipr list` and `zipr preview` strip ANSI ESC sequences, C0 and C1 (`U+0080..U+009F`) control codes, and BiDi directional overrides before printing entry names or file contents to stdout.
