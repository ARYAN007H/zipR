# Security Summary

**Reviewed Files**: 14
**Issues Resolved**: 6

### Issues Resolved
| Area | File | Line | What Was Happening | Impact | Status | How It Was Fixed |
|---|---|---|---|---|---|---|
| Symlink & Collision Writes | `crates/zipr-core/src/vfs.rs` / `crates/zipr-formats/src/lib.rs` | 408 / 218 | Raw `File::create` and `fs::write` could follow pre-existing destination symlinks, and intra-archive file/dir collisions caused mid-extract failures. | High | Fixed | Replaced writes with `open_or_replace_safe_file` / `write_safe_file` checking `symlink_metadata`, verified ancestor dirs with `verify_existing_dir_not_symlink`, skipped archive/pack symlinks, and rejected intra-archive file/dir collisions upfront. |
| Unsafe Path Characters & Reserved Names | `crates/zipr-core/src/vfs.rs` | 535 | Path sanitization checked traversal segments (`..`) and prefixes, leaving Windows device names (`CON`, `NUL.txt`), drive letters (`C:`) on POSIX hosts, control bytes, and BiDi directional overrides unblocked. | Medium | Fixed | Added `has_unsafe_path_chars`, `is_windows_reserved_segment`, and cross-platform drive-letter rejection (`C:`, `D:`) enforced in `sanitize_extract_path` and `is_clean_rel_vfs`. |
| Unbounded Decompression & Header Pre-Allocation | `crates/zipr-codecs/src/codecs.rs` / `crates/zipr-format/src/lib.rs` | 15 / 195 | Untrusted archive headers could request multi-gigabyte `Vec::with_capacity` allocations or stream infinite zip-bomb outputs into memory. | High | Fixed | Clamped header pre-allocations to `64 MiB` (`bounded_prealloc`) and wrapped stream decoders with `read_to_end_bounded` (`2 GiB` cap via `Read::take`). Checked `ZDIR` entry counts against remaining buffer size. |
| Integer Wrap-Around & Infinite Parser Loops | `crates/zipr-formats/src/disk_fs.rs` / `crates/zipr-formats/src/installers.rs` / `crates/zipr-rar/src/rar5.rs` | 389 / 110 / 285 | Corrupted lengths/offsets (`u32::MAX`, `bytes_per_sec = 0`, zero step sizes, or large bit shifts) could overflow offsets, divide by zero, or loop infinitely on malformed files. | High | Fixed | Switched offset arithmetic to `checked_add`/`checked_mul`, validated sector geometry (`512..=4096` power-of-two), bounded RAR bit shifts, guaranteed strict forward progress (`next_pos <= pos`), and fixed UTF-8 slice boundaries in Intel HEX. |
| Recursive Quines & Archive Bomb Expansion | `crates/zipr-formats/src/lib.rs` | 133 | Recursive extraction (`extract -r`) checked nesting depth alone, leaving self-referential ancestor cycles (quines) or wide exponential fan-out archives unbounded. | High | Fixed | Added `RecursiveGuard` enforcing `<= 64` depth, `<= 8 GiB` output, and `<= 250,000` files plus per-branch `BLAKE3` ancestor cycle detection (without blocking identical sibling archives). |
| Terminal Escape Injection | `crates/zipr-cli/src/main.rs` | 111 | Raw entry names and text previews from untrusted archives printed directly to stdout could inject ANSI escape sequences or BiDi overrides. | Low | Fixed | Added `sanitize_terminal_text` stripping ESC (`\x1b`), C0/DEL control bytes, and BiDi overrides on `list` and `preview` outputs. |

### Safeguards Verified
| Area | File | How It's Protected |
|---|---|---|
| Preview Server Static Serving | `server.js` | Canonicalizes paths with `path.resolve` and enforces strict `resolved.startsWith(docsRoot + path.sep)` confinement with `X-Content-Type-Options: nosniff`. |
| Website Dynamic DOM Rendering | `docs/app.js` | Escapes dynamic strings or constructs DOM nodes with `textContent` / safe attributes rather than injecting unescaped external input. |
| Cryptographic Key Derivation | `crates/zipr-codecs/src/lib.rs` | Uses Argon2id key derivation and authenticated XChaCha20-Poly1305 AEAD for encrypted `.zipr` containers. |
| CI & Cross-Platform Verification | `.github/workflows/ci.yml` | GitHub Actions Run `50058029031` (`e9ef09a`) passed `32/32` workspace security/chaos tests, `1.00 GiB` `.zip`/`.tar` endurance checks, and Linux/macOS/Windows desktop builds. |

## PoC Verification

### Symlink Directory Escape Through Nested Archive Unwrap

#### Summary
| Field | Value |
|---|---|
| Issue Type | Arbitrary File Overwrite via Destination Symlink |
| Impact | High |
| Affected File | `crates/zipr-formats/src/lib.rs:849` |
| Test Scenario | Pre-existing symlink `nested_sym_out/bundle/dir -> <outside_dir>` with nested archive entry `bundle.zip -> dir/outside_secret.txt` |

#### How It Was Fixed
Added `verify_existing_dir_not_symlink` checks whenever an existing directory is encountered during extraction or nested fast unwrap, combined with `open_or_replace_safe_file` checking `fs::symlink_metadata` before file creation/truncation.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | `extract_recursive` unpacks outer `bundle.zip` in-memory via `try_fast_unwrap_nested_zip` | Enters nested ZIP fast path |
| 2 | Encountering existing parent `nested_sym_out/bundle/dir` triggers `ErrorKind::AlreadyExists` branch | Invokes `verify_existing_dir_not_symlink` |
| 3 | `fs::symlink_metadata` reports `is_symlink() == true` | Immediately returns `Err(ZiprError::PathTraversal)` |
| 4 | File write never executes; `outside_secret.txt` stays untouched (`DO_NOT_TOUCH`) | **Handled Safely** |

#### Conclusion
**Fix Verified** - Verified by `blocks_tar_gz_and_zip_traversal_symlinks_reserved_names_and_collisions` in `crates/zipr-formats/src/lib.rs`, confirming symlinks outside the extraction root can never be traversed or overwritten.

### Untrusted Header Allocation Bomb (`ZDIR` & RAR5 LZSS)

#### Summary
| Field | Value |
|---|---|
| Issue Type | Memory Exhaustion / Allocation Bomb from Malformed Header |
| Impact | High |
| Affected File | `crates/zipr-format/src/lib.rs:195` |
| Test Scenario | Crafted `ZDIR` directory buffer declaring `chunk_count = u32::MAX` inside a <200-byte `.zipr` file |

#### How It Was Fixed
Bounded container pre-allocations against remaining compressed byte lengths (`cur.0.len() / MIN_RECORD_BYTES`) and clamped stream pre-allocation caps to `64 MiB` (`bounded_prealloc`), plus enforced a `2 GiB` decompression ceiling (`MAX_DECOMPRESS_LIMIT`).

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | `ZiprContainer::open` parses trailer and invokes `decode_binary_dir` | Enters directory decoder |
| 2 | `chunk_count` is checked against `cur.0.len() / 74` before `Vec::with_capacity` | Overflow count exceeds physical buffer capacity |
| 3 | Decoder returns `Err(ZiprError::CorruptHeader)` without allocating | **Handled Safely** |

#### Conclusion
**Fix Verified** - Verified by `rejects_truncated_or_oom_zdir_header`, `zip_bomb_bounded_decompression`, and the 1,200-case `chaos_1200_mutated_truncated_and_overflow_containers_never_panic_or_oom` test suite (`CI 50058029031`).
