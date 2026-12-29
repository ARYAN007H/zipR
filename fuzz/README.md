# zipR Fuzzing (`cargo-fuzz`)

Standalone libFuzzer targets excluded from the main workspace so stable builds stay fast and dependency-free.

## Targets

- `fuzz_detect` — Magic-byte and extension format detection (`detect_format`)
- `fuzz_zipr` — `.zipr` v1/v2 parsing, AEAD/BLAKE3 `verify_all`, and bounded reads
- `fuzz_rar5` — Clean-room RAR4 and RAR5 header parsing and bounded reads
- `fuzz_installers` — CAB, CFB/MSI, AR/DEB, RPM, CPIO, ARJ, LZH, XAR, CHM, WIM, and PE/NSIS (`.exe`) parsers
- `fuzz_disk_fs` — ISO-9660, Android sparse, VHD, VHDX, QCOW2, VDI, VMDK, DMG, HFS+, APFS, NTFS, SquashFS, EXT4, CramFS, UDF, Android LP (`super`), AVB, UEFI (`fd`), LVM2, and raw `.img` parsers
- `fuzz_core_archives` — `.zip`, `.7z`, `.tar`, `.tar.*`, `.gz`, `.xz`, `.bz2`, `.zst`, `.br`, and `.lz4` parsing and bounded reads
- `fuzz_rar4` — Clean-room RAR4 header parsing and entry reads
- `fuzz_filters_crypto` — Executable/delta filters, MS-SZDD, Unix `.Z`, streaming hashers, WinZip AES-256 CTR symmetry, and glob DP matcher

## Running Locally

```bash
cargo install cargo-fuzz
cargo +nightly fuzz run fuzz_detect
cargo +nightly fuzz run fuzz_zipr -- -max_total_time=60
cargo +nightly fuzz run fuzz_rar5 -- -max_total_time=60
cargo +nightly fuzz run fuzz_rar4 -- -max_total_time=60
cargo +nightly fuzz run fuzz_installers -- -max_total_time=60
cargo +nightly fuzz run fuzz_disk_fs -- -max_total_time=60
cargo +nightly fuzz run fuzz_core_archives -- -max_total_time=60
cargo +nightly fuzz run fuzz_filters_crypto -- -max_total_time=60
```

Created and maintained by **ARYAN007H**.
