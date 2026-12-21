# zipR Fuzzing (`cargo-fuzz`)

Standalone libFuzzer targets excluded from the main workspace so stable builds stay fast and dependency-free.

## Targets

- `fuzz_detect` — Magic-byte and extension format detection (`detect_format`)
- `fuzz_zipr` — `.zipr` v1/v2 parsing, AEAD/BLAKE3 `verify_all`, and bounded reads
- `fuzz_rar5` — Clean-room RAR4 and RAR5 header parsing and bounded reads
- `fuzz_installers` — CAB, CFB/MSI, AR/DEB, RPM, CPIO, ARJ, and LZH parsers
- `fuzz_disk_fs` — ISO-9660, Android sparse, VHD, and NTFS parsers

## Running Locally

```bash
cargo install cargo-fuzz
cargo +nightly fuzz run fuzz_detect
cargo +nightly fuzz run fuzz_zipr -- -max_total_time=60
cargo +nightly fuzz run fuzz_rar5 -- -max_total_time=60
cargo +nightly fuzz run fuzz_installers -- -max_total_time=60
cargo +nightly fuzz run fuzz_disk_fs -- -max_total_time=60
```

Created and maintained by **ARYAN007H**.
