# Architecture

zipR separates format parsing, SIMD compression codecs, native container indexing, clean-room RAR decoding, parallel extraction, CLI execution, and GPU-accelerated desktop UI across a 7-crate Rust workspace.

## Workspace Dependency Graph

```text
           +-----------+        +-----------+
           | zipr-cli  |        | zipr-app  |
           +-----+-----+        +-----+-----+
                 \                  /
                  v                v
                 +------------------+
                 |   zipr-formats   |  (59-format detector, ISO/NTFS/EXT/DMG, parallel ZIP/TAR/7z, extract -r)
                 +---+----+----+----+
                    /     |     \
                   v      v      v
        +-----------+  +----------+  +-----------+
        |zipr-format|  | zipr-rar |  | zipr-core |
        |  (.zipr)  |  | (RAR4/5) |  | (VFS/mmap)|
        +-----+-----+  +----+-----+  +-----+-----+
               \            |             /
                v           v            v
                 +----------------------+
                 |     zipr-codecs      |  (zlib-rs, Zstd, LZ4, LZMA2, BLAKE3, Argon2id, XChaCha20)
                 +----------------------+
```

## Core Performance Techniques

1. **Zero-Copy Memory Mapping (`zipr-core`)**
   - `ArchiveSource::open_file` maps archives with `memmap2::Mmap` and calls `madvise(MADV_SEQUENTIAL)` where supported.
   - `try_borrow_store_slice` allows uncompressed entries and nested store archives to be sliced directly out of mapped memory without extra heap copies.

2. **Pre-Deduplicated Parent Directories (`prepare_extract_targets`)**
   - Before dispatching parallel Rayon workers, all unique directory paths are deduplicated, symlink-verified, and created in sorted lexicographical order.
   - Worker threads write directly via single-syscall `OpenOptions::create_new(true)` without redundant `stat`/`mkdir` checks, reducing kernel syscalls significantly compared to `7z`.

3. **Native `.zipr` Container Format (`zipr-format`)**
   - Header magic: `ZIPR\x01\x00`
   - Chunks: Fixed-size compressed frames (`Store`, `Zstd`, or `LZ4`) deduplicated by 256-bit `BLAKE3` digest and optionally encrypted with `Argon2id` + `XChaCha20-Poly1305`.
   - Footer & Tail Directory: 64-byte footer (`RPIZ\x01\x00`) storing exact offsets/lengths of the binary `ZDIR` directory index (`chunk_table` + `entry_table`), providing true **$O(1)$ tail-seek random entry preview**.

4. **In-Memory Recursive Extraction & Pipelined Streams (`zipr-formats`)**
   - `.tar.gz` / `.tgz` files stream directly through a buffered `zlib-rs` multi-member decoder piped into a bounded buffer-recycling writer thread.
   - Nested `.zip` archives inside outer containers unwrap in-memory via a zero-allocation single-pass routine (`try_fast_unwrap_nested_zip`) instead of spawning per-archive temporary files or subprocesses.
   - `RecursiveGuard` tracks ancestor `BLAKE3` digests and enforces aggregate depth/file/byte ceilings across recursion layers.
