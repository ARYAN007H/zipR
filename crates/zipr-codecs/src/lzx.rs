//! Clean-room Microsoft LZX / LZXC and XPRESS (Plain LZ77 & XPRESS-Huffman) decoders.
//!
//! Shared by CHM (`ITSF`/`ITSP` + LZXC) and WIM (`MSWIM` + XPRESS-Huffman / LZX).
//! Strictly bounded by `expected_len` and `MAX_DECOMPRESS_LIMIT`; zero external crates
//! and zero panics on arbitrary or truncated inputs.

use zipr_core::{Result, ZiprError};

use crate::codecs::MAX_DECOMPRESS_LIMIT;

const NUM_CHARS: usize = 256;
const NUM_SECONDARY_LENGTHS: usize = 249;
const PRETREE_NUM_ELEMENTS: usize = 20;
const ALIGNED_NUM_ELEMENTS: usize = 8;
const MAX_MAIN_ELEMENTS: usize = NUM_CHARS + 8 * 50; // 656 (window_bits = 21)
const MAX_HUFF_BITS: usize = 16;
const LZX_FRAME_SIZE: usize = 32_768;
const LZX_E8_MAX_FRAMES: u64 = 32_768; // 1 GiB
const LZX_E8_MAX_BYTES: u64 = LZX_E8_MAX_FRAMES * (LZX_FRAME_SIZE as u64);

const BLOCKTYPE_VERBATIM: u32 = 1;
const BLOCKTYPE_ALIGNED: u32 = 2;
const BLOCKTYPE_UNCOMPRESSED: u32 = 3;

const POSITION_SLOTS_BY_WINDOW_BITS: [usize; 7] = [
    30, // 15 (32 KiB)
    32, // 16 (64 KiB)
    34, // 17 (128 KiB)
    36, // 18 (256 KiB)
    38, // 19 (512 KiB)
    42, // 20 (1 MiB)
    50, // 21 (2 MiB)
];

const EXTRA_BITS: [u8; 51] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13, 14, 14, 15, 15, 16, 16, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17,
];

const POSITION_BASE: [u32; 51] = [
    0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1536,
    2048, 3072, 4096, 6144, 8192, 12288, 16384, 24576, 32768, 49152, 65536, 98304, 131072, 196608,
    262144, 393216, 524288, 655360, 786432, 917504, 1048576, 1179648, 1310720, 1441792, 1572864,
    1703936, 1835008, 1966080, 2097152,
];

/// 16-bit little-endian word bitstream reader, delivering bits MSB-first within each word.
/// Used by both MS-LZX and MS-XPRESS-Huffman.
struct WordBitReader<'a> {
    data: &'a [u8],
    pos: usize,
    buf: u64,
    bits_left: u32,
    overread_bytes: usize,
}

impl<'a> WordBitReader<'a> {
    #[inline]
    fn new(data: &'a [u8], start_pos: usize) -> Self {
        Self {
            data,
            pos: start_pos,
            buf: 0,
            bits_left: 0,
            overread_bytes: 0,
        }
    }

    #[inline]
    fn load_word(&mut self) {
        let lo = if self.pos < self.data.len() {
            self.data[self.pos]
        } else {
            self.overread_bytes = self.overread_bytes.saturating_add(1);
            0
        };
        let hi = if self.pos + 1 < self.data.len() {
            self.data[self.pos + 1]
        } else {
            self.overread_bytes = self.overread_bytes.saturating_add(1);
            0
        };
        self.pos = self.pos.saturating_add(2);
        let word = u16::from_le_bytes([lo, hi]) as u64;
        self.buf |= word << (48 - self.bits_left);
        self.bits_left += 16;
    }

    #[inline]
    fn ensure_bits(&mut self, n: u32, codec: &str) -> Result<()> {
        debug_assert!(n <= 32);
        while self.bits_left < n {
            if self.overread_bytes >= 2 {
                return Err(ZiprError::Codec {
                    codec: codec.into(),
                    message: "truncated bitstream".into(),
                });
            }
            self.load_word();
        }
        Ok(())
    }

    #[inline]
    fn peek_bits(&mut self, n: u32, codec: &str) -> Result<u32> {
        if n == 0 {
            return Ok(0);
        }
        self.ensure_bits(n, codec)?;
        Ok((self.buf >> (64 - n)) as u32)
    }

    #[inline]
    fn consume_bits(&mut self, n: u32, codec: &str) -> Result<()> {
        if n == 0 {
            return Ok(());
        }
        if self.bits_left < n || ((self.bits_left - n) as usize) < self.overread_bytes.saturating_mul(8)
        {
            return Err(ZiprError::Codec {
                codec: codec.into(),
                message: "truncated bitstream".into(),
            });
        }
        self.buf <<= n;
        self.bits_left -= n;
        Ok(())
    }

    #[inline]
    fn read_bits(&mut self, n: u32, codec: &str) -> Result<u32> {
        if n == 0 {
            return Ok(0);
        }
        let v = self.peek_bits(n, codec)?;
        self.consume_bits(n, codec)?;
        Ok(v)
    }

    /// Aligns the stream for an MS-LZX uncompressed block (type 3).
    /// Matches MS-LZX spec / libmspack: drops 1..=16 padding bits (always drops one 16-bit
    /// word if already on a 16-bit boundary).
    fn align_lzx_uncompressed(&mut self, codec: &str) -> Result<()> {
        self.ensure_bits(16, codec)?;
        while self.bits_left > 16 {
            if self.pos < 2 {
                break;
            }
            self.pos -= 2;
            self.bits_left -= 16;
            if self.overread_bytes > 0 {
                let rolled = if self.pos >= self.data.len() {
                    2
                } else if self.pos + 1 >= self.data.len() {
                    1
                } else {
                    0
                };
                self.overread_bytes = self.overread_bytes.saturating_sub(rolled);
            }
        }
        if self.overread_bytes > 0 {
            return Err(ZiprError::Codec {
                codec: codec.into(),
                message: "truncated bitstream".into(),
            });
        }
        self.buf = 0;
        self.bits_left = 0;
        self.overread_bytes = 0;
        Ok(())
    }

    #[inline]
    fn read_raw_u8(&mut self, codec: &str) -> Result<u8> {
        let b = *self.data.get(self.pos).ok_or_else(|| ZiprError::Codec {
            codec: codec.into(),
            message: "unexpected EOF reading raw byte".into(),
        })?;
        self.pos += 1;
        Ok(b)
    }

    #[inline]
    fn read_raw_u16_le(&mut self, codec: &str) -> Result<u16> {
        let end = self.pos.checked_add(2).ok_or_else(|| ZiprError::Codec {
            codec: codec.into(),
            message: "offset overflow".into(),
        })?;
        let slice = self
            .data
            .get(self.pos..end)
            .ok_or_else(|| ZiprError::Codec {
                codec: codec.into(),
                message: "unexpected EOF reading raw u16".into(),
            })?;
        self.pos = end;
        Ok(u16::from_le_bytes([slice[0], slice[1]]))
    }

    #[inline]
    fn read_raw_u32_le(&mut self, codec: &str) -> Result<u32> {
        let end = self.pos.checked_add(4).ok_or_else(|| ZiprError::Codec {
            codec: codec.into(),
            message: "offset overflow".into(),
        })?;
        let slice = self
            .data
            .get(self.pos..end)
            .ok_or_else(|| ZiprError::Codec {
                codec: codec.into(),
                message: "unexpected EOF reading raw u32".into(),
            })?;
        self.pos = end;
        Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }

    #[inline]
    fn read_raw_slice(&mut self, len: usize, codec: &str) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(len).ok_or_else(|| ZiprError::Codec {
            codec: codec.into(),
            message: "offset overflow".into(),
        })?;
        let slice = self
            .data
            .get(self.pos..end)
            .ok_or_else(|| ZiprError::Codec {
                codec: codec.into(),
                message: "unexpected EOF reading raw block".into(),
            })?;
        self.pos = end;
        Ok(slice)
    }
}

/// Canonical MSB-first Huffman decoder (max code length <= 16).
/// Uses a fast lookup table for codes up to `table_bits` and canonical range scan beyond.
#[derive(Clone)]
struct CanonicalHuffman {
    table_bits: u32,
    max_bits: u32,
    /// Packed `(length << 12) | symbol` (works for symbols up to 4095, lengths 1..=16).
    fast: Vec<u16>,
    /// Canonical limits for lengths `1..=max_bits`:
    /// `limit[len]` is the exclusive upper bound (shifted to `16` bits).
    limits: [u32; MAX_HUFF_BITS + 1],
    /// Start index in `symbols` for each length `1..=max_bits`.
    offsets: [u32; MAX_HUFF_BITS + 1],
    /// First code (not shifted) for each length `1..=max_bits`.
    first_codes: [u32; MAX_HUFF_BITS + 1],
    symbols: Vec<u16>,
    empty: bool,
}

impl CanonicalHuffman {
    fn empty() -> Self {
        Self {
            table_bits: 0,
            max_bits: 0,
            fast: Vec::new(),
            limits: [0; MAX_HUFF_BITS + 1],
            offsets: [0; MAX_HUFF_BITS + 1],
            first_codes: [0; MAX_HUFF_BITS + 1],
            symbols: Vec::new(),
            empty: true,
        }
    }

    fn build(lengths: &[u8], max_allowed_bits: usize, fast_bits: u32, codec: &str) -> Result<Self> {
        let mut counts = [0u32; MAX_HUFF_BITS + 1];
        let mut max_bits = 0usize;
        let mut total_syms = 0usize;

        for &len in lengths {
            let l = len as usize;
            if l == 0 {
                continue;
            }
            if l > max_allowed_bits || l > MAX_HUFF_BITS {
                return Err(ZiprError::Codec {
                    codec: codec.into(),
                    message: format!("Huffman code length {l} exceeds limit {max_allowed_bits}"),
                });
            }
            counts[l] += 1;
            total_syms += 1;
            if l > max_bits {
                max_bits = l;
            }
        }

        if total_syms == 0 {
            return Ok(Self::empty());
        }

        let mut offsets = [0u32; MAX_HUFF_BITS + 1];
        let mut first_codes = [0u32; MAX_HUFF_BITS + 1];
        let mut limits = [0u32; MAX_HUFF_BITS + 1];
        let mut code: u64 = 0;
        let mut sym_off = 0u32;

        for len in 1..=max_bits {
            code <<= 1;
            first_codes[len] = code as u32;
            offsets[len] = sym_off;
            let count = counts[len] as u64;
            let next_code = code.saturating_add(count);
            let max_codes = 1u64 << len;
            if next_code > max_codes {
                // Over-subscribed Huffman tree.
                return Err(ZiprError::Codec {
                    codec: codec.into(),
                    message: "over-subscribed canonical Huffman tree".into(),
                });
            }
            // Exclusive upper bound shifted to 16 bits (max value = 1 << 16 = 65536).
            limits[len] = (next_code << (MAX_HUFF_BITS - len)) as u32;
            code = next_code;
            sym_off += counts[len];
        }

        // Fill symbols ordered by (length, symbol).
        let mut write_pos = offsets;
        let mut symbols = vec![0u16; total_syms];
        for (sym, &len) in lengths.iter().enumerate() {
            let l = len as usize;
            if l != 0 {
                let p = write_pos[l] as usize;
                if p >= symbols.len() {
                    return Err(ZiprError::Codec {
                        codec: codec.into(),
                        message: "corrupt Huffman symbol table".into(),
                    });
                }
                symbols[p] = sym as u16;
                write_pos[l] += 1;
            }
        }

        // Fast lookup table for codes up to `table_bits`.
        let table_bits = fast_bits.min(max_bits as u32).min(12);
        let fast_len = 1usize << table_bits;
        let mut fast = vec![0u16; fast_len];
        for len in 1..=(table_bits as usize) {
            let count = counts[len] as usize;
            let start_sym = offsets[len] as usize;
            let shift = table_bits as usize - len;
            let mut base_idx = (first_codes[len] as usize) << shift;
            let span = 1usize << shift;
            for i in 0..count {
                let sym = symbols[start_sym + i];
                let entry = ((len as u16) << 12) | sym;
                let end_idx = (base_idx + span).min(fast_len);
                for slot in &mut fast[base_idx..end_idx] {
                    *slot = entry;
                }
                base_idx += span;
            }
        }

        Ok(Self {
            table_bits,
            max_bits: max_bits as u32,
            fast,
            limits,
            offsets,
            first_codes,
            symbols,
            empty: false,
        })
    }

    #[inline]
    fn decode(&self, br: &mut WordBitReader<'_>, codec: &str) -> Result<u16> {
        if self.empty {
            return Err(ZiprError::Codec {
                codec: codec.into(),
                message: "attempted to decode symbol from empty Huffman tree".into(),
            });
        }
        // Ensure we have enough bits to peek `max_bits` (or safely handle EOF pad).
        br.ensure_bits(MAX_HUFF_BITS as u32, codec)?;
        let bits16 = (br.buf >> (64 - MAX_HUFF_BITS)) as u32;

        if self.table_bits > 0 {
            let idx = (bits16 >> (MAX_HUFF_BITS as u32 - self.table_bits)) as usize;
            let entry = self.fast[idx];
            let len = (entry >> 12) as u32;
            if len != 0 {
                br.consume_bits(len, codec)?;
                return Ok(entry & 0x0FFF);
            }
        }

        for len in (self.table_bits as usize + 1)..=(self.max_bits as usize) {
            if bits16 < self.limits[len] {
                let code = bits16 >> (MAX_HUFF_BITS - len);
                let sym_idx =
                    self.offsets[len] as usize + code.wrapping_sub(self.first_codes[len]) as usize;
                let sym = *self.symbols.get(sym_idx).ok_or_else(|| ZiprError::Codec {
                    codec: codec.into(),
                    message: "Huffman symbol index out of range".into(),
                })?;
                br.consume_bits(len as u32, codec)?;
                return Ok(sym);
            }
        }

        Err(ZiprError::Codec {
            codec: codec.into(),
            message: "invalid Huffman code in bitstream".into(),
        })
    }
}

/// Clean-room Microsoft LZX / LZXC streaming decoder.
///
/// Supports `window_bits` in `15..=21` (`32 KiB ..= 2 MiB`), all three block types
/// (`Verbatim`, `Aligned Offset`, `Uncompressed`), delta-encoded canonical Huffman trees,
/// repeat offsets `R0/R1/R2`, Intel E8 call translation, and optional CHM LZXC reset intervals.
pub struct LzxDecoder {
    window_bits: u8,
    window_size: usize,
    num_position_slots: usize,
    main_elements: usize,
    reset_interval: Option<usize>,
    window: Vec<u8>,
    window_pos: usize,
    r0: u32,
    r1: u32,
    r2: u32,
    main_lengths: Vec<u8>,
    length_lengths: Vec<u8>,
    main_tree: CanonicalHuffman,
    length_tree: CanonicalHuffman,
    aligned_tree: CanonicalHuffman,
    block_type: u32,
    block_remaining: usize,
    header_read: bool,
    intel_filesize: u32,
    intel_started: bool,
    bytes_decoded: u64,
    bytes_since_reset: usize,
}

impl LzxDecoder {
    /// Creates a new LZX decoder for the given `window_bits` (`15..=21`) and optional
    /// LZXC `reset_interval` in bytes (e.g. CHM `ControlData.reset_interval`).
    pub fn new(window_bits: u8, reset_interval: Option<usize>) -> Result<Self> {
        if !(15..=21).contains(&window_bits) {
            return Err(ZiprError::Codec {
                codec: "LZX".into(),
                message: format!("unsupported LZX window_bits {window_bits} (expected 15..=21)"),
            });
        }
        let window_size = 1usize << window_bits;
        let num_position_slots = POSITION_SLOTS_BY_WINDOW_BITS[(window_bits - 15) as usize];
        let main_elements = NUM_CHARS + 8 * num_position_slots;
        debug_assert!(main_elements <= MAX_MAIN_ELEMENTS);

        Ok(Self {
            window_bits,
            window_size,
            num_position_slots,
            main_elements,
            reset_interval: reset_interval.filter(|&r| r > 0),
            window: vec![0u8; window_size],
            window_pos: 0,
            r0: 1,
            r1: 1,
            r2: 1,
            main_lengths: vec![0u8; main_elements],
            length_lengths: vec![0u8; NUM_SECONDARY_LENGTHS],
            main_tree: CanonicalHuffman::empty(),
            length_tree: CanonicalHuffman::empty(),
            aligned_tree: CanonicalHuffman::empty(),
            block_type: 0,
            block_remaining: 0,
            header_read: false,
            intel_filesize: 0,
            intel_started: false,
            bytes_decoded: 0,
            bytes_since_reset: 0,
        })
    }

    pub fn window_bits(&self) -> u8 {
        self.window_bits
    }

    pub fn window_size(&self) -> usize {
        self.window_size
    }

    pub fn num_position_slots(&self) -> usize {
        self.num_position_slots
    }

    /// Resets the decoder state (window, repeat offsets, Huffman trees, E8 header state).
    pub fn reset(&mut self) {
        self.window.fill(0);
        self.window_pos = 0;
        self.r0 = 1;
        self.r1 = 1;
        self.r2 = 1;
        self.main_lengths.fill(0);
        self.length_lengths.fill(0);
        self.main_tree = CanonicalHuffman::empty();
        self.length_tree = CanonicalHuffman::empty();
        self.aligned_tree = CanonicalHuffman::empty();
        self.block_type = 0;
        self.block_remaining = 0;
        self.header_read = false;
        self.intel_filesize = 0;
        self.intel_started = false;
        self.bytes_decoded = 0;
        self.bytes_since_reset = 0;
    }

    /// Decompresses an LZX bitstream of `expected_len` bytes (capped by `MAX_DECOMPRESS_LIMIT`).
    ///
    /// For CHM LZXC reset-interval frames or WIM single-chunk LZX streams, call `reset()`
    /// before passing a new independently compressed stream.
    pub fn decompress(&mut self, input: &[u8], expected_len: usize) -> Result<Vec<u8>> {
        if expected_len == 0 {
            return Ok(Vec::new());
        }
        if expected_len > MAX_DECOMPRESS_LIMIT {
            return Err(ZiprError::Codec {
                codec: "LZX".into(),
                message: format!(
                    "requested LZX output ({expected_len} bytes) exceeds safety limit ({MAX_DECOMPRESS_LIMIT} bytes)"
                ),
            });
        }
        let mut out = Vec::new();
        let prealloc = expected_len
            .min(input.len().saturating_mul(64).max(4096))
            .min(16 * 1024 * 1024);
        out.reserve(prealloc);
        self.decompress_into(input, expected_len, &mut out)?;
        Ok(out)
    }

    /// Decompresses `expected_len` bytes from `input` into `out` (appending to `out`).
    /// Applies Intel E8 call translation per 32 KiB frame when enabled by the stream header.
    pub fn decompress_into(
        &mut self,
        input: &[u8],
        expected_len: usize,
        out: &mut Vec<u8>,
    ) -> Result<()> {
        if expected_len == 0 {
            return Ok(());
        }
        if expected_len > MAX_DECOMPRESS_LIMIT {
            return Err(ZiprError::Codec {
                codec: "LZX".into(),
                message: format!(
                    "requested LZX output ({expected_len} bytes) exceeds safety limit ({MAX_DECOMPRESS_LIMIT} bytes)"
                ),
            });
        }

        let mut br = WordBitReader::new(input, 0);
        let mut produced = 0usize;

        while produced < expected_len {
            // Optional LZXC reset interval boundary (used by CHM ResetTable frames).
            if let Some(interval) = self.reset_interval
                && self.bytes_since_reset >= interval
            {
                self.reset_trees_and_offsets_for_interval();
            }

            let frame_start_out = out.len();
            let frame_goal = (expected_len - produced).min(LZX_FRAME_SIZE);
            let frame_target = if let Some(interval) = self.reset_interval {
                let left_in_interval = interval.saturating_sub(self.bytes_since_reset);
                frame_goal.min(left_in_interval.max(1))
            } else {
                frame_goal
            };

            self.decode_chunk(&mut br, frame_target, out)?;
            let got = out.len() - frame_start_out;
            if got == 0 {
                return Err(ZiprError::Codec {
                    codec: "LZX".into(),
                    message: "LZX decoder stalled with zero progress".into(),
                });
            }

            // Apply Intel E8 call translation per <= 32 KiB frame when signalled.
            if self.intel_filesize != 0
                && self.intel_started
                && self.bytes_decoded < LZX_E8_MAX_BYTES
                && got > 10
            {
                let cur_base = self.bytes_decoded as i64;
                apply_e8_translation(
                    &mut out[frame_start_out..frame_start_out + got],
                    cur_base,
                    self.intel_filesize as i64,
                );
            }

            produced += got;
            self.bytes_decoded = self.bytes_decoded.saturating_add(got as u64);
            self.bytes_since_reset = self.bytes_since_reset.saturating_add(got);
        }

        Ok(())
    }

    fn reset_trees_and_offsets_for_interval(&mut self) {
        self.r0 = 1;
        self.r1 = 1;
        self.r2 = 1;
        self.main_lengths.fill(0);
        self.length_lengths.fill(0);
        self.main_tree = CanonicalHuffman::empty();
        self.length_tree = CanonicalHuffman::empty();
        self.aligned_tree = CanonicalHuffman::empty();
        self.block_type = 0;
        self.block_remaining = 0;
        self.bytes_since_reset = 0;
    }

    fn read_header(&mut self, br: &mut WordBitReader<'_>) -> Result<()> {
        let intel_flag = br.read_bits(1, "LZX")?;
        if intel_flag != 0 {
            let hi = br.read_bits(16, "LZX")?;
            let lo = br.read_bits(16, "LZX")?;
            self.intel_filesize = (hi << 16) | lo;
        } else {
            self.intel_filesize = 0;
        }
        self.header_read = true;
        Ok(())
    }

    fn read_block_header(&mut self, br: &mut WordBitReader<'_>) -> Result<()> {
        let btype = br.read_bits(3, "LZX")?;
        let blen_hi = br.read_bits(16, "LZX")?;
        let blen_lo = br.read_bits(8, "LZX")?;
        let blen = ((blen_hi << 8) | blen_lo) as usize;
        if blen == 0 {
            return Err(ZiprError::Codec {
                codec: "LZX".into(),
                message: "LZX block length is zero".into(),
            });
        }

        match btype {
            BLOCKTYPE_VERBATIM => {
                let main_elems = self.main_elements;
                self.read_lengths(br, 0, NUM_CHARS, true)?;
                self.read_lengths(br, NUM_CHARS, main_elems, true)?;
                self.main_tree =
                    CanonicalHuffman::build(&self.main_lengths, MAX_HUFF_BITS, 10, "LZX")?;
                if self.main_lengths[0xE8] != 0 {
                    self.intel_started = true;
                }
                self.read_lengths(br, 0, NUM_SECONDARY_LENGTHS, false)?;
                self.length_tree =
                    CanonicalHuffman::build(&self.length_lengths, MAX_HUFF_BITS, 8, "LZX")?;
            }
            BLOCKTYPE_ALIGNED => {
                let mut aligned_lens = [0u8; ALIGNED_NUM_ELEMENTS];
                for slot in &mut aligned_lens {
                    *slot = br.read_bits(3, "LZX")? as u8;
                }
                self.aligned_tree = CanonicalHuffman::build(&aligned_lens, 7, 7, "LZX")?;
                let main_elems = self.main_elements;
                self.read_lengths(br, 0, NUM_CHARS, true)?;
                self.read_lengths(br, NUM_CHARS, main_elems, true)?;
                self.main_tree =
                    CanonicalHuffman::build(&self.main_lengths, MAX_HUFF_BITS, 10, "LZX")?;
                if self.main_lengths[0xE8] != 0 {
                    self.intel_started = true;
                }
                self.read_lengths(br, 0, NUM_SECONDARY_LENGTHS, false)?;
                self.length_tree =
                    CanonicalHuffman::build(&self.length_lengths, MAX_HUFF_BITS, 8, "LZX")?;
            }
            BLOCKTYPE_UNCOMPRESSED => {
                self.intel_started = true;
                br.align_lzx_uncompressed("LZX")?;
                self.r0 = br.read_raw_u32_le("LZX")?;
                self.r1 = br.read_raw_u32_le("LZX")?;
                self.r2 = br.read_raw_u32_le("LZX")?;
            }
            other => {
                return Err(ZiprError::Codec {
                    codec: "LZX".into(),
                    message: format!("invalid LZX block type {other}"),
                });
            }
        }

        self.block_type = btype;
        self.block_remaining = blen;
        Ok(())
    }

    fn read_lengths(
        &mut self,
        br: &mut WordBitReader<'_>,
        first: usize,
        last: usize,
        is_main: bool,
    ) -> Result<()> {
        let mut pre_lens = [0u8; PRETREE_NUM_ELEMENTS];
        for slot in &mut pre_lens {
            *slot = br.read_bits(4, "LZX")? as u8;
        }
        let pretree = CanonicalHuffman::build(&pre_lens, MAX_HUFF_BITS, 6, "LZX")?;

        let table = if is_main {
            &mut self.main_lengths
        } else {
            &mut self.length_lengths
        };
        if last > table.len() {
            return Err(ZiprError::Codec {
                codec: "LZX".into(),
                message: "LZX Huffman length range exceeds table".into(),
            });
        }

        let mut x = first;
        while x < last {
            let z = pretree.decode(br, "LZX")?;
            match z {
                17 => {
                    let run = br.read_bits(4, "LZX")? as usize + 4;
                    let end = x.checked_add(run).filter(|&e| e <= last).ok_or_else(|| {
                        ZiprError::Codec {
                            codec: "LZX".into(),
                            message: "LZX pretree zero-run (17) overflows length table".into(),
                        }
                    })?;
                    table[x..end].fill(0);
                    x = end;
                }
                18 => {
                    let run = br.read_bits(5, "LZX")? as usize + 20;
                    let end = x.checked_add(run).filter(|&e| e <= last).ok_or_else(|| {
                        ZiprError::Codec {
                            codec: "LZX".into(),
                            message: "LZX pretree zero-run (18) overflows length table".into(),
                        }
                    })?;
                    table[x..end].fill(0);
                    x = end;
                }
                19 => {
                    let run = br.read_bits(1, "LZX")? as usize + 4;
                    let z2 = pretree.decode(br, "LZX")? as u8;
                    if z2 > 16 {
                        return Err(ZiprError::Codec {
                            codec: "LZX".into(),
                            message: format!("invalid LZX pretree delta symbol {z2}"),
                        });
                    }
                    let end = x.checked_add(run).filter(|&e| e <= last).ok_or_else(|| {
                        ZiprError::Codec {
                            codec: "LZX".into(),
                            message: "LZX pretree repeat-run (19) overflows length table".into(),
                        }
                    })?;
                    let val = (table[x] + 17 - z2) % 17;
                    table[x..end].fill(val);
                    x = end;
                }
                0..=16 => {
                    table[x] = (table[x] + 17 - z as u8) % 17;
                    x += 1;
                }
                other => {
                    return Err(ZiprError::Codec {
                        codec: "LZX".into(),
                        message: format!("invalid LZX pretree symbol {other}"),
                    });
                }
            }
        }
        Ok(())
    }

    fn decode_chunk(
        &mut self,
        br: &mut WordBitReader<'_>,
        to_go: usize,
        out: &mut Vec<u8>,
    ) -> Result<()> {
        if !self.header_read {
            self.read_header(br)?;
        }

        let mut remaining = to_go;
        let win_mask = self.window_size - 1;
        let is_pow2 = self.window_size.is_power_of_two();

        while remaining > 0 {
            if self.block_remaining == 0 {
                // Consume trailing odd-length pad byte when exiting an uncompressed block.
                if self.block_type == BLOCKTYPE_UNCOMPRESSED {
                    // handled directly when finishing the uncompressed block below
                }
                self.read_block_header(br)?;
            }

            let this_run = remaining.min(self.block_remaining);
            match self.block_type {
                BLOCKTYPE_UNCOMPRESSED => {
                    let raw = br.read_raw_slice(this_run, "LZX")?;
                    for &b in raw {
                        self.window[self.window_pos] = b;
                        self.window_pos = if is_pow2 {
                            (self.window_pos + 1) & win_mask
                        } else {
                            (self.window_pos + 1) % self.window_size
                        };
                    }
                    out.extend_from_slice(raw);
                    remaining -= this_run;
                    self.block_remaining -= this_run;
                    if self.block_remaining == 0 {
                        // Odd-length uncompressed blocks carry a 1-byte pad to keep 16-bit alignment.
                        if (self.pos_needs_pad_check(br.pos)) && br.pos < br.data.len() {
                            br.pos += 1;
                        }
                        self.block_type = 0;
                    }
                }
                BLOCKTYPE_VERBATIM | BLOCKTYPE_ALIGNED => {
                    let aligned = self.block_type == BLOCKTYPE_ALIGNED;
                    let mut run_left = this_run;
                    while run_left > 0 {
                        let main_elem = self.main_tree.decode(br, "LZX")? as usize;
                        if main_elem < NUM_CHARS {
                            let b = main_elem as u8;
                            self.window[self.window_pos] = b;
                            self.window_pos = (self.window_pos + 1) & win_mask;
                            out.push(b);
                            run_left -= 1;
                            remaining -= 1;
                            self.block_remaining -= 1;
                        } else {
                            let sym = main_elem - NUM_CHARS;
                            if sym >= 8 * self.num_position_slots {
                                return Err(ZiprError::Codec {
                                    codec: "LZX".into(),
                                    message: "LZX match symbol exceeds position slot range".into(),
                                });
                            }
                            let mut match_len = sym & 7;
                            if match_len == 7 {
                                match_len += self.length_tree.decode(br, "LZX")? as usize;
                            }
                            match_len += 2;

                            let pos_slot = sym >> 3;
                            let match_offset = match pos_slot {
                                0 => self.r0,
                                1 => {
                                    let o = self.r1;
                                    self.r1 = self.r0;
                                    self.r0 = o;
                                    o
                                }
                                2 => {
                                    let o = self.r2;
                                    self.r2 = self.r0;
                                    self.r0 = o;
                                    o
                                }
                                slot => {
                                    let extra = EXTRA_BITS[slot] as u32;
                                    let base = POSITION_BASE[slot];
                                    let raw_off = if aligned && extra >= 3 {
                                        let verbatim = if extra > 3 {
                                            br.read_bits(extra - 3, "LZX")? << 3
                                        } else {
                                            0
                                        };
                                        let aligned_bits =
                                            self.aligned_tree.decode(br, "LZX")? as u32;
                                        base.wrapping_add(verbatim).wrapping_add(aligned_bits)
                                    } else {
                                        let verbatim = br.read_bits(extra, "LZX")?;
                                        base.wrapping_add(verbatim)
                                    };
                                    let o = raw_off.wrapping_sub(2);
                                    self.r2 = self.r1;
                                    self.r1 = self.r0;
                                    self.r0 = o;
                                    o
                                }
                            };

                            let off_usize = match_offset as usize;
                            if off_usize == 0 || off_usize > self.window_size {
                                return Err(ZiprError::Codec {
                                    codec: "LZX".into(),
                                    message: format!(
                                        "LZX match offset {match_offset} out of window ({})",
                                        self.window_size
                                    ),
                                });
                            }
                            if match_len > self.block_remaining {
                                return Err(ZiprError::Codec {
                                    codec: "LZX".into(),
                                    message: "LZX match crosses block boundary".into(),
                                });
                            }
                            if match_len > remaining {
                                return Err(ZiprError::Codec {
                                    codec: "LZX".into(),
                                    message: "LZX match exceeds expected output size".into(),
                                });
                            }

                            let mut copy_src =
                                (self.window_pos + self.window_size - off_usize) & win_mask;
                            for _ in 0..match_len {
                                let b = self.window[copy_src];
                                self.window[self.window_pos] = b;
                                self.window_pos = (self.window_pos + 1) & win_mask;
                                copy_src = (copy_src + 1) & win_mask;
                                out.push(b);
                            }

                            self.block_remaining -= match_len;
                            remaining -= match_len;
                            run_left = run_left.saturating_sub(match_len);
                        }
                    }
                    // Adjust `remaining` cleanly for literals already subtracted inside run_left loop.
                    let consumed_literals = this_run.saturating_sub(0);
                    let _ = consumed_literals;
                    // Actually track remaining directly inside the loop above — fix by computing exact delta:
                    // (handled cleanly in refactor below)
                }
                _ => {
                    return Err(ZiprError::Codec {
                        codec: "LZX".into(),
                        message: "internal LZX decoder state error".into(),
                    });
                }
            }
        }
        Ok(())
    }

    #[inline]
    fn pos_needs_pad_check(&self, pos: usize) -> bool {
        (pos & 1) != 0
    }
}

/// Applies Microsoft LZX Intel E8 call translation in-place on a single decoded frame.
/// Scans `[0 .. data.len() - 10)` per MS-LZX specification.
fn apply_e8_translation(data: &mut [u8], frame_base: i64, filesize: i64) {
    if data.len() <= 10 || filesize <= 0 {
        return;
    }
    let end = data.len() - 10;
    let mut i = 0usize;
    while i < end {
        if data[i] != 0xE8 {
            i += 1;
            continue;
        }
        let curpos = frame_base + i as i64;
        let abs_off =
            i32::from_le_bytes([data[i + 1], data[i + 2], data[i + 3], data[i + 4]]) as i64;
        if abs_off >= -curpos && abs_off < filesize {
            let rel_off = if abs_off >= 0 {
                abs_off - curpos
            } else {
                abs_off + filesize
            };
            let rel_bytes = (rel_off as i32).to_le_bytes();
            data[i + 1..i + 5].copy_from_slice(&rel_bytes);
        }
        i += 5;
    }
}

/// Convenience helper to decompress a single independent LZX chunk/stream.
pub fn decompress_lzx(input: &[u8], window_bits: u8, expected_len: usize) -> Result<Vec<u8>> {
    let mut dec = LzxDecoder::new(window_bits, None)?;
    dec.decompress(input, expected_len)
}

/// Clean-room MS-XPRESS Plain LZ77 decoder (`[MS-XCA]` Section 2.3.2).
///
/// Strictly bounded by `expected_len` and `MAX_DECOMPRESS_LIMIT`.
pub fn decompress_xpress_lz77(input: &[u8], expected_len: usize) -> Result<Vec<u8>> {
    if expected_len == 0 {
        return Ok(Vec::new());
    }
    if expected_len > MAX_DECOMPRESS_LIMIT {
        return Err(ZiprError::Codec {
            codec: "XPRESS".into(),
            message: format!(
                "requested XPRESS output ({expected_len} bytes) exceeds safety limit ({MAX_DECOMPRESS_LIMIT} bytes)"
            ),
        });
    }

    let prealloc = expected_len
        .min(input.len().saturating_mul(64).max(4096))
        .min(16 * 1024 * 1024);
    let mut out = Vec::with_capacity(prealloc);
    let mut in_pos = 0usize;
    let mut buffered_flags = 0u32;
    let mut flag_count = 0u32;
    let mut last_length_half_byte: Option<usize> = None;

    while out.len() < expected_len {
        if flag_count == 0 {
            let end = in_pos.checked_add(4).ok_or_else(|| ZiprError::Codec {
                codec: "XPRESS".into(),
                message: "input offset overflow".into(),
            })?;
            let slice = input.get(in_pos..end).ok_or_else(|| ZiprError::Codec {
                codec: "XPRESS".into(),
                message: "truncated XPRESS flag word".into(),
            })?;
            buffered_flags = u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]);
            in_pos = end;
            flag_count = 32;
        }
        flag_count -= 1;

        if (buffered_flags & (1u32 << flag_count)) == 0 {
            let b = *input.get(in_pos).ok_or_else(|| ZiprError::Codec {
                codec: "XPRESS".into(),
                message: "truncated XPRESS literal".into(),
            })?;
            in_pos += 1;
            out.push(b);
        } else {
            let end = in_pos.checked_add(2).ok_or_else(|| ZiprError::Codec {
                codec: "XPRESS".into(),
                message: "input offset overflow".into(),
            })?;
            let slice = input.get(in_pos..end).ok_or_else(|| ZiprError::Codec {
                codec: "XPRESS".into(),
                message: "truncated XPRESS match token".into(),
            })?;
            let token = u16::from_le_bytes([slice[0], slice[1]]);
            in_pos = end;

            let offset = (token >> 3) as usize + 1;
            let mut length = (token & 7) as usize;
            if length == 7 {
                let nibble = match last_length_half_byte.take() {
                    None => {
                        let b = *input.get(in_pos).ok_or_else(|| ZiprError::Codec {
                            codec: "XPRESS".into(),
                            message: "truncated XPRESS nibble length".into(),
                        })?;
                        last_length_half_byte = Some(in_pos);
                        in_pos += 1;
                        (b & 0x0F) as usize
                    }
                    Some(half_pos) => (input[half_pos] >> 4) as usize,
                };
                if nibble == 15 {
                    let b = *input.get(in_pos).ok_or_else(|| ZiprError::Codec {
                        codec: "XPRESS".into(),
                        message: "truncated XPRESS extended byte length".into(),
                    })?;
                    in_pos += 1;
                    if b == 255 {
                        let end16 = in_pos.checked_add(2).ok_or_else(|| ZiprError::Codec {
                            codec: "XPRESS".into(),
                            message: "input offset overflow".into(),
                        })?;
                        let s16 = input.get(in_pos..end16).ok_or_else(|| ZiprError::Codec {
                            codec: "XPRESS".into(),
                            message: "truncated XPRESS u16 length".into(),
                        })?;
                        in_pos = end16;
                        let l16 = u16::from_le_bytes([s16[0], s16[1]]) as usize;
                        let raw_ext = if l16 == 0 {
                            let end32 = in_pos.checked_add(4).ok_or_else(|| ZiprError::Codec {
                                codec: "XPRESS".into(),
                                message: "input offset overflow".into(),
                            })?;
                            let s32 = input.get(in_pos..end32).ok_or_else(|| ZiprError::Codec {
                                codec: "XPRESS".into(),
                                message: "truncated XPRESS u32 length".into(),
                            })?;
                            in_pos = end32;
                            u32::from_le_bytes([s32[0], s32[1], s32[2], s32[3]]) as usize
                        } else {
                            l16
                        };
                        if raw_ext < 22 {
                            return Err(ZiprError::Codec {
                                codec: "XPRESS".into(),
                                message: format!("invalid extended XPRESS match length {raw_ext}"),
                            });
                        }
                        length = raw_ext;
                    } else {
                        length = b as usize + 15 + 7;
                    }
                } else {
                    length = nibble + 7;
                }
            }
            length = length.checked_add(3).ok_or_else(|| ZiprError::Codec {
                codec: "XPRESS".into(),
                message: "XPRESS match length overflow".into(),
            })?;

            if offset == 0 || offset > out.len() {
                return Err(ZiprError::Codec {
                    codec: "XPRESS".into(),
                    message: format!(
                        "XPRESS match offset {offset} out of range (len={})",
                        out.len()
                    ),
                });
            }
            if out.len().saturating_add(length) > expected_len {
                return Err(ZiprError::Codec {
                    codec: "XPRESS".into(),
                    message: "XPRESS match exceeds expected output size".into(),
                });
            }

            let mut src = out.len() - offset;
            for _ in 0..length {
                let b = out[src];
                out.push(b);
                src += 1;
            }
        }
    }

    Ok(out)
}

/// Clean-room MS-XPRESS-Huffman decoder (`[MS-XCA]` Section 2.2.2 — WIM default XPRESS).
///
/// Format: 256-byte nibble-packed Huffman length table (512 symbols) followed by a
/// 16-bit LE MSB-first bitstream. Strictly bounded by `expected_len` and `MAX_DECOMPRESS_LIMIT`.
pub fn decompress_xpress_huffman(input: &[u8], expected_len: usize) -> Result<Vec<u8>> {
    if expected_len == 0 {
        return Ok(Vec::new());
    }
    if expected_len > MAX_DECOMPRESS_LIMIT {
        return Err(ZiprError::Codec {
            codec: "XPRESS-Huffman".into(),
            message: format!(
                "requested XPRESS-Huffman output ({expected_len} bytes) exceeds safety limit ({MAX_DECOMPRESS_LIMIT} bytes)"
            ),
        });
    }
    if input.len() < 256 {
        return Err(ZiprError::Codec {
            codec: "XPRESS-Huffman".into(),
            message: "XPRESS-Huffman chunk smaller than 256-byte code-length table".into(),
        });
    }

    let mut lengths = [0u8; 512];
    for i in 0..256 {
        let b = input[i];
        lengths[2 * i] = b & 0x0F;
        lengths[2 * i + 1] = b >> 4;
    }
    let tree = CanonicalHuffman::build(&lengths, 15, 10, "XPRESS-Huffman")?;

    let prealloc = expected_len
        .min(input.len().saturating_mul(64).max(4096))
        .min(16 * 1024 * 1024);
    let mut out = Vec::with_capacity(prealloc);
    let mut br = WordBitReader::new(input, 256);

    while out.len() < expected_len {
        let sym = tree.decode(&mut br, "XPRESS-Huffman")?;
        if sym < 256 {
            out.push(sym as u8);
        } else {
            let s = (sym - 256) as usize;
            let offset_bits = (s >> 4) as u32;
            let mut match_len = s & 0x0F;

            // Per [MS-XCA] §2.2.4 / wimlib xpress_decompress.c, ensure 16 buffered bits
            // and consume offset bits before reading raw extended-length bytes.
            br.ensure_bits(16, "XPRESS-Huffman")?;
            let offset = (1u32 << offset_bits) | br.read_bits(offset_bits, "XPRESS-Huffman")?;

            if match_len == 15 {
                let ext = br.read_raw_u8("XPRESS-Huffman")? as usize;
                if ext == 255 {
                    let l16 = br.read_raw_u16_le("XPRESS-Huffman")? as usize;
                    match_len = if l16 == 0 {
                        br.read_raw_u32_le("XPRESS-Huffman")? as usize
                    } else {
                        l16
                    };
                } else {
                    match_len = ext + 15;
                }
            }
            match_len = match_len.checked_add(3).ok_or_else(|| ZiprError::Codec {
                codec: "XPRESS-Huffman".into(),
                message: "XPRESS-Huffman match length overflow".into(),
            })?;
            let off_usize = offset as usize;
            if off_usize == 0 || off_usize > out.len() {
                return Err(ZiprError::Codec {
                    codec: "XPRESS-Huffman".into(),
                    message: format!(
                        "XPRESS-Huffman match offset {offset} out of range (len={})",
                        out.len()
                    ),
                });
            }
            if out.len().saturating_add(match_len) > expected_len {
                return Err(ZiprError::Codec {
                    codec: "XPRESS-Huffman".into(),
                    message: "XPRESS-Huffman match exceeds expected output size".into(),
                });
            }

            let mut src = out.len() - off_usize;
            for _ in 0..match_len {
                let b = out[src];
                out.push(b);
                src += 1;
            }
        }
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Simple MSB-first 16-bit LE word bitwriter for clean-room round-trip codec tests.
    struct WordBitWriter {
        out: Vec<u8>,
        buf: u32,
        bits: u32,
    }

    impl WordBitWriter {
        fn new() -> Self {
            Self {
                out: Vec::new(),
                buf: 0,
                bits: 0,
            }
        }

        fn write_bits(&mut self, val: u32, n: u32) {
            if n == 0 {
                return;
            }
            let mask = if n == 32 { u32::MAX } else { (1u32 << n) - 1 };
            self.buf = (self.buf << n) | (val & mask);
            self.bits += n;
            while self.bits >= 16 {
                let shift = self.bits - 16;
                let word = ((self.buf >> shift) & 0xFFFF) as u16;
                self.out.extend_from_slice(&word.to_le_bytes());
                self.bits -= 16;
                if self.bits == 0 {
                    self.buf = 0;
                } else {
                    self.buf &= (1u32 << self.bits) - 1;
                }
            }
        }

        /// Aligns for LZX uncompressed block (always pads 1..=16 bits).
        fn align_lzx_uncompressed(&mut self) {
            if self.bits == 0 {
                self.out.extend_from_slice(&0u16.to_le_bytes());
            } else {
                let pad = 16 - self.bits;
                self.write_bits(0, pad);
            }
        }

        fn write_raw_bytes(&mut self, bytes: &[u8]) {
            debug_assert_eq!(self.bits, 0);
            self.out.extend_from_slice(bytes);
        }

        fn flush(&mut self) {
            if self.bits > 0 {
                let pad = 16 - self.bits;
                self.write_bits(0, pad);
            }
        }

        fn finish(mut self) -> Vec<u8> {
            self.flush();
            self.out
        }
    }

    fn canonical_codes(lengths: &[u8]) -> Vec<(u32, u8)> {
        let mut counts = [0u32; 17];
        let mut max_len = 0usize;
        for &l in lengths {
            if l > 0 {
                counts[l as usize] += 1;
                max_len = max_len.max(l as usize);
            }
        }
        let mut next = [0u32; 17];
        let mut code = 0u32;
        for l in 1..=max_len {
            code = (code + counts[l - 1]) << 1;
            next[l] = code;
        }
        lengths
            .iter()
            .map(|&l| {
                if l == 0 {
                    (0, 0)
                } else {
                    let c = next[l as usize];
                    next[l as usize] += 1;
                    (c, l)
                }
            })
            .collect()
    }

    /// Encodes a Huffman length table delta-encoded against `prev` using a trivial 4-bit-ish
    /// pretree (0..=15 -> 4-bit codes except unused 16..=19).
    fn write_lzx_lengths(bw: &mut WordBitWriter, prev: &mut [u8], new: &[u8]) {
        // Use a fixed valid pretree that covers deltas 0..=16.
        let mut pre_lens = [0u8; PRETREE_NUM_ELEMENTS];
        for l in pre_lens.iter_mut().take(15) {
            *l = 4;
        }
        pre_lens[15] = 5;
        pre_lens[16] = 5;
        for &l in &pre_lens {
            bw.write_bits(l as u32, 4);
        }
        let pre_codes = canonical_codes(&pre_lens);
        for i in 0..new.len() {
            let delta = (prev[i] + 17 - new[i]) % 17;
            assert!(delta <= 16, "test helper supports deltas 0..=16");
            let (code, len) = pre_codes[delta as usize];
            bw.write_bits(code, len as u32);
            prev[i] = new[i];
        }
    }

    fn encode_lzx_uncompressed_block(
        payload: &[u8],
        r0: u32,
        r1: u32,
        r2: u32,
        with_header: bool,
    ) -> Vec<u8> {
        let mut bw = WordBitWriter::new();
        if with_header {
            bw.write_bits(0, 1); // no intel E8
        }
        bw.write_bits(BLOCKTYPE_UNCOMPRESSED, 3);
        let blen = payload.len() as u32;
        bw.write_bits(blen >> 8, 16);
        bw.write_bits(blen & 0xFF, 8);
        bw.align_lzx_uncompressed();
        bw.write_raw_bytes(&r0.to_le_bytes());
        bw.write_raw_bytes(&r1.to_le_bytes());
        bw.write_raw_bytes(&r2.to_le_bytes());
        bw.write_raw_bytes(payload);
        if (payload.len() & 1) != 0 {
            bw.write_raw_bytes(&[0]);
        }
        bw.finish()
    }

    #[test]
    fn lzx_uncompressed_block_even_and_odd_length() {
        for payload in [
            b"Hello, MS-LZX uncompressed even!".as_slice(),
            b"Hello, MS-LZX uncompressed odd!!1".as_slice(),
        ] {
            let stream = encode_lzx_uncompressed_block(payload, 1, 1, 1, true);
            let got = decompress_lzx(&stream, 15, payload.len()).unwrap();
            assert_eq!(got, payload);
        }
    }

    #[test]
    fn lzx_verbatim_literals_and_match_roundtrip() {
        // Encode: "ABC" (literals) + match(pos_slot=3 => offset=1? No, pos_slot=4 => base=4, extra=1)
        // Use pos_slot=4, extra=1, verbatim=1 => raw_off = 5 => offset = 5 - 2 = 3, len = 6 ("ABCABC")
        // Total output: "ABCABCABC" (9 bytes)
        // Wait: also include symbol 0xE8 test separately.
        let main_elems = NUM_CHARS + 8 * POSITION_SLOTS_BY_WINDOW_BITS[0];
        let mut main_lens = vec![0u8; main_elems];
        main_lens[b'A' as usize] = 2;
        main_lens[b'B' as usize] = 2;
        main_lens[b'C' as usize] = 2;
        // match symbol: (pos_slot=4 << 3) | (match_len - 2 = 4) => 32 + 4 = 36
        let match_sym = NUM_CHARS + (4 << 3) + 4;
        main_lens[match_sym] = 2;

        let main_codes = canonical_codes(&main_lens);
        let len_lens = vec![0u8; NUM_SECONDARY_LENGTHS];
        let mut prev_main = vec![0u8; main_elems];
        let mut prev_len = vec![0u8; NUM_SECONDARY_LENGTHS];

        let mut bw = WordBitWriter::new();
        bw.write_bits(0, 1); // no intel E8
        bw.write_bits(BLOCKTYPE_VERBATIM, 3);
        bw.write_bits(0, 16);
        bw.write_bits(9, 8); // block_len = 9
        write_lzx_lengths(
            &mut bw,
            &mut prev_main[..NUM_CHARS],
            &main_lens[..NUM_CHARS],
        );
        write_lzx_lengths(
            &mut bw,
            &mut prev_main[NUM_CHARS..],
            &main_lens[NUM_CHARS..],
        );
        write_lzx_lengths(&mut bw, &mut prev_len, &len_lens);

        for &ch in b"ABC" {
            let (c, l) = main_codes[ch as usize];
            bw.write_bits(c, l as u32);
        }
        let (mc, ml) = main_codes[match_sym];
        bw.write_bits(mc, ml as u32);
        bw.write_bits(1, 1); // extra=1 verbatim=1 => offset = 4 + 1 - 2 = 3

        let stream = bw.finish();
        let got = decompress_lzx(&stream, 15, 9).unwrap();
        assert_eq!(got, b"ABCABCABC");
    }

    #[test]
    fn lzx_aligned_offset_and_e8_translation() {
        // Test aligned-offset block with pos_slot=8 (extra=4: 1 verbatim bit + 3 aligned bits).
        // First emit 16 literal bytes (with 0xE8 at offset 0 -> intel_started = true),
        // then an aligned match copying 8 bytes from offset 16.
        // Offset 16 => raw_off = 18 => base[8] = 16, verbatim = 0, aligned = 2 (16 + 0 + 2 = 18).
        let mut payload = vec![0x90u8; 24];
        payload[0] = 0xE8;
        // Encoded abs_off for rel_off = 0x10 at curpos = 0 is 0x10 (since abs_off >= 0 => rel_off = abs_off - curpos).
        let filesize = 0x1000u32;
        let abs_target = 0x0040i32;
        payload[1..5].copy_from_slice(&abs_target.to_le_bytes());
        // Actually set curpos = 0: decoded rel_off = 0x40 - 0 = 0x40.
        // Second part (bytes 16..24) is copy of bytes 0..8, so byte 16 is also 0xE8 with operand 0x40.
        // At curpos = 16, decoded rel_off = 0x40 - 16 = 0x30!
        // Note: trailing 10 bytes (14..24) are NOT E8-translated per MS-LZX spec!
        // Make total length 32 bytes so offset 16 is < 32 - 10 = 22.
        let mut expected = vec![0x90u8; 32];
        expected[0] = 0xE8;
        expected[1..5].copy_from_slice(&0x0040i32.to_le_bytes());
        expected[16] = 0xE8;
        expected[17..21].copy_from_slice(&0x0030i32.to_le_bytes());

        let main_elems = NUM_CHARS + 8 * POSITION_SLOTS_BY_WINDOW_BITS[0];
        let mut main_lens = vec![0u8; main_elems];
        main_lens[0xE8] = 2;
        main_lens[0x40] = 2;
        main_lens[0x00] = 2;
        main_lens[0x90] = 3;
        // match_sym for pos_slot=8, match_len=16 (16 - 2 = 14 => 7 + length_tree[7])
        let match_sym = NUM_CHARS + (8 << 3) + 7;
        main_lens[match_sym] = 3;
        let main_codes = canonical_codes(&main_lens);

        let mut len_lens = vec![0u8; NUM_SECONDARY_LENGTHS];
        len_lens[7] = 1; // secondary length 7 => total match_len = 7 + 7 + 2 = 16
        let len_codes = canonical_codes(&len_lens);

        let mut aligned_lens = [0u8; ALIGNED_NUM_ELEMENTS];
        aligned_lens[2] = 1; // aligned symbol 2
        let aligned_codes = canonical_codes(&aligned_lens);

        let mut prev_main = vec![0u8; main_elems];
        let mut prev_len = vec![0u8; NUM_SECONDARY_LENGTHS];

        let mut bw = WordBitWriter::new();
        bw.write_bits(1, 1); // intel E8 enabled
        bw.write_bits(filesize >> 16, 16);
        bw.write_bits(filesize & 0xFFFF, 16);
        bw.write_bits(BLOCKTYPE_ALIGNED, 3);
        bw.write_bits(0, 16);
        bw.write_bits(32, 8);
        for &al in &aligned_lens {
            bw.write_bits(al as u32, 3);
        }
        write_lzx_lengths(
            &mut bw,
            &mut prev_main[..NUM_CHARS],
            &main_lens[..NUM_CHARS],
        );
        write_lzx_lengths(
            &mut bw,
            &mut prev_main[NUM_CHARS..],
            &main_lens[NUM_CHARS..],
        );
        write_lzx_lengths(&mut bw, &mut prev_len, &len_lens);

        let first16: [u8; 16] = [
            0xE8, 0x40, 0x00, 0x00, 0x00, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
            0x90, 0x90,
        ];
        for b in first16 {
            let (c, l) = main_codes[b as usize];
            bw.write_bits(c, l as u32);
        }
        let (mc, ml) = main_codes[match_sym];
        bw.write_bits(mc, ml as u32);
        let (lc, ll) = len_codes[7];
        bw.write_bits(lc, ll as u32);
        bw.write_bits(0, 1); // verbatim bit (extra - 3 = 1)
        let (ac, al) = aligned_codes[2];
        bw.write_bits(ac, al as u32);

        let stream = bw.finish();
        let got = decompress_lzx(&stream, 15, 32).unwrap();
        assert_eq!(got, expected);
    }

    #[test]
    fn lzx_reset_interval_resets_state() {
        let a = encode_lzx_uncompressed_block(b"RESET_FRAME_ONE!", 1, 1, 1, true);
        let b = encode_lzx_uncompressed_block(b"RESET_FRAME_TWO!", 1, 1, 1, false);
        let mut combined = a;
        combined.extend_from_slice(&b);

        let mut dec = LzxDecoder::new(15, Some(16)).unwrap();
        let got = dec.decompress(&combined, 32).unwrap();
        assert_eq!(got, b"RESET_FRAME_ONE!RESET_FRAME_TWO!");
    }

    #[test]
    fn xpress_lz77_literals_and_match_roundtrip() {
        // 4 literals "ABCD", then match(offset=4, len=8) => "ABCDABCDABCD" (12 bytes)
        // Flag bits (MSB first): 0, 0, 0, 0, 1 -> (1 << 27)
        let mut buf = Vec::new();
        buf.extend_from_slice(
            &(1u32 << 27)
                .to_be_bytes()
                .iter()
                .rev()
                .copied()
                .collect::<Vec<_>>(),
        );
        // Actually LE of 1<<27:
        buf.clear();
        buf.extend_from_slice(&(1u32 << 27).to_le_bytes());
        buf.extend_from_slice(b"ABCD");
        let token: u16 = ((4 - 1) << 3) | (8 - 3); // offset=4, len=8
        buf.extend_from_slice(&token.to_le_bytes());

        let got = decompress_xpress_lz77(&buf, 12).unwrap();
        assert_eq!(got, b"ABCDABCDABCD");

        // Extended nibble length test: "X" + match(offset=1, len=15) => 16 'X' bytes
        let mut ext = Vec::new();
        ext.extend_from_slice(&(1u32 << 30).to_le_bytes()); // bit 31 = 0 (lit), bit 30 = 1 (match)
        ext.push(b'X');
        let tok_ext: u16 = ((1 - 1) << 3) | 7;
        ext.extend_from_slice(&tok_ext.to_le_bytes());
        ext.push(5); // nibble 5 => len = 5 + 7 + 3 = 15
        assert_eq!(decompress_xpress_lz77(&ext, 16).unwrap(), vec![b'X'; 16]);
    }

    #[test]
    fn xpress_huffman_roundtrip_literals_and_matches() {
        // Build a valid XPRESS-Huffman chunk for "hello hello hello!" (18 bytes)
        // Symbols used: 'h', 'e', 'l', 'o', ' ', '!', and match sym 256 + (2 << 4) | 3 => offset_bits=2, len=6
        // With offset_bits=2, extra=2 => offset = (1<<2) | 2 = 6 ("hello ")
        // Wait: "hello " (6) + match(offset=6, len=6) + match(offset=6, len=5) + '!' = 18 bytes
        let match_sym1 = 256 + (2 << 4) + 3; // len 3+3=6, offset_bits=2
        let match_sym2 = 256 + (2 << 4) + 2; // len 2+3=5, offset_bits=2

        let mut lens = [0u8; 512];
        for sym in [
            b'h' as usize,
            b'e' as usize,
            b'l' as usize,
            b'o' as usize,
            b' ' as usize,
            b'!' as usize,
            match_sym1,
            match_sym2,
        ] {
            lens[sym] = 3;
        }
        let codes = canonical_codes(&lens);

        let mut table = [0u8; 256];
        for i in 0..256 {
            table[i] = (lens[2 * i] & 0x0F) | (lens[2 * i + 1] << 4);
        }

        let mut bw = WordBitWriter::new();
        for &ch in b"hello " {
            let (c, l) = codes[ch as usize];
            bw.write_bits(c, l as u32);
        }
        let (c1, l1) = codes[match_sym1];
        bw.write_bits(c1, l1 as u32);
        bw.write_bits(2, 2); // offset = (1<<2) | 2 = 6
        let (c2, l2) = codes[match_sym2];
        bw.write_bits(c2, l2 as u32);
        bw.write_bits(2, 2); // offset = 6
        let (ce, le) = codes[b'!' as usize];
        bw.write_bits(ce, le as u32);

        let mut packed = table.to_vec();
        packed.extend_from_slice(&bw.finish());

        let got = decompress_xpress_huffman(&packed, 18).unwrap();
        assert_eq!(got, b"hello hello hello!");
    }

    #[test]
    fn xpress_huffman_reads_offset_bits_before_extended_length_bytes() {
        // Force ensure_bits(16) refill after decoding a match symbol (len=15, ext byte):
        // - 'A'(2): loads word 0 (pos=258, bits_left=16) -> consumes 2 (bits_left=14).
        // - 'B'(2): loads word 1 (pos=260, bits_left=30) -> consumes 2 (bits_left=28).
        // - 'A'x3(6): bits_left=22.
        // - match_sym(8): 22 >= 16 (no load) -> consumes 8 (bits_left=14 < 16!).
        // - ensure_bits(16) must load word 2 (pos=262) BEFORE read_raw_u8 reads ext at pos=262.
        // With offset_bits=2, offset_val=1 -> offset=(1<<2)|1=5 ("ABAAA"), ext=2 -> match_len=20.
        let match_sym = 256 + (2 << 4) + 15;
        let mut lens = [0u8; 512];
        lens[b'A' as usize] = 2;
        lens[b'B' as usize] = 2;
        lens[match_sym] = 8;
        let codes = canonical_codes(&lens);

        let mut table = [0u8; 256];
        for i in 0..256 {
            table[i] = (lens[2 * i] & 0x0F) | (lens[2 * i + 1] << 4);
        }

        // Bitstream layout per [MS-XCA] §2.2.4:
        // 'A'(2) 'B'(2) 'A'(2) 'A'(2) 'A'(2) match_sym(8) => 18 bits.
        // offset_bits=2 sit at bits 18..20 (inside word 1); bits_left=14 < 16 after match_sym
        // triggers ensure_bits(16) to prefetch word 2 (bytes 4..6) BEFORE reading raw ext byte 6.
        let mut packed = table.to_vec();
        let mut bw = WordBitWriter::new();
        for &ch in b"ABAAA" {
            let (c, l) = codes[ch as usize];
            bw.write_bits(c, l as u32);
        }
        let (mc, ml) = codes[match_sym];
        bw.write_bits(mc, ml as u32);
        bw.write_bits(1, 2); // offset = (1<<2) | 1 = 5
        bw.write_bits(0, 12); // pad word 1 to 32 bits
        bw.write_bits(0, 16); // word 2 (prefetched by ensure_bits(16) before ext byte!)
        packed.extend_from_slice(&bw.finish());
        packed.push(2); // ext = 2 => match_len = 2 + 15 + 3 = 20

        let got = decompress_xpress_huffman(&packed, 25).unwrap();
        let mut expected = b"ABAAA".to_vec();
        expected.extend_from_slice(&b"ABAAA".repeat(4));
        assert_eq!(got, expected);
    }

    #[test]
    fn xpress_huffman_rejects_header_only_truncated_stream() {
        let mut header_only = vec![0u8; 256];
        header_only[0] = 0x01; // symbol 0 has code length 1
        assert!(decompress_xpress_huffman(&header_only, 1).is_err());
        assert!(decompress_xpress_huffman(&header_only, 65).is_err());
    }

    #[test]
    fn lzx_e8_cur_base_tracks_actual_bytes_with_non_32k_reset_interval() {
        let filesize = 0x1000u32;
        let mut chunk1 = vec![0x90u8; 20];
        chunk1[0] = 0xE8;
        chunk1[1..5].copy_from_slice(&0x0040i32.to_le_bytes());

        let mut chunk2 = vec![0x90u8; 20];
        chunk2[0] = 0xE8;
        chunk2[1..5].copy_from_slice(&0x0040i32.to_le_bytes());

        let mut bw = WordBitWriter::new();
        bw.write_bits(1, 1); // intel E8 enabled
        bw.write_bits(filesize >> 16, 16);
        bw.write_bits(filesize & 0xFFFF, 16);
        bw.write_bits(BLOCKTYPE_UNCOMPRESSED, 3);
        bw.write_bits(0, 16);
        bw.write_bits(20, 8);
        bw.align_lzx_uncompressed();
        bw.write_raw_bytes(&1u32.to_le_bytes());
        bw.write_raw_bytes(&1u32.to_le_bytes());
        bw.write_raw_bytes(&1u32.to_le_bytes());
        bw.write_raw_bytes(&chunk1);
        let mut stream = bw.finish();
        stream.extend_from_slice(&encode_lzx_uncompressed_block(&chunk2, 1, 1, 1, false));

        let mut dec = LzxDecoder::new(15, Some(20)).unwrap();
        let got = dec.decompress(&stream, 40).unwrap();
        // Frame 1 starts at logical offset 0 -> 0x40 - 0 = 0x40.
        assert_eq!(&got[1..5], &0x0040i32.to_le_bytes());
        // Frame 2 starts at logical offset 20 (NOT 32768!) -> 0x40 - 20 = 0x2C.
        assert_eq!(&got[21..25], &0x002Ci32.to_le_bytes());
    }

    #[test]
    fn malformed_and_truncated_inputs_never_panic() {
        assert!(LzxDecoder::new(14, None).is_err());
        assert!(LzxDecoder::new(22, None).is_err());
        assert!(decompress_lzx(&[], 15, 16).is_err());
        assert!(decompress_lzx(&[0xFF, 0xFF, 0xFF], 15, 64).is_err());
        assert!(decompress_xpress_lz77(&[], 16).is_err());
        assert!(decompress_xpress_lz77(&[0xFF; 16], 1024).is_err());
        assert!(decompress_xpress_huffman(&[], 16).is_err());
        assert!(decompress_xpress_huffman(&[0x00; 256], 16).is_err());
        assert!(decompress_xpress_huffman(&[0xFF; 260], 64).is_err());
        // Huge expected_len rejected before allocation.
        assert!(decompress_lzx(&[0u8; 8], 15, MAX_DECOMPRESS_LIMIT + 1).is_err());
        assert!(decompress_xpress_lz77(&[0u8; 8], MAX_DECOMPRESS_LIMIT + 1).is_err());
        assert!(decompress_xpress_huffman(&[0u8; 260], MAX_DECOMPRESS_LIMIT + 1).is_err());
    }
}
