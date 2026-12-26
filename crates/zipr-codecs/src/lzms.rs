//! Clean-room bounded Microsoft LZMS (`[MS-LZMS]`) decoder for WIM/ESD archives.
//!
//! Architecture:
//! - Dual-direction bitstream: forward 32-bit MSB-first range coder + backward 16-bit LE raw
//!   bitstream reading from the end of the chunk.
//! - Adaptive probability models (recent-bit 64-entry ring windows) for match/literal, LZ77 vs
//!   Delta selection, and 3-slot LRU repeat-offset indices.
//! - 6 adaptive canonical Huffman trees (literal, LZ offset, length, delta power, delta offset,
//!   delta length) rebuilt at spec intervals with length cap 15.
//! - Strictly bounded by `expected_len` and [`MAX_DECOMPRESS_LIMIT`] with zero panics on
//!   arbitrary, truncated, or corrupt inputs.

use zipr_core::{Result, ZiprError};

use crate::codecs::MAX_DECOMPRESS_LIMIT;

const NUM_LITERAL_SYMS: usize = 256;
const NUM_LENGTH_SYMS: usize = 54;
const NUM_DELTA_POWER_SYMS: usize = 8;
const MAX_OFFSET_SLOTS: usize = 799;
const MAX_HUFF_CODE_BITS: usize = 15;
const FAST_BITS: usize = 10;
const FAST_SIZE: usize = 1 << FAST_BITS;

const REBUILD_INTERVAL_LITERAL: usize = 1024;
const REBUILD_INTERVAL_OFFSET: usize = 1024;
const REBUILD_INTERVAL_LENGTH: usize = 512;
const REBUILD_INTERVAL_DELTA_POWER: usize = 512;

const NUM_MAIN_PROBS: usize = 16;
const NUM_MATCH_PROBS: usize = 32;
const NUM_LZ_PROBS: usize = 64;
const NUM_LZ_REPEAT_PROBS: usize = 64;
const NUM_DELTA_PROBS: usize = 64;
const NUM_DELTA_REPEAT_PROBS: usize = 64;

/// 64-bit recent-outcome probability entry used by the MS-LZMS range coder.
#[derive(Clone, Copy)]
pub(crate) struct ProbEntry {
    /// Ring buffer of the last 64 outcomes (LSB = most recent).
    recent_bits: u64,
    /// Number of `0` bits currently inside `recent_bits` (`0..=64`).
    num_zero_bits: u32,
}

impl ProbEntry {
    #[inline]
    fn new() -> Self {
        // Initialized to 32 zeroes / 32 ones (balanced 50/50 probability).
        Self {
            recent_bits: 0x0000_0000_FFFF_FFFF,
            num_zero_bits: 32,
        }
    }

    #[inline]
    fn prob_zero(&self) -> u32 {
        // Keep probability strictly within [1, 63] so range never collapses to 0.
        self.num_zero_bits.clamp(1, 63)
    }

    #[inline]
    fn record(&mut self, bit: u32) {
        let evicted = (self.recent_bits >> 63) as u32;
        if evicted == 0 {
            self.num_zero_bits = self.num_zero_bits.saturating_sub(1);
        }
        let b = bit & 1;
        if b == 0 {
            self.num_zero_bits = self.num_zero_bits.saturating_add(1);
        }
        self.recent_bits = (self.recent_bits << 1) | (b as u64);
    }
}

/// Forward 32-bit range decoder using 16-bit LE words per `[MS-LZMS]`.
struct RangeDecoder<'a> {
    data: &'a [u8],
    pos: usize,
    range: u32,
    code: u32,
    overread: usize,
}

impl<'a> RangeDecoder<'a> {
    fn new(data: &'a [u8]) -> Result<Self> {
        if data.len() < 4 {
            return Err(ZiprError::Codec {
                codec: "LZMS".into(),
                message: "LZMS input shorter than 4-byte range-coder seed".into(),
            });
        }
        let hi = u16::from_le_bytes([data[0], data[1]]) as u32;
        let lo = u16::from_le_bytes([data[2], data[3]]) as u32;
        let code = (hi << 16) | lo;
        Ok(Self {
            data,
            pos: 4,
            range: 0xFFFF_FFFF,
            code,
            overread: 0,
        })
    }

    #[inline]
    fn next_word(&mut self) -> Result<u16> {
        if self.pos.checked_add(2).is_some_and(|e| e <= self.data.len()) {
            let w = u16::from_le_bytes([self.data[self.pos], self.data[self.pos + 1]]);
            self.pos += 2;
            Ok(w)
        } else {
            let rem = self.data.len().saturating_sub(self.pos);
            let add = 2usize.saturating_sub(rem);
            if self.overread.saturating_add(add) > 2 {
                return Err(ZiprError::Codec {
                    codec: "LZMS".into(),
                    message: "truncated LZMS range-coder stream".into(),
                });
            }
            let w = if rem == 1 {
                let b = self.data[self.pos] as u16;
                self.pos += 1;
                b
            } else {
                0
            };
            self.overread = self.overread.saturating_add(add);
            Ok(w)
        }
    }

    #[inline]
    fn normalize(&mut self) -> Result<()> {
        while self.range <= 0xFFFF {
            self.range <<= 16;
            let w = self.next_word()?;
            self.code = (self.code << 16) | (w as u32);
        }
        Ok(())
    }

    #[inline]
    fn decode_bit(&mut self, entry: &mut ProbEntry) -> Result<u32> {
        self.normalize()?;
        let prob = entry.prob_zero();
        let bound = (self.range >> 6).saturating_mul(prob).max(1);
        let bit = if self.code < bound {
            self.range = bound;
            0
        } else {
            self.code = self.code.wrapping_sub(bound);
            self.range = self.range.saturating_sub(bound).max(1);
            1
        };
        entry.record(bit);
        Ok(bit)
    }
}

/// Backward 16-bit LE word bitstream reader (MSB-first within each 16-bit word).
struct RevBitReader<'a> {
    data: &'a [u8],
    end: usize,
    buf: u64,
    bits_left: u32,
    overread: usize,
}

impl<'a> RevBitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            end: data.len(),
            buf: 0,
            bits_left: 0,
            overread: 0,
        }
    }

    #[inline]
    fn load_word(&mut self) {
        let word = if self.end >= 2 {
            self.end -= 2;
            u16::from_le_bytes([self.data[self.end], self.data[self.end + 1]]) as u64
        } else if self.end == 1 {
            self.end = 0;
            self.overread = self.overread.saturating_add(1);
            self.data[0] as u64
        } else {
            self.overread = self.overread.saturating_add(2);
            0
        };
        // Place the newly read 16-bit word immediately below existing valid bits.
        self.buf |= word << (48 - self.bits_left);
        self.bits_left += 16;
    }

    #[inline]
    fn ensure_bits(&mut self, n: u32) -> Result<()> {
        debug_assert!(n <= 32);
        while self.bits_left < n {
            if self.overread >= 2 {
                return Err(ZiprError::Codec {
                    codec: "LZMS".into(),
                    message: "truncated LZMS backward bitstream".into(),
                });
            }
            self.load_word();
        }
        Ok(())
    }

    #[inline]
    fn peek_bits(&mut self, n: u32) -> Result<u32> {
        if n == 0 {
            return Ok(0);
        }
        self.ensure_bits(n)?;
        Ok((self.buf >> (64 - n)) as u32)
    }

    #[inline]
    fn consume_bits(&mut self, n: u32) -> Result<()> {
        if n == 0 {
            return Ok(());
        }
        if self.bits_left < n || ((self.bits_left - n) as usize) < self.overread.saturating_mul(8) {
            return Err(ZiprError::Codec {
                codec: "LZMS".into(),
                message: "truncated LZMS backward bitstream".into(),
            });
        }
        self.buf <<= n;
        self.bits_left -= n;
        Ok(())
    }

    #[inline]
    fn read_bits(&mut self, n: u32) -> Result<u32> {
        if n == 0 {
            return Ok(0);
        }
        let v = self.peek_bits(n)?;
        self.consume_bits(n)?;
        Ok(v)
    }
}

/// Adaptive canonical Huffman decoder rebuilt at spec-defined symbol intervals.
struct AdaptiveHuff {
    freqs: Vec<u32>,
    rebuild_interval: usize,
    until_rebuild: usize,
    fast_sym: Vec<u16>,
    fast_len: Vec<u8>,
    /// Canonical slow-path lookup for codes longer than `FAST_BITS`.
    slow_first_code: [u32; MAX_HUFF_CODE_BITS + 2],
    slow_first_sym: [usize; MAX_HUFF_CODE_BITS + 2],
    slow_count: [usize; MAX_HUFF_CODE_BITS + 2],
    slow_syms: Vec<u16>,
    max_len: usize,
}

impl AdaptiveHuff {
    fn new(num_syms: usize, rebuild_interval: usize) -> Self {
        let mut h = Self {
            freqs: vec![1u32; num_syms],
            rebuild_interval: rebuild_interval.max(1),
            until_rebuild: rebuild_interval.max(1),
            fast_sym: vec![0u16; FAST_SIZE],
            fast_len: vec![0u8; FAST_SIZE],
            slow_first_code: [0u32; MAX_HUFF_CODE_BITS + 2],
            slow_first_sym: [0usize; MAX_HUFF_CODE_BITS + 2],
            slow_count: [0usize; MAX_HUFF_CODE_BITS + 2],
            slow_syms: Vec::with_capacity(num_syms),
            max_len: 1,
        };
        h.rebuild(false);
        h
    }

    fn decode_sym(&mut self, br: &mut RevBitReader<'_>) -> Result<usize> {
        let peek = br.peek_bits(FAST_BITS as u32)? as usize;
        let fl = self.fast_len[peek] as usize;
        let sym = if fl > 0 {
            br.consume_bits(fl as u32)?;
            self.fast_sym[peek] as usize
        } else {
            let max_l = self.max_len.min(MAX_HUFF_CODE_BITS);
            let mut code = br.peek_bits(max_l as u32)?;
            let mut found = None;
            for len in (FAST_BITS + 1)..=max_l {
                let c = code >> (max_l - len);
                let first = self.slow_first_code[len];
                let cnt = self.slow_count[len];
                if cnt > 0 && c >= first && (c - first) < cnt as u32 {
                    let idx = self.slow_first_sym[len] + (c - first) as usize;
                    br.consume_bits(len as u32)?;
                    found = Some(self.slow_syms[idx] as usize);
                    break;
                }
            }
            let _ = &mut code;
            found.ok_or_else(|| ZiprError::Codec {
                codec: "LZMS".into(),
                message: "invalid Huffman codeword in LZMS stream".into(),
            })?
        };

        if sym >= self.freqs.len() {
            return Err(ZiprError::Codec {
                codec: "LZMS".into(),
                message: "Huffman symbol out of range".into(),
            });
        }
        self.freqs[sym] = self.freqs[sym].saturating_add(1);
        self.until_rebuild = self.until_rebuild.saturating_sub(1);
        if self.until_rebuild == 0 {
            self.rebuild(true);
            self.until_rebuild = self.rebuild_interval;
        }
        Ok(sym)
    }

    fn rebuild(&mut self, halve_after: bool) {
        let lens = build_length_limited_huff(&self.freqs, MAX_HUFF_CODE_BITS);
        let mut bl_count = [0usize; MAX_HUFF_CODE_BITS + 1];
        let mut max_len = 0usize;
        for &l in &lens {
            if l > 0 {
                let lu = (l as usize).min(MAX_HUFF_CODE_BITS);
                bl_count[lu] += 1;
                max_len = max_len.max(lu);
            }
        }
        if max_len == 0 {
            max_len = 1;
        }
        self.max_len = max_len;

        let mut next_code = [0u32; MAX_HUFF_CODE_BITS + 2];
        let mut code = 0u32;
        for bits in 1..=MAX_HUFF_CODE_BITS {
            code = (code + bl_count[bits - 1] as u32) << 1;
            next_code[bits] = code;
            self.slow_first_code[bits] = code;
            self.slow_count[bits] = bl_count[bits];
        }

        // Canonical order: length ascending, then symbol ascending.
        self.fast_len.fill(0);
        self.fast_sym.fill(0);
        self.slow_syms.clear();
        let mut offset = 0usize;
        for bits in 1..=MAX_HUFF_CODE_BITS {
            self.slow_first_sym[bits] = offset;
            offset += bl_count[bits];
        }
        self.slow_syms.resize(offset, 0);
        let mut write_pos = self.slow_first_sym;

        for (sym, &l) in lens.iter().enumerate() {
            if l == 0 {
                continue;
            }
            let lu = (l as usize).min(MAX_HUFF_CODE_BITS);
            let c = next_code[lu];
            next_code[lu] += 1;
            if lu <= FAST_BITS {
                let shift = FAST_BITS - lu;
                let base = (c as usize) << shift;
                let span = 1usize << shift;
                let end = base.saturating_add(span).min(FAST_SIZE);
                for idx in base..end {
                    self.fast_sym[idx] = sym as u16;
                    self.fast_len[idx] = lu as u8;
                }
            }
            let wp = write_pos[lu];
            if wp < self.slow_syms.len() {
                self.slow_syms[wp] = sym as u16;
                write_pos[lu] += 1;
            }
        }

        if halve_after {
            for f in &mut self.freqs {
                *f = (*f >> 1).max(1);
            }
        }
    }
}

/// Compute length-limited canonical Huffman code lengths (max `max_bits`) from positive weights.
fn build_length_limited_huff(freqs: &[u32], max_bits: usize) -> Vec<u8> {
    let n = freqs.len();
    if n == 0 {
        return Vec::new();
    }
    if n == 1 {
        return vec![1];
    }

    // Build standard Huffman tree over active symbols using a binary min-heap.
    use std::cmp::Reverse;
    use std::collections::BinaryHeap;

    let mut heap: BinaryHeap<Reverse<(u64, usize)>> = BinaryHeap::with_capacity(n);
    let mut parent = vec![usize::MAX; n * 2];
    let mut next_node = n;

    for (i, &f) in freqs.iter().enumerate() {
        let w = (f as u64).max(1);
        heap.push(Reverse((w, i)));
    }

    while heap.len() > 1 {
        let Reverse((w1, n1)) = heap.pop().expect("len > 1");
        let Reverse((w2, n2)) = heap.pop().expect("len > 0");
        let node = next_node;
        next_node += 1;
        if n1 < parent.len() {
            parent[n1] = node;
        }
        if n2 < parent.len() {
            parent[n2] = node;
        }
        heap.push(Reverse((w1.saturating_add(w2), node)));
    }

    let mut lens = vec![0u8; n];
    let mut bl_count = vec![0isize; max_bits + 2];
    let mut overflow = false;
    for i in 0..n {
        let mut d = 0usize;
        let mut cur = i;
        while cur < parent.len() && parent[cur] != usize::MAX {
            d += 1;
            cur = parent[cur];
        }
        if d > max_bits {
            d = max_bits;
            overflow = true;
        }
        lens[i] = d.max(1) as u8;
        bl_count[lens[i] as usize] += 1;
    }

    if overflow {
        // Restore Kraft inequality deterministically (zlib / canonical clamping algorithm).
        let kraft_target: i64 = 1i64 << max_bits;
        let mut kraft: i64 = 0;
        for bits in 1..=max_bits {
            kraft += (bl_count[bits] as i64) * (1i64 << (max_bits - bits));
        }
        while kraft > kraft_target {
            // Demote the longest symbol strictly shorter than max_bits.
            let mut b = max_bits - 1;
            while b > 0 && bl_count[b] == 0 {
                b -= 1;
            }
            if b == 0 {
                break;
            }
            bl_count[b] -= 1;
            bl_count[b + 1] += 1;
            kraft -= 1i64 << (max_bits - (b + 1));
        }
        // Reassign lengths sorted by frequency descending so frequent symbols stay shortest.
        let mut order: Vec<usize> = (0..n).collect();
        order.sort_by(|&a, &b| freqs[b].cmp(&freqs[a]).then_with(|| a.cmp(&b)));
        let mut idx = 0usize;
        for bits in 1..=max_bits {
            let cnt = bl_count[bits].max(0) as usize;
            for _ in 0..cnt {
                if idx < order.len() {
                    lens[order[idx]] = bits as u8;
                    idx += 1;
                }
            }
        }
    }

    lens
}

/// Build the `[MS-LZMS]` position/offset slot base & extra-bit tables up to `max_offset`.
fn build_offset_slots(max_offset: usize) -> (Vec<u32>, Vec<u8>) {
    let mut bases = Vec::with_capacity(MAX_OFFSET_SLOTS.min(128));
    let mut extras = Vec::with_capacity(MAX_OFFSET_SLOTS.min(128));
    let mut cur: u64 = 1;
    let mut extra: u8 = 0;
    let mut in_group = 0u32;

    while bases.len() < MAX_OFFSET_SLOTS {
        bases.push(cur as u32);
        extras.push(extra);
        let span = 1u64 << (extra as u32);
        if cur.saturating_add(span) > (max_offset as u64).max(2) && bases.len() >= 2 {
            break;
        }
        cur = cur.saturating_add(span);
        in_group += 1;
        // Double the span gently to keep slot table compact while staying accurate for large windows.
        let group_limit = if extra < 2 { 2 } else { 4 };
        if in_group >= group_limit && extra < 24 {
            extra += 1;
            in_group = 0;
        }
    }
    (bases, extras)
}

/// Build the `[MS-LZMS]` 54-entry match length slot table (`1..=~1 GiB`).
fn build_length_slots() -> ([u32; NUM_LENGTH_SYMS], [u8; NUM_LENGTH_SYMS]) {
    let mut bases = [0u32; NUM_LENGTH_SYMS];
    let mut extras = [0u8; NUM_LENGTH_SYMS];
    let mut cur: u64 = 1;
    for i in 0..NUM_LENGTH_SYMS {
        let extra = if i < 27 {
            0u8
        } else {
            ((i - 27) as u8).saturating_add(1).min(27)
        };
        bases[i] = cur.min(u32::MAX as u64) as u32;
        extras[i] = extra;
        cur = cur.saturating_add(1u64 << (extra as u32));
    }
    (bases, extras)
}

/// Decompress a single MS-LZMS compressed block into `expected_len` bytes.
///
/// Strictly rejects `expected_len > MAX_DECOMPRESS_LIMIT` and returns `ZiprError::Codec`
/// on any truncated, malformed, or out-of-bounds stream without panicking.
pub fn decompress_lzms(input: &[u8], expected_len: usize) -> Result<Vec<u8>> {
    if expected_len == 0 {
        return Ok(Vec::new());
    }
    if expected_len > MAX_DECOMPRESS_LIMIT {
        return Err(ZiprError::Codec {
            codec: "LZMS".into(),
            message: format!("requested LZMS output ({expected_len} bytes) exceeds limit"),
        });
    }

    let mut rc = RangeDecoder::new(input)?;
    let mut br = RevBitReader::new(input);

    let (offset_bases, offset_extras) = build_offset_slots(expected_len);
    let (len_bases, len_extras) = build_length_slots();
    let num_offset_syms = offset_bases.len().max(2);

    let mut lit_huff = AdaptiveHuff::new(NUM_LITERAL_SYMS, REBUILD_INTERVAL_LITERAL);
    let mut lz_off_huff = AdaptiveHuff::new(num_offset_syms, REBUILD_INTERVAL_OFFSET);
    let mut len_huff = AdaptiveHuff::new(NUM_LENGTH_SYMS, REBUILD_INTERVAL_LENGTH);
    let mut delta_pow_huff = AdaptiveHuff::new(NUM_DELTA_POWER_SYMS, REBUILD_INTERVAL_DELTA_POWER);
    let mut delta_off_huff = AdaptiveHuff::new(num_offset_syms, REBUILD_INTERVAL_OFFSET);
    let mut delta_len_huff = AdaptiveHuff::new(NUM_LENGTH_SYMS, REBUILD_INTERVAL_LENGTH);

    let mut main_probs = [ProbEntry::new(); NUM_MAIN_PROBS];
    let mut match_probs = [ProbEntry::new(); NUM_MATCH_PROBS];
    let mut lz_probs = [ProbEntry::new(); NUM_LZ_PROBS];
    let mut lz_rep0_probs = [ProbEntry::new(); NUM_LZ_REPEAT_PROBS];
    let mut lz_rep1_probs = [ProbEntry::new(); NUM_LZ_REPEAT_PROBS];
    let mut delta_probs = [ProbEntry::new(); NUM_DELTA_PROBS];
    let mut delta_rep0_probs = [ProbEntry::new(); NUM_DELTA_REPEAT_PROBS];
    let mut delta_rep1_probs = [ProbEntry::new(); NUM_DELTA_REPEAT_PROBS];

    let mut main_state = 0usize;
    let mut match_state = 0usize;
    let mut lz_state = 0usize;
    let mut lz_rep_state = 0usize;
    let mut delta_state = 0usize;
    let mut delta_rep_state = 0usize;

    // 3-slot LRU recent-offset caches (LZ77 and Delta).
    let mut lz_offsets = [1usize; 3];
    let mut delta_offsets = [1usize; 3];
    let mut delta_powers = [0u32; 3];

    let prealloc = expected_len.min(input.len().saturating_mul(64).max(4096));
    let mut out = Vec::with_capacity(prealloc);

    while out.len() < expected_len {
        let is_match = rc.decode_bit(&mut main_probs[main_state & (NUM_MAIN_PROBS - 1)])?;
        main_state = ((main_state << 1) | (is_match as usize)) & (NUM_MAIN_PROBS - 1);

        if is_match == 0 {
            let sym = lit_huff.decode_sym(&mut br)?;
            out.push(sym as u8);
            continue;
        }

        let is_delta = rc.decode_bit(&mut match_probs[match_state & (NUM_MATCH_PROBS - 1)])?;
        match_state = ((match_state << 1) | (is_delta as usize)) & (NUM_MATCH_PROBS - 1);

        if is_delta == 0 {
            // LZ77 match
            let is_repeat = rc.decode_bit(&mut lz_probs[lz_state & (NUM_LZ_PROBS - 1)])?;
            lz_state = ((lz_state << 1) | (is_repeat as usize)) & (NUM_LZ_PROBS - 1);

            let offset = if is_repeat == 0 {
                let slot = lz_off_huff.decode_sym(&mut br)?;
                let base = offset_bases[slot] as usize;
                let extra = offset_extras[slot] as u32;
                let add = br.read_bits(extra)? as usize;
                let off = base.checked_add(add).ok_or_else(|| ZiprError::Codec {
                    codec: "LZMS".into(),
                    message: "LZ77 offset overflow".into(),
                })?;
                lz_offsets[2] = lz_offsets[1];
                lz_offsets[1] = lz_offsets[0];
                lz_offsets[0] = off;
                off
            } else {
                let r_idx = lz_rep_state & (NUM_LZ_REPEAT_PROBS - 1);
                let b0 = rc.decode_bit(&mut lz_rep0_probs[r_idx])?;
                let slot_idx = if b0 == 0 {
                    0
                } else {
                    let b1 = rc.decode_bit(&mut lz_rep1_probs[r_idx])?;
                    if b1 == 0 { 1 } else { 2 }
                };
                lz_rep_state = ((lz_rep_state << 1) | (b0 as usize)) & (NUM_LZ_REPEAT_PROBS - 1);
                let off = lz_offsets[slot_idx];
                if slot_idx == 1 {
                    lz_offsets.swap(0, 1);
                } else if slot_idx == 2 {
                    lz_offsets[2] = lz_offsets[1];
                    lz_offsets[1] = lz_offsets[0];
                    lz_offsets[0] = off;
                }
                off
            };

            let len_slot = len_huff.decode_sym(&mut br)?;
            let match_len = (len_bases[len_slot] as usize)
                .checked_add(br.read_bits(len_extras[len_slot] as u32)? as usize)
                .ok_or_else(|| ZiprError::Codec {
                    codec: "LZMS".into(),
                    message: "LZ77 match length overflow".into(),
                })?;

            if offset == 0 || offset > out.len() {
                return Err(ZiprError::Codec {
                    codec: "LZMS".into(),
                    message: format!("LZ77 offset {offset} out of bounds (out_len={})", out.len()),
                });
            }
            if out.len().saturating_add(match_len) > expected_len {
                return Err(ZiprError::Codec {
                    codec: "LZMS".into(),
                    message: "LZ77 match exceeds expected output length".into(),
                });
            }
            let mut src = out.len() - offset;
            for _ in 0..match_len {
                let b = out[src];
                out.push(b);
                src += 1;
            }
        } else {
            // Delta match
            let is_repeat = rc.decode_bit(&mut delta_probs[delta_state & (NUM_DELTA_PROBS - 1)])?;
            delta_state = ((delta_state << 1) | (is_repeat as usize)) & (NUM_DELTA_PROBS - 1);

            let (power, raw_offset) = if is_repeat == 0 {
                let p = delta_pow_huff.decode_sym(&mut br)? as u32;
                let slot = delta_off_huff.decode_sym(&mut br)?;
                let base = offset_bases[slot] as usize;
                let extra = offset_extras[slot] as u32;
                let add = br.read_bits(extra)? as usize;
                let off = base.checked_add(add).ok_or_else(|| ZiprError::Codec {
                    codec: "LZMS".into(),
                    message: "delta offset overflow".into(),
                })?;
                delta_offsets[2] = delta_offsets[1];
                delta_offsets[1] = delta_offsets[0];
                delta_offsets[0] = off;
                delta_powers[2] = delta_powers[1];
                delta_powers[1] = delta_powers[0];
                delta_powers[0] = p;
                (p, off)
            } else {
                let r_idx = delta_rep_state & (NUM_DELTA_REPEAT_PROBS - 1);
                let b0 = rc.decode_bit(&mut delta_rep0_probs[r_idx])?;
                let slot_idx = if b0 == 0 {
                    0
                } else {
                    let b1 = rc.decode_bit(&mut delta_rep1_probs[r_idx])?;
                    if b1 == 0 { 1 } else { 2 }
                };
                delta_rep_state =
                    ((delta_rep_state << 1) | (b0 as usize)) & (NUM_DELTA_REPEAT_PROBS - 1);
                let off = delta_offsets[slot_idx];
                let p = delta_powers[slot_idx];
                if slot_idx == 1 {
                    delta_offsets.swap(0, 1);
                    delta_powers.swap(0, 1);
                } else if slot_idx == 2 {
                    delta_offsets[2] = delta_offsets[1];
                    delta_offsets[1] = delta_offsets[0];
                    delta_offsets[0] = off;
                    delta_powers[2] = delta_powers[1];
                    delta_powers[1] = delta_powers[0];
                    delta_powers[0] = p;
                }
                (p, off)
            };

            let len_slot = delta_len_huff.decode_sym(&mut br)?;
            let match_len = (len_bases[len_slot] as usize)
                .checked_add(br.read_bits(len_extras[len_slot] as u32)? as usize)
                .ok_or_else(|| ZiprError::Codec {
                    codec: "LZMS".into(),
                    message: "delta match length overflow".into(),
                })?;

            let span = 1usize << power.min(7);
            let offset = raw_offset.checked_mul(span).ok_or_else(|| ZiprError::Codec {
                codec: "LZMS".into(),
                message: "delta span offset overflow".into(),
            })?;
            if offset == 0 || offset > out.len() {
                return Err(ZiprError::Codec {
                    codec: "LZMS".into(),
                    message: format!("delta offset {offset} out of bounds (out_len={})", out.len()),
                });
            }
            if out.len().saturating_add(match_len) > expected_len {
                return Err(ZiprError::Codec {
                    codec: "LZMS".into(),
                    message: "delta match exceeds expected output length".into(),
                });
            }
            for _ in 0..match_len {
                let cur = out.len();
                let a = out[cur - offset];
                let b = if cur >= span { out[cur - span] } else { 0 };
                let c = if cur >= offset.saturating_add(span) {
                    out[cur - offset - span]
                } else {
                    0
                };
                out.push(a.wrapping_add(b).wrapping_sub(c));
            }
        }
    }

    Ok(out)
}

/// Optional MS-LZMS x86 relative-to-absolute instruction filter (undo pass).
///
/// Matches `wimlib`'s `lzms_x86_filter(..., undo = true)`: ignores byte 0 and the
/// trailing 16 bytes, skips `0xE9` (5 bytes), tracks recent low-16-bit target usages
/// over a 65535-byte identification window, and reverses `0xE8` (max offset 511) and
/// `0x48`/`0x4C` `LEA`/`MOV`, `0xF0 0x83 0x05`, `0xFF 0x15` (max offset 1023).
pub fn decode_lzms_x86(buf: &mut [u8]) {
    const ID_WINDOW_SIZE: i64 = 65_535;
    const MAX_TRANS_OFFSET: i64 = 1_023;

    if buf.len() <= 17 {
        return;
    }
    let mut last_target_usages = vec![-ID_WINDOW_SIZE - 1; 65_536];
    let mut last_x86_pos: i64 = -MAX_TRANS_OFFSET - 1;

    let mut pos = 1usize;
    let tail = buf.len() - 16;
    while pos < tail {
        let op = buf[pos];
        let (opcode_nbytes, max_trans) = match op {
            0xFF if buf[pos + 1] == 0x15 => (2usize, MAX_TRANS_OFFSET),
            0xF0 if buf[pos + 1] == 0x83 && buf[pos + 2] == 0x05 => (3usize, MAX_TRANS_OFFSET),
            0x48 | 0x4C
                if (buf[pos + 2] & 0x07) == 0x05
                    && (buf[pos + 1] == 0x8D
                        || (buf[pos + 1] == 0x8B
                            && (op & 0x04) == 0
                            && (buf[pos + 2] & 0xF0) == 0)) =>
            {
                (3usize, MAX_TRANS_OFFSET)
            }
            0xE9 => {
                pos += 5;
                continue;
            }
            0xE8 => (1usize, MAX_TRANS_OFFSET >> 1),
            _ => {
                pos += 1;
                continue;
            }
        };

        let i = pos as i64;
        let disp_pos = pos + opcode_nbytes;
        if i - last_x86_pos <= max_trans {
            let n = u32::from_le_bytes([
                buf[disp_pos],
                buf[disp_pos + 1],
                buf[disp_pos + 2],
                buf[disp_pos + 3],
            ]);
            buf[disp_pos..disp_pos + 4].copy_from_slice(&n.wrapping_sub(i as u32).to_le_bytes());
        }
        let target16 = (i as u16)
            .wrapping_add(u16::from_le_bytes([buf[disp_pos], buf[disp_pos + 1]]))
            as usize;
        let i_end = i + opcode_nbytes as i64 + 3;
        if i_end - last_target_usages[target16] <= ID_WINDOW_SIZE {
            last_x86_pos = i_end;
        }
        last_target_usages[target16] = i_end;
        pos = disp_pos + 4;
    }
}

#[cfg(test)]
pub(crate) mod test_enc {
    use super::*;

    pub(crate) struct RangeEncoder {
        low: u64,
        range: u32,
        cache: u16,
        cache_size: u64,
        out: Vec<u8>,
    }

    impl RangeEncoder {
        pub(crate) fn new() -> Self {
            Self {
                low: 0,
                range: 0xFFFF_FFFF,
                cache: 0,
                cache_size: 1,
                out: Vec::new(),
            }
        }

        pub(crate) fn encode_bit(&mut self, entry: &mut ProbEntry, bit: u32) {
            if self.range <= 0xFFFF {
                self.range <<= 16;
                self.shift_low();
            }
            let prob = entry.prob_zero();
            let bound = (self.range >> 6).saturating_mul(prob).max(1);
            if bit == 0 {
                self.range = bound;
            } else {
                self.low = self.low.wrapping_add(bound as u64);
                self.range = self.range.saturating_sub(bound).max(1);
            }
            entry.record(bit);
        }

        fn shift_low(&mut self) {
            let carry = (self.low >> 32) as u16;
            if (self.low as u32) < 0xFFFF_0000 || carry != 0 {
                let mut temp = self.cache;
                loop {
                    self.out
                        .extend_from_slice(&temp.wrapping_add(carry).to_le_bytes());
                    temp = 0xFFFF;
                    self.cache_size -= 1;
                    if self.cache_size == 0 {
                        break;
                    }
                }
                self.cache = (self.low >> 16) as u16;
            }
            self.cache_size += 1;
            self.low = (self.low & 0x0000_FFFF) << 16;
        }

        pub(crate) fn finish(mut self) -> Vec<u8> {
            for _ in 0..3 {
                self.shift_low();
            }
            // Drop the initial leading dummy cache word emitted by the carryless encoder.
            if self.out.len() >= 2 {
                self.out.drain(0..2);
            }
            self.out
        }
    }

    pub(crate) struct RevBitWriter {
        words: Vec<u16>,
        buf: u64,
        bits: u32,
    }

    impl RevBitWriter {
        pub(crate) fn new() -> Self {
            Self {
                words: Vec::new(),
                buf: 0,
                bits: 0,
            }
        }

        pub(crate) fn write_bits(&mut self, val: u32, n: u32) {
            if n == 0 {
                return;
            }
            let masked = (val as u64) & ((1u64 << n) - 1);
            self.buf = (self.buf << n) | masked;
            self.bits += n;
            while self.bits >= 16 {
                let shift = self.bits - 16;
                self.words.push(((self.buf >> shift) & 0xFFFF) as u16);
                self.bits -= 16;
                self.buf = if self.bits == 0 {
                    0
                } else {
                    self.buf & ((1u64 << self.bits) - 1)
                };
            }
        }

        pub(crate) fn finish(mut self) -> Vec<u8> {
            if self.bits > 0 {
                let w = ((self.buf << (16 - self.bits)) & 0xFFFF) as u16;
                self.words.push(w);
            }
            // Reverse words so decoder reading from the end encounters them in original order.
            let mut out = Vec::with_capacity(self.words.len() * 2);
            for w in self.words.into_iter().rev() {
                out.extend_from_slice(&w.to_le_bytes());
            }
            out
        }
    }

    struct TestHuff {
        freqs: Vec<u32>,
        rebuild_interval: usize,
        until_rebuild: usize,
        codes: Vec<(u32, u8)>,
    }

    impl TestHuff {
        fn new(num_syms: usize, rebuild_interval: usize) -> Self {
            let mut h = Self {
                freqs: vec![1u32; num_syms],
                rebuild_interval: rebuild_interval.max(1),
                until_rebuild: rebuild_interval.max(1),
                codes: vec![(0, 0); num_syms],
            };
            h.rebuild(false);
            h
        }

        fn rebuild(&mut self, halve_after: bool) {
            let lens = build_length_limited_huff(&self.freqs, MAX_HUFF_CODE_BITS);
            let mut bl_count = [0u32; MAX_HUFF_CODE_BITS + 1];
            for &l in &lens {
                if l > 0 {
                    bl_count[l as usize] += 1;
                }
            }
            let mut next_code = [0u32; MAX_HUFF_CODE_BITS + 1];
            let mut code = 0u32;
            for bits in 1..=MAX_HUFF_CODE_BITS {
                code = (code + bl_count[bits - 1]) << 1;
                next_code[bits] = code;
            }
            for (s, &l) in lens.iter().enumerate() {
                if l == 0 {
                    self.codes[s] = (0, 0);
                    continue;
                }
                let c = next_code[l as usize];
                next_code[l as usize] += 1;
                self.codes[s] = (c, l);
            }
            if halve_after {
                for f in &mut self.freqs {
                    *f = (*f >> 1).max(1);
                }
            }
        }

        fn encode(&mut self, bw: &mut RevBitWriter, sym: usize) {
            let (c, l) = self.codes[sym];
            bw.write_bits(c, l as u32);
            self.freqs[sym] = self.freqs[sym].saturating_add(1);
            self.until_rebuild = self.until_rebuild.saturating_sub(1);
            if self.until_rebuild == 0 {
                self.rebuild(true);
                self.until_rebuild = self.rebuild_interval;
            }
        }
    }

    /// Clean-room test helper encoding literals + simple LZ77 matches into a valid MS-LZMS stream.
    pub(crate) fn encode_lzms_test(data: &[u8]) -> Vec<u8> {
        let mut rc = RangeEncoder::new();
        let mut bw = RevBitWriter::new();
        let (offset_bases, offset_extras) = build_offset_slots(data.len().max(1));
        let (len_bases, len_extras) = build_length_slots();
        let mut lit_huff = TestHuff::new(NUM_LITERAL_SYMS, REBUILD_INTERVAL_LITERAL);
        let mut lz_off_huff = TestHuff::new(offset_bases.len().max(2), REBUILD_INTERVAL_OFFSET);
        let mut len_huff = TestHuff::new(NUM_LENGTH_SYMS, REBUILD_INTERVAL_LENGTH);
        let mut main_probs = [ProbEntry::new(); NUM_MAIN_PROBS];
        let mut match_probs = [ProbEntry::new(); NUM_MATCH_PROBS];
        let mut lz_probs = [ProbEntry::new(); NUM_LZ_PROBS];
        let mut lz_rep0_probs = [ProbEntry::new(); NUM_LZ_REPEAT_PROBS];
        let mut main_state = 0usize;
        let mut match_state = 0usize;
        let mut lz_state = 0usize;
        let mut lz_rep_state = 0usize;
        let mut lz_offsets = [1usize; 3];

        let mut i = 0usize;
        while i < data.len() {
            // Try a greedy match at the previous offset or short window.
            let mut best_off = 0usize;
            let mut best_len = 0usize;
            let search_start = i.saturating_sub(64);
            for j in search_start..i {
                let mut l = 0usize;
                while i + l < data.len() && data[j + l] == data[i + l] && l < 64 {
                    l += 1;
                }
                if l >= 4 && l > best_len {
                    best_len = l;
                    best_off = i - j;
                }
            }

            if best_len >= 4 {
                rc.encode_bit(&mut main_probs[main_state & (NUM_MAIN_PROBS - 1)], 1);
                main_state = ((main_state << 1) | 1) & (NUM_MAIN_PROBS - 1);
                rc.encode_bit(&mut match_probs[match_state & (NUM_MATCH_PROBS - 1)], 0);
                match_state = (match_state << 1) & (NUM_MATCH_PROBS - 1);

                if best_off == lz_offsets[0] {
                    rc.encode_bit(&mut lz_probs[lz_state & (NUM_LZ_PROBS - 1)], 1);
                    lz_state = ((lz_state << 1) | 1) & (NUM_LZ_PROBS - 1);
                    rc.encode_bit(&mut lz_rep0_probs[lz_rep_state & (NUM_LZ_REPEAT_PROBS - 1)], 0);
                    lz_rep_state = (lz_rep_state << 1) & (NUM_LZ_REPEAT_PROBS - 1);
                } else {
                    rc.encode_bit(&mut lz_probs[lz_state & (NUM_LZ_PROBS - 1)], 0);
                    lz_state = (lz_state << 1) & (NUM_LZ_PROBS - 1);
                    let slot = offset_bases
                        .iter()
                        .enumerate()
                        .rfind(|&(_, &b)| (b as usize) <= best_off)
                        .map(|(idx, _)| idx)
                        .unwrap_or(0);
                    let extra = offset_extras[slot] as u32;
                    let add = (best_off - offset_bases[slot] as usize) as u32;
                    lz_off_huff.encode(&mut bw, slot);
                    bw.write_bits(add, extra);
                    lz_offsets[2] = lz_offsets[1];
                    lz_offsets[1] = lz_offsets[0];
                    lz_offsets[0] = best_off;
                }

                let len_slot = len_bases
                    .iter()
                    .enumerate()
                    .rfind(|&(_, &b)| (b as usize) <= best_len)
                    .map(|(idx, _)| idx)
                    .unwrap_or(0);
                let l_extra = len_extras[len_slot] as u32;
                let l_add = (best_len - len_bases[len_slot] as usize) as u32;
                len_huff.encode(&mut bw, len_slot);
                bw.write_bits(l_add, l_extra);
                i += best_len;
            } else {
                rc.encode_bit(&mut main_probs[main_state & (NUM_MAIN_PROBS - 1)], 0);
                main_state = (main_state << 1) & (NUM_MAIN_PROBS - 1);
                lit_huff.encode(&mut bw, data[i] as usize);
                i += 1;
            }
        }

        let mut out = rc.finish();
        out.extend_from_slice(&bw.finish());
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lzms_roundtrip_literals_matches_and_repeats() {
        let payload = b"MS-LZMS clean-room dual-direction bitstream test! ".repeat(40);
        let packed = test_enc::encode_lzms_test(&payload);
        assert!(packed.len() < payload.len(), "expected LZMS compression ratio < 1");
        let unpacked = decompress_lzms(&packed, payload.len()).unwrap();
        assert_eq!(unpacked, payload);
    }

    #[test]
    fn lzms_rejects_corrupt_truncated_and_oversized_without_panic() {
        assert_eq!(decompress_lzms(&[], 0).unwrap(), Vec::<u8>::new());
        assert!(decompress_lzms(&[], 16).is_err());
        assert!(decompress_lzms(&[0, 1, 2], 16).is_err());
        assert!(decompress_lzms(&[0u8; 32], MAX_DECOMPRESS_LIMIT + 1).is_err());

        // Deterministic pseudo-random fuzz corpus must never panic.
        let mut seed = 0xDEAD_BEEF_CAFE_BABEu64;
        for _ in 0..64 {
            let len = ((seed % 97) as usize) + 4;
            let mut buf = vec![0u8; len];
            for b in &mut buf {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                *b = seed as u8;
            }
            let _ = decompress_lzms(&buf, 256);
        }
    }

    #[test]
    fn lzms_range_decoder_uses_le16_words_and_bounds_overread() {
        let mut rc = RangeDecoder::new(&[0x34, 0x12, 0x78, 0x56]).unwrap();
        assert_eq!(rc.code, 0x1234_5678);
        assert_eq!(rc.next_word().unwrap(), 0);
        // Second EOF word exceeds the 2-byte trailing tolerance.
        assert!(rc.next_word().is_err());

        // Truncated 4-byte stream must fail instead of synthesizing phantom zero bytes.
        assert!(decompress_lzms(&[0u8; 4], 16).is_err());
        assert!(decompress_lzms(&[0u8; 6], 64).is_err());

        let mut br = RevBitReader::new(&[]);
        assert!(br.ensure_bits(10).is_ok());
        assert!(br.consume_bits(1).is_err());
    }

    #[test]
    fn lzms_x86_filter_matches_wimlib_rules() {
        // Buffers <= 17 bytes are left untouched.
        let short = vec![0xE8, 0x05, 0x01, 0x00, 0x00, 0x90, 0xE9, 0x06, 0x02, 0x00, 0x00];
        let mut short_out = short.clone();
        decode_lzms_x86(&mut short_out);
        assert_eq!(short_out, short);

        // Construct encoded buffer matching wimlib's lzms_x86_filter(..., undo = false):
        let mut expected = vec![0x90u8; 600];
        expected[0] = 0xE8;
        expected[1..5].copy_from_slice(&0x0200u32.to_le_bytes()); // byte 0 ignored
        expected[6] = 0xE8;
        expected[7..11].copy_from_slice(&(0x0200u32 - 6).to_le_bytes()); // 1st ref
        expected[16] = 0xE8;
        expected[17..21].copy_from_slice(&(0x0200u32 - 16).to_le_bytes()); // 2nd ref -> activates last_x86_pos=20
        expected[24] = 0xE8;
        expected[25..29].copy_from_slice(&0x0300u32.to_le_bytes()); // dist 4 <= 511 -> decoded
        expected[30] = 0xE9;
        expected[31..35].copy_from_slice(&0x0400u32.to_le_bytes()); // E9 explicitly skipped
        expected[36..39].copy_from_slice(&[0x48, 0x8D, 0x05]);
        expected[39..43].copy_from_slice(&0x0500u32.to_le_bytes()); // LEA RIP-rel -> decoded
        expected[44..46].copy_from_slice(&[0xFF, 0x15]);
        expected[46..50].copy_from_slice(&0x0600u32.to_le_bytes()); // CALL [RIP+rel] -> decoded
        expected[52..55].copy_from_slice(&[0xF0, 0x83, 0x05]);
        expected[55..59].copy_from_slice(&0x0700u32.to_le_bytes()); // LOCK ADD [RIP+rel] -> decoded
        // At offset 540: dist = 540 - 20 = 520 > 511 (E8 disabled) but <= 1023 (48 8D enabled).
        expected[540] = 0xE8;
        expected[541..545].copy_from_slice(&0x0800u32.to_le_bytes());
        expected[550..553].copy_from_slice(&[0x48, 0x8D, 0x05]);
        expected[553..557].copy_from_slice(&0x0900u32.to_le_bytes());

        let mut encoded = expected.clone();
        encoded[25..29].copy_from_slice(&(0x0300u32 + 24).to_le_bytes());
        encoded[39..43].copy_from_slice(&(0x0500u32 + 36).to_le_bytes());
        encoded[46..50].copy_from_slice(&(0x0600u32 + 44).to_le_bytes());
        encoded[55..59].copy_from_slice(&(0x0700u32 + 52).to_le_bytes());
        encoded[553..557].copy_from_slice(&(0x0900u32 + 550).to_le_bytes());

        decode_lzms_x86(&mut encoded);
        assert_eq!(encoded, expected);
    }
}
