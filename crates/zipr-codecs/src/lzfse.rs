//! Clean-room bounded Apple LZFSE / LZVN decoder for modern macOS `.dmg` images.
//!
//! Supports all LZFSE block types:
//! - `bvx$` — end-of-stream marker
//! - `bvx-` — raw uncompressed block
//! - `bvxn` — LZVN compressed block (full opcode decoder)
//! - `bvx1` — LZFSE block with uncompressed FSE frequency tables
//! - `bvx2` — LZFSE block with bit-packed compressed FSE frequency tables
//!
//! Strictly bounded by `max_output` and [`MAX_DECOMPRESS_LIMIT`] with zero panics on
//! arbitrary, truncated, or malformed bitstreams.

use zipr_core::{Result, ZiprError};

use crate::codecs::MAX_DECOMPRESS_LIMIT;

const MAGIC_EOS: &[u8; 4] = b"bvx$";
const MAGIC_RAW: &[u8; 4] = b"bvx-";
const MAGIC_LZVN: &[u8; 4] = b"bvxn";
const MAGIC_V1: &[u8; 4] = b"bvx1";
const MAGIC_V2: &[u8; 4] = b"bvx2";

const ENCODE_L_STATES: usize = 64;
const ENCODE_M_STATES: usize = 64;
const ENCODE_D_STATES: usize = 256;
const ENCODE_LITERAL_STATES: usize = 1024;

const ENCODE_L_SYMBOLS: usize = 20;
const ENCODE_M_SYMBOLS: usize = 20;
const ENCODE_D_SYMBOLS: usize = 64;
const ENCODE_LITERAL_SYMBOLS: usize = 256;

const L_EXTRA_BITS: [u8; ENCODE_L_SYMBOLS] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 3, 5, 8,
];
const L_BASE_VALUE: [i32; ENCODE_L_SYMBOLS] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 20, 28, 60,
];
const M_EXTRA_BITS: [u8; ENCODE_M_SYMBOLS] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 5, 8, 11,
];
const M_BASE_VALUE: [i32; ENCODE_M_SYMBOLS] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 24, 56, 312,
];
const D_EXTRA_BITS: [u8; ENCODE_D_SYMBOLS] = [
    0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 6, 6, 6, 6, 7, 7, 7,
    7, 8, 8, 8, 8, 9, 9, 9, 9, 10, 10, 10, 10, 11, 11, 11, 11, 12, 12, 12, 12, 13, 13, 13, 13,
    14, 14, 14, 14, 15, 15, 15, 15,
];
const D_BASE_VALUE: [i32; ENCODE_D_SYMBOLS] = [
    0, 1, 2, 3, 4, 6, 8, 10, 12, 16, 20, 24, 28, 36, 44, 52, 60, 76, 92, 108, 124, 156, 188,
    220, 252, 316, 380, 444, 508, 636, 764, 892, 1020, 1276, 1532, 1788, 2044, 2556, 3068, 3580,
    4092, 5116, 6140, 7164, 8188, 10236, 12284, 14332, 16380, 20476, 24572, 28668, 32764, 40956,
    49148, 57340, 65532, 81916, 98300, 114684, 131068, 163836, 196604, 229372,
];

const FREQ_NBITS_TABLE: [u8; 32] = [
    2, 3, 2, 5, 2, 3, 2, 8, 2, 3, 2, 5, 2, 3, 2, 14, 2, 3, 2, 5, 2, 3, 2, 8, 2, 3, 2, 5, 2, 3,
    2, 14,
];
const FREQ_VALUE_TABLE: [i8; 32] = [
    0, 2, 1, 4, 0, 3, 1, -1, 0, 2, 1, 5, 0, 3, 1, -1, 0, 2, 1, 6, 0, 3, 1, -1, 0, 2, 1, 7, 0, 3,
    1, -1,
];

const V1_HEADER_SIZE: usize =
    50 + (ENCODE_L_SYMBOLS + ENCODE_M_SYMBOLS + ENCODE_D_SYMBOLS + ENCODE_LITERAL_SYMBOLS) * 2;
const V2_HEADER_FIXED_SIZE: usize = 32;
const MAX_MATCHES_PER_BLOCK: usize = 1 << 20;

/// Read a little-endian `u16` with bounds checking.
#[inline]
fn read_u16_le(b: &[u8], off: usize) -> Result<u16> {
    let s = b
        .get(off..off.checked_add(2).ok_or_else(err_trunc)?)
        .ok_or_else(err_trunc)?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

/// Read a little-endian `u32` with bounds checking.
#[inline]
fn read_u32_le(b: &[u8], off: usize) -> Result<u32> {
    let s = b
        .get(off..off.checked_add(4).ok_or_else(err_trunc)?)
        .ok_or_else(err_trunc)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
fn read_u64_le(b: &[u8], off: usize) -> Result<u64> {
    let s = b
        .get(off..off.checked_add(8).ok_or_else(err_trunc)?)
        .ok_or_else(err_trunc)?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn err_trunc() -> ZiprError {
    ZiprError::Codec {
        codec: "LZFSE".into(),
        message: "truncated LZFSE block or payload".into(),
    }
}

fn err_msg(msg: impl Into<String>) -> ZiprError {
    ZiprError::Codec {
        codec: "LZFSE".into(),
        message: msg.into(),
    }
}

/// Decompress an Apple LZFSE stream (supporting `bvx$`, `bvx-`, `bvxn`, `bvx1`, `bvx2`).
pub fn decompress_lzfse(input: &[u8], max_output: usize) -> Result<Vec<u8>> {
    let limit = max_output.min(MAX_DECOMPRESS_LIMIT);
    let mut out = Vec::with_capacity(input.len().saturating_mul(2).min(limit).min(64 * 1024));
    let mut pos = 0usize;

    while pos + 4 <= input.len() {
        let magic = &input[pos..pos + 4];
        if magic == MAGIC_EOS {
            return Ok(out);
        } else if magic == MAGIC_RAW {
            let n_raw = read_u32_le(input, pos + 4)? as usize;
            let data_start = pos.checked_add(8).ok_or_else(err_trunc)?;
            let data_end = data_start.checked_add(n_raw).ok_or_else(err_trunc)?;
            let raw = input.get(data_start..data_end).ok_or_else(err_trunc)?;
            if out.len().saturating_add(n_raw) > limit {
                return Err(err_msg("LZFSE raw block exceeds max_output limit"));
            }
            out.extend_from_slice(raw);
            pos = data_end;
        } else if magic == MAGIC_LZVN {
            let n_raw = read_u32_le(input, pos + 4)? as usize;
            let n_payload = read_u32_le(input, pos + 8)? as usize;
            let data_start = pos.checked_add(12).ok_or_else(err_trunc)?;
            let data_end = data_start.checked_add(n_payload).ok_or_else(err_trunc)?;
            let payload = input.get(data_start..data_end).ok_or_else(err_trunc)?;
            if out.len().saturating_add(n_raw) > limit {
                return Err(err_msg("LZVN block exceeds max_output limit"));
            }
            let decoded_len = decode_lzvn(payload, &mut out, n_raw, limit)?;
            if decoded_len != n_raw {
                return Err(err_msg(format!(
                    "LZVN block length mismatch (expected {n_raw}, got {decoded_len})"
                )));
            }
            pos = data_end;
        } else if magic == MAGIC_V1 {
            let next_pos = decode_fse_v1_block(input, pos, &mut out, limit)?;
            pos = next_pos;
        } else if magic == MAGIC_V2 {
            let next_pos = decode_fse_v2_block(input, pos, &mut out, limit)?;
            pos = next_pos;
        } else {
            return Err(err_msg(format!(
                "unknown LZFSE block magic {:02X}{:02X}{:02X}{:02X}",
                magic[0], magic[1], magic[2], magic[3]
            )));
        }
    }

    if out.is_empty() && !input.is_empty() {
        return Err(err_msg("missing LZFSE bvx$ end-of-stream marker"));
    }
    Ok(out)
}

/// Clean-room Apple LZVN opcode decoder (`bvxn` payload).
pub fn decode_lzvn(
    input: &[u8],
    out: &mut Vec<u8>,
    expected_bytes: usize,
    max_output: usize,
) -> Result<usize> {
    let start_len = out.len();
    let target_len = start_len
        .checked_add(expected_bytes)
        .filter(|&v| v <= max_output)
        .ok_or_else(|| err_msg("LZVN output exceeds max_output limit"))?;

    let mut pos = 0usize;
    let mut prev_d = 0usize;

    let copy_literals =
        |src: &[u8], p: &mut usize, dst: &mut Vec<u8>, l: usize| -> Result<()> {
            let end = p.checked_add(l).ok_or_else(err_trunc)?;
            let slice = src.get(*p..end).ok_or_else(err_trunc)?;
            if dst.len().saturating_add(l) > target_len {
                return Err(err_msg("LZVN literal run exceeds expected block size"));
            }
            dst.extend_from_slice(slice);
            *p = end;
            Ok(())
        };

    let copy_match = |dst: &mut Vec<u8>, d: usize, m: usize| -> Result<()> {
        if d == 0 || d > dst.len() {
            return Err(err_msg(format!(
                "LZVN match distance {d} out of bounds (out_len={})",
                dst.len()
            )));
        }
        if dst.len().saturating_add(m) > target_len {
            return Err(err_msg("LZVN match exceeds expected block size"));
        }
        let mut src_idx = dst.len() - d;
        for _ in 0..m {
            let b = dst[src_idx];
            dst.push(b);
            src_idx += 1;
        }
        Ok(())
    };

    while pos < input.len() {
        let op = input[pos];
        pos += 1;

        match op {
            // End-of-stream
            0x06 => break,
            // NOP
            0x0E | 0x16 => continue,
            // Large literal: L = next_u8 + 16
            0xE0 => {
                let extra = *input.get(pos).ok_or_else(err_trunc)? as usize;
                pos += 1;
                copy_literals(input, &mut pos, out, extra + 16)?;
            }
            // Small literal: L = 1..=15
            0xE1..=0xEF => {
                copy_literals(input, &mut pos, out, (op & 0x0F) as usize)?;
            }
            // Large match with previous distance: M = next_u8 + 16
            0xF0 => {
                let extra = *input.get(pos).ok_or_else(err_trunc)? as usize;
                pos += 1;
                copy_match(out, prev_d, extra + 16)?;
            }
            // Small match with previous distance: M = 1..=15
            0xF1..=0xFF => {
                copy_match(out, prev_d, (op & 0x0F) as usize)?;
            }
            // Undefined opcodes
            0x1E | 0x26 | 0x2E | 0x36 | 0x3E | 0x70..=0x75 | 0x78..=0x7D | 0xD0..=0xD5
            | 0xD8..=0xDD => {
                return Err(err_msg(format!("invalid LZVN opcode 0x{op:02X}")));
            }
            // Medium distance: 101l lmmm
            0xA0..=0xBF => {
                let b1 = *input.get(pos).ok_or_else(err_trunc)? as usize;
                let b2 = *input.get(pos + 1).ok_or_else(err_trunc)? as usize;
                pos += 2;
                let l = ((op >> 3) & 0x03) as usize;
                let m = (((op & 0x07) as usize) << 2 | (b1 & 0x03)) + 3;
                let d = (b1 >> 2) | (b2 << 6);
                prev_d = d;
                copy_literals(input, &mut pos, out, l)?;
                copy_match(out, d, m)?;
            }
            // Previous distance: llmm m110
            op if (op & 0x07) == 6 => {
                let l = (op >> 6) as usize;
                let m = (((op >> 3) & 0x07) + 3) as usize;
                copy_literals(input, &mut pos, out, l)?;
                copy_match(out, prev_d, m)?;
            }
            // Large distance: llmm m111 + 16-bit LE distance
            op if (op & 0x07) == 7 => {
                let lo = *input.get(pos).ok_or_else(err_trunc)? as usize;
                let hi = *input.get(pos + 1).ok_or_else(err_trunc)? as usize;
                pos += 2;
                let l = (op >> 6) as usize;
                let m = (((op >> 3) & 0x07) + 3) as usize;
                let d = lo | (hi << 8);
                prev_d = d;
                copy_literals(input, &mut pos, out, l)?;
                copy_match(out, d, m)?;
            }
            // Small distance: llmm mddd + 8-bit low distance
            _ => {
                let b1 = *input.get(pos).ok_or_else(err_trunc)? as usize;
                pos += 1;
                let l = (op >> 6) as usize;
                let m = (((op >> 3) & 0x07) + 3) as usize;
                let d = (((op & 0x07) as usize) << 8) | b1;
                prev_d = d;
                copy_literals(input, &mut pos, out, l)?;
                copy_match(out, d, m)?;
            }
        }
    }

    Ok(out.len() - start_len)
}

/// Backward FSE bit reader matching Apple LZFSE's `fse_in_stream`.
struct FseInStream<'a> {
    data: &'a [u8],
    pos: usize,
    accum: u64,
    accum_nbits: i32,
}

impl<'a> FseInStream<'a> {
    fn new(data: &'a [u8], initial_bits: i32) -> Result<Self> {
        if !(-7..=0).contains(&initial_bits) {
            return Err(err_msg(format!(
                "invalid FSE initial_bits {initial_bits} (expected -7..=0)"
            )));
        }
        let mut s = Self {
            data,
            pos: data.len(),
            accum: 0,
            accum_nbits: 0,
        };
        if initial_bits != 0 {
            if s.pos < 8 {
                return Err(err_trunc());
            }
            s.pos -= 8;
            s.accum = read_u64_le(s.data, s.pos)?;
            s.accum_nbits = initial_bits + 64;
        } else {
            if s.pos < 7 {
                return Err(err_trunc());
            }
            s.pos -= 7;
            let tail = s.data.get(s.pos..s.pos + 7).ok_or_else(err_trunc)?;
            let mut val = 0u64;
            for (i, &b) in tail.iter().enumerate() {
                val |= (b as u64) << (i * 8);
            }
            s.accum = val;
            s.accum_nbits = 56;
        }
        if (s.accum >> (s.accum_nbits as u32)) != 0 {
            return Err(err_msg("invalid FSE initial padding bits"));
        }
        Ok(s)
    }

    #[inline]
    fn flush(&mut self) {
        let mut nbytes = (63 - self.accum_nbits) >> 3;
        if nbytes <= 0 {
            return;
        }
        if nbytes as usize > self.pos {
            nbytes = self.pos as i32;
        }
        if nbytes > 0 {
            let n = nbytes as usize;
            self.pos -= n;
            let mut chunk = 0u64;
            for (i, &b) in self.data[self.pos..self.pos + n].iter().enumerate() {
                chunk |= (b as u64) << (i * 8);
            }
            self.accum = (self.accum << (n * 8)) | chunk;
            self.accum_nbits += nbytes * 8;
        }
    }

    #[inline]
    fn pull(&mut self, nbits: u32) -> Result<u32> {
        if nbits == 0 {
            return Ok(0);
        }
        if self.accum_nbits < nbits as i32 {
            self.flush();
        }
        if self.accum_nbits < nbits as i32 {
            return Err(err_trunc());
        }
        self.accum_nbits -= nbits as i32;
        let rem = self.accum_nbits as u32;
        let result = ((self.accum >> rem) & ((1u64 << nbits) - 1)) as u32;
        self.accum &= (1u64 << rem) - 1;
        Ok(result)
    }
}

#[derive(Clone, Copy)]
struct FseDecoderEntry {
    k: u8,
    symbol: u8,
    delta: i16,
}

#[derive(Clone, Copy)]
struct FseValueDecoderEntry {
    total_bits: u8,
    value_bits: u8,
    delta: i16,
    vbase: i32,
}

fn init_fse_decoder_table(nstates: usize, freq: &[u16]) -> Result<Vec<FseDecoderEntry>> {
    let sum: usize = freq.iter().map(|&f| f as usize).sum();
    if sum > nstates || sum == 0 {
        return Err(err_msg(format!(
            "invalid FSE frequency table sum {sum} (nstates={nstates})"
        )));
    }
    let n_clz = nstates.leading_zeros();
    let mut table = Vec::with_capacity(nstates);
    for (sym, &f_raw) in freq.iter().enumerate() {
        let f = f_raw as usize;
        if f == 0 {
            continue;
        }
        let k = (f.leading_zeros() as i32) - (n_clz as i32);
        if k < 0 {
            return Err(err_msg("invalid FSE symbol frequency"));
        }
        let ku = k as u32;
        let j0 = ((2 * nstates) >> ku) - f;
        for j in 0..f {
            let entry = if j < j0 {
                FseDecoderEntry {
                    k: (k as u8),
                    symbol: sym as u8,
                    delta: (((f + j) << ku) as i32 - nstates as i32) as i16,
                }
            } else {
                let km = (k - 1).max(0) as u32;
                FseDecoderEntry {
                    k: km as u8,
                    symbol: sym as u8,
                    delta: ((j - j0) << km) as i16,
                }
            };
            table.push(entry);
        }
    }
    if table.len() < nstates {
        table.resize(
            nstates,
            FseDecoderEntry {
                k: 0,
                symbol: 0,
                delta: 0,
            },
        );
    }
    Ok(table)
}

fn init_fse_value_decoder_table(
    nstates: usize,
    freq: &[u16],
    vbits: &[u8],
    vbase: &[i32],
) -> Result<Vec<FseValueDecoderEntry>> {
    let sum: usize = freq.iter().map(|&f| f as usize).sum();
    if sum > nstates || sum == 0 {
        return Err(err_msg(format!(
            "invalid FSE value frequency table sum {sum} (nstates={nstates})"
        )));
    }
    let n_clz = nstates.leading_zeros();
    let mut table = Vec::with_capacity(nstates);
    for (sym, &f_raw) in freq.iter().enumerate() {
        let f = f_raw as usize;
        if f == 0 {
            continue;
        }
        let k = (f.leading_zeros() as i32) - (n_clz as i32);
        if k < 0 {
            return Err(err_msg("invalid FSE value frequency"));
        }
        let ku = k as u32;
        let j0 = ((2 * nstates) >> ku) - f;
        let vb = vbits[sym];
        let base = vbase[sym];
        for j in 0..f {
            let entry = if j < j0 {
                FseValueDecoderEntry {
                    total_bits: (k as u8).saturating_add(vb),
                    value_bits: vb,
                    delta: (((f + j) << ku) as i32 - nstates as i32) as i16,
                    vbase: base,
                }
            } else {
                let km = (k - 1).max(0) as u32;
                FseValueDecoderEntry {
                    total_bits: (km as u8).saturating_add(vb),
                    value_bits: vb,
                    delta: ((j - j0) << km) as i16,
                    vbase: base,
                }
            };
            table.push(entry);
        }
    }
    if table.len() < nstates {
        table.resize(
            nstates,
            FseValueDecoderEntry {
                total_bits: 0,
                value_bits: 0,
                delta: 0,
                vbase: 0,
            },
        );
    }
    Ok(table)
}

struct FseHeader {
    n_raw_bytes: usize,
    n_literals: usize,
    n_matches: usize,
    n_literal_payload_bytes: usize,
    n_lmd_payload_bytes: usize,
    literal_bits: i32,
    literal_state: [u16; 4],
    lmd_bits: i32,
    l_state: u16,
    m_state: u16,
    d_state: u16,
    l_freq: [u16; ENCODE_L_SYMBOLS],
    m_freq: [u16; ENCODE_M_SYMBOLS],
    d_freq: [u16; ENCODE_D_SYMBOLS],
    literal_freq: [u16; ENCODE_LITERAL_SYMBOLS],
}

fn decode_fse_v1_block(
    input: &[u8],
    pos: usize,
    out: &mut Vec<u8>,
    limit: usize,
) -> Result<usize> {
    let hdr_end = pos.checked_add(V1_HEADER_SIZE).ok_or_else(err_trunc)?;
    let h = input.get(pos..hdr_end).ok_or_else(err_trunc)?;

    let mut hdr = FseHeader {
        n_raw_bytes: read_u32_le(h, 4)? as usize,
        n_literals: read_u32_le(h, 12)? as usize,
        n_matches: read_u32_le(h, 16)? as usize,
        n_literal_payload_bytes: read_u32_le(h, 20)? as usize,
        n_lmd_payload_bytes: read_u32_le(h, 24)? as usize,
        literal_bits: read_u32_le(h, 28)? as i32,
        literal_state: [
            read_u16_le(h, 32)?,
            read_u16_le(h, 34)?,
            read_u16_le(h, 36)?,
            read_u16_le(h, 38)?,
        ],
        lmd_bits: read_u32_le(h, 40)? as i32,
        l_state: read_u16_le(h, 44)?,
        m_state: read_u16_le(h, 46)?,
        d_state: read_u16_le(h, 48)?,
        l_freq: [0u16; ENCODE_L_SYMBOLS],
        m_freq: [0u16; ENCODE_M_SYMBOLS],
        d_freq: [0u16; ENCODE_D_SYMBOLS],
        literal_freq: [0u16; ENCODE_LITERAL_SYMBOLS],
    };

    let mut cursor = 50usize;
    for slot in &mut hdr.l_freq {
        *slot = read_u16_le(h, cursor)?;
        cursor += 2;
    }
    for slot in &mut hdr.m_freq {
        *slot = read_u16_le(h, cursor)?;
        cursor += 2;
    }
    for slot in &mut hdr.d_freq {
        *slot = read_u16_le(h, cursor)?;
        cursor += 2;
    }
    for slot in &mut hdr.literal_freq {
        *slot = read_u16_le(h, cursor)?;
        cursor += 2;
    }

    decode_fse_payload(input, hdr_end, &hdr, out, limit)
}

fn decode_v2_freq_value(bits: u32) -> (u16, u32) {
    let b = (bits & 0x1F) as usize;
    let nbits = FREQ_NBITS_TABLE[b] as u32;
    let val = FREQ_VALUE_TABLE[b];
    if val >= 0 {
        (val as u16, nbits)
    } else if nbits == 8 {
        ((8 + ((bits >> 4) & 0x0F)) as u16, 8)
    } else {
        ((24 + ((bits >> 4) & 0x03FF)) as u16, 14)
    }
}

fn decode_fse_v2_block(
    input: &[u8],
    pos: usize,
    out: &mut Vec<u8>,
    limit: usize,
) -> Result<usize> {
    let fixed_end = pos.checked_add(V2_HEADER_FIXED_SIZE).ok_or_else(err_trunc)?;
    let fh = input.get(pos..fixed_end).ok_or_else(err_trunc)?;

    let n_raw_bytes = read_u32_le(fh, 4)? as usize;
    let pf0 = read_u64_le(fh, 8)?;
    let pf1 = read_u64_le(fh, 16)?;
    let pf2 = read_u64_le(fh, 24)?;

    let header_size = (pf2 & 0xFFFF_FFFF) as usize;
    if header_size < V2_HEADER_FIXED_SIZE || header_size > 16 * 1024 {
        return Err(err_msg(format!("invalid bvx2 header_size {header_size}")));
    }
    let hdr_end = pos.checked_add(header_size).ok_or_else(err_trunc)?;
    let freq_bytes = input.get(fixed_end..hdr_end).ok_or_else(err_trunc)?;

    let mut hdr = FseHeader {
        n_raw_bytes,
        n_literals: (pf0 & 0xF_FFFF) as usize,
        n_literal_payload_bytes: ((pf0 >> 20) & 0xF_FFFF) as usize,
        n_matches: ((pf0 >> 40) & 0xF_FFFF) as usize,
        literal_bits: (((pf0 >> 60) & 0x7) as i32) - 7,
        literal_state: [
            (pf1 & 0x3FF) as u16,
            ((pf1 >> 10) & 0x3FF) as u16,
            ((pf1 >> 20) & 0x3FF) as u16,
            ((pf1 >> 30) & 0x3FF) as u16,
        ],
        n_lmd_payload_bytes: ((pf1 >> 40) & 0xF_FFFF) as usize,
        lmd_bits: (((pf1 >> 60) & 0x7) as i32) - 7,
        l_state: ((pf2 >> 32) & 0x3FF) as u16,
        m_state: ((pf2 >> 42) & 0x3FF) as u16,
        d_state: ((pf2 >> 52) & 0x3FF) as u16,
        l_freq: [0u16; ENCODE_L_SYMBOLS],
        m_freq: [0u16; ENCODE_M_SYMBOLS],
        d_freq: [0u16; ENCODE_D_SYMBOLS],
        literal_freq: [0u16; ENCODE_LITERAL_SYMBOLS],
    };

    // Decode variable-length bit-packed frequency tables (forward LSB-first).
    let mut accum: u32 = 0;
    let mut nbits: u32 = 0;
    let mut fpos = 0usize;
    let total_syms =
        ENCODE_L_SYMBOLS + ENCODE_M_SYMBOLS + ENCODE_D_SYMBOLS + ENCODE_LITERAL_SYMBOLS;
    for i in 0..total_syms {
        while nbits < 16 && fpos < freq_bytes.len() {
            accum |= (freq_bytes[fpos] as u32) << nbits;
            nbits += 8;
            fpos += 1;
        }
        let (val, used) = decode_v2_freq_value(accum);
        if used > nbits {
            return Err(err_msg("truncated bvx2 compressed frequency table"));
        }
        accum >>= used;
        nbits -= used;
        if i < ENCODE_L_SYMBOLS {
            hdr.l_freq[i] = val;
        } else if i < ENCODE_L_SYMBOLS + ENCODE_M_SYMBOLS {
            hdr.m_freq[i - ENCODE_L_SYMBOLS] = val;
        } else if i < ENCODE_L_SYMBOLS + ENCODE_M_SYMBOLS + ENCODE_D_SYMBOLS {
            hdr.d_freq[i - ENCODE_L_SYMBOLS - ENCODE_M_SYMBOLS] = val;
        } else {
            hdr.literal_freq[i - ENCODE_L_SYMBOLS - ENCODE_M_SYMBOLS - ENCODE_D_SYMBOLS] = val;
        }
    }

    decode_fse_payload(input, hdr_end, &hdr, out, limit)
}

fn decode_fse_payload(
    input: &[u8],
    payload_start: usize,
    hdr: &FseHeader,
    out: &mut Vec<u8>,
    limit: usize,
) -> Result<usize> {
    if hdr.n_matches > MAX_MATCHES_PER_BLOCK {
        return Err(err_msg("LZFSE block match count exceeds safety limit"));
    }
    if out.len().saturating_add(hdr.n_raw_bytes) > limit {
        return Err(err_msg("LZFSE block output exceeds max_output limit"));
    }

    let lit_end = payload_start
        .checked_add(hdr.n_literal_payload_bytes)
        .ok_or_else(err_trunc)?;
    let lmd_end = lit_end
        .checked_add(hdr.n_lmd_payload_bytes)
        .ok_or_else(err_trunc)?;
    let lit_payload = input.get(payload_start..lit_end).ok_or_else(err_trunc)?;
    let lmd_payload = input.get(lit_end..lmd_end).ok_or_else(err_trunc)?;

    let lit_table = init_fse_decoder_table(ENCODE_LITERAL_STATES, &hdr.literal_freq)?;
    let l_table = init_fse_value_decoder_table(
        ENCODE_L_STATES,
        &hdr.l_freq,
        &L_EXTRA_BITS,
        &L_BASE_VALUE,
    )?;
    let m_table = init_fse_value_decoder_table(
        ENCODE_M_STATES,
        &hdr.m_freq,
        &M_EXTRA_BITS,
        &M_BASE_VALUE,
    )?;
    let d_table = init_fse_value_decoder_table(
        ENCODE_D_STATES,
        &hdr.d_freq,
        &D_EXTRA_BITS,
        &D_BASE_VALUE,
    )?;

    // Decode 4 interleaved literal FSE streams.
    if hdr.n_literals > limit {
        return Err(err_msg("LZFSE literal count exceeds max_output limit"));
    }
    let lit_count_padded = (hdr.n_literals + 3) & !3;
    let mut literals = vec![0u8; lit_count_padded];
    let mut lit_in = FseInStream::new(lit_payload, hdr.literal_bits)?;
    let mut s0 = (hdr.literal_state[0] as usize) & (ENCODE_LITERAL_STATES - 1);
    let mut s1 = (hdr.literal_state[1] as usize) & (ENCODE_LITERAL_STATES - 1);
    let mut s2 = (hdr.literal_state[2] as usize) & (ENCODE_LITERAL_STATES - 1);
    let mut s3 = (hdr.literal_state[3] as usize) & (ENCODE_LITERAL_STATES - 1);

    let mut li = 0usize;
    while li < lit_count_padded {
        lit_in.flush();
        let e0 = lit_table[s0];
        s0 = (e0.delta as i32 + lit_in.pull(e0.k as u32)? as i32)
            .clamp(0, ENCODE_LITERAL_STATES as i32 - 1) as usize;
        literals[li] = e0.symbol;

        let e1 = lit_table[s1];
        s1 = (e1.delta as i32 + lit_in.pull(e1.k as u32)? as i32)
            .clamp(0, ENCODE_LITERAL_STATES as i32 - 1) as usize;
        literals[li + 1] = e1.symbol;

        let e2 = lit_table[s2];
        s2 = (e2.delta as i32 + lit_in.pull(e2.k as u32)? as i32)
            .clamp(0, ENCODE_LITERAL_STATES as i32 - 1) as usize;
        literals[li + 2] = e2.symbol;

        let e3 = lit_table[s3];
        s3 = (e3.delta as i32 + lit_in.pull(e3.k as u32)? as i32)
            .clamp(0, ENCODE_LITERAL_STATES as i32 - 1) as usize;
        literals[li + 3] = e3.symbol;
        li += 4;
    }

    // Decode L, M, D command stream.
    let mut lmd_in = FseInStream::new(lmd_payload, hdr.lmd_bits)?;
    let mut l_state = (hdr.l_state as usize) & (ENCODE_L_STATES - 1);
    let mut m_state = (hdr.m_state as usize) & (ENCODE_M_STATES - 1);
    let mut d_state = (hdr.d_state as usize) & (ENCODE_D_STATES - 1);
    let mut lit_cursor = 0usize;
    let mut prev_d = 0usize;
    let block_target = out.len().saturating_add(hdr.n_raw_bytes);

    let decode_val = |in_s: &mut FseInStream<'_>,
                      state: &mut usize,
                      table: &[FseValueDecoderEntry],
                      mask: usize|
     -> Result<usize> {
        let e = table[*state & mask];
        let b = in_s.pull(e.total_bits as u32)?;
        let vb = e.value_bits as u32;
        let state_bits = if vb == 0 { b } else { b >> vb };
        let val_bits = if vb == 0 { 0 } else { b & ((1u32 << vb) - 1) };
        *state = (e.delta as i32 + state_bits as i32).clamp(0, mask as i32) as usize;
        Ok((e.vbase + val_bits as i32).max(0) as usize)
    };

    for _ in 0..hdr.n_matches {
        lmd_in.flush();
        let l = decode_val(&mut lmd_in, &mut l_state, &l_table, ENCODE_L_STATES - 1)?;
        let m = decode_val(&mut lmd_in, &mut m_state, &m_table, ENCODE_M_STATES - 1)?;
        let d_raw = decode_val(&mut lmd_in, &mut d_state, &d_table, ENCODE_D_STATES - 1)?;
        let d = if d_raw == 0 { prev_d } else { d_raw };
        prev_d = d;

        let lit_next = lit_cursor
            .checked_add(l)
            .filter(|&e| e <= hdr.n_literals)
            .ok_or_else(|| err_msg("LZFSE literal cursor out of bounds"))?;
        if out.len().saturating_add(l).saturating_add(m) > block_target {
            return Err(err_msg("LZFSE decoded commands exceed block size"));
        }
        out.extend_from_slice(&literals[lit_cursor..lit_next]);
        lit_cursor = lit_next;

        if m > 0 {
            if d == 0 || d > out.len() {
                return Err(err_msg(format!(
                    "LZFSE match distance {d} out of bounds (out_len={})",
                    out.len()
                )));
            }
            let mut src = out.len() - d;
            for _ in 0..m {
                let b = out[src];
                out.push(b);
                src += 1;
            }
        }
    }

    // Encoder pads n_literals up to a multiple of 4 with trailing 0x00 bytes;
    // stop after n_matches commands without emitting unreferenced tail padding.
    Ok(lmd_end)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lzfse_raw_block_and_eos_roundtrip() {
        let payload = b"Hello Apple LZFSE raw block!";
        let mut stream = Vec::new();
        stream.extend_from_slice(MAGIC_RAW);
        stream.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        stream.extend_from_slice(payload);
        stream.extend_from_slice(MAGIC_EOS);
        assert_eq!(decompress_lzfse(&stream, 1024).unwrap(), payload);
        assert!(decompress_lzfse(&stream, 4).is_err());
    }

    #[test]
    fn lzfse_lzvn_block_literals_and_matches_roundtrip() {
        // Construct LZVN payload:
        // - sml_l (5): "HELLO"
        // - sml_d (L=1, M=3, D=5): literal ' ' + match "HEL" -> wait: D=6 after ' '
        //   Use op: L=1 (01), M=3 (000 => 3), D hi=0 (000) -> 0x40, b1=6 => "HELLO HEL"
        // - pre_d (L=0, M=3): 0x06 is eos, so use 0x46 (L=1, M=3) -> literal 'L' + match "ELL" -> wait:
        //   Use sml_m (0xF2 => M=2, prev_d=6) -> "LO" => "HELLO HELLO"
        // - lrg_l (0xE0, 0 => 16 bytes) -> 16 literal '!' bytes
        // - eos (0x06)
        let mut lzvn = Vec::new();
        lzvn.push(0xE5); // sml_l 5
        lzvn.extend_from_slice(b"HELLO");
        lzvn.push(0x40); // sml_d: L=1, M=3, D_hi=0
        lzvn.push(6); // D_lo=6
        lzvn.push(b' ');
        lzvn.push(0xF2); // sml_m: M=2, D=prev_d(6)
        lzvn.push(0xE0); // lrg_l: 0 + 16 = 16
        lzvn.push(0);
        lzvn.extend_from_slice(&[b'!'; 16]);
        lzvn.push(0x06); // eos

        let mut expected = b"HELLO HELLO".to_vec();
        expected.extend_from_slice(&[b'!'; 16]);

        let mut stream = Vec::new();
        stream.extend_from_slice(MAGIC_LZVN);
        stream.extend_from_slice(&(expected.len() as u32).to_le_bytes());
        stream.extend_from_slice(&(lzvn.len() as u32).to_le_bytes());
        stream.extend_from_slice(&lzvn);
        stream.extend_from_slice(MAGIC_EOS);

        let decoded = decompress_lzfse(&stream, expected.len()).unwrap();
        assert_eq!(decoded, expected);
    }

    #[test]
    fn lzfse_rejects_bad_magic_and_malformed_blocks_without_panic() {
        assert!(decompress_lzfse(b"BAD!1234", 1024).is_err());
        assert!(decompress_lzfse(b"bvx1short", 1024).is_err());
        assert!(decompress_lzfse(b"bvx2short", 1024).is_err());
        assert!(decompress_lzfse(b"bvxn\x10\x00\x00\x00\x01\x00\x00\x00\x70", 1024).is_err());
        // Invalid LZVN back-reference beyond output start must error cleanly.
        let bad_lzvn = [0x62, 0x76, 0x78, 0x6E, 4, 0, 0, 0, 2, 0, 0, 0, 0xF4, 0x06];
        assert!(decompress_lzfse(&bad_lzvn, 1024).is_err());
    }

    #[test]
    fn lzfse_bvx1_zero_and_truncated_headers_error_without_panic() {
        assert_eq!(V1_HEADER_SIZE, 770);

        let mut buf_1024 = vec![0u8; 1024];
        buf_1024[..4].copy_from_slice(MAGIC_V1);
        assert!(decompress_lzfse(&buf_1024, 4096).is_err());

        let mut buf_769 = vec![0u8; 769];
        buf_769[..4].copy_from_slice(MAGIC_V1);
        assert!(decompress_lzfse(&buf_769, 4096).is_err());

        let mut buf_770 = vec![0u8; V1_HEADER_SIZE];
        buf_770[..4].copy_from_slice(MAGIC_V1);
        assert!(decompress_lzfse(&buf_770, 4096).is_err());

        // Header of exactly 770 bytes with valid frequency tables but no payloads.
        let mut buf_770_valid_freq = vec![0u8; V1_HEADER_SIZE];
        buf_770_valid_freq[..4].copy_from_slice(MAGIC_V1);
        buf_770_valid_freq[50..52].copy_from_slice(&(ENCODE_L_STATES as u16).to_le_bytes());
        buf_770_valid_freq[90..92].copy_from_slice(&(ENCODE_M_STATES as u16).to_le_bytes());
        buf_770_valid_freq[130..132].copy_from_slice(&(ENCODE_D_STATES as u16).to_le_bytes());
        buf_770_valid_freq[258..260].copy_from_slice(&(ENCODE_LITERAL_STATES as u16).to_le_bytes());
        assert!(decompress_lzfse(&buf_770_valid_freq, 4096).is_err());
    }

    #[test]
    fn lzfse_fse_in_stream_init_boundaries() {
        let data7 = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77];
        assert!(FseInStream::new(&data7[..6], 0).is_err());

        let mut s7 = FseInStream::new(&data7, 0).unwrap();
        assert_eq!(s7.pos, 0);
        assert_eq!(s7.accum_nbits, 56);
        assert_eq!(s7.accum, 0x0077_6655_4433_2211);
        assert_eq!(s7.pull(8).unwrap(), 0x77);
        assert_eq!(s7.accum, 0x0000_6655_4433_2211);

        let data8 = [0xAAu8, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77];
        let mut s8 = FseInStream::new(&data8, 0).unwrap();
        assert_eq!(s8.pos, 1);
        assert_eq!(s8.accum_nbits, 56);
        assert_eq!(s8.accum, 0x0077_6655_4433_2211);
        assert_eq!(s8.pull(8).unwrap(), 0x77);
        s8.flush();
        assert_eq!(s8.pos, 0);
        assert_eq!(s8.accum_nbits, 56);
        assert_eq!(s8.accum, 0x0066_5544_3322_11AA);

        // Nonzero initial_bits require 8 bytes and zeroed upper padding bits.
        let mut ok_neg1 = data8;
        ok_neg1[7] = 0x7F;
        assert!(FseInStream::new(&ok_neg1[..7], -1).is_err());
        let s_neg1 = FseInStream::new(&ok_neg1, -1).unwrap();
        assert_eq!(s_neg1.pos, 0);
        assert_eq!(s_neg1.accum_nbits, 63);
        let mut bad_neg1 = data8;
        bad_neg1[7] = 0x80;
        assert!(FseInStream::new(&bad_neg1, -1).is_err());

        let mut ok_neg7 = data8;
        ok_neg7[7] = 0x01;
        let s_neg7 = FseInStream::new(&ok_neg7, -7).unwrap();
        assert_eq!(s_neg7.pos, 0);
        assert_eq!(s_neg7.accum_nbits, 57);
        let mut bad_neg7 = data8;
        bad_neg7[7] = 0x02;
        assert!(FseInStream::new(&bad_neg7, -7).is_err());

        assert!(FseInStream::new(&data8, -8).is_err());
        assert!(FseInStream::new(&data8, 1).is_err());
        assert!(FseInStream::new(&data8, i32::MIN).is_err());
    }

    #[test]
    fn lzfse_bvx1_valid_stream_with_unaligned_literals_roundtrip() {
        // Plaintext: b"ABCDEABCDE!\xff" (12 bytes)
        // Commands: (L=5, M=5, D=5), (L=2, M=0, D=0)
        // n_literals = 7 (not divisible by 4; stream encodes 8 with trailing 0x00 pad).
        // Uses literal symbol 0xFF so literal_freq[255] at header bytes 768..770 is exercised.
        let lit_payload = [0u8, 0, 0, 0, 0, 0, 0, 0, 105, 111, 41];
        let lmd_payload = [0u8, 0, 0, 0, 0, 0, 0, 0, 15];
        let expected = b"ABCDEABCDE!\xff";

        let mut hdr = [0u8; V1_HEADER_SIZE];
        hdr[0..4].copy_from_slice(MAGIC_V1);
        hdr[4..8].copy_from_slice(&(expected.len() as u32).to_le_bytes());
        hdr[8..12].copy_from_slice(&((lit_payload.len() + lmd_payload.len()) as u32).to_le_bytes());
        hdr[12..16].copy_from_slice(&7u32.to_le_bytes());
        hdr[16..20].copy_from_slice(&2u32.to_le_bytes());
        hdr[20..24].copy_from_slice(&(lit_payload.len() as u32).to_le_bytes());
        hdr[24..28].copy_from_slice(&(lmd_payload.len() as u32).to_le_bytes());
        hdr[28..32].copy_from_slice(&(-2i32).to_le_bytes());
        hdr[32..34].copy_from_slice(&352u16.to_le_bytes());
        hdr[34..36].copy_from_slice(&399u16.to_le_bytes());
        hdr[36..38].copy_from_slice(&626u16.to_le_bytes());
        hdr[38..40].copy_from_slice(&771u16.to_le_bytes());
        hdr[40..44].copy_from_slice(&(-4i32).to_le_bytes());
        hdr[44..46].copy_from_slice(&53u16.to_le_bytes());
        hdr[46..48].copy_from_slice(&58u16.to_le_bytes());
        hdr[48..50].copy_from_slice(&233u16.to_le_bytes());

        // l_freq[2]=20, l_freq[5]=44 (sum=64)
        hdr[50 + 2 * 2..50 + 2 * 2 + 2].copy_from_slice(&20u16.to_le_bytes());
        hdr[50 + 5 * 2..50 + 5 * 2 + 2].copy_from_slice(&44u16.to_le_bytes());
        // m_freq[0]=24, m_freq[5]=40 (sum=64)
        hdr[90..92].copy_from_slice(&24u16.to_le_bytes());
        hdr[90 + 5 * 2..90 + 5 * 2 + 2].copy_from_slice(&40u16.to_le_bytes());
        // d_freq[0]=100, d_freq[4]=156 (sum=256)
        hdr[130..132].copy_from_slice(&100u16.to_le_bytes());
        hdr[130 + 4 * 2..130 + 4 * 2 + 2].copy_from_slice(&156u16.to_le_bytes());
        // literal_freq summing to 1024, including index 255 at bytes 768..770
        for (sym, freq) in [
            (0usize, 128u16),
            (b'!' as usize, 120),
            (0xFF, 120),
            (b'A' as usize, 136),
            (b'B' as usize, 130),
            (b'C' as usize, 130),
            (b'D' as usize, 130),
            (b'E' as usize, 130),
        ] {
            let off = 258 + sym * 2;
            hdr[off..off + 2].copy_from_slice(&freq.to_le_bytes());
        }

        let mut stream =
            Vec::with_capacity(V1_HEADER_SIZE + lit_payload.len() + lmd_payload.len() + 4);
        stream.extend_from_slice(&hdr);
        stream.extend_from_slice(&lit_payload);
        stream.extend_from_slice(&lmd_payload);
        stream.extend_from_slice(MAGIC_EOS);

        assert_eq!(decompress_lzfse(&stream, expected.len()).unwrap(), expected);
    }

    #[test]
    fn lzfse_bvx2_valid_stream_with_padding_literals_roundtrip() {
        // Plaintext: b"ABCDEABCDE" (10 bytes), literal_bits=-7, lmd_bits=-4, header_size=140.
        // Commands: (L=5, M=5, D=5), (L=0, M=0, D=0).
        // Stream encodes b"ABCDE\0\0\0" with hdr.n_literals=8 so lit_cursor=5 < n_literals=8
        // when out.len() == block_target (reproduces encoder 0x00 trailing padding literals).
        let mut stream = vec![
            0x62, 0x76, 0x78, 0x32, 0x0A, 0x00, 0x00, 0x00, 0x08, 0x00, 0xB0, 0x00,
            0x00, 0x02, 0x00, 0x00, 0x94, 0x2D, 0xC7, 0x65, 0xBB, 0x09, 0x00, 0x30,
            0x8C, 0x00, 0x00, 0x00, 0x34, 0xE4, 0x70, 0x0E, 0xC7, 0x00, 0x4F, 0x01,
            0x00, 0x00, 0x00, 0x3C, 0x00, 0x00, 0x0F, 0x01, 0x00, 0x00, 0x00, 0x3C,
            0x13, 0xC0, 0x13, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x3C, 0x45, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0xCF, 0xC7, 0xE3, 0xF1, 0x78, 0x3C, 0x1E, 0x8F, 0x07, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0xDF, 0x2E, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x0D, 0x62, 0x76, 0x78, 0x24,
        ];
        let expected = b"ABCDEABCDE";
        assert_eq!(decompress_lzfse(&stream, expected.len()).unwrap(), expected);

        // Also verify n_literals=5 (not divisible by 4) decodes identically.
        stream[8] = 5;
        assert_eq!(decompress_lzfse(&stream, expected.len()).unwrap(), expected);
    }
}
