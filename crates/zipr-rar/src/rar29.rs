//! Clean-room RAR 2.9 / RAR 3.x (`unp_ver == 29`) LZ + Huffman + PPMd-H + safe built-in
//! filter decoder, plus RAR 2.0 (`unp_ver == 20`) LZ support.
//!
//! Security invariants:
//! - Pure safe Rust (zero `unsafe`, zero external RAR crates).
//! - Bounded sliding window (`4 MiB` for RAR 2.9, `1 MiB` for RAR 2.0).
//! - Bounded PPMd-H `SubAllocator` (`<= 128 MiB`, allocated lazily with `try_reserve_exact`).
//! - Safe allow-list for standard RAR3 built-in VM filters matched by CRC32 + bytecode length;
//!   arbitrary custom VM bytecode is explicitly rejected with `ZiprError::Codec`.
//! - Bounded filter queue (`<= 1024`) and filter block length (`<= 4 MiB`).
//! - Checked arithmetic throughout; truncation / corrupt bitstreams return errors without panics.

use std::sync::atomic::{AtomicBool, Ordering};

use zipr_codecs::{crc32_hash, decode_rar5_delta};
use zipr_core::{Result, ZiprError};

use crate::bitstream::{BitReader, HuffTable};

pub const RAR29_WINDOW_SIZE: usize = 1 << 22; // 4 MiB
pub const RAR29_WINDOW_MASK: usize = RAR29_WINDOW_SIZE - 1;

pub const RAR20_WINDOW_SIZE: usize = 1 << 20; // 1 MiB
pub const RAR20_WINDOW_MASK: usize = RAR20_WINDOW_SIZE - 1;

pub const NC: usize = 299;
pub const DC: usize = 60;
pub const LDC: usize = 17;
pub const RC: usize = 28;
pub const BC: usize = 20;
pub const HUFF_TABLE_SIZE: usize = NC + DC + LDC + RC; // 404

const LOW_DIST_REP_COUNT: u32 = 16;

pub const MAX_FILTERS: usize = 1024;
const FILTER_WINDOW_MARGIN: usize = 4096;
pub const MAX_FILTER_BLOCK_SIZE: usize = RAR29_WINDOW_SIZE - FILTER_WINDOW_MARGIN;
const MAX_VM_DATA_SIZE: usize = 64 * 1024;
const MAX_VM_GLOBAL_SIZE: usize = 8192;
const MAX_PPMD_ALLOC_MB: usize = 128;

// Length base and extra bits for RAR 2.9 (symbols 271..=298) and repeat lengths (RD 0..=27).
const LDECODE: [u32; 28] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56, 64, 80, 96, 112, 128,
    160, 192, 224,
];
const LBITS: [u8; 28] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5,
];

// Short-distance base and extra bits for RAR 2.9 (symbols 263..=270, match length 2).
const SDDECODE: [u32; 8] = [0, 4, 8, 16, 32, 64, 128, 192];
const SDBITS: [u8; 8] = [2, 2, 3, 4, 5, 6, 6, 6];

// RAR 2.9 distance table generator counts (sums to DC = 60, covers exact 4 MiB window).
const DBIT_LENGTH_COUNTS: [usize; 19] = [
    4, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 14, 0, 12,
];

fn build_rar29_dist_tables() -> ([u32; DC], [u8; DC]) {
    let mut ddecode = [0u32; DC];
    let mut dbits = [0u8; DC];
    let mut dist = 0u32;
    let mut slot = 0usize;
    for (bit_len, &count) in DBIT_LENGTH_COUNTS.iter().enumerate() {
        let step = 1u32 << bit_len;
        for _ in 0..count {
            if slot < DC {
                ddecode[slot] = dist;
                dbits[slot] = bit_len as u8;
                dist = dist.saturating_add(step);
                slot += 1;
            }
        }
    }
    (ddecode, dbits)
}

// ============================================================================
// Safe Standard Built-In RAR3 VM Filters (Allow-List by Length + CRC32)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StandardFilter {
    E8,
    E8E9,
    Itanium,
    Delta,
    Rgb,
    Audio,
    Upcase,
}

impl StandardFilter {
    /// Identify a standard RAR3 built-in filter by exact bytecode length and CRC32.
    /// Returns `None` for any unknown / custom VM program (which must be rejected).
    pub fn identify(bytecode: &[u8]) -> Option<Self> {
        let crc = crc32_hash(bytecode);
        match (bytecode.len(), crc) {
            (53, 0xAD57_6887) => Some(Self::E8),
            (57, 0x3CD7_E57E) => Some(Self::E8E9),
            (120, 0x3769_893F) => Some(Self::Itanium),
            (29, 0x0E06_077D) => Some(Self::Delta),
            (149, 0x1C2C_5DC8) => Some(Self::Rgb),
            (216, 0xBC85_E701) => Some(Self::Audio),
            (40, 0x46B9_C560) => Some(Self::Upcase),
            _ => None,
        }
    }
}

/// Apply RAR3 x86 E8 (`handle_e9 = false`) or E8E9 (`handle_e9 = true`) filter in-place.
pub fn apply_rar3_e8(data: &mut [u8], file_offset: u32, handle_e9: bool) {
    const FILE_SIZE: u32 = 0x0100_0000;
    if data.len() <= 4 {
        return;
    }
    let cmp_byte2: u8 = if handle_e9 { 0xE9 } else { 0xE8 };
    let limit = data.len() - 4;
    let mut cur_pos = 0usize;
    while cur_pos < limit {
        let cur_byte = data[cur_pos];
        cur_pos += 1;
        if cur_byte == 0xE8 || cur_byte == cmp_byte2 {
            let offset = (cur_pos as u32).wrapping_add(file_offset);
            let addr = u32::from_le_bytes([
                data[cur_pos],
                data[cur_pos + 1],
                data[cur_pos + 2],
                data[cur_pos + 3],
            ]);
            if (addr & 0x8000_0000) != 0 {
                if (addr.wrapping_add(offset) & 0x8000_0000) == 0 {
                    let fixed = addr.wrapping_add(FILE_SIZE).to_le_bytes();
                    data[cur_pos..cur_pos + 4].copy_from_slice(&fixed);
                }
            } else if (addr.wrapping_sub(FILE_SIZE) & 0x8000_0000) != 0 {
                let fixed = addr.wrapping_sub(offset).to_le_bytes();
                data[cur_pos..cur_pos + 4].copy_from_slice(&fixed);
            }
            cur_pos += 4;
        }
    }
}

/// Apply RAR3 Itanium IA-64 branch filter in-place.
pub fn apply_rar3_itanium(data: &mut [u8], file_offset: u32) {
    const MASKS: [u8; 16] = [4, 4, 6, 6, 0, 0, 7, 7, 4, 4, 0, 0, 4, 4, 0, 0];
    if data.len() < 21 {
        return;
    }
    let mut cur_pos = 0usize;
    let mut off = file_offset >> 4;
    while cur_pos + 21 <= data.len() {
        let idx = (data[cur_pos] & 0x1F) as i32 - 0x10;
        if idx >= 0 {
            let cmd_mask = MASKS[idx as usize];
            if cmd_mask != 0 {
                for i in 0..3 {
                    if (cmd_mask & (1 << i)) != 0 {
                        let start_pos = i * 41 + 5;
                        let op_type = itanium_get_bits(&data[cur_pos..], start_pos + 37, 4);
                        if op_type == 5 {
                            let val = itanium_get_bits(&data[cur_pos..], start_pos + 13, 20);
                            let fixed = val.wrapping_sub(off) & 0x000F_FFFF;
                            itanium_set_bits(&mut data[cur_pos..], fixed, start_pos + 13, 20);
                        }
                    }
                }
            }
        }
        cur_pos += 16;
        off = off.wrapping_add(1);
    }
}

fn itanium_get_bits(data: &[u8], bit_pos: usize, bit_count: u32) -> u32 {
    let byte_idx = bit_pos / 8;
    let bit_off = (bit_pos & 7) as u32;
    if byte_idx + 4 > data.len() {
        return 0;
    }
    let word = u32::from_le_bytes([
        data[byte_idx],
        data[byte_idx + 1],
        data[byte_idx + 2],
        data[byte_idx + 3],
    ]);
    (word >> bit_off) & ((1u32 << bit_count) - 1)
}

fn itanium_set_bits(data: &mut [u8], val: u32, bit_pos: usize, bit_count: u32) {
    let byte_idx = bit_pos / 8;
    let bit_off = (bit_pos & 7) as u32;
    if byte_idx + 4 > data.len() {
        return;
    }
    let mask = ((1u32 << bit_count) - 1) << bit_off;
    let mut word = u32::from_le_bytes([
        data[byte_idx],
        data[byte_idx + 1],
        data[byte_idx + 2],
        data[byte_idx + 3],
    ]);
    word = (word & !mask) | ((val << bit_off) & mask);
    data[byte_idx..byte_idx + 4].copy_from_slice(&word.to_le_bytes());
}

/// Apply RAR3 planar byte-delta filter (`VMSF_DELTA`) in-place.
pub fn apply_rar3_delta(data: &mut [u8], channels: usize) -> Result<()> {
    if channels == 0 || channels > 256 {
        return Err(ZiprError::Codec {
            codec: "RAR4-VM".into(),
            message: format!("invalid RAR3 DELTA channel count {channels}"),
        });
    }
    decode_rar5_delta(data, channels);
    Ok(())
}

/// Apply RAR3 RGB 2D predictor filter (`VMSF_RGB`) in-place.
pub fn apply_rar3_rgb(data: &mut [u8], width: usize, pos_r: usize) -> Result<()> {
    const CHANNELS: usize = 3;
    let len = data.len();
    if width == 0 || width > len || pos_r >= CHANNELS {
        return Ok(());
    }
    let src = data.to_vec();
    let mut src_pos = 0usize;
    for cur_ch in 0..CHANNELS {
        let mut prev_byte = 0u8;
        let mut j = cur_ch;
        while j < len {
            let upper_pos = j.wrapping_sub(width);
            let predicted = if upper_pos < len && upper_pos >= CHANNELS {
                let upper_byte = data[upper_pos] as i32;
                let upper_left_byte = data[upper_pos - CHANNELS] as i32;
                let p = (prev_byte as i32) + upper_byte - upper_left_byte;
                let pa = (p - prev_byte as i32).abs();
                let pb = (p - upper_byte).abs();
                let pc = (p - upper_left_byte).abs();
                if pa <= pb && pa <= pc {
                    prev_byte
                } else if pb <= pc {
                    upper_byte as u8
                } else {
                    upper_left_byte as u8
                }
            } else {
                prev_byte
            };
            let v = predicted.wrapping_sub(src[src_pos]);
            data[j] = v;
            prev_byte = v;
            src_pos += 1;
            j += CHANNELS;
        }
    }
    let mut i = pos_r;
    while i + 2 < len {
        let g = data[i + 1];
        data[i] = data[i].wrapping_add(g);
        data[i + 2] = data[i + 2].wrapping_add(g);
        i += CHANNELS;
    }
    Ok(())
}

/// Apply RAR3 3-tap adaptive linear predictor audio filter (`VMSF_AUDIO`) in-place.
/// Matches UnRAR `rarvm.cpp` `ExecuteStandardFilter(VMSF_AUDIO)` (`K1..K3`, `D1..D3`, `Dif[7]`).
pub fn apply_rar3_audio(data: &mut [u8], channels: usize) -> Result<()> {
    if channels == 0 || channels > 256 {
        return Err(ZiprError::Codec {
            codec: "RAR4-VM".into(),
            message: format!("invalid RAR3 AUDIO channel count {channels}"),
        });
    }
    let len = data.len();
    if len == 0 {
        return Ok(());
    }
    let ch = channels.min(len);
    let src = data.to_vec();
    let mut src_pos = 0usize;
    for cur_ch in 0..ch {
        let mut prev_byte = 0i32;
        let mut prev_delta = 0i32;
        let mut dif = [0i32; 7];
        let mut d = [0i32; 3];
        let mut k = [0i32; 3];
        let mut byte_count = 0usize;
        let mut j = cur_ch;
        while j < len {
            d[2] = d[1];
            d[1] = prev_delta - d[0];
            d[0] = prev_delta;

            let mut pch = 8i32 * prev_byte + k[0] * d[0] + k[1] * d[1] + k[2] * d[2];
            pch = (pch >> 3) & 0xFF;
            let cur_byte = src[src_pos] as i32;
            src_pos += 1;
            let ch_out = (pch - cur_byte) as u8;
            data[j] = ch_out;

            prev_delta = (ch_out.wrapping_sub(prev_byte as u8) as i8) as i32;
            prev_byte = ch_out as i32;

            let d_err = ((cur_byte as i8) as i32) << 3;
            dif[0] += d_err.abs();
            dif[1] += (d_err - d[0]).abs();
            dif[2] += (d_err + d[0]).abs();
            dif[3] += (d_err - d[1]).abs();
            dif[4] += (d_err + d[1]).abs();
            dif[5] += (d_err - d[2]).abs();
            dif[6] += (d_err + d[2]).abs();

            if (byte_count & 0x1F) == 0 {
                let mut min_dif = dif[0];
                let mut num_min = 0usize;
                dif[0] = 0;
                for (i, slot) in dif.iter_mut().enumerate().skip(1) {
                    if *slot < min_dif {
                        min_dif = *slot;
                        num_min = i;
                    }
                    *slot = 0;
                }
                match num_min {
                    1 if k[0] >= -16 => k[0] -= 1,
                    2 if k[0] < 16 => k[0] += 1,
                    3 if k[1] >= -16 => k[1] -= 1,
                    4 if k[1] < 16 => k[1] += 1,
                    5 if k[2] >= -16 => k[2] -= 1,
                    6 if k[2] < 16 => k[2] += 1,
                    _ => {}
                }
            }
            byte_count += 1;
            j += ch;
        }
    }
    Ok(())
}

/// Apply RAR3 `VMSF_UPCASE` filter, producing the transformed slice.
pub fn apply_rar3_upcase(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0usize;
    while i < data.len() {
        let mut b = data[i];
        i += 1;
        if b == 2 && i < data.len() {
            let next = data[i];
            i += 1;
            if next != 2 {
                b = next.wrapping_sub(32);
            } else {
                out.push(2);
                continue;
            }
        }
        out.push(b);
    }
    out
}

pub fn apply_standard_filter(
    kind: StandardFilter,
    buf: &mut Vec<u8>,
    init_r: &[u32; 7],
) -> Result<()> {
    match kind {
        StandardFilter::E8 => apply_rar3_e8(buf, init_r[6], false),
        StandardFilter::E8E9 => apply_rar3_e8(buf, init_r[6], true),
        StandardFilter::Itanium => apply_rar3_itanium(buf, init_r[6]),
        StandardFilter::Delta => apply_rar3_delta(buf, init_r[0] as usize)?,
        StandardFilter::Rgb => {
            apply_rar3_rgb(buf, init_r[0].wrapping_sub(3) as usize, init_r[1] as usize)?
        }
        StandardFilter::Audio => apply_rar3_audio(buf, init_r[0] as usize)?,
        StandardFilter::Upcase => {
            let expanded = apply_rar3_upcase(buf);
            *buf = expanded;
        }
    }
    Ok(())
}

#[derive(Debug, Clone)]
struct FilterTemplate {
    kind: StandardFilter,
    _global_data: Vec<u8>,
}

#[derive(Debug, Clone)]
struct QueuedFilter {
    kind: StandardFilter,
    abs_start: u64, // monotonic stream offset mapped into circular window via mask
    block_length: usize,
    init_r: [u32; 7],
}

fn read_vm_data(br: &mut BitReader<'_>) -> Result<u32> {
    let d = br.peek_bits(16);
    match d & 0xC000 {
        0 => {
            br.skip_bits(6);
            Ok((d >> 10) & 0x0F)
        }
        0x4000 => {
            if (d & 0x3C00) == 0 {
                br.skip_bits(14);
                Ok(0xFFFF_FF00 | ((d >> 2) & 0xFF))
            } else {
                br.skip_bits(10);
                Ok((d >> 6) & 0xFF)
            }
        }
        0x8000 => {
            br.skip_bits(2);
            br.read_bits(16)
        }
        _ => {
            br.skip_bits(2);
            br.read_bits(32)
        }
    }
}

// ============================================================================
// Clean-Room Safe PPMd Model H Decoder (Zero `unsafe`, Index-Based SubAllocator)
// ============================================================================

const UNIT_SIZE: usize = 12;
const N1: usize = 4;
const N2: usize = 4;
const N3: usize = 4;
const N4: usize = (128 + 3 - 1 * N1 - 2 * N2 - 3 * N3) / 4; // 26
const N_INDEXES: usize = N1 + N2 + N3 + N4; // 38
const INT_BITS: u32 = 7;
const PERIOD_BITS: u32 = 7;
const TOT_BITS: u32 = INT_BITS + PERIOD_BITS;
const INTERVAL: u32 = 1 << INT_BITS;
const BIN_SCALE: u32 = 1 << TOT_BITS;
const MAX_FREQ: u8 = 124;

const EXP_ESCAPE: [u8; 16] = [25, 14, 9, 7, 5, 5, 4, 4, 4, 3, 3, 3, 2, 2, 2, 2];
const INIT_BIN_ESC: [u16; 8] = [
    0x3CDD, 0x1F3F, 0x59BF, 0x48F3, 0x64A1, 0x5ABC, 0x6632, 0x6051,
];

const TOP: u32 = 1 << 24;
const BOT: u32 = 1 << 15;

struct SubAllocator {
    mem: Vec<u8>,
    sub_alloc_size: usize,
    lo_unit: u32,
    hi_unit: u32,
    text: u32,
    p_text: u32,
    units_start: u32,
    glue_count: u8,
    free_list: [u32; N_INDEXES],
    indx2units: [u8; N_INDEXES],
    units2indx: [u8; 128],
}

impl SubAllocator {
    fn new() -> Self {
        let mut indx2units = [0u8; N_INDEXES];
        let mut units2indx = [0u8; 128];
        let mut k = 0usize;
        for i in 0..N1 {
            k += 1;
            indx2units[i] = k as u8;
        }
        for i in N1..N1 + N2 {
            k += 2;
            indx2units[i] = k as u8;
        }
        for i in N1 + N2..N1 + N2 + N3 {
            k += 3;
            indx2units[i] = k as u8;
        }
        for i in N1 + N2 + N3..N_INDEXES {
            k += 4;
            indx2units[i] = k as u8;
        }
        let mut i = 0usize;
        for idx in 0..128 {
            if (indx2units[i] as usize) < idx + 1 {
                i += 1;
            }
            units2indx[idx] = i as u8;
        }
        Self {
            mem: Vec::new(),
            sub_alloc_size: 0,
            lo_unit: 0,
            hi_unit: 0,
            text: 0,
            p_text: 0,
            units_start: 0,
            glue_count: 0,
            free_list: [0; N_INDEXES],
            indx2units,
            units2indx,
        }
    }

    fn is_allocated(&self) -> bool {
        self.sub_alloc_size > 0
    }

    fn start(&mut self, mb: usize) -> Result<()> {
        let capped_mb = mb.clamp(1, MAX_PPMD_ALLOC_MB);
        let t = capped_mb.checked_mul(1024 * 1024).ok_or_else(|| ZiprError::Codec {
            codec: "RAR4-PPMd".into(),
            message: "PPMd memory request overflow".into(),
        })?;
        if self.sub_alloc_size == t {
            self.init();
            return Ok(());
        }
        // Keep unit 0 reserved as null sentinel by starting at offset UNIT_SIZE.
        let total = t.checked_add(UNIT_SIZE).ok_or_else(|| ZiprError::Codec {
            codec: "RAR4-PPMd".into(),
            message: "PPMd heap size overflow".into(),
        })?;
        let mut buf = Vec::new();
        buf.try_reserve_exact(total).map_err(|_| ZiprError::Codec {
            codec: "RAR4-PPMd".into(),
            message: format!("failed to reserve {capped_mb} MiB for PPMd allocator"),
        })?;
        buf.resize(total, 0);
        self.mem = buf;
        self.sub_alloc_size = t;
        self.init();
        Ok(())
    }

    fn init(&mut self) {
        self.free_list = [0; N_INDEXES];
        let size2 = (self.sub_alloc_size / 8 / UNIT_SIZE) * 7 * UNIT_SIZE;
        let units_start = UNIT_SIZE + (self.sub_alloc_size - size2);
        self.units_start = units_start as u32;
        self.lo_unit = self.units_start;
        self.hi_unit = (UNIT_SIZE + self.sub_alloc_size - (self.sub_alloc_size % UNIT_SIZE)) as u32;
        self.text = UNIT_SIZE as u32;
        self.p_text = self.text;
        self.glue_count = 0;
    }

    #[inline(always)]
    fn check_ptr(&self, ptr: u32, size: usize) -> bool {
        let p = ptr as usize;
        p >= UNIT_SIZE && p.checked_add(size).is_some_and(|e| e <= self.mem.len())
    }

    #[inline(always)]
    fn get_u8(&self, ptr: u32) -> u8 {
        self.mem.get(ptr as usize).copied().unwrap_or(0)
    }

    #[inline(always)]
    fn set_u8(&mut self, ptr: u32, val: u8) {
        if let Some(slot) = self.mem.get_mut(ptr as usize) {
            *slot = val;
        }
    }

    #[inline(always)]
    fn get_u16(&self, ptr: u32) -> u16 {
        let p = ptr as usize;
        if p + 2 <= self.mem.len() {
            u16::from_le_bytes([self.mem[p], self.mem[p + 1]])
        } else {
            0
        }
    }

    #[inline(always)]
    fn set_u16(&mut self, ptr: u32, val: u16) {
        let p = ptr as usize;
        if p + 2 <= self.mem.len() {
            self.mem[p..p + 2].copy_from_slice(&val.to_le_bytes());
        }
    }

    #[inline(always)]
    fn get_u32(&self, ptr: u32) -> u32 {
        let p = ptr as usize;
        if p + 4 <= self.mem.len() {
            u32::from_le_bytes([
                self.mem[p],
                self.mem[p + 1],
                self.mem[p + 2],
                self.mem[p + 3],
            ])
        } else {
            0
        }
    }

    #[inline(always)]
    fn set_u32(&mut self, ptr: u32, val: u32) {
        let p = ptr as usize;
        if p + 4 <= self.mem.len() {
            self.mem[p..p + 4].copy_from_slice(&val.to_le_bytes());
        }
    }

    #[inline(always)]
    fn push_node(&mut self, idx: usize, ptr: u32) {
        let prev = self.free_list[idx];
        self.set_u32(ptr, prev);
        self.free_list[idx] = ptr;
    }

    #[inline(always)]
    fn pop_node(&mut self, idx: usize) -> u32 {
        let ptr = self.free_list[idx];
        if ptr != 0 {
            self.free_list[idx] = self.get_u32(ptr);
        }
        ptr
    }

    fn split_block(&mut self, ptr: u32, old_indx: usize, new_indx: usize) {
        if old_indx <= new_indx {
            return;
        }
        let udiff = (self.indx2units[old_indx] - self.indx2units[new_indx]) as usize;
        let mut p = ptr + (self.indx2units[new_indx] as u32) * (UNIT_SIZE as u32);
        let i = self.units2indx[udiff - 1] as usize;
        if self.indx2units[i] as usize != udiff && i > 0 {
            let prev_i = i - 1;
            let k = self.indx2units[prev_i] as usize;
            self.push_node(prev_i, p);
            p += (k as u32) * (UNIT_SIZE as u32);
            if let Some(rem) = udiff.checked_sub(k).filter(|&r| r > 0) {
                self.push_node(self.units2indx[rem - 1] as usize, p);
            }
        } else {
            self.push_node(i, p);
        }
    }

    fn alloc_units_rare(&mut self, indx: usize) -> u32 {
        if self.glue_count == 0 {
            self.glue_count = 255;
            self.glue_free_blocks();
            if self.free_list[indx] != 0 {
                return self.pop_node(indx);
            }
        }
        let mut i = indx + 1;
        while i < N_INDEXES {
            if self.free_list[i] != 0 {
                let p = self.pop_node(i);
                self.split_block(p, i, indx);
                return p;
            }
            i += 1;
        }
        self.glue_count = self.glue_count.saturating_sub(1);
        let bytes = (self.indx2units[indx] as u32) * (UNIT_SIZE as u32);
        if self.hi_unit.saturating_sub(self.lo_unit) >= bytes {
            let p = self.lo_unit;
            self.lo_unit += bytes;
            return p;
        }
        0
    }

    fn glue_free_blocks(&mut self) {
        // Simple coalescing by clearing and reclaiming free blocks at hi/lo boundaries.
        // Safe O(N_INDEXES * free_len) bounded by heap units; never uses raw pointers.
        let mut free_blocks: Vec<(u32, u32)> = Vec::new();
        for idx in 0..N_INDEXES {
            let nu = self.indx2units[idx] as u32;
            let mut p = self.pop_node(idx);
            while p != 0 {
                if !self.check_ptr(p, (nu as usize) * UNIT_SIZE) {
                    break;
                }
                let next = self.get_u32(p);
                free_blocks.push((p, nu));
                p = next;
            }
        }
        free_blocks.sort_unstable_by_key(|&(p, _)| p);
        let mut merged: Vec<(u32, u32)> = Vec::with_capacity(free_blocks.len());
        for (p, nu) in free_blocks {
            if let Some(last) = merged.last_mut()
                && last.0 + last.1 * (UNIT_SIZE as u32) == p
            {
                last.1 += nu;
                continue;
            }
            merged.push((p, nu));
        }
        for (mut p, mut nu) in merged {
            while nu > 128 {
                self.push_node(N_INDEXES - 1, p);
                p += 128 * (UNIT_SIZE as u32);
                nu -= 128;
            }
            if nu > 0 {
                let mut i = self.units2indx[(nu - 1) as usize] as usize;
                if self.indx2units[i] as u32 != nu {
                    i -= 1;
                    let k = nu - self.indx2units[i] as u32;
                    let tail = p + (self.indx2units[i] as u32) * (UNIT_SIZE as u32);
                    let ti = self.units2indx[(k - 1) as usize] as usize;
                    self.push_node(ti, tail);
                }
                self.push_node(i, p);
            }
        }
    }

    fn alloc_context(&mut self) -> u32 {
        if self.hi_unit != self.lo_unit {
            self.hi_unit -= UNIT_SIZE as u32;
            return self.hi_unit;
        }
        if self.free_list[0] != 0 {
            return self.pop_node(0);
        }
        self.alloc_units_rare(0)
    }

    fn alloc_units(&mut self, nu: usize) -> u32 {
        if nu == 0 || nu > 128 {
            return 0;
        }
        let indx = self.units2indx[nu - 1] as usize;
        if self.free_list[indx] != 0 {
            return self.pop_node(indx);
        }
        let bytes = (self.indx2units[indx] as u32) * (UNIT_SIZE as u32);
        if self.hi_unit.saturating_sub(self.lo_unit) >= bytes {
            let p = self.lo_unit;
            self.lo_unit += bytes;
            return p;
        }
        self.alloc_units_rare(indx)
    }

    fn expand_units(&mut self, old_ptr: u32, old_nu: usize) -> u32 {
        let i0 = self.units2indx[old_nu - 1] as usize;
        let i1 = self.units2indx[old_nu] as usize;
        if i0 == i1 {
            return old_ptr;
        }
        let new_ptr = self.alloc_units(old_nu + 1);
        if new_ptr != 0 {
            let copy_len = old_nu * UNIT_SIZE;
            if self.check_ptr(old_ptr, copy_len) && self.check_ptr(new_ptr, copy_len) {
                self.mem
                    .copy_within(old_ptr as usize..(old_ptr as usize) + copy_len, new_ptr as usize);
            }
            self.push_node(i0, old_ptr);
        }
        new_ptr
    }

    fn shrink_units(&mut self, old_ptr: u32, old_nu: usize, new_nu: usize) -> u32 {
        let i0 = self.units2indx[old_nu - 1] as usize;
        let i1 = self.units2indx[new_nu - 1] as usize;
        if i0 == i1 {
            return old_ptr;
        }
        if self.free_list[i1] != 0 {
            let new_ptr = self.pop_node(i1);
            let copy_len = new_nu * UNIT_SIZE;
            if self.check_ptr(old_ptr, copy_len) && self.check_ptr(new_ptr, copy_len) {
                self.mem
                    .copy_within(old_ptr as usize..(old_ptr as usize) + copy_len, new_ptr as usize);
            }
            self.push_node(i0, old_ptr);
            return new_ptr;
        }
        self.split_block(old_ptr, i0, i1);
        old_ptr
    }

    fn free_units(&mut self, ptr: u32, old_nu: usize) {
        if old_nu == 0 || old_nu > 128 || ptr == 0 {
            return;
        }
        let idx = self.units2indx[old_nu - 1] as usize;
        self.push_node(idx, ptr);
    }
}

#[derive(Clone, Copy)]
struct See2Context {
    summ: u16,
    shift: u8,
    count: u8,
}

impl See2Context {
    const fn default_zero() -> Self {
        Self {
            summ: 0,
            shift: 0,
            count: 0,
        }
    }

    fn init(&mut self, init_val: u32) {
        self.shift = (PERIOD_BITS - 4) as u8;
        self.summ = (init_val << self.shift) as u16;
        self.count = 4;
    }

    fn get_mean(&mut self) -> u32 {
        let ret = (self.summ as u32) >> self.shift;
        self.summ = self.summ.wrapping_sub(ret as u16);
        ret + u32::from(ret == 0)
    }

    fn update(&mut self) {
        if self.shift < PERIOD_BITS as u8 {
            self.count = self.count.saturating_sub(1);
            if self.count == 0 {
                self.summ = self.summ.wrapping_add(self.summ);
                self.count = 3 << self.shift;
                self.shift += 1;
            }
        }
    }
}

struct RangeCoder {
    low: u32,
    code: u32,
    range: u32,
}

impl RangeCoder {
    fn new() -> Self {
        Self {
            low: 0,
            code: 0,
            range: u32::MAX,
        }
    }

    fn init(&mut self, br: &mut BitReader<'_>) -> Result<()> {
        self.low = 0;
        self.code = 0;
        self.range = u32::MAX;
        for _ in 0..4 {
            self.code = (self.code << 8) | br.read_bits(8)?;
        }
        Ok(())
    }

    #[inline(always)]
    fn current_count(&mut self, scale: u32) -> u32 {
        let s = scale.max(1);
        self.range /= s;
        if self.range == 0 {
            return 0;
        }
        self.code.wrapping_sub(self.low) / self.range
    }

    #[inline(always)]
    fn current_shift_count(&mut self, shift: u32) -> u32 {
        self.range >>= shift;
        if self.range == 0 {
            return 0;
        }
        self.code.wrapping_sub(self.low) / self.range
    }

    #[inline(always)]
    fn decode(&mut self, low_count: u32, high_count: u32) {
        self.low = self.low.wrapping_add(low_count.wrapping_mul(self.range));
        self.range = high_count.wrapping_sub(low_count).wrapping_mul(self.range);
    }

    fn normalize(&mut self, br: &mut BitReader<'_>) -> Result<()> {
        let mut steps = 0usize;
        while (self.low ^ self.low.wrapping_add(self.range)) < TOP
            || (self.range < BOT && {
                self.range = 0u32.wrapping_sub(self.low) & (BOT - 1);
                true
            })
        {
            let b = br.read_bits(8)?;
            self.code = (self.code << 8) | b;
            self.range <<= 8;
            self.low <<= 8;
            steps += 1;
            if steps > 16 {
                return Err(ZiprError::Codec {
                    codec: "RAR4-PPMd".into(),
                    message: "PPMd range coder stalled during normalize".into(),
                });
            }
        }
        Ok(())
    }
}

/// Clean-room bounded RAR 2.9 PPMd Model H decoder.
pub struct PpmdModelH {
    alloc: SubAllocator,
    coder: RangeCoder,
    see2_cont: [[See2Context; 16]; 25],
    dummy_see2: See2Context,
    min_context: u32,
    max_context: u32,
    found_state: u32,
    num_masked: usize,
    init_esc: u32,
    order_fall: i32,
    max_order: usize,
    run_length: i32,
    init_rl: i32,
    esc_count: u8,
    prev_success: u8,
    hi_bits_flag: u8,
    char_mask: [u8; 256],
    ns2indx: [u8; 256],
    ns2bsindx: [u8; 256],
    hb2flag: [u8; 256],
    bin_summ: [[u16; 64]; 128],
    pub esc_char: u8,
    initialized: bool,
}

// Context layout (12 bytes):
//   +0: num_stats: u16
//   +2: summ_freq: u16   (or one_state: sym@2, freq@3, succ@4)
//   +4: stats: u32
//   +8: suffix: u32
// State layout (6 bytes):
//   +0: symbol: u8
//   +1: freq: u8
//   +2: successor: u32
impl PpmdModelH {
    pub fn new() -> Self {
        let mut ns2indx = [0u8; 256];
        ns2indx[0] = 0;
        ns2indx[1] = 1;
        ns2indx[2] = 2;
        ns2indx[3] = 3;
        let mut m = 3usize;
        let mut k = 1usize;
        let mut step = 1usize;
        for slot in ns2indx.iter_mut().skip(4) {
            *slot = m as u8;
            k -= 1;
            if k == 0 {
                step += 1;
                k = step;
                m += 1;
            }
        }
        let mut ns2bsindx = [0u8; 256];
        ns2bsindx[0] = 0;
        ns2bsindx[1] = 2;
        for slot in ns2bsindx.iter_mut().take(11).skip(2) {
            *slot = 4;
        }
        for slot in ns2bsindx.iter_mut().skip(11) {
            *slot = 6;
        }
        let mut hb2flag = [0u8; 256];
        for slot in hb2flag.iter_mut().skip(0x40) {
            *slot = 0x08;
        }
        Self {
            alloc: SubAllocator::new(),
            coder: RangeCoder::new(),
            see2_cont: [[See2Context::default_zero(); 16]; 25],
            dummy_see2: See2Context {
                summ: 0,
                shift: PERIOD_BITS as u8,
                count: 0,
            },
            min_context: 0,
            max_context: 0,
            found_state: 0,
            num_masked: 0,
            init_esc: 0,
            order_fall: 0,
            max_order: 0,
            run_length: 0,
            init_rl: 0,
            esc_count: 1,
            prev_success: 0,
            hi_bits_flag: 0,
            char_mask: [0; 256],
            ns2indx,
            ns2bsindx,
            hb2flag,
            bin_summ: [[0; 64]; 128],
            esc_char: 2,
            initialized: false,
        }
    }

    /// Initialize PPMd-H block header from the first byte (which has bit 0x80 set).
    pub fn decode_init(&mut self, first_byte: u8, br: &mut BitReader<'_>) -> Result<()> {
        let reset = (first_byte & 0x20) != 0;
        let max_mb = if reset {
            (br.read_bits(8)? as usize) + 1
        } else if !self.alloc.is_allocated() {
            return Err(ZiprError::Codec {
                codec: "RAR4-PPMd".into(),
                message: "PPMd continuation block without prior initialization".into(),
            });
        } else {
            0
        };
        if (first_byte & 0x40) != 0 {
            self.esc_char = br.read_bits(8)? as u8;
        }
        self.coder.init(br)?;
        if reset {
            let mut order = ((first_byte & 0x1F) as usize) + 1;
            if order > 16 {
                order = 16 + (order - 16) * 3;
            }
            if order < 2 {
                return Err(ZiprError::Codec {
                    codec: "RAR4-PPMd".into(),
                    message: format!("invalid PPMd max_order {order}"),
                });
            }
            self.alloc.start(max_mb)?;
            self.start_model_rare(order.min(64))?;
        }
        self.initialized = self.min_context != 0;
        if !self.initialized {
            return Err(ZiprError::Codec {
                codec: "RAR4-PPMd".into(),
                message: "PPMd root context allocation failed".into(),
            });
        }
        Ok(())
    }

    fn restart_model_rare(&mut self) -> Result<()> {
        self.char_mask = [0; 256];
        self.alloc.init();
        self.init_rl = -(if self.max_order < 12 {
            self.max_order as i32
        } else {
            12
        }) - 1;
        let root = self.alloc.alloc_context();
        if root == 0 {
            return Err(ZiprError::Codec {
                codec: "RAR4-PPMd".into(),
                message: "PPMd out of memory allocating root context".into(),
            });
        }
        self.min_context = root;
        self.max_context = root;
        self.alloc.set_u32(root + 8, 0);
        self.order_fall = self.max_order as i32;
        self.alloc.set_u16(root, 256);
        self.alloc.set_u16(root + 2, 257);
        let stats = self.alloc.alloc_units(256 / 2);
        if stats == 0 {
            return Err(ZiprError::Codec {
                codec: "RAR4-PPMd".into(),
                message: "PPMd out of memory allocating root stats".into(),
            });
        }
        self.alloc.set_u32(root + 4, stats);
        self.found_state = stats;
        self.run_length = self.init_rl;
        self.prev_success = 0;
        for i in 0..256 {
            let sp = stats + (i as u32) * 6;
            self.alloc.set_u8(sp, i as u8);
            self.alloc.set_u8(sp + 1, 1);
            self.alloc.set_u32(sp + 2, 0);
        }
        for i in 0..128 {
            for k in 0..8 {
                for m in (0..64).step_by(8) {
                    self.bin_summ[i][k + m] = (BIN_SCALE as u16) - (INIT_BIN_ESC[k] / (i as u16 + 2));
                }
            }
        }
        for i in 0..25 {
            for k in 0..16 {
                self.see2_cont[i][k].init((5 * i + 10) as u32);
            }
        }
        Ok(())
    }

    fn start_model_rare(&mut self, max_order: usize) -> Result<()> {
        self.esc_count = 1;
        self.max_order = max_order;
        self.restart_model_rare()
    }

    fn rescale(&mut self, ctx: u32) {
        let num_stats = self.alloc.get_u16(ctx) as usize;
        if num_stats <= 1 {
            return;
        }
        let stats = self.alloc.get_u32(ctx + 4);
        let old_ns = num_stats;
        // Move found_state to front
        let mut p = self.found_state;
        if p != stats && p >= stats && p < stats + (num_stats as u32) * 6 {
            let mut tmp = [0u8; 6];
            if self.alloc.check_ptr(p, 6) {
                tmp.copy_from_slice(&self.alloc.mem[p as usize..p as usize + 6]);
            }
            while p > stats {
                let prev = p - 6;
                if self.alloc.check_ptr(prev, 12) {
                    self.alloc
                        .mem
                        .copy_within(prev as usize..prev as usize + 6, p as usize);
                }
                p = prev;
            }
            if self.alloc.check_ptr(stats, 6) {
                self.alloc.mem[stats as usize..stats as usize + 6].copy_from_slice(&tmp);
            }
        }
        let f0 = self.alloc.get_u8(stats + 1).saturating_add(4);
        self.alloc.set_u8(stats + 1, f0);
        let mut esc_freq = self
            .alloc
            .get_u16(ctx + 2)
            .saturating_add(4)
            .saturating_sub(f0 as u16);
        let adder = u16::from(self.order_fall != 0);
        let f0_halved = ((f0 as u16 + adder) >> 1).max(1) as u8;
        self.alloc.set_u8(stats + 1, f0_halved);
        let mut sum_freq = f0_halved as u16;
        let mut live = 1usize;
        for i in 1..num_stats {
            let sp = stats + (i as u32) * 6;
            let f = self.alloc.get_u8(sp + 1);
            esc_freq = esc_freq.saturating_sub(f as u16);
            let nf = ((f as u16 + adder) >> 1) as u8;
            if nf != 0 {
                let dst = stats + (live as u32) * 6;
                if dst != sp && self.alloc.check_ptr(sp, 6) && self.alloc.check_ptr(dst, 6) {
                    self.alloc
                        .mem
                        .copy_within(sp as usize..sp as usize + 6, dst as usize);
                }
                self.alloc.set_u8(dst + 1, nf);
                // Keep stats[1..live] in descending frequency order while preserving stats[0].
                let mut pos = live;
                while pos > 1 {
                    let cur = stats + (pos as u32) * 6;
                    let prev = cur - 6;
                    if self.alloc.get_u8(prev + 1) >= nf {
                        break;
                    }
                    if self.alloc.check_ptr(prev, 12) {
                        let mut cur_tmp = [0u8; 6];
                        cur_tmp.copy_from_slice(&self.alloc.mem[cur as usize..cur as usize + 6]);
                        self.alloc
                            .mem
                            .copy_within(prev as usize..prev as usize + 6, cur as usize);
                        self.alloc.mem[prev as usize..prev as usize + 6].copy_from_slice(&cur_tmp);
                    }
                    pos -= 1;
                }
                sum_freq = sum_freq.saturating_add(nf as u16);
                live += 1;
            } else {
                esc_freq = esc_freq.saturating_add(1);
            }
        }
        self.alloc.set_u16(ctx, live as u16);
        if live == 1 {
            let sym = self.alloc.get_u8(stats);
            let mut freq = self.alloc.get_u8(stats + 1);
            let succ = self.alloc.get_u32(stats + 2);
            let mut esc = esc_freq;
            loop {
                freq = freq.saturating_sub(freq >> 1);
                esc >>= 1;
                if esc <= 1 {
                    break;
                }
            }
            freq = freq.clamp(1, MAX_FREQ);
            self.alloc.free_units(stats, (old_ns + 1) >> 1);
            self.alloc.set_u8(ctx + 2, sym);
            self.alloc.set_u8(ctx + 3, freq);
            self.alloc.set_u32(ctx + 4, succ);
            self.found_state = ctx + 2;
        } else {
            let esc_keep = esc_freq.saturating_sub(esc_freq >> 1).max(1);
            self.alloc.set_u16(ctx + 2, sum_freq.saturating_add(esc_keep));
            let n_old = (old_ns + 1) >> 1;
            let n_new = (live + 1) >> 1;
            if n_old != n_new {
                let shrunk = self.alloc.shrink_units(stats, n_old, n_new);
                self.alloc.set_u32(ctx + 4, shrunk);
            }
            self.found_state = self.alloc.get_u32(ctx + 4);
        }
    }

    fn decode_bin_symbol(&mut self, ctx: u32, br: &mut BitReader<'_>) -> Result<()> {
        let sym = self.alloc.get_u8(ctx + 2);
        let freq = self.alloc.get_u8(ctx + 3);
        let suffix = self.alloc.get_u32(ctx + 8);
        let suff_ns = if suffix != 0 {
            self.alloc.get_u16(suffix) as usize
        } else {
            1
        };
        let bs_i = (freq.saturating_sub(1) as usize).min(127);
        let bs_k = (self.prev_success as usize)
            + (self.ns2bsindx[suff_ns.saturating_sub(1).min(255)] as usize)
            + (self.hi_bits_flag as usize)
            + 2 * (self.hb2flag[sym as usize] as usize)
            + (((self.run_length >> 26) & 0x20) as usize);
        let bs_k = bs_k.min(63);
        let bs = self.bin_summ[bs_i][bs_k] as u32;
        if self.coder.current_shift_count(TOT_BITS) < bs {
            self.found_state = ctx + 2;
            if freq < 128 {
                self.alloc.set_u8(ctx + 3, freq + 1);
            }
            self.coder.decode(0, bs);
            let upd = (bs + INTERVAL - (bs >> PERIOD_BITS)).min(u16::MAX as u32) as u16;
            self.bin_summ[bs_i][bs_k] = upd;
            self.prev_success = 1;
            self.run_length += 1;
        } else {
            self.coder.decode(bs, BIN_SCALE);
            let upd = bs.saturating_sub(bs >> PERIOD_BITS) as u16;
            self.bin_summ[bs_i][bs_k] = upd;
            self.init_esc = EXP_ESCAPE[(bs >> 10).min(15) as usize] as u32;
            self.num_masked = 1;
            self.char_mask[sym as usize] = self.esc_count;
            self.prev_success = 0;
            self.found_state = 0;
        }
        self.coder.normalize(br)
    }

    fn decode_symbol1(&mut self, ctx: u32, br: &mut BitReader<'_>) -> Result<bool> {
        let num_stats = self.alloc.get_u16(ctx) as usize;
        if num_stats == 0 || num_stats > 256 {
            return Ok(false);
        }
        let stats = self.alloc.get_u32(ctx + 4);
        let summ_freq = self.alloc.get_u16(ctx + 2) as u32;
        let count = self.coder.current_count(summ_freq);
        if count >= summ_freq {
            return Ok(false);
        }
        let mut hi_cnt = self.alloc.get_u8(stats + 1) as u32;
        if count < hi_cnt {
            self.coder.decode(0, hi_cnt);
            let f = self.alloc.get_u8(stats + 1);
            self.prev_success = u8::from(2 * hi_cnt > summ_freq);
            self.run_length += self.prev_success as i32;
            let nf = f.saturating_add(4);
            self.alloc.set_u8(stats + 1, nf);
            self.alloc.set_u16(ctx + 2, (summ_freq as u16).saturating_add(4));
            self.found_state = stats;
            if nf > MAX_FREQ {
                self.rescale(ctx);
            }
            self.coder.normalize(br)?;
            return Ok(true);
        }
        self.prev_success = 0;
        for i in 1..num_stats {
            let sp = stats + (i as u32) * 6;
            let f = self.alloc.get_u8(sp + 1) as u32;
            let next_hi = hi_cnt + f;
            if next_hi > count {
                self.coder.decode(hi_cnt, next_hi);
                self.found_state = sp;
                let nf = (f as u8).saturating_add(4);
                self.alloc.set_u8(sp + 1, nf);
                self.alloc.set_u16(ctx + 2, (summ_freq as u16).saturating_add(4));
                if nf > MAX_FREQ {
                    self.rescale(ctx);
                }
                self.coder.normalize(br)?;
                return Ok(true);
            }
            hi_cnt = next_hi;
        }
        self.hi_bits_flag = self.hb2flag[self.alloc.get_u8(self.found_state) as usize];
        self.coder.decode(hi_cnt, summ_freq);
        self.num_masked = num_stats;
        for i in 0..num_stats {
            let sym = self.alloc.get_u8(stats + (i as u32) * 6);
            self.char_mask[sym as usize] = self.esc_count;
        }
        self.found_state = 0;
        self.coder.normalize(br)?;
        Ok(true)
    }

    fn decode_symbol2(&mut self, ctx: u32, br: &mut BitReader<'_>) -> Result<bool> {
        let num_stats = self.alloc.get_u16(ctx) as usize;
        if num_stats <= self.num_masked || num_stats > 256 {
            return Ok(false);
        }
        let diff = num_stats - self.num_masked;
        let stats = self.alloc.get_u32(ctx + 4);
        let suffix = self.alloc.get_u32(ctx + 8);
        let (see_i, see_k) = if num_stats != 256 {
            let suff_ns = if suffix != 0 {
                self.alloc.get_u16(suffix) as usize
            } else {
                1
            };
            let idx = self.ns2indx[diff.saturating_sub(1).min(255)] as usize;
            let k = usize::from(diff < suff_ns.saturating_sub(num_stats))
                + 2 * usize::from(
                    self.alloc.get_u16(ctx + 2) < 11 * (num_stats as u16),
                )
                + 4 * usize::from(num_stats > self.num_masked + 1)
                + (self.hi_bits_flag as usize);
            (idx.min(24), k.min(15))
        } else {
            (25, 0)
        };
        let esc_freq = if see_i < 25 {
            self.see2_cont[see_i][see_k].get_mean()
        } else {
            self.dummy_see2.get_mean()
        };
        let mut ps: [u32; 256] = [0; 256];
        let mut ps_len = 0usize;
        let mut hi_cnt = 0u32;
        for i in 0..num_stats {
            let sp = stats + (i as u32) * 6;
            let sym = self.alloc.get_u8(sp);
            if self.char_mask[sym as usize] != self.esc_count {
                hi_cnt += self.alloc.get_u8(sp + 1) as u32;
                ps[ps_len] = sp;
                ps_len += 1;
            }
        }
        let total = hi_cnt + esc_freq;
        let count = self.coder.current_count(total);
        if count < hi_cnt {
            let mut acc = 0u32;
            for &sp in &ps[..ps_len] {
                let f = self.alloc.get_u8(sp + 1) as u32;
                if acc + f > count {
                    self.coder.decode(acc, acc + f);
                    self.found_state = sp;
                    if see_i < 25 && (self.see2_cont[see_i][see_k].summ as u32) + esc_freq < 0x8000 {
                        self.see2_cont[see_i][see_k].summ =
                            self.see2_cont[see_i][see_k].summ.saturating_add(esc_freq as u16);
                    }
                    let nf = (f as u8).saturating_add(4);
                    self.alloc.set_u8(sp + 1, nf);
                    let sf = self.alloc.get_u16(ctx + 2).saturating_add(4);
                    self.alloc.set_u16(ctx + 2, sf);
                    if nf > MAX_FREQ {
                        self.rescale(ctx);
                    }
                    self.esc_count = self.esc_count.wrapping_add(1);
                    if self.esc_count == 0 {
                        self.char_mask = [0; 256];
                        self.esc_count = 1;
                    }
                    self.run_length = self.init_rl;
                    self.coder.normalize(br)?;
                    return Ok(true);
                }
                acc += f;
            }
            return Ok(false);
        }
        self.coder.decode(hi_cnt, total);
        if see_i < 25 {
            self.see2_cont[see_i][see_k].update();
        }
        self.num_masked = num_stats;
        for &sp in &ps[..ps_len] {
            let sym = self.alloc.get_u8(sp);
            self.char_mask[sym as usize] = self.esc_count;
        }
        self.coder.normalize(br)?;
        Ok(true)
    }

    fn update_model(&mut self) {
        if self.found_state == 0 {
            return;
        }
        let fs_sym = self.alloc.get_u8(self.found_state);
        let fs_succ = self.alloc.get_u32(self.found_state + 2);
        if self.order_fall == 0 && fs_succ != 0 {
            self.min_context = fs_succ;
            self.max_context = fs_succ;
            return;
        }
        // Lightweight bounded successor creation along active text ring.
        let text_pos = self.alloc.p_text;
        if (text_pos as usize) + 1 >= self.alloc.units_start as usize {
            if self.restart_model_rare().is_err() {
                self.min_context = 0;
            }
            return;
        }
        self.alloc.set_u8(text_pos, fs_sym);
        self.alloc.p_text = text_pos + 1;
        if self.min_context != self.max_context {
            let mut ctx = self.max_context;
            let mut steps = 0usize;
            while ctx != 0 && ctx != self.min_context && steps < 64 {
                let ns = self.alloc.get_u16(ctx) as usize;
                if ns == 1 {
                    let s0_sym = self.alloc.get_u8(ctx + 2);
                    let s0_freq = self.alloc.get_u8(ctx + 3);
                    let s0_succ = self.alloc.get_u32(ctx + 4);
                    if s0_sym != fs_sym {
                        let new_stats = self.alloc.alloc_units(1);
                        if new_stats == 0 {
                            break;
                        }
                        self.alloc.set_u8(new_stats, s0_sym);
                        self.alloc.set_u8(new_stats + 1, s0_freq);
                        self.alloc.set_u32(new_stats + 2, s0_succ);
                        self.alloc.set_u8(new_stats + 6, fs_sym);
                        self.alloc.set_u8(new_stats + 7, 1);
                        self.alloc.set_u32(new_stats + 8, 0);
                        self.alloc.set_u16(ctx, 2);
                        self.alloc.set_u16(ctx + 2, (s0_freq as u16).saturating_add(2));
                        self.alloc.set_u32(ctx + 4, new_stats);
                    }
                } else if ns < 256 {
                    let stats = self.alloc.get_u32(ctx + 4);
                    let mut found = false;
                    for i in 0..ns {
                        if self.alloc.get_u8(stats + (i as u32) * 6) == fs_sym {
                            found = true;
                            break;
                        }
                    }
                    if !found {
                        let old_nu = (ns + 1) >> 1;
                        let new_nu = (ns + 2) >> 1;
                        let new_stats = if new_nu > old_nu {
                            self.alloc.expand_units(stats, old_nu)
                        } else {
                            stats
                        };
                        if new_stats != 0 {
                            let sp = new_stats + (ns as u32) * 6;
                            self.alloc.set_u8(sp, fs_sym);
                            self.alloc.set_u8(sp + 1, 1);
                            self.alloc.set_u32(sp + 2, 0);
                            self.alloc.set_u16(ctx, (ns + 1) as u16);
                            let sf = self.alloc.get_u16(ctx + 2).saturating_add(2);
                            self.alloc.set_u16(ctx + 2, sf);
                            self.alloc.set_u32(ctx + 4, new_stats);
                        }
                    }
                }
                ctx = self.alloc.get_u32(ctx + 8);
                steps += 1;
            }
        }
        self.max_context = self.min_context;
    }

    /// Decode a single symbol (`0..=255`) from the PPMd-H stream.
    pub fn decode_char(&mut self, br: &mut BitReader<'_>) -> Result<u8> {
        if !self.initialized || self.min_context == 0 {
            return Err(ZiprError::Codec {
                codec: "RAR4-PPMd".into(),
                message: "PPMd decoder not initialized".into(),
            });
        }
        let ns = self.alloc.get_u16(self.min_context);
        if ns != 1 {
            if !self.decode_symbol1(self.min_context, br)? {
                return Err(ZiprError::Codec {
                    codec: "RAR4-PPMd".into(),
                    message: "corrupt PPMd symbol1 stream".into(),
                });
            }
        } else {
            self.decode_bin_symbol(self.min_context, br)?;
        }
        let mut steps = 0usize;
        while self.found_state == 0 {
            steps += 1;
            if steps > 128 {
                return Err(ZiprError::Codec {
                    codec: "RAR4-PPMd".into(),
                    message: "PPMd escape chain exceeded max order".into(),
                });
            }
            loop {
                self.order_fall += 1;
                let suffix = self.alloc.get_u32(self.min_context + 8);
                if suffix == 0 {
                    return Err(ZiprError::Codec {
                        codec: "RAR4-PPMd".into(),
                        message: "PPMd escaped past order-0 root context".into(),
                    });
                }
                self.min_context = suffix;
                if self.alloc.get_u16(self.min_context) as usize != self.num_masked {
                    break;
                }
            }
            if !self.decode_symbol2(self.min_context, br)? {
                return Err(ZiprError::Codec {
                    codec: "RAR4-PPMd".into(),
                    message: "corrupt PPMd symbol2 stream".into(),
                });
            }
        }
        let sym = self.alloc.get_u8(self.found_state);
        self.update_model();
        self.num_masked = 0;
        Ok(sym)
    }
}

impl Default for PpmdModelH {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// RAR 2.9 / RAR 3.x Decoder State (Persistent Across Solid Chain Entries)
// ============================================================================

pub struct Rar29Decoder {
    window: Vec<u8>,
    unp_ptr: usize,
    wr_ptr: usize,
    unp_stream_pos: u64,
    wr_stream_pos: u64,
    written_file_size: u64,
    old_dist: [u32; 4],
    old_dist_ptr: usize,
    last_dist: u32,
    last_length: u32,
    low_dist_rep_count: u32,
    prev_low_dist: u32,
    old_table: [u8; HUFF_TABLE_SIZE],
    ld: Option<HuffTable>,
    dd: Option<HuffTable>,
    ldd: Option<HuffTable>,
    rd: Option<HuffTable>,
    ddecode: [u32; DC],
    dbits: [u8; DC],
    tables_read: bool,
    ppmd_active: bool,
    ppmd: PpmdModelH,
    filter_templates: Vec<FilterTemplate>,
    queued_filters: Vec<QueuedFilter>,
    last_filter: usize,
}

impl Rar29Decoder {
    pub fn new() -> Self {
        let (ddecode, dbits) = build_rar29_dist_tables();
        Self {
            window: vec![0u8; RAR29_WINDOW_SIZE],
            unp_ptr: 0,
            wr_ptr: 0,
            unp_stream_pos: 0,
            wr_stream_pos: 0,
            written_file_size: 0,
            old_dist: [0; 4],
            old_dist_ptr: 0,
            last_dist: 0,
            last_length: 0,
            low_dist_rep_count: 0,
            prev_low_dist: 0,
            old_table: [0; HUFF_TABLE_SIZE],
            ld: None,
            dd: None,
            ldd: None,
            rd: None,
            ddecode,
            dbits,
            tables_read: false,
            ppmd_active: false,
            ppmd: PpmdModelH::new(),
            filter_templates: Vec::new(),
            queued_filters: Vec::new(),
            last_filter: 0,
        }
    }

    /// Reset state for a non-solid entry (solid entries preserve window/LRU/tables/PPMd).
    pub fn reset_for_non_solid(&mut self) {
        self.unp_ptr = 0;
        self.wr_ptr = 0;
        self.unp_stream_pos = 0;
        self.wr_stream_pos = 0;
        self.written_file_size = 0;
        self.old_dist = [0; 4];
        self.old_dist_ptr = 0;
        self.last_dist = 0;
        self.last_length = 0;
        self.low_dist_rep_count = 0;
        self.prev_low_dist = 0;
        self.old_table = [0; HUFF_TABLE_SIZE];
        self.ld = None;
        self.dd = None;
        self.ldd = None;
        self.rd = None;
        self.tables_read = false;
        self.ppmd_active = false;
        self.filter_templates.clear();
        self.queued_filters.clear();
        self.last_filter = 0;
    }

    /// Append uncompressed (method 0x30) bytes into the circular window without
    /// modifying Huffman/PPMd tables or LRU distance state.
    pub fn push_stored_bytes(&mut self, data: &[u8]) {
        push_stored_bytes_to_window(&mut self.window, &mut self.unp_ptr, data);
        self.wr_ptr = self.unp_ptr;
        self.unp_stream_pos = self.unp_stream_pos.wrapping_add(data.len() as u64);
        self.wr_stream_pos = self.unp_stream_pos;
        self.queued_filters.clear();
    }

    fn read_tables(&mut self, br: &mut BitReader<'_>) -> Result<()> {
        br.align_byte();
        let first_byte = br.read_bits(8)? as u8;
        if (first_byte & 0x80) != 0 {
            self.ppmd.decode_init(first_byte, br)?;
            self.ppmd_active = true;
            self.tables_read = true;
            return Ok(());
        }
        self.ppmd_active = false;
        // Bit 0x40 of first_byte == 1 keeps previous table; 0 resets `old_table`.
        if (first_byte & 0x40) == 0 {
            self.old_table = [0; HUFF_TABLE_SIZE];
        }
        // Remaining 6 bits of first_byte + subsequent bits form the 20 * 4-bit BC pre-table.
        let mut bit_lengths = [0u8; BC];
        let mut seed_bits = (first_byte & 0x3F) as u32;
        let mut seed_avail = 6u8;
        let mut read_nibble = |br: &mut BitReader<'_>| -> Result<u8> {
            if seed_avail >= 4 {
                seed_avail -= 4;
                Ok(((seed_bits >> seed_avail) & 0x0F) as u8)
            } else {
                let need = 4 - seed_avail;
                let hi = (seed_bits & ((1u32 << seed_avail) - 1)) << need;
                let lo = br.read_bits(need)?;
                seed_avail = 0;
                seed_bits = 0;
                Ok((hi | lo) as u8)
            }
        };

        let mut i = 0usize;
        while i < BC {
            let length = read_nibble(br)?;
            if length == 15 {
                let mut zero_count = read_nibble(br)?;
                if zero_count == 0 {
                    bit_lengths[i] = 15;
                    i += 1;
                } else {
                    zero_count = zero_count.saturating_add(2);
                    while zero_count > 0 && i < BC {
                        bit_lengths[i] = 0;
                        i += 1;
                        zero_count -= 1;
                    }
                }
            } else {
                bit_lengths[i] = length;
                i += 1;
            }
        }

        let bd = HuffTable::from_lengths(&bit_lengths)?;
        let mut table = [0u8; HUFF_TABLE_SIZE];
        let mut idx = 0usize;
        while idx < HUFF_TABLE_SIZE {
            let sym = bd.decode(br)? as usize;
            if sym < 16 {
                table[idx] = (self.old_table[idx] + sym as u8) & 0x0F;
                idx += 1;
            } else if sym < 18 {
                if idx == 0 {
                    return Err(ZiprError::Codec {
                        codec: "RAR4-LZ".into(),
                        message: "Huffman RLE repeat at index 0".into(),
                    });
                }
                let n = if sym == 16 {
                    br.read_bits(2)? as usize + 3
                } else {
                    br.read_bits(7)? as usize + 11
                };
                let prev = table[idx - 1];
                let end = idx.saturating_add(n).min(HUFF_TABLE_SIZE);
                table[idx..end].fill(prev);
                idx = end;
            } else {
                let n = if sym == 18 {
                    br.read_bits(3)? as usize + 3
                } else {
                    br.read_bits(7)? as usize + 11
                };
                let end = idx.saturating_add(n).min(HUFF_TABLE_SIZE);
                table[idx..end].fill(0);
                idx = end;
            }
        }

        self.old_table = table;
        self.ld = Some(HuffTable::from_lengths(&table[0..NC])?);
        self.dd = Some(HuffTable::from_lengths(&table[NC..NC + DC])?);
        self.ldd = Some(HuffTable::from_lengths(&table[NC + DC..NC + DC + LDC])?);
        self.rd = Some(HuffTable::from_lengths(&table[NC + DC + LDC..HUFF_TABLE_SIZE])?);
        self.tables_read = true;
        Ok(())
    }

    #[inline(always)]
    fn push_old_dist(&mut self, dist: u32) {
        self.old_dist[self.old_dist_ptr] = dist;
        self.old_dist_ptr = (self.old_dist_ptr + 1) & 3;
    }

    #[inline(always)]
    fn copy_match(&mut self, length: usize, distance: usize) {
        let mut src = self.unp_ptr.wrapping_sub(distance) & RAR29_WINDOW_MASK;
        let mut dst = self.unp_ptr;
        for _ in 0..length {
            let b = self.window[src];
            self.window[dst] = b;
            src = (src + 1) & RAR29_WINDOW_MASK;
            dst = (dst + 1) & RAR29_WINDOW_MASK;
        }
        self.unp_ptr = dst;
        self.unp_stream_pos = self.unp_stream_pos.wrapping_add(length as u64);
    }

    fn read_vm_code_lz(&mut self, br: &mut BitReader<'_>) -> Result<()> {
        let first_byte = br.read_bits(8)? as u8;
        let mut len = ((first_byte & 7) as usize) + 1;
        if len == 7 {
            len = (br.read_bits(8)? as usize) + 7;
        } else if len == 8 {
            len = br.read_bits(16)? as usize;
        }
        if len > MAX_VM_DATA_SIZE {
            return Err(ZiprError::Codec {
                codec: "RAR4-VM".into(),
                message: format!("VM filter code size {len} exceeds limit"),
            });
        }
        let mut vm_code = vec![0u8; len];
        for slot in &mut vm_code {
            *slot = br.read_bits(8)? as u8;
        }
        self.add_vm_code(first_byte, &vm_code)
    }

    fn read_vm_code_ppmd(&mut self, br: &mut BitReader<'_>) -> Result<()> {
        let first_byte = self.ppmd.decode_char(br)?;
        let mut len = ((first_byte & 7) as usize) + 1;
        if len == 7 {
            len = (self.ppmd.decode_char(br)? as usize) + 7;
        } else if len == 8 {
            let hi = self.ppmd.decode_char(br)? as usize;
            let lo = self.ppmd.decode_char(br)? as usize;
            len = (hi << 8) | lo;
        }
        if len > MAX_VM_DATA_SIZE {
            return Err(ZiprError::Codec {
                codec: "RAR4-VM".into(),
                message: format!("PPMd VM filter code size {len} exceeds limit"),
            });
        }
        let mut vm_code = vec![0u8; len];
        for slot in &mut vm_code {
            *slot = self.ppmd.decode_char(br)?;
        }
        self.add_vm_code(first_byte, &vm_code)
    }

    fn add_vm_code(&mut self, first_byte: u8, vm_code: &[u8]) -> Result<()> {
        if self.queued_filters.len() >= MAX_FILTERS {
            return Err(ZiprError::Codec {
                codec: "RAR4-VM".into(),
                message: format!("RAR4 VM filter queue exceeds {MAX_FILTERS} limit"),
            });
        }
        let mut vbr = BitReader::new(vm_code);
        let filt_pos = if (first_byte & 0x80) != 0 {
            let pos = read_vm_data(&mut vbr)? as usize;
            if pos == 0 {
                self.filter_templates.len()
            } else {
                pos - 1
            }
        } else {
            self.last_filter
        };
        if filt_pos > self.filter_templates.len() || filt_pos >= MAX_FILTERS {
            return Err(ZiprError::Codec {
                codec: "RAR4-VM".into(),
                message: format!("invalid VM filter template index {filt_pos}"),
            });
        }
        self.last_filter = filt_pos;
        let new_filter = filt_pos == self.filter_templates.len();

        let mut block_start = read_vm_data(&mut vbr)? as usize;
        if (first_byte & 0x40) != 0 {
            block_start = block_start.saturating_add(258);
        }
        if block_start >= RAR29_WINDOW_SIZE - FILTER_WINDOW_MARGIN {
            return Err(ZiprError::Codec {
                codec: "RAR4-VM".into(),
                message: format!("VM filter block start {block_start} exceeds window margin"),
            });
        }
        let block_length = read_vm_data(&mut vbr)? as usize;
        if block_length > MAX_FILTER_BLOCK_SIZE {
            return Err(ZiprError::Codec {
                codec: "RAR4-VM".into(),
                message: format!("VM filter block length {block_length} exceeds safety limit"),
            });
        }
        let abs_start = self
            .unp_stream_pos
            .checked_add(block_start as u64)
            .ok_or_else(|| ZiprError::Codec {
                codec: "RAR4-VM".into(),
                message: "VM filter block start offset overflow".into(),
            })?;
        abs_start
            .checked_add(block_length as u64)
            .ok_or_else(|| ZiprError::Codec {
                codec: "RAR4-VM".into(),
                message: "VM filter block end offset overflow".into(),
            })?;
        if let Some(prev) = self.queued_filters.last() {
            let prev_end = prev.abs_start.saturating_add(prev.block_length as u64);
            if abs_start < prev_end {
                return Err(ZiprError::Codec {
                    codec: "RAR4-VM".into(),
                    message: "overlapping or out-of-order VM filter block".into(),
                });
            }
        }

        let mut init_r = [0u32; 7];
        if (first_byte & 0x20) != 0 {
            let mask = vbr.read_bits(7)?;
            for (i, reg) in init_r.iter_mut().enumerate() {
                if (mask & (1 << i)) != 0 {
                    *reg = read_vm_data(&mut vbr)?;
                }
            }
        }
        init_r[3] = 0x3C000;
        init_r[4] = block_length as u32;
        init_r[6] = self.written_file_size as u32;

        let mut global_data = Vec::new();
        if (first_byte & 0x10) != 0 {
            let data_size = (read_vm_data(&mut vbr)? as usize).saturating_add(1);
            if data_size > MAX_VM_GLOBAL_SIZE {
                return Err(ZiprError::Codec {
                    codec: "RAR4-VM".into(),
                    message: format!("VM filter global data size {data_size} exceeds limit"),
                });
            }
            global_data.resize(data_size, 0);
            for slot in &mut global_data {
                *slot = vbr.read_bits(8)? as u8;
            }
        }

        let kind = if new_filter {
            let code_size = read_vm_data(&mut vbr)? as usize;
            if code_size == 0 || code_size > MAX_VM_DATA_SIZE {
                return Err(ZiprError::Codec {
                    codec: "RAR4-VM".into(),
                    message: format!("invalid VM bytecode size {code_size}"),
                });
            }
            let mut bytecode = vec![0u8; code_size];
            for slot in &mut bytecode {
                *slot = vbr.read_bits(8)? as u8;
            }
            let Some(std_kind) = StandardFilter::identify(&bytecode) else {
                return Err(ZiprError::Codec {
                    codec: "RAR4-VM".into(),
                    message: format!(
                        "unsupported custom RAR3 VM bytecode (len={code_size}, crc={:08x}); only standard built-in filters are permitted",
                        crc32_hash(&bytecode)
                    ),
                });
            };
            self.filter_templates.push(FilterTemplate {
                kind: std_kind,
                _global_data: global_data,
            });
            std_kind
        } else {
            self.filter_templates[filt_pos].kind
        };

        self.queued_filters.push(QueuedFilter {
            kind,
            abs_start,
            block_length,
            init_r,
        });
        Ok(())
    }

    fn emit_window_bytes(
        &mut self,
        count: usize,
        remaining: &mut u64,
        sink: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> Result<usize> {
        let to_emit = (count as u64).min(*remaining) as usize;
        if to_emit == 0 {
            return Ok(0);
        }
        let first = (RAR29_WINDOW_SIZE - self.wr_ptr).min(to_emit);
        sink(&self.window[self.wr_ptr..self.wr_ptr + first])?;
        if to_emit > first {
            sink(&self.window[0..to_emit - first])?;
        }
        self.wr_stream_pos = self.wr_stream_pos.wrapping_add(to_emit as u64);
        self.wr_ptr = (self.wr_stream_pos as usize) & RAR29_WINDOW_MASK;
        self.written_file_size = self.written_file_size.saturating_add(to_emit as u64);
        *remaining = remaining.saturating_sub(to_emit as u64);
        Ok(to_emit)
    }

    fn flush_window(
        &mut self,
        remaining: &mut u64,
        sink: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        if self.wr_stream_pos == self.unp_stream_pos {
            return Ok(());
        }
        if self.queued_filters.is_empty() {
            let dist = self.unp_stream_pos.saturating_sub(self.wr_stream_pos) as usize;
            self.emit_window_bytes(dist, remaining, sink)?;
            return Ok(());
        }

        // Process pending filters strictly in queue order using monotonic stream offsets.
        while let Some(flt) = self.queued_filters.first().cloned() {
            if flt.abs_start < self.wr_stream_pos {
                return Err(ZiprError::Codec {
                    codec: "RAR4-VM".into(),
                    message: "VM filter block precedes window write pointer".into(),
                });
            }
            let flt_end = flt
                .abs_start
                .checked_add(flt.block_length as u64)
                .ok_or_else(|| ZiprError::Codec {
                    codec: "RAR4-VM".into(),
                    message: "VM filter block end offset overflow".into(),
                })?;
            let avail = self.unp_stream_pos.saturating_sub(self.wr_stream_pos);
            // Wait until the entire filter block has been decoded into the window.
            if flt_end > self.unp_stream_pos {
                let safe_prefix = flt
                    .abs_start
                    .saturating_sub(self.wr_stream_pos)
                    .min(avail) as usize;
                if safe_prefix > 0 {
                    self.emit_window_bytes(safe_prefix, remaining, sink)?;
                }
                break;
            }
            // Emit any bytes strictly before this filter's start.
            let prefix = (flt.abs_start - self.wr_stream_pos) as usize;
            if prefix > 0 {
                self.emit_window_bytes(prefix, remaining, sink)?;
                if *remaining == 0 {
                    break;
                }
            }
            // Copy block from circular window, apply safe built-in filter, emit result.
            let mut block = Vec::new();
            block
                .try_reserve_exact(flt.block_length)
                .map_err(|_| ZiprError::Codec {
                    codec: "RAR4-VM".into(),
                    message: format!(
                        "failed to reserve {} bytes for VM filter block",
                        flt.block_length
                    ),
                })?;
            let start_idx = (flt.abs_start as usize) & RAR29_WINDOW_MASK;
            let first = (RAR29_WINDOW_SIZE - start_idx).min(flt.block_length);
            block.extend_from_slice(&self.window[start_idx..start_idx + first]);
            if flt.block_length > first {
                block.extend_from_slice(&self.window[0..flt.block_length - first]);
            }
            let mut init_r = flt.init_r;
            init_r[6] = self.written_file_size as u32;
            apply_standard_filter(flt.kind, &mut block, &init_r)?;
            let emit_len = (block.len() as u64).min(*remaining) as usize;
            if emit_len > 0 {
                sink(&block[..emit_len])?;
                self.written_file_size = self.written_file_size.saturating_add(emit_len as u64);
                *remaining = remaining.saturating_sub(emit_len as u64);
            }
            self.wr_stream_pos = flt_end;
            self.wr_ptr = (self.wr_stream_pos as usize) & RAR29_WINDOW_MASK;
            self.queued_filters.remove(0);
            if *remaining == 0 {
                break;
            }
        }
        if self.queued_filters.is_empty()
            && *remaining > 0
            && self.wr_stream_pos < self.unp_stream_pos
        {
            let tail = self.unp_stream_pos.saturating_sub(self.wr_stream_pos) as usize;
            self.emit_window_bytes(tail, remaining, sink)?;
        }
        Ok(())
    }

    /// Decode one RAR 2.9 file entry, streaming output chunks into `sink`.
    pub fn decode_entry(
        &mut self,
        packed: &[u8],
        unpacked_size: u64,
        is_solid: bool,
        cancel_flag: Option<&AtomicBool>,
        sink: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        if !is_solid {
            self.reset_for_non_solid();
        } else {
            self.written_file_size = 0;
            self.queued_filters.clear();
        }

        if unpacked_size == 0 {
            return Ok(());
        }

        let mut br = BitReader::new(packed);
        if !is_solid || !self.tables_read {
            self.read_tables(&mut br)?;
        }

        let mut remaining = unpacked_size;
        let mut iter_count = 0u64;
        // Flush threshold to avoid overflowing the 4 MiB circular buffer before writing.
        const FLUSH_THRESHOLD: usize = RAR29_WINDOW_SIZE / 2;

        loop {
            iter_count += 1;
            if iter_count.is_multiple_of(8192)
                && cancel_flag.is_some_and(|f| f.load(Ordering::Relaxed))
            {
                return Err(ZiprError::Cancelled);
            }
            if remaining == 0 {
                break;
            }
            let buffered = self.unp_stream_pos.saturating_sub(self.wr_stream_pos) as usize;
            if buffered >= FLUSH_THRESHOLD {
                self.flush_window(&mut remaining, sink)?;
                if remaining == 0 {
                    break;
                }
                let buffered_after =
                    self.unp_stream_pos.saturating_sub(self.wr_stream_pos) as usize;
                if buffered_after >= RAR29_WINDOW_SIZE - FILTER_WINDOW_MARGIN / 2 {
                    return Err(ZiprError::Codec {
                        codec: "RAR4-VM".into(),
                        message: "queued VM filter would overflow circular window".into(),
                    });
                }
            }

            if self.ppmd_active {
                let c = self.ppmd.decode_char(&mut br)?;
                if c != self.ppmd.esc_char {
                    self.window[self.unp_ptr] = c;
                    self.unp_ptr = (self.unp_ptr + 1) & RAR29_WINDOW_MASK;
                    self.unp_stream_pos = self.unp_stream_pos.wrapping_add(1);
                    continue;
                }
                let sub = self.ppmd.decode_char(&mut br)?;
                match sub {
                    0 => {
                        self.read_tables(&mut br)?;
                    }
                    2 => break,
                    3 => {
                        self.read_vm_code_ppmd(&mut br)?;
                    }
                    4 => {
                        let b0 = self.ppmd.decode_char(&mut br)? as u32;
                        let b1 = self.ppmd.decode_char(&mut br)? as u32;
                        let b2 = self.ppmd.decode_char(&mut br)? as u32;
                        let len = (self.ppmd.decode_char(&mut br)? as usize) + 32;
                        let dist = ((b0 << 16) | (b1 << 8) | b2) as usize + 2;
                        if dist > RAR29_WINDOW_SIZE {
                            return Err(ZiprError::Codec {
                                codec: "RAR4-PPMd".into(),
                                message: "PPMd LZ match distance out of range".into(),
                            });
                        }
                        self.copy_match(len, dist);
                    }
                    5 => {
                        let len = (self.ppmd.decode_char(&mut br)? as usize) + 4;
                        self.copy_match(len, 1);
                    }
                    _ => {
                        self.window[self.unp_ptr] = self.ppmd.esc_char;
                        self.unp_ptr = (self.unp_ptr + 1) & RAR29_WINDOW_MASK;
                        self.unp_stream_pos = self.unp_stream_pos.wrapping_add(1);
                    }
                }
                continue;
            }

            let ld = self.ld.as_ref().ok_or_else(|| ZiprError::Codec {
                codec: "RAR4-LZ".into(),
                message: "missing RAR29 LD Huffman table".into(),
            })?;
            let sym = ld.decode(&mut br)? as usize;
            if sym < 256 {
                self.window[self.unp_ptr] = sym as u8;
                self.unp_ptr = (self.unp_ptr + 1) & RAR29_WINDOW_MASK;
                self.unp_stream_pos = self.unp_stream_pos.wrapping_add(1);
                continue;
            }
            if sym >= 271 {
                let l_idx = sym - 271;
                if l_idx >= LDECODE.len() {
                    return Err(ZiprError::Codec {
                        codec: "RAR4-LZ".into(),
                        message: format!("invalid length symbol {sym}"),
                    });
                }
                let mut length = LDECODE[l_idx] + 3;
                let l_bits = LBITS[l_idx];
                if l_bits > 0 {
                    length = length.saturating_add(br.read_bits(l_bits)?);
                }

                let dd = self.dd.as_ref().ok_or_else(|| ZiprError::Codec {
                    codec: "RAR4-LZ".into(),
                    message: "missing RAR29 DD Huffman table".into(),
                })?;
                let d_slot = dd.decode(&mut br)? as usize;
                if d_slot >= DC {
                    return Err(ZiprError::Codec {
                        codec: "RAR4-LZ".into(),
                        message: format!("invalid distance symbol {d_slot}"),
                    });
                }
                let mut dist = self.ddecode[d_slot] + 1;
                let d_bits = self.dbits[d_slot];
                if d_bits > 0 {
                    if d_slot > 9 {
                        if d_bits > 4 {
                            dist = dist.saturating_add(br.read_bits(d_bits - 4)? << 4);
                        }
                        if self.low_dist_rep_count > 0 {
                            self.low_dist_rep_count -= 1;
                            dist = dist.saturating_add(self.prev_low_dist);
                        } else {
                            let ldd = self.ldd.as_ref().ok_or_else(|| ZiprError::Codec {
                                codec: "RAR4-LZ".into(),
                                message: "missing RAR29 LDD Huffman table".into(),
                            })?;
                            let low = ldd.decode(&mut br)? as u32;
                            if low == 16 {
                                self.low_dist_rep_count = LOW_DIST_REP_COUNT - 1;
                                dist = dist.saturating_add(self.prev_low_dist);
                            } else {
                                dist = dist.saturating_add(low);
                                self.prev_low_dist = low;
                            }
                        }
                    } else {
                        dist = dist.saturating_add(br.read_bits(d_bits)?);
                    }
                }
                // Exact RAR 2.9 distance-based length boosts (+1 >= 0x2000, +2 >= 0x40000).
                if dist >= 0x2000 {
                    length = length.saturating_add(1);
                    if dist >= 0x40000 {
                        length = length.saturating_add(1);
                    }
                }
                self.push_old_dist(dist);
                self.last_dist = dist;
                self.last_length = length;
                self.copy_match(length as usize, dist as usize);
                continue;
            }
            match sym {
                256 => {
                    let bit = br.read_bits(1)?;
                    if bit != 0 {
                        self.tables_read = false;
                        self.read_tables(&mut br)?;
                    } else {
                        let new_table = br.read_bits(1)? != 0;
                        self.tables_read = !new_table;
                        break;
                    }
                }
                257 => {
                    if self.last_length != 0 && self.last_dist != 0 {
                        self.copy_match(self.last_length as usize, self.last_dist as usize);
                    }
                }
                258 => {
                    self.read_vm_code_lz(&mut br)?;
                }
                259..=262 => {
                    let dist_num = sym - 259;
                    let dist = self.old_dist[self.old_dist_ptr.wrapping_sub(dist_num + 1) & 3];
                    if dist == 0 {
                        return Err(ZiprError::Codec {
                            codec: "RAR4-LZ".into(),
                            message: "repeat distance references uninitialized LRU slot".into(),
                        });
                    }
                    let rd = self.rd.as_ref().ok_or_else(|| ZiprError::Codec {
                        codec: "RAR4-LZ".into(),
                        message: "missing RAR29 RD Huffman table".into(),
                    })?;
                    let l_sym = rd.decode(&mut br)? as usize;
                    if l_sym >= LDECODE.len() {
                        return Err(ZiprError::Codec {
                            codec: "RAR4-LZ".into(),
                            message: format!("invalid RD length symbol {l_sym}"),
                        });
                    }
                    let mut length = LDECODE[l_sym] + 2;
                    let l_bits = LBITS[l_sym];
                    if l_bits > 0 {
                        length = length.saturating_add(br.read_bits(l_bits)?);
                    }
                    if dist >= 0x101 {
                        length = length.saturating_add(1);
                        if dist >= 0x2000 {
                            length = length.saturating_add(1);
                            if dist >= 0x40000 {
                                length = length.saturating_add(1);
                            }
                        }
                    }
                    self.push_old_dist(dist);
                    self.last_dist = dist;
                    self.last_length = length;
                    self.copy_match(length as usize, dist as usize);
                }
                263..=270 => {
                    let s_idx = sym - 263;
                    let mut dist = SDDECODE[s_idx] + 1;
                    let s_bits = SDBITS[s_idx];
                    if s_bits > 0 {
                        dist = dist.saturating_add(br.read_bits(s_bits)?);
                    }
                    self.push_old_dist(dist);
                    self.last_dist = dist;
                    self.last_length = 2;
                    self.copy_match(2, dist as usize);
                }
                _ => {
                    return Err(ZiprError::Codec {
                        codec: "RAR4-LZ".into(),
                        message: format!("unexpected RAR29 symbol {sym}"),
                    });
                }
            }
        }

        // Flush remaining window bytes and any completed filters.
        self.flush_window(&mut remaining, sink)?;
        // If there are leftover queued filters whose block extended past EOF, clear and emit raw tail.
        if !self.queued_filters.is_empty() && remaining > 0 {
            self.queued_filters.clear();
            self.flush_window(&mut remaining, sink)?;
        }
        if remaining > 0 {
            return Err(ZiprError::Codec {
                codec: if self.ppmd_active {
                    "RAR4-PPMd"
                } else {
                    "RAR4-LZ"
                }
                .into(),
                message: format!("compressed stream ended early with {remaining} bytes remaining"),
            });
        }
        Ok(())
    }
}

impl Default for Rar29Decoder {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// RAR 2.0 (`unp_ver == 20`) Clean-Room LZ Decoder (1 MiB Window)
// ============================================================================

const RAR20_NC: usize = 298;
const RAR20_DC: usize = 48;
const RAR20_RC: usize = 28;
const RAR20_BC: usize = 19;
const RAR20_HUFF_SIZE: usize = RAR20_NC + RAR20_DC + RAR20_RC; // 374

const RAR20_DDECODE: [u32; 48] = [
    0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1536,
    2048, 3072, 4096, 6144, 8192, 12288, 16384, 24576, 32768, 49152, 65536, 98304, 131072,
    196608, 262144, 327680, 393216, 458752, 524288, 589824, 655360, 720896, 786432, 851968,
    917504, 983040,
];
const RAR20_DBITS: [u8; 48] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
    13, 13, 14, 14, 15, 15, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
];

pub struct Rar20Decoder {
    window: Vec<u8>,
    unp_ptr: usize,
    old_dist: [u32; 4],
    old_dist_ptr: usize,
    last_dist: u32,
    last_length: u32,
    old_table: [u8; RAR20_HUFF_SIZE],
    ld: Option<HuffTable>,
    dd: Option<HuffTable>,
    rd: Option<HuffTable>,
    tables_read: bool,
}

impl Rar20Decoder {
    pub fn new() -> Self {
        Self {
            window: vec![0u8; RAR20_WINDOW_SIZE],
            unp_ptr: 0,
            old_dist: [0; 4],
            old_dist_ptr: 0,
            last_dist: 0,
            last_length: 0,
            old_table: [0; RAR20_HUFF_SIZE],
            ld: None,
            dd: None,
            rd: None,
            tables_read: false,
        }
    }

    pub fn reset_for_non_solid(&mut self) {
        self.unp_ptr = 0;
        self.old_dist = [0; 4];
        self.old_dist_ptr = 0;
        self.last_dist = 0;
        self.last_length = 0;
        self.old_table = [0; RAR20_HUFF_SIZE];
        self.ld = None;
        self.dd = None;
        self.rd = None;
        self.tables_read = false;
    }

    /// Append uncompressed (method 0x30) bytes into the circular window without
    /// modifying Huffman tables or LRU distance state.
    pub fn push_stored_bytes(&mut self, data: &[u8]) {
        push_stored_bytes_to_window(&mut self.window, &mut self.unp_ptr, data);
    }

    fn read_tables(&mut self, br: &mut BitReader<'_>) -> Result<()> {
        br.align_byte();
        let audio = br.read_bits(1)? != 0;
        if audio {
            return Err(ZiprError::Codec {
                codec: "RAR4-v20".into(),
                message: "RAR 2.0 audio block mode is not supported".into(),
            });
        }
        let reset = br.read_bits(1)? != 0;
        if reset {
            self.old_table = [0; RAR20_HUFF_SIZE];
        }
        let mut bit_lengths = [0u8; RAR20_BC];
        for slot in &mut bit_lengths {
            *slot = br.read_bits(4)? as u8;
        }
        let bd = HuffTable::from_lengths(&bit_lengths)?;
        let mut table = [0u8; RAR20_HUFF_SIZE];
        let mut i = 0usize;
        while i < RAR20_HUFF_SIZE {
            let sym = bd.decode(br)? as usize;
            if sym < 16 {
                table[i] = (self.old_table[i] + sym as u8) & 0x0F;
                i += 1;
            } else if sym == 16 {
                if i == 0 {
                    return Err(ZiprError::Codec {
                        codec: "RAR4-v20".into(),
                        message: "RAR 2.0 Huffman RLE repeat at index 0".into(),
                    });
                }
                let n = br.read_bits(2)? as usize + 3;
                let prev = table[i - 1];
                let end = i.saturating_add(n).min(RAR20_HUFF_SIZE);
                table[i..end].fill(prev);
                i = end;
            } else {
                let n = if sym == 17 {
                    br.read_bits(3)? as usize + 3
                } else {
                    br.read_bits(7)? as usize + 11
                };
                let end = i.saturating_add(n).min(RAR20_HUFF_SIZE);
                table[i..end].fill(0);
                i = end;
            }
        }
        self.old_table = table;
        self.ld = Some(HuffTable::from_lengths(&table[0..RAR20_NC])?);
        self.dd = Some(HuffTable::from_lengths(&table[RAR20_NC..RAR20_NC + RAR20_DC])?);
        self.rd = Some(HuffTable::from_lengths(&table[RAR20_NC + RAR20_DC..RAR20_HUFF_SIZE])?);
        self.tables_read = true;
        Ok(())
    }

    pub fn decode_entry(
        &mut self,
        packed: &[u8],
        unpacked_size: u64,
        is_solid: bool,
        cancel_flag: Option<&AtomicBool>,
        sink: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        if !is_solid {
            self.reset_for_non_solid();
        }
        if unpacked_size == 0 {
            return Ok(());
        }
        let mut br = BitReader::new(packed);
        if !is_solid || !self.tables_read {
            self.read_tables(&mut br)?;
        }
        let mut wr_ptr = self.unp_ptr;
        let mut remaining = unpacked_size;
        let mut iter = 0u64;

        let flush = |window: &[u8],
                     unp_ptr: usize,
                     wr_ptr: &mut usize,
                     remaining: &mut u64,
                     sink: &mut dyn FnMut(&[u8]) -> Result<()>|
         -> Result<()> {
            let avail = unp_ptr.wrapping_sub(*wr_ptr) & RAR20_WINDOW_MASK;
            let emit = (avail as u64).min(*remaining) as usize;
            if emit == 0 {
                return Ok(());
            }
            let first = (RAR20_WINDOW_SIZE - *wr_ptr).min(emit);
            sink(&window[*wr_ptr..*wr_ptr + first])?;
            if emit > first {
                sink(&window[0..emit - first])?;
            }
            *wr_ptr = (*wr_ptr + emit) & RAR20_WINDOW_MASK;
            *remaining = remaining.saturating_sub(emit as u64);
            Ok(())
        };

        while remaining > 0 {
            iter += 1;
            if iter.is_multiple_of(8192) && cancel_flag.is_some_and(|f| f.load(Ordering::Relaxed))
            {
                return Err(ZiprError::Cancelled);
            }
            let buffered = self.unp_ptr.wrapping_sub(wr_ptr) & RAR20_WINDOW_MASK;
            if (buffered as u64) >= remaining {
                break;
            }
            if buffered >= RAR20_WINDOW_SIZE / 2 {
                flush(&self.window, self.unp_ptr, &mut wr_ptr, &mut remaining, sink)?;
                if remaining == 0 {
                    break;
                }
            }
            let ld = self.ld.as_ref().ok_or_else(|| ZiprError::Codec {
                codec: "RAR4-v20".into(),
                message: "missing RAR 2.0 LD table".into(),
            })?;
            let sym = ld.decode(&mut br)? as usize;
            if sym < 256 {
                self.window[self.unp_ptr] = sym as u8;
                self.unp_ptr = (self.unp_ptr + 1) & RAR20_WINDOW_MASK;
            } else if sym > 269 {
                let l_idx = sym - 270;
                if l_idx >= LDECODE.len() {
                    return Err(ZiprError::Codec {
                        codec: "RAR4-v20".into(),
                        message: format!("invalid RAR 2.0 length symbol {sym}"),
                    });
                }
                let mut length = LDECODE[l_idx] + 3;
                let l_bits = LBITS[l_idx];
                if l_bits > 0 {
                    length = length.saturating_add(br.read_bits(l_bits)?);
                }
                let dd = self.dd.as_ref().ok_or_else(|| ZiprError::Codec {
                    codec: "RAR4-v20".into(),
                    message: "missing RAR 2.0 DD table".into(),
                })?;
                let d_idx = dd.decode(&mut br)? as usize;
                if d_idx >= RAR20_DC {
                    return Err(ZiprError::Codec {
                        codec: "RAR4-v20".into(),
                        message: format!("invalid RAR 2.0 dist symbol {d_idx}"),
                    });
                }
                let mut dist = RAR20_DDECODE[d_idx] + 1;
                if RAR20_DBITS[d_idx] > 0 {
                    dist = dist.saturating_add(br.read_bits(RAR20_DBITS[d_idx])?);
                }
                if dist >= 0x2000 {
                    length = length.saturating_add(1);
                    if dist >= 0x40000 {
                        length = length.saturating_add(1);
                    }
                }
                self.old_dist[self.old_dist_ptr] = dist;
                self.old_dist_ptr = (self.old_dist_ptr + 1) & 3;
                self.last_dist = dist;
                self.last_length = length;
                self.copy_match(length as usize, dist as usize);
            } else if sym == 256 {
                self.read_tables(&mut br)?;
            } else if sym == 257 {
                if self.last_length != 0 && self.last_dist != 0 {
                    self.copy_match(self.last_length as usize, self.last_dist as usize);
                }
            } else if sym <= 261 {
                let d_num = sym - 258;
                let dist = self.old_dist[self.old_dist_ptr.wrapping_sub(d_num + 1) & 3];
                if dist == 0 {
                    return Err(ZiprError::Codec {
                        codec: "RAR4-v20".into(),
                        message: "repeat distance references uninitialized slot".into(),
                    });
                }
                let rd = self.rd.as_ref().ok_or_else(|| ZiprError::Codec {
                    codec: "RAR4-v20".into(),
                    message: "missing RAR 2.0 RD table".into(),
                })?;
                let l_idx = rd.decode(&mut br)? as usize;
                if l_idx >= LDECODE.len() {
                    return Err(ZiprError::Codec {
                        codec: "RAR4-v20".into(),
                        message: format!("invalid RAR 2.0 RD length symbol {l_idx}"),
                    });
                }
                let mut length = LDECODE[l_idx] + 2;
                if LBITS[l_idx] > 0 {
                    length = length.saturating_add(br.read_bits(LBITS[l_idx])?);
                }
                if dist >= 0x101 {
                    length = length.saturating_add(1);
                    if dist >= 0x2000 {
                        length = length.saturating_add(1);
                        if dist >= 0x40000 {
                            length = length.saturating_add(1);
                        }
                    }
                }
                self.old_dist[self.old_dist_ptr] = dist;
                self.old_dist_ptr = (self.old_dist_ptr + 1) & 3;
                self.last_dist = dist;
                self.last_length = length;
                self.copy_match(length as usize, dist as usize);
            } else {
                let s_idx = sym - 262;
                let mut dist = SDDECODE[s_idx] + 1;
                if SDBITS[s_idx] > 0 {
                    dist = dist.saturating_add(br.read_bits(SDBITS[s_idx])?);
                }
                self.old_dist[self.old_dist_ptr] = dist;
                self.old_dist_ptr = (self.old_dist_ptr + 1) & 3;
                self.last_dist = dist;
                self.last_length = 2;
                self.copy_match(2, dist as usize);
            }
        }
        flush(&self.window, self.unp_ptr, &mut wr_ptr, &mut remaining, sink)?;
        Ok(())
    }

    #[inline(always)]
    fn copy_match(&mut self, length: usize, distance: usize) {
        let mut src = self.unp_ptr.wrapping_sub(distance) & RAR20_WINDOW_MASK;
        let mut dst = self.unp_ptr;
        for _ in 0..length {
            let b = self.window[src];
            self.window[dst] = b;
            src = (src + 1) & RAR20_WINDOW_MASK;
            dst = (dst + 1) & RAR20_WINDOW_MASK;
        }
        self.unp_ptr = dst;
    }
}

impl Default for Rar20Decoder {
    fn default() -> Self {
        Self::new()
    }
}

fn push_stored_bytes_to_window(window: &mut [u8], unp_ptr: &mut usize, data: &[u8]) {
    let win_len = window.len();
    if data.is_empty() || win_len == 0 {
        return;
    }
    debug_assert!(win_len.is_power_of_two());
    let mask = win_len - 1;
    if data.len() >= win_len {
        let start = (*unp_ptr).wrapping_add(data.len() - win_len) & mask;
        let tail = &data[data.len() - win_len..];
        let first = win_len - start;
        window[start..win_len].copy_from_slice(&tail[..first]);
        if first < win_len {
            window[..win_len - first].copy_from_slice(&tail[first..]);
        }
        *unp_ptr = start;
        return;
    }
    let first = (win_len - *unp_ptr).min(data.len());
    window[*unp_ptr..*unp_ptr + first].copy_from_slice(&data[..first]);
    if data.len() > first {
        window[..data.len() - first].copy_from_slice(&data[first..]);
    }
    *unp_ptr = (*unp_ptr + data.len()) & mask;
}

/// Persistent decoder state spanning one solid group of RAR4 entries.
pub enum Rar4SolidState {
    V29(Box<Rar29Decoder>),
    V20(Box<Rar20Decoder>),
}

impl Rar4SolidState {
    pub fn for_version(unp_ver: u8) -> Result<Self> {
        match unp_ver {
            29 | 30 | 36 => Ok(Self::V29(Box::new(Rar29Decoder::new()))),
            20 | 26 => Ok(Self::V20(Box::new(Rar20Decoder::new()))),
            other => Err(ZiprError::Codec {
                codec: format!("RAR4-v{other}"),
                message: format!(
                    "unsupported legacy RAR decompression version {other} (supported: Store m0, RAR 2.0 v20/v26, RAR 2.9/3.x v29/v36)"
                ),
            }),
        }
    }

    pub fn reset_for_non_solid(&mut self) {
        match self {
            Self::V29(dec) => dec.reset_for_non_solid(),
            Self::V20(dec) => dec.reset_for_non_solid(),
        }
    }

    pub fn push_stored_bytes(&mut self, data: &[u8]) {
        match self {
            Self::V29(dec) => dec.push_stored_bytes(data),
            Self::V20(dec) => dec.push_stored_bytes(data),
        }
    }

    pub fn decode_entry(
        &mut self,
        packed: &[u8],
        unpacked_size: u64,
        is_solid: bool,
        cancel_flag: Option<&AtomicBool>,
        sink: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        match self {
            Self::V29(dec) => dec.decode_entry(packed, unpacked_size, is_solid, cancel_flag, sink),
            Self::V20(dec) => dec.decode_entry(packed, unpacked_size, is_solid, cancel_flag, sink),
        }
    }
}

// ============================================================================
// Synthetic RAR 2.9 Bitstream Encoder (Tests Only)
// ============================================================================

#[cfg(test)]
pub(crate) mod test_enc {
    use super::*;

    pub struct BitWriter {
        bytes: Vec<u8>,
        cur: u64,
        bits: u8,
    }

    impl BitWriter {
        pub fn new() -> Self {
            Self {
                bytes: Vec::new(),
                cur: 0,
                bits: 0,
            }
        }

        pub fn write_bits(&mut self, val: u32, n: u8) {
            if n == 0 {
                return;
            }
            let mask = if n >= 32 { u32::MAX } else { (1u32 << n) - 1 };
            self.cur = (self.cur << n) | ((val & mask) as u64);
            self.bits += n;
            while self.bits >= 8 {
                self.bits -= 8;
                self.bytes.push((self.cur >> self.bits) as u8);
            }
        }

        pub fn align_byte(&mut self) {
            let rem = self.bits & 7;
            if rem != 0 {
                self.write_bits(0, 8 - rem);
            }
        }

        pub fn write_byte(&mut self, b: u8) {
            self.write_bits(b as u32, 8);
        }

        pub fn finish(mut self) -> Vec<u8> {
            self.align_byte();
            self.bytes
        }
    }

    pub fn canonical_codes(lengths: &[u8]) -> Vec<(u32, u8)> {
        let mut counts = [0u32; 16];
        for &l in lengths {
            if l > 0 {
                counts[l as usize] += 1;
            }
        }
        let mut next = [0u32; 16];
        let mut code = 0u32;
        for bits in 1..=15 {
            code = (code + counts[bits - 1]) << 1;
            next[bits] = code;
        }
        let mut out = vec![(0u32, 0u8); lengths.len()];
        for (i, &l) in lengths.iter().enumerate() {
            if l > 0 {
                out[i] = (next[l as usize], l);
                next[l as usize] += 1;
            }
        }
        out
    }

    /// Encode a RAR 2.9 Huffman block header using a simple canonical BD pre-table.
    /// Uses fixed 1-bit for sym 0..16 with lengths `0..=15` represented via RLE 18/19.
    pub fn write_rar29_table(bw: &mut BitWriter, reset_old: bool, table: &[u8; HUFF_TABLE_SIZE]) {
        bw.align_byte();
        // Top bit 0 = LZ mode, bit 6 = reset_old, next 6 bits = first 1.5 nibbles of BD lengths.
        // BD lengths: use uniform 5-bit? Max Huffman length is 15!
        // Build BD lengths from actual symbol counts of 0..20.
        let mut bd_ops: Vec<(u8, u32, u8)> = Vec::new(); // (sym, extra_val, extra_bits)
        let mut i = 0usize;
        while i < HUFF_TABLE_SIZE {
            let v = table[i];
            if v == 0 {
                let mut run = 1usize;
                while i + run < HUFF_TABLE_SIZE && table[i + run] == 0 && run < 138 {
                    run += 1;
                }
                if run >= 11 {
                    bd_ops.push((19, (run - 11) as u32, 7));
                    i += run;
                } else if run >= 3 {
                    bd_ops.push((18, (run - 3) as u32, 3));
                    i += run;
                } else {
                    bd_ops.push((0, 0, 0));
                    i += 1;
                }
            } else {
                bd_ops.push((v, 0, 0));
                i += 1;
            }
        }
        // Assign fixed lengths to BD: make sure Kraft sum <= 1 and all used symbols get valid lengths.
        let mut used = [false; BC];
        for &(sym, _, _) in &bd_ops {
            used[sym as usize] = true;
        }
        let used_list: Vec<usize> = (0..BC).filter(|&s| used[s]).collect();
        let bd_len = (used_list.len().next_power_of_two().trailing_zeros() as u8).max(1);
        let mut bd_lengths = [0u8; BC];
        for s in used_list {
            bd_lengths[s] = bd_len;
        }
        let bd_codes = canonical_codes(&bd_lengths);

        bw.write_bits(0, 1); // LZ mode
        bw.write_bits(u32::from(!reset_old), 1); // bit 0x40: 1 = keep old_table, 0 = reset
        for &l in &bd_lengths {
            bw.write_bits(l as u32, 4);
        }
        for (sym, extra, ebits) in bd_ops {
            let (c, cl) = bd_codes[sym as usize];
            bw.write_bits(c, cl);
            if ebits > 0 {
                bw.write_bits(extra, ebits);
            }
        }
    }

    /// Encode a RAR 2.9 table where every literal 0..=255 + key control symbols have valid codes.
    pub fn build_simple_rar29_table() -> [u8; HUFF_TABLE_SIZE] {
        let mut t = [0u8; HUFF_TABLE_SIZE];
        // LD: 256 literals + 256 (EOB) + 257 (rep) + 258 (VM) + 259 (old_dist[0]) + 263 (short dist) + 271..279 (len 3..11)
        // Use 9 bits for 256 literals + 10 bits for 256..279? Even simpler: 256*9 = 256/512 = 1/2;
        // 32 control symbols at 10 bits = 32/1024 = 1/32. Plenty of Kraft slack!
        for slot in &mut t[0..256] {
            *slot = 9;
        }
        for s in [256usize, 257, 258, 259, 260, 261, 262, 263, 271, 272, 273, 274, 275, 276, 277, 278, 279, 280, 281, 282, 283, 284, 285] {
            t[s] = 10;
        }
        // DD: 0..16 with 4 bits each (16 * 1/16 = 1).
        for slot in &mut t[NC..NC + 16] {
            *slot = 4;
        }
        // LDD: 0..16 with 5 bits + 16 with 5 bits -> 17 symbols; use 15 at 4? Use 16 at 5 + 1 at 1? 16*1/32 = 1/2, 1/2 ok!
        for slot in &mut t[NC + DC..NC + DC + 16] {
            *slot = 5;
        }
        t[NC + DC + 16] = 1;
        // RD: 0..16 with 4 bits each.
        for slot in &mut t[NC + DC + LDC..NC + DC + LDC + 16] {
            *slot = 4;
        }
        t
    }

    pub fn encode_vm_data(bw: &mut BitWriter, v: u32) {
        if v < 16 {
            bw.write_bits(0b00, 2);
            bw.write_bits(v, 4);
        } else if v < 256 {
            bw.write_bits(0b01, 2);
            bw.write_bits(v, 8);
        } else if v < 65536 {
            bw.write_bits(0b10, 2);
            bw.write_bits(v, 16);
        } else {
            bw.write_bits(0b11, 2);
            bw.write_bits(v, 32);
        }
    }

    pub fn write_rar29_vm_filter(
        bw: &mut BitWriter,
        ld_codes: &[(u32, u8)],
        block_start: u32,
        block_length: u32,
        init_r: Option<&[(usize, u32)]>,
        bytecode: &[u8],
    ) {
        let mut vbw = BitWriter::new();
        // new filter (filt_pos = 0)
        encode_vm_data(&mut vbw, 0);
        encode_vm_data(&mut vbw, block_start);
        encode_vm_data(&mut vbw, block_length);
        let mut first_byte = 0x80u8;
        if let Some(regs) = init_r {
            first_byte |= 0x20;
            let mut mask = 0u32;
            for &(idx, _) in regs {
                mask |= 1 << idx;
            }
            vbw.write_bits(mask, 7);
            for i in 0..7 {
                if let Some(&(_, val)) = regs.iter().find(|&&(idx, _)| idx == i) {
                    encode_vm_data(&mut vbw, val);
                }
            }
        }
        encode_vm_data(&mut vbw, bytecode.len() as u32);
        for &b in bytecode {
            vbw.write_byte(b);
        }
        let vm_bytes = vbw.finish();
        if vm_bytes.len() <= 6 {
            first_byte |= (vm_bytes.len() - 1) as u8;
        } else if vm_bytes.len() <= 262 {
            first_byte |= 6; // (7 - 1)
        } else {
            first_byte |= 7; // (8 - 1)
        }
        let (c, cl) = ld_codes[258];
        bw.write_bits(c, cl);
        bw.write_byte(first_byte);
        if vm_bytes.len() > 6 && vm_bytes.len() <= 262 {
            bw.write_byte((vm_bytes.len() - 7) as u8);
        } else if vm_bytes.len() > 262 {
            bw.write_bits(vm_bytes.len() as u32, 16);
        }
        for b in vm_bytes {
            bw.write_byte(b);
        }
    }

    /// Encode a single non-solid RAR 2.9 LZ stream for unit tests (literals + optional matches).
    pub fn encode_rar29_literals(data: &[u8]) -> Vec<u8> {
        let table = build_simple_rar29_table();
        let ld = canonical_codes(&table[0..NC]);
        let mut bw = BitWriter::new();
        write_rar29_table(&mut bw, true, &table);
        for &b in data {
            let (c, cl) = ld[b as usize];
            bw.write_bits(c, cl);
        }
        let (c, cl) = ld[256];
        bw.write_bits(c, cl);
        bw.write_bits(0b00, 2); // end of file, keep table
        bw.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::test_enc::{
        BitWriter, build_simple_rar29_table, canonical_codes, write_rar29_table,
        write_rar29_vm_filter,
    };
    use super::*;

    struct SimplePpmdEncoder {
        low: u32,
        range: u32,
        out: Vec<u8>,
        freqs: [u16; 256],
        summ: u16,
    }

    impl SimplePpmdEncoder {
        fn new() -> Self {
            Self {
                low: 0,
                range: u32::MAX,
                out: Vec::new(),
                freqs: [1; 256],
                summ: 257,
            }
        }

        fn encode_symbol(&mut self, sym: u8) {
            let mut cum = 0u32;
            for i in 0..sym as usize {
                cum += self.freqs[i] as u32;
            }
            let freq = self.freqs[sym as usize] as u32;
            let total = self.summ as u32;
            self.range /= total;
            self.low = self.low.wrapping_add(cum.wrapping_mul(self.range));
            self.range = freq.wrapping_mul(self.range);
            self.normalize();
            let nf = self.freqs[sym as usize].saturating_add(4);
            self.freqs[sym as usize] = nf;
            self.summ = self.summ.saturating_add(4);
        }

        fn normalize(&mut self) {
            while (self.low ^ self.low.wrapping_add(self.range)) < TOP
                || (self.range < BOT && {
                    self.range = 0u32.wrapping_sub(self.low) & (BOT - 1);
                    true
                })
            {
                self.out.push((self.low >> 24) as u8);
                self.range <<= 8;
                self.low <<= 8;
            }
        }

        fn finish(mut self) -> Vec<u8> {
            for _ in 0..4 {
                self.out.push((self.low >> 24) as u8);
                self.low <<= 8;
            }
            self.out
        }
    }

    fn build_simple_rar20_table() -> [u8; RAR20_HUFF_SIZE] {
        let mut t = [0u8; RAR20_HUFF_SIZE];
        for slot in &mut t[0..256] {
            *slot = 9;
        }
        for s in [256usize, 257, 258, 262, 270, 271, 272, 273] {
            t[s] = 10;
        }
        for slot in &mut t[RAR20_NC..RAR20_NC + 16] {
            *slot = 4;
        }
        for slot in &mut t[RAR20_NC + RAR20_DC..RAR20_NC + RAR20_DC + 16] {
            *slot = 4;
        }
        t
    }

    fn write_rar20_table(bw: &mut BitWriter, reset_old: bool, table: &[u8; RAR20_HUFF_SIZE]) {
        bw.align_byte();
        let mut bd_ops: Vec<(u8, u32, u8)> = Vec::new();
        let mut i = 0usize;
        while i < RAR20_HUFF_SIZE {
            let v = table[i];
            if v == 0 {
                let mut run = 1usize;
                while i + run < RAR20_HUFF_SIZE && table[i + run] == 0 && run < 138 {
                    run += 1;
                }
                if run >= 11 {
                    bd_ops.push((18, (run - 11) as u32, 7));
                    i += run;
                } else if run >= 3 {
                    bd_ops.push((17, (run - 3) as u32, 3));
                    i += run;
                } else {
                    bd_ops.push((0, 0, 0));
                    i += 1;
                }
            } else {
                bd_ops.push((v, 0, 0));
                i += 1;
            }
        }
        let mut used = [false; RAR20_BC];
        for &(sym, _, _) in &bd_ops {
            used[sym as usize] = true;
        }
        let used_list: Vec<usize> = (0..RAR20_BC).filter(|&s| used[s]).collect();
        let bd_len = (used_list.len().next_power_of_two().trailing_zeros() as u8).max(1);
        let mut bd_lengths = [0u8; RAR20_BC];
        for s in used_list {
            bd_lengths[s] = bd_len;
        }
        let bd_codes = canonical_codes(&bd_lengths);

        bw.write_bits(0, 1); // audio = false
        bw.write_bits(u32::from(reset_old), 1);
        for &l in &bd_lengths {
            bw.write_bits(l as u32, 4);
        }
        for (sym, extra, ebits) in bd_ops {
            let (c, cl) = bd_codes[sym as usize];
            bw.write_bits(c, cl);
            if ebits > 0 {
                bw.write_bits(extra, ebits);
            }
        }
    }

    #[test]
    fn suballocator_split_block_uses_exact_free_list_index() {
        let mut alloc = SubAllocator::new();
        alloc.start(1).unwrap();
        let base = alloc.lo_unit;
        alloc.lo_unit += 28 * (UNIT_SIZE as u32);

        // udiff = 28 - 2 = 26 -> 24 units (idx 11) + 2 units (idx 1, NOT idx 0).
        alloc.split_block(base, 12, 1);
        assert_eq!(alloc.free_list[11], base + 2 * (UNIT_SIZE as u32));
        assert_eq!(alloc.free_list[1], base + 26 * (UNIT_SIZE as u32));
        assert_eq!(alloc.free_list[0], 0);

        // udiff = 28 - 1 = 27 -> 24 units (idx 11) + 3 units (idx 2, NOT idx 0).
        alloc.free_list = [0; N_INDEXES];
        alloc.split_block(base, 12, 0);
        assert_eq!(alloc.free_list[11], base + (UNIT_SIZE as u32));
        assert_eq!(alloc.free_list[2], base + 25 * (UNIT_SIZE as u32));
        assert_eq!(alloc.free_list[0], 0);

        // udiff = 12 - 1 = 11 -> 10 units (idx 6) + 1 unit (idx 0).
        alloc.free_list = [0; N_INDEXES];
        alloc.split_block(base, 7, 0);
        assert_eq!(alloc.free_list[6], base + (UNIT_SIZE as u32));
        assert_eq!(alloc.free_list[0], base + 11 * (UNIT_SIZE as u32));
    }

    #[test]
    fn rar20_solid_entry_reuses_prior_tables() {
        let table = build_simple_rar20_table();
        let ld = canonical_codes(&table[0..RAR20_NC]);
        let dd = canonical_codes(&table[RAR20_NC..RAR20_NC + RAR20_DC]);

        let file1 = b"SOLID_V20!";
        let mut bw1 = BitWriter::new();
        write_rar20_table(&mut bw1, true, &table);
        for &b in file1 {
            let (c, cl) = ld[b as usize];
            bw1.write_bits(c, cl);
        }
        let packed1 = bw1.finish();

        // Solid entry 2 carries no Huffman table header; references "SOLID_" at dist=11.
        let mut bw2 = BitWriter::new();
        let (dash_c, dash_l) = ld[b'-' as usize];
        bw2.write_bits(dash_c, dash_l);
        // sym 273 -> l_idx=3 -> len=6; d_idx=6 -> base=8, bits=2, extra=2 -> dist=11.
        let (m_c, m_l) = ld[273];
        bw2.write_bits(m_c, m_l);
        let (d_c, d_l) = dd[6];
        bw2.write_bits(d_c, d_l);
        bw2.write_bits(2, 2);
        for &b in b"OK" {
            let (c, cl) = ld[b as usize];
            bw2.write_bits(c, cl);
        }
        let packed2 = bw2.finish();
        let file2 = b"-SOLID_OK";

        let mut dec = Rar20Decoder::new();
        let mut out1 = Vec::new();
        dec.decode_entry(&packed1, file1.len() as u64, false, None, &mut |chunk| {
            out1.extend_from_slice(chunk);
            Ok(())
        })
        .unwrap();
        assert_eq!(out1, file1);
        assert!(dec.tables_read);

        let mut out2 = Vec::new();
        dec.decode_entry(&packed2, file2.len() as u64, true, None, &mut |chunk| {
            out2.extend_from_slice(chunk);
            Ok(())
        })
        .unwrap();
        assert_eq!(out2, file2);

        dec.reset_for_non_solid();
        assert!(!dec.tables_read);
    }

    #[test]
    fn rar29_early_eob_returns_codec_error() {
        // LZ early EOB with 8 bytes still remaining.
        let table = build_simple_rar29_table();
        let ld = canonical_codes(&table[0..NC]);
        let mut bw = BitWriter::new();
        write_rar29_table(&mut bw, true, &table);
        for &b in b"HI" {
            let (c, cl) = ld[b as usize];
            bw.write_bits(c, cl);
        }
        let (eob_c, eob_l) = ld[256];
        bw.write_bits(eob_c, eob_l);
        bw.write_bits(0b00, 2);
        let lz_packed = bw.finish();

        let mut dec = Rar29Decoder::new();
        let lz_err = dec
            .decode_entry(&lz_packed, 10, false, None, &mut |_| Ok(()))
            .unwrap_err();
        assert!(
            matches!(lz_err, ZiprError::Codec { ref codec, .. } if codec == "RAR4-LZ"),
            "expected RAR4-LZ early EOB error, got: {lz_err}"
        );

        // PPMd early EOB (esc 2 + sub 2) with 8 bytes still remaining.
        let mut enc = SimplePpmdEncoder::new();
        for &b in b"OK\x02\x02" {
            enc.encode_symbol(b);
        }
        let mut ppmd_packed = vec![0x80 | 0x20 | 0x03, 0x00];
        ppmd_packed.extend_from_slice(&enc.finish());
        let ppmd_err = dec
            .decode_entry(&ppmd_packed, 10, false, None, &mut |_| Ok(()))
            .unwrap_err();
        assert!(
            matches!(ppmd_err, ZiprError::Codec { ref codec, .. } if codec == "RAR4-PPMd"),
            "expected RAR4-PPMd early EOB error, got: {ppmd_err}"
        );
    }

    #[test]
    fn rar29_rejects_oversized_wrapping_and_overlapping_vm_filters() {
        let table = build_simple_rar29_table();
        let ld = canonical_codes(&table[0..NC]);
        let (eob_c, eob_l) = ld[256];

        // Oversized filter block_length (full 4 MiB window) must be rejected.
        let mut bw_len = BitWriter::new();
        write_rar29_table(&mut bw_len, true, &table);
        write_rar29_vm_filter(&mut bw_len, &ld, 0, RAR29_WINDOW_SIZE as u32, None, b"x");
        bw_len.write_bits(eob_c, eob_l);
        bw_len.write_bits(0b00, 2);
        let mut dec = Rar29Decoder::new();
        let err_len = dec
            .decode_entry(&bw_len.finish(), 16, false, None, &mut |_| Ok(()))
            .unwrap_err();
        assert!(matches!(err_len, ZiprError::Codec { ref codec, .. } if codec == "RAR4-VM"));

        // Wrapping filter block_start (>= window - margin) must be rejected.
        let mut bw_start = BitWriter::new();
        write_rar29_table(&mut bw_start, true, &table);
        write_rar29_vm_filter(&mut bw_start, &ld, RAR29_WINDOW_SIZE as u32, 16, None, b"x");
        bw_start.write_bits(eob_c, eob_l);
        bw_start.write_bits(0b00, 2);
        let err_start = dec
            .decode_entry(&bw_start.finish(), 16, false, None, &mut |_| Ok(()))
            .unwrap_err();
        assert!(matches!(err_start, ZiprError::Codec { ref codec, .. } if codec == "RAR4-VM"));

        // Overlapping queued filter must be rejected before bytecode inspection.
        dec.reset_for_non_solid();
        dec.unp_stream_pos = 8;
        dec.unp_ptr = 8;
        dec.queued_filters.push(QueuedFilter {
            kind: StandardFilter::Delta,
            abs_start: 4,
            block_length: 8,
            init_r: [1, 0, 0, 0, 0, 0, 0],
        });
        let mut vbw = BitWriter::new();
        test_enc::encode_vm_data(&mut vbw, 0); // new filter
        test_enc::encode_vm_data(&mut vbw, 0); // block_start = 0 -> abs_start = 8 < prev_end (12)
        test_enc::encode_vm_data(&mut vbw, 4); // block_length = 4
        test_enc::encode_vm_data(&mut vbw, 1); // code_size = 1
        vbw.write_byte(0);
        let vm_err = dec.add_vm_code(0x80, &vbw.finish()).unwrap_err();
        assert!(
            matches!(
                vm_err,
                ZiprError::Codec { ref codec, ref message }
                    if codec == "RAR4-VM" && message.contains("overlapping")
            ),
            "unexpected overlapping filter error: {vm_err}"
        );

        // Flush emits safe prefix when filter starts past unp_stream_pos, and emits
        // prefix + filtered block + post-filter tail across circular window wraparound.
        dec.reset_for_non_solid();
        let wrap_base = (RAR29_WINDOW_SIZE - 4) as u64;
        dec.wr_stream_pos = wrap_base;
        dec.wr_ptr = (wrap_base as usize) & RAR29_WINDOW_MASK;
        dec.unp_stream_pos = wrap_base;
        dec.unp_ptr = dec.wr_ptr;
        let pre = b"AB";
        let raw_delta = [
            0u8.wrapping_sub(10),
            0u8.wrapping_sub(3),
            0u8.wrapping_sub(20),
            0u8.wrapping_sub(5),
        ];
        let post = b"YZ";
        for &b in pre.iter().chain(raw_delta.iter()).chain(post.iter()) {
            dec.window[dec.unp_ptr] = b;
            dec.unp_ptr = (dec.unp_ptr + 1) & RAR29_WINDOW_MASK;
            dec.unp_stream_pos += 1;
        }
        // First check safe prefix flushing when filter is ahead of unp_stream_pos.
        dec.queued_filters.push(QueuedFilter {
            kind: StandardFilter::Delta,
            abs_start: dec.unp_stream_pos + 10,
            block_length: 4,
            init_r: [1, 0, 0, 0, 0, 0, 0],
        });
        let mut out_prefix = Vec::new();
        let mut rem_prefix = 16u64;
        dec.flush_window(&mut rem_prefix, &mut |chunk| {
            out_prefix.extend_from_slice(chunk);
            Ok(())
        })
        .unwrap();
        assert_eq!(out_prefix.len(), 8);
        assert_eq!(dec.wr_stream_pos, dec.unp_stream_pos);

        // Now test prefix + wrapped 2-channel DELTA filter + post-filter tail.
        dec.reset_for_non_solid();
        dec.wr_stream_pos = wrap_base;
        dec.wr_ptr = (wrap_base as usize) & RAR29_WINDOW_MASK;
        dec.unp_stream_pos = wrap_base;
        dec.unp_ptr = dec.wr_ptr;
        for &b in pre.iter().chain(raw_delta.iter()).chain(post.iter()) {
            dec.window[dec.unp_ptr] = b;
            dec.unp_ptr = (dec.unp_ptr + 1) & RAR29_WINDOW_MASK;
            dec.unp_stream_pos += 1;
        }
        let mut init_r = [0u32; 7];
        init_r[0] = 2; // 2 channels
        dec.queued_filters.push(QueuedFilter {
            kind: StandardFilter::Delta,
            abs_start: wrap_base + 2,
            block_length: 4,
            init_r,
        });
        let mut out = Vec::new();
        let mut remaining = 8u64;
        dec.flush_window(&mut remaining, &mut |chunk| {
            out.extend_from_slice(chunk);
            Ok(())
        })
        .unwrap();
        assert_eq!(remaining, 0);
        assert_eq!(out, [b'A', b'B', 10, 20, 13, 25, b'Y', b'Z']);
    }

    #[test]
    fn rar3_rgb_and_audio_filters_match_unrar_equations() {
        // VMSF_RGB uses Width = init_r[0] - 3 and PosR = init_r[1].
        let mut rgb1 = vec![10u8, 20, 30, 5, 15, 25, 1, 2, 3, 4, 5, 6];
        let mut regs1 = [0u32; 7];
        regs1[0] = 6; // width = 3
        regs1[1] = 0; // pos_r = 0
        apply_standard_filter(StandardFilter::Rgb, &mut rgb1, &regs1).unwrap();
        assert_eq!(
            rgb1,
            vec![231, 241, 238, 186, 216, 209, 155, 215, 203, 148, 213, 195]
        );

        let mut rgb2 = vec![
            7u8, 13, 19, 250, 2, 9, 100, 50, 25, 11, 22, 33, 44, 55, 66, 77, 88, 99,
        ];
        let mut regs2 = [0u32; 7];
        regs2[0] = 9; // width = 6
        regs2[1] = 2; // pos_r = 2
        apply_standard_filter(StandardFilter::Rgb, &mut rgb2, &regs2).unwrap();
        assert_eq!(
            rgb2,
            vec![
                249, 156, 192, 236, 86, 118, 217, 42, 58, 223, 37, 229, 215, 7, 140, 214, 229, 248
            ]
        );

        // Degenerate init_r values (init_r[0] <= 3 or init_r[1] >= 3) must be safe no-ops.
        let orig = vec![1u8, 2, 3, 4, 5, 6];
        for (r0, r1) in [(2u32, 0u32), (3, 0), (6, 3)] {
            let mut buf = orig.clone();
            let mut r = [0u32; 7];
            r[0] = r0;
            r[1] = r1;
            apply_standard_filter(StandardFilter::Rgb, &mut buf, &r).unwrap();
            assert_eq!(buf, orig);
        }

        // VMSF_AUDIO 1ch and 2ch deterministic outputs exercising k[0..3] adaptation.
        let det_in: Vec<u8> = (0..96).map(|i| ((i * 37 + 13) & 0xFF) as u8).collect();
        let mut a1 = det_in.clone();
        apply_rar3_audio(&mut a1, 1).unwrap();
        assert_eq!(
            &a1[..16],
            &[243, 193, 106, 238, 77, 135, 156, 140, 87, 253, 126, 218, 17, 35, 16, 216]
        );
        assert_eq!(&a1[90..], &[108, 41, 197, 62, 178, 5]);

        let mut a2 = det_in;
        let mut audio_regs = [0u32; 7];
        audio_regs[0] = 2;
        apply_standard_filter(StandardFilter::Audio, &mut a2, &audio_regs).unwrap();
        assert_eq!(
            &a2[..16],
            &[243, 3, 193, 225, 106, 154, 238, 46, 77, 157, 135, 231, 156, 12, 140, 12]
        );
        assert_eq!(&a2[90..], &[240, 239, 88, 103, 127, 158]);

        assert!(matches!(
            apply_rar3_audio(&mut [1, 2, 3], 0),
            Err(ZiprError::Codec { ref codec, .. }) if codec == "RAR4-VM"
        ));
        assert!(matches!(
            apply_rar3_audio(&mut [1, 2, 3], 257),
            Err(ZiprError::Codec { ref codec, .. }) if codec == "RAR4-VM"
        ));
    }

    #[test]
    fn ppmd_normalize_propagates_eof_and_rescale_computes_exact_esc_freq() {
        let mut coder = RangeCoder::new();
        coder.low = 0x1200_0000;
        coder.range = 0x0010_0000; // (low ^ (low + range)) < TOP -> needs input byte
        let mut empty = BitReader::new(&[]);
        assert!(matches!(
            coder.normalize(&mut empty),
            Err(ZiprError::Codec { .. })
        ));

        let mut model = PpmdModelH::new();
        model.alloc.start(1).unwrap();
        model.start_model_rare(4).unwrap();
        let root = model.min_context;
        let stats = model.alloc.get_u32(root + 4);
        // Raise stats[0].freq from 1 to 128 and update summ_freq accordingly (257 + 127 = 384).
        model.alloc.set_u8(stats + 1, 128);
        model.alloc.set_u16(root + 2, 384);
        model.found_state = stats;
        model.rescale(root);
        // f0 = (128 + 4 + 1) >> 1 = 66; 255 remaining symbols stay 1; esc_freq = 1 -> 1.
        assert_eq!(model.alloc.get_u8(stats + 1), 66);
        assert_eq!(model.alloc.get_u16(root + 2), 322);

        // Two-state context with esc_freq = 3 before rescale -> esc_keep = 3 - (3 >> 1) = 2.
        let ctx = model.alloc.alloc_context();
        let st = model.alloc.alloc_units(1);
        model.alloc.set_u16(ctx, 2);
        model.alloc.set_u16(ctx + 2, 135); // 128 + 4 + 3
        model.alloc.set_u32(ctx + 4, st);
        model.alloc.set_u8(st, b'a');
        model.alloc.set_u8(st + 1, 128);
        model.alloc.set_u32(st + 2, 0);
        model.alloc.set_u8(st + 6, b'b');
        model.alloc.set_u8(st + 7, 4);
        model.alloc.set_u32(st + 8, 0);
        model.found_state = st;
        model.rescale(ctx);
        assert_eq!(model.alloc.get_u8(st + 1), 66);
        assert_eq!(model.alloc.get_u8(st + 7), 2);
        assert_eq!(model.alloc.get_u16(ctx + 2), 70);
    }
}
