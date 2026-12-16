use zipr_core::{Result, ZiprError};

/// Read a RAR5 variable-length integer (7 payload bits per byte, MSB continuation bit).
pub fn read_vint(data: &[u8], pos: &mut usize) -> Result<u64> {
    let mut val = 0u64;
    for shift in (0..70).step_by(7) {
        let b = *data
            .get(*pos)
            .ok_or_else(|| ZiprError::CorruptHeader("unexpected EOF in RAR5 vint".into()))?;
        *pos += 1;
        val |= ((b & 0x7F) as u64) << shift;
        if (b & 0x80) == 0 {
            return Ok(val);
        }
    }
    Err(ZiprError::CorruptHeader("RAR5 vint overflow".into()))
}

/// MSB-first bitstream reader used by clean-room RAR5/RAR4 Huffman + LZSS decompression.
pub struct BitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_buf: u64,
    bit_count: u8,
}

impl<'a> BitReader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            byte_pos: 0,
            bit_buf: 0,
            bit_count: 0,
        }
    }

    #[inline(always)]
    fn refill(&mut self) {
        if self.bit_count <= 32 && self.byte_pos + 4 <= self.data.len() {
            let chunk = u32::from_be_bytes([
                self.data[self.byte_pos],
                self.data[self.byte_pos + 1],
                self.data[self.byte_pos + 2],
                self.data[self.byte_pos + 3],
            ]);
            self.bit_buf = (self.bit_buf << 32) | (chunk as u64);
            self.byte_pos += 4;
            self.bit_count += 32;
        }
        while self.bit_count <= 56 && self.byte_pos < self.data.len() {
            self.bit_buf = (self.bit_buf << 8) | (self.data[self.byte_pos] as u64);
            self.byte_pos += 1;
            self.bit_count += 8;
        }
    }

    #[inline]
    pub fn peek_bits(&mut self, n: u8) -> u32 {
        if n == 0 {
            return 0;
        }
        self.refill();
        if self.bit_count < n {
            let missing = n - self.bit_count;
            return ((self.bit_buf << missing) & ((1u64 << n) - 1)) as u32;
        }
        ((self.bit_buf >> (self.bit_count - n)) & ((1u64 << n) - 1)) as u32
    }

    #[inline]
    pub fn skip_bits(&mut self, n: u8) {
        if n == 0 {
            return;
        }
        if self.bit_count >= n {
            self.bit_count -= n;
            if self.bit_count == 0 {
                self.bit_buf = 0;
            } else {
                self.bit_buf &= (1u64 << self.bit_count) - 1;
            }
        } else {
            self.bit_count = 0;
            self.bit_buf = 0;
        }
    }

    #[inline]
    pub fn read_bits(&mut self, n: u8) -> Result<u32> {
        if n == 0 {
            return Ok(0);
        }
        self.refill();
        if self.bit_count < n {
            return Err(ZiprError::Codec {
                codec: "RAR-Bitstream".into(),
                message: "unexpected end of compressed bitstream".into(),
            });
        }
        let val = self.peek_bits(n);
        self.skip_bits(n);
        Ok(val)
    }

    pub fn align_byte(&mut self) {
        let drop = self.bit_count & 7;
        self.skip_bits(drop);
    }

    pub fn bytes_consumed(&self) -> usize {
        self.byte_pos.saturating_sub((self.bit_count / 8) as usize)
    }

    #[inline(always)]
    pub fn bit_position(&self) -> usize {
        (self.byte_pos * 8).saturating_sub(self.bit_count as usize)
    }
}

const QUICK_BITS: u8 = 11;
const QUICK_SIZE: usize = 1 << QUICK_BITS;

/// Canonical prefix Huffman table supporting up to 15-bit code lengths.
#[derive(Clone)]
pub struct HuffTable {
    max_len: u8,
    min_code: [u32; 16],
    max_code: [i64; 16],
    val_ptr: [usize; 16],
    symbols: Vec<u16>,
    quick_sym: [u16; QUICK_SIZE],
    quick_len: [u8; QUICK_SIZE],
}

impl HuffTable {
    pub fn from_lengths(lengths: &[u8]) -> Result<Self> {
        let mut counts = [0u32; 16];
        let mut max_len = 0u8;
        for &len in lengths {
            if len > 15 {
                return Err(ZiprError::Codec {
                    codec: "RAR-Huffman".into(),
                    message: format!("Huffman length {len} exceeds 15"),
                });
            }
            if len > 0 {
                counts[len as usize] += 1;
                max_len = max_len.max(len);
            }
        }

        let mut next_code = [0u32; 16];
        let mut code = 0u32;
        for bits in 1..=15 {
            code = (code + counts[bits - 1]) << 1;
            next_code[bits] = code;
        }

        let mut min_code = [0u32; 16];
        let mut max_code = [-1i64; 16];
        let mut val_ptr = [0usize; 16];
        let total_syms: usize = counts.iter().skip(1).map(|&c| c as usize).sum();
        let mut symbols = vec![0u16; total_syms];

        let mut offset = 0usize;
        let mut c = 0u32;
        for bits in 1..=15 {
            val_ptr[bits] = offset;
            min_code[bits] = c;
            if counts[bits] > 0 {
                max_code[bits] = (c + counts[bits] - 1) as i64;
                offset += counts[bits] as usize;
            }
            c = (c + counts[bits]) << 1;
        }

        let mut cursors = val_ptr;
        let mut sym_codes = vec![(0u32, 0u8); lengths.len()];
        for (sym, &len) in lengths.iter().enumerate() {
            if len > 0 {
                let l = len as usize;
                let idx = cursors[l];
                symbols[idx] = sym as u16;
                cursors[l] += 1;
                sym_codes[sym] = (next_code[l], len);
                next_code[l] += 1;
            }
        }

        let mut quick_sym = [0u16; QUICK_SIZE];
        let mut quick_len = [0u8; QUICK_SIZE];
        for (sym, &(scode, len)) in sym_codes.iter().enumerate() {
            if len > 0 && len <= QUICK_BITS {
                let shift = QUICK_BITS - len;
                let base = (scode as usize) << shift;
                let fill = 1usize << shift;
                for i in 0..fill {
                    quick_sym[base + i] = sym as u16;
                    quick_len[base + i] = len;
                }
            }
        }

        Ok(Self {
            max_len,
            min_code,
            max_code,
            val_ptr,
            symbols,
            quick_sym,
            quick_len,
        })
    }

    #[inline(always)]
    pub fn decode(&self, br: &mut BitReader<'_>) -> Result<u16> {
        if self.max_len == 0 {
            return Err(ZiprError::Codec {
                codec: "RAR-Huffman".into(),
                message: "empty Huffman table".into(),
            });
        }
        let peek = br.peek_bits(QUICK_BITS) as usize;
        let qlen = self.quick_len[peek];
        if qlen != 0 {
            br.skip_bits(qlen);
            return Ok(self.quick_sym[peek]);
        }

        let mut code = 0i64;
        for len in 1..=self.max_len as usize {
            code = (code << 1) | (br.read_bits(1)? as i64);
            if code <= self.max_code[len] {
                let idx = self.val_ptr[len] + (code - self.min_code[len] as i64) as usize;
                return self.symbols.get(idx).copied().ok_or_else(|| ZiprError::Codec {
                    codec: "RAR-Huffman".into(),
                    message: "symbol index out of range".into(),
                });
            }
        }
        Err(ZiprError::Codec {
            codec: "RAR-Huffman".into(),
            message: "invalid Huffman code in RAR stream".into(),
        })
    }
}
