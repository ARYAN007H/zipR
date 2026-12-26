use zipr_core::{Result, ZiprError};

/// Read a RAR5 variable-length integer (7 payload bits per byte, MSB continuation bit).
pub fn read_vint(data: &[u8], pos: &mut usize) -> Result<u64> {
    let mut val = 0u64;
    for shift in (0..70).step_by(7) {
        let b = *data
            .get(*pos)
            .ok_or_else(|| ZiprError::CorruptHeader("unexpected EOF in RAR5 vint".into()))?;
        *pos += 1;
        if shift == 63 && (b & 0x7F) > 1 {
            return Err(ZiprError::CorruptHeader("RAR5 vint overflow".into()));
        }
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

    #[inline(always)]
    pub fn ensure(&mut self, n: u8) {
        if self.bit_count < n {
            self.refill();
        }
    }

    #[inline(always)]
    pub fn peek_bits(&mut self, n: u8) -> u32 {
        if n == 0 || n > 32 {
            return 0;
        }
        if self.bit_count < n {
            self.refill();
            if self.bit_count < n {
                let missing = n - self.bit_count;
                return ((self.bit_buf << missing) & ((1u64 << n) - 1)) as u32;
            }
        }
        ((self.bit_buf >> (self.bit_count - n)) & ((1u64 << n) - 1)) as u32
    }

    #[inline(always)]
    pub fn skip_bits(&mut self, n: u8) {
        if self.bit_count >= n {
            self.bit_count -= n;
        } else {
            self.bit_count = 0;
            self.bit_buf = 0;
        }
    }

    #[inline(always)]
    pub fn read_bits(&mut self, n: u8) -> Result<u32> {
        if n == 0 {
            return Ok(0);
        }
        if n > 32 {
            return Err(ZiprError::Codec {
                codec: "RAR-Bitstream".into(),
                message: "bit read width exceeds 32 bits".into(),
            });
        }
        if self.bit_count < n {
            self.refill();
            if self.bit_count < n {
                return Err(ZiprError::Codec {
                    codec: "RAR-Bitstream".into(),
                    message: "unexpected end of compressed bitstream".into(),
                });
            }
        }
        let val = ((self.bit_buf >> (self.bit_count - n)) & ((1u64 << n) - 1)) as u32;
        self.bit_count -= n;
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
        self.byte_pos
            .saturating_mul(8)
            .saturating_sub(self.bit_count as usize)
    }
}

const QUICK_BITS: u8 = 11;
const QUICK_SIZE: usize = 1 << QUICK_BITS;
const QUICK_MASK: u64 = (QUICK_SIZE as u64) - 1;

/// Canonical prefix Huffman table supporting up to 15-bit code lengths.
#[derive(Clone)]
pub struct HuffTable {
    max_len: u8,
    min_code: [u32; 16],
    max_code: [i64; 16],
    val_ptr: [usize; 16],
    symbols: Vec<u16>,
    /// Packed `(code_len << 16) | symbol`; 0 means > QUICK_BITS slow path.
    quick: [u32; QUICK_SIZE],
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

        let total_syms: usize = counts.iter().skip(1).map(|&c| c as usize).sum();
        if total_syms > 0 {
            let mut left = 1i64 << 15;
            for bits in 1..=15 {
                left -= (counts[bits] as i64) << (15 - bits);
                if left < 0 {
                    return Err(ZiprError::Codec {
                        codec: "RAR-Huffman".into(),
                        message: "over-subscribed Huffman code lengths".into(),
                    });
                }
            }
        }

        let mut next_code = [0u32; 16];
        let mut code = 0u32;
        for bits in 1..=15 {
            code = code.saturating_add(counts[bits - 1]) << 1;
            next_code[bits] = code;
        }

        let mut min_code = [0u32; 16];
        let mut max_code = [-1i64; 16];
        let mut val_ptr = [0usize; 16];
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
            c = c.saturating_add(counts[bits]) << 1;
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
                next_code[l] = next_code[l].saturating_add(1);
            }
        }

        let mut quick = [0u32; QUICK_SIZE];
        for (sym, &(scode, len)) in sym_codes.iter().enumerate() {
            if len > 0 && len <= QUICK_BITS {
                let shift = QUICK_BITS - len;
                let base = (scode as usize) << shift;
                let fill = 1usize << shift;
                let end = base.saturating_add(fill);
                if end > QUICK_SIZE {
                    return Err(ZiprError::Codec {
                        codec: "RAR-Huffman".into(),
                        message: "Huffman quick-table index overflow".into(),
                    });
                }
                let packed = ((len as u32) << 16) | (sym as u32);
                quick[base..end].fill(packed);
            }
        }

        Ok(Self {
            max_len,
            min_code,
            max_code,
            val_ptr,
            symbols,
            quick,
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
        br.ensure(15);
        if br.bit_count >= QUICK_BITS {
            let peek = ((br.bit_buf >> (br.bit_count - QUICK_BITS)) & QUICK_MASK) as usize;
            let q = self.quick[peek];
            if q != 0 {
                br.bit_count -= (q >> 16) as u8;
                return Ok(q as u16);
            }
            // Slow path (12..=15 bit codes) directly from buffered register when bits suffice
            if br.bit_count >= self.max_len {
                let mut code = ((br.bit_buf >> (br.bit_count - QUICK_BITS)) & QUICK_MASK) as i64;
                for len in (QUICK_BITS as usize + 1)..=self.max_len as usize {
                    let bit = ((br.bit_buf >> (br.bit_count - len as u8)) & 1) as i64;
                    code = (code << 1) | bit;
                    if code <= self.max_code[len] {
                        br.bit_count -= len as u8;
                        let idx = self.val_ptr[len] + (code - self.min_code[len] as i64) as usize;
                        return self.symbols.get(idx).copied().ok_or_else(|| ZiprError::Codec {
                            codec: "RAR-Huffman".into(),
                            message: "symbol index out of range".into(),
                        });
                    }
                }
            }
        } else {
            let peek = br.peek_bits(QUICK_BITS) as usize;
            let q = self.quick[peek];
            if q != 0 {
                let len = (q >> 16) as u8;
                if len <= br.bit_count {
                    br.skip_bits(len);
                    return Ok(q as u16);
                }
            }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_oversubscribed_huffman_tree_without_panic() {
        // Three symbols of length 1 cannot form a valid prefix code (sum = 3/2 > 1).
        assert!(HuffTable::from_lengths(&[1, 1, 1]).is_err());
        // Empty table remains allowed for unused RAR5 sub-tables.
        assert!(HuffTable::from_lengths(&[0, 0, 0]).is_ok());
    }

    #[test]
    fn huffman_quick_table_rejects_eof_phantom_zero_bits() {
        // Canonical codes: sym 3 = 0 (len 1), sym 1 = 10 (len 2), sym 2 = 11 (len 2).
        let tbl = HuffTable::from_lengths(&[0, 2, 2, 1]).unwrap();

        // Empty stream must error instead of matching code 0 from zero-padding.
        let mut empty = BitReader::new(&[]);
        assert!(matches!(tbl.decode(&mut empty), Err(ZiprError::Codec { .. })));

        // Single remaining bit `1` cannot complete 2-bit code `10` with a phantom zero bit.
        let mut one_bit_hi = BitReader::new(&[0b0000_0001]);
        assert_eq!(one_bit_hi.read_bits(7).unwrap(), 0);
        assert!(matches!(
            tbl.decode(&mut one_bit_hi),
            Err(ZiprError::Codec { .. })
        ));

        // Single remaining bit `0` matches valid 1-bit code `0` (sym 3), then next decode EOFs.
        let mut one_bit_lo = BitReader::new(&[0b0000_0000]);
        assert_eq!(one_bit_lo.read_bits(7).unwrap(), 0);
        assert_eq!(tbl.decode(&mut one_bit_lo).unwrap(), 3);
        assert!(matches!(
            tbl.decode(&mut one_bit_lo),
            Err(ZiprError::Codec { .. })
        ));

        // Two remaining bits `10` match valid 2-bit code `10` (sym 1), then next decode EOFs.
        let mut two_bits = BitReader::new(&[0b0000_0010]);
        assert_eq!(two_bits.read_bits(6).unwrap(), 0);
        assert_eq!(tbl.decode(&mut two_bits).unwrap(), 1);
        assert!(matches!(
            tbl.decode(&mut two_bits),
            Err(ZiprError::Codec { .. })
        ));
    }

    #[test]
    fn read_vint_accepts_u64_max_and_rejects_tenth_byte_overflow() {
        let max_bytes = [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01];
        let mut pos = 0;
        assert_eq!(read_vint(&max_bytes, &mut pos).unwrap(), u64::MAX);
        assert_eq!(pos, 10);

        let overflow_bit1 = [0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02];
        pos = 0;
        assert!(matches!(
            read_vint(&overflow_bit1, &mut pos),
            Err(ZiprError::CorruptHeader(_))
        ));

        let overflow_max = [0xFF; 10];
        pos = 0;
        assert!(matches!(
            read_vint(&overflow_max, &mut pos),
            Err(ZiprError::CorruptHeader(_))
        ));

        let overflow_cont = [
            0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x81, 0x00,
        ];
        pos = 0;
        assert!(matches!(
            read_vint(&overflow_cont, &mut pos),
            Err(ZiprError::CorruptHeader(_))
        ));
    }
}
