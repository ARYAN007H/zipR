use zipr_core::{Result, ZiprError};

/// Reverse x86 BCJ (Branch/Call/Jump) relative-to-absolute address filter (7-Zip / XZ BCJ x86).
pub fn decode_bcj_x86(data: &mut [u8], ip_start: u32) {
    if data.len() < 5 {
        return;
    }
    const MASK_TO_ALLOWED_STATUS: [bool; 8] = [true, true, true, false, true, false, false, false];
    const MASK_TO_BIT_NUMBER: [u8; 8] = [0, 1, 2, 2, 3, 3, 3, 3];
    let mut prev_mask: u32 = 0;
    let mut i = 0usize;
    let limit = data.len() - 4;
    while i < limit {
        let b = data[i];
        if b == 0xE8 || b == 0xE9 {
            let msb = data[i + 4];
            if (msb == 0x00 || msb == 0xFF) && MASK_TO_ALLOWED_STATUS[(prev_mask & 0x7) as usize] {
                let mut src = u32::from_le_bytes([data[i + 1], data[i + 2], data[i + 3], msb]);
                let ip = ip_start.wrapping_add(i as u32).wrapping_add(5);
                let mut dest: u32;
                loop {
                    dest = src.wrapping_sub(ip);
                    if prev_mask == 0 {
                        break;
                    }
                    let bit = MASK_TO_BIT_NUMBER[(prev_mask & 0x7) as usize];
                    let check_byte = (dest >> (24 - (bit * 8))) as u8;
                    if check_byte != 0x00 && check_byte != 0xFF {
                        break;
                    }
                    src = dest ^ ((1u32 << (32 - (bit * 8))).wrapping_sub(1));
                }
                let out = dest.to_le_bytes();
                data[i + 1..i + 5].copy_from_slice(&out);
                prev_mask = 0;
                i += 5;
                continue;
            }
            prev_mask = (prev_mask << 1) | 1;
            if prev_mask > 0xFF {
                prev_mask &= 0xFF;
            }
            i += 1;
            continue;
        }
        prev_mask = (prev_mask << 1) | 1;
        if prev_mask > 0xFF {
            prev_mask &= 0xFF;
        }
        i += 1;
    }
}

/// Reverse ARM64 (AArch64) BL instruction BCJ filter.
pub fn decode_bcj_arm64(data: &mut [u8], ip_start: u32) {
    let mut i = 0usize;
    while i + 4 <= data.len() {
        let val = u32::from_le_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]);
        if (val & 0xFC00_0000) == 0x9400_0000 {
            let pc = (ip_start.wrapping_add(i as u32)) >> 2;
            let imm26 = val & 0x03FF_FFFF;
            let fixed = imm26.wrapping_sub(pc) & 0x03FF_FFFF;
            let out = (0x9400_0000 | fixed).to_le_bytes();
            data[i..i + 4].copy_from_slice(&out);
        }
        i += 4;
    }
}

/// Reverse ARM (32-bit BL) BCJ filter.
pub fn decode_bcj_arm(data: &mut [u8], ip_start: u32) {
    let mut i = 0usize;
    while i + 4 <= data.len() {
        if data[i + 3] == 0xEB {
            let val =
                ((data[i] as u32) | ((data[i + 1] as u32) << 8) | ((data[i + 2] as u32) << 16))
                    << 2;
            let dest = val.wrapping_sub(ip_start.wrapping_add(i as u32).wrapping_add(8));
            let shifted = dest >> 2;
            data[i] = (shifted & 0xFF) as u8;
            data[i + 1] = ((shifted >> 8) & 0xFF) as u8;
            data[i + 2] = ((shifted >> 16) & 0xFF) as u8;
        }
        i += 4;
    }
}

/// Reverse byte-delta filter with configurable distance (1..=256).
pub fn decode_delta(data: &mut [u8], distance: usize) {
    let dist = distance.clamp(1, 256);
    if data.len() <= dist {
        return;
    }
    let mut state = [0u8; 256];
    for (idx, byte) in data.iter_mut().enumerate() {
        let slot = idx % dist;
        let val = byte.wrapping_add(state[slot]);
        *byte = val;
        state[slot] = val;
    }
}

/// Reverse RAR5 channel-planar byte-delta filter (`FILTER_DELTA`, type 0).
///
/// Per the RAR5 specification (`unrar/unpack50.cpp`), input bytes are grouped by channel
/// (all samples for channel 0, then channel 1, etc.) and each sample is decoded with
/// negative cumulative subtraction: `prev = prev.wrapping_sub(src[src_pos]); dst[dest_pos] = prev`.
pub fn decode_rar5_delta(data: &mut [u8], channels: usize) {
    let ch = channels.clamp(1, 32);
    let len = data.len();
    if len == 0 {
        return;
    }
    let src = data.to_vec();
    let mut src_pos = 0usize;
    for cur_ch in 0..ch {
        let mut prev = 0u8;
        let mut dest_pos = cur_ch;
        while dest_pos < len {
            prev = prev.wrapping_sub(src[src_pos]);
            data[dest_pos] = prev;
            src_pos += 1;
            dest_pos += ch;
        }
    }
}

/// Reverse RAR5 x86 E8 (`FILTER_E8`, type 1, `handle_e9 = false`) and
/// E8E9 (`FILTER_E8E9`, type 2, `handle_e9 = true`) call/jump address filters.
///
/// Uses RAR5's 16 MiB (`0x0100_0000`) wraparound transform (`unrar/unpack50.cpp`).
pub fn decode_rar5_e8(data: &mut [u8], file_offset: u64, handle_e9: bool) {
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
            let offset = (file_offset.wrapping_add(cur_pos as u64) as u32) & (FILE_SIZE - 1);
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

/// Reverse RAR5 32-bit ARM BL instruction filter (`FILTER_ARM`, type 3).
///
/// Per `unrar/unpack50.cpp`, subtracts `(file_offset + cur_pos) / 4` directly from the
/// 24-bit little-endian branch immediate on `0xEB` instructions (no +8 PC bias).
pub fn decode_rar5_arm(data: &mut [u8], file_offset: u64) {
    let mut cur_pos = 0usize;
    while cur_pos + 4 <= data.len() {
        if data[cur_pos + 3] == 0xEB {
            let orig = (data[cur_pos] as u32)
                | ((data[cur_pos + 1] as u32) << 8)
                | ((data[cur_pos + 2] as u32) << 16);
            let delta = (file_offset.wrapping_add(cur_pos as u64) >> 2) as u32;
            let fixed = orig.wrapping_sub(delta);
            data[cur_pos] = (fixed & 0xFF) as u8;
            data[cur_pos + 1] = ((fixed >> 8) & 0xFF) as u8;
            data[cur_pos + 2] = ((fixed >> 16) & 0xFF) as u8;
        }
        cur_pos += 4;
    }
}

/// Decode Unix `.Z` LZW compressed stream (magic `0x1F 0x9D`).
pub fn decode_unix_compress_z(input: &[u8]) -> Result<Vec<u8>> {
    if input.len() < 3 || input[0] != 0x1F || input[1] != 0x9D {
        return Err(ZiprError::Codec {
            codec: "LZW(.Z)".into(),
            message: "invalid .Z magic bytes".into(),
        });
    }
    let flags = input[2];
    let max_bits = (flags & 0x1F) as u32;
    let block_mode = (flags & 0x80) != 0;
    if !(9..=16).contains(&max_bits) {
        return Err(ZiprError::Codec {
            codec: "LZW(.Z)".into(),
            message: format!("unsupported max bits {max_bits}"),
        });
    }

    let data = &input[3..];
    if data.is_empty() {
        return Ok(Vec::new());
    }

    let max_code = 1usize << max_bits;
    let mut prefix: Vec<u16> = vec![0; max_code];
    let mut suffix: Vec<u8> = vec![0; max_code];
    for i in 0..256 {
        suffix[i] = i as u8;
    }

    let mut n_bits = 9u32;
    let mut free_ent = if block_mode { 257usize } else { 256usize };
    let mut bit_pos = 0usize;
    let total_bits = data.len().checked_mul(8).ok_or_else(|| ZiprError::Codec {
        codec: "LZW(.Z)".into(),
        message: "input size overflow".into(),
    })?;

    let read_code = |bit_pos: &mut usize, bits: u32| -> Option<usize> {
        let end_bit = (*bit_pos).checked_add(bits as usize)?;
        if end_bit > total_bits {
            return None;
        }
        let mut val = 0usize;
        for b in 0..bits {
            let pos = *bit_pos + b as usize;
            let byte_idx = pos >> 3;
            let bit_idx = pos & 7;
            if (data[byte_idx] >> bit_idx) & 1 != 0 {
                val |= 1usize << b;
            }
        }
        *bit_pos = end_bit;
        Some(val)
    };

    let Some(first_code) = read_code(&mut bit_pos, n_bits) else {
        return Ok(Vec::new());
    };
    if first_code >= 256 {
        return Err(ZiprError::Codec {
            codec: "LZW(.Z)".into(),
            message: "corrupt first LZW code".into(),
        });
    }

    let mut old_code = first_code;
    let mut fin_char = first_code as u8;
    let mut out = vec![fin_char];
    let mut stack = Vec::with_capacity(4096);
    let mut max_for_bits = (1usize << n_bits) - 1;
    let mut bits_consumed_in_block = n_bits as usize;

    while let Some(code) = read_code(&mut bit_pos, n_bits) {
        bits_consumed_in_block += n_bits as usize;
        if block_mode && code == 256 {
            // Skip alignment bits up to 8*n_bits boundary
            let group_bits = (n_bits as usize) * 8;
            let rem = bits_consumed_in_block % group_bits;
            if rem != 0 {
                bit_pos = bit_pos.saturating_add(group_bits - rem);
            }
            free_ent = 257;
            n_bits = 9;
            max_for_bits = (1usize << n_bits) - 1;
            bits_consumed_in_block = 0;
            let Some(next) = read_code(&mut bit_pos, n_bits) else {
                break;
            };
            bits_consumed_in_block += n_bits as usize;
            if next >= 256 {
                break;
            }
            old_code = next;
            fin_char = next as u8;
            out.push(fin_char);
            continue;
        }

        let in_code = code;
        let mut cur = code;
        stack.clear();
        if cur >= free_ent {
            if cur > free_ent {
                return Err(ZiprError::Codec {
                    codec: "LZW(.Z)".into(),
                    message: format!("invalid LZW code {cur} >= {free_ent}"),
                });
            }
            stack.push(fin_char);
            cur = old_code;
        }
        while cur >= 256 {
            if cur >= max_code {
                return Err(ZiprError::Codec {
                    codec: "LZW(.Z)".into(),
                    message: "LZW dictionary overflow".into(),
                });
            }
            stack.push(suffix[cur]);
            cur = prefix[cur] as usize;
        }
        fin_char = cur as u8;
        stack.push(fin_char);
        if out.len().saturating_add(stack.len()) > crate::codecs::MAX_DECOMPRESS_LIMIT {
            return Err(ZiprError::Codec {
                codec: "LZW(.Z)".into(),
                message: "decompressed output exceeds safety limit".into(),
            });
        }
        for &b in stack.iter().rev() {
            out.push(b);
        }

        if free_ent < max_code {
            prefix[free_ent] = old_code as u16;
            suffix[free_ent] = fin_char;
            free_ent += 1;
            if free_ent > max_for_bits && n_bits < max_bits {
                // Re-align block on bit-width bump per Unix compress spec
                let group_bits = (n_bits as usize) * 8;
                let rem = bits_consumed_in_block % group_bits;
                if rem != 0 {
                    bit_pos = bit_pos.saturating_add(group_bits - rem);
                }
                bits_consumed_in_block = 0;
                n_bits += 1;
                max_for_bits = (1usize << n_bits) - 1;
            }
        }
        old_code = in_code;
    }

    Ok(out)
}

/// Decode Microsoft MS-DOS SZDD LZSS compressed file (`SZDD\x88\xF0\x27\x33`).
pub fn decode_ms_szdd(input: &[u8]) -> Result<Vec<u8>> {
    if input.len() < 14 || &input[0..8] != b"SZDD\x88\xF0\x27\x33" {
        return Err(ZiprError::Codec {
            codec: "SZDD".into(),
            message: "invalid SZDD header".into(),
        });
    }
    if input[8] != b'A' {
        return Err(ZiprError::Codec {
            codec: "SZDD".into(),
            message: format!("unsupported SZDD mode 0x{:02x}", input[8]),
        });
    }
    let expected_len = u32::from_le_bytes([input[10], input[11], input[12], input[13]]) as usize;
    if expected_len > crate::codecs::MAX_DECOMPRESS_LIMIT {
        return Err(ZiprError::Codec {
            codec: "SZDD".into(),
            message: format!("declared output size {expected_len} exceeds safety limit"),
        });
    }
    let mut ring = [b' '; 4096];
    let mut r = 4096 - 16;
    let mut out = Vec::with_capacity(crate::codecs::bounded_prealloc(
        input.len(),
        Some(expected_len),
    ));
    let mut pos = 14usize;

    while pos < input.len() && out.len() < expected_len {
        let flags = input[pos];
        pos += 1;
        for bit in 0..8 {
            if pos >= input.len() || out.len() >= expected_len {
                break;
            }
            if (flags >> bit) & 1 != 0 {
                let b = input[pos];
                pos += 1;
                out.push(b);
                ring[r] = b;
                r = (r + 1) & 4095;
            } else {
                if pos + 1 >= input.len() {
                    break;
                }
                let lo = input[pos] as usize;
                let hi = input[pos + 1] as usize;
                pos += 2;
                let offset = lo | ((hi & 0xF0) << 4);
                let len = (hi & 0x0F) + 3;
                for k in 0..len {
                    if out.len() >= expected_len {
                        break;
                    }
                    let b = ring[(offset + k) & 4095];
                    out.push(b);
                    ring[r] = b;
                    r = (r + 1) & 4095;
                }
            }
        }
    }
    if out.len() < expected_len {
        return Err(ZiprError::CorruptHeader(format!(
            "truncated SZDD stream: expected {expected_len} bytes, got {}",
            out.len()
        )));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bcj_x86_skips_false_positive_e8_with_non_sign_extended_msb() {
        let orig = [0xE8u8, 0x11, 0x22, 0x33, 0x44, 0x90, 0x90, 0x90];
        let mut buf = orig;
        decode_bcj_x86(&mut buf, 0);
        assert_eq!(buf, orig);
    }

    #[test]
    fn szdd_rejects_oversized_and_truncated_headers() {
        let mut bad = b"SZDD\x88\xF0\x27\x33A\x00".to_vec();
        bad.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(decode_ms_szdd(&bad).is_err());

        let mut trunc = b"SZDD\x88\xF0\x27\x33A\x00".to_vec();
        trunc.extend_from_slice(&10u32.to_le_bytes());
        trunc.extend_from_slice(&[0xFF, b'a', b'b']);
        assert!(decode_ms_szdd(&trunc).is_err());
    }
}
