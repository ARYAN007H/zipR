use zipr_core::{Result, ZiprError};

/// Reverse x86 BCJ (Branch/Call/Jump) relative-to-absolute address filter (7-Zip / XZ BCJ x86).
pub fn decode_bcj_x86(data: &mut [u8], ip_start: u32) {
    if data.len() < 5 {
        return;
    }
    let mut prev_mask: u32 = 0;
    let mut i = 0usize;
    let limit = data.len() - 4;
    while i < limit {
        let b = data[i];
        if b == 0xE8 || b == 0xE9 {
            let valid = (prev_mask & 0x7) == 0
                || ((prev_mask & 0x7) == 1 && (data[i + 4] == 0x00 || data[i + 4] == 0xFF));
            if valid {
                let src = u32::from_le_bytes([data[i + 1], data[i + 2], data[i + 3], data[i + 4]]);
                let dest = src.wrapping_sub(ip_start.wrapping_add(i as u32).wrapping_add(5));
                let out = dest.to_le_bytes();
                data[i + 1..i + 5].copy_from_slice(&out);
                prev_mask = 0;
                i += 5;
                continue;
            }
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
            let val = ((data[i] as u32)
                | ((data[i + 1] as u32) << 8)
                | ((data[i + 2] as u32) << 16))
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
    let total_bits = data.len() * 8;

    let read_code = |bit_pos: &mut usize, bits: u32| -> Option<usize> {
        if *bit_pos + (bits as usize) > total_bits {
            return None;
        }
        let mut val = 0usize;
        for b in 0..bits {
            let byte_idx = (*bit_pos + b as usize) >> 3;
            let bit_idx = (*bit_pos + b as usize) & 7;
            if (data[byte_idx] >> bit_idx) & 1 != 0 {
                val |= 1usize << b;
            }
        }
        *bit_pos += bits as usize;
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
    let mut ring = [b' '; 4096];
    let mut r = 4096 - 16;
    let mut out = Vec::with_capacity(expected_len.min(64 * 1024 * 1024));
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
    Ok(out)
}
