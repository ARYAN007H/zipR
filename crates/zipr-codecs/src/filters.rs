use zipr_core::{Result, ZiprError};

/// Reverse x86 BCJ (Branch/Call/Jump) relative-to-absolute address filter
/// (LZMA SDK `Bra86.c` `z7_BranchConvSt_X86`, `encoding = 0`).
pub fn decode_bcj_x86(data: &mut [u8], ip_start: u32) {
    if data.len() < 5 {
        return;
    }
    #[inline]
    fn need_conv_ms_byte(b: u8) -> bool {
        b.wrapping_add(1) & 0xFE == 0
    }
    #[inline]
    fn is_bcj_opcode(b: u8) -> bool {
        (b & 0xFE) == 0xE8
    }

    let lim = data.len() - 4;
    let pc = ip_start.wrapping_add(4);
    let mut mask: u32 = 0;
    let mut p: usize = 0;

    #[derive(Clone, Copy)]
    enum State {
        Start,
        CheckMask,
        MainLoop,
        Convert,
    }
    let mut state = State::Start;

    loop {
        match state {
            State::Start => {
                if p >= lim {
                    break;
                }
                p += 4;
                if is_bcj_opcode(data[p - 4]) {
                    p -= 3;
                    state = State::CheckMask;
                } else {
                    mask >>= 1;
                    if is_bcj_opcode(data[p - 3]) {
                        p -= 2;
                        state = State::CheckMask;
                    } else {
                        mask >>= 1;
                        if is_bcj_opcode(data[p - 2]) {
                            p -= 1;
                            state = State::CheckMask;
                        } else {
                            mask = 0;
                            if is_bcj_opcode(data[p - 1]) {
                                state = State::Convert;
                            } else {
                                state = State::MainLoop;
                            }
                        }
                    }
                }
            }
            State::CheckMask => {
                if mask == 0 {
                    state = State::Convert;
                    continue;
                }
                if p > lim {
                    break;
                }
                if mask > 4 || mask == 3 {
                    mask = (mask >> 1) | 4;
                    state = State::Start;
                    continue;
                }
                mask >>= 1;
                if need_conv_ms_byte(data[p + mask as usize]) {
                    mask |= 4;
                    state = State::Start;
                    continue;
                }
                let mut v = u32::from_le_bytes([data[p], data[p + 1], data[p + 2], data[p + 3]]);
                v = v.wrapping_add(1 << 24);
                if (v & 0xFE00_0000) != 0 {
                    mask |= 4;
                    state = State::Start;
                    continue;
                }
                let c = pc.wrapping_add(p as u32);
                v = v.wrapping_sub(c);
                let shift = mask << 3;
                if need_conv_ms_byte((v >> shift) as u8) {
                    v ^= (0x100u32 << shift).wrapping_sub(1);
                    v = v.wrapping_sub(c);
                }
                mask = 0;
                v = (v & ((1 << 25) - 1)).wrapping_sub(1 << 24);
                data[p..p + 4].copy_from_slice(&v.to_le_bytes());
                p += 4;
                state = State::MainLoop;
            }
            State::MainLoop => {
                if p >= lim {
                    break;
                }
                let mut found = false;
                while p < lim {
                    p += 4;
                    if is_bcj_opcode(data[p - 4]) {
                        p -= 3;
                        found = true;
                        break;
                    }
                    if is_bcj_opcode(data[p - 3]) {
                        p -= 2;
                        found = true;
                        break;
                    }
                    if is_bcj_opcode(data[p - 2]) {
                        p -= 1;
                        found = true;
                        break;
                    }
                    if is_bcj_opcode(data[p - 1]) {
                        found = true;
                        break;
                    }
                }
                if !found {
                    break;
                }
                state = State::Convert;
            }
            State::Convert => {
                if p > lim {
                    break;
                }
                let mut v = u32::from_le_bytes([data[p], data[p + 1], data[p + 2], data[p + 3]]);
                v = v.wrapping_add(1 << 24);
                if (v & 0xFE00_0000) != 0 {
                    mask |= 4;
                    state = State::Start;
                    continue;
                }
                let c = pc.wrapping_add(p as u32);
                v = v.wrapping_sub(c);
                v = (v & ((1 << 25) - 1)).wrapping_sub(1 << 24);
                data[p..p + 4].copy_from_slice(&v.to_le_bytes());
                p += 4;
                state = State::MainLoop;
            }
        }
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
        return Err(ZiprError::Codec {
            codec: "LZW(.Z)".into(),
            message: "truncated first LZW code".into(),
        });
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
                return Err(ZiprError::Codec {
                    codec: "LZW(.Z)".into(),
                    message: format!("invalid LZW code {next} after CLEAR"),
                });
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
    fn bcj_x86_terminates_and_matches_bra86_state_machine() {
        // Issue #108 P0: previously hung forever in loop when prev_mask=1, src=6, ip=6.
        let mut hang = [0x90u8, 0xE8, 0x06, 0x00, 0x00, 0x00];
        decode_bcj_x86(&mut hang, 0);
        assert_eq!(hang, [0x90, 0xE8, 0x00, 0x00, 0x00, 0x00]);

        // Three non-branch bytes must not permanently disable BCJ conversion.
        let mut after_nops = [0x90u8, 0x90, 0x90, 0xE8, 0x09, 0x00, 0x00, 0x00];
        decode_bcj_x86(&mut after_nops, 0);
        assert_eq!(after_nops, [0x90, 0x90, 0x90, 0xE8, 0x01, 0x00, 0x00, 0x00]);

        // False-positive E8 (MSB 0x44) followed by 3 NOPs must still convert later valid E8.
        let mut after_fp = [
            0xE8u8, 0x11, 0x22, 0x33, 0x44, 0x90, 0x90, 0x90, 0xE8, 0x0D, 0x00, 0x00, 0x00,
        ];
        decode_bcj_x86(&mut after_fp, 0);
        assert_eq!(&after_fp[0..5], &[0xE8, 0x11, 0x22, 0x33, 0x44]);
        assert_eq!(&after_fp[9..13], &0u32.to_le_bytes());

        // Adjacent false-positive E8 at 0 (data[4]=0x01) followed by valid E8 at 1 (c=6).
        let mut adj = [0xE8u8, 0xE8, 0x3A, 0x12, 0x01, 0x00];
        decode_bcj_x86(&mut adj, 0);
        assert_eq!(adj, [0xE8, 0xE8, 0x34, 0x12, 0x01, 0x00]);

        // CheckMask double-adjust case: false-positive E8 at 0 (data[4]=0x01), valid E8 at 1
        // with src=0x0001_0005 (c=6 -> byte 2 becomes 0x00 -> XOR + second subtract).
        let mut dbl = [0xE8u8, 0xE8, 0x05, 0x00, 0x01, 0x00];
        decode_bcj_x86(&mut dbl, 0);
        assert_eq!(dbl, [0xE8, 0xE8, 0xFA, 0xFF, 0xFE, 0x00]);

        // Adjacent E8 at 0 (MSB 0x00 -> skipped only if mask blocks it; here mask=0 converts
        // byte 0's operand [0xE8, 0x3A, 0x12, 0x00] - 5 = [0xE3, 0x3A, 0x12, 0x00]).
        let mut first_wins = [0xE8u8, 0xE8, 0x3A, 0x12, 0x00, 0x00];
        decode_bcj_x86(&mut first_wins, 0);
        assert_eq!(first_wins, [0xE8, 0xE3, 0x3A, 0x12, 0x00, 0x00]);
    }

    #[test]
    fn unix_compress_z_handles_empty_and_rejects_truncated_and_bad_clear() {
        fn pack_lzw_codes(codes: &[u16], bits: u32) -> Vec<u8> {
            let mut out = vec![0x1F, 0x9D, 0x90]; // block_mode=1, max_bits=16
            let mut acc: u64 = 0;
            let mut acc_bits: u32 = 0;
            for &c in codes {
                acc |= (c as u64) << acc_bits;
                acc_bits += bits;
                while acc_bits >= 8 {
                    out.push((acc & 0xFF) as u8);
                    acc >>= 8;
                    acc_bits -= 8;
                }
            }
            if acc_bits > 0 {
                out.push((acc & 0xFF) as u8);
            }
            out
        }

        // Genuinely empty 3-byte .Z header stays valid.
        assert_eq!(decode_unix_compress_z(&[0x1F, 0x9D, 0x90]).unwrap(), Vec::<u8>::new());

        // Truncated mid-first-code (8 bits < 9 bits) must error.
        assert!(decode_unix_compress_z(&[0x1F, 0x9D, 0x90, 0x41]).is_err());

        // Valid CLEAR followed by literal 'B' decodes to "AB" (9-bit group = 72 bits = 9 bytes).
        let mut valid_clear = pack_lzw_codes(&[b'A' as u16, 256], 9);
        while valid_clear.len() - 3 < 9 {
            valid_clear.push(0);
        }
        // Append 9-bit code 'B' (0x42) aligned to byte boundary right after 9-byte group.
        valid_clear.push(b'B');
        valid_clear.push(0);
        assert_eq!(decode_unix_compress_z(&valid_clear).unwrap(), b"AB");

        // Invalid code >= 256 immediately after CLEAR must return Err instead of Ok.
        for bad_next in [256u16, 257u16] {
            let mut bad = pack_lzw_codes(&[b'A' as u16, 256], 9);
            while bad.len() - 3 < 9 {
                bad.push(0);
            }
            bad.push((bad_next & 0xFF) as u8);
            bad.push(((bad_next >> 8) & 0x01) as u8);
            assert!(decode_unix_compress_z(&bad).is_err());
        }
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
