//! LZNT1 decompression ([MS-XCA] 2.5): a line-for-line port of upstream
//! `RegistryPlugin.AppCompatFlags/Lznt1.cs` (RegistryPlugins 2026.10), which
//! the AppCompatFlags (CIT\System) plugin ships so it needs no other
//! assemblies.
//!
//! `offset` and `count` stay `i32` so the .NET arithmetic is reproduced:
//! `end = Math.Min(data.Length, offset + Math.Max(0, count))` is unchecked
//! `int` addition, so a count near `i32::MAX` wraps `end` negative and
//! nothing decodes (measured in RECmd 2026.10). Every other index is checked
//! here: where .NET would throw on a read past `data`, decoding ends and the
//! bytes already written are returned. Output never exceeds `output.len()`.

const CHUNK_SIZE: usize = 0x1000;

/// Little-endian `u16` at `pos`, or `None` past the end (.NET's
/// `BitConverter.ToUInt16` would throw).
fn u16_at(data: &[u8], pos: usize) -> Option<u16> {
    let bytes = data.get(pos..pos.checked_add(2)?)?;
    Some(u16::from_le_bytes([*bytes.first()?, *bytes.get(1)?]))
}

/// Decompresses `count` bytes of `data` from `offset` into `output`; returns
/// how many bytes were written.
pub fn decompress(data: &[u8], offset: i32, count: i32, output: &mut [u8]) -> usize {
    // .NET: `offset + Math.Max(0, count)` wraps; `data.Length` is an int.
    let data_len = i64::try_from(data.len()).unwrap_or(i64::MAX);
    let end = data_len.min(i64::from(offset.wrapping_add(count.max(0))));
    let (Ok(end), Ok(mut pos)) = (usize::try_from(end), usize::try_from(offset)) else {
        return 0;
    };
    let mut out_pos = 0usize;

    while pos.saturating_add(2) <= end {
        let Some(header) = u16_at(data, pos) else {
            return out_pos;
        };
        pos += 2;

        // a zero header ends the data
        if header == 0 {
            break;
        }

        let chunk_end = end.min(pos + usize::from(header & 0x0FFF) + 1);
        let chunk_start = out_pos;

        if header & 0x8000 == 0 {
            let length = (chunk_end - pos).min(output.len() - out_pos);
            let (Some(src), Some(dst)) = (
                data.get(pos..pos + length),
                output.get_mut(out_pos..out_pos + length),
            ) else {
                return out_pos;
            };
            dst.copy_from_slice(src);
            out_pos += length;
            pos = chunk_end;
            continue;
        }

        while pos < chunk_end && out_pos < output.len() {
            let Some(&first) = data.get(pos) else {
                return out_pos;
            };
            let mut flags = first;
            pos += 1;

            let mut bit = 0;
            while bit < 8 && pos < chunk_end && out_pos < output.len() {
                if flags & 1 == 0 {
                    let (Some(&b), Some(slot)) = (data.get(pos), output.get_mut(out_pos)) else {
                        return out_pos;
                    };
                    *slot = b;
                    out_pos += 1;
                    pos += 1;
                } else {
                    if pos + 2 > chunk_end {
                        return out_pos;
                    }

                    let Some(token) = u16_at(data, pos) else {
                        return out_pos;
                    };
                    pos += 2;

                    // the further into the chunk, the more bits the displacement has (4 to 12)
                    // (`outPos - chunkStart` stays <= 0x1000, so this ends at 4 or
                    // more; the saturation only keeps the shift total.)
                    let mut length_bits = 12u32;
                    let mut i = (out_pos - chunk_start).saturating_sub(1);
                    while i >= 0x10 {
                        length_bits = length_bits.saturating_sub(1);
                        i >>= 1;
                    }

                    let token = usize::from(token);
                    let displacement = (token >> length_bits) + 1;
                    let copy_length = (token & ((1 << length_bits) - 1)) + 3;

                    if displacement > out_pos - chunk_start {
                        return out_pos;
                    }

                    // byte by byte, as the copy can overlap what it writes
                    let mut i = 0;
                    while i < copy_length
                        && out_pos < output.len()
                        && out_pos - chunk_start < CHUNK_SIZE
                    {
                        let Some(&b) = output.get(out_pos - displacement) else {
                            return out_pos;
                        };
                        let Some(slot) = output.get_mut(out_pos) else {
                            return out_pos;
                        };
                        *slot = b;
                        out_pos += 1;
                        i += 1;
                    }
                }
                bit += 1;
                flags >>= 1;
            }
        }

        pos = chunk_end;
    }

    out_pos
}

#[cfg(test)]
mod tests {
    use super::*;
    use triage_testkit::hex::hex_to_bytes;

    fn dec(hex: &str, out_len: usize) -> Vec<u8> {
        let data = hex_to_bytes(hex);
        let mut out = vec![0u8; out_len];
        let n = decompress(&data, 0, data.len() as i32, &mut out);
        out.truncate(n);
        out
    }

    #[test]
    fn back_reference_overlaps() {
        assert_eq!(dec("05b0086162630c20", 18), b"abcabcabcabcabcabc");
    }

    #[test]
    fn literals_only() {
        assert_eq!(dec("08b0006162636465666768", 8), b"abcdefgh");
    }

    #[test]
    fn two_chunks() {
        assert_eq!(dec("03b00261fc0f03b002618403", 5000), vec![b'a'; 5000]);
    }

    #[test]
    fn uncompressed_chunk() {
        // header 0x3003: bit 15 clear
        assert_eq!(dec("03307778797a", 4), b"wxyz");
    }

    #[test]
    fn output_cap_truncates() {
        assert_eq!(dec("05b0086162630c20", 5), b"abcab");
    }

    #[test]
    fn displacement_before_chunk_start_stops() {
        assert_eq!(dec("02b0010000", 8), b"");
    }

    #[test]
    fn zero_header_ends() {
        assert_eq!(dec("0000", 8), b"");
    }

    #[test]
    fn count_overflow_wraps_like_dotnet() {
        // 8 framing bytes, then the 18-byte "abc…" stream; offset 8 as the plugin passes it.
        let data = hex_to_bytes("000000000000000005b0086162630c20");
        let mut out = vec![0u8; 18];
        assert_eq!(decompress(&data, 8, 0x7FFF_FFFF, &mut out), 0); // 8 + count wraps negative in .NET
        assert_eq!(decompress(&data, 8, 0x7FFF_FFF7, &mut out), 18); // 8 + count == i32::MAX, no wrap
    }
}
