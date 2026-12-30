use crate::{read_i32, read_i64, utf16_to_nul, DeletedEntry, ParseError};

/// Size of a record without the UTF-16 path (Windows 95/98/ME).
const ANSI_RECORD_SIZE: usize = 280;
/// Size of a record with the UTF-16 path (Windows NT 4 to XP/2003).
const UNICODE_RECORD_SIZE: usize = 800;

/// Parse a legacy INFO2 file (RecycleBin/Info2.cs, 2026.10): a 20-byte header
/// whose record size (offset 12) must be at least 280, then fixed-size
/// records — 280 bytes (ANSI path only) or 800 (plus a UTF-16 path); any
/// other size is walked the same way. One DeletedEntry per complete record;
/// trailing bytes too short for a record are ignored.
pub fn parse(data: &[u8]) -> Result<Vec<DeletedEntry>, ParseError> {
    if data.len() < 20 {
        return Err(ParseError::Corrupt("INFO2 header"));
    }
    let size = usize::try_from(read_i32(data, 12)?)
        .ok()
        .filter(|&s| s >= ANSI_RECORD_SIZE)
        .ok_or(ParseError::Corrupt("INFO2 record size"))?;
    let mut entries = Vec::new();
    let mut idx = 20usize;
    while let Some(rec) = idx.checked_add(size).and_then(|end| data.get(idx..end)) {
        let uni = if size >= UNICODE_RECORD_SIZE {
            utf16_to_nul(&rec[ANSI_RECORD_SIZE..UNICODE_RECORD_SIZE])
        } else {
            String::new()
        };
        // Prefer the Unicode name, fall back to ASCII when empty — matches
        // RBCmd Program.cs exactly (compatibility, not a heuristic).
        let file_name = if uni.is_empty() {
            ascii_to_nul(&rec[0..260])
        } else {
            uni
        };
        // Windows clears the first byte of the ANSI path when the file leaves
        // the Recycle Bin (restored or emptied).
        let removed = rec[0] == 0;
        // FileSize is an i32 on disk; widened to i64. Pre-Vista records >2 GiB
        // store 0xFFFFFFFF, which sign-extends to -1 — faithful to RBCmd.
        let file_size = read_i32(rec, 276)? as i64;
        let deleted_on = read_i64(rec, 268)? as u64;
        entries.push(DeletedEntry {
            file_name,
            file_size,
            deleted_on,
            removed,
        });
        idx += size;
    }
    Ok(entries)
}

/// .NET `Encoding.ASCII` up to the first NUL: every byte over 0x7F is '?'.
fn ascii_to_nul(bytes: &[u8]) -> String {
    bytes
        .iter()
        .take_while(|&&b| b != 0)
        .map(|&b| if b.is_ascii() { b as char } else { '?' })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_info2(records: &[(&str, i32, u64)]) -> Vec<u8> {
        build_info2_sized(800, records)
    }

    /// An INFO2 with `size`-byte records; the UTF-16 name is written only
    /// when the record has room for it (800 bytes).
    fn build_info2_sized(size: usize, records: &[(&str, i32, u64)]) -> Vec<u8> {
        let mut v = vec![0u8; 20];
        v[0..4].copy_from_slice(&5i32.to_le_bytes());
        v[12..16].copy_from_slice(&(size as i32).to_le_bytes());
        for (name, file_size, ft) in records {
            let mut rec = vec![0u8; size];
            let asc = name.as_bytes();
            let n = asc.len().min(259);
            rec[..n].copy_from_slice(&asc[..n]);
            rec[268..276].copy_from_slice(&ft.to_le_bytes());
            rec[276..280].copy_from_slice(&file_size.to_le_bytes());
            if size >= 800 {
                for (i, u) in name.encode_utf16().enumerate() {
                    let off = 280 + i * 2;
                    if off + 2 <= 800 {
                        rec[off..off + 2].copy_from_slice(&u.to_le_bytes());
                    }
                }
            }
            v.extend_from_slice(&rec);
        }
        v
    }

    #[test]
    fn ansi_280_byte_records_use_the_ascii_name() {
        let raw = build_info2_sized(280, &[("C:\\a.txt", 10, 1), ("C:\\b.txt", 20, 2)]);
        let entries = parse(&raw).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].file_name, "C:\\a.txt");
        assert_eq!(entries[1].file_size, 20);
        assert!(!entries[0].removed);
    }

    #[test]
    fn a_cleared_first_byte_marks_the_record_removed() {
        let mut raw = build_info2(&[("C:\\a.txt", 10, 1), ("C:\\b.txt", 20, 2)]);
        raw[20 + 800] = 0; // second record's ANSI path
        let entries = parse(&raw).unwrap();
        assert!(!entries[0].removed);
        assert!(entries[1].removed);
        // The UTF-16 path survives, so the name is still known.
        assert_eq!(entries[1].file_name, "C:\\b.txt");

        let mut ansi = build_info2_sized(280, &[("C:\\a.txt", 10, 1)]);
        ansi[20] = 0;
        let entries = parse(&ansi).unwrap();
        assert!(entries[0].removed);
        assert_eq!(entries[0].file_name, "");
    }

    #[test]
    fn a_record_size_below_280_is_an_error() {
        let raw = build_info2_sized(279, &[]);
        assert!(parse(&raw).is_err());
        let mut negative = build_info2_sized(280, &[]);
        negative[12..16].copy_from_slice(&(-1i32).to_le_bytes());
        assert!(parse(&negative).is_err());
    }

    #[test]
    fn an_unexpected_record_size_is_still_walked() {
        let raw = build_info2_sized(500, &[("C:\\a.txt", 10, 1), ("C:\\b.txt", 20, 2)]);
        let entries = parse(&raw).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[1].file_name, "C:\\b.txt");
    }

    #[test]
    fn a_huge_record_size_yields_no_records_without_panicking() {
        let mut raw = build_info2(&[("C:\\a.txt", 10, 1)]);
        raw[12..16].copy_from_slice(&i32::MAX.to_le_bytes());
        assert!(parse(&raw).unwrap().is_empty());
    }

    #[test]
    fn non_ascii_ansi_bytes_decode_as_question_marks() {
        // .NET Encoding.ASCII replaces every byte over 0x7F with '?'.
        let mut raw = build_info2_sized(280, &[("C:\\x.txt", 1, 1)]);
        raw[20 + 3] = 0xE9;
        assert_eq!(parse(&raw).unwrap()[0].file_name, "C:\\?.txt");
    }

    #[test]
    fn parses_synthetic_info2() {
        let raw = build_info2(&[
            ("C:\\a.txt", 10, 133_000_000_000_000_000),
            ("C:\\b.txt", 20, 133_000_000_000_000_001),
        ]);
        let entries = parse(&raw).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].file_name, "C:\\a.txt");
        assert_eq!(entries[0].file_size, 10);
        assert_eq!(entries[0].deleted_on, 133_000_000_000_000_000);
        assert_eq!(entries[1].file_size, 20);
    }

    #[test]
    fn short_header_is_error_not_panic() {
        assert!(parse(b"tiny").is_err());
    }

    #[test]
    fn trailing_partial_record_is_ignored() {
        let mut raw = build_info2(&[("C:\\a.txt", 10, 133_000_000_000_000_000)]);
        raw.extend_from_slice(&[0u8; 100]);
        let entries = parse(&raw).unwrap();
        assert_eq!(entries.len(), 1);
    }
}
