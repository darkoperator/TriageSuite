//! .NET text behaviour the upstream plugins rely on, reproduced exactly:
//! `Encoding.Unicode.GetString`, code page 1252, `int.TryParse`/`long.TryParse` under
//! `NumberStyles.Integer` with invariant digits, and `DateTimeOffset.ToString()`
//! under en-US.

use chrono::{DateTime, Utc};

/// `Encoding.Unicode.GetString(raw)`: UTF-16LE, where an unpaired surrogate
/// and an odd trailing byte each become U+FFFD.
pub fn utf16le_lossy(raw: &[u8]) -> String {
    let (pairs, tail) = raw.as_chunks::<2>();
    let units: Vec<u16> = pairs.iter().map(|&p| u16::from_le_bytes(p)).collect();
    let mut s = String::from_utf16_lossy(&units);
    if !tail.is_empty() {
        s.push(char::REPLACEMENT_CHARACTER);
    }
    s
}

/// `Encoding.Unicode.GetString(bytes, index, count)`: [`utf16le_lossy`] of
/// that range, or `None` where .NET throws (a negative index or count, or a
/// range past the end).
pub fn unicode_get_string(bytes: &[u8], index: i32, count: i32) -> Option<String> {
    let start = usize::try_from(index).ok()?;
    let len = usize::try_from(count).ok()?;
    Some(utf16le_lossy(bytes.get(start..start.checked_add(len)?)?))
}

/// `BitConverter.ToInt32(bytes, offset)`: little-endian, or `None` where
/// .NET throws (a negative offset, or fewer than four bytes left).
pub fn bitconverter_i32(bytes: &[u8], offset: i32) -> Option<i32> {
    let start = usize::try_from(offset).ok()?;
    let b: [u8; 4] = bytes.get(start..start.checked_add(4)?)?.try_into().ok()?;
    Some(i32::from_le_bytes(b))
}

/// `CodePagesEncodingProvider.Instance.GetEncoding(1252).GetString(raw)`:
/// single-byte, NULs kept. The five bytes cp1252 leaves undefined (0x81,
/// 0x8D, 0x8F, 0x90, 0x9D) map to the C1 control of the same value, as .NET
/// does (measured).
pub fn cp1252(raw: &[u8]) -> String {
    encoding_rs::WINDOWS_1252
        .decode_without_bom_handling(raw)
        .0
        .into_owned()
}

/// `int.TryParse(s, NumberStyles.Integer, …)`; see [`parse_i64`].
pub fn parse_i32(s: &str) -> Option<i32> {
    parse_i64(s).and_then(|n| i32::try_from(n).ok())
}

/// `long.TryParse(s, NumberStyles.Integer, …)`: surrounding .NET white space
/// (`' '`, `\t`, `\n`, `\x0B`, `\x0C`, `\r`) is trimmed, then one optional
/// leading `+` or `-`, then one or more ASCII digits, range-checked.
pub fn parse_i64(s: &str) -> Option<i64> {
    let t = s.trim_matches(|c| matches!(c, ' ' | '\t' | '\n' | '\x0B' | '\x0C' | '\r'));
    let (negative, digits) = match t.as_bytes().first() {
        Some(b'-') => (true, t.get(1..)?),
        Some(b'+') => (false, t.get(1..)?),
        _ => (false, t),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    // Accumulate on the negative side, which can hold i64::MIN.
    let mut n: i64 = 0;
    for b in digits.bytes() {
        n = n.checked_mul(10)?.checked_sub(i64::from(b - b'0'))?;
    }
    if negative {
        Some(n)
    } else {
        n.checked_neg()
    }
}

/// `DateTimeOffset.ToString()` under en-US for a UTC instant:
/// `M/d/yyyy h:mm:ss tt +00:00`. ICU's en-US long-time pattern puts U+202F
/// NARROW NO-BREAK SPACE before `tt`, and RECmd 2026.10 emits it (measured:
/// `basic__NTUSER.DAT__exec_plugin_RecentApps.csv`, bytes `e2 80 af`).
pub fn en_us_offset_string(dt: DateTime<Utc>) -> String {
    dt.format("%-m/%-d/%Y %-I:%M:%S\u{202F}%p +00:00")
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn utf16le_odd_tail_is_replacement() {
        assert_eq!(utf16le_lossy(b"A\0B"), "A\u{FFFD}");
    }

    #[test]
    fn utf16le_unpaired_surrogates_are_replacement() {
        // high surrogate then 'A', lone low surrogate, then a valid pair.
        let raw = [0x00, 0xD8, b'A', 0, 0x00, 0xDC, 0x3D, 0xD8, 0x00, 0xDE];
        assert_eq!(utf16le_lossy(&raw), "\u{FFFD}A\u{FFFD}\u{1F600}");
        assert_eq!(utf16le_lossy(b""), "");
    }

    #[test]
    fn cp1252_matches_dotnet_codepages_provider() {
        assert_eq!(
            cp1252(&[0x80, 0x81, 0x8D, 0x8F, 0x90, 0x9D, 0x9F, 0x41, 0xE9]),
            "\u{20AC}\u{81}\u{8D}\u{8F}\u{90}\u{9D}\u{178}A\u{E9}"
        );
        assert_eq!(cp1252(&[0x00, 0x41]), "\u{0}A");
    }

    #[test]
    fn parse_i32_dotnet_integer_style() {
        assert_eq!(parse_i32(" +7 "), Some(7));
        assert_eq!(parse_i32("-1"), Some(-1));
        assert_eq!(parse_i32("2147483648"), None);
        assert_eq!(parse_i32(""), None);
        assert_eq!(parse_i32("1.0"), None);
    }

    #[test]
    fn parse_i64_edges() {
        assert_eq!(
            parse_i64("\t\r\n\x0B\x0C-9223372036854775808 "),
            Some(i64::MIN)
        );
        assert_eq!(parse_i64("9223372036854775807"), Some(i64::MAX));
        assert_eq!(parse_i64("9223372036854775808"), None);
        assert_eq!(parse_i64("-9223372036854775809"), None);
        assert_eq!(parse_i64("007"), Some(7));
        for bad in [
            "+", "-", " ", "+-1", "--1", "1 2", "\u{A0}1", "\u{0661}", "1_0", "0x10",
        ] {
            assert_eq!(parse_i64(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn en_us_offset_string_matches_dotnet() {
        let t = |s: &str| s.parse::<DateTime<Utc>>().unwrap();
        assert_eq!(
            en_us_offset_string(t("2024-01-17T21:20:05Z")),
            "1/17/2024 9:20:05\u{202F}PM +00:00"
        );
        assert_eq!(
            en_us_offset_string(t("2024-01-18T00:00:00Z")),
            "1/18/2024 12:00:00\u{202F}AM +00:00"
        );
        assert_eq!(
            en_us_offset_string(Utc.with_ymd_and_hms(2024, 12, 5, 12, 3, 9).unwrap()),
            "12/5/2024 12:03:09\u{202F}PM +00:00"
        );
        // yyyy pads a short year to four digits.
        assert_eq!(
            en_us_offset_string(Utc.with_ymd_and_hms(601, 1, 2, 3, 4, 5).unwrap()),
            "1/2/0601 3:04:05\u{202F}AM +00:00"
        );
    }
}
