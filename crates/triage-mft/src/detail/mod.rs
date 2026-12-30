//! MFTECmd's `--de` record detail dump (`Program.cs:2355-3036`, MFTECmd
//! 2026.10.4): the text it logs for one FILE record, line for line.
//!
//! Each function returns the lines of one part of the dump; an empty string
//! is one of upstream's `Console.WriteLine()` calls. The values are rendered
//! the way upstream's Serilog console sink renders them (template
//! `{Message:lj}` with MFTECmd's `DateTimeOffsetFormatter`):
//! - a `null` value prints `null`;
//! - a `DateTimeOffset` prints `yyyy-MM-dd HH:mm:ss.fffffff`
//!   ([`triage_core::timestamp::filetime_to_recmd_literal`]);
//! - a `[Flags]` enum prints .NET's `ToString()`, members joined by `", "`;
//! - `{x:X}` prints uppercase hex, a negative value as its two's complement
//!   in the field's own width (Rust's `{:X}` of the same signed type);
//! - a bool prints `True`/`False`;
//! - strings print raw: control bytes and the CRLF of a resident
//!   `Zone.Identifier` stream go out as they are.

mod attributes;
mod ea;
pub mod runs;

pub use attributes::attribute_lines;
pub use ea::ea_lines;

use crate::dotnet::{flags_to_string, ENTRY_FLAGS};
use crate::record::{check_filetime, utf16_dotnet, FileRecord};
use triage_core::timestamp::filetime_to_recmd_literal;

/// The two header lines of a record's dump: `Entry-seq #: …` and
/// `Reference count: …, FixUp Data Expected: …`.
///
/// `raw` is the record as read from the `$MFT`, before its fixups were
/// applied (the fixup array is read from it); `record` is its decode.
pub fn record_header_lines(raw: &[u8], record: &FileRecord) -> Vec<String> {
    let flags = dotnet_flags(
        i32::from(record.flags as i16) as u32,
        ENTRY_FLAGS,
        Some("IsFree"),
    );
    let reference_count = read_i16(raw, 0x12).unwrap_or(0);
    let (expected, actual) = fixup_data(raw);
    let pair = |i: usize| actual.get(i).map(|p| dotnet_hex(p)).unwrap_or_default();
    vec![
        format!(
            "Entry-seq #: 0x{:X}-0x{:X}, Offset: 0x{:X}, Flags: {flags}, Log seq #: 0x{:X}, \
             Base Record entry-seq: 0x{:X}-0x{:X}",
            record.entry_number,
            record.sequence_number,
            record.offset as i64,
            record.logfile_sequence_number,
            record.base_entry,
            record.base_sequence,
        ),
        format!(
            "Reference count: 0x{reference_count:X}, FixUp Data Expected: {}, FixUp Data Actual: \
             {} | {} (FixUp OK: {})",
            dotnet_hex(&expected),
            pair(0),
            pair(1),
            dotnet_bool(record.fixup_ok),
        ),
    ]
}

/// `FixupData` over the record's fixup array: the expected value's two bytes
/// and the replacement pairs. A record whose array does not fit gets
/// upstream's `NoFixups` (two zero bytes, no pairs).
///
/// Upstream's dump then indexes the empty pair list and throws; the dump
/// prints empty pairs instead.
fn fixup_data(raw: &[u8]) -> ([u8; 2], Vec<[u8; 2]>) {
    let offset = read_i16(raw, 0x04).unwrap_or(-1);
    let count = read_i16(raw, 0x06).unwrap_or(0);
    let array = (offset >= 0 && count >= 1)
        .then(|| {
            let start = usize::try_from(offset).ok()?;
            let len = usize::try_from(count).ok()? * 2;
            raw.get(start..start.checked_add(len)?)
        })
        .flatten();
    let Some(array) = array else {
        return ([0, 0], Vec::new());
    };
    let (pairs, _) = array.as_chunks::<2>();
    let expected = pairs.first().copied().unwrap_or_default();
    (expected, pairs.iter().skip(1).copied().collect())
}

/// A .NET `[Flags]` enum's `ToString()`, members joined by `", "`.
pub(crate) fn dotnet_flags(value: u32, members: &[(u32, &str)], zero_name: Option<&str>) -> String {
    flags_to_string(value, members, zero_name, true).replace('|', ", ")
}

/// A bool as .NET prints it.
pub(crate) fn dotnet_bool(value: bool) -> &'static str {
    if value {
        "True"
    } else {
        "False"
    }
}

/// A raw FILETIME as upstream's `--de` prints it: `FileTimes.Check`, then
/// `null` for no time, else the `yyyy-MM-dd HH:mm:ss.fffffff` literal.
pub(crate) fn dotnet_time(raw: i64) -> String {
    match check_filetime(raw) {
        0 => "null".to_string(),
        checked => filetime_to_recmd_literal(i128::from(checked)).unwrap_or_else(|| "null".into()),
    }
}

fn read_i16(bytes: &[u8], offset: usize) -> Option<i16> {
    let pair = bytes.get(offset..offset.checked_add(2)?)?;
    Some(i16::from_le_bytes(pair.try_into().ok()?))
}

/// `Encoding.ASCII.GetString`: bytes above 0x7F become `?`, the rest
/// (control bytes included) are kept.
pub fn dotnet_ascii(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|&b| if b.is_ascii() { char::from(b) } else { '?' })
        .collect()
}

/// `Encoding.Unicode.GetString`: UTF-16LE, U+FFFD for an unpaired surrogate
/// and for an odd trailing byte.
pub fn dotnet_unicode(bytes: &[u8]) -> String {
    utf16_dotnet(bytes)
}

/// `BitConverter.ToString`: uppercase hex pairs joined by `-`, empty for no
/// bytes.
pub fn dotnet_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join("-")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::parse_file_record;
    use crate::record::testutil::{build_record, si_and_fn};

    #[test]
    fn dotnet_text_conversions() {
        assert_eq!(dotnet_ascii(&[0x41, 0xFF, 0x00]), "A?\0");
        assert_eq!(dotnet_ascii(b"a\r\nb"), "a\r\nb");
        assert_eq!(dotnet_unicode(&[0x41, 0x00, 0x42]), "A\u{FFFD}");
        assert_eq!(dotnet_unicode(&[0x00, 0xD8, 0x41, 0x00]), "\u{FFFD}A");
        assert_eq!(dotnet_hex(&[0xAB, 1]), "AB-01");
        assert_eq!(dotnet_hex(&[]), "");
    }

    #[test]
    fn record_header_lines_match_mftecmd() {
        let original = build_record(&si_and_fn());
        let mut raw = original.clone();
        let record = parse_file_record(&mut raw, 0x2C00);
        assert_eq!(
            record_header_lines(&original, &record),
            [
                "Entry-seq #: 0x2A-0x1, Offset: 0x2C00, Flags: InUse, Log seq #: 0x7B, \
                 Base Record entry-seq: 0x0-0x0",
                "Reference count: 0x1, FixUp Data Expected: 07-00, FixUp Data Actual: \
                 00-00 | 00-00 (FixUp OK: True)",
            ]
        );
    }

    #[test]
    fn record_header_flags_and_negative_values() {
        let mut original = build_record(&si_and_fn());
        // IsFree, a negative reference count and a base record reference.
        original[0x16..0x18].copy_from_slice(&0u16.to_le_bytes());
        original[0x12..0x14].copy_from_slice(&(-2i16).to_le_bytes());
        original[0x20..0x28].copy_from_slice(&((3u64 << 48) | 0x1_0000_0007).to_le_bytes());
        let mut raw = original.clone();
        let record = parse_file_record(&mut raw, 0);
        let lines = record_header_lines(&original, &record);
        assert_eq!(
            lines[0],
            "Entry-seq #: 0x2A-0x1, Offset: 0x0, Flags: IsFree, Log seq #: 0x7B, \
             Base Record entry-seq: 0x100000007-0x3"
        );
        assert!(
            lines[1].starts_with("Reference count: 0xFFFE, "),
            "{}",
            lines[1]
        );
    }

    #[test]
    fn record_header_without_a_fixup_array_is_total() {
        let mut original = build_record(&si_and_fn());
        // A fixup array that does not fit: upstream indexes an empty list
        // and throws; the dump prints empty pairs instead.
        original[0x04..0x06].copy_from_slice(&0x3FFu16.to_le_bytes());
        let mut raw = original.clone();
        let record = parse_file_record(&mut raw, 0);
        assert_eq!(
            record_header_lines(&original, &record)[1],
            "Reference count: 0x1, FixUp Data Expected: 00-00, FixUp Data Actual:  |  \
             (FixUp OK: False)"
        );
    }
}
