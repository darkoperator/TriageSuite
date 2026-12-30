//! Render notatin values into RECmd's `ValueType`/`ValueData` string forms,
//! and apply `.reb` BinaryConvert conversions (BuildBatchCsvOut, Program.cs).
//! The exact ValueData spellings are pinned by the RECmd compat fixtures; the
//! mappings below are the documented starting point.

use notatin::cell_key_value::{CellKeyValue, CellKeyValueDataTypes};
use notatin::cell_value::CellValue;

/// A rendered value as it appears in BatchCsvOut.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedValue {
    pub value_type: String,
    pub value_data: String,
}

/// RECmd `ValueType` string for a notatin data type (Registry-lib spellings).
pub fn value_type_string(dt: CellKeyValueDataTypes) -> &'static str {
    use CellKeyValueDataTypes as T;
    match dt {
        T::REG_NONE => "RegNone",
        T::REG_SZ => "RegSz",
        T::REG_EXPAND_SZ => "RegExpandSz",
        T::REG_BIN => "RegBinary",
        T::REG_DWORD => "RegDword",
        T::REG_DWORD_BIG_ENDIAN => "RegDwordBigEndian",
        T::REG_LINK => "RegLink",
        T::REG_MULTI_SZ => "RegMultiSz",
        T::REG_RESOURCE_LIST => "RegResourceList",
        T::REG_FULL_RESOURCE_DESCRIPTOR => "RegFullResourceDescription",
        T::REG_RESOURCE_REQUIREMENTS_LIST => "RegResourceRequirementsList",
        T::REG_QWORD => "RegQword",
        T::REG_FILETIME => "RegFileTime",
        _ => "RegUnknown",
    }
}

/// Uppercase dash-separated hex (`DE-AD-BE-EF`) — C# BitConverter.ToString.
pub fn bytes_to_hex_dashed(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join("-")
}

/// Render a value's `ValueData` from its decoded CellValue (no BinaryConvert).
pub fn render_value_data(content: &CellValue) -> String {
    match content {
        CellValue::None => String::new(),
        CellValue::String(s) => s.clone(),
        CellValue::MultiString(parts) => parts.join(" "),
        CellValue::U32(n) => n.to_string(),
        CellValue::I32(n) => n.to_string(),
        CellValue::U64(n) => n.to_string(),
        CellValue::I64(n) => n.to_string(),
        CellValue::Binary(b) => bytes_to_hex_dashed(b),
        CellValue::Error => String::new(),
    }
}

/// The vk's data-size high bit: the data lives in the data-offset field.
const DATA_IS_RESIDENT: u32 = 0x8000_0000;

/// The value's data bytes as Registry 2026.10 reads them (the data part of
/// `VkCellRecord.DataBlockRaw`). Resident data is the data-offset field cut
/// to `min(len, 4)` bytes; notatin returns nothing for a resident length
/// over four. Anything else is notatin's bytes.
pub fn value_bytes(value: &CellKeyValue) -> Vec<u8> {
    let size = value.detail.data_size_raw();
    if size & DATA_IS_RESIDENT != 0 {
        let len = (size & !DATA_IS_RESIDENT).min(4) as usize;
        let field = value.detail.data_offset_relative().to_le_bytes();
        field.get(..len).unwrap_or(&field).to_vec()
    } else {
        value.detail.value_bytes().unwrap_or_default()
    }
}

/// A value's decoded data as Registry 2026.10 renders it
/// (`VkCellRecord.ValueData`). Use this instead of `get_content()`:
///
/// - a resident value claiming more than four bytes is the four bytes it has,
///   as binary: decoding more than that throws inside `ValueData` and the
///   catch returns the data block. A DWORD stays 0 (its length is not 4)
///   and a big-endian DWORD stays folded;
/// - a DWORD or QWORD whose data length is not exactly 4 or 8 is 0;
/// - a big-endian DWORD folds as many bytes as it has, up to four (device
///   property INT16 values, type `0xFFFF0005`, have two).
///
/// Known deviation: for a non-resident DWORD of length 4 and a non-resident
/// big-endian DWORD, Registry reads from the start of the data cell (its size
/// header) rather than the data. These decode the data bytes instead; the
/// hive image is not reachable from here, and Windows stores such values
/// resident.
///
/// The string types follow Registry's `ValueData` (text after a single NUL
/// is kept; see [`content_from_raw`]). Everything else is notatin's
/// reading. One implementation serves live and
/// recovered values: this is [`content_from_raw`] over the value's fields
/// and [`value_bytes`].
pub fn value_content(value: &CellKeyValue) -> CellValue {
    content_from_raw(
        value.detail.data_type_raw(),
        value.detail.data_size_raw(),
        &value_bytes(value),
    )
}

/// notatin's `DEVPROP_MASK_TYPE`: the type field's low 12 bits.
const DEVPROP_MASK_TYPE: u32 = 0x0FFF;

/// notatin's data type for a vk type field, as its parser derives it: the
/// field masked to its low 12 bits (`DEVPROP_MASK_TYPE`), then the enum
/// member of that number. `None` for a number the enum does not name, which
/// notatin reads as `REG_UNKNOWN`.
pub fn data_type_from_raw(raw: u32) -> Option<CellKeyValueDataTypes> {
    use CellKeyValueDataTypes as T;
    Some(match raw & DEVPROP_MASK_TYPE {
        0x0000 => T::REG_NONE,
        0x0001 => T::REG_SZ,
        0x0002 => T::REG_EXPAND_SZ,
        0x0003 => T::REG_BIN,
        0x0004 => T::REG_DWORD,
        0x0005 => T::REG_DWORD_BIG_ENDIAN,
        0x0006 => T::REG_LINK,
        0x0007 => T::REG_MULTI_SZ,
        0x0008 => T::REG_RESOURCE_LIST,
        0x0009 => T::REG_FULL_RESOURCE_DESCRIPTOR,
        0x000A => T::REG_RESOURCE_REQUIREMENTS_LIST,
        0x000B => T::REG_QWORD,
        0x0010 => T::REG_FILETIME,
        0x0101 => T::REG_COMPOSITE_UINT8,
        0x0102 => T::REG_COMPOSITE_INT16,
        0x0103 => T::REG_COMPOSITE_UINT16,
        0x0104 => T::REG_COMPOSITE_INT32,
        0x0105 => T::REG_COMPOSITE_UINT32,
        0x0106 => T::REG_COMPOSITE_INT64,
        0x0107 => T::REG_COMPOSITE_UINT64,
        0x0108 => T::REG_COMPOSITE_FLOAT,
        0x0109 => T::REG_COMPOSITE_DOUBLE,
        0x010A => T::REG_COMPOSITE_UNICODE_CHAR,
        0x010B => T::REG_COMPOSITE_BOOLEAN,
        0x010C => T::REG_COMPOSITE_UNICODE_STRING,
        0x010D => T::REG_COMPOSITE_COMPOSITE_VALUE,
        0x010E => T::REG_COMPOSITE_DATE_TIME_OFFSET,
        0x010F => T::REG_COMPOSITE_TIME_SPAN,
        0x0110 => T::REG_COMPOSITE_GUID,
        0x0111 => T::REG_COMPOSITE_UNK_111,
        0x0112 => T::REG_COMPOSITE_UNK_112,
        0x0113 => T::REG_COMPOSITE_UNK_113,
        0x0114 => T::REG_COMPOSITE_BYTES_ARRAY,
        0x0115 => T::REG_COMPOSITE_INT16_ARRAY,
        0x0116 => T::REG_COMPOSITE_UINT16_ARRAY,
        0x0117 => T::REG_COMPOSITE_INT32_ARRAY,
        0x0118 => T::REG_COMPOSITE_UINT32_ARRAY,
        0x0119 => T::REG_COMPOSITE_INT64_ARRAY,
        0x011A => T::REG_COMPOSITE_UINT64_ARRAY,
        0x011B => T::REG_COMPOSITE_FLOAT_ARRAY,
        0x011C => T::REG_COMPOSITE_DOUBLE_ARRAY,
        0x011D => T::REG_COMPOSITE_UNICODE_CHAR_ARRAY,
        0x011E => T::REG_COMPOSITE_BOOLEAN_ARRAY,
        0x011F => T::REG_COMPOSITE_UNICODE_STRING_ARRAY,
        999 => T::REG_UNKNOWN,
        _ => return None,
    })
}

/// The first `N` bytes of `bytes`, when it has them.
fn prefix<const N: usize>(bytes: &[u8]) -> Option<[u8; N]> {
    bytes.get(..N)?.try_into().ok()
}

/// .NET's `Encoding.Unicode.GetString`: UTF-16LE with each unpaired
/// surrogate, and an odd trailing byte, as U+FFFD. NULs are kept.
fn dotnet_utf16(bytes: &[u8]) -> String {
    let (pairs, rest) = bytes.as_chunks::<2>();
    let mut s: String = char::decode_utf16(pairs.iter().map(|p| u16::from_le_bytes(*p)))
        .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect();
    if !rest.is_empty() {
        s.push(char::REPLACEMENT_CHARACTER);
    }
    s
}

/// Registry 2026.10's `VkCellRecord.ValueData` for `RegSz`, `RegExpandSz`
/// and `RegMultiSz`, as the parts its string is joined from: the data is
/// cut at the first `"\0\0"` and the part before it split at NUL (Registry
/// joins the parts with spaces); with no `"\0\0"` it is one part, the whole
/// string with NULs trimmed from both ends, so text after a single
/// embedded NUL stays, NUL included (final review I4).
fn registry_string_parts(bytes: &[u8]) -> Vec<String> {
    let s = dotnet_utf16(bytes);
    match s.find("\0\0") {
        Some(end) => s
            .get(..end)
            .unwrap_or_default()
            .split('\0')
            .map(str::to_string)
            .collect(),
        None => vec![s.trim_matches('\0').to_string()],
    }
}

/// Registry 2026.10's `ValueData` for `RegLink`: every NUL a space, then
/// whitespace trimmed from both ends (.NET `Trim()`).
fn registry_link(bytes: &[u8]) -> String {
    dotnet_utf16(bytes).replace('\0', " ").trim().to_string()
}

/// notatin 1.0.1's `CellKeyValueDataTypes::get_value_content` over `bytes`, but with
/// Registry's string rule (see [`content_from_raw`]):
/// a fixed-width type too short for its width is the bytes, as binary.
fn notatin_content(dt: CellKeyValueDataTypes, bytes: &[u8]) -> CellValue {
    use CellKeyValueDataTypes as T;
    let binary = || CellValue::Binary(bytes.to_vec());
    match dt {
        T::REG_SZ | T::REG_EXPAND_SZ => CellValue::String(registry_string_parts(bytes).join(" ")),
        T::REG_LINK => CellValue::String(registry_link(bytes)),
        T::REG_COMPOSITE_UINT8 | T::REG_COMPOSITE_BOOLEAN => {
            prefix::<1>(bytes).map_or_else(binary, |b| CellValue::U32(u32::from(b[0])))
        }
        T::REG_COMPOSITE_INT16 => prefix::<2>(bytes)
            .map_or_else(binary, |b| CellValue::I32(i32::from(i16::from_le_bytes(b)))),
        T::REG_COMPOSITE_UINT16 => prefix::<2>(bytes)
            .map_or_else(binary, |b| CellValue::U32(u32::from(u16::from_le_bytes(b)))),
        T::REG_DWORD | T::REG_COMPOSITE_UINT32 => {
            prefix::<4>(bytes).map_or_else(binary, |b| CellValue::U32(u32::from_le_bytes(b)))
        }
        T::REG_DWORD_BIG_ENDIAN => {
            prefix::<4>(bytes).map_or_else(binary, |b| CellValue::U32(u32::from_be_bytes(b)))
        }
        T::REG_COMPOSITE_INT32 => {
            prefix::<4>(bytes).map_or_else(binary, |b| CellValue::I32(i32::from_le_bytes(b)))
        }
        T::REG_COMPOSITE_INT64 => {
            prefix::<8>(bytes).map_or_else(binary, |b| CellValue::I64(i64::from_le_bytes(b)))
        }
        T::REG_QWORD | T::REG_COMPOSITE_UINT64 | T::REG_FILETIME => {
            prefix::<8>(bytes).map_or_else(binary, |b| CellValue::U64(u64::from_le_bytes(b)))
        }
        T::REG_MULTI_SZ => CellValue::MultiString(registry_string_parts(bytes)),
        _ => binary(),
    }
}

/// A value's decoded data from its type field, its data-size field and
/// `bytes`, exactly the value's data (as [`value_bytes`] reads it): what
/// [`value_content`] makes of a value with these fields. notatin's per-type
/// decoding, with Task 18's rules on top:
///
/// - a DWORD or QWORD whose data length is not exactly 4 or 8 is 0;
/// - a big-endian DWORD folds as many bytes as it has, up to four;
/// - a resident value claiming more than four bytes is its bytes, as binary;
/// - `REG_SZ`, `REG_EXPAND_SZ` and `REG_MULTI_SZ` are cut at the first double
///   NUL, split at NUL and joined with spaces, or with no double NUL kept
///   whole with NULs trimmed from the ends; `REG_LINK` has every NUL turned
///   into a space and is whitespace-trimmed (Registry 2026.10's
///   `VkCellRecord.ValueData`, final review I4). A REG_MULTI_SZ keeps its
///   parts, which [`render_value_data`] joins with spaces.
///
/// Total: any type, size and bytes give a value.
pub fn content_from_raw(data_type_raw: u32, data_size_raw: u32, bytes: &[u8]) -> CellValue {
    use CellKeyValueDataTypes as T;
    let dt = data_type_from_raw(data_type_raw).unwrap_or(T::REG_UNKNOWN);
    let len = data_size_raw & !DATA_IS_RESIDENT;
    let resident = data_size_raw & DATA_IS_RESIDENT != 0;
    match dt {
        T::REG_DWORD => CellValue::U32(match prefix::<4>(bytes) {
            Some(b) if len == 4 => u32::from_le_bytes(b),
            _ => 0,
        }),
        T::REG_DWORD_BIG_ENDIAN => CellValue::U32(
            bytes
                .iter()
                .take(4)
                .fold(0u32, |acc, &b| (acc << 8) | u32::from(b)),
        ),
        _ if resident && len > 4 => CellValue::Binary(bytes.to_vec()),
        T::REG_QWORD => CellValue::U64(match prefix::<8>(bytes) {
            Some(b) if len == 8 => u64::from_le_bytes(b),
            _ => 0,
        }),
        _ => notatin_content(dt, bytes),
    }
}

/// Registry 2026.10's `ValueType` (`DataType.ToString()`) for a value whose
/// notatin type is `dt` and whose raw vk type field is `raw_type`. Registry
/// masks the field to its low 12 bits, maps anything above 293
/// (`RegUwpArrayRect`) to `RegUnknown`, and casts the rest to its enum, whose
/// `ToString` prints the number for a value the enum does not name (12-15,
/// 17-256). SAM stores a count in the type field of some `(default)` values
/// (`Builtin\Aliases` holds 13 or 14), so RECmd prints `13`/`14` there.
/// Every other type keeps `value_type_string`'s spelling.
pub fn value_type_label(dt: CellKeyValueDataTypes, raw_type: u32) -> String {
    let masked = raw_type & 0x0FFF;
    let unnamed = matches!(masked, 12..=15 | 17..=256);
    if dt == CellKeyValueDataTypes::REG_UNKNOWN && unnamed {
        masked.to_string()
    } else {
        value_type_string(dt).to_string()
    }
}

/// Render `(ValueType, ValueData)` for a value. Binary types report
/// `(Binary data)` for ValueData (batch overrides this when IncludeBinary).
pub fn render(value: &CellKeyValue) -> RenderedValue {
    let vt = value_type_label(value.data_type, value.detail.data_type_raw());
    let content = value_content(value);
    let data = if value.data_type == CellKeyValueDataTypes::REG_BIN {
        "(Binary data)".to_string()
    } else {
        render_value_data(&content)
    };
    RenderedValue {
        value_type: vt,
        value_data: data,
    }
}

use chrono::{DateTime, TimeZone, Utc};
use triage_core::timestamp::WinTimestamp;

/// Convert a chrono UTC datetime to WinTimestamp (no direct ctor exists).
fn win_from_dt(dt: DateTime<Utc>) -> WinTimestamp {
    WinTimestamp::from_unix_nanos(dt.timestamp(), dt.timestamp_subsec_nanos())
}

/// WinTimestamp -> Option<String>: None/empty render becomes None so callers
/// can fall back to the default ValueData (matching RECmd's catch blocks).
fn ts_opt(ts: WinTimestamp) -> Option<String> {
    let s = ts.to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

/// The `.reb` BinaryConvert kinds (ReBatch.cs Key.BinConvert).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryConvert {
    None,
    Filetime,
    Ip,
    Epoch,
    Sid,
    Systemtime,
    DateTimeTicks,
    Ole,
}

impl BinaryConvert {
    pub fn from_reb(s: &str) -> BinaryConvert {
        match s.trim().to_ascii_lowercase().as_str() {
            "filetime" => BinaryConvert::Filetime,
            "ip" => BinaryConvert::Ip,
            "epoch" => BinaryConvert::Epoch,
            "sid" => BinaryConvert::Sid,
            "systemtime" => BinaryConvert::Systemtime,
            "datetimeticks" => BinaryConvert::DateTimeTicks,
            "ole" => BinaryConvert::Ole,
            _ => BinaryConvert::None,
        }
    }
}

/// Apply a BinaryConvert over raw value bytes, returning the rendered string,
/// or `None` if the bytes don't fit (caller falls back to default ValueData).
pub fn apply_binary_convert(kind: BinaryConvert, raw: &[u8]) -> Option<String> {
    match kind {
        BinaryConvert::None => None,
        BinaryConvert::Filetime => {
            let n = u64::from_le_bytes(raw.get(0..8)?.try_into().ok()?);
            ts_opt(WinTimestamp::from_filetime(n))
        }
        BinaryConvert::Epoch => {
            let secs = u32::from_le_bytes(raw.get(0..4)?.try_into().ok()?);
            ts_opt(WinTimestamp::from_unix(secs as i64))
        }
        BinaryConvert::Ip => {
            let n = u32::from_le_bytes(raw.get(0..4)?.try_into().ok()?);
            // .NET IPAddress(long) is low-byte-first (0x0100007F => 127.0.0.1),
            // so to_le_bytes order matches RECmd; do not 'fix' to to_be_bytes.
            let b = n.to_le_bytes();
            Some(format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]))
        }
        BinaryConvert::DateTimeTicks => {
            let ticks = i64::from_le_bytes(raw.get(0..8)?.try_into().ok()?);
            // .NET ticks: 100ns since 0001-01-01. Convert to Unix seconds+nanos.
            const TICKS_PER_SEC: i64 = 10_000_000;
            const UNIX_EPOCH_TICKS: i64 = 621_355_968_000_000_000;
            let diff = ticks.checked_sub(UNIX_EPOCH_TICKS)?;
            let secs = diff.div_euclid(TICKS_PER_SEC);
            let nanos = (diff.rem_euclid(TICKS_PER_SEC) * 100) as u32;
            ts_opt(WinTimestamp::from_unix_nanos(secs, nanos))
        }
        BinaryConvert::Ole => {
            let f = f64::from_le_bytes(raw.get(0..8)?.try_into().ok()?);
            // OLE Automation date: days since 1899-12-30.
            // RECmd's OLE branch uniquely does NOT call .ToUniversalTime() (unlike
            // the other date conversions); we treat the OLE date as UTC. If a real
            // OLE-typed value ever appears in the Task 8 fixtures, this is the
            // first place to check for a divergence.
            let base = Utc.with_ymd_and_hms(1899, 12, 30, 0, 0, 0).single()?;
            let dt: DateTime<Utc> =
                base + chrono::Duration::milliseconds((f * 86_400_000.0) as i64);
            ts_opt(win_from_dt(dt))
        }
        BinaryConvert::Systemtime => {
            let rd = |o: usize| -> Option<i32> {
                Some(i16::from_le_bytes(raw.get(o..o + 2)?.try_into().ok()?) as i32)
            };
            let (y, mo, d) = (rd(0)?, rd(2)?, rd(6)?); // wYear, wMonth, wDay (skip wDayOfWeek)
            let (h, mi, s) = (rd(8)?, rd(10)?, rd(12)?);
            let ms = rd(14)?; // wMilliseconds (offset 14), passed to DateTime ctor by RECmd
            let dt = Utc
                .with_ymd_and_hms(y, mo as u32, d as u32, h as u32, mi as u32, s as u32)
                .single()?
                + chrono::Duration::milliseconds(ms as i64);
            ts_opt(win_from_dt(dt))
        }
        BinaryConvert::Sid => {
            // Non-Windows parity with RECmd's macOS path.
            Some(format!(
                "<SID conversion only available on Windows. Using bytes instead>: {}",
                bytes_to_hex_dashed(raw)
            ))
        }
    }
}

/// Raw value bytes (RECmd `ValueDataRaw`) for the values `value_content`
/// decodes as binary or an integer: the stored bytes themselves
/// ([`value_bytes`]), so a two-byte big-endian value stays two bytes and
/// BinaryConvert reads what is on disk. String/None/Error yield empty —
/// DFIRBatch only applies BinaryConvert to binary/dword/qword. notatin
/// truncates a non-resident DWORD, QWORD or FILETIME to its type size, so
/// those can be shorter than Registry's `ValueDataRaw`.
pub fn raw_bytes(value: &CellKeyValue) -> Vec<u8> {
    match value_content(value) {
        CellValue::Binary(_)
        | CellValue::U32(_)
        | CellValue::I32(_)
        | CellValue::U64(_)
        | CellValue::I64(_) => value_bytes(value),
        _ => Vec::new(),
    }
}

/// Raw bytes for `PluginValue.raw` (C# `ValueDataRaw` equivalent for all types).
///
/// Like `raw_bytes` but also handles string types: REG_SZ and REG_EXPAND_SZ are
/// encoded as UTF-16LE with a 2-byte null terminator (matching what Windows stores
/// on disk and what RECmd's `ValueDataRaw` holds for string values).
///
/// Takes a pre-decoded `CellValue` so the caller can derive both this and
/// `value_data` from a single [`value_content`] call.
pub fn plugin_raw_bytes(content: &CellValue) -> Vec<u8> {
    match content {
        CellValue::String(s) => {
            let mut bytes: Vec<u8> = s.encode_utf16().flat_map(|w| w.to_le_bytes()).collect();
            bytes.extend_from_slice(&[0u8, 0u8]); // UTF-16LE null terminator
            bytes
        }
        CellValue::Binary(b) => b.clone(),
        CellValue::U32(n) => n.to_le_bytes().to_vec(),
        CellValue::I32(n) => n.to_le_bytes().to_vec(),
        CellValue::U64(n) => n.to_le_bytes().to_vec(),
        CellValue::I64(n) => n.to_le_bytes().to_vec(),
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_dashed_matches_bitconverter() {
        assert_eq!(
            bytes_to_hex_dashed(&[0xde, 0xad, 0xbe, 0xef]),
            "DE-AD-BE-EF"
        );
        assert_eq!(bytes_to_hex_dashed(&[]), "");
    }

    #[test]
    fn value_type_label_prints_unnamed_registry_types_as_numbers() {
        use CellKeyValueDataTypes as T;
        assert_eq!(value_type_label(T::REG_UNKNOWN, 14), "14");
        assert_eq!(value_type_label(T::REG_UNKNOWN, 13), "13");
        assert_eq!(value_type_label(T::REG_UNKNOWN, 0x100), "256");
        // Registry masks to the low 12 bits.
        assert_eq!(value_type_label(T::REG_UNKNOWN, 0xFFFF_000C), "12");
        // Past RegUwpArrayRect (293): RegUnknown.
        assert_eq!(value_type_label(T::REG_UNKNOWN, 0x0FFF), "RegUnknown");
        assert_eq!(value_type_label(T::REG_UNKNOWN, 999), "RegUnknown");
        // Named types are unchanged.
        assert_eq!(value_type_label(T::REG_DWORD, 4), "RegDword");
        assert_eq!(value_type_label(T::REG_FILETIME, 16), "RegFileTime");
        assert_eq!(
            value_type_label(T::REG_DWORD_BIG_ENDIAN, 0xFFFF_0005),
            "RegDwordBigEndian"
        );
    }

    #[test]
    fn dword_is_decimal() {
        assert_eq!(render_value_data(&CellValue::U32(4096)), "4096");
    }

    #[test]
    fn multistring_space_joined() {
        let v = CellValue::MultiString(vec!["a".into(), "b".into()]);
        assert_eq!(render_value_data(&v), "a b");
    }

    #[test]
    fn none_is_empty() {
        assert_eq!(render_value_data(&CellValue::None), "");
    }

    /// UTF-16LE bytes of `s`.
    fn utf16(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    /// `ValueData` of a non-resident value of type `t` holding `bytes`.
    fn rendered(t: u32, bytes: &[u8]) -> String {
        render_value_data(&content_from_raw(t, bytes.len() as u32, bytes))
    }

    const SZ: u32 = 1;
    const EXPAND_SZ: u32 = 2;
    const LINK: u32 = 6;
    const MULTI_SZ: u32 = 7;

    /// Final review I4: Registry 2026.10's `VkCellRecord.ValueData` keeps
    /// the text after a single NUL (a payload hidden there shows in RECmd).
    /// The data is cut at the first `\0\0`, the part before it split at NUL
    /// and joined with spaces; with no `\0\0` the whole string is kept with
    /// any embedded NUL; then NULs are trimmed from both ends.
    #[test]
    fn strings_follow_registry_value_data() {
        for t in [SZ, EXPAND_SZ, MULTI_SZ] {
            // Ordinary terminated strings.
            assert_eq!(rendered(t, &utf16("abc\0")), "abc");
            assert_eq!(rendered(t, &utf16("abc\0\0")), "abc");
            assert_eq!(rendered(t, &utf16("abc")), "abc");
            assert_eq!(rendered(t, &utf16("")), "");
            // A payload after one NUL, then a double NUL: joined with a space.
            assert_eq!(
                rendered(t, &utf16("calc.exe\0payload\0\0")),
                "calc.exe payload"
            );
            // No double NUL: kept whole, the embedded NUL included.
            assert_eq!(
                rendered(t, &utf16("calc.exe\0payload\0")),
                "calc.exe\0payload"
            );
            // Text after a double NUL is not shown, as in RECmd.
            assert_eq!(rendered(t, &utf16("abc\0\0hidden")), "abc");
            // Leading NULs trimmed; a blank element survives the join.
            assert_eq!(rendered(t, &utf16("\0abc")), "abc");
            assert_eq!(rendered(t, &utf16("a\0 \0b\0\0")), "a   b");
            assert_eq!(rendered(t, &utf16("\0\0abc")), "");
            // .NET's Encoding.Unicode: an odd trailing byte and an unpaired
            // surrogate are each U+FFFD.
            assert_eq!(rendered(t, &[b'a', 0, b'b']), "a\u{FFFD}");
            assert_eq!(rendered(t, &[0x00, 0xD8, b'a', 0]), "\u{FFFD}a");
        }
        // REG_MULTI_SZ: the usual list renders as before.
        assert_eq!(rendered(MULTI_SZ, &utf16("a\0b\0c\0\0")), "a b c");
        // REG_LINK: every NUL a space, then whitespace trimmed.
        assert_eq!(
            rendered(LINK, &utf16("\\Registry\\Machine\0x\0\0")),
            "\\Registry\\Machine x"
        );
        assert_eq!(rendered(LINK, &utf16(" a\0\0b \0")), "a  b");
    }
}

#[cfg(test)]
mod convert_tests {
    use super::*;

    #[test]
    fn filetime_known_value() {
        // 2009-07-14 04:20:36.5135000 UTC == 0x01CA0451AD6E4000.
        let ft: u64 = 0x01CA_0451_AD6E_4000;
        let out = apply_binary_convert(BinaryConvert::Filetime, &ft.to_le_bytes()).unwrap();
        assert!(out.starts_with("2009-07-14"), "got {out}");
    }

    #[test]
    fn ip_le_octets() {
        // bytes 0x08 0x08 0x08 0x08 -> 8.8.8.8
        let out = apply_binary_convert(BinaryConvert::Ip, &[8, 8, 8, 8]).unwrap();
        assert_eq!(out, "8.8.8.8");
    }

    #[test]
    fn ip_non_uniform_byte_order() {
        // [1,2,3,4] must render 1.2.3.4, not 4.3.2.1 — locks LE byte order.
        let out = apply_binary_convert(BinaryConvert::Ip, &[1, 2, 3, 4]).unwrap();
        assert_eq!(out, "1.2.3.4");
    }

    #[test]
    fn systemtime_includes_milliseconds() {
        // 2020-01-02 03:04:05.678 UTC
        // SYSTEMTIME layout (8 x LE i16): year, month, dayOfWeek, day, hour, minute, second, millis
        let mut raw = [0u8; 16];
        raw[0..2].copy_from_slice(&2020i16.to_le_bytes()); // wYear
        raw[2..4].copy_from_slice(&1i16.to_le_bytes()); // wMonth
        raw[4..6].copy_from_slice(&4i16.to_le_bytes()); // wDayOfWeek (ignored)
        raw[6..8].copy_from_slice(&2i16.to_le_bytes()); // wDay
        raw[8..10].copy_from_slice(&3i16.to_le_bytes()); // wHour
        raw[10..12].copy_from_slice(&4i16.to_le_bytes()); // wMinute
        raw[12..14].copy_from_slice(&5i16.to_le_bytes()); // wSecond
        raw[14..16].copy_from_slice(&678i16.to_le_bytes()); // wMilliseconds
        let out = apply_binary_convert(BinaryConvert::Systemtime, &raw).unwrap();
        // WinTimestamp renders 7 fractional digits; assert millisecond-precision prefix.
        assert!(out.starts_with("2020-01-02T03:04:05.678"), "got {out}");
    }

    #[test]
    fn too_short_returns_none() {
        assert!(apply_binary_convert(BinaryConvert::Filetime, &[0, 0]).is_none());
    }
}
