//! The body of an `$EA` attribute's `--de` section (`Program.cs:2895-2985`),
//! from the sub-items MFT 2026.10.4's `ExtendedAttribute.cs` decodes.
//!
//! The content is cut into entries by the size at the start of each; each
//! entry's name picks its decoder. A name upstream does not know is not a
//! sub-item at all (it is only logged at debug level), so it prints nothing
//! beyond the content's hex, ASCII and UTF-16 lines. Anything a sub-item
//! decoder would throw on makes the whole attribute throw, and then it has
//! no section: [`ea_lines`] returns no lines.

use super::{dotnet_ascii, dotnet_hex, dotnet_unicode};
use triage_core::timestamp::{dotnet_unix_seconds_to_recmd_literal, filetime_to_recmd_literal};

/// The lines after the section's attribute header and blank line: the
/// content as hex, ASCII and UTF-16, then the decoded sub-items. Empty when
/// upstream's `ExtendedAttribute` constructor would throw.
pub fn ea_lines(content: &[u8]) -> Vec<String> {
    try_ea_lines(content).unwrap_or_default()
}

fn try_ea_lines(content: &[u8]) -> Option<Vec<String>> {
    let items = sub_items(content)?;
    let mut lines = vec![
        format!("  Extended Attribute: {}", dotnet_hex(content)),
        format!("  ASCII: {}", dotnet_ascii(content)),
        format!("  Unicode: {}", dotnet_unicode(content)),
    ];
    if !items.is_empty() {
        lines.push("  Sub items".to_string());
    }
    for (name, item) in items {
        lines.push(format!("  Name: {name}"));
        lines.extend(item.lines());
    }
    Some(lines)
}

/// One decoded sub-item (`IEa`).
enum SubItem {
    /// `LxXXX`: `$LXUID`, `$LXGID`, `$LXMOD`.
    Lx(String),
    LongName(String),
    Lxattrb(Lxattrb),
    /// `Lxattrr` (`LXXATTR`): its keys and values, in order.
    Lxxattr(Vec<(String, String)>),
    /// `PurgeEsbCache`: its two times.
    EsbCache(String, String),
    /// `CatHint`.
    CatalogHint(String),
    /// `AppFixCache`: its time and the bytes after it.
    AppFixCache(String, Vec<u8>),
    ClassInfo,
}

/// `Lxattrb` (`LXATTRB`), WSL's file metadata.
struct Lxattrb {
    format: i16,
    version: i16,
    mode: i32,
    uid: i32,
    gid: i32,
    device_id: i32,
    last_access_nanos: i32,
    modified_nanos: i32,
    inode_changed_nanos: i32,
    last_access: String,
    modified: String,
}

impl SubItem {
    /// `:2926-2981`, after the `Name:` line.
    fn lines(&self) -> Vec<String> {
        match self {
            SubItem::Lx(name) => vec![format!("  Name: {name}")],
            SubItem::LongName(name) => vec![format!("  .LONGNAME: {name}")],
            SubItem::Lxattrb(lx) => {
                let access = nanos_text(lx.last_access_nanos);
                // `Substring(2)` drops what is meant to be the "0." of the
                // seconds; upstream prints the other two whole, and its inode
                // line repeats the modified time.
                let access_sub = access.get(2..).filter(|_| access.len() > 2);
                vec![
                    format!("  Format: 0x{:X}", lx.format),
                    format!("  Version: 0x{:X}", lx.version),
                    format!("  Mode: 0x{:X}", lx.mode),
                    format!("  Uid/Gid: 0x{:X}/0x{:X}", lx.uid, lx.gid),
                    format!("  DeviceId: 0x{:X}", lx.device_id),
                    format!(
                        "  Last Access Time: {}.{}",
                        lx.last_access,
                        access_sub.unwrap_or("0000000")
                    ),
                    format!(
                        "  Modified Time: {}.{}",
                        lx.modified,
                        nanos_text(lx.modified_nanos)
                    ),
                    format!(
                        "  Inode Time: {}.{}",
                        lx.modified,
                        nanos_text(lx.inode_changed_nanos)
                    ),
                ]
            }
            SubItem::Lxxattr(pairs) => pairs
                .iter()
                .map(|(key, value)| format!("  Key: {key} --> {value}"))
                .collect(),
            SubItem::EsbCache(first, second) => vec![format!(
                "  $KERNEL.PURGE.ESBCACHE | Timestamp: {first} Timestamp2: {second}"
            )],
            SubItem::CatalogHint(hint) => vec![format!("  $CI.CATALOGHINT | Hint: {hint}")],
            SubItem::AppFixCache(time, rest) => vec![format!(
                "  $KERNEL.PURGE.APPFIXCACHE | Timestamp: {time} Remaining bytes: {}",
                dotnet_hex(rest)
            )],
            SubItem::ClassInfo => vec!["  .ClassInfo: Not decoded".to_string()],
        }
    }
}

/// `(nanoseconds / 1e+9).ToString(CultureInfo.InvariantCulture)`.
fn nanos_text(nanos: i32) -> String {
    dotnet_double(f64::from(nanos) / 1e9)
}

/// .NET's `double.ToString()` (.NET Core 3.0 and later): the shortest digits
/// that round-trip, in fixed notation when the decimal exponent is from -5
/// (exclusive) to 15 (exclusive), else as `d.dddE+XX` with at least two
/// exponent digits. Finite values only, as `nanos / 1e9` always is.
fn dotnet_double(value: f64) -> String {
    if value == 0.0 {
        return "0".to_string();
    }
    // Rust's `{:e}` gives the same shortest round-trip digits: `d.ddde±x`.
    let scientific = format!("{:e}", value.abs());
    let (mantissa, exponent) = scientific.split_once('e').unwrap_or((&scientific, "0"));
    let exponent: i32 = exponent.parse().unwrap_or(0);
    let digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
    let sign = if value < 0.0 { "-" } else { "" };
    if exponent > -5 && exponent < 15 {
        let point = exponent + 1;
        let text = if point <= 0 {
            format!("0.{}{digits}", "0".repeat(point.unsigned_abs() as usize))
        } else {
            let point = point as usize;
            if digits.len() <= point {
                format!("{digits}{}", "0".repeat(point - digits.len()))
            } else {
                format!("{}.{}", &digits[..point], &digits[point..])
            }
        };
        format!("{sign}{text}")
    } else {
        let (first, rest) = digits.split_at(1.min(digits.len()));
        let fraction = if rest.is_empty() {
            String::new()
        } else {
            format!(".{rest}")
        };
        let exponent_sign = if exponent < 0 { '-' } else { '+' };
        format!(
            "{sign}{first}{fraction}E{exponent_sign}{:02}",
            exponent.unsigned_abs()
        )
    }
}

/// `ProcessContent`: the entries, each with its name and decoded sub-item.
/// `None` where upstream throws.
fn sub_items(content: &[u8]) -> Option<Vec<(String, SubItem)>> {
    let mut chunks = Vec::new();
    let mut index = 0usize;
    while content.len() - index >= 8 {
        let size = read_i32(content, index)?;
        let Ok(size) = usize::try_from(size) else {
            break;
        };
        if size < 8 || size > content.len() - index {
            break;
        }
        chunks.push(content.get(index..index + size)?);
        index += size;
    }

    let mut items = Vec::new();
    for chunk in chunks {
        if read_u32(chunk, 0)? == 0 {
            break;
        }
        let name_len = usize::from(*chunk.get(5)?);
        let name_bytes = chunk.get(8..8 + name_len)?;
        // Read as UTF-16 unless its second byte is not 0 (an ASCII name).
        let name = if *chunk.get(9)? != 0 {
            dotnet_ascii(name_bytes)
        } else {
            dotnet_unicode(name_bytes)
        };
        // The name, then its NUL.
        let value = || chunk.get(8 + name_len + 1..);
        let item = match name.as_str() {
            "$LXUID" | "$LXGID" | "$LXMOD" => {
                SubItem::Lx(format!("{name}: {}", dotnet_hex(value()?)))
            }
            ".LONGNAME" => long_name(value()?)?,
            "LXATTRB" => SubItem::Lxattrb(lxattrb(value()?)?),
            "LXXATTR" => lxxattr(value()?)?,
            "$KERNEL.PURGE.ESBCACHE" => {
                let value = value()?;
                SubItem::EsbCache(
                    file_time(read_i64(value, 8)?)?,
                    file_time(read_i64(value, 16)?)?,
                )
            }
            "$CI.CATALOGHINT" => {
                let value = value()?;
                read_i16(value, 0)?;
                let size = read_i16(value, 2)?;
                SubItem::CatalogHint(dotnet_unicode(slice_at(value, 4, i64::from(size))?))
            }
            "$KERNEL.PURGE.APPFIXCACHE" | "$KERNEL.PURGE.APPXFICACHE" => {
                let value = value()?;
                // A negative time is taken as 0 (the 1601 epoch).
                let time = file_time(read_i64(value, 0)?.max(0))?;
                SubItem::AppFixCache(time, value.get(8..)?.to_vec())
            }
            ".CLASSINFO" => {
                value()?;
                SubItem::ClassInfo
            }
            _ => continue,
        };
        items.push((name, item));
    }
    Some(items)
}

/// `DateTimeOffset.FromFileTime(raw).ToUniversalTime()`, as the dump prints
/// it: 0 is the 1601 epoch; a negative or too-large value throws.
fn file_time(raw: i64) -> Option<String> {
    filetime_to_recmd_literal(i128::from(raw))
}

/// `LongName`: a u16 nobody reads, the name's size in bytes, the name.
fn long_name(value: &[u8]) -> Option<SubItem> {
    let size = read_i16(value, 2)?;
    Some(SubItem::LongName(dotnet_unicode(slice_at(
        value,
        4,
        i64::from(size),
    )?)))
}

/// `Lxattrb`: its times are Unix seconds (`FromUnixTimeSeconds`, which
/// throws outside years 1 to 9999), the nanoseconds kept apart.
fn lxattrb(value: &[u8]) -> Option<Lxattrb> {
    let time = |at: usize| dotnet_unix_seconds_to_recmd_literal(read_i64(value, at)?);
    let last_access = time(32)?;
    let modified = time(40)?;
    // The inode change time is read (and can throw) but never printed.
    time(48)?;
    Some(Lxattrb {
        format: read_i16(value, 0)?,
        version: read_i16(value, 2)?,
        mode: read_i32(value, 4)?,
        uid: read_i32(value, 8)?,
        gid: read_i32(value, 12)?,
        device_id: read_i32(value, 16)?,
        last_access_nanos: read_i32(value, 20)?,
        modified_nanos: read_i32(value, 24)?,
        inode_changed_nanos: read_i32(value, 28)?,
        last_access,
        modified,
    })
}

/// `Lxattrr`: after a format and a version, records of (offset to the next,
/// value size, key size, key, value, NUL) until an offset of 0 or the end.
/// A key seen twice throws (`Dictionary.Add`).
fn lxxattr(value: &[u8]) -> Option<SubItem> {
    read_i16(value, 0)?;
    read_i16(value, 2)?;
    let mut pairs: Vec<(String, String)> = Vec::new();
    let mut index = 4usize;
    while index < value.len() {
        let next = read_i32(value, index)?;
        index += 4;
        let value_size = read_i16(value, index)?;
        index += 2;
        let key_size = usize::from(*value.get(index)?);
        index += 1;
        let key = dotnet_unicode(value.get(index..index + key_size)?);
        index += key_size;
        let data = dotnet_unicode(slice_at(value, index as i64, i64::from(value_size))?);
        // `value_size` is not negative here: the slice took it.
        index += value_size as usize + 1;
        if pairs.iter().any(|(k, _)| *k == key) {
            return None;
        }
        pairs.push((key, data));
        if next == 0 {
            break;
        }
    }
    Some(SubItem::Lxxattr(pairs))
}

fn slice_at(bytes: &[u8], offset: i64, len: i64) -> Option<&[u8]> {
    let start = usize::try_from(offset).ok()?;
    let len = usize::try_from(len).ok()?;
    bytes.get(start..start.checked_add(len)?)
}

fn read_array<const N: usize>(bytes: &[u8], offset: usize) -> Option<[u8; N]> {
    bytes.get(offset..offset.checked_add(N)?)?.try_into().ok()
}

fn read_i16(bytes: &[u8], offset: usize) -> Option<i16> {
    read_array(bytes, offset).map(i16::from_le_bytes)
}

fn read_i32(bytes: &[u8], offset: usize) -> Option<i32> {
    read_array(bytes, offset).map(i32::from_le_bytes)
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    read_array(bytes, offset).map(u32::from_le_bytes)
}

fn read_i64(bytes: &[u8], offset: usize) -> Option<i64> {
    read_array(bytes, offset).map(i64::from_le_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One `$EA` entry: its size (4-aligned), flags 0, the name length, the
    /// value length, the ASCII name, a NUL and the value.
    fn entry(name: &str, value: &[u8]) -> Vec<u8> {
        let size = (8 + name.len() + 1 + value.len()).div_ceil(4) * 4;
        let mut e = vec![0u8; size];
        e[0..4].copy_from_slice(&(size as u32).to_le_bytes());
        e[5] = name.len() as u8;
        e[6..8].copy_from_slice(&(value.len() as u16).to_le_bytes());
        e[8..8 + name.len()].copy_from_slice(name.as_bytes());
        e[9 + name.len()..9 + name.len() + value.len()].copy_from_slice(value);
        e
    }

    fn lxattrb_value() -> Vec<u8> {
        let mut v = Vec::new();
        v.extend(0i16.to_le_bytes());
        v.extend(1i16.to_le_bytes());
        for field in [0x81A4i32, 1000, 1000, 0, 123_456_789, 500_000_000, 1] {
            v.extend(field.to_le_bytes());
        }
        for secs in [1_600_000_000i64, 1_600_000_001, 1_600_000_002] {
            v.extend(secs.to_le_bytes());
        }
        v
    }

    fn long_name_value(name: &str) -> Vec<u8> {
        let units: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let mut v = vec![0u8, 0];
        v.extend((units.len() as i16).to_le_bytes());
        v.extend(units);
        v
    }

    /// The sub-item lines: everything after the three content lines.
    fn sub_lines(content: &[u8]) -> Vec<String> {
        let lines = ea_lines(content);
        assert!(lines.len() >= 3, "{lines:?}");
        assert!(lines[0].starts_with("  Extended Attribute: "));
        assert!(lines[1].starts_with("  ASCII: "));
        assert!(lines[2].starts_with("  Unicode: "));
        lines[3..].to_vec()
    }

    #[test]
    fn ea_lxattrb_and_longname_decode() {
        let content = [
            entry("LXATTRB", &lxattrb_value()),
            entry(".LONGNAME", &long_name_value("Long file name.txt")),
        ]
        .concat();
        assert_eq!(
            sub_lines(&content),
            [
                "  Sub items",
                "  Name: LXATTRB",
                "  Format: 0x0",
                "  Version: 0x1",
                "  Mode: 0x81A4",
                "  Uid/Gid: 0x3E8/0x3E8",
                "  DeviceId: 0x0",
                "  Last Access Time: 2020-09-13 12:26:40.0000000.123456789",
                // Upstream prints the modified time on the inode line too,
                // and the other two fractions whole.
                "  Modified Time: 2020-09-13 12:26:41.0000000.0.5",
                "  Inode Time: 2020-09-13 12:26:41.0000000.1E-09",
                "  Name: .LONGNAME",
                "  .LONGNAME: Long file name.txt",
            ]
        );
    }

    /// The `LXATTRB` time lines for nanosecond fields `access`, `modified`
    /// and `inode`.
    fn lx_times(access: i32, modified: i32, inode: i32) -> Vec<String> {
        let mut v = lxattrb_value();
        v[20..24].copy_from_slice(&access.to_le_bytes());
        v[24..28].copy_from_slice(&modified.to_le_bytes());
        v[28..32].copy_from_slice(&inode.to_le_bytes());
        sub_lines(&entry("LXATTRB", &v))
            .into_iter()
            .filter(|l| l.contains(" Time: "))
            .collect()
    }

    /// A zero access fraction prints as "0", too short for `Substring(2)`:
    /// upstream's guard prints `0000000` instead (`Program.cs:2941`).
    #[test]
    fn ea_lxattrb_zero_access_nanos_prints_seven_zeros() {
        assert_eq!(
            lx_times(0, 0, 0),
            [
                "  Last Access Time: 2020-09-13 12:26:40.0000000.0000000",
                "  Modified Time: 2020-09-13 12:26:41.0000000.0",
                "  Inode Time: 2020-09-13 12:26:41.0000000.0",
            ]
        );
    }

    /// Negative nanoseconds keep .NET's sign: `Substring(2)` of the access
    /// time's `-0.5` is `.5`, the others print whole.
    #[test]
    fn ea_lxattrb_negative_nanos_keep_the_sign() {
        assert_eq!(
            lx_times(-500_000_000, -1, i32::MIN),
            [
                "  Last Access Time: 2020-09-13 12:26:40.0000000..5",
                "  Modified Time: 2020-09-13 12:26:41.0000000.-1E-09",
                "  Inode Time: 2020-09-13 12:26:41.0000000.-2.147483648",
            ]
        );
    }

    #[test]
    fn ea_unknown_name_prints_fallback() {
        // The STCL1 / STDC1 `$KERNEL.CFDONOTCONVERT` entry: not a sub-item,
        // so only the content lines and no "Sub items" header.
        let content = entry("$KERNEL.CFDONOTCONVERT", b"CM");
        assert_eq!(
            ea_lines(&content),
            [
                "  Extended Attribute: 24-00-00-00-00-16-02-00-24-4B-45-52-4E-45-4C-2E-43-46-44-4F-\
                 4E-4F-54-43-4F-4E-56-45-52-54-00-43-4D-00-00-00",
                "  ASCII: $\0\0\0\0\u{16}\u{2}\0$KERNEL.CFDONOTCONVERT\0CM\0\0\0",
                &format!("  Unicode: {}", dotnet_unicode(&content)),
            ]
        );
    }

    #[test]
    fn ea_other_sub_items_decode() {
        let mut esb = vec![0u8; 24];
        esb[8..16].copy_from_slice(&133_641_001_660_420_291i64.to_le_bytes());
        let mut appfix = (-5i64).to_le_bytes().to_vec();
        appfix.extend([0xAB, 0xCD]);
        let mut hint = vec![1u8, 0];
        hint.extend(4i16.to_le_bytes());
        hint.extend([b'h', 0, b'i', 0]);
        let mut lxx = vec![0u8; 4];
        for (next, key, value) in [(1i32, "k1", "v1"), (0, "k2", "v2")] {
            lxx.extend(next.to_le_bytes());
            lxx.extend((value.len() as i16 * 2).to_le_bytes());
            lxx.push(key.len() as u8 * 2);
            lxx.extend(key.encode_utf16().flat_map(u16::to_le_bytes));
            lxx.extend(value.encode_utf16().flat_map(u16::to_le_bytes));
            lxx.push(0);
        }
        let content = [
            entry("$KERNEL.PURGE.ESBCACHE", &esb),
            entry("$KERNEL.PURGE.APPXFICACHE", &appfix),
            entry("$CI.CATALOGHINT", &hint),
            entry("LXXATTR", &lxx),
            entry("$LXUID", &[0xE8, 0x03, 0, 0]),
            entry(".CLASSINFO", &[1, 2]),
        ]
        .concat();
        let lines = sub_lines(&content);
        // The `$LXUID` value runs to the end of its entry (padding included).
        assert_eq!(
            lines,
            [
                "  Sub items",
                "  Name: $KERNEL.PURGE.ESBCACHE",
                "  $KERNEL.PURGE.ESBCACHE | Timestamp: 2024-06-29 02:02:46.0420291 Timestamp2: \
                 1601-01-01 00:00:00.0000000",
                "  Name: $KERNEL.PURGE.APPXFICACHE",
                "  $KERNEL.PURGE.APPFIXCACHE | Timestamp: 1601-01-01 00:00:00.0000000 Remaining \
                 bytes: AB-CD",
                "  Name: $CI.CATALOGHINT",
                "  $CI.CATALOGHINT | Hint: hi",
                "  Name: LXXATTR",
                "  Key: k1 --> v1",
                "  Key: k2 --> v2",
                "  Name: $LXUID",
                "  Name: $LXUID: E8-03-00-00-00",
                "  Name: .CLASSINFO",
                "  .ClassInfo: Not decoded",
            ]
        );
    }

    #[test]
    fn ea_decoders_that_throw_drop_the_whole_attribute() {
        // An LXATTRB time past year 9999.
        let mut bad = lxattrb_value();
        bad[40..48].copy_from_slice(&i64::MAX.to_le_bytes());
        assert!(ea_lines(&entry("LXATTRB", &bad)).is_empty());
        // A repeated LXXATTR key.
        let mut lxx = vec![0u8; 4];
        for next in [1i32, 0] {
            lxx.extend(next.to_le_bytes());
            lxx.extend(0i16.to_le_bytes());
            lxx.push(2);
            lxx.extend([b'k', 0]);
            lxx.push(0);
        }
        assert!(ea_lines(&entry("LXXATTR", &lxx)).is_empty());
        // An entry too short for the byte after its name's first.
        assert!(ea_lines(&[8, 0, 0, 0, 0, 0, 0, 0]).is_empty());
        // Empty content: just the three content lines.
        assert_eq!(ea_lines(&[]).len(), 3);
    }

    #[test]
    fn dotnet_double_matches_dotnet() {
        assert_eq!(dotnet_double(0.0), "0");
        assert_eq!(dotnet_double(0.5), "0.5");
        assert_eq!(dotnet_double(0.123456789), "0.123456789");
        assert_eq!(dotnet_double(-0.5), "-0.5");
        assert_eq!(dotnet_double(2.147483647), "2.147483647");
        assert_eq!(dotnet_double(2.0), "2");
        assert_eq!(dotnet_double(0.0001), "0.0001");
        assert_eq!(dotnet_double(0.00001), "1E-05");
        assert_eq!(dotnet_double(1e-9), "1E-09");
        assert_eq!(dotnet_double(-1.234e-6), "-1.234E-06");
        assert_eq!(dotnet_double(1e15), "1E+15");
        assert_eq!(dotnet_double(123456789012345.0), "123456789012345");
    }
}
