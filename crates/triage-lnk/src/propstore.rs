//! Whether ExtensionBlocks' `PropertyStore` constructor throws on a
//! `PropertyStoreDataBlock` payload, which is what makes Lnk call the block a
//! `DamagedDataBlock`.
//!
//! Two upstream versions matter, chosen by [`Flavor`]:
//!
//! - **ExtensionBlocks 2026.10.8** (LECmd 2026.10.2, `Flavor::Ez2026_10`):
//!   `PropertyStore.cs` 14-77 catches each sheet's exception and throws only
//!   when no sheet parsed and at least one failed. A sheet fails on an unknown
//!   value type id (`PropertySheet.cs` 745-749, 1121-1125).
//! - **ExtensionBlocks 2026.10.0** (JLECmd 2026.10.1, `Flavor::Legacy`): no
//!   per-sheet catch, so any bad sheet throws; the store loop stops quietly on
//!   a sheet size that is 0 or, as a `uint`, not below the payload length; an
//!   unknown value type id is recorded, not thrown, but recording it formats
//!   the bytes after the type's padding, which throws when there are none
//!   (`PropertySheet.cs` 275 and 532). Measured with JLECmd over
//!   the synthetic custom destinations file (plan ruling R3) and read from the
//!   2026.10.0 tag's source.
//!
//! Only framing is ported (plan ruling R2): the sheet header, the `1SPS`
//! version, the value framing, the reads that locate each value's type id,
//! the top-level type ids and the sheet terminator. An exception thrown while
//! decoding the content of a known type (a string length past the end, say,
//! or a duplicate property name) is not.

use triage_shellitems::Flavor;

/// `serializedVersion` every sheet must carry (`"1SPS"`).
const VERSION_1SPS: u32 = 0x5350_5331;

/// Format id of a sheet of named properties,
/// `d5cdd505-2e9c-101b-9397-08002b2cf9ae`, as stored (`Guid.ToByteArray`).
const NAMED_FMTID: [u8; 16] = [
    0x05, 0xD5, 0xCD, 0xD5, 0x9C, 0x2E, 0x1B, 0x10, 0x93, 0x97, 0x08, 0x00, 0x2B, 0x2C, 0xF9, 0xAE,
];

/// The top-level `case` labels of `switch (namedType)`, ExtensionBlocks
/// 2026.10.8 `PropertySheet.cs` lines 104-733; any other id reaches the
/// `default:` that throws (line 749).
const NAMED_TYPES: [u16; 19] = [
    0x000B, 0x0000, 0x0001, 0x0002, 0x0003, 0x0004, 0x0005, 0x0008, 0x000A, 0x0014, 0x0015, 0x0016,
    0x0013, 0x0017, 0x001F, 0x0040, 0x0041, 0x0042, 0x0048,
];

/// The top-level `case` labels of `switch (numericType)`, ExtensionBlocks
/// 2026.10.8 `PropertySheet.cs` lines 807-1108; any other id reaches the
/// `default:` that throws (line 1125).
const NUMERIC_TYPES: [u16; 15] = [
    0x1048, 0x001E, 0x0002, 0x001F, 0x000B, 0x0003, 0x0015, 0x0042, 0x0013, 0x0001, 0x101F, 0x0048,
    0x1011, 0x0040, 0x0008,
];

/// The top-level `case` labels of `switch (namedType)` in ExtensionBlocks
/// 2026.10.0 `PropertySheet.cs` lines 104-264: [`NAMED_TYPES`] without
/// 0x0048. Its `switch (numericType)` (lines 339-517) has the same labels as
/// [`NUMERIC_TYPES`].
const LEGACY_NAMED_TYPES: [u16; 18] = [
    0x000B, 0x0000, 0x0001, 0x0002, 0x0003, 0x0004, 0x0005, 0x0008, 0x000A, 0x0014, 0x0015, 0x0016,
    0x0013, 0x0017, 0x001F, 0x0040, 0x0041, 0x0042,
];

fn read_i32(d: &[u8], off: usize) -> Option<i32> {
    let b = d.get(off..off.checked_add(4)?)?;
    Some(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_u16(d: &[u8], off: usize) -> Option<u16> {
    let b = d.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

/// Whether ExtensionBlocks parses `payload` (the `PropertyStoreDataBlock`
/// minus its 8-byte size and signature) without throwing.
pub(crate) fn property_store_is_valid(payload: &[u8], flavor: Flavor) -> bool {
    match flavor {
        Flavor::Ez2026_10 => store_2026_10_8(payload),
        Flavor::Legacy => store_2026_10_0(payload),
    }
}

/// ExtensionBlocks 2026.10.8 `PropertyStore(byte[])`, `PropertyStore.cs` 14-77.
fn store_2026_10_8(payload: &[u8]) -> bool {
    let len = payload.len();
    if len < 4 {
        return true;
    }
    let (mut idx, mut good, mut errors) = (0usize, 0u32, 0u32);
    while idx.saturating_add(4) <= len {
        let Some(size) = read_i32(payload, idx) else {
            break;
        };
        if size == 0 {
            break;
        }
        let remaining = len - idx;
        let Some(size) = usize::try_from(size).ok().filter(|&s| s <= remaining) else {
            errors += 1;
            break;
        };
        if sheet_is_valid(&payload[idx..idx + size], Flavor::Ez2026_10) {
            good += 1;
        } else {
            errors += 1;
        }
        idx += size;
    }
    !(good == 0 && errors > 0)
}

/// ExtensionBlocks 2026.10.0 `PropertyStore(byte[])`: the loop runs while
/// `index < Length`, so 1-3 trailing bytes make `ToInt32` throw; it breaks on
/// `size == 0 || (uint)size >= Length`; an overrunning `Array.Copy` throws;
/// and every sheet is parsed outside any `try`.
fn store_2026_10_0(payload: &[u8]) -> bool {
    let len = payload.len();
    let mut idx = 0usize;
    while idx < len {
        let Some(size) = read_i32(payload, idx) else {
            return false;
        };
        // `(uint)serializedSize >= rawBytes.Length`: a negative size is huge.
        let size = size as u32 as usize;
        if size == 0 || size >= len {
            break;
        }
        let Some(sheet) = payload.get(idx..idx + size) else {
            return false;
        };
        if !sheet_is_valid(sheet, Flavor::Legacy) {
            return false;
        }
        idx += size;
    }
    true
}

/// Whether `PropertySheet(byte[])` parses `sheet` (a framed sheet, its own
/// size included) without throwing, as far as framing goes.
///
/// `PropertySheet.cs` 18-80 and 760-805 (2026.10.8; 2026.10.0 frames alike):
/// the size, the version and the 16-byte format id need 24 bytes, and the
/// version must be `1SPS`. Values follow as `i32 size` + body while the index
/// is inside the sheet: 4 bytes must be readable, 0 ends the list, and a
/// negative size or one past the end throws. The sheet's terminator is then
/// read at the index, so the list must have ended on that 0 (running off the
/// end leaves no 4 bytes to read).
fn sheet_is_valid(sheet: &[u8], flavor: Flavor) -> bool {
    if sheet.len() < 24 || read_i32(sheet, 4) != Some(VERSION_1SPS as i32) {
        return false;
    }
    let named = sheet[8..24] == NAMED_FMTID;
    let mut idx = 24usize;
    loop {
        // `while (sheetindex < contents.Length)` falls through to the
        // terminator read, which needs 4 bytes at `idx`; so does the size.
        let Some(size) = read_i32(sheet, idx) else {
            return false;
        };
        if size == 0 {
            return true;
        }
        let Some(value) = usize::try_from(size)
            .ok()
            .and_then(|s| sheet.get(idx..idx.checked_add(s)?))
        else {
            return false;
        };
        let type_ok = match (named, flavor) {
            (true, Flavor::Ez2026_10) => type_known(named_value_type(value), &NAMED_TYPES),
            (true, Flavor::Legacy) => {
                legacy_type_ok(value, named_value_type(value), &LEGACY_NAMED_TYPES)
            }
            (false, Flavor::Ez2026_10) => type_known(numeric_value_type(value), &NUMERIC_TYPES),
            (false, Flavor::Legacy) => {
                legacy_type_ok(value, numeric_value_type(value), &NUMERIC_TYPES)
            }
        };
        if !type_ok {
            return false;
        }
        idx += value.len();
    }
}

/// 2026.10.8 throws on an id outside `known` (the `default:` throws).
fn type_known(located: Option<(u16, usize)>, known: &[u16]) -> bool {
    located.is_some_and(|(t, _)| known.contains(&t))
}

/// 2026.10.0's `default:` records an id outside `known` instead of throwing,
/// but formats it with `BitConverter.ToString(value, typeOffset + 4)` (past
/// the type and its 2 padding bytes; `PropertySheet.cs` 275 and 532), which
/// throws unless that index is inside the value.
fn legacy_type_ok(value: &[u8], located: Option<(u16, usize)>, known: &[u16]) -> bool {
    located.is_some_and(|(t, offset)| {
        known.contains(&t) || offset.checked_add(4).is_some_and(|i| i < value.len())
    })
}

/// A named value's type id and its offset, or `None` where reaching it
/// throws: `i32 size`, `i32 nameSize`, a reserved byte,
/// `GetString(value, 9, nameSize - 2)` (so `nameSize >= 2` and the name
/// inside the value), then `u16 type` at `9 + nameSize`
/// (`PropertySheet.cs` 84-98).
fn named_value_type(value: &[u8]) -> Option<(u16, usize)> {
    let name_size = usize::try_from(read_i32(value, 4)?).ok()?;
    if name_size < 2 || 9 + (name_size - 2) > value.len() {
        return None;
    }
    let offset = 9usize.checked_add(name_size)?;
    Some((read_u16(value, offset)?, offset))
}

/// A numeric value's type id and its offset: `i32 size`, `i32 id`, a
/// reserved byte, then `u16 type` at 9 (`PropertySheet.cs` 791-801).
fn numeric_value_type(value: &[u8]) -> Option<(u16, usize)> {
    read_i32(value, 4)?;
    Some((read_u16(value, 9)?, 9))
}
