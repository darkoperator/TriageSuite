//! Windows 2003/Vista/2008 (`VistaWin2k3Win2k8`) and Windows 7/2008 R2
//! (`Windows7`) (`EntryTable`): a header with the number of entries at 4, then
//! fixed-size entries (path size `u16`, maximum path size `u16`, path offset,
//! last-modified FILETIME, insertion flags, ...) whose paths lie elsewhere in
//! the value. The layout differs between 32- and 64-bit Windows, so it is
//! checked against the data.

use crate::read::{clean_path, entry_time, fits, i64_at, u16_at, u32_at, utf16};
use crate::{CacheError, Executed, ShimEntry};

/// The insertion flag Windows sets when the file was executed
/// (`AppCompatCache.InsertFlag.Executed`).
const INSERT_FLAG_EXECUTED: u32 = 0x2;

/// Where an entry's fields lie (`EntryTable.Layout`). The data size and offset
/// (Windows 7) are not read: no column uses them.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Layout {
    pub(crate) entry_size: u64,
    pub(crate) path_offset_at: u64,
    /// The path offset is an `i64` (64-bit Windows) rather than a `u32`.
    pub(crate) path_offset_64: bool,
    pub(crate) time_at: u64,
    pub(crate) flags_at: u64,
}

pub(crate) const VISTA32: Layout = Layout {
    entry_size: 24,
    path_offset_at: 4,
    path_offset_64: false,
    time_at: 8,
    flags_at: 16,
};
pub(crate) const VISTA64: Layout = Layout {
    entry_size: 32,
    path_offset_at: 8,
    path_offset_64: true,
    time_at: 16,
    flags_at: 24,
};
pub(crate) const WIN7X86: Layout = Layout {
    entry_size: 32,
    path_offset_at: 4,
    path_offset_64: false,
    time_at: 8,
    flags_at: 16,
};
pub(crate) const WIN7X64: Layout = Layout {
    entry_size: 48,
    path_offset_at: 8,
    path_offset_64: true,
    time_at: 16,
    flags_at: 24,
};

/// Whether to read with the 32-bit layout (`EntryTable.Is32Bit`): the hinted
/// layout when the first entry makes sense with it, else the other one when
/// that one does (the hive's architecture value can be missing or wrong), else
/// the hinted one. Taking the other one adds upstream's warning to `warnings`.
pub(crate) fn is_32bit(
    raw: &[u8],
    table_start: u64,
    count: i32,
    hint: bool,
    (l32, l64): (&Layout, &Layout),
    warnings: &mut Vec<String>,
) -> bool {
    let (hinted, other) = if hint { (l32, l64) } else { (l64, l32) };
    if plausible(raw, table_start, count, hinted) || !plausible(raw, table_start, count, other) {
        return hint;
    }
    warnings.push(format!(
        "The AppCompatCache entries are laid out as on {} bit Windows, which is how they will be read",
        if hint { 64 } else { 32 }
    ));
    !hint
}

/// The first entry makes sense with layout `l` (`EntryTable.Plausible`).
fn plausible(raw: &[u8], table_start: u64, count: i32, l: &Layout) -> bool {
    if count == 0 || !fits(raw, table_start, l.entry_size) {
        return false;
    }
    let (Ok(size), Ok(max), Ok(offset)) = (
        u16_at(raw, table_start, "Path size"),
        u16_at(raw, table_start.saturating_add(2), "Maximum path size"),
        path_offset(raw, table_start, l),
    ) else {
        return false;
    };
    // i64 arithmetic, as upstream: a negative count makes the bound negative.
    let table_end = i64::try_from(table_start)
        .unwrap_or(i64::MAX)
        .saturating_add(i64::from(count).saturating_mul(l.entry_size.cast_signed()));
    size % 2 == 0
        && max >= size
        && offset >= table_end
        && u64::try_from(offset).is_ok_and(|o| fits(raw, o, u64::from(size)))
}

/// The entry at `at`'s path offset, as the signed value upstream compares.
fn path_offset(raw: &[u8], at: u64, l: &Layout) -> Result<i64, CacheError> {
    let field = at.saturating_add(l.path_offset_at);
    if l.path_offset_64 {
        i64_at(raw, field, "Path offset")
    } else {
        u32_at(raw, field, "Path offset").map(i64::from)
    }
}

/// Entries 0 to `count - 1` (`EntryTable.Read`). One that cannot be read goes
/// to `errors` and the rest are still read; the first that lies past the end
/// of the data ends the walk.
pub(crate) fn read(
    raw: &[u8],
    table_start: u64,
    count: i32,
    l: &Layout,
    flags_mean_executed: bool,
    errors: &mut Vec<String>,
) -> Vec<ShimEntry> {
    let mut entries = Vec::new();
    for n in 0..count.max(0) {
        let position = n.unsigned_abs() as usize;
        let at =
            table_start.saturating_add(u64::from(n.unsigned_abs()).saturating_mul(l.entry_size));
        if !fits(raw, at, l.entry_size) {
            errors.push(format!(
                "Entries {n} to {} are past the end of the data (0x{:X} bytes)",
                count - 1,
                raw.len()
            ));
            break;
        }
        match read_entry(raw, at, position, l, flags_mean_executed) {
            Ok(entry) => entries.push(entry),
            Err(e) => errors.push(format!("Entry {n} at offset 0x{at:X}: {e}")),
        }
    }
    entries
}

/// The entry at `at`, which fits.
fn read_entry(
    raw: &[u8],
    at: u64,
    position: usize,
    l: &Layout,
    flags_mean_executed: bool,
) -> Result<ShimEntry, CacheError> {
    let path_size = u16_at(raw, at, "Path size")?;
    // A negative offset prints as upstream's: two's complement hex, past the end.
    let offset = path_offset(raw, at, l)?.cast_unsigned();
    let path = clean_path(&utf16(raw, offset, u64::from(path_size), "Path")?);
    let ft = i64_at(raw, at.saturating_add(l.time_at), "Last modified time")?;
    let flags = u32_at(raw, at.saturating_add(l.flags_at), "Insertion flags")?;
    let executed = if !flags_mean_executed {
        Executed::NotApplicable
    } else if flags & INSERT_FLAG_EXECUTED != 0 {
        Executed::Yes
    } else {
        Executed::No
    };
    Ok(ShimEntry {
        position,
        path,
        path_size,
        modified_time: entry_time(ft),
        filetime: ft.cast_unsigned(),
        executed,
        from_slack: false,
    })
}
