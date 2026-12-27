//! Windows 10 and 11 (`Windows10`): a header (0x30 bytes, or 0x34 from the
//! Creators Update on) whose first `u32` is its own size, then `"10ts"`
//! entries: signature, unknown, entry size (after these 12 bytes), path size,
//! UTF-16 path, last-modified FILETIME, data size, data.

use crate::read::{clean_path, entry_time, i64_at, need, slice, u16_at, u32_at, utf16};
use crate::{data_tags, walk, Cache, CacheError, Executed, Os, ShimEntry, EXECUTED_TAG};

/// The value's entries (`Windows10` constructor). `os` says which header.
pub(crate) fn parse(raw: &[u8], os: Os) -> Result<Cache, CacheError> {
    let header_size = u32_at(raw, 0, "Header size")?;
    // Read for its bounds check only, as upstream's ExpectedEntries is.
    let count_at = if header_size == 0x34 { 0x28 } else { 0x24 };
    u32_at(raw, count_at, "Number of entries")?;
    let (entries, errors) = walk(raw, u64::from(header_size), b"10ts", read_entry);
    Ok(Cache {
        os,
        entries,
        errors,
        warnings: Vec::new(),
    })
}

/// A `"10ts"` entry at `index` (`Windows10.ReadEntry`), and where the next
/// one starts.
pub(crate) fn read_entry(
    raw: &[u8],
    index: u64,
    position: usize,
) -> Result<(ShimEntry, u64), CacheError> {
    let entry_size = u64::from(u32_at(raw, index.saturating_add(8), "Entry size")?);
    let body = index.saturating_add(12);
    let next = body.saturating_add(entry_size);
    need(raw, body, entry_size, "Entry")?;

    let mut i = body;
    let path_size = u16_at(raw, i, "Path size")?;
    i = i.saturating_add(2);
    if i.saturating_add(u64::from(path_size)) > next {
        return Err(CacheError::new(format!(
            "Path size 0x{path_size:X} is past the end of the entry"
        )));
    }
    let path = clean_path(&utf16(raw, i, u64::from(path_size), "Path")?);
    i = i.saturating_add(u64::from(path_size));

    let ft = i64_at(raw, i, "Last modified time")?;
    i = i.saturating_add(8);

    let data_size = u32_at(raw, i, "Data size")?;
    i = i.saturating_add(4);
    // Upstream reads the size as an int: past i32::MAX it is negative.
    if i32::try_from(data_size).is_err() || i.saturating_add(u64::from(data_size)) > next {
        return Err(CacheError::new(format!(
            "Data size 0x{data_size:X} is past the end of the entry"
        )));
    }
    let data = slice(raw, i, u64::from(data_size), "Data")?;
    let executed = if data_tags(data).any(|(tag, _)| tag == EXECUTED_TAG) {
        Executed::Yes
    } else {
        Executed::No
    };

    let entry = ShimEntry {
        position,
        path,
        path_size,
        modified_time: entry_time(ft),
        filetime: ft.cast_unsigned(),
        executed,
        from_slack: false,
    };
    Ok((entry, next))
}
