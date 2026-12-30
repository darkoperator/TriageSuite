//! Windows 8.0 (`"00ts"` entries) and 8.1 (`"10ts"`) (`Windows8x`): a 128-byte
//! header, then entries: signature, unknown, entry size (after these 12
//! bytes), path size, UTF-16 path, package data size and package data,
//! insertion flags, shim flags, last-modified FILETIME, data size, data.

use crate::read::{clean_path, entry_time, i64_at, need, slice, u16_at, u32_at, utf16};
use crate::{walk, Cache, CacheError, Executed, Os, ShimEntry};

/// The insertion flag Windows sets when the file was executed
/// (`AppCompatCache.InsertFlag.Executed`).
const INSERT_FLAG_EXECUTED: u32 = 0x2;

/// The value's entries (`Windows8x` constructor): `"10ts"` for
/// [`Os::Windows81`], `"00ts"` otherwise.
pub(crate) fn parse(raw: &[u8], os: Os) -> Cache {
    let signature = if os == Os::Windows81 {
        b"10ts"
    } else {
        b"00ts"
    };
    let (entries, errors) = walk(raw, 128, signature, |raw, index, position| {
        read_entry(raw, index, signature, position)
    });
    Cache {
        os,
        entries,
        errors,
        warnings: Vec::new(),
    }
}

/// An entry with `signature` at `index` (`Windows8x.ReadEntry`), and where the
/// next one starts.
pub(crate) fn read_entry(
    raw: &[u8],
    index: u64,
    signature: &[u8; 4],
    position: usize,
) -> Result<(ShimEntry, u64), CacheError> {
    // The signature was matched by the walk; the entry keeps no copy of it.
    let _ = signature;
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

    // Checked against the buffer only, as upstream does.
    let package_len = u16_at(raw, i, "Package data size")?;
    i = i.saturating_add(2).saturating_add(u64::from(package_len));

    let insert_flags = u32_at(raw, i, "Insertion flags")?;
    i = i.saturating_add(4);
    // Shim flags.
    i = i.saturating_add(4);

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
    slice(raw, i, u64::from(data_size), "Data")?;

    let executed = if insert_flags & INSERT_FLAG_EXECUTED != 0 {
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
