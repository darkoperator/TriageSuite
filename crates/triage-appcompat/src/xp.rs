//! Windows XP (`WindowsXP`, signature `0xDEADBEEF`; 64-bit XP uses the Windows
//! 2003 format): a 400-byte header (number of slots, number of entries in the
//! LRU array, the LRU array of slot numbers, most recently used first), then
//! 96 slots of 552 bytes: a 528-byte UTF-16 path, last-modified FILETIME, file
//! size, last-update FILETIME. Entries are returned in LRU order.

use std::collections::HashSet;

use crate::read::{clean_path, entry_time, i64_at, need, u32_at, utf16};
use crate::{Cache, CacheError, Executed, Os, ShimEntry};

const HEADER_SIZE: u64 = 400;
const SLOT_SIZE: u64 = 552;
/// The path field of a slot, and every entry's path size.
const PATH_SIZE: u16 = 528;
/// The LRU array is in the header, after its first 16 bytes.
const LRU_MAX: i32 = (HEADER_SIZE as i32 - 16) / 4;

/// The value's entries (`WindowsXP` constructor). A header too short for the
/// counts or the LRU array is an error, as upstream throws there.
pub(crate) fn parse(raw: &[u8]) -> Result<Cache, CacheError> {
    let mut errors = Vec::new();
    let mut entries = Vec::new();

    // Read as upstream does, though nothing uses it.
    let _slots = u32_at(raw, 4, "Number of slots")?;
    let mut count = u32_at(raw, 8, "Number of LRU entries")?.cast_signed();
    if count > LRU_MAX {
        errors.push(format!(
            "The LRU array has {count} entries, but there is room for {LRU_MAX}"
        ));
        count = LRU_MAX;
    }

    let mut seen = HashSet::new();
    for position in 0..count.max(0).unsigned_abs() {
        let lru_at = 16 + u64::from(position) * 4;
        let slot = u32_at(raw, lru_at, "LRU array")?;
        let position = position as usize;
        let at = HEADER_SIZE + u64::from(slot) * SLOT_SIZE;
        let entry = if seen.insert(slot) {
            read_slot(raw, at, slot, position)
        } else {
            Err(CacheError::new(format!(
                "Slot {slot} is in the LRU array more than once"
            )))
        };
        match entry {
            Ok(e) => entries.push(e),
            Err(e) => errors.push(format!("Entry {position} (slot {slot}): {e}")),
        }
    }

    Ok(Cache {
        os: Os::WindowsXp,
        entries,
        errors,
        warnings: Vec::new(),
    })
}

/// The slot at `at`: its path, cut at the first NUL and trimmed, and time.
fn read_slot(raw: &[u8], at: u64, slot: u32, position: usize) -> Result<ShimEntry, CacheError> {
    need(raw, at, SLOT_SIZE, &format!("Slot {slot}"))?;
    let path = utf16(raw, at, u64::from(PATH_SIZE), "Path")?;
    let path = path.split('\0').next().unwrap_or_default();
    let ft = i64_at(raw, at + u64::from(PATH_SIZE), "Last modified time")?;
    Ok(ShimEntry {
        position,
        path: clean_path(path.trim()),
        path_size: PATH_SIZE,
        modified_time: entry_time(ft),
        filetime: ft.cast_unsigned(),
        executed: Executed::NotApplicable,
        from_slack: false,
    })
}
