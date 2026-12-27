//! The key nodes and value records Registry 2026.10.1 keeps from its hbin
//! walk with `recoverDeleted` on (`HBinRecord.Process`), and the carving of
//! free records out of cell slack (`ExtractRecordsFromSlack`).

use std::collections::HashMap;

use chrono::Datelike;
use triage_core::timestamp::filetime_to_datetime;

use super::record::{
    NkRecord, VkRecord, KEY_COMP_NAME, NK_NAME, NK_NAME_LEN, VK_NAME, VK_NAME_LEN,
};
use crate::image::{abs_size, read_hive, u16_at, u32_at, RawCell, BASE_BLOCK};

/// `HBinRecord`'s minimum lengths for a recoverable record.
const NK_MIN: usize = 0x30;
const VK_MIN: usize = 0x18;
/// An `lk` cell shorter than this is data (`HBinRecord.Process`).
const LK_MIN: usize = 0x50;
/// `SkCellRecord`'s constructor reads the descriptor length at 0x14.
const SK_MIN: usize = 0x18;
/// The longest remnant read past its cell (Registry issue #20).
const PAST_CELL_MAX: usize = 0x10000;

/// A key node or value record of the catalogue.
#[derive(Debug, Clone, Copy)]
pub enum Record<'a> {
    Nk(NkRecord<'a>),
    Vk(VkRecord<'a>),
}

impl Record<'_> {
    /// The record's offset, relative to the first hbin.
    pub fn offset(&self) -> u32 {
        match self {
            Record::Nk(nk) => nk.offset,
            Record::Vk(vk) => vk.offset,
        }
    }
}

/// Records keyed by cell offset, first one wins (RegistryHive's
/// `CellRecords.ContainsKey` guard), in insertion order.
#[derive(Debug, Default)]
pub struct Catalogue<'a> {
    records: Vec<Record<'a>>,
    by_offset: HashMap<u32, usize>,
}

impl<'a> Catalogue<'a> {
    /// The record at `offset`.
    pub fn get(&self, offset: u32) -> Option<&Record<'a>> {
        self.records.get(*self.by_offset.get(&offset)?)
    }

    /// Every record, in insertion order.
    pub fn records(&self) -> impl Iterator<Item = &Record<'a>> {
        self.records.iter()
    }

    fn insert(&mut self, record: Record<'a>) {
        let next = self.records.len();
        if let std::collections::hash_map::Entry::Vacant(slot) =
            self.by_offset.entry(record.offset())
        {
            slot.insert(next);
            self.records.push(record);
        }
    }
}

/// A record's bytes, read in place from the image (`ReadBytesFromHive`).
fn in_image(image: &[u8], offset: u32, len: usize) -> &[u8] {
    read_hive(image, offset, u64::try_from(len).unwrap_or(u64::MAX))
}

/// The catalogue of `cells` (an hbin walk of `image`), as
/// `HBinRecord.Process` builds it with `recoverDeleted` on. By the cell's
/// signature (`bytes[4..6]`):
///
/// - `nk` of 0x30 bytes or more, `vk` of 0x18 or more: an allocated one is
///   a record, a free one is carved. Shorter ones give nothing.
/// - `lf`, `lh`, `li`, `ri`, `db`: carved, free or allocated.
/// - `lk` of 0x50 bytes or more: carved when free (an allocated one is a
///   record Registry keeps, but not a key node or value), unless its
///   UTF-16 name runs past the cell, where `LkCellRecord` throws.
/// - `sk` of 0x18 bytes or more: carved when free.
/// - Anything else, an `lk` under 0x50 bytes included: data, carved.
///
/// Records go in walk order, carved ones in the order [`carve`] finds them;
/// a second record at an offset already taken is dropped.
pub fn catalogue<'a>(image: &'a [u8], cells: impl Iterator<Item = RawCell<'a>>) -> Catalogue<'a> {
    let mut out = Catalogue::default();
    for cell in cells {
        let bytes = cell.bytes;
        let len = bytes.len();
        let carved = match bytes.get(4..6).unwrap_or_default() {
            b"nk" if len >= NK_MIN => {
                if !cell.free {
                    out.insert(Record::Nk(NkRecord {
                        offset: cell.offset,
                        bytes,
                    }));
                }
                cell.free
            }
            b"vk" if len >= VK_MIN => {
                if !cell.free {
                    out.insert(Record::Vk(VkRecord {
                        offset: cell.offset,
                        bytes,
                    }));
                }
                cell.free
            }
            b"nk" | b"vk" => false,
            b"lk" if len >= LK_MIN => cell.free && lk_constructs(bytes),
            b"sk" => cell.free && len >= SK_MIN,
            _ => true,
        };
        if carved {
            for record in carve(image, bytes, cell.offset) {
                out.insert(record);
            }
        }
    }
    out
}

/// Whether `LkCellRecord`'s constructor gets through `bytes`: it throws
/// only on a UTF-16 name that runs past them.
fn lk_constructs(bytes: &[u8]) -> bool {
    let flags = u16_at(bytes, 6).unwrap_or(0);
    let name_len = usize::from(u16_at(bytes, NK_NAME_LEN).unwrap_or(0));
    flags & KEY_COMP_NAME != 0 || NK_NAME + name_len <= bytes.len()
}

/// `ExtractRecordsFromSlack` over one cell's bytes (`cell` = the whole cell,
/// size field included, at hive offset `cell_offset`).
///
/// A candidate is every `i` from 5 on where `cell[i]` is `k`, `cell[i-1]`
/// `n` or `v` and `cell[i-2]` 0x00 or 0xFF; the record starts at `i - 5`.
/// Its size is `AbsSize` of the i32 there; 3 or less is skipped. When the
/// size runs past the cell (issue #20) the record is read from the image
/// instead, but only when it lies wholly inside it and is at most 0x10000
/// bytes. A read under 6 bytes is skipped.
///
/// - `nk`: more than 0x30 bytes, and read past its cell, more than 0x50
///   holding its whole name. Kept only when its last-written time is a
///   valid FILETIME in a year after 1900.
/// - `vk`: at least 0x18 bytes, and read past its cell, its whole name.
///
/// A carved record's offset is `cell_offset` plus its start, and it reads
/// its fields in place from the image, as Registry's records do.
pub fn carve<'a>(image: &'a [u8], cell: &'a [u8], cell_offset: u32) -> Vec<Record<'a>> {
    let mut out = Vec::new();
    for i in 5..cell.len() {
        let hit = cell.get(i - 2..=i).is_some_and(|w| {
            matches!(w[0], 0x00 | 0xFF) && matches!(w[1], b'n' | b'v') && w[2] == b'k'
        });
        if hit {
            if let Some(record) = carve_at(image, cell, cell_offset, i - 5) {
                out.push(record);
            }
        }
    }
    out
}

/// The record a candidate at `start` in `cell` gives, if any.
fn carve_at<'a>(
    image: &'a [u8],
    cell: &'a [u8],
    cell_offset: u32,
    start: usize,
) -> Option<Record<'a>> {
    let declared = abs_size(u32_at(cell, start)?);
    if declared <= 3 {
        return None;
    }
    let offset = cell_offset.checked_add(u32::try_from(start).ok()?)?;
    let past_cell = cell.len().saturating_sub(start) < declared;
    let raw = if past_cell {
        let absolute = BASE_BLOCK.checked_add(usize::try_from(offset).ok()?)?;
        if absolute.checked_add(declared)? > image.len() || declared > PAST_CELL_MAX {
            return None;
        }
        image.get(absolute..absolute + declared)?
    } else {
        cell.get(start..start.checked_add(declared)?)?
    };
    if raw.len() < 6 {
        return None;
    }
    match raw.get(4..6)? {
        b"nk" => {
            if raw.len() <= NK_MIN {
                return None;
            }
            if past_cell {
                let name_end = NK_NAME + usize::from(u16_at(raw, NK_NAME_LEN)?);
                if raw.len() <= NK_NAME || name_end > raw.len() {
                    return None;
                }
            }
            let nk = NkRecord {
                offset,
                bytes: in_image(image, offset, raw.len()),
            };
            let year = filetime_to_datetime(i128::from(nk.last_write_raw()))?.year();
            (year > 1900).then_some(Record::Nk(nk))
        }
        b"vk" => {
            if raw.len() < VK_MIN {
                return None;
            }
            if past_cell && VK_NAME + usize::from(u16_at(raw, VK_NAME_LEN)?) > raw.len() {
                return None;
            }
            Some(Record::Vk(VkRecord {
                offset,
                bytes: in_image(image, offset, raw.len()),
            }))
        }
        _ => None,
    }
}
