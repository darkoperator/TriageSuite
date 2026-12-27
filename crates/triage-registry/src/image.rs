//! Reads over a hive image's raw bytes that notatin does not offer: every
//! cell as Registry 2026.10.1's hbin walk visits it, and a value's data
//! slack (`VkCellRecord.ValueDataSlack`).
//!
//! Everything here is pure over `&[u8]` (the image [`crate::Hive::image`]
//! holds, base block first) and total: a size, offset or count that points
//! outside the image ends the walk or gives no slack, as Registry's bounded
//! reads and `catch` paths do. Offsets are relative to the first hbin, the
//! form a cell offset takes in the hive (file offset − 4096).

/// The base block in front of the first hbin.
pub(crate) const BASE_BLOCK: usize = 4096;
/// The hbin header in front of its first cell.
const HBIN_HEADER: usize = 0x20;
/// How far Registry steps past an hbin whose size field is 0.
const ZERO_HBIN_STEP: usize = 4096;
/// The data a big-data segment holds (`VkCellRecord.ReadDataBlock`).
pub(crate) const BIG_DATA_SEGMENT: usize = 16344;
/// The data-size bit that marks resident data.
pub(crate) const RESIDENT: u32 = 0x8000_0000;

/// One cell as Registry's hbin walk sees it (RegistryHive.cs:736-828, HBinRecord.cs:115-150).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawCell<'a> {
    /// Relative to the first hbin (hive cell-offset form).
    pub offset: u32,
    /// The size field is > 0.
    pub free: bool,
    /// abs(size) bytes, size field included.
    pub bytes: &'a [u8],
}

/// The cells of a hive image in hbin order; see [`hbin_cells`].
pub struct HbinCells<'a> {
    image: &'a [u8],
    /// File offset of the next hbin header to read.
    next_hbin: usize,
    /// File offset of the next cell, and the end of the current hbin's
    /// cells; `None` between hbins.
    cell: Option<(usize, usize)>,
    done: bool,
}

/// Every cell of `image`, free and allocated, as Registry 2026.10.1 walks
/// them.
///
/// hbins (`RegistryHive`): from file offset 4096 while a whole hbin header
/// fits. An hbin whose size field is 0 is stepped over 4096 bytes at a time;
/// a missing `hbin` signature, or a size under 0x20 or over `i32::MAX`, ends
/// the walk; otherwise the next hbin is `size` bytes on. Registry walks to
/// the end of the file, whatever the base block's hive bins size says
/// (`hiveLength` is raised to the file length when the header's is smaller,
/// and cut to it when larger).
///
/// cells (`HBinRecord.Process`): from 0x20 into the hbin, while inside it
/// (and the image). A cell whose absolute size is under 8, or that runs past
/// the hbin, ends that hbin's cells; the next hbin is still walked. An hbin
/// that runs past the end of the image gives no cells at all when its walk
/// reaches a size field the image cuts (Registry's read throws there and the
/// whole hbin is lost); see [`size_read_crosses_end`].
pub fn hbin_cells(image: &[u8]) -> HbinCells<'_> {
    HbinCells {
        image,
        next_hbin: BASE_BLOCK,
        cell: None,
        done: false,
    }
}

pub(crate) fn u32_at(image: &[u8], at: usize) -> Option<u32> {
    let end = at.checked_add(4)?;
    let b: [u8; 4] = image.get(at..end)?.try_into().ok()?;
    Some(u32::from_le_bytes(b))
}

pub(crate) fn u16_at(image: &[u8], at: usize) -> Option<u16> {
    let end = at.checked_add(2)?;
    let b: [u8; 2] = image.get(at..end)?.try_into().ok()?;
    Some(u16::from_le_bytes(b))
}

/// `RegistryBase.ReadBytesFromHive(4096 + offset, len)`: as many of the
/// `len` bytes at hive offset `offset` as the image holds, none when the
/// offset is past it.
pub(crate) fn read_hive(image: &[u8], offset: u32, len: u64) -> &[u8] {
    let at = BASE_BLOCK.saturating_add(usize::try_from(offset).unwrap_or(usize::MAX));
    let len = usize::try_from(len).unwrap_or(usize::MAX);
    let end = at.saturating_add(len).min(image.len());
    image.get(at..end).unwrap_or_default()
}

/// A cell size field as Registry's `Helpers.AbsSize` reads it: `int.MinValue`
/// is `int.MaxValue`.
pub(crate) fn abs_size(raw: u32) -> usize {
    let size = i32::from_le_bytes(raw.to_le_bytes());
    usize::try_from(size.checked_abs().unwrap_or(i32::MAX)).unwrap_or(0)
}

impl<'a> HbinCells<'a> {
    /// The next cell of the current hbin, or `None` (and leave the hbin)
    /// when it has no more.
    fn next_cell(&mut self, at: usize, end: usize) -> Option<RawCell<'a>> {
        self.cell = None;
        if at >= end {
            return None;
        }
        let raw = u32_at(self.image, at)?;
        let size = abs_size(raw);
        let cell_end = at.checked_add(size)?;
        if size < 8 || cell_end > end {
            return None;
        }
        let bytes = self.image.get(at..cell_end)?;
        let offset = u32::try_from(at.checked_sub(BASE_BLOCK)?).ok()?;
        self.cell = Some((cell_end, end));
        Some(RawCell {
            offset,
            free: i32::from_le_bytes(raw.to_le_bytes()) > 0,
            bytes,
        })
    }

    /// Enters the next hbin; false when the walk is over.
    fn enter_hbin(&mut self) -> bool {
        let image = self.image;
        loop {
            let off = self.next_hbin;
            if off.checked_add(HBIN_HEADER).is_none_or(|e| e > image.len()) {
                return false;
            }
            let Some(size) = u32_at(image, off + 8) else {
                return false;
            };
            if size == 0 {
                self.next_hbin = off.saturating_add(ZERO_HBIN_STEP);
                continue;
            }
            if image.get(off..off + 4) != Some(b"hbin") {
                return false;
            }
            if size < HBIN_HEADER as u32 || size > i32::MAX as u32 {
                return false;
            }
            let size = size as usize;
            let declared_end = off.saturating_add(size);
            self.next_hbin = declared_end;
            if declared_end > image.len()
                && size_read_crosses_end(image, off + HBIN_HEADER, declared_end)
            {
                continue;
            }
            self.cell = Some((off + HBIN_HEADER, declared_end.min(image.len())));
            return true;
        }
    }
}

/// Whether the cell walk of an hbin that runs past the image (cells from
/// `at`, the hbin declaring `declared_end`) comes to a size field the image
/// does not wholly hold before it stops. Registry reads the hbin cut to the
/// file but walks to its declared size, and that read throws out of
/// `HBinRecord.Process`, losing every record of the hbin; a cell that is too
/// small or runs past the image stops the walk first and keeps them.
fn size_read_crosses_end(image: &[u8], mut at: usize, declared_end: usize) -> bool {
    while at < declared_end {
        let Some(raw) = u32_at(image, at) else {
            return true;
        };
        let size = abs_size(raw);
        match at.checked_add(size) {
            Some(end) if size >= 8 && end <= image.len() => at = end,
            _ => return false,
        }
    }
    false
}

impl<'a> Iterator for HbinCells<'a> {
    type Item = RawCell<'a>;

    fn next(&mut self) -> Option<RawCell<'a>> {
        while !self.done {
            if let Some((at, end)) = self.cell {
                if let Some(cell) = self.next_cell(at, end) {
                    return Some(cell);
                }
            } else if !self.enter_hbin() {
                self.done = true;
            }
        }
        None
    }
}

/// `VkCellRecord.ValueDataSlack`: the data cell's bytes after the data.
///
/// `data_size_raw` and `data_offset_relative` are the vk's fields as stored.
/// Resident data (high bit set) has no data cell and so no slack. Otherwise
/// the data cell is the abs(size) bytes at 4096 + offset (as many as the
/// image holds), the data `len = data_size_raw & 0x7FFF_FFFF` bytes after its
/// size field, and the slack the rest of the cell.
///
/// Big data (`len > 16344` in a hive of minor version > 3): the data runs
/// through the `db` cell's segments (count at +6, list offset at +8), each
/// giving up to 16344 bytes after its size field, and the slack is what is
/// left past `len`: the last segment's bytes after the data. A `db` that
/// declares surplus segments is cut short; see [`big_data_slack`].
///
/// A data cell, `db` cell, list or segment that is not in the image gives
/// an empty result. That is our rule, not a full port: Registry 2026.10
/// returns empty slack this way only for a free vk; for an allocated vk it
/// skips a missing segment and keeps the rest. Diverging there is
/// deliberate, and only a malformed hive tells the two apart.
pub fn value_data_slack(
    image: &[u8],
    minor_version: u32,
    data_size_raw: u32,
    data_offset_relative: u32,
) -> Vec<u8> {
    if data_size_raw & RESIDENT != 0 {
        return Vec::new();
    }
    let len = (data_size_raw & !RESIDENT) as usize;
    let slack = if len > BIG_DATA_SEGMENT && minor_version > 3 {
        big_data_slack(image, data_offset_relative, len)
    } else {
        cell(image, data_offset_relative)
            .and_then(|c| c.get(4usize.checked_add(len)?..).map(<[u8]>::to_vec))
    };
    slack.unwrap_or_default()
}

/// The cell at hive offset `offset`: abs(size) bytes, size field included,
/// cut to the image (`RegistryBase.ReadBytesFromHive`). `None` when not even
/// the size field is there.
fn cell(image: &[u8], offset: u32) -> Option<&[u8]> {
    let at = BASE_BLOCK.checked_add(offset as usize)?;
    let size = abs_size(u32_at(image, at)?);
    let end = at.saturating_add(size).min(image.len());
    image.get(at..end)
}

/// A big-data value's slack: the bytes of its segments past the first `len`
/// of them put together; `None` when a segment it needs is missing or the
/// segments hold fewer than `len` bytes.
///
/// The first `len` bytes are counted, not kept, and the walk stops after the
/// segment that carries the total past `len`, so the slack is at most one
/// 16344-byte window. A written hive's `db` lists exactly ceil(len / 16344)
/// segments, so this is Registry's slack byte for byte. A `db` declaring
/// surplus segments is a deliberate divergence: Registry concatenates every
/// one (65535 entries naming one segment build about 1 GB), we stop, and a
/// surplus segment missing from the image no longer empties the result.
fn big_data_slack(image: &[u8], db_offset: u32, len: usize) -> Option<Vec<u8>> {
    let db = cell(image, db_offset)?;
    let count = u16_at(db, 6)?;
    let list = cell(image, u32_at(db, 8)?)?;
    let mut total = 0usize;
    for i in 1..=usize::from(count) {
        let segment = cell(image, u32_at(list, i * 4)?)?;
        let take = BIG_DATA_SEGMENT.min(segment.len().checked_sub(4)?);
        let window = segment.get(4..4 + take)?;
        let end = total.checked_add(window.len())?;
        if end > len {
            return window.get(len.checked_sub(total)?..).map(<[u8]>::to_vec);
        }
        total = end;
    }
    (total == len).then(Vec::new)
}
