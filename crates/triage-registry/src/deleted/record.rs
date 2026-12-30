//! Key-node and value records read in place from the hive image, as
//! Registry 2026.10.1's `NkCellRecord` and `VkCellRecord` read them.
//!
//! A record is the bytes at `4096 + offset`, as many as its length asks and
//! the image holds. A field past those bytes reads as 0, and a field cut
//! short keeps the bytes that are there (`Fallback`): Registry reads a
//! damaged record's fields that way rather than stopping the parse.
//! Everything here is total.

use crate::image::{abs_size, read_hive as read, BIG_DATA_SEGMENT, RESIDENT};

/// `NkCellRecord.FlagEnum.CompressedName`.
pub(super) const KEY_COMP_NAME: u16 = 0x0020;
/// Where a key node's name starts, and its length field.
pub(super) const NK_NAME: usize = 0x50;
pub(super) const NK_NAME_LEN: usize = 0x4C;
/// Where a value record's name starts, and its length field.
pub(super) const VK_NAME: usize = 0x18;
pub(super) const VK_NAME_LEN: usize = 0x06;
/// Where a value record's resident data sits (its data-offset field).
const VK_RESIDENT_DATA: usize = 0x0C;
/// `VkCellRecord.DevpropMaskType`.
const DEVPROP_MASK_TYPE: u32 = 0x0FFF;
/// The name Registry gives a free record whose name it cannot read.
const UNABLE: &str = "(Unable to determine name)";

/// A key node read in place from the image: `bytes` = image[4096 + offset
/// ..][..len], clamped; a field past `bytes` reads as 0
/// (`NkCellRecord.Fallback`).
#[derive(Debug, Clone, Copy)]
pub struct NkRecord<'a> {
    /// Relative to the first hbin (hive cell-offset form).
    pub offset: u32,
    pub bytes: &'a [u8],
}

/// A value record read in place from the image; see [`NkRecord`].
#[derive(Debug, Clone, Copy)]
pub struct VkRecord<'a> {
    /// Relative to the first hbin (hive cell-offset form).
    pub offset: u32,
    pub bytes: &'a [u8],
}

/// The little-endian field of `width` bytes at `at`; the bytes past the end
/// of `bytes` count as 0.
fn field(bytes: &[u8], at: usize, width: usize) -> u64 {
    (0..width).rev().fold(0u64, |v, i| {
        let byte = at.checked_add(i).and_then(|j| bytes.get(j)).copied();
        (v << 8) | u64::from(byte.unwrap_or(0))
    })
}

fn u16_field(bytes: &[u8], at: usize) -> u16 {
    u16::try_from(field(bytes, at, 2)).unwrap_or(0)
}

fn u32_field(bytes: &[u8], at: usize) -> u32 {
    u32::try_from(field(bytes, at, 4)).unwrap_or(0)
}

/// The size field as Registry's `I32(0) > 0` reads it.
fn is_free(bytes: &[u8]) -> bool {
    i32::from_le_bytes(u32_field(bytes, 0).to_le_bytes()) > 0
}

/// `Helpers.Latin1`: one char per byte, cut to the bytes there are.
fn latin1(bytes: &[u8], at: usize, len: usize) -> String {
    let end = at.saturating_add(len).min(bytes.len());
    bytes
        .get(at..end)
        .unwrap_or_default()
        .iter()
        .map(|&b| char::from(b))
        .collect()
}

/// `Encoding.Unicode.GetString`: UTF-16LE, each unpaired surrogate and a
/// dangling odd byte as U+FFFD.
fn utf16(bytes: &[u8]) -> String {
    let (pairs, rest) = bytes.as_chunks::<2>();
    let units: Vec<u16> = pairs.iter().map(|p| u16::from_le_bytes(*p)).collect();
    let mut s = String::from_utf16_lossy(&units);
    if !rest.is_empty() {
        s.push(char::REPLACEMENT_CHARACTER);
    }
    s
}

/// The `len` bytes at `at`, when all of them are there.
fn whole(bytes: &[u8], at: usize, len: usize) -> Option<&[u8]> {
    bytes.get(at..at.checked_add(len)?)
}

/// An allocated record's UTF-16 name: the bytes there are, cut to an even
/// length (`Math.Min(NameLength, raw.Length - start) / 2 * 2`).
fn utf16_cut(bytes: &[u8], at: usize, len: usize) -> String {
    let there = bytes.len().saturating_sub(at).min(len) / 2 * 2;
    utf16(whole(bytes, at, there).unwrap_or_default())
}

impl NkRecord<'_> {
    /// The size field is > 0.
    pub fn free(&self) -> bool {
        is_free(self.bytes)
    }

    /// `Helpers.AbsSize` of the size field.
    pub fn size(&self) -> u32 {
        u32::try_from(abs_size(u32_field(self.bytes, 0))).unwrap_or(u32::MAX)
    }

    /// 0x06.
    pub fn flags(&self) -> u16 {
        u16_field(self.bytes, 0x06)
    }

    /// The last-written FILETIME at 0x08, as stored.
    pub fn last_write_raw(&self) -> i64 {
        i64::from_le_bytes(field(self.bytes, 0x08, 8).to_le_bytes())
    }

    /// The parent key node's offset (0x14).
    pub fn parent(&self) -> u32 {
        u32_field(self.bytes, 0x14)
    }

    /// 0x28.
    pub fn value_count(&self) -> u32 {
        u32_field(self.bytes, 0x28)
    }

    /// The value list's offset (0x2C); 0xFFFF_FFFF reads as 0.
    pub fn value_list(&self) -> u32 {
        match u32_field(self.bytes, 0x2C) {
            u32::MAX => 0,
            offset => offset,
        }
    }

    /// 0x4C.
    pub fn name_len(&self) -> u16 {
        u16_field(self.bytes, NK_NAME_LEN)
    }

    /// `NkCellRecord.DecodeName`. A free record's name is read only when
    /// the record holds all of it (`(Unable to determine name)` otherwise);
    /// an allocated record's is cut to the bytes there are, a UTF-16 one to
    /// an even length.
    ///
    /// An allocated record of under 0x50 bytes without the compressed-name
    /// flag has an empty name here, where Registry's UTF-16 branch throws
    /// (`GetString` past the bytes). The catalogue keeps allocated key nodes
    /// from 0x30 bytes on, so such a record can be catalogued.
    pub fn name(&self) -> String {
        let len = usize::from(self.name_len());
        let compressed = self.flags() & KEY_COMP_NAME != 0;
        if self.free() {
            return match whole(self.bytes, NK_NAME, len) {
                Some(name) if compressed => latin1(name, 0, len),
                Some(name) => utf16(name),
                None => UNABLE.to_string(),
            };
        }
        if compressed {
            latin1(self.bytes, NK_NAME, len)
        } else {
            utf16_cut(self.bytes, NK_NAME, len)
        }
    }
}

impl VkRecord<'_> {
    /// The size field is > 0.
    pub fn free(&self) -> bool {
        is_free(self.bytes)
    }

    /// 0x06.
    pub fn name_len(&self) -> u16 {
        u16_field(self.bytes, VK_NAME_LEN)
    }

    /// The data size at 0x08, as stored (bit 31 = resident).
    pub fn data_size_raw(&self) -> u32 {
        u32_field(self.bytes, 0x08)
    }

    /// The data offset (or resident data) at 0x0C.
    pub fn data_offset(&self) -> u32 {
        u32_field(self.bytes, VK_RESIDENT_DATA)
    }

    /// The type at 0x10, masked with `DevpropMaskType` (0xFFF).
    pub fn data_type_raw(&self) -> u32 {
        u32_field(self.bytes, 0x10) & DEVPROP_MASK_TYPE
    }

    /// `NamePresentFlag` (0x14): > 0 means the name is one byte per char.
    pub fn name_flags(&self) -> u16 {
        u16_field(self.bytes, 0x14)
    }

    /// `VkCellRecord.DecodeValueName`.
    ///
    /// - A name length of 0 is `(default)`.
    /// - `NamePresentFlag > 0` (bit 0, or a tombstone's bit 1): Latin-1; a
    ///   free record must hold all of it.
    /// - Allocated without the flag: UTF-16, cut to an even length.
    /// - Free without the flag: UTF-16 only when some byte of the name is
    ///   followed by a 0x00 byte (Registry's `[0-9A-Fa-f]{2}-[0]{2}` match
    ///   over `BitConverter.ToString`); otherwise, or when the name runs past
    ///   the record (Registry throws there; ruling), `(Unable to determine
    ///   name)`.
    pub fn name(&self) -> String {
        let len = usize::from(self.name_len());
        if len == 0 {
            return "(default)".to_string();
        }
        let free = self.free();
        if self.name_flags() > 0 {
            if !free {
                return latin1(self.bytes, VK_NAME, len);
            }
            return whole(self.bytes, VK_NAME, len)
                .map_or_else(|| UNABLE.to_string(), |name| latin1(name, 0, len));
        }
        if !free {
            return utf16_cut(self.bytes, VK_NAME, len);
        }
        match whole(self.bytes, VK_NAME, len) {
            Some(name) if name.get(1..).is_some_and(|tail| tail.contains(&0)) => utf16(name),
            _ => UNABLE.to_string(),
        }
    }
}

/// `VkCellRecord.ReadDataBlock`: the bytes the value's data is read from,
/// and where in them it starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataBlock {
    pub bytes: Vec<u8>,
    /// Where the data starts in `bytes` (`_internalDataOffset`).
    pub data_start: usize,
    /// The data length: the data size, less bit 31 when resident.
    pub data_len: u32,
}

/// A cell size field read from the image as `BitConverter.ToInt32` reads it
/// (`None` when fewer than 4 bytes are there).
fn size_field(image: &[u8], offset: u32) -> Option<i32> {
    let b: [u8; 4] = read(image, offset, 4).try_into().ok()?;
    Some(i32::from_le_bytes(b))
}

fn abs_i32(size: i32) -> u64 {
    u64::from(size.checked_abs().unwrap_or(i32::MAX).unsigned_abs())
}

/// `VkCellRecord.ReadDataBlock` for `vk` in `image`.
///
/// - Resident (bit 31 of the data size): the first `min(len, 4)` bytes of
///   the data-offset field; start 0. A record too short to hold them gives
///   an empty block (Registry's `Slice` throws).
/// - Otherwise the data cell at the data offset: its abs(size) bytes, the
///   size 0 when fewer than 4 bytes are there. For a free vk the size is
///   first checked against the data length: when larger than `len * 100`
///   (a `uint` product, which wraps) it becomes `ceil(len / 8) * 8 + 32`,
///   and when equal to `len` it grows by 4. As many of those bytes as the
///   image holds; start 4. (Registry computes the size in an `int` that can
///   wrap; past a 2 GiB image the two can differ, below it both read to the
///   end of the image.)
/// - Big data (`len > 16344` and minor version > 3): the data cell is a
///   `db` (count at +6, list at +8), and the block is each listed segment's
///   bytes after its size field, up to 16344 of them; start 0. See
///   [`big_data_block`].
pub fn vk_data_block(image: &[u8], minor_version: u32, vk: &VkRecord<'_>) -> DataBlock {
    let raw = vk.data_size_raw();
    if raw & RESIDENT != 0 {
        let len = raw & !RESIDENT;
        let take = usize::try_from(len.min(4)).unwrap_or(4);
        let bytes = whole(vk.bytes, VK_RESIDENT_DATA, take).unwrap_or_default();
        return DataBlock {
            bytes: bytes.to_vec(),
            data_start: 0,
            data_len: len,
        };
    }
    let len = raw;
    let free = vk.free();
    let offset = vk.data_offset();
    let mut size = size_field(image, offset).map_or(0, abs_i32);
    if free && size > u64::from(len.wrapping_mul(100)) {
        size = u64::from(len).div_ceil(8) * 8 + 32;
    }
    if free && size == u64::from(len) {
        size += 4;
    }
    let cell = read(image, offset, size);
    if usize::try_from(len).is_ok_and(|l| l > BIG_DATA_SEGMENT) && minor_version > 3 {
        return big_data_block(image, cell, size, free, len);
    }
    DataBlock {
        bytes: cell.to_vec(),
        data_start: 4,
        data_len: len,
    }
}

/// The big-data branch of `ReadDataBlock`. `db` is the data cell as read
/// (`cell_size` bytes asked for).
///
/// - A `db` with no bytes, or a size field of 0, gives an empty block, as
///   does one too short for its list offset (Registry throws; for a free
///   record its `catch` gives nothing, and an allocated one's `ValueData`
///   falls back to the same empty block). These keep start 4: Registry
///   returns before setting it to 0.
/// - The list is `AbsSize(size field)` bytes at the list offset. When its
///   size field is not there, a free record gives an empty block and an
///   allocated one reads `cell_size` bytes instead (the size it last read).
/// - Entry `i` (1-based, to the `db`'s count) is the u32 at `4 * i`; one
///   past the list empties the block (Registry throws).
/// - A segment whose size field is not there empties a free record's block
///   and is skipped for an allocated one.
///
/// Every entry up to the count is walked and every segment appended, those
/// past `len` included, as Registry does: `ValueData` renders the whole
/// block for unmapped types, and an entry or segment past `len` can still
/// empty it. (The one-window cap of [`crate::image::value_data_slack`] is
/// for slack only.) The block is cut at the image's size: only a `db`
/// naming segments more than once gets there (65535 entries naming one
/// segment build about 1 GB in Registry), and the cut bounds memory.
fn big_data_block(image: &[u8], db: &[u8], cell_size: u64, free: bool, len: u32) -> DataBlock {
    let empty = |data_start| DataBlock {
        bytes: Vec::new(),
        data_start,
        data_len: len,
    };
    let (Some(db_size), Some(list_offset), Some(count)) = (
        whole(db, 0, 4).map(|_| u32_field(db, 0)),
        whole(db, 8, 4).map(|_| u32_field(db, 8)),
        whole(db, 6, 2).map(|_| u16_field(db, 6)),
    ) else {
        return empty(4);
    };
    if db_size == 0 {
        return empty(4);
    }
    let list_size = match size_field(image, list_offset) {
        Some(size) => abs_i32(size),
        None if free => return empty(4),
        None => cell_size,
    };
    let list = read(image, list_offset, list_size);
    let mut bytes = Vec::new();
    for i in 1..=usize::from(count) {
        let Some(entry) = i.checked_mul(4).and_then(|at| whole(list, at, 4)) else {
            return empty(4);
        };
        let segment_offset = u32_field(entry, 0);
        let Some(segment_size) = size_field(image, segment_offset) else {
            if free {
                return empty(4);
            }
            continue;
        };
        let segment = read(image, segment_offset, abs_i32(segment_size));
        if bytes.len() < image.len() {
            if let Some(data) = segment.get(4..) {
                let room = image.len() - bytes.len();
                let take = data.len().min(BIG_DATA_SEGMENT).min(room);
                bytes.extend_from_slice(data.get(..take).unwrap_or_default());
            }
        }
    }
    DataBlock {
        bytes,
        data_start: 0,
        data_len: len,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An 8 KiB image: a base block, then one hbin whose cells the test
    /// writes at fixed offsets.
    fn image() -> Vec<u8> {
        let mut image = vec![0u8; 8192];
        image[4096..4100].copy_from_slice(b"hbin");
        image[4104..4108].copy_from_slice(&4096u32.to_le_bytes());
        image
    }

    fn put(image: &mut [u8], offset: u32, bytes: &[u8]) {
        let at = 4096 + offset as usize;
        image[at..at + bytes.len()].copy_from_slice(bytes);
    }

    /// A vk record's first 0x18 bytes: size field (positive when `free`),
    /// `vk`, no name, then the data size and offset fields.
    fn vk(free: bool, data_size: u32, data_offset: [u8; 4]) -> Vec<u8> {
        let mut b = vec![0u8; 0x18];
        b[..4].copy_from_slice(&(if free { 0x18i32 } else { -0x18 }).to_le_bytes());
        b[4..6].copy_from_slice(b"vk");
        b[8..12].copy_from_slice(&data_size.to_le_bytes());
        b[12..16].copy_from_slice(&data_offset);
        b
    }

    #[test]
    fn free_vk_data_block_uses_registry_safety_net() {
        let mut img = image();
        put(&mut img, 0x100, &0x7FFF_FFF0i32.to_le_bytes());
        let rec = vk(true, 8, 0x100u32.to_le_bytes());
        let block = vk_data_block(
            &img,
            5,
            &VkRecord {
                offset: 0x20,
                bytes: &rec,
            },
        );
        assert_eq!(block.bytes.len(), 8_usize.div_ceil(8) * 8 + 32);
        assert_eq!(block.bytes.len(), 40);
        assert_eq!(block.data_start, 4);
        assert_eq!(block.data_len, 8);

        // Near the end of the image, the safety-net read is cut to it.
        put(&mut img, 4096 - 16, &0x7FFF_FFF0i32.to_le_bytes());
        let rec = vk(true, 8, (4096u32 - 16).to_le_bytes());
        let block = vk_data_block(
            &img,
            5,
            &VkRecord {
                offset: 0x20,
                bytes: &rec,
            },
        );
        assert_eq!(block.bytes.len(), 16);

        // A free vk whose data cell's size equals its data length reads 4
        // bytes more; an allocated one reads the cell.
        put(&mut img, 0x200, &8i32.to_le_bytes());
        let rec = vk(true, 8, 0x200u32.to_le_bytes());
        let block = vk_data_block(
            &img,
            5,
            &VkRecord {
                offset: 0x20,
                bytes: &rec,
            },
        );
        assert_eq!(block.bytes.len(), 12);
        let rec = vk(false, 8, 0x200u32.to_le_bytes());
        let block = vk_data_block(
            &img,
            5,
            &VkRecord {
                offset: 0x20,
                bytes: &rec,
            },
        );
        assert_eq!(block.bytes.len(), 8);

        // A data cell whose size field is not in the image has size 0: a free
        // vk with data length 0 then reads 4 bytes, here none are there.
        let rec = vk(true, 0, 0xFFFF_FFF0u32.to_le_bytes());
        let block = vk_data_block(
            &img,
            5,
            &VkRecord {
                offset: 0x20,
                bytes: &rec,
            },
        );
        assert!(block.bytes.is_empty());
        assert_eq!(block.data_start, 4);
    }

    #[test]
    fn resident_data_block_is_the_offset_field() {
        let img = image();
        let rec = vk(false, 0x8000_0002, [1, 2, 3, 4]);
        let block = vk_data_block(
            &img,
            5,
            &VkRecord {
                offset: 0x20,
                bytes: &rec,
            },
        );
        assert_eq!(block.bytes, [1, 2]);
        assert_eq!(block.data_start, 0);
        assert_eq!(block.data_len, 2);

        let rec = vk(true, 0xFFFF_FFFF, [1, 2, 3, 4]);
        let block = vk_data_block(
            &img,
            5,
            &VkRecord {
                offset: 0x20,
                bytes: &rec,
            },
        );
        assert_eq!(block.bytes, [1, 2, 3, 4]);
        assert_eq!(block.data_len, 0x7FFF_FFFF);

        let block = vk_data_block(
            &img,
            5,
            &VkRecord {
                offset: 0x20,
                bytes: &rec[..0x0E],
            },
        );
        assert!(block.bytes.is_empty(), "the field is not all there");
    }

    #[test]
    fn big_data_block_joins_the_segments() {
        let mut img = vec![0u8; 4096 + 0x9000];
        // db at 0x20: count 2, list at 0x40; list: 0x60, 0x4060.
        put(&mut img, 0x20, &(-16i32).to_le_bytes());
        put(&mut img, 0x24, b"db");
        put(&mut img, 0x26, &2u16.to_le_bytes());
        put(&mut img, 0x28, &0x40u32.to_le_bytes());
        put(&mut img, 0x40, &(-16i32).to_le_bytes());
        put(&mut img, 0x44, &0x60u32.to_le_bytes());
        put(&mut img, 0x48, &0x4060u32.to_le_bytes());
        put(&mut img, 0x60, &(-0x4000i32).to_le_bytes());
        put(&mut img, 0x64, &[0xAA; 0x3FFC]);
        put(&mut img, 0x4060, &(-0x10i32).to_le_bytes());
        put(&mut img, 0x4064, &[0xBB; 0x0C]);
        // The first segment gives 16344 of its 0x3FFC bytes, the second 12.
        let len = 16344 + 12;
        let rec = vk(false, len, 0x20u32.to_le_bytes());
        let block = vk_data_block(
            &img,
            5,
            &VkRecord {
                offset: 0x2000,
                bytes: &rec,
            },
        );
        assert_eq!(block.data_start, 0);
        assert_eq!(block.bytes.len(), len as usize);
        assert_eq!(block.bytes[16343], 0xAA);
        assert_eq!(block.bytes[16344], 0xBB);

        // Minor version 3 reads the db cell itself.
        let block = vk_data_block(
            &img,
            3,
            &VkRecord {
                offset: 0x2000,
                bytes: &rec,
            },
        );
        assert_eq!(block.bytes.len(), 16);
        assert_eq!(block.data_start, 4);

        // An entry past the 16-byte list (the 4th) empties the block.
        put(&mut img, 0x26, &4u16.to_le_bytes());
        let block = vk_data_block(
            &img,
            5,
            &VkRecord {
                offset: 0x2000,
                bytes: &rec,
            },
        );
        assert!(block.bytes.is_empty());
        assert_eq!(block.data_start, 4);
    }

    /// The first segment's 16344 bytes plus one: the second segment carries
    /// the data past `len`.
    const BIG_LEN: u32 = 16345;
    /// A segment offset whose size field is past the image.
    const MISSING: u32 = 0xFFFF_0000;

    /// A big-data image: a db at 0x20 listing `entries` (count = their
    /// number) in a list at 0x4080 holding `capacity` entries; segments at
    /// 0x60 (0x3FFC bytes of 0xAA, so 16344 kept) and 0x4060 (12 of 0xBB).
    fn big_image(entries: &[u32], capacity: usize) -> Vec<u8> {
        let mut img = vec![0u8; 4096 + 0x9000];
        put(&mut img, 0x20, &(-16i32).to_le_bytes());
        put(&mut img, 0x24, b"db");
        put(
            &mut img,
            0x26,
            &u16::try_from(entries.len()).unwrap().to_le_bytes(),
        );
        put(&mut img, 0x28, &0x4080u32.to_le_bytes());
        put(&mut img, 0x60, &(-0x4000i32).to_le_bytes());
        put(&mut img, 0x64, &[0xAA; 0x3FFC]);
        put(&mut img, 0x4060, &(-0x10i32).to_le_bytes());
        put(&mut img, 0x4064, &[0xBB; 0x0C]);
        let list_size = i32::try_from(4 + 4 * capacity).unwrap();
        put(&mut img, 0x4080, &(-list_size).to_le_bytes());
        for (i, e) in entries.iter().take(capacity).enumerate() {
            put(&mut img, 0x4084 + 4 * i as u32, &e.to_le_bytes());
        }
        img
    }

    fn big_block(img: &[u8], free: bool) -> DataBlock {
        let rec = vk(free, BIG_LEN, 0x20u32.to_le_bytes());
        vk_data_block(
            img,
            5,
            &VkRecord {
                offset: 0x2000,
                bytes: &rec,
            },
        )
    }

    /// Registry walks every entry to the db's count, after the data has
    /// passed `len` too: an entry past the list throws (an empty block).
    #[test]
    fn big_data_entry_past_the_list_after_len_empties_the_block() {
        let img = big_image(&[0x60, 0x4060, 0x60], 2);
        for free in [false, true] {
            let block = big_block(&img, free);
            assert!(block.bytes.is_empty(), "free {free}: {}", block.bytes.len());
            assert_eq!(block.data_start, 4);
        }
    }

    /// A surplus segment whose size field is missing empties a free record's
    /// block and is skipped for an allocated one.
    #[test]
    fn big_data_missing_surplus_segment_empties_a_free_block() {
        let img = big_image(&[0x60, 0x4060, MISSING], 3);
        assert!(big_block(&img, true).bytes.is_empty());
        assert_eq!(big_block(&img, false).bytes.len(), 16344 + 12);
    }

    /// Every listed segment is appended, those past `len` included
    /// (`ValueData`'s default branch renders them all).
    #[test]
    fn big_data_keeps_every_surplus_segment() {
        let img = big_image(&[0x60, 0x4060, 0x60], 3);
        let block = big_block(&img, false);
        assert_eq!(block.bytes.len(), 16344 + 12 + 16344);
        assert_eq!(block.bytes[16344 + 11], 0xBB);
        assert_eq!(block.bytes[16344 + 12], 0xAA);
        assert_eq!(block.data_start, 0);
    }

    /// A db naming one segment over and over is cut at the image's size.
    #[test]
    fn big_data_block_is_capped_at_the_image_size() {
        let img = big_image(&[0x60; 100], 100);
        let block = big_block(&img, false);
        assert_eq!(block.bytes.len(), img.len());
    }
}
