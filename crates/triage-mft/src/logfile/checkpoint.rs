//! NTFS checkpoints in `$LogFile`: a port of MFT 2026.10.4's
//! `LogFile/Checkpoint.cs`.
//!
//! Each checkpoint writes a client restart record (the NTFS restart area),
//! which points at that checkpoint's `OpenAttributeTableDump` and
//! `AttributeNamesDump` records. Log records name the attribute they change
//! by its offset in the open attribute table (`TargetAttribute`), so these
//! dumps, and the `OpenNonresidentAttribute` records that add entries between
//! checkpoints, are what tell which file and attribute a record changed.
//!
//! Every read goes through the checked helpers, so no input panics.

use std::collections::BTreeMap;

use crate::record::utf16_dotnet;

/// `NtfsRestartArea.MinimumSize`: client data this long or longer is decoded.
pub const RESTART_AREA_MINIMUM_SIZE: usize = 0x40;
/// `OpenAttribute.EntrySizeV1`: Windows 8 and later.
pub const ENTRY_SIZE_V1: usize = 0x28;
/// `OpenAttribute.EntrySizeV0`: Windows 7 and older.
pub const ENTRY_SIZE_V0: usize = 0x2C;
/// `RestartTableHeaderSize`.
const RESTART_TABLE_HEADER_SIZE: usize = 0x18;
/// `Allocated`: an entry in use starts with this.
const ALLOCATED: u32 = 0xFFFF_FFFF;

fn array_at<const N: usize>(b: &[u8], at: usize) -> Option<[u8; N]> {
    b.get(at..at.checked_add(N)?)?.try_into().ok()
}

fn u16_at(b: &[u8], at: usize) -> u16 {
    array_at(b, at).map_or(0, u16::from_le_bytes)
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    array_at(b, at).map_or(0, u32::from_le_bytes)
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    array_at(b, at).map_or(0, u64::from_le_bytes)
}

/// `MftEntryInfo`: a 48-bit entry number (2026.10.2) and the sequence number.
pub(crate) fn reference_at(b: &[u8], at: usize) -> (u64, u16) {
    let low = u64::from(u32_at(b, at));
    let high = u64::from(u16_at(b, at.saturating_add(4)));
    (low | (high << 32), u16_at(b, at.saturating_add(6)))
}

/// `NtfsRestartArea`: the client data of a client restart record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NtfsRestartArea {
    /// 0: Windows 7 and older table layouts; 1: Windows 8 and later.
    pub major_version: u32,
    pub minor_version: u32,
    /// The `OpenAttributeTableDump` record of this checkpoint (0 for none).
    pub open_attribute_table_lsn: u64,
    /// The `AttributeNamesDump` record of this checkpoint (0 for none).
    pub attribute_names_lsn: u64,
}

/// `new NtfsRestartArea(data)`; `None` when the data is shorter than
/// [`RESTART_AREA_MINIMUM_SIZE`] (upstream does not decode it then).
pub fn parse_restart_area(data: &[u8]) -> Option<NtfsRestartArea> {
    if data.len() < RESTART_AREA_MINIMUM_SIZE {
        return None;
    }
    Some(NtfsRestartArea {
        major_version: u32_at(data, 0x00),
        minor_version: u32_at(data, 0x04),
        open_attribute_table_lsn: u64_at(data, 0x10),
        attribute_names_lsn: u64_at(data, 0x18),
    })
}

/// `OpenAttribute`: an entry of the open attribute table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenAttribute {
    /// The entry's offset in the table: the `TargetAttribute` of the records
    /// that use it.
    pub index: u16,
    /// The 48-bit entry number of the file the attribute belongs to.
    pub entry: u64,
    pub sequence: u16,
    pub attribute_type: u32,
    /// Empty when the attribute has none, `None` when it is not known
    /// (Windows 7 open records, or a table without a names dump).
    pub name: Option<String>,
    /// Index buffer size, for index allocations.
    pub bytes_per_index_buffer: u32,
    /// The `OpenAttributeTableDump` or `OpenNonresidentAttribute` record it
    /// came from.
    pub defined_at_lsn: u64,
    /// True from a checkpoint's table dump, false from an
    /// `OpenNonresidentAttribute` record.
    pub from_checkpoint: bool,
}

impl OpenAttribute {
    /// The private `OpenAttribute` constructor over `data[offset..]`, laid
    /// out as `entry_size` says. The caller has checked that the entry fits;
    /// the reads stay checked anyway.
    fn decode(
        index: u16,
        data: &[u8],
        offset: usize,
        entry_size: usize,
        defined_at_lsn: u64,
        from_checkpoint: bool,
    ) -> Self {
        let at = |rel: usize| offset.saturating_add(rel);
        let (reference, attribute_type, bytes_per_index_buffer) = if entry_size >= ENTRY_SIZE_V0 {
            // AllocatedOrNextFree, a 32-bit pointer, file reference, LSN,
            // dirty pages seen, 3 bytes, type, a name pointer, bytes per
            // index buffer.
            (
                reference_at(data, at(0x08)),
                u32_at(data, at(0x1C)),
                u32_at(data, at(0x28)),
            )
        } else {
            // AllocatedOrNextFree, bytes per index buffer, type, dirty pages
            // seen, file reference, LSN, a 64-bit pointer.
            (
                reference_at(data, at(0x10)),
                u32_at(data, at(0x08)),
                u32_at(data, at(0x04)),
            )
        };
        Self {
            index,
            entry: reference.0,
            sequence: reference.1,
            attribute_type,
            name: None,
            bytes_per_index_buffer,
            defined_at_lsn,
            from_checkpoint,
        }
    }
}

/// `OpenAttribute.ParseTable`: the allocated entries of a restart table
/// (`OpenAttributeTableDump` redo data). Their names are set later, from the
/// checkpoint's names dump.
pub fn parse_open_attribute_table(
    data: &[u8],
    lsn: u64,
    errors: &mut Vec<String>,
) -> Vec<OpenAttribute> {
    let mut entries = Vec::new();
    if data.len() < RESTART_TABLE_HEADER_SIZE {
        return entries;
    }
    let entry_size = u16_at(data, 0);
    let count = u16_at(data, 2);
    let size = usize::from(entry_size);
    if size != ENTRY_SIZE_V1 && size != ENTRY_SIZE_V0 {
        errors.push(format!(
            "LSN {lsn}: open attribute table entries of 0x{entry_size:X} bytes are not known"
        ));
        return entries;
    }
    for i in 0..usize::from(count) {
        // At most 0x18 + 0xFFFF * 0x2C: no overflow.
        let offset = RESTART_TABLE_HEADER_SIZE + i * size;
        let index = u16::try_from(offset).ok();
        let Some(index) = index.filter(|_| offset + size <= data.len()) else {
            errors.push(format!(
                "LSN {lsn}: open attribute table has {count} entries, but only {i} fit in 0x{:X} bytes",
                data.len()
            ));
            break;
        };
        if u32_at(data, offset) == ALLOCATED {
            entries.push(OpenAttribute::decode(index, data, offset, size, lsn, true));
        }
    }
    entries
}

/// `OpenAttribute.FromOpenRecord`: an `OpenNonresidentAttribute` record's
/// entry is its redo data and (Windows 8 and later) its name the undo data.
/// `None` when the redo data is not one entry long.
pub fn open_attribute_from_record(
    index: u16,
    redo: &[u8],
    undo: &[u8],
    lsn: u64,
) -> Option<OpenAttribute> {
    if redo.len() != ENTRY_SIZE_V1 && redo.len() != ENTRY_SIZE_V0 {
        return None;
    }
    let mut entry = OpenAttribute::decode(index, redo, 0, redo.len(), lsn, false);
    if redo.len() == ENTRY_SIZE_V1 {
        entry.name = Some(if undo.len() >= 2 {
            utf16_dotnet(undo.get(..undo.len() & !1).unwrap_or_default())
        } else {
            String::new()
        });
    }
    Some(entry)
}

/// `OpenAttribute.ParseNames`: `AttributeNamesDump` redo data, the names of
/// named open attributes by their table offset. A later name for the same
/// offset replaces an earlier one, as upstream's dictionary indexer does.
pub fn parse_attribute_names(data: &[u8]) -> BTreeMap<u16, String> {
    let mut names = BTreeMap::new();
    let mut at = 0usize;
    while at + 4 <= data.len() {
        let index = u16_at(data, at);
        let length = usize::from(u16_at(data, at + 2));
        if index == 0 && length == 0 {
            break;
        }
        let Some(name) = data.get(at + 4..at + 4 + length) else {
            break;
        };
        names.insert(
            index,
            utf16_dotnet(name.get(..length & !1).unwrap_or_default()),
        );
        // The name, then a NUL character.
        at += 4 + length + 2;
    }
    names
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::logfile::testutil::{names_dump, open_entry, open_entry_v0, open_table, utf16};

    fn table(entry_size: u16, entries: &[Vec<u8>]) -> Vec<u8> {
        open_table(entry_size, entries)
    }

    #[test]
    fn restart_area_needs_0x40_bytes() {
        let mut d = vec![0u8; 0x40];
        d[0..4].copy_from_slice(&1_u32.to_le_bytes());
        d[4..8].copy_from_slice(&2_u32.to_le_bytes());
        d[0x10..0x18].copy_from_slice(&9_565_025_u64.to_le_bytes());
        d[0x18..0x20].copy_from_slice(&9_566_135_u64.to_le_bytes());
        assert_eq!(
            parse_restart_area(&d),
            Some(NtfsRestartArea {
                major_version: 1,
                minor_version: 2,
                open_attribute_table_lsn: 9_565_025,
                attribute_names_lsn: 9_566_135,
            })
        );
        assert_eq!(parse_restart_area(&d[..0x3F]), None);
    }

    #[test]
    fn table_keeps_allocated_entries_at_their_offsets() {
        let mut free = open_entry(9, 9, 0x80, 0);
        free[0..4].copy_from_slice(&0_u32.to_le_bytes());
        let t = table(
            0x28,
            &[
                open_entry(0, 1, 0x80, 0),
                free,
                open_entry(0x1_0000_0005, 5, 0xA0, 4096),
            ],
        );
        let mut errors = Vec::new();
        let entries = parse_open_attribute_table(&t, 42, &mut errors);
        assert!(errors.is_empty(), "{errors:?}");
        let got: Vec<_> = entries
            .iter()
            .map(|e| {
                (
                    e.index,
                    e.entry,
                    e.sequence,
                    e.attribute_type,
                    e.bytes_per_index_buffer,
                )
            })
            .collect();
        assert_eq!(
            got,
            [(0x18, 0, 1, 0x80, 0), (0x68, 0x1_0000_0005, 5, 0xA0, 4096)]
        );
        assert!(entries
            .iter()
            .all(|e| e.from_checkpoint && e.defined_at_lsn == 42 && e.name.is_none()));
    }

    #[test]
    fn windows_7_table_layout() {
        let t = table(0x2C, &[open_entry_v0(0x37F, 1, 0xA0)]);
        let entries = parse_open_attribute_table(&t, 1, &mut Vec::new());
        assert_eq!(entries.len(), 1);
        assert_eq!(
            (
                entries[0].index,
                entries[0].entry,
                entries[0].attribute_type
            ),
            (0x18, 0x37F, 0xA0)
        );
        assert_eq!(entries[0].bytes_per_index_buffer, 4096);
    }

    #[test]
    fn table_errors_match_upstream() {
        let mut errors = Vec::new();
        let t = table(0x30, &[vec![0u8; 0x30]]);
        assert!(parse_open_attribute_table(&t, 7, &mut errors).is_empty());
        let mut t = table(0x28, &[open_entry(1, 1, 0x80, 0)]);
        t[2..4].copy_from_slice(&3_u16.to_le_bytes());
        assert_eq!(parse_open_attribute_table(&t, 8, &mut errors).len(), 1);
        assert_eq!(
            errors,
            [
                "LSN 7: open attribute table entries of 0x30 bytes are not known",
                "LSN 8: open attribute table has 3 entries, but only 1 fit in 0x40 bytes",
            ]
        );
        assert!(parse_open_attribute_table(&[0u8; 0x17], 9, &mut errors).is_empty());
        assert_eq!(errors.len(), 2);
    }

    #[test]
    fn open_record_takes_its_name_from_the_undo_data() {
        let redo = open_entry(0x100, 2, 0xA0, 4096);
        let name = utf16("$I30");
        let e = open_attribute_from_record(0x40, &redo, &name, 5).expect("an entry");
        assert_eq!((e.index, e.entry, e.sequence), (0x40, 0x100, 2));
        assert_eq!(e.name.as_deref(), Some("$I30"));
        assert!(!e.from_checkpoint && e.defined_at_lsn == 5);
        let e = open_attribute_from_record(0x40, &redo, &[0x41], 5).expect("an entry");
        assert_eq!(e.name.as_deref(), Some(""));
        // Windows 7: no name in the record
        let e = open_attribute_from_record(0x40, &open_entry_v0(3, 1, 0x80), &name, 5)
            .expect("an entry");
        assert_eq!((e.entry, e.name), (3, None));
        assert_eq!(
            open_attribute_from_record(0x40, &redo[..0x27], &name, 5),
            None
        );
    }

    #[test]
    fn names_dump_is_read_up_to_the_terminator() {
        let mut d = names_dump(&[(0x40, "$J"), (0x68, "$I30")]);
        d.extend_from_slice(&[0x99, 0x99, 4, 0]);
        let names = parse_attribute_names(&d);
        assert_eq!(names.len(), 2);
        assert_eq!(names[&0x40], "$J");
        assert_eq!(names[&0x68], "$I30");
        // a length past the end stops the walk
        assert!(parse_attribute_names(&[0x40, 0, 0x10, 0, 0x41, 0]).is_empty());
    }
}
