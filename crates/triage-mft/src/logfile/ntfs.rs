//! The NTFS client data of a `$LogFile` record: a port of MFT 2026.10.4's
//! `LogFile/NtfsLogRecord.cs` (`NtfsLogRecord`, `LoggedIndexEntry`,
//! `LoggedFileNameUpdate`).
//!
//! A 0x20-byte header (the redo and undo operations, where their data is,
//! the open attribute the record changes, and where in it), the LCN list,
//! then the redo data (what the change was) and the undo data (what was
//! there before). The data of the operations MFTECmd reports on is decoded
//! further: whole FILE records, created and deleted attributes, index
//! entries, directory entry updates, and the checkpoint dumps.
//!
//! Upstream catches any exception from that second decode and reports it;
//! here every read is checked, and a read upstream would have thrown on ends
//! the decode with the same message (plan R8: `data out of range` stands for
//! the .NET exception text).

use std::collections::BTreeMap;

use super::checkpoint::{
    open_attribute_from_record, parse_attribute_names, parse_open_attribute_table, reference_at,
    OpenAttribute,
};
use crate::dotnet::ntfs_operation_name;
use crate::record::{
    check_filetime, decode_file_name_content, parse_file_record_with, try_parse_attribute,
    Attribute, Decoded, FileNameAttr, FileRecord, FileRecordOptions, OutOfRange,
};

/// `NtfsLogRecord.HeaderSize`: the header before the LCN list.
pub const HEADER_SIZE: usize = 0x20;
/// `NtfsLogRecord.DefaultFileRecordSize`.
pub const DEFAULT_FILE_RECORD_SIZE: i64 = 1024;
/// The smallest attribute: a resident attribute header.
const MIN_ATTRIBUTE_SIZE: usize = 0x18;

/// The `NtfsOperation` values this module and the open attribute resolution
/// test for.
pub mod op {
    pub const NOOP: u16 = 0x00;
    pub const COMPENSATION_LOG_RECORD: u16 = 0x01;
    pub const INITIALIZE_FILE_RECORD_SEGMENT: u16 = 0x02;
    pub const DEALLOCATE_FILE_RECORD_SEGMENT: u16 = 0x03;
    pub const WRITE_END_OF_FILE_RECORD_SEGMENT: u16 = 0x04;
    pub const CREATE_ATTRIBUTE: u16 = 0x05;
    pub const DELETE_ATTRIBUTE: u16 = 0x06;
    pub const UPDATE_RESIDENT_VALUE: u16 = 0x07;
    pub const UPDATE_NONRESIDENT_VALUE: u16 = 0x08;
    pub const UPDATE_MAPPING_PAIRS: u16 = 0x09;
    pub const SET_NEW_ATTRIBUTE_SIZES: u16 = 0x0B;
    pub const ADD_INDEX_ENTRY_ROOT: u16 = 0x0C;
    pub const DELETE_INDEX_ENTRY_ROOT: u16 = 0x0D;
    pub const ADD_INDEX_ENTRY_ALLOCATION: u16 = 0x0E;
    pub const DELETE_INDEX_ENTRY_ALLOCATION: u16 = 0x0F;
    pub const SET_INDEX_ENTRY_VCN_ROOT: u16 = 0x11;
    pub const UPDATE_FILE_NAME_ROOT: u16 = 0x13;
    pub const UPDATE_FILE_NAME_ALLOCATION: u16 = 0x14;
    pub const SET_BITS_IN_NONRESIDENT_BIT_MAP: u16 = 0x15;
    pub const END_TOP_LEVEL_ACTION: u16 = 0x18;
    pub const PREPARE_TRANSACTION: u16 = 0x19;
    pub const COMMIT_TRANSACTION: u16 = 0x1A;
    pub const FORGET_TRANSACTION: u16 = 0x1B;
    pub const OPEN_NONRESIDENT_ATTRIBUTE: u16 = 0x1C;
    pub const OPEN_ATTRIBUTE_TABLE_DUMP: u16 = 0x1D;
    pub const ATTRIBUTE_NAMES_DUMP: u16 = 0x1E;
    pub const DIRTY_PAGE_TABLE_DUMP: u16 = 0x1F;
    pub const TRANSACTION_TABLE_DUMP: u16 = 0x20;
    pub const UPDATE_RECORD_DATA_ROOT: u16 = 0x21;
    pub const ZERO_END_OF_FILE_RECORD: u16 = 0x25;
}

/// `FileRecordOperations`: operations whose target is a file record segment
/// (an `$MFT` entry).
const FILE_RECORD_OPERATIONS: [u16; 14] = [
    op::INITIALIZE_FILE_RECORD_SEGMENT,
    op::DEALLOCATE_FILE_RECORD_SEGMENT,
    op::WRITE_END_OF_FILE_RECORD_SEGMENT,
    op::CREATE_ATTRIBUTE,
    op::DELETE_ATTRIBUTE,
    op::UPDATE_RESIDENT_VALUE,
    op::UPDATE_MAPPING_PAIRS,
    op::SET_NEW_ATTRIBUTE_SIZES,
    op::ADD_INDEX_ENTRY_ROOT,
    op::DELETE_INDEX_ENTRY_ROOT,
    op::SET_INDEX_ENTRY_VCN_ROOT,
    op::UPDATE_FILE_NAME_ROOT,
    op::UPDATE_RECORD_DATA_ROOT,
    op::ZERO_END_OF_FILE_RECORD,
];

fn array_at<const N: usize>(b: &[u8], at: usize) -> Option<[u8; N]> {
    b.get(at..at.checked_add(N)?)?.try_into().ok()
}

fn u16_at(b: &[u8], at: usize) -> u16 {
    array_at(b, at).map_or(0, u16::from_le_bytes)
}

fn i32_at(b: &[u8], at: usize) -> i32 {
    array_at(b, at).map_or(0, i32::from_le_bytes)
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    array_at(b, at).map_or(0, u64::from_le_bytes)
}

fn i64_at(b: &[u8], at: usize) -> i64 {
    array_at(b, at).map_or(0, i64::from_le_bytes)
}

/// `LoggedIndexEntry`: an index entry from redo or undo data, the file it
/// points to and (for `$I30`) its `$FILE_NAME` key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoggedIndexEntry {
    /// The 48-bit entry number (2026.10.2) of the file the entry points to.
    pub entry: u64,
    pub sequence: u16,
    /// The `$FILE_NAME` key, when the key is at least 0x42 bytes and fits.
    pub file_name: Option<FileNameAttr>,
}

/// `LoggedFileNameUpdate`: the duplicated information an
/// `UpdateFileNameRoot`/`Allocation` writes into a directory's `$FILE_NAME`
/// key. Times are raw FILETIMEs after [`check_filetime`] (0: no time).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileNameUpdate {
    pub created: i64,
    pub modified: i64,
    pub record_changed: i64,
    pub accessed: i64,
    pub allocated_size: u64,
    pub real_size: u64,
    pub file_attributes: i32,
}

/// `NtfsLogRecord`: the client data of an NTFS client record, decoded.
#[derive(Clone, Debug)]
pub struct NtfsRecord {
    pub redo_op: u16,
    pub undo_op: u16,
    /// The length the header gives; `redo` is shorter when the data was not
    /// logged or is cut off.
    pub redo_length: u16,
    pub undo_length: u16,
    /// The offset in the open attribute table of the attribute changed.
    pub target_attribute: u16,
    /// The change's offset in the target: the attribute in a file record, or
    /// the entry in an index buffer.
    pub record_offset: u16,
    /// The change's offset within that attribute or entry.
    pub attribute_offset: u16,
    /// In 512-byte units, from the start of the target cluster.
    pub cluster_block_offset: u16,
    /// The target block size in 512-byte units (0 in older logs).
    pub target_block_size: u16,
    pub target_vcn: i64,
    pub lcns: Vec<i64>,
    /// Empty when the operation logs only a length (`ZeroEndOfFileRecord`,
    /// zero-filled updates): `redo_length` still has it.
    pub redo: Vec<u8>,
    pub undo: Vec<u8>,
    /// For operations on a file record segment: the `$MFT` entry number.
    pub target_mft_entry: Option<i64>,
    /// `InitializeFileRecordSegment`: the file record as it was written.
    pub file_record: Option<FileRecord>,
    /// `CreateAttribute` redo: the attribute created.
    pub redo_attribute: Option<Attribute>,
    /// `CreateAttribute` undo (of a `DeleteAttribute`): the attribute deleted.
    pub undo_attribute: Option<Attribute>,
    /// `AddIndexEntryRoot`/`Allocation` redo: the entry added.
    pub redo_index_entry: Option<LoggedIndexEntry>,
    /// `AddIndexEntryRoot`/`Allocation` undo (of a delete): the entry deleted.
    pub undo_index_entry: Option<LoggedIndexEntry>,
    /// `UpdateFileNameRoot`/`Allocation`: the new timestamps and sizes.
    pub redo_fn_update: Option<FileNameUpdate>,
    /// `UpdateFileNameRoot`/`Allocation`: the previous ones.
    pub undo_fn_update: Option<FileNameUpdate>,
    /// `OpenAttributeTableDump`: the attributes NTFS had open at the
    /// checkpoint (their names are set by the open attribute resolution).
    pub open_attribute_table: Option<Vec<OpenAttribute>>,
    /// `AttributeNamesDump`: the names of the open attributes, by offset.
    pub attribute_names: Option<BTreeMap<u16, String>>,
    /// `OpenNonresidentAttribute`: the attribute opened at `target_attribute`.
    pub opened_attribute: Option<OpenAttribute>,
    /// The open attribute `target_attribute` referred to at this record's
    /// LSN: the file and attribute changed. `None` when nothing defines it.
    pub target_open_attribute: Option<OpenAttribute>,
    /// True when `target_open_attribute` comes from across missing log data,
    /// so the table offset may have been reused since.
    pub target_inferred: bool,
}

/// `new NtfsLogRecord(clientData, clusterSize, parseErrors, lsn)`.
///
/// Upstream only decodes client data of at least [`HEADER_SIZE`] bytes; a
/// shorter buffer reads as zero past its end here, so the function is total.
pub fn decode_ntfs(
    client: &[u8],
    cluster_size: i64,
    lsn: u64,
    errors: &mut Vec<String>,
) -> NtfsRecord {
    let redo_op = u16_at(client, 0);
    let undo_op = u16_at(client, 2);
    let redo_offset = u16_at(client, 4);
    let redo_length = u16_at(client, 6);
    let undo_offset = u16_at(client, 8);
    let undo_length = u16_at(client, 10);
    let target_attribute = u16_at(client, 12);
    let lcns_to_follow = u16_at(client, 14);
    let record_offset = u16_at(client, 16);
    let attribute_offset = u16_at(client, 18);
    let cluster_block_offset = u16_at(client, 20);
    let target_block_size = u16_at(client, 22);
    let target_vcn = i64_at(client, 24);

    let mut lcns = Vec::new();
    for i in 0..usize::from(lcns_to_follow) {
        // At most 0x20 + 0xFFFF * 8: no overflow.
        let at = HEADER_SIZE + i * 8;
        if at + 8 > client.len() {
            errors.push(format!(
                "LSN {lsn}: {lcns_to_follow} LCNs do not fit in 0x{:X} bytes of client data",
                client.len()
            ));
            break;
        }
        lcns.push(i64_at(client, at));
    }

    let redo = slice(client, redo_offset, redo_length, "redo", errors, lsn);
    let undo = slice(client, undo_offset, undo_length, "undo", errors, lsn);

    let target_mft_entry = (FILE_RECORD_OPERATIONS.contains(&redo_op)
        || FILE_RECORD_OPERATIONS.contains(&undo_op))
    .then(|| {
        let record_size = if target_block_size > 0 {
            i64::from(target_block_size) * 512
        } else {
            DEFAULT_FILE_RECORD_SIZE
        };
        // `long` arithmetic, unchecked as upstream's is. The divisor is
        // positive, so the division cannot overflow.
        target_vcn
            .wrapping_mul(cluster_size)
            .wrapping_add(i64::from(cluster_block_offset) * 512)
            / record_size
    });

    let mut record = NtfsRecord {
        redo_op,
        undo_op,
        redo_length,
        undo_length,
        target_attribute,
        record_offset,
        attribute_offset,
        cluster_block_offset,
        target_block_size,
        target_vcn,
        lcns,
        redo,
        undo,
        target_mft_entry,
        file_record: None,
        redo_attribute: None,
        undo_attribute: None,
        redo_index_entry: None,
        undo_index_entry: None,
        redo_fn_update: None,
        undo_fn_update: None,
        open_attribute_table: None,
        attribute_names: None,
        opened_attribute: None,
        target_open_attribute: None,
        target_inferred: false,
    };
    if decode(&mut record, lsn, errors).is_err() {
        // Plan R8: upstream appends the .NET exception's message.
        errors.push(format!(
            "LSN {lsn}: {}/{} data could not be decoded: data out of range",
            ntfs_operation_name(redo_op),
            ntfs_operation_name(undo_op)
        ));
    }
    record
}

/// `NtfsLogRecord.Slice`.
fn slice(
    data: &[u8],
    offset: u16,
    length: u16,
    what: &str,
    errors: &mut Vec<String>,
    lsn: u64,
) -> Vec<u8> {
    let start = usize::from(offset);
    let mut len = usize::from(length);
    if len == 0 || start >= data.len() {
        // Not logged: ZeroEndOfFileRecord and zero-filled updates only give
        // the length.
        return Vec::new();
    }
    if start + len > data.len() {
        errors.push(format!(
            "LSN {lsn}: {what} data at 0x{offset:X} (0x{length:X} bytes) is cut off at 0x{:X}",
            data.len()
        ));
        len = data.len() - start;
    }
    data.get(start..start + len).unwrap_or_default().to_vec()
}

/// `NtfsLogRecord.Decode`. An `Err` is where upstream throws: the decode
/// stops there, keeping what was set before.
fn decode(r: &mut NtfsRecord, lsn: u64, errors: &mut Vec<String>) -> Decoded<()> {
    // Checkpoint table dumps, and attributes opened since.
    match r.redo_op {
        op::OPEN_ATTRIBUTE_TABLE_DUMP => {
            r.open_attribute_table = Some(parse_open_attribute_table(&r.redo, lsn, errors));
            return Ok(());
        }
        op::ATTRIBUTE_NAMES_DUMP => {
            r.attribute_names = Some(parse_attribute_names(&r.redo));
            return Ok(());
        }
        op::OPEN_NONRESIDENT_ATTRIBUTE => {
            r.opened_attribute =
                open_attribute_from_record(r.target_attribute, &r.redo, &r.undo, lsn);
            return Ok(());
        }
        _ => {}
    }

    // A whole file record: InitializeFileRecordSegment redo (a new or reused
    // record).
    if r.redo_op == op::INITIALIZE_FILE_RECORD_SEGMENT
        && r.redo.len() >= 0x30
        && r.redo.starts_with(b"FILE")
    {
        let mut raw = vec![0u8; r.redo.len().max(DEFAULT_FILE_RECORD_SIZE as usize)];
        if let Some(head) = raw.get_mut(..r.redo.len()) {
            head.copy_from_slice(&r.redo);
        }
        // Copies in the log were never written with fixups, so the sector
        // ends are real data. Upstream passes the target entry as the
        // record's offset (`long`); see `parse_file_record_with`.
        r.file_record = Some(parse_file_record_with(
            &mut raw,
            r.target_mft_entry.unwrap_or(0) as u64,
            FileRecordOptions {
                apply_fixups: false,
            },
        ));
    }

    // A whole attribute: created (redo) or deleted (undo, which recreates
    // it).
    if r.redo_op == op::CREATE_ATTRIBUTE {
        r.redo_attribute = parse_logged_attribute(&r.redo)?;
    }
    if r.undo_op == op::CREATE_ATTRIBUTE {
        r.undo_attribute = parse_logged_attribute(&r.undo)?;
    }

    // Index entries: added (redo) or deleted (undo, which re-adds them).
    let adds_entry = |o: u16| o == op::ADD_INDEX_ENTRY_ROOT || o == op::ADD_INDEX_ENTRY_ALLOCATION;
    if adds_entry(r.redo_op) && r.redo.len() >= 0x10 {
        r.redo_index_entry = Some(logged_index_entry(&r.redo)?);
    }
    if adds_entry(r.undo_op) && r.undo.len() >= 0x10 {
        r.undo_index_entry = Some(logged_index_entry(&r.undo)?);
    }

    let updates_name =
        |o: u16| o == op::UPDATE_FILE_NAME_ROOT || o == op::UPDATE_FILE_NAME_ALLOCATION;
    if updates_name(r.redo_op) && r.redo.len() >= 0x38 {
        r.redo_fn_update = Some(file_name_update(&r.redo));
    }
    if updates_name(r.undo_op) && r.undo.len() >= 0x38 {
        r.undo_fn_update = Some(file_name_update(&r.undo));
    }
    Ok(())
}

/// `NtfsLogRecord.ParseAttribute`: the attribute's own size when it is
/// plausible, else the whole data. `Ok(None)` for data shorter than an
/// attribute header and for a type upstream does not handle.
fn parse_logged_attribute(data: &[u8]) -> Decoded<Option<Attribute>> {
    if data.len() < MIN_ATTRIBUTE_SIZE {
        return Ok(None);
    }
    let size = usize::try_from(i32_at(data, 4))
        .ok()
        .filter(|&s| s >= MIN_ATTRIBUTE_SIZE && s <= data.len())
        .unwrap_or(data.len());
    try_parse_attribute(data.get(..size).ok_or(OutOfRange)?)
}

/// `new LoggedIndexEntry(data, lsn)`; the caller has checked `data` holds
/// the 0x10-byte entry header.
fn logged_index_entry(data: &[u8]) -> Decoded<LoggedIndexEntry> {
    let (entry, sequence) = reference_at(data, 0);
    let key_length = usize::from(u16_at(data, 10));
    let file_name = if key_length >= 0x42 && 0x10 + key_length <= data.len() {
        let key = data.get(0x10..0x10 + key_length).ok_or(OutOfRange)?;
        // `new FileInfo(key)` throws when the name runs past the key.
        Some(decode_file_name_content(key).ok_or(OutOfRange)?)
    } else {
        None
    };
    Ok(LoggedIndexEntry {
        entry,
        sequence,
        file_name,
    })
}

/// `new LoggedFileNameUpdate(data)`; the caller has checked `data` holds
/// 0x38 bytes.
fn file_name_update(data: &[u8]) -> FileNameUpdate {
    FileNameUpdate {
        created: check_filetime(i64_at(data, 0)),
        modified: check_filetime(i64_at(data, 8)),
        record_changed: check_filetime(i64_at(data, 16)),
        accessed: check_filetime(i64_at(data, 24)),
        allocated_size: u64_at(data, 32),
        real_size: u64_at(data, 40),
        file_attributes: i32_at(data, 48),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::logfile::testutil::NtfsRecord as Built;
    use crate::record::{AttributeBody, DataBody};

    fn decode_built(b: &Built) -> (NtfsRecord, Vec<String>) {
        let mut errors = Vec::new();
        let r = decode_ntfs(&b.bytes(), 4096, 1, &mut errors);
        (r, errors)
    }

    #[test]
    fn header_fields_and_slices() {
        let b = Built {
            redo_op: op::UPDATE_RESIDENT_VALUE,
            undo_op: op::UPDATE_RESIDENT_VALUE,
            redo: vec![1, 2, 3],
            undo: vec![4, 5],
            vcn: 19,
            cluster_block_offset: 2,
            target_attribute: 0x18,
            lcns: vec![7, -1],
            target_block_size: 2,
        };
        let (r, errors) = decode_built(&b);
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!((r.redo_op, r.undo_op), (7, 7));
        assert_eq!((r.redo_length, r.undo_length), (3, 2));
        assert_eq!(r.lcns, [7, -1]);
        assert_eq!(
            (r.redo.as_slice(), r.undo.as_slice()),
            (&[1, 2, 3][..], &[4, 5][..])
        );
        assert_eq!(r.target_vcn, 19);
        assert_eq!(r.target_mft_entry, Some(77));
    }

    #[test]
    fn target_entry_only_for_file_record_operations() {
        let (r, _) = decode_built(&Built::ops(op::UPDATE_NONRESIDENT_VALUE, 0));
        assert_eq!(r.target_mft_entry, None);
        let (r, _) = decode_built(&Built::ops(0, op::ZERO_END_OF_FILE_RECORD));
        assert_eq!(r.target_mft_entry, Some(0));
        // block size 0: 1 KB records
        let b = Built {
            vcn: 3,
            target_block_size: 0,
            ..Built::ops(op::UPDATE_RESIDENT_VALUE, 0)
        };
        assert_eq!(decode_built(&b).0.target_mft_entry, Some(12));
    }

    #[test]
    fn lcns_and_data_that_do_not_fit_are_reported() {
        let mut d = Built::ops(op::UPDATE_NONRESIDENT_VALUE, 0).bytes();
        d[14..16].copy_from_slice(&2_u16.to_le_bytes());
        let mut errors = Vec::new();
        let r = decode_ntfs(&d, 4096, 9_036_281, &mut errors);
        assert_eq!(r.lcns.len(), 1);
        assert_eq!(
            errors,
            ["LSN 9036281: 2 LCNs do not fit in 0x28 bytes of client data"]
        );

        let mut d = Built {
            redo: vec![0xAA; 16],
            ..Built::ops(op::UPDATE_NONRESIDENT_VALUE, 0)
        }
        .bytes();
        d[6..8].copy_from_slice(&0x20_u16.to_le_bytes());
        let mut errors = Vec::new();
        let r = decode_ntfs(&d, 4096, 5, &mut errors);
        assert_eq!(r.redo, [0xAA; 16]);
        assert_eq!(
            errors,
            ["LSN 5: redo data at 0x28 (0x20 bytes) is cut off at 0x38"]
        );
    }

    #[test]
    fn unlogged_data_is_not_an_error() {
        let mut d = Built::ops(op::ZERO_END_OF_FILE_RECORD, 0).bytes();
        d[6..8].copy_from_slice(&0x2F0_u16.to_le_bytes());
        let mut errors = Vec::new();
        let r = decode_ntfs(&d, 4096, 1, &mut errors);
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(r.redo_length, 0x2F0);
        assert!(r.redo.is_empty());
    }

    /// A FILE record as it is in memory (no fixups): entry 77, sequence 3,
    /// a `$STANDARD_INFORMATION` and a `$FILE_NAME` "secret.docx", cut at
    /// its used size as the log holds it.
    pub(crate) fn logged_file_record() -> Vec<u8> {
        crate::logfile::testutil::logged_file_record(&[])
    }

    #[test]
    fn logged_file_record_is_parsed_without_fixups() {
        // a $DATA whose content runs over the first sector end, which holds
        // real data: applying fixups would overwrite it from the (zero)
        // update sequence array
        let data = crate::record::testutil::resident_attribute(0x80, "", &[0x5A; 0x180]);
        let mut record = crate::logfile::testutil::logged_file_record(&[data]);
        assert!(record.len() > 0x200);
        record[0x1FE..0x200].copy_from_slice(&[0x12, 0x34]);
        let b = Built {
            redo: record,
            vcn: 19,
            cluster_block_offset: 2,
            ..Built::ops(op::INITIALIZE_FILE_RECORD_SEGMENT, 0)
        };
        let (r, errors) = decode_built(&b);
        assert!(errors.is_empty(), "{errors:?}");
        let fr = r.file_record.expect("a file record");
        assert!(fr.fixup_ok);
        assert!(fr.parse_errors.is_empty(), "{:?}", fr.parse_errors);
        let data = fr
            .attributes
            .iter()
            .find_map(|a| match &a.body {
                AttributeBody::Data(DataBody::Resident(d)) => Some(d.clone()),
                _ => None,
            })
            .expect("the $DATA");
        assert!(
            data.windows(2).any(|w| w == [0x12, 0x34]),
            "the sector end keeps its real bytes"
        );
        assert_eq!(
            (fr.first_attribute_offset, fr.allocated_size),
            (0x38, 0x400)
        );
    }

    #[test]
    fn short_or_unsigned_redo_is_not_a_file_record() {
        let mut record = logged_file_record();
        record[0] = b'X';
        let b = Built {
            redo: record,
            ..Built::ops(op::INITIALIZE_FILE_RECORD_SEGMENT, 0)
        };
        assert!(decode_built(&b).0.file_record.is_none());
        let b = Built {
            redo: logged_file_record()[..0x2F].to_vec(),
            ..Built::ops(op::INITIALIZE_FILE_RECORD_SEGMENT, 0)
        };
        assert!(decode_built(&b).0.file_record.is_none());
    }

    #[test]
    fn attribute_that_cannot_be_decoded_stops_the_decode() {
        // a $STANDARD_INFORMATION too short for its fields
        let attribute = crate::record::testutil::resident_attribute(0x10, "", &[0u8; 8]);
        let b = Built {
            redo: attribute.clone(),
            undo: attribute,
            ..Built::ops(op::CREATE_ATTRIBUTE, op::CREATE_ATTRIBUTE)
        };
        let (r, errors) = decode_built(&b);
        assert!(r.redo_attribute.is_none() && r.undo_attribute.is_none());
        assert_eq!(
            errors,
            ["LSN 1: CreateAttribute/CreateAttribute data could not be decoded: data out of range"]
        );
        // an unknown type is no error
        let attribute = crate::record::testutil::resident_attribute(0xF0, "", &[0u8; 8]);
        let b = Built {
            redo: attribute,
            ..Built::ops(op::CREATE_ATTRIBUTE, 0)
        };
        let (r, errors) = decode_built(&b);
        assert!(r.redo_attribute.is_none() && errors.is_empty());
    }

    #[test]
    fn attribute_size_is_clamped_to_the_data() {
        let mut attribute = crate::record::testutil::resident_attribute(0x80, "ads", b"gone");
        attribute[4..8].copy_from_slice(&0x7FFF_FFFF_u32.to_le_bytes());
        let b = Built {
            undo: attribute,
            ..Built::ops(op::DELETE_ATTRIBUTE, op::CREATE_ATTRIBUTE)
        };
        let (r, errors) = decode_built(&b);
        assert!(errors.is_empty(), "{errors:?}");
        let a = r.undo_attribute.expect("the attribute");
        assert_eq!(a.name, "ads");
    }

    fn index_entry(key: &[u8], key_length: u16) -> Vec<u8> {
        let mut e = vec![0u8; 0x10 + key.len()];
        e[0..8].copy_from_slice(&(77_u64 | (3_u64 << 48)).to_le_bytes());
        let len = e.len() as u16;
        e[8..10].copy_from_slice(&len.to_le_bytes());
        e[10..12].copy_from_slice(&key_length.to_le_bytes());
        e[0x10..].copy_from_slice(key);
        e
    }

    #[test]
    fn index_entry_key_is_decoded_only_when_it_fits() {
        let key = crate::record::testutil::file_name_content(5, 5, 1, "a.txt");
        let b = Built {
            redo: index_entry(&key, key.len() as u16),
            ..Built::ops(op::ADD_INDEX_ENTRY_ROOT, op::DELETE_INDEX_ENTRY_ROOT)
        };
        let entry = decode_built(&b).0.redo_index_entry.expect("an entry");
        assert_eq!((entry.entry, entry.sequence), (77, 3));
        assert_eq!(entry.file_name.expect("the key").name, "a.txt");
        for key_length in [0x41, key.len() as u16 + 1] {
            let b = Built {
                undo: index_entry(&key, key_length),
                ..Built::ops(
                    op::DELETE_INDEX_ENTRY_ALLOCATION,
                    op::ADD_INDEX_ENTRY_ALLOCATION,
                )
            };
            let (r, errors) = decode_built(&b);
            assert!(errors.is_empty());
            assert_eq!(r.undo_index_entry.expect("an entry").file_name, None);
        }
        // a name longer than the key throws upstream
        let mut bad = key.clone();
        bad[0x40] = 0x40;
        let b = Built {
            redo: index_entry(&bad, bad.len() as u16),
            ..Built::ops(op::ADD_INDEX_ENTRY_ALLOCATION, 0)
        };
        let (r, errors) = decode_built(&b);
        assert!(r.redo_index_entry.is_none());
        assert_eq!(
            errors,
            ["LSN 1: AddIndexEntryAllocation/Noop data could not be decoded: data out of range"]
        );
    }

    #[test]
    fn file_name_updates() {
        let mut d = vec![0u8; 0x38];
        d[0..8].copy_from_slice(&0x01cf_4533_8acf_2329_i64.to_le_bytes());
        d[8..16].copy_from_slice(&(-5_i64).to_le_bytes());
        d[24..32].copy_from_slice(&0x01d8_c558_a719_4d78_i64.to_le_bytes());
        d[32..40].copy_from_slice(&4096_u64.to_le_bytes());
        d[40..48].copy_from_slice(&100_u64.to_le_bytes());
        d[48..52].copy_from_slice(&0x1000_0000_i32.to_le_bytes());
        let b = Built {
            redo: d.clone(),
            undo: d[..0x37].to_vec(),
            ..Built::ops(
                op::UPDATE_FILE_NAME_ALLOCATION,
                op::UPDATE_FILE_NAME_ALLOCATION,
            )
        };
        let (r, _) = decode_built(&b);
        assert_eq!(
            r.redo_fn_update,
            Some(FileNameUpdate {
                created: 0x01cf_4533_8acf_2329,
                modified: 0,
                record_changed: 0,
                accessed: 0x01d8_c558_a719_4d78,
                allocated_size: 4096,
                real_size: 100,
                file_attributes: 0x1000_0000,
            })
        );
        assert_eq!(r.undo_fn_update, None);
    }
}
