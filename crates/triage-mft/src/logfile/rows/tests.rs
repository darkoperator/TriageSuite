//! `LogFileRows` row tests over hand-built records and logs.

use super::*;
use crate::logfile::checkpoint::NtfsRestartArea;
use crate::logfile::lfs::LfsRecord;
use crate::logfile::targets::testutil::{file_record, fname, root, si, targets, DIR, IN_USE};
use crate::logfile::testutil::{
    LogFileBuilder, NtfsRecord as Built, Rec, DATA_OFFSET, LOG_START, PAGE_SIZE,
};
use crate::logfile::{decode_ntfs, parse_logfile};
use crate::record::testutil::{
    file_name_content, resident_attribute, standard_info_content, TEST_FILETIME,
};

const RECORD_CHANGED_BEFORE: i64 = 133_656_147_700_658_936; // 2024-07-16 14:46:10.0658936
const ACCESSED_BEFORE: i64 = 133_656_490_545_120_021; // 2024-07-17 00:17:34.5120021
const MODIFIED_BEFORE: i64 = 133_640_909_804_677_662; // 2024-06-28 23:29:40.4677662
const ACCESSED_BEFORE_2: i64 = 133_654_402_513_972_122; // 2024-07-14 14:17:31.3972122
const LATER: i64 = 133_700_000_000_000_000;

fn lfs(lsn: u64, record_type: u32, client_data: Vec<u8>) -> LfsRecord {
    LfsRecord {
        lsn,
        previous_lsn: lsn.saturating_sub(1),
        undo_next_lsn: 7,
        client_data_length: client_data.len() as u32,
        record_type,
        transaction_id: 24,
        flags: 0,
        sequence_number: 1,
        file_offset: 0x1_0000 + lsn as i64,
        truncated: false,
        client_data,
    }
}

/// A client record of `b`, decoded at 4096-byte clusters.
fn client(lsn: u64, b: &Built) -> LogRecord {
    let bytes = b.bytes();
    let mut errors = Vec::new();
    let ntfs = decode_ntfs(&bytes, 4096, lsn, &mut errors);
    assert!(errors.is_empty(), "{errors:?}");
    LogRecord {
        lfs: lfs(lsn, 1, bytes),
        ntfs: Some(ntfs),
        restart: None,
        transaction_first_lsn: 1,
    }
}

fn restart(lsn: u64, area: Option<NtfsRestartArea>) -> LogRecord {
    LogRecord {
        lfs: lfs(lsn, 2, vec![0; 0x40]),
        ntfs: None,
        restart: area,
        transaction_first_lsn: lsn,
    }
}

fn log(records: Vec<LogRecord>) -> LogFile {
    LogFile {
        page_size: 0x1000,
        major_version: 2,
        minor_version: 0,
        cluster_size: 4096,
        current_lsn: 0,
        clean_dismount: false,
        records,
        parse_errors: Vec::new(),
    }
}

fn rows(lf: &LogFile, t: Option<&LogTargetIndex>) -> Vec<LogFileRecord> {
    log_rows(lf, t, Path::new("C/$LogFile")).collect()
}

fn one(record: LogRecord, t: Option<&LogTargetIndex>) -> LogFileRecord {
    rows(&log(vec![record]), t).remove(0)
}

/// A FILE record as `InitializeFileRecordSegment` logs it (no fixups, cut
/// at its used size), first attribute at `first`.
fn logged_record_at(
    first: usize,
    entry: u32,
    sequence: u16,
    flags: u16,
    attributes: &[Vec<u8>],
) -> Vec<u8> {
    let mut raw = vec![0u8; 0x400];
    raw[0..4].copy_from_slice(b"FILE");
    raw[0x04..0x06].copy_from_slice(&0x30_u16.to_le_bytes());
    raw[0x06..0x08].copy_from_slice(&3_u16.to_le_bytes());
    raw[0x10..0x12].copy_from_slice(&sequence.to_le_bytes());
    raw[0x14..0x16].copy_from_slice(&(first as u16).to_le_bytes());
    raw[0x16..0x18].copy_from_slice(&flags.to_le_bytes());
    raw[0x1C..0x20].copy_from_slice(&0x400_u32.to_le_bytes());
    raw[0x2C..0x30].copy_from_slice(&entry.to_le_bytes());
    let mut at = first;
    for a in attributes {
        raw[at..at + a.len()].copy_from_slice(a);
        at += a.len();
    }
    raw[at..at + 4].copy_from_slice(&0xFFFF_FFFF_u32.to_le_bytes());
    raw.truncate(at + 8);
    raw
}

fn logged_record(entry: u32, sequence: u16, flags: u16, attributes: &[Vec<u8>]) -> Vec<u8> {
    logged_record_at(0x38, entry, sequence, flags, attributes)
}

/// Where entry `entry`'s 1 KB record is at 4 KB clusters.
fn at_entry(entry: i64, b: Built) -> Built {
    Built {
        vcn: entry / 4,
        cluster_block_offset: (entry % 4 * 2) as u16,
        target_block_size: 2,
        ..b
    }
}

fn initialize(entry: i64, record: Vec<u8>) -> Built {
    at_entry(
        entry,
        Built {
            redo: record,
            ..Built::ops(op::INITIALIZE_FILE_RECORD_SEGMENT, op::NOOP)
        },
    )
}

fn open(entry: u64, sequence: u16, attribute_type: u32, name: Option<&str>) -> OpenAttribute {
    OpenAttribute {
        index: 0x18,
        entry,
        sequence,
        attribute_type,
        name: name.map(str::to_string),
        bytes_per_index_buffer: 4096,
        defined_at_lsn: 1,
        from_checkpoint: true,
    }
}

/// A record on an open attribute (not a file record operation).
fn on_open(target: OpenAttribute, inferred: bool) -> LogRecord {
    let mut r = client(
        50,
        &Built::ops(op::UPDATE_NONRESIDENT_VALUE, op::UPDATE_NONRESIDENT_VALUE),
    );
    let ntfs = r.ntfs.as_mut().expect("ntfs");
    ntfs.target_open_attribute = Some(target);
    ntfs.target_inferred = inferred;
    r
}

/// An `UpdateFileName*` redo or undo: four times, sizes, attributes.
fn update(times: [i64; 4], size: u64) -> Vec<u8> {
    let mut d = vec![0u8; 0x38];
    for (i, t) in times.into_iter().enumerate() {
        d[i * 8..i * 8 + 8].copy_from_slice(&t.to_le_bytes());
    }
    d[0x28..0x30].copy_from_slice(&size.to_le_bytes());
    d[0x30..0x34].copy_from_slice(&0x1000_0000_u32.to_le_bytes());
    d
}

fn index_entry(key: &[u8]) -> Vec<u8> {
    let mut e = vec![0u8; 0x10 + key.len()];
    e[0..8].copy_from_slice(&(77_u64 | (3_u64 << 48)).to_le_bytes());
    let len = e.len() as u16;
    e[8..10].copy_from_slice(&len.to_le_bytes());
    e[10..12].copy_from_slice(&(key.len() as u16).to_le_bytes());
    e[0x10..].copy_from_slice(key);
    e
}

fn iso_of(filetime: i64) -> String {
    triage_core::timestamp::filetime_to_iso8601(i128::from(filetime)).expect("a time")
}

/// An `UpdateResidentValue` of entry `entry` at the given offsets.
fn resident_update(
    entry: i64,
    record_offset: u16,
    attribute_offset: u16,
    redo: Vec<u8>,
    undo: Vec<u8>,
) -> LogRecord {
    let b = at_entry(
        entry,
        Built {
            redo,
            undo,
            ..Built::ops(op::UPDATE_RESIDENT_VALUE, op::UPDATE_RESIDENT_VALUE)
        },
    );
    let mut record = client(1_713_814_592, &b);
    let n = record.ntfs.as_mut().expect("ntfs");
    n.record_offset = record_offset;
    n.attribute_offset = attribute_offset;
    record
}

fn times(values: &[i64]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_le_bytes()).collect()
}

#[test]
fn n0_separates_thousands() {
    assert_eq!(n0(0), "0");
    assert_eq!(n0(999), "999");
    assert_eq!(n0(1_234), "1,234");
    assert_eq!(n0(1_234_567), "1,234,567");
}

#[test]
fn checkpoint_row_details_with_and_without_tables() {
    let area = |table, names| NtfsRestartArea {
        major_version: 1,
        minor_version: 0,
        open_attribute_table_lsn: table,
        attribute_names_lsn: names,
    };
    let without = "Checkpoint (NTFS restart area), without tables";
    assert_eq!(one(restart(9, None), None).details, without);
    assert_eq!(one(restart(9, Some(area(0, 5))), None).details, without);
    let r = one(restart(9, Some(area(100, 200))), None);
    assert_eq!(
        r.details,
        "Checkpoint (NTFS restart area 1.0): open attribute table at LSN 100, attribute names at LSN 200"
    );
    assert_eq!(r.record_type, "ClientRestart");
    assert_eq!((r.lsn, r.previous_lsn, r.undo_next_lsn), (9, 8, 7));
    assert_eq!((r.transaction_id, r.transaction_first_lsn), (24, 9));
    assert_eq!(r.file_offset, 0x1_0009);
    assert_eq!(r.source_file, "C/$LogFile");
    assert!(r.redo_operation.is_empty() && r.target_attribute.is_none());
}

fn cached_files_log() -> LogFile {
    let mut si_content = standard_info_content(0x48);
    si_content[0x20..0x24].copy_from_slice(&0x1000_0000_u32.to_le_bytes());
    let record = logged_record(
        967,
        4,
        3,
        &[
            resident_attribute(0x10, "", &si_content),
            resident_attribute(0x30, "", &file_name_content(117_020, 2, 2, "CACHED~1")),
            resident_attribute(0x30, "", &file_name_content(117_020, 2, 1, "CachedFiles")),
        ],
    );
    log(vec![client(1_714_571_475, &initialize(967, record))])
}

fn themes_targets() -> LogTargetIndex {
    targets(&[
        root(),
        file_record(
            117_020,
            2,
            IN_USE | DIR,
            (0, 0),
            &[si(), fname((5, 5), 1, "Themes")],
        ),
        file_record(
            967,
            4,
            IN_USE | DIR,
            (0, 0),
            &[si(), fname((117_020, 2), 1, "CachedFiles")],
        ),
    ])
}

#[test]
fn file_record_written_row() {
    let t = themes_targets();
    let r = rows(&cached_files_log(), Some(&t)).remove(0);
    assert_eq!(r.redo_operation, "InitializeFileRecordSegment");
    assert_eq!(r.undo_operation, "Noop");
    assert_eq!(r.target_entry_number, Some(967));
    assert_eq!(r.target_path, r".\Themes\CachedFiles");
    assert_eq!((r.entry_number, r.sequence_number), (Some(967), Some(4)));
    assert_eq!(r.file_name, "CachedFiles");
    assert_eq!(
        (r.parent_entry_number, r.parent_sequence_number),
        (Some(117_020), Some(2))
    );
    assert_eq!(r.parent_path, r".\Themes");
    assert_eq!(r.details, "FILE record written (InUse|IsDirectory)");
    // $STANDARD_INFORMATION wins over $FILE_NAME
    assert_eq!(r.created_on, iso_of(TEST_FILETIME));
    assert_eq!(r.last_accessed_on, iso_of(TEST_FILETIME));
    assert_eq!(r.file_attributes, "IsDirectory");
    // a directory keeps its $FILE_NAME logical size (0 on real volumes)
    assert_eq!(r.file_size, Some(1234));
    assert_eq!(r.attribute_type, "");
    assert_eq!(r.target_vcn, Some(241));
    assert_eq!(r.cluster_block_offset, Some(6));
    assert_eq!(r.lcns, "1234");
}

#[test]
fn file_record_of_a_file_takes_its_data_size() {
    let record = logged_record(
        40,
        1,
        1,
        &[
            resident_attribute(0x10, "", &standard_info_content(0x48)),
            resident_attribute(0x30, "", &file_name_content(5, 5, 1, "a.txt")),
            resident_attribute(0x80, "", b"hello"),
        ],
    );
    let r = one(client(10, &initialize(40, record)), None);
    assert_eq!(r.file_size, Some(5));
    assert_eq!(r.file_attributes, "Archive");
    assert_eq!(r.details, "FILE record written (InUse)");
}

#[test]
fn si_timestamp_change_details_list_previous_values() {
    // $STANDARD_INFORMATION at 0x38; from its record changed time
    let record = resident_update(
        84_870,
        0x38,
        0x18 + 0x10,
        times(&[LATER, LATER + 1]),
        times(&[RECORD_CHANGED_BEFORE, ACCESSED_BEFORE]),
    );
    let r = one(record, None);
    assert_eq!(
        r.details,
        "$STANDARD_INFORMATION timestamps changed: Record changed, Accessed; previous: Record changed 2024-07-16 14:46:10.0658936, Accessed 2024-07-17 00:17:34.5120021"
    );
    assert_eq!(r.attribute_type, "StandardInformation");
    assert_eq!(r.entry_number, Some(84_870));
    assert_eq!(r.created_on, "");
    assert_eq!(r.content_modified_on, "");
    assert_eq!(r.record_modified_on, iso_of(LATER));
    assert_eq!(r.last_accessed_on, iso_of(LATER + 1));

    // anywhere but the first attribute stays raw
    let elsewhere = resident_update(84_870, 0x40, 0x28, times(&[LATER]), Vec::new());
    assert_eq!(one(elsewhere, None).details, "");
    // inside the attribute header: raw
    let header = resident_update(84_870, 0x38, 0x10, times(&[LATER]), Vec::new());
    assert_eq!(one(header, None).details, "");
}

#[test]
fn si_timestamp_change_without_undo_and_with_zero_time() {
    let record = resident_update(9, 0x38, 0x18, times(&[0, LATER]), Vec::new());
    let r = one(record, None);
    assert_eq!(
        r.details,
        "$STANDARD_INFORMATION timestamps changed: Created, Modified"
    );
    assert_eq!(r.created_on, "");
    assert_eq!(r.content_modified_on, iso_of(LATER));
    // an undo time of 0 is "(none)"
    let record = resident_update(9, 0x38, 0x18, times(&[LATER]), times(&[0]));
    assert_eq!(
        one(record, None).details,
        "$STANDARD_INFORMATION timestamps changed: Created; previous: Created (none)"
    );
}

#[test]
fn first_attribute_offset_is_the_mft_records_else_the_logs_most_common() {
    let update = resident_update(40, 0x40, 0x18, times(&[LATER, LATER]), Vec::new());
    // two logged FILE records with their first attribute at 0x40, one at 0x38
    let si_attr = resident_attribute(0x10, "", &standard_info_content(0x48));
    let mut records = vec![client(
        1,
        &initialize(41, logged_record(41, 1, 1, std::slice::from_ref(&si_attr))),
    )];
    for lsn in [2, 3] {
        let raw = logged_record_at(0x40, 41, 1, 1, std::slice::from_ref(&si_attr));
        records.push(client(lsn, &initialize(41, raw)));
    }
    records.push(update.clone());
    let r = rows(&log(records.clone()), None).pop().expect("rows");
    assert!(
        r.details.starts_with("$STANDARD_INFORMATION"),
        "{}",
        r.details
    );

    // with no logged records: 0x38
    assert_eq!(one(update, None).details, "");

    // the $MFT record says 0x38
    let t = targets(&[root(), file_record(40, 1, IN_USE, (0, 0), &[si()])]);
    let r = rows(&log(records), Some(&t)).pop().expect("rows");
    assert_eq!(r.details, "");
}

#[test]
fn first_attribute_offset_tie_goes_to_the_first_seen() {
    let si_attr = resident_attribute(0x10, "", &standard_info_content(0x48));
    let first = logged_record_at(0x40, 41, 1, 1, std::slice::from_ref(&si_attr));
    let records = vec![
        client(1, &initialize(41, first)),
        client(2, &initialize(41, logged_record(41, 1, 1, &[si_attr]))),
    ];
    assert_eq!(most_common_first_attribute_offset(&log(records)), 0x40);
    assert_eq!(most_common_first_attribute_offset(&log(Vec::new())), 0x38);
}

#[test]
fn directory_entry_update_previous_lists_only_changes() {
    let b = Built {
        redo: update([TEST_FILETIME, LATER, LATER, LATER], 10),
        undo: update(
            [
                TEST_FILETIME,
                MODIFIED_BEFORE,
                MODIFIED_BEFORE,
                ACCESSED_BEFORE_2,
            ],
            10,
        ),
        ..Built::ops(
            op::UPDATE_FILE_NAME_ALLOCATION,
            op::UPDATE_FILE_NAME_ALLOCATION,
        )
    };
    let r = one(client(8, &b), None);
    assert_eq!(
        r.details,
        "Directory entry updated; previous: Modified 2024-06-28 23:29:40.4677662, Record changed 2024-06-28 23:29:40.4677662, Accessed 2024-07-14 14:17:31.3972122"
    );
    assert_eq!(r.attribute_type, "FileName");
    assert_eq!(r.file_size, Some(10));
    assert_eq!(r.file_attributes, "IsDirectory");
    assert_eq!(r.created_on, iso_of(TEST_FILETIME));
    assert_eq!(r.content_modified_on, iso_of(LATER));

    let b = Built {
        redo: update([LATER; 4], 10),
        undo: update([0, LATER, LATER, LATER], 5),
        ..Built::ops(op::UPDATE_FILE_NAME_ROOT, op::UPDATE_FILE_NAME_ROOT)
    };
    assert_eq!(
        one(client(8, &b), None).details,
        "Directory entry updated; previous: Created (none), Size 5"
    );
    let b = Built {
        redo: update([LATER; 4], 10),
        undo: update([LATER; 4], 10),
        ..Built::ops(op::UPDATE_FILE_NAME_ROOT, op::UPDATE_FILE_NAME_ROOT)
    };
    assert_eq!(one(client(8, &b), None).details, "Directory entry updated");
}

#[test]
fn index_entry_without_file_name_key_says_not_a_file_name_index() {
    let b = Built {
        redo: index_entry(&[0u8; 8]),
        ..Built::ops(
            op::ADD_INDEX_ENTRY_ALLOCATION,
            op::DELETE_INDEX_ENTRY_ALLOCATION,
        )
    };
    let r = one(client(4, &b), None);
    assert_eq!(r.details, "Index entry added (not a file name index)");
    assert_eq!((r.entry_number, r.attribute_type.as_str()), (None, ""));

    let key = file_name_content(30, 1, 1, "report.pdf");
    let b = Built {
        undo: index_entry(&key),
        ..Built::ops(op::DELETE_INDEX_ENTRY_ROOT, op::ADD_INDEX_ENTRY_ROOT)
    };
    let t = targets(&[
        root(),
        file_record(
            30,
            1,
            IN_USE | DIR,
            (0, 0),
            &[si(), fname((5, 5), 1, "Users")],
        ),
    ]);
    let r = one(client(4, &b), Some(&t));
    assert_eq!(r.details, "Index entry deleted");
    assert_eq!((r.entry_number, r.sequence_number), (Some(77), Some(3)));
    assert_eq!(r.attribute_type, "FileName");
    assert_eq!(r.file_name, "report.pdf");
    assert_eq!(r.file_size, Some(1234));
    assert_eq!(r.parent_path, r".\Users");
}

#[test]
fn attribute_created_and_deleted() {
    let ads = resident_attribute(0x80, "Zone.Identifier", b"[ZoneTransfer]");
    let b = at_entry(
        40,
        Built {
            redo: ads,
            ..Built::ops(op::CREATE_ATTRIBUTE, op::DELETE_ATTRIBUTE)
        },
    );
    let r = one(client(4, &b), None);
    assert_eq!(r.details, "Attribute created (named 'Zone.Identifier')");
    assert_eq!(r.attribute_type, "Data");
    assert_eq!((r.entry_number, r.file_size), (Some(40), Some(14)));

    let fn_attr = resident_attribute(0x30, "", &file_name_content(5, 5, 1, "gone.txt"));
    let b = at_entry(
        40,
        Built {
            undo: fn_attr,
            ..Built::ops(op::DELETE_ATTRIBUTE, op::CREATE_ATTRIBUTE)
        },
    );
    let r = one(client(4, &b), None);
    assert_eq!(r.details, "Attribute deleted");
    assert_eq!(r.attribute_type, "FileName");
    assert_eq!(
        (r.file_name.as_str(), r.parent_entry_number),
        ("gone.txt", Some(5))
    );

    let b = at_entry(
        40,
        Built::ops(
            op::DEALLOCATE_FILE_RECORD_SEGMENT,
            op::INITIALIZE_FILE_RECORD_SEGMENT,
        ),
    );
    assert_eq!(one(client(4, &b), None).details, "FILE record freed");
}

#[test]
fn open_attribute_target_takes_name_from_single_mft_attribute() {
    let target = open(40, 3, 0xA0, None);
    let i30 = resident_attribute(0xA0, "$I30", &[0u8; 8]);
    let dir = |extra: &[Vec<u8>]| {
        let mut attributes = vec![si(), fname((5, 5), 1, "dir")];
        attributes.extend_from_slice(extra);
        file_record(40, 3, IN_USE | DIR, (0, 0), &attributes)
    };
    let t = targets(&[root(), dir(std::slice::from_ref(&i30))]);
    let r = one(on_open(target.clone(), false), Some(&t));
    assert_eq!(r.target_entry_number, Some(40));
    assert_eq!(r.target_sequence_number, Some(3));
    assert_eq!(r.target_attribute_type, "IndexAllocation");
    assert_eq!(r.target_attribute_name, "$I30");
    assert_eq!(r.target_path, r".\dir");
    assert_eq!(r.target_inferred, DotNetBool(false));

    // without the $MFT the name stays unknown
    let r = one(on_open(target.clone(), true), None);
    assert_eq!(r.target_attribute_name, "");
    assert_eq!(r.target_inferred, DotNetBool(true));

    // two different names: not adopted
    let other = resident_attribute(0xA0, "$O", &[0u8; 8]);
    let t = targets(&[root(), dir(&[i30, other])]);
    assert_eq!(
        one(on_open(target, false), Some(&t)).target_attribute_name,
        ""
    );

    // a name from the log is kept, even ""; the root is "."
    let t = targets(&[root()]);
    let r = one(on_open(open(5, 5, 0x80, Some("")), false), Some(&t));
    assert_eq!(
        (r.target_attribute_name.as_str(), r.target_path.as_str()),
        ("", ".")
    );
}

#[test]
fn target_path_root_is_dot_and_unknown_entry_is_empty() {
    let t = targets(&[root()]);
    let sizes = Built::ops(op::SET_NEW_ATTRIBUTE_SIZES, op::SET_NEW_ATTRIBUTE_SIZES);
    let r = one(client(4, &at_entry(5, sizes.clone())), Some(&t));
    assert_eq!(
        (r.target_entry_number, r.target_path.as_str()),
        (Some(5), ".")
    );
    assert_eq!(
        one(client(4, &at_entry(77, sizes)), Some(&t)).target_path,
        ""
    );
    // an open attribute whose file has been reused since
    let r = one(on_open(open(77, 2, 0x80, Some("")), false), Some(&t));
    assert_eq!(
        (r.target_entry_number, r.target_path.as_str()),
        (Some(77), "")
    );
}

#[test]
fn checkpoint_dumps_and_opened_attribute() {
    let mut r = client(4, &Built::ops(op::OPEN_ATTRIBUTE_TABLE_DUMP, op::NOOP));
    r.ntfs.as_mut().expect("ntfs").open_attribute_table = Some(vec![open(1, 1, 0x80, None); 1_234]);
    assert_eq!(
        one(r, None).details,
        "Checkpoint: open attribute table (1,234 attributes)"
    );
    let mut r = client(4, &Built::ops(op::ATTRIBUTE_NAMES_DUMP, op::NOOP));
    r.ntfs.as_mut().expect("ntfs").attribute_names =
        Some([(0x18, "$J".to_string())].into_iter().collect());
    assert_eq!(one(r, None).details, "Checkpoint: attribute names (1)");
    let mut r = client(4, &Built::ops(op::OPEN_NONRESIDENT_ATTRIBUTE, op::NOOP));
    r.ntfs.as_mut().expect("ntfs").opened_attribute = Some(open(1, 1, 0x80, None));
    assert_eq!(one(r, None).details, "Attribute opened");
}

#[test]
fn truncated_record_row_says_truncated_true() {
    let mut b = LogFileBuilder::default();
    let long = Built {
        redo: vec![0; 6000],
        ..Built::ops(op::UPDATE_RESIDENT_VALUE, op::UPDATE_RESIDENT_VALUE)
    };
    let offset = LOG_START + 14 * PAGE_SIZE + DATA_OFFSET;
    b.record(offset, &long.bytes(), Rec::default());
    let mut image = b.build(None);
    // the page it continues into is not a log page
    image[LOG_START + 15 * PAGE_SIZE..LOG_START + 15 * PAGE_SIZE + 4].fill(0);
    let lf = parse_logfile(&image).expect("a $LogFile");
    let r = rows(&lf, None).remove(0);
    assert_eq!(r.truncated, DotNetBool(true));
    assert_eq!(r.file_offset, offset as i64);
    assert_eq!(r.redo_operation, "UpdateResidentValue");
    assert_eq!(r.redo_length, Some(6000));
}

/// Every column of a row, as CSV text.
fn columns(r: &LogFileRecord) -> Vec<(String, String)> {
    let mut w = csv::Writer::from_writer(Vec::new());
    w.serialize(r).expect("serialize");
    let text = String::from_utf8(w.into_inner().expect("csv")).expect("utf-8");
    let mut lines = csv::Reader::from_reader(text.as_bytes());
    let headers = lines.headers().expect("headers").clone();
    let values = lines.records().next().expect("a row").expect("a record");
    headers
        .iter()
        .map(String::from)
        .zip(values.iter().map(String::from))
        .collect()
}

#[test]
fn header_is_mftecmds() {
    let r = one(restart(1, None), None);
    let names: Vec<String> = columns(&r).into_iter().map(|(h, _)| h).collect();
    assert_eq!(
        names.join(","),
        "Lsn,TransactionId,TransactionFirstLsn,RedoOperation,UndoOperation,TargetEntryNumber,\
         TargetSequenceNumber,TargetAttributeType,TargetAttributeName,TargetPath,EntryNumber,\
         SequenceNumber,FileName,ParentEntryNumber,ParentSequenceNumber,ParentPath,CreatedOn,\
         ContentModifiedOn,RecordModifiedOn,LastAccessedOn,FileSize,FileAttributes,\
         AttributeType,Details,PreviousLsn,UndoNextLsn,RecordType,TargetAttribute,\
         TargetInferred,TargetVcn,Lcns,RecordOffset,AttributeOffset,ClusterBlockOffset,\
         RedoLength,UndoLength,Truncated,FileOffset,SourceFile"
    );
}

/// Without the `$MFT` only the path columns go blank on a log whose open
/// records carry their names (every LFS 2.0 log, every capture host); a
/// Windows 7 open record without a name also loses `TargetAttributeName`,
/// which only the `$MFT` can supply.
#[test]
fn no_mft_blanks_only_paths() {
    let mut lf = cached_files_log();
    let key = file_name_content(117_020, 2, 1, "x.txt");
    lf.records.push(client(
        1_714_571_500,
        &Built {
            redo: index_entry(&key),
            ..Built::ops(op::ADD_INDEX_ENTRY_ROOT, op::DELETE_INDEX_ENTRY_ROOT)
        },
    ));
    lf.records
        .push(on_open(open(967, 4, 0xA0, Some("$I30")), false));
    lf.records.push(restart(1_714_571_600, None));
    let differing = |lf: &LogFile, t: &LogTargetIndex| {
        let with = rows(lf, Some(t));
        let without = rows(lf, None);
        assert_eq!(with.len(), without.len());
        let mut differing = std::collections::BTreeSet::new();
        for (a, b) in with.iter().zip(&without) {
            for ((h, x), (_, y)) in columns(a).into_iter().zip(columns(b)) {
                if x != y {
                    assert!(y.is_empty(), "{h}: {y:?} without the $MFT");
                    differing.insert(h);
                }
            }
        }
        differing.into_iter().collect::<Vec<_>>()
    };
    assert_eq!(
        differing(&lf, &themes_targets()),
        ["ParentPath", "TargetPath"]
    );

    // Windows 7: the open record has no name; the $MFT's only $I30 names it.
    lf.records.push(on_open(open(967, 4, 0xA0, None), false));
    let i30 = resident_attribute(0xA0, "$I30", &[0u8; 8]);
    let t = targets(&[
        root(),
        file_record(
            117_020,
            2,
            IN_USE | DIR,
            (0, 0),
            &[si(), fname((5, 5), 1, "Themes")],
        ),
        file_record(
            967,
            4,
            IN_USE | DIR,
            (0, 0),
            &[si(), fname((117_020, 2), 1, "CachedFiles"), i30],
        ),
    ]);
    assert_eq!(
        differing(&lf, &t),
        ["ParentPath", "TargetAttributeName", "TargetPath"]
    );
}
