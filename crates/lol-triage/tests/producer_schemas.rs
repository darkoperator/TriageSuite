//! LolTriage reads the CSVs other TriageSuite tools write, recognizing each by
//! its exact header and reading fields by position. When a producer's columns
//! change (EZ Tools 2026.10 added FromSlack to AppCompatCache and FullPath,
//! PathValidated to Prefetch), LolTriage silently drops every row unless it is
//! updated too. These tests serialize a real record of each producer through
//! the real CSV sink and require a candidate out the other end, so the next
//! column change fails here (or no longer compiles) instead of shipping.

use lol_triage::candidate::from_record;
use lol_triage::sniff::{sniff, SourceKind};
use triage_core::output::dataset::{CsvSink, DotNetBool};
use triage_core::timestamp::WinTimestamp;

/// Write `record` with the CSV sink, read it back, and run LolTriage's
/// recognition and extraction on it.
fn round_trip<T: serde::Serialize>(record: &T) -> (Option<SourceKind>, csv::StringRecord) {
    let mut buf = Vec::new();
    {
        let mut w = CsvSink::new(&mut buf);
        w.write(record).unwrap();
        w.finish().unwrap();
    }
    let text = String::from_utf8(buf).unwrap();
    let header = text.lines().next().unwrap().to_string();
    let mut rdr = csv::Reader::from_reader(text.as_bytes());
    let row = rdr.records().next().unwrap().unwrap();
    (sniff(&header), row)
}

#[test]
fn appcompattriage_rows_become_candidates() {
    let record = acc_triage::record::AppCompatRecord {
        control_set: "1".into(),
        cache_entry_position: "0".into(),
        path: r"C:\Users\Public\kitty.exe".into(),
        last_modified: "2024-07-07 00:00:00".into(),
        executed: "Yes".into(),
        duplicate: "False".into(),
        source_file: "SYSTEM".into(),
        from_slack: "False".into(),
    };
    let (kind, row) = round_trip(&record);
    assert_eq!(kind, Some(SourceKind::AppCompatCache));
    let c = from_record(SourceKind::AppCompatCache, &row, "acc.csv").expect("a candidate");
    assert_eq!(c.basename, "kitty.exe");
    assert_eq!(c.evidence_timestamp, "2024-07-07 00:00:00");
}

#[test]
fn petriage_rows_become_candidates() {
    let ts = WinTimestamp::from_unix(1_717_632_000); // 2024-06-06
    let none = WinTimestamp::none;
    let record = pe_triage::PrefetchRecord {
        note: None,
        source_filename: r"C:\Windows\Prefetch\KITTY.EXE-1A2B3C4D.pf".into(),
        source_created: String::new(),
        source_modified: String::new(),
        source_accessed: String::new(),
        executable_name: "KITTY.EXE".into(),
        full_path: r"\VOLUME{v}\TOOLS\KITTY.EXE".into(),
        path_validated: DotNetBool(true),
        hash: "1A2B3C4D".into(),
        size: "0".into(),
        version: String::new(),
        run_count: "1".into(),
        last_run: ts,
        previous_run0: none(),
        previous_run1: none(),
        previous_run2: none(),
        previous_run3: none(),
        previous_run4: none(),
        previous_run5: none(),
        previous_run6: none(),
        volume0_name: String::new(),
        volume0_serial: String::new(),
        volume0_created: String::new(),
        volume1_name: None,
        volume1_serial: None,
        volume1_created: None,
        directories: String::new(),
        files_loaded: String::new(),
        parsing_error: "False".into(),
    };
    let (kind, row) = round_trip(&record);
    assert_eq!(kind, Some(SourceKind::Prefetch));
    let c = from_record(SourceKind::Prefetch, &row, "pf.csv").expect("a candidate");
    assert_eq!(c.basename, "kitty.exe");
    assert!(
        c.evidence_timestamp.starts_with("2024-06-06"),
        "{}",
        c.evidence_timestamp
    );
}

#[test]
fn rbtriage_rows_become_candidates() {
    let record = rb_triage::RecycleRecord {
        source_name: r"C:\$Recycle.Bin\S-1-5-21-1\$I8Q2K3L.exe".into(),
        file_type: "$I".into(),
        file_name: r"C:\Users\alice\Downloads\KiTTY.exe".into(),
        file_size: 1024,
        deleted_on: WinTimestamp::from_unix(1_720_310_400), // 2024-07-07
        removed: DotNetBool(false),
    };
    let (kind, row) = round_trip(&record);
    assert_eq!(kind, Some(SourceKind::RecycleBin));
    let c = from_record(SourceKind::RecycleBin, &row, "rb.csv").expect("a candidate");
    assert_eq!(c.basename, "kitty.exe");
    assert!(
        c.evidence_timestamp.starts_with("2024-07-07"),
        "{}",
        c.evidence_timestamp
    );
}

/// A notatin string value, the shape `ValueMap` holds for Amcache's REG_SZ data.
fn amc_value(v: &str) -> notatin::cell_value::CellValue {
    notatin::cell_value::CellValue::String(v.into())
}

/// Ruling R19: AmcacheTriage's `_OldFormat_*` rows (Windows 8 `Root\File`)
/// are not a LolTriage source. Their headers must not sniff as any kind, so
/// they are skipped rather than misread as new-format file entries.
#[test]
fn amctriage_old_format_rows_are_not_a_source() {
    use amc_triage::old_format::{OldAssociatedRow, OldProgramRecord, OldUnassociatedRow};
    assert_eq!(round_trip(&OldUnassociatedRow::default()).0, None);
    assert_eq!(round_trip(&OldAssociatedRow::default()).0, None);
    assert_eq!(round_trip(&OldProgramRecord::default()).0, None);
}

#[test]
fn amctriage_file_entries_rows_become_candidates() {
    let vm = amc_triage::values::ValueMap::from_pairs(vec![
        ("FileId", amc_value("0000abcdef")),
        ("LowerCaseLongPath", amc_value(r"c:\tools\kitty.exe")),
        ("Name", amc_value("kitty.exe")),
    ]);
    let record = amc_triage::records::build_file_entry_record(
        "kitty.exe|1a2b",
        chrono::Utc::now(),
        &vm,
        None,
    );
    let (kind, row) = round_trip(&record);
    assert_eq!(kind, Some(SourceKind::AmcacheFileEntries));
    let c = from_record(SourceKind::AmcacheFileEntries, &row, "fe.csv").expect("a candidate");
    assert_eq!(c.basename, "kitty.exe");
    assert_eq!(c.sha1.as_deref(), Some("abcdef"));
}

/// Ruling R19: AmcacheTriage's `_Databases_*FileEntries` rows (Windows 11
/// 26H1+ `Inventory*.db`) are built by the hive's `build_file_entry_record`,
/// so they keep the 27-column header LolTriage reads. A row as the database
/// path builds it (cells through `as_registry_data`, `LastModified` 0 as the
/// year-1 key time) must still sniff and become a candidate.
#[test]
fn amctriage_databases_file_entries_sniff_as_file_entries() {
    use amc_triage::databases::{as_registry_data, last_modified};
    use triage_sqlite::SqliteValue;
    let cell = |column: &str, v: SqliteValue| {
        amc_value(&as_registry_data("InventoryApplicationFile", column, &v))
    };
    let vm = amc_triage::values::ValueMap::from_pairs(vec![
        (
            "FileId",
            cell("FileId", SqliteValue::Text("0000abcdef".into())),
        ),
        (
            "LowerCaseLongPath",
            cell(
                "LowerCaseLongPath",
                SqliteValue::Text(r"c:\tools\kitty.exe".into()),
            ),
        ),
        ("Name", cell("Name", SqliteValue::Text("kitty.exe".into()))),
        ("Size", cell("Size", SqliteValue::Integer(194768))),
    ]);
    let record = amc_triage::records::build_file_entry_record(
        "kitty.exe|1a2b",
        last_modified(&SqliteValue::Integer(0)),
        &vm,
        None,
    );
    let (kind, row) = round_trip(&record);
    assert_eq!(kind, Some(SourceKind::AmcacheFileEntries));
    let c = from_record(SourceKind::AmcacheFileEntries, &row, "db.csv").expect("a candidate");
    assert_eq!(c.basename, "kitty.exe");
    assert_eq!(c.sha1.as_deref(), Some("abcdef"));
}

#[test]
fn amctriage_driver_binaries_rows_become_candidates() {
    let vm = amc_triage::values::ValueMap::from_pairs(vec![
        (
            "DriverName",
            amc_value(r"c:\windows\system32\drivers\kitty.sys"),
        ),
        ("DriverId", amc_value("0000abcdef")),
    ]);
    let record =
        amc_triage::records::build_driver_binary_record("k1".into(), chrono::Utc::now(), &vm);
    let (kind, row) = round_trip(&record);
    assert_eq!(kind, Some(SourceKind::AmcacheDriverBinaries));
    let c = from_record(SourceKind::AmcacheDriverBinaries, &row, "db.csv").expect("a candidate");
    assert_eq!(c.basename, "kitty.sys");
    assert_eq!(c.sha1.as_deref(), Some("abcdef"));
    assert_eq!(c.source_dataset, "DriverBinaries");
}

#[test]
fn mftriage_rows_become_candidates() {
    // MFTriage 2026.10 appends ParseErrors (35 columns).
    let created = "2024-07-07T01:02:03.0000000Z";
    let record = triage_mft::mft::MftRecord {
        entry_number: 1234,
        sequence_number: 2,
        in_use: DotNetBool(true),
        parent_entry_number: 5,
        parent_sequence_number: 5,
        parent_path: ".\\Users\\Public".into(),
        file_name: "KiTTY.exe".into(),
        extension: ".exe".into(),
        file_size: 1024,
        reference_count: 1,
        reparse_target: String::new(),
        is_directory: DotNetBool(false),
        has_ads: DotNetBool(false),
        is_ads: DotNetBool(false),
        timestomped: DotNetBool(false),
        usec_zeros: DotNetBool(false),
        copied: DotNetBool(false),
        si_flags: "Archive".into(),
        name_type: "DosWindows".into(),
        created0x10: created.into(),
        created0x30: String::new(),
        last_modified0x10: created.into(),
        last_modified0x30: String::new(),
        last_record_change0x10: created.into(),
        last_record_change0x30: String::new(),
        last_access0x10: created.into(),
        last_access0x30: String::new(),
        update_sequence_number: 0,
        logfile_sequence_number: 0,
        security_id: 0,
        object_id_file_droid: String::new(),
        logged_util_stream: String::new(),
        zone_id_contents: String::new(),
        source_file: "C/$MFT".into(),
        parse_errors: String::new(),
    };
    let (kind, row) = round_trip(&record);
    assert_eq!(kind, Some(SourceKind::Mft));
    assert_eq!(row.len(), 35);
    let c = from_record(SourceKind::Mft, &row, "mft.csv").expect("a candidate");
    assert_eq!(c.basename, "kitty.exe");
    assert_eq!(c.evidence_timestamp, created);
}
