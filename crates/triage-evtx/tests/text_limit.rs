//! What a crafted log's rows may hold in text, and what ordinary ones may.

use std::convert::Infallible;
use std::path::Path;

use triage_evtx::{
    visit_evtx_file, visit_evtx_file_reported, EventRecord, MapIndex, ParseOptions, ReadReport,
};
use triage_testkit::{guard, hostile, large};

struct Read {
    rows: Vec<EventRecord>,
    report: ReadReport,
    size: usize,
}

fn read(bytes: &[u8], limit_text: bool) -> Read {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("Security.evtx");
    std::fs::write(&path, bytes).unwrap();
    let maps =
        MapIndex::load(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../../resources/evtx-maps"));
    let opts = ParseOptions {
        limit_text,
        ..ParseOptions::default()
    };
    let mut rows = Vec::new();
    let mut keep = |mut r: EventRecord| {
        r.source_file.clear();
        rows.push(r);
        Ok::<(), Infallible>(())
    };
    let report = visit_evtx_file_reported(&path, &opts, &maps, &mut keep).unwrap();
    Read {
        rows,
        report,
        size: bytes.len(),
    }
}

/// The rows as they are written.
fn csv(rows: &[EventRecord]) -> usize {
    let mut out = csv::Writer::from_writer(Vec::new());
    for row in rows {
        out.serialize(row).unwrap();
    }
    out.into_inner().unwrap().len()
}

#[test]
fn much_text_is_left_out_and_every_record_is_there() {
    if !guard::in_child("much_text_is_left_out_and_every_record_is_there") {
        return;
    }
    let bytes = hostile::events_of_much_text(20);
    let whole = read(&bytes, false);
    // The record that holds a chunk's templates is no event.
    let templates = ReadReport {
        records_skipped: 20,
        ..ReadReport::default()
    };
    assert_eq!(whole.report, templates);
    let limited = read(&bytes, true);
    assert!(csv(&whole.rows) > 40 * whole.size, "{}", csv(&whole.rows));
    // Beside the text, a row of these takes 200 bytes.
    let most = 16 * limited.size + 200 * limited.rows.len();
    assert!(csv(&limited.rows) < most, "{}", csv(&limited.rows));

    let ids = |read: &Read| -> Vec<u64> { read.rows.iter().map(|r| r.event_record_id).collect() };
    assert_eq!(ids(&whole), ids(&limited));
    let mut without = Vec::new();
    for (whole, limited) in whole.rows.iter().zip(&limited.rows) {
        if whole.payload == limited.payload {
            assert_eq!(format!("{whole:?}"), format!("{limited:?}"));
            continue;
        }
        without.push(limited.event_record_id);
        // Whose record it is and when stays. The row says what is not there.
        assert_eq!(whole.time_created, limited.time_created);
        assert_eq!(whole.event_id, limited.event_id);
        assert_eq!(whole.computer, limited.computer);
        let said = &limited.payload_data1;
        assert!(said.starts_with("Left out by TriageSuite: "), "{said}");
        let json: serde_json::Value = serde_json::from_str(&limited.payload).unwrap();
        assert_eq!(json["TriageSuite"], said.as_str());
        assert_eq!(limited.payload_data2, "");
    }
    // The ordinary events are whole, however much the others hold.
    let ordinary = |r: &&EventRecord| ["x: before", "x: after"].contains(&&*r.payload_data1);
    assert_eq!(limited.rows.iter().filter(ordinary).count(), 40);

    let stopped = limited.report.stopped.expect("it was not read in full");
    let says = format!("the text of {} records is left out", without.len());
    assert!(stopped.starts_with(&says), "{stopped}");
    let says = format!("the first is record {}", without[0]);
    assert!(stopped.contains(&says), "{stopped}");
    assert_eq!(limited.report.records_skipped, 20);
}

/// Without room even for what the row says of the record itself, it is
/// skipped, and counted as other skipped records are.
#[test]
fn a_record_with_no_room_for_its_provider_is_skipped() {
    if !guard::in_child("a_record_with_no_room_for_its_provider_is_skipped") {
        return;
    }
    let read = read(&hostile::events_of_a_long_provider(2, 100), true);
    // Beside the first record, and those that hold the templates.
    let rows = read.rows.len() - 1;
    let skipped = read.report.records_skipped - 2;
    assert!(rows > 0 && skipped > 0, "{rows} {skipped}");
    assert_eq!(rows as u64 + skipped, 200);
    assert!(csv(&read.rows) < 16 * read.size + 200 * rows);
    let stopped = read.report.stopped.expect("the report says so");
    assert!(stopped.contains("is left out"), "{stopped}");
}

/// The bytes of a record in another one's slack allow for text once.
#[test]
fn a_hidden_records_bytes_count_once() {
    if !guard::in_child("a_hidden_records_bytes_count_once") {
        return;
    }
    let bytes = hostile::hidden_events_of_much_text(4);
    let whole = read(&bytes, false);
    let hidden = |read: &Read| {
        let is = |r: &&EventRecord| r.hidden_record == "True";
        read.rows.iter().filter(is).count()
    };
    assert!(hidden(&whole) > 60, "{}", hidden(&whole));
    assert!(csv(&whole.rows) > 18 * whole.size, "{}", csv(&whole.rows));
    let limited = read(&bytes, true);
    let most = 16 * limited.size + 200 * limited.rows.len();
    assert!(csv(&limited.rows) < most, "{} {most}", csv(&limited.rows));
    assert_eq!(limited.rows.len(), whole.rows.len());
}

/// The caller that asks for no report gets an error, after the records.
#[test]
fn a_caller_without_a_report_gets_an_error() {
    if !guard::in_child("a_caller_without_a_report_gets_an_error") {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("Security.evtx");
    std::fs::write(&path, hostile::events_of_much_text(2)).unwrap();
    let opts = ParseOptions {
        limit_text: true,
        ..ParseOptions::default()
    };
    let mut rows = 0;
    let error = visit_evtx_file(&path, &opts, &MapIndex::default(), &mut |_| {
        rows += 1;
        Ok::<(), Infallible>(())
    })
    .unwrap_err();
    assert_eq!(rows, 11);
    let triage_evtx::VisitError::Parse(error) = error;
    assert!(error.to_string().contains("is left out"), "{error}");
}

/// Ordinary events, of which many or large ones fill a log, are whole.
#[test]
fn ordinary_events_are_whole() {
    let units = |s: &str| -> Vec<u8> { s.encode_utf16().flat_map(u16::to_le_bytes).collect() };
    let null = large::Event {
        kind: ("4688", "Security", "Microsoft-Windows-Security-Auditing"),
        fields: &[
            ("SubjectUserSid", ""),
            ("SubjectUserName", ""),
            ("SubjectDomainName", ""),
            ("SubjectLogonId", ""),
            ("NewProcessId", ""),
            ("NewProcessName", ""),
            ("TokenElevationType", ""),
            ("ProcessId", ""),
            ("CommandLine", ""),
            ("TargetUserSid", ""),
            ("TargetUserName", ""),
            ("TargetDomainName", ""),
            ("TargetLogonId", ""),
            ("ParentProcessName", ""),
            ("MandatoryLabel", ""),
        ],
    };
    let logs = [
        ("logoffs", large::logoffs(3000)),
        ("empty fields", large::log(&null, 3000)),
        ("long commands", large::powershell_4103(30_000, 60)),
        ("short commands", large::powershell_4103(1500, 1000)),
        ("bytes", large::largest_value(0x0E, &[0xAB])),
        ("signed bytes", large::largest_value(0x83, &[0x80])),
        ("quotes", large::largest_value(0x01, &units("\""))),
        ("CJK", large::largest_value(0x01, &units("\u{4E00}"))),
        ("reals", large::largest_value(0x8B, &0.1f32.to_le_bytes())),
    ];
    for (name, bytes) in logs {
        let whole = read(&bytes, false);
        let limited = read(&bytes, true);
        assert_eq!(limited.report, whole.report, "{name}");
        assert_eq!(limited.report, ReadReport::default(), "{name}");
        assert_eq!(
            format!("{:?}", limited.rows),
            format!("{:?}", whole.rows),
            "{name}"
        );
    }
}
