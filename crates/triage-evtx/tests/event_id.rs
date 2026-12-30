//! An `EventID` that is not a number is absent. It is never made up.

use std::convert::Infallible;

use triage_evtx::{visit_evtx_file_reported, EventRecord, MapIndex, ParseOptions, ReadReport};
use triage_testkit::large;

/// Maps an event 0 as well, which an unreadable ID must not match.
const MAP_OF_0: &str = r#"
Author: test
Channel: Security
Provider: P
EventId: 0
Description: Event zero
Maps:
  - Property: PayloadData1
    PropertyValue: "mapped"
    Values:
      - {Name: a, Value: '/Event/EventData/Data[@Name="Text"]'}
"#;

/// The rows of two events whose `EventID` is `id`, and the report.
fn read(id: &str, opts: &ParseOptions) -> (Vec<EventRecord>, ReadReport) {
    let event = large::Event {
        kind: (id, "Security", "P"),
        fields: &[("Text", "value")],
    };
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("Security.evtx");
    std::fs::write(&path, large::log(&event, 2)).unwrap();
    let maps = MapIndex::from_contents([("0.map", MAP_OF_0)]);
    let mut rows = Vec::new();
    let report = visit_evtx_file_reported(&path, opts, &maps, &mut |r| {
        if r.provider == "P" {
            rows.push(r);
        }
        Ok::<(), Infallible>(())
    })
    .unwrap();
    (rows, report)
}

const NOT_NUMBERS: [&str; 7] = [
    "",
    "x",
    "4624a",
    "-1",
    "0x1210",
    "4294967296",
    "\u{202e}4\u{1b}[2J",
];

#[test]
fn what_is_not_a_number_is_absent_and_reported() {
    for id in NOT_NUMBERS {
        let (rows, report) = read(id, &ParseOptions::default());
        assert_eq!(rows.len(), 2, "{id:?}: the records are kept");
        for row in &rows {
            let json = serde_json::to_value(row).unwrap();
            assert!(json["EventId"].is_null(), "{id:?}: {json}");
            let mut csv = csv::Writer::from_writer(Vec::new());
            csv.serialize(row).unwrap();
            let csv = String::from_utf8(csv.into_inner().unwrap()).unwrap();
            let mut csv = csv::Reader::from_reader(csv.as_bytes());
            assert_eq!(&csv.headers().unwrap()[3], "EventId");
            assert_eq!(&csv.records().next().unwrap().unwrap()[3], "", "{id:?}");
            assert_eq!(row.map_description, "", "{id:?}: no map is for it");
            assert_eq!(row.payload_data1, "Text: value", "{id:?}");
        }
        assert_eq!((report.records_skipped, report.chunks_skipped), (0, 0));
        let without = report.without_id.expect("the report says so");
        assert_eq!((without.count, without.first), (2, 2), "{id:?}");
        let note = without.to_string();
        assert!(note.starts_with("2 records have no event ID"), "{note}");
        assert!(note.contains("the first is record 2"), "{note}");
        assert!(!note.contains(['\u{202e}', '\u{1b}']), "{note:?}");
    }
}

#[test]
fn a_number_is_read_as_before() {
    for (id, reads) in [
        ("4624", 4624),
        (" 7 ", 7),
        ("0", 0),
        ("4294967295", u32::MAX),
    ] {
        let (rows, report) = read(id, &ParseOptions::default());
        assert_eq!(rows.len(), 2);
        assert_eq!(serde_json::to_value(&rows[0]).unwrap()["EventId"], reads);
        assert_eq!(report, ReadReport::default(), "{id:?}");
    }
}

/// It can be neither of the IDs that a filter names. It is counted whether or
/// not a filter for IDs leaves it out.
#[test]
fn filters_do_not_take_it_for_0() {
    let only = |id| ParseOptions {
        include_ids: [id].into(),
        ..ParseOptions::default()
    };
    let (rows, report) = read("x", &only(0));
    assert!(rows.is_empty());
    assert_eq!(report.without_id.map(|w| w.count), Some(2));

    let without_0 = ParseOptions {
        exclude_ids: [0].into(),
        ..ParseOptions::default()
    };
    let (rows, report) = read("x", &without_0);
    assert_eq!(rows.len(), 2);
    assert_eq!(report.without_id.map(|w| w.count), Some(2));

    // What another filter leaves out is not spoken of.
    let elsewhere = ParseOptions {
        channel_filter: Some("System".to_owned()),
        ..ParseOptions::default()
    };
    let (rows, report) = read("x", &elsewhere);
    assert!(rows.is_empty());
    assert_eq!(report, ReadReport::default());
}
