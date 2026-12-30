//! What the limits on crafted logs must not touch: ordinary events with values
//! as long as a chunk holds, read with the bundled maps.

use std::convert::Infallible;
use std::path::Path;

use triage_evtx::{visit_evtx_file_reported, EventRecord, MapIndex, ParseOptions, ReadReport};
use triage_testkit::large;

/// The events, but not those that only hold a template, and the report.
fn read(bytes: Vec<u8>) -> (Vec<EventRecord>, ReadReport) {
    let maps =
        MapIndex::load(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../../resources/evtx-maps"));
    assert!(!maps.is_empty());
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("Log.evtx");
    std::fs::write(&path, bytes).unwrap();
    let mut records = Vec::new();
    let report = visit_evtx_file_reported(&path, &ParseOptions::default(), &maps, &mut |r| {
        if r.provider != triage_testkit::evtx::SIMPLE_PROVIDER {
            records.push(r);
        }
        Ok::<(), Infallible>(())
    })
    .unwrap();
    (records, report)
}

/// The host application a map cuts out of the context, whatever its length.
#[test]
fn long_powershell_commands_are_kept_and_refined() {
    for (length, count) in [(1500, 1000), (4000, 500), (30_000, 60)] {
        let (records, report) = read(large::powershell_4103(length, count));
        assert_eq!(report, ReadReport::default(), "{length}");
        assert_eq!(records.len(), count, "{length}");
        for r in &records {
            assert_eq!(r.user_name, r"CORP\alice");
            assert_eq!(r.payload_data1, "Command Name: Get-Process");
            let start = "Host Application = powershell.exe -nop -enc ";
            let command = r.payload_data2.strip_prefix(start);
            assert_eq!(command.map(str::len), Some(length));
        }
    }
}

/// A type, the bytes of one item, and how an item reads.
#[test]
fn the_largest_value_of_each_type_is_read() {
    let units = |s: &str| -> Vec<u8> { s.encode_utf16().flat_map(u16::to_le_bytes).collect() };
    let sid = [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
    let time = 134_116_992_000_000_001_u64.to_le_bytes();
    let day = [0xEA, 7, 1, 0, 4, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0];
    let mut kinds: Vec<(u8, Vec<u8>, &str)> = vec![
        (0x01, units("x"), "x"),
        (0x01, units("\u{4E00}"), "\u{4E00}"),
        (0x01, units("&"), "&"),
        (0x02, b"x".to_vec(), "x"),
        (0x0E, vec![0xAB], "AB-"),
        (0x81, units("a\0"), "a, "),
        (0x83, vec![0x80], "-128,"),
        (0x84, vec![0xFF], "255,"),
        (0x85, vec![0, 0x80], "-32768,"),
        (0x86, vec![0xFF; 2], "65535,"),
        (0x87, vec![0xFF; 4], "-1,"),
        (0x88, vec![0xFF; 4], "4294967295,"),
        (0x89, vec![0xFF; 8], "-1,"),
        (0x8A, vec![0xFF; 8], "18446744073709551615,"),
        (0x8B, 0.1f32.to_le_bytes().to_vec(), "0.1,"),
        (0x8C, 0.1f64.to_le_bytes().to_vec(), "0.1,"),
        (0x8D, vec![1, 0, 0, 0], "True,"),
        (
            0x8F,
            vec![0x11; 16],
            "11111111-1111-1111-1111-111111111111,",
        ),
        (0x91, time.to_vec(), "2026-01-01 00:00:00.0000001,"),
        (0x92, day.to_vec(), "2026-01-01 01:01:01.0010000,"),
        (0x93, sid.to_vec(), "S-1-5-18,"),
        (0x94, vec![0xFF; 4], "0xFFFFFFFF,"),
        (0x95, vec![0xFF; 8], "0xFFFFFFFFFFFFFFFF,"),
    ];
    // Nothing but the ends of strings.
    kinds.push((0x81, vec![0; 2], ""));
    for (kind, item, reads) in kinds {
        let (records, report) = read(large::largest_value(kind, &item));
        assert_eq!(report, ReadReport::default(), "{kind:#x} {reads}");
        let payload: serde_json::Value = serde_json::from_str(&records[0].payload).unwrap();
        let value = &payload["EventData"]["Data"][1]["#text"];
        let count = 62_000 / item.len();
        let want = reads.repeat(count);
        let start = value.as_str().unwrap_or_default().get(..want.len());
        assert_eq!(start, Some(want.as_str()), "{kind:#x} {reads}");
    }
}

/// A value with fewer bytes than its type takes is null: the record, and the
/// values after it, are read.
#[test]
fn a_value_cut_short_is_null() {
    let short = [
        (0x03, 0),
        (0x05, 1),
        (0x07, 0),
        (0x08, 2),
        (0x0A, 4),
        (0x0B, 3),
        (0x0C, 4),
        (0x0D, 1),
        (0x0F, 0),
        (0x0F, 15),
        (0x10, 2),
        (0x11, 0),
        (0x12, 8),
        (0x13, 0),
        (0x13, 7),
        (0x14, 3),
        (0x15, 4),
        (0x81, 3),
    ];
    for (kind, size) in short {
        let (records, report) = read(large::sized_value(kind, size));
        assert_eq!(report, ReadReport::default(), "{kind:#x} of {size}");
        let payload: serde_json::Value = serde_json::from_str(&records[0].payload).unwrap();
        let data = &payload["EventData"]["Data"];
        assert_eq!(data[0]["#text"], "before", "{kind:#x} of {size}");
        assert_eq!(data[2]["#text"], "after", "{kind:#x} of {size}");
        assert!(data[1]["#text"].is_null(), "{kind:#x} of {size}: {data}");
    }
}
