//! Boundary sweeps for the decoders of event text.

use std::path::PathBuf;
use triage_evtx::EventRecord;
use triage_testkit::boundary::assert_total;
use triage_trace::{LogonId, RawEvent};

const EXTREME_TEXT: &[&str] = &[
    "",
    "-",
    "0",
    "-1",
    "0x",
    "0X",
    "0x0",
    "0x-1",
    "0x+1",
    "0xZZ",
    "0x7fffffffffffffff",
    "0x8000000000000000",
    "0xffffffffffffffff",
    "0x10000000000000000",
    "0x12345678901234567890",
    "18446744073709551616",
    "0\u{e9}",
    "\u{e9}0x1",
    "0x\u{1f600}",
    "\0",
];

#[test]
fn logon_id_parse_is_total() {
    assert_total("LogonId::parse", EXTREME_TEXT, LogonId::parse);
}

/// A record whose every text value is `text`.
fn record(text: &str) -> EventRecord {
    let t = || text.to_owned();
    EventRecord {
        record_number: u64::MAX,
        event_record_id: u64::MAX,
        time_created: t(),
        event_id: Some(u32::MAX),
        level: t(),
        provider: t(),
        channel: t(),
        process_id: t(),
        thread_id: t(),
        computer: t(),
        chunk_number: i64::MIN,
        user_id: t(),
        map_description: t(),
        user_name: t(),
        remote_host: t(),
        payload_data1: t(),
        payload_data2: t(),
        payload_data3: t(),
        payload_data4: t(),
        payload_data5: t(),
        payload_data6: t(),
        executable_info: t(),
        hidden_record: t(),
        source_file: PathBuf::from(text),
        keywords: t(),
        extra_data_offset: i64::MIN,
        payload: t(),
        rendering_info: t(),
    }
}

#[test]
fn from_record_is_total() {
    assert_total("RawEvent::from_record", EXTREME_TEXT, |text| {
        RawEvent::from_record(&record(text))
    });
    // A readable time, so that the payload is decoded too.
    let deep = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
    let payloads = [
        "null",
        "1e999",
        "{\"EventData\":null}",
        "{\"EventData\":{\"Data\":[null,1,[],{\"@Name\":1},{\"@Name\":\"A\",\"#text\":[]}]}}",
        "{\"UserData\":{\"E\":[null,{\"A\":[[[\"x\"]]]}]}}",
        deep.as_str(),
    ];
    for payload in EXTREME_TEXT.iter().copied().chain(payloads) {
        let mut r = record(payload);
        r.time_created = "2026-01-01T00:00:00.0000000Z".to_owned();
        assert!(RawEvent::from_record(&r).is_some());
        r.event_id = None;
        assert!(RawEvent::from_record(&r).is_none());
    }
}
