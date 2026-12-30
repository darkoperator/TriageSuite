//! Records crafted to recurse without bound are skipped and counted. In a
//! binary of its own: a stack overflow kills the process, not one test.

use std::convert::Infallible;

use triage_evtx::{visit_evtx_file_reported, MapIndex, ParseOptions, ReadReport};
use triage_testkit::evtx::{deep_event, self_instantiating_event, simple_event};
use triage_testkit::evtx::{ChunkBuilder, EvtxBuilder};

const TIME: &str = "2026-01-01T00:00:00.0000000Z";

/// Read a log of one hostile record and, in a second chunk, one good one.
/// The read runs on this test's thread, with its default stack.
fn read_beside_a_good_record(hostile: fn(&mut ChunkBuilder)) -> (ReadReport, Vec<u64>) {
    // The builder recurses once per element, so it gets room for that.
    let bytes = std::thread::Builder::new()
        .stack_size(64 << 20)
        .spawn(move || {
            let mut b = EvtxBuilder::new();
            b.chunk().record(1, 0, hostile, None);
            b.chunk()
                .record(2, 0, |r| simple_event(r, 4624, 2, TIME, "Security"), None);
            b.build()
        })
        .unwrap()
        .join()
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("Security.evtx");
    std::fs::write(&path, bytes).unwrap();
    let mut ids = Vec::new();
    let report = visit_evtx_file_reported(
        &path,
        &ParseOptions::default(),
        &MapIndex::default(),
        &mut |record| {
            ids.push(record.event_record_id);
            Ok::<(), Infallible>(())
        },
    )
    .unwrap();
    (report, ids)
}

#[test]
fn the_deepest_nesting_a_chunk_holds_is_skipped() {
    let (report, ids) = read_beside_a_good_record(|c| deep_event(c, 5_900));
    assert_eq!(report.records_skipped, 1);
    assert_eq!(ids, [2]);
}

#[test]
fn a_template_that_instantiates_itself_is_skipped() {
    let (report, ids) = read_beside_a_good_record(self_instantiating_event);
    assert_eq!(report.records_skipped, 1);
    assert_eq!(ids, [2]);
}
