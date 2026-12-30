//! A log crafted to overflow the stack costs its record, not the run. In a
//! binary of its own: a stack overflow kills the process, not one test.

use tempfile::TempDir;
use triage_testkit::evtx::{deep_event, simple_event, EvtxBuilder};
use triage_trace::{read_hosts, CaptureRoot};

#[test]
fn the_deepest_nesting_a_chunk_holds_does_not_stop_the_read() {
    let bytes = std::thread::Builder::new()
        .stack_size(64 << 20)
        .spawn(|| {
            let mut b = EvtxBuilder::new();
            // The first record names the channel.
            b.chunk().record(
                1,
                0,
                |r| simple_event(r, 4624, 1, "2026-01-01T00:00:00.0000000Z", "Security"),
                None,
            );
            b.chunk().record(2, 0, |r| deep_event(r, 5_900), None);
            b.build()
        })
        .unwrap()
        .join()
        .unwrap();
    let dir = TempDir::new().unwrap();
    std::fs::write(dir.path().join("Security.evtx"), bytes).unwrap();
    let hosts = read_hosts(
        &[CaptureRoot {
            label: "capture".into(),
            root: dir.path().to_path_buf(),
        }],
        2,
    );
    assert_eq!(hosts[0].events.len(), 1);
    assert_eq!(hosts[0].coverage[0].skipped.records_skipped, 1);
}
