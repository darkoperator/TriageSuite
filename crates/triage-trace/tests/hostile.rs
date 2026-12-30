//! The crafted logs of `triage_testkit::hostile`, through `read_hosts`: each
//! costs its records, not the run.

use tempfile::TempDir;
use triage_evtx::ReadReport;
use triage_testkit::{guard, hostile, large};
use triage_trace::{read_hosts, CaptureRoot, Coverage, Host};

fn host(bytes: Vec<u8>) -> Host {
    host_of(&[("Security.evtx".to_owned(), bytes)])
}

fn host_of(files: &[(String, Vec<u8>)]) -> Host {
    let dir = TempDir::new().unwrap();
    for (name, bytes) in files {
        std::fs::write(dir.path().join(name), bytes).unwrap();
    }
    read_hosts(
        &[CaptureRoot {
            label: "capture".into(),
            root: dir.path().to_path_buf(),
        }],
        2,
    )
    .remove(0)
}

fn read(bytes: Vec<u8>) {
    let host = host(bytes);
    assert_eq!(host.events.len(), 1, "the good record is still read");
    assert!(host.coverage[0].error.is_none());
}

macro_rules! survives {
    ($($name:ident),*) => {$(
        #[test]
        fn $name() {
            if guard::in_child(stringify!($name)) {
                read(hostile::$name());
            }
        }
    )*};
}

survives!(
    deep_through_the_cache,
    doubling_chain,
    four_wide_levels,
    many_large_records,
    repeated_text,
    repeated_name,
    huge_substitution_count,
    string_chain_cycle,
    values_beyond_their_slice,
    many_attributes,
    attributes_in_a_name,
    nested_namespaces
);

/// Reading stops when a file costs too much; its coverage says where.
#[test]
fn a_costly_log_is_stopped_visibly() {
    if !guard::in_child("a_costly_log_is_stopped_visibly") {
        return;
    }
    let host = host(hostile::costly_events(150));
    let error = host.coverage[0].error.as_deref().unwrap();
    assert!(error.contains("reading stopped after record "), "{error}");
    assert!(host.events.len() > 1);
}

/// Three events a chunk, of 500,000 characters each. Those that fit are kept,
/// and the coverage says where that ended.
#[test]
fn events_too_large_to_keep_are_left_out_visibly() {
    if !guard::in_child("events_too_large_to_keep_are_left_out_visibly") {
        return;
    }
    let host = host(hostile::large_events(40));
    let error = host.coverage[0].error.as_deref().unwrap();
    let last = host.events.iter().map(|e| e.record_id).max().unwrap();
    // The three events of a chunk follow the record that holds its template.
    assert!(
        (last + 1..=last + 2).any(|id| error.contains(&format!("events from record {id} on"))),
        "{error}, last kept {last}"
    );
    let kept: usize = host.events.iter().map(|e| e.fields.get("x").len()).sum();
    assert!((20 << 20..64 << 20).contains(&kept), "{kept}");
}

/// `count` copies of a crafted log, and an ordinary one read among them. How
/// many of the crafted ones were not used whole.
fn cut_in_a_folder(crafted: Vec<u8>, count: usize, says: &str) -> usize {
    let mut files: Vec<_> = (0..count)
        .map(|i| (format!("Crafted{i}.evtx"), crafted.clone()))
        .collect();
    files.push(("Security.evtx".to_owned(), large::logoffs(4000)));
    let host = host_of(&files);
    let ordinary = |c: &&Coverage| c.file.ends_with("Security.evtx");
    let ordinary = host.coverage.iter().find(ordinary).unwrap();
    assert_eq!(ordinary.error, None);
    assert_eq!(ordinary.skipped, ReadReport::default());
    let cut = |c: &&Coverage| c.error.as_deref().is_some_and(|e| e.contains(says));
    host.coverage.iter().filter(cut).count()
}

/// What a file may keep beside what its size allows is shared by the run: 40
/// files that each stay within it do not all get it.
#[test]
fn a_folder_of_small_logs_keeps_what_its_size_allows() {
    if !guard::in_child("a_folder_of_small_logs_keeps_what_its_size_allows") {
        return;
    }
    let cut = cut_in_a_folder(hostile::large_events(4), 40, "are not used");
    assert!((30..40).contains(&cut), "{cut}");
}

/// The same for the time to read them.
#[test]
fn a_folder_of_small_logs_costs_what_its_size_allows() {
    if !guard::in_child("a_folder_of_small_logs_costs_what_its_size_allows") {
        return;
    }
    let cut = cut_in_a_folder(hostile::costly_events(20), 12, "reading stopped");
    assert!((3..12).contains(&cut), "{cut}");
}
