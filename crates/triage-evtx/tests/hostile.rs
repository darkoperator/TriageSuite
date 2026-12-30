//! Crafted logs cost their records, not the process: no stack overflow, no
//! runaway memory, no endless loop. Each runs in a watched child process, on
//! an 8 MiB stack, as EvtxTriage reads on its main thread.

use std::convert::Infallible;

use triage_evtx::{visit_evtx_file, visit_evtx_file_reported, MapIndex, ParseOptions, ReadReport};
use triage_testkit::{guard, hostile};

/// The report, and the ids of the records that were read.
fn read(bytes: Vec<u8>) -> (ReadReport, Vec<u64>) {
    let maps = MapIndex::from_contents([("hostile.map", hostile::FIELD_MAP)]);
    std::thread::Builder::new()
        .stack_size(8 << 20)
        .spawn(move || {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("Security.evtx");
            std::fs::write(&path, bytes).unwrap();
            let mut ids = Vec::new();
            let report =
                visit_evtx_file_reported(&path, &ParseOptions::default(), &maps, &mut |record| {
                    ids.push(record.event_record_id);
                    Ok::<(), Infallible>(())
                })
                .unwrap();
            (report, ids)
        })
        .unwrap()
        .join()
        .unwrap()
}

macro_rules! refused {
    ($($name:ident),*) => {$(
        #[test]
        fn $name() {
            if !guard::in_child(stringify!($name)) {
                return;
            }
            let (report, ids) = read(hostile::$name());
            assert!(report.records_skipped > 0, "{report:?}");
            assert!(ids.contains(&1), "the good record is still read");
        }
    )*};
}

refused!(
    deep_through_the_cache,
    doubling_chain,
    four_wide_levels,
    many_large_records,
    repeated_text,
    repeated_name,
    huge_substitution_count,
    values_beyond_their_slice,
    many_attributes,
    attributes_in_a_name,
    nested_namespaces
);

macro_rules! ends {
    ($($name:ident),*) => {$(
        #[test]
        fn $name() {
            if guard::in_child(stringify!($name)) {
                let (_, ids) = read(hostile::$name());
                assert!(ids.contains(&1), "the good record is still read");
            }
        }
    )*};
}

ends!(string_chain_cycle);

/// Events that cost the maps too much are all there, with every column; the
/// report says from which record on values are as logged.
fn unrefined(name: &str, bytes: Vec<u8>, events: u64) {
    if !guard::in_child(name) {
        return;
    }
    let (report, ids) = read(bytes);
    // Record 2 holds the template.
    let all: Vec<u64> = std::iter::once(1).chain(3..3 + events).collect();
    assert_eq!(ids, all);
    let unrefined = report.unrefined.expect("the report says so");
    assert!(unrefined.contains("from record 3 on"), "{unrefined}");
    assert_eq!(report.stopped, None);
}

#[test]
fn slow_pattern() {
    unrefined("slow_pattern", hostile::slow_pattern(), 3);
}

#[test]
fn growing_template() {
    unrefined("growing_template", hostile::growing_template(), 100);
}

/// The cache of a chunk's names has a limit. One beyond it is read when used.
#[test]
fn a_name_that_is_not_cached_is_read() {
    let bytes = hostile::names_beyond_the_cache();
    let mut parser = evtx::EvtxParser::from_buffer(bytes.clone()).unwrap();
    let mut chunk = parser.chunks().nth(1).unwrap().unwrap();
    let chunk = chunk.parse(Default::default()).unwrap();
    assert_eq!(chunk.string_cache.len(), 1);

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("Security.evtx");
    std::fs::write(&path, bytes).unwrap();
    let mut payloads = Vec::new();
    let (opts, maps) = (ParseOptions::default(), MapIndex::default());
    visit_evtx_file(&path, &opts, &maps, &mut |record| {
        payloads.push(record.payload);
        Ok::<(), Infallible>(())
    })
    .unwrap();
    assert_eq!(payloads, ["", r#"{"EventData":{"Late":"value"}}"#]);
}

/// Refused from the count itself: asking for the memory first can abort.
#[test]
fn a_substitution_count_is_checked_against_the_chunk() {
    let bytes = hostile::huge_substitution_count();
    let mut parser = evtx::EvtxParser::from_buffer(bytes).unwrap();
    let errors: Vec<String> = parser
        .records()
        .filter_map(|r| r.err().map(|e| format!("{e:?}")))
        .collect();
    assert!(
        errors.iter().any(|e| e.contains("substitution count")),
        "{errors:?}"
    );
}

/// Each chunk stays within its own limit; the file does not.
#[test]
fn a_file_that_costs_too_much_is_stopped_and_says_where() {
    if !guard::in_child("a_file_that_costs_too_much_is_stopped_and_says_where") {
        return;
    }
    let (report, ids) = read(hostile::costly_events(20));
    assert_eq!((report.stopped, ids.len()), (None, 61));

    let bytes = hostile::costly_events(150);
    let (report, ids) = read(bytes.clone());
    let stopped = report.stopped.expect("the file is not read to its end");
    let last = ids.last().unwrap();
    assert!(ids.len() > 61, "{}", ids.len());
    assert!(
        stopped.starts_with(&format!("reading stopped after record {last}, in chunk ")),
        "{stopped}"
    );
    assert!(stopped.contains(" of 151: "), "{stopped}");

    // The caller that asks for no report gets an error, after the records.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("Security.evtx");
    std::fs::write(&path, bytes).unwrap();
    let mut records = 0;
    let error = visit_evtx_file(
        &path,
        &ParseOptions::default(),
        &MapIndex::default(),
        &mut |_| {
            records += 1;
            Ok::<(), Infallible>(())
        },
    )
    .unwrap_err();
    assert_eq!(records, ids.len());
    let triage_evtx::VisitError::Parse(error) = error;
    assert!(error.to_string().contains(&stopped), "{error}");
}
