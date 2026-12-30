//! Real captures: every event record a trace cites is one row of the events
//! the suite's own run wrote of the same capture. The other tests of the
//! lookup have records `oxl_fixtures` writes by hand, so they cannot show
//! that the two tools write a record the same way.

mod common;

use common::{analyst, n, suite};
use oxl_engine::{
    load_run, load_traces, page, source_records, Case, GridQuery, RecordMatch, SourceRecord,
    MAX_LIMIT, TRACE_RELATIONS,
};
use std::path::{Path, PathBuf};
use triage_testkit::{captures, skip_if_missing};

/// Every capture with a Security log, each traced alone.
const SWEEP: &[&str] = &["DESKTOP-OA8SHHC", "STDC1", "STCL1"];

/// The capture of `host`, or `None` where one that is missing may be skipped.
/// `captures` finds a host by the start of its folder's name.
fn capture(host: &str) -> Option<PathBuf> {
    let there = captures::find(host).map(|c| c.path);
    let path = there.unwrap_or_else(|| captures::root().join(format!("Collection-{host}")));
    (!skip_if_missing(&path, "captures")).then_some(path)
}

/// A case with the events of `capture`, and the trace of `host` in it.
fn loaded(dir: &Path, capture: &Path, host: &str) -> Case {
    let capture = capture.to_str().expect("a capture's path is UTF-8");
    let options = [
        "--no-progress",
        "--csv",
        "--only",
        "evtx",
        "--no-individual",
    ];
    let args = [&["run", capture], &options[..]].concat();
    let run = captures::cached_run(suite(), &args).unwrap_or_else(|e| panic!("{e}"));

    let out = dir.join("out");
    let traced = triage_testkit::suite::command(suite())
        .args(["trace", capture, "--host", host, "--out"])
        .arg(&out)
        .output()
        .expect("start TriageSuite");
    let err = String::from_utf8_lossy(&traced.stderr);
    assert!(traced.status.success(), "{host}: {err}");

    let mut case = oxl_fixtures::new_case(dir);
    load_run(&mut case, &run, &analyst()).unwrap();
    let report = load_traces(&mut case, &out, &analyst()).unwrap();
    assert_eq!((report.loaded.len(), report.failed), (1, vec![]));
    case
}

/// The ids of every row of `relation`.
fn row_ids(case: &Case, relation: &str) -> Vec<i64> {
    let query = GridQuery {
        relation: relation.into(),
        ..GridQuery::default()
    };
    let mut ids = Vec::new();
    loop {
        let next = page(case, &query, MAX_LIMIT, ids.len() as u64).unwrap();
        ids.extend(next.row_ids);
        if !next.truncated {
            return ids;
        }
    }
}

/// Every record the trace row `id` cites.
fn records(case: &Case, id: i64) -> Vec<SourceRecord> {
    let mut all = Vec::new();
    loop {
        let next = source_records(case, id, MAX_LIMIT, all.len() as u64).unwrap();
        all.extend(next.items);
        if !next.truncated {
            return all;
        }
    }
}

/// What the rows of a trace cite.
#[derive(Default)]
struct Cited {
    /// Logs and files as a whole.
    whole: usize,
    records: usize,
    /// The records that are not one event row with its time, with the row
    /// that cites each.
    wrong: Vec<(i64, SourceRecord)>,
}

impl Cited {
    fn of(case: &Case, rows: &[i64]) -> Cited {
        let mut cited = Cited::default();
        for &row in rows {
            for record in records(case, row) {
                if record.record_id.is_none() {
                    cited.whole += 1;
                    continue;
                }
                cited.records += 1;
                let found = &record.found;
                if !matches!(
                    found,
                    RecordMatch::Row {
                        time_checked: true,
                        ..
                    }
                ) {
                    cited.wrong.push((row, record));
                }
            }
        }
        cited
    }

    /// `of`, on several connections: a server's trace has 12,000 rows, each a
    /// query of its own.
    fn of_all(case: &Case, rows: &[i64]) -> Cited {
        let mut all = Cited::default();
        std::thread::scope(|scope| {
            let parts = rows.chunks(rows.len().div_ceil(READERS).max(1));
            let readers: Vec<_> = parts
                .map(|part| {
                    let case = case.try_clone().unwrap();
                    scope.spawn(move || Cited::of(&case, part))
                })
                .collect();
            for reader in readers {
                let part = reader.join().unwrap();
                all.whole += part.whole;
                all.records += part.records;
                all.wrong.extend(part.wrong);
            }
        });
        all
    }
}

const READERS: usize = 4;

#[test]
fn every_record_a_real_trace_cites_is_one_event_row() {
    if skip_if_missing(&captures::root(), "captures") {
        return;
    }
    let mut swept = 0;
    for host in SWEEP {
        if !captures::in_sweep(host, SWEEP) {
            continue;
        }
        swept += 1;
        let Some(capture) = capture(host) else {
            continue;
        };
        let dir = oxl_fixtures::tempdir().unwrap();
        let case = loaded(dir.path(), &capture, host);
        // The last relation is the list of the cited records itself.
        let citing = TRACE_RELATIONS[..4].iter();
        let rows: Vec<i64> = citing.flat_map(|r| row_ids(&case, r)).collect();
        let cited = Cited::of_all(&case, &rows);
        let (records, wrong) = (cited.records, cited.wrong.len());
        println!(
            "{host}: {} trace rows cite {records} records, {wrong} of them not one event row \
             with its time, and {} logs or files as a whole",
            rows.len(),
            cited.whole
        );
        assert!(records > 0, "{host}: the trace cites no record");
        // A lookup that loses a record finds nothing wrong with it.
        let listed = n(&case, "SELECT count(*) FROM trace_sources");
        assert_eq!(
            (records + cited.whole) as i64,
            listed,
            "{host}: records looked up"
        );
        let first = &cited.wrong[..wrong.min(10)];
        assert!(wrong == 0, "{host}: {wrong} of {records}: {first:#?}");
    }
    // No host is selected when none of these captures is there, and when
    // `TRIAGE_CAPTURE_HOSTS` names none of them.
    assert!(
        swept > 0 || capture(SWEEP[0]).is_none(),
        "TRIAGE_CAPTURE_HOSTS selects none of {SWEEP:?}"
    );
}
