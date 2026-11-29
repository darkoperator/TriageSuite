//! The Overview's data (Q13): a card per host, and the coverage table of
//! every relation against every host. Every number here comes from the
//! fixtures' rows, as their doc comments list them.

mod common;

use common::{analyst, n};
use duckdb::types::Value;
use oxl_engine::{
    count_view, coverage, coverage_tested, host_cards, host_cards_within, load_file, load_run,
    mark_suspicious, relation, set_primary_time, upsert_host, Case, Coverage, CoverageRow,
    FileOptions, GridState, HostCard, HostCell, HostSpec, RelationKind, RunState, ScanEvent,
    TimeSemantics,
};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Mutex};
use std::time::{Duration, Instant};
use triage_core::output::duckdb::sql::quote_ident;

fn go() -> AtomicBool {
    AtomicBool::new(false)
}

/// A new case with `attention_run` loaded (source 1).
fn attention_case() -> (tempfile::TempDir, Case) {
    let d = tempfile::tempdir().unwrap();
    let mut case = oxl_fixtures::new_case(d.path());
    load_run(
        &mut case,
        &oxl_fixtures::attention_run(d.path()),
        &analyst(),
    )
    .unwrap();
    (d, case)
}

fn card<'a>(cards: &'a [HostCard], host: &str) -> &'a HostCard {
    cards
        .iter()
        .find(|c| c.host == host)
        .unwrap_or_else(|| panic!("no card for {host} in {cards:?}"))
}

fn row<'a>(cov: &'a Coverage, relation: &str) -> &'a CoverageRow {
    cov.rows
        .iter()
        .find(|r| r.relation == relation)
        .unwrap_or_else(|| panic!("no row for {relation} in {cov:?}"))
}

/// `row`'s cell for `host`.
fn cell(cov: &Coverage, row: &CoverageRow, host: &str) -> HostCell {
    let at = cov
        .hosts
        .iter()
        .position(|h| h == host)
        .unwrap_or_else(|| panic!("no host {host} in {:?}", cov.hosts));
    assert_eq!(row.cells.len(), cov.hosts.len(), "{row:?}");
    row.cells[at].clone()
}

fn rows(n: u64) -> HostCell {
    HostCell::Rows { rows: n }
}

/// The view's typed columns of `relation` as DuckDB describes them: every
/// column not held as text, the suite's and the engine's own metadata
/// (`_triage_*`, `_ox_*`) aside.
fn view_typed(case: &Case, relation: &str) -> i64 {
    case.scalar_i64_with(
        "SELECT count(*) FROM information_schema.columns \
         WHERE table_schema = 'main' AND table_name = ? \
           AND data_type <> 'VARCHAR' AND NOT starts_with(column_name, '_')",
        &[Value::Text(relation.to_string())],
    )
    .unwrap()
}

/// The host cards of `case`, all of them (the case is far under the cap).
fn cards_of(case: &Case, zone: &str) -> Vec<HostCard> {
    let cards = host_cards(case, zone).unwrap();
    assert!(!cards.truncated);
    assert_eq!(cards.total, cards.cards.len() as u64);
    cards.cards
}

#[test]
fn cards_carry_the_manifest_and_the_hosts_sheet() {
    let (_d, mut case) = attention_case();
    upsert_host(
        &mut case,
        &HostSpec {
            name: "WS01".into(),
            role: "finance workstation".into(),
            ..Default::default()
        },
        &analyst(),
    )
    .unwrap();
    // Two of WS01's event rows and one of its MFT rows, suspicious.
    let host = relation(&case, "evtxtriage_events")
        .unwrap()
        .host_column
        .unwrap();
    let first = case
        .scalar_i64_with(
            &format!(
                "SELECT min(_ox_row) FROM evtxtriage_events WHERE {} = ?",
                quote_ident(&host)
            ),
            &[Value::Text("WS01".into())],
        )
        .unwrap();
    let mft = n(&case, "SELECT min(_ox_row) FROM mftriage_mft");
    mark_suspicious(&mut case, &[first, first + 1, mft], &analyst()).unwrap();

    let cards = cards_of(&case, "America/New_York");
    assert_eq!(
        cards.iter().map(|c| c.host.as_str()).collect::<Vec<_>>(),
        ["SRV01", "WS01"]
    );
    let ws = card(&cards, "WS01");
    assert_eq!(ws.os.as_deref(), Some("Windows 11"));
    assert_eq!(ws.collection.as_deref(), Some("Collection-WS01"));
    assert_eq!(ws.role.as_deref(), Some("finance workstation"));
    assert_eq!(ws.run_id.as_deref(), Some("20260120000000-nnnn"));
    assert_eq!(
        ws.collected_at.as_deref(),
        Some("2026-01-20T00:00:00.000000Z")
    );
    // Midnight UTC is 19:00 the day before in New York (EST).
    assert_eq!(
        ws.collected_at_shown.as_deref(),
        Some("2026-01-19 19:00:00")
    );
    assert_eq!(
        ws.run_state,
        RunState::Partial {
            failed: vec!["PETriage".into()]
        }
    );
    assert_eq!((ws.datasets, ws.rows), (2, 52));
    assert_eq!(
        (
            ws.marks.suspicious,
            ws.marks.malicious,
            ws.marks.agent_malicious
        ),
        (3, 0, 0)
    );
    assert_eq!(ws.host_zone, None);

    let srv = card(&cards, "SRV01");
    assert_eq!(srv.os.as_deref(), Some("Windows 11"));
    assert_eq!(srv.collection.as_deref(), Some("Collection-SRV01"));
    assert_eq!(srv.role, None, "SRV01 has no host record");
    assert_eq!(srv.run_state, RunState::Complete);
    assert_eq!((srv.datasets, srv.rows), (1, 10));
    assert_eq!(srv.marks.suspicious, 0);

    // An unknown zone is refused before anything is read.
    assert_eq!(
        host_cards(&case, "Mars/Olympus").unwrap_err().code(),
        "invalid"
    );
}

#[test]
fn coverage_says_none_failed_and_not_run() {
    let (_d, case) = attention_case();
    let cov = coverage(&case, "UTC", &go()).unwrap();
    assert_eq!(cov.hosts, ["SRV01", "WS01"]);
    assert_eq!(
        cov.rows
            .iter()
            .map(|r| r.relation.as_str())
            .collect::<Vec<_>>(),
        ["evtxtriage_events", "mftriage_mft"]
    );
    let evtx = row(&cov, "evtxtriage_events");
    assert_eq!(evtx.tool.as_deref(), Some("EvtxTriage"));
    assert_eq!(evtx.kind, RelationKind::Dataset);
    assert_eq!(cell(&cov, evtx, "WS01"), rows(48));
    assert_eq!(cell(&cov, evtx, "SRV01"), rows(10));
    assert_eq!(evtx.loose, HostCell::NotRun);
    // SRV01's run did not run MFTriage.
    let mft = row(&cov, "mftriage_mft");
    assert_eq!(cell(&cov, mft, "WS01"), rows(4));
    assert_eq!(cell(&cov, mft, "SRV01"), HostCell::NotRun);

    // The manifest's tools with no relation in the case: WS01's PETriage
    // failed (exit 5), its SrumETriage ran and wrote nothing, and SRV01 ran
    // neither.
    let tools: Vec<(&str, &[HostCell])> = cov
        .tools
        .iter()
        .map(|t| (t.tool.as_str(), t.cells.as_slice()))
        .collect();
    assert_eq!(
        tools,
        [
            ("PETriage", &[HostCell::NotRun, HostCell::Failed][..]),
            ("SrumETriage", &[HostCell::NotRun, HostCell::None][..]),
        ]
    );

    // A later run of WS01 lists SRV01's SrumETriage as failed and empty:
    // failed wins. WS01's PETriage failed again (exit 7), and WS01's
    // SrumETriage, which that run did not list, still stands (R-5e).
    let d = tempfile::tempdir().unwrap();
    let mut case = case;
    load_run(
        &mut case,
        &oxl_fixtures::attention_rerun(d.path(), "WS01"),
        &analyst(),
    )
    .unwrap();
    let cov = coverage(&case, "UTC", &go()).unwrap();
    let tools: Vec<(&str, &[HostCell])> = cov
        .tools
        .iter()
        .map(|t| (t.tool.as_str(), t.cells.as_slice()))
        .collect();
    assert_eq!(
        tools,
        [
            ("PETriage", &[HostCell::NotRun, HostCell::Failed][..]),
            ("SrumETriage", &[HostCell::Failed, HostCell::None][..]),
        ]
    );
    // SRV01's later run ran SrumETriage cleanly, 5 records the case holds no
    // relation of; that replaces the failed entry.
    load_run(
        &mut case,
        &oxl_fixtures::attention_rerun(d.path(), "SRV01"),
        &analyst(),
    )
    .unwrap();
    let cov = coverage(&case, "UTC", &go()).unwrap();
    let srum = cov.tools.iter().find(|t| t.tool == "SrumETriage").unwrap();
    assert_eq!(srum.cells, [rows(5), HostCell::None]);
    // SRV01's PETriage failed in that run too.
    let pe = cov.tools.iter().find(|t| t.tool == "PETriage").unwrap();
    assert_eq!(pe.cells, [HostCell::Failed, HostCell::Failed]);

    // A run of WS01's prefetch brings PETriage's relation: WS01 has rows
    // there, and SRV01, whose PETriage failed, is failed in that row. A
    // dataset loaded with a header and no rows is `none`.
    load_run(
        &mut case,
        &oxl_fixtures::rerun_ws01_prefetch(d.path()),
        &analyst(),
    )
    .unwrap();
    load_run(
        &mut case,
        &oxl_fixtures::empty_dataset(d.path()),
        &analyst(),
    )
    .unwrap();
    let cov = coverage(&case, "UTC", &go()).unwrap();
    let pf = row(&cov, "petriage_timeline");
    assert_eq!(pf.cells, [HostCell::Failed, rows(5)]);
    assert!(cov.tools.iter().all(|t| t.tool != "PETriage"), "{cov:?}");
    let rb = row(&cov, "rbtriage_main");
    assert_eq!(rb.cells, [HostCell::NotRun, HostCell::None]);
}

#[test]
fn coverage_spans_share_one_axis() {
    let (_d, case) = attention_case();
    let cov = coverage(&case, "America/New_York", &go()).unwrap();
    let evtx = row(&cov, "evtxtriage_events");
    assert_eq!(evtx.primary_time.as_deref(), Some("TimeCreated"));
    assert_eq!(evtx.time_semantics, Some(TimeSemantics::Utc));
    assert_eq!(
        evtx.earliest.as_deref(),
        Some("2025-10-01T00:00:00.000000Z")
    );
    assert_eq!(evtx.latest.as_deref(), Some("2026-01-05T00:00:00.000000Z"));
    // On New York's clock: EDT on 1 October, EST in January.
    assert_eq!(evtx.earliest_shown.as_deref(), Some("2025-09-30 20:00:00"));
    assert_eq!(evtx.latest_shown.as_deref(), Some("2026-01-04 19:00:00"));
    // MFTriage's one entry that converts; the other three do not.
    let mft = row(&cov, "mftriage_mft");
    assert_eq!(mft.earliest.as_deref(), Some("2026-01-05T02:16:50.000000Z"));
    assert_eq!(mft.latest, mft.earliest);

    // The axis runs from the earliest time of any relation to the latest.
    assert_eq!(cov.axis_from, evtx.earliest);
    assert_eq!(cov.axis_to, mft.latest);
    assert_eq!(cov.axis_from_shown.as_deref(), Some("2025-09-30 20:00:00"));
    assert_eq!(cov.axis_to_shown.as_deref(), Some("2026-01-04 21:16:50"));
    // Each end in microseconds since the epoch, so the front end scales
    // the bars without reading a date.
    let us = |text: &str| {
        n(
            &case,
            &format!("SELECT epoch_us(TIMESTAMP '{}')", &text[..26]),
        )
    };
    assert_eq!(cov.axis_from_us, Some(us("2025-10-01T00:00:00.000000")));
    assert_eq!(cov.axis_to_us, Some(us("2026-01-05T02:16:50.000000")));
    assert_eq!(evtx.earliest_us, cov.axis_from_us);
    assert_eq!(evtx.latest_us, Some(us("2026-01-05T00:00:00.000000")));
    assert_eq!(mft.earliest_us, cov.axis_to_us);
}

#[test]
fn a_relation_without_a_primary_time_says_so() {
    let (_d, mut case) = attention_case();
    set_primary_time(&mut case, "mftriage_mft", None, &analyst()).unwrap();
    let cov = coverage(&case, "UTC", &go()).unwrap();
    let mft = row(&cov, "mftriage_mft");
    assert_eq!(mft.primary_time, None);
    assert_eq!(mft.time_semantics, None);
    assert_eq!((&mft.earliest, &mft.latest), (&None, &None));
    assert_eq!((&mft.earliest_shown, &mft.latest_shown), (&None, &None));
    assert_eq!((mft.earliest_us, mft.latest_us), (None, None));
    // Its rows still count.
    assert_eq!(cell(&cov, mft, "WS01"), rows(4));
    // The axis is the timed relations' alone: without the MFT's 02:16:50,
    // it ends at the event log's last event.
    assert_eq!(cov.axis_to.as_deref(), Some("2026-01-05T00:00:00.000000Z"));
}

#[test]
fn loose_files_have_their_own_column_and_tz_flag() {
    let d = tempfile::tempdir().unwrap();
    let mut case = oxl_fixtures::new_case(d.path());
    load_run(&mut case, &oxl_fixtures::two_hosts(d.path()), &analyst()).unwrap();
    load_file(
        &mut case,
        &oxl_fixtures::loose_fw_csv(d.path()),
        FileOptions::default(),
        &analyst(),
    )
    .unwrap();
    let cov = coverage(&case, "America/New_York", &go()).unwrap();
    assert_eq!(cov.hosts, ["SRV01", "WS01"], "a loose file adds no host");
    let fw = row(&cov, "fw_csv");
    assert_eq!(fw.kind, RelationKind::File);
    assert_eq!(fw.tool, None);
    assert_eq!(fw.loose, rows(3));
    assert_eq!(fw.cells, [HostCell::NotRun, HostCell::NotRun]);
    // Its times carry no zone: shown as written, whatever the display zone.
    assert_eq!(fw.time_semantics, Some(TimeSemantics::Unknown));
    assert_eq!(fw.earliest.as_deref(), Some("2026-01-04T23:41:00.000000Z"));
    assert_eq!(fw.earliest_shown.as_deref(), Some("2026-01-04 23:41:00"));
    assert_eq!(fw.latest_shown.as_deref(), Some("2026-01-05 02:20:00"));
    // With no known offset, it has no place on the shared axis (R-7c).
    assert_eq!((fw.earliest_us, fw.latest_us), (None, None));
    // The run's relations have nothing in the loose-file column.
    let evtx = row(&cov, "evtxtriage_events");
    assert_eq!(evtx.loose, HostCell::NotRun);
    assert_eq!(evtx.time_semantics, Some(TimeSemantics::Utc));
    // And a loose file has no card: it is no host.
    let cards = cards_of(&case, "UTC");
    assert_eq!(
        cards.iter().map(|c| c.host.as_str()).collect::<Vec<_>>(),
        ["SRV01", "WS01"]
    );

    // A loose file loaded for a host counts in that host's column, and a
    // host whose rows are only loose files has a loose card.
    load_file(
        &mut case,
        &oxl_fixtures::untimed_file(d.path()),
        FileOptions {
            host: Some("WS02".into()),
            ..Default::default()
        },
        &analyst(),
    )
    .unwrap();
    let cov = coverage(&case, "UTC", &go()).unwrap();
    assert_eq!(cov.hosts, ["SRV01", "WS01", "WS02"]);
    let notes = row(&cov, "notes_csv");
    assert_eq!(cell(&cov, notes, "WS02"), rows(2));
    // Its `?tz` 10:00 is after every UTC time of the case, and still the
    // axis ends at the event log's last event: a time with no known offset
    // does not stretch it.
    assert_eq!(notes.time_semantics, Some(TimeSemantics::Unknown));
    assert_eq!(notes.latest.as_deref(), Some("2026-01-05T10:00:00.000000Z"));
    assert_eq!(notes.latest_us, None);
    assert_eq!(cov.axis_to.as_deref(), Some("2026-01-05T02:33:20.461000Z"));
    assert_eq!(
        cov.axis_from.as_deref(),
        Some("2026-01-03T08:00:00.000000Z")
    );
    assert_eq!(notes.loose, HostCell::NotRun);
    let cards = cards_of(&case, "UTC");
    let ws02 = card(&cards, "WS02");
    assert_eq!(ws02.run_state, RunState::Loose);
    assert_eq!(ws02.run_id, None);
    assert_eq!((ws02.datasets, ws02.rows), (1, 2));
    // two_hosts has no run_manifest.json: nothing says whether a tool
    // failed, and the card says so rather than calling the run complete.
    assert_eq!(card(&cards, "WS01").run_state, RunState::Unchecked);
    assert_eq!(card(&cards, "WS01").os, None);
}

#[test]
fn coverage_counts_match_count_view() {
    let (_d, case) = attention_case();
    let cov = coverage(&case, "UTC", &go()).unwrap();
    assert_eq!(cov.rows.len(), 2);
    for r in &cov.rows {
        let state = |hosts: Vec<String>| GridState {
            relation: r.relation.clone(),
            chips: Vec::new(),
            search: Default::default(),
            hosts,
            sort: Vec::new(),
            columns: None,
        };
        let all = count_view(&case, &state(Vec::new())).unwrap();
        let mut sum = 0;
        for (host, c) in cov.hosts.iter().zip(&r.cells) {
            let counted = count_view(&case, &state(vec![host.clone()])).unwrap().rows;
            match c {
                HostCell::Rows { rows } => {
                    assert_eq!(*rows, counted, "{} {host}", r.relation);
                    sum += rows;
                }
                _ => assert_eq!(counted, 0, "{} {host}", r.relation),
            }
        }
        assert_eq!(sum, all.total, "{}", r.relation);
        assert_eq!(r.conversion_failures, all.failed_values, "{}", r.relation);
        assert_eq!(i64::from(r.typed), view_typed(&case, &r.relation));
    }
    let mft = row(&cov, "mftriage_mft");
    assert_eq!((mft.typed, mft.conversion_failures), (2, 3));
    let evtx = row(&cov, "evtxtriage_events");
    assert_eq!((evtx.typed, evtx.conversion_failures), (3, 0));
}

#[test]
fn superseded_rows_are_left_out() {
    let (d, mut case) = attention_case();
    // A later run of both hosts, without a manifest, whose event rows have
    // no EventRecordId: it supersedes both hosts' event logs.
    load_run(
        &mut case,
        &oxl_fixtures::two_hosts(&d.path().join("later")),
        &analyst(),
    )
    .unwrap();
    let cov = coverage(&case, "UTC", &go()).unwrap();
    let evtx = row(&cov, "evtxtriage_events");
    assert_eq!(cell(&cov, evtx, "WS01"), rows(8));
    assert_eq!(cell(&cov, evtx, "SRV01"), rows(3));
    // Its span is the later run's alone; the first run's 2025 events left.
    assert_eq!(
        evtx.earliest.as_deref(),
        Some("2026-01-05T02:13:58.204000Z")
    );
    assert_eq!(evtx.latest.as_deref(), Some("2026-01-05T02:33:20.461000Z"));
    // The later rows type TimeCreated and EventId: the view has no
    // EventRecordId now, so it is not counted, though the catalog still
    // lists it (a carry for the final review, outside this task).
    assert_eq!(evtx.typed, 2);
    assert_eq!(view_typed(&case, "evtxtriage_events"), 2);
    let catalogued = oxl_engine::columns(&case, "evtxtriage_events")
        .unwrap()
        .iter()
        .filter(|c| c.typed_column.is_some())
        .count();
    assert_eq!(catalogued, 3, "the catalog's own count, for the carry");
    // The later run's one time that does not convert, and none of the
    // first run's.
    assert_eq!(evtx.conversion_failures, 1);
    // WS01's MFT is the first run's still: the later run had none.
    assert_eq!(cell(&cov, row(&cov, "mftriage_mft"), "WS01"), rows(4));

    let cards = cards_of(&case, "UTC");
    let ws = card(&cards, "WS01");
    // 8 events, 4 prefetch, 5 Hayabusa and the first run's 4 MFT entries.
    assert_eq!((ws.datasets, ws.rows), (4, 21));
    // The card's run is the latest that holds WS01's rows; the first run's
    // failed PETriage still stands (R-5e), and the manifest still names
    // WS01's OS.
    assert_eq!(ws.run_id.as_deref(), Some("20260101000000-aaaa"));
    assert_eq!(ws.collected_at, None, "that run has no manifest");
    assert_eq!(ws.os.as_deref(), Some("Windows 11"));
    assert_eq!(
        ws.run_state,
        RunState::Partial {
            failed: vec!["PETriage".into()]
        }
    );
}

#[test]
fn a_cancelled_coverage_reads_nothing() {
    let (_d, case) = attention_case();
    let stop = AtomicBool::new(true);
    assert_eq!(
        coverage(&case, "UTC", &stop).unwrap_err().to_string(),
        "invalid: cancelled"
    );
}

/// A run loaded later whose dataset of a host is empty does not become the
/// host's run: the card describes the run that holds its rows. A host whose
/// only datasets are empty has that run, no rows, and says it is unchecked.
#[test]
fn a_later_empty_dataset_is_not_the_hosts_run() {
    let (d, mut case) = attention_case();
    load_run(
        &mut case,
        &oxl_fixtures::empty_dataset(d.path()),
        &analyst(),
    )
    .unwrap();
    let cards = cards_of(&case, "UTC");
    let ws = card(&cards, "WS01");
    assert_eq!(ws.run_id.as_deref(), Some("20260120000000-nnnn"));
    assert_eq!(
        ws.collected_at.as_deref(),
        Some("2026-01-20T00:00:00.000000Z")
    );
    assert_eq!((ws.datasets, ws.rows), (2, 52));

    let d = tempfile::tempdir().unwrap();
    let mut case = oxl_fixtures::new_case(d.path());
    load_run(
        &mut case,
        &oxl_fixtures::empty_dataset(d.path()),
        &analyst(),
    )
    .unwrap();
    let cards = cards_of(&case, "UTC");
    let ws = card(&cards, "WS01");
    assert_eq!(ws.run_id.as_deref(), Some("20260103000000-cccc"));
    assert_eq!((ws.datasets, ws.rows), (0, 0));
    assert_eq!(ws.collected_at, None);
    assert_eq!(ws.run_state, RunState::Unchecked);
}

/// Cancelling while a relation's statement runs stops it there, by
/// DuckDB's interrupt: each statement is made to run for minutes, the hook
/// says when the first has begun (the flag already read for the last time
/// before it), the flag is set a moment later, and the hook hears that the
/// statement itself ended interrupted, which no check of the flag before or
/// after it could cause. The call ends soon after the cancel.
#[test]
fn cancel_stops_a_running_scan() {
    let (_d, case) = attention_case();
    let cancel = go();
    let (heard, events) = mpsc::channel::<ScanEvent>();
    let heard = Mutex::new(heard);
    let hook = |event: ScanEvent| {
        // An event after the test stopped listening is not an error.
        let _ = heard.lock().unwrap().send(event);
    };
    let cancel_ref = &cancel;
    let (e, after_cancel, events) = std::thread::scope(|s| {
        let canceller = s.spawn(move || {
            // Generous: the scan only has to start, which takes a moment.
            let first = events.recv_timeout(Duration::from_secs(60)).unwrap();
            assert_eq!(first, ScanEvent::Began);
            // Well inside a statement that runs for minutes.
            std::thread::sleep(Duration::from_millis(200));
            cancel_ref.store(true, Ordering::SeqCst);
            (Instant::now(), events)
        });
        let e = coverage_tested(&case, "UTC", &cancel, 1000, Some(&hook)).unwrap_err();
        let ended = Instant::now();
        let (cancelled_at, events) = canceller.join().unwrap();
        (e, ended - cancelled_at, events)
    });
    assert_eq!(e.to_string(), "invalid: cancelled");
    assert!(
        after_cancel < Duration::from_secs(10),
        "stopped only {after_cancel:?} after the cancel"
    );
    let rest: Vec<ScanEvent> = events.try_iter().collect();
    assert!(
        rest.contains(&ScanEvent::Interrupted),
        "no statement ended interrupted: {rest:?}"
    );
}

/// A host name is matched as the engine matches one everywhere: ASCII case
/// ignored and nothing more (`record/hosts.rs`). `ÉWS01` and `éWS01` are two
/// hosts, each with its own rows, and a host record for one gives its role
/// to that one alone.
#[test]
fn hosts_differing_beyond_ascii_case_stay_two() {
    let d = tempfile::tempdir().unwrap();
    let mut case = oxl_fixtures::new_case(d.path());
    for (host, dir) in [("ÉWS01", "upper"), ("éWS01", "lower")] {
        let dir = d.path().join(dir);
        std::fs::create_dir_all(&dir).unwrap();
        load_file(
            &mut case,
            &oxl_fixtures::loose_fw_csv(&dir),
            FileOptions {
                host: Some(host.into()),
                ..Default::default()
            },
            &analyst(),
        )
        .unwrap();
    }
    upsert_host(
        &mut case,
        &HostSpec {
            name: "ÉWS01".into(),
            role: "jump host".into(),
            ..Default::default()
        },
        &analyst(),
    )
    .unwrap();
    let cards = cards_of(&case, "UTC");
    assert_eq!(
        cards.iter().map(|c| c.host.as_str()).collect::<Vec<_>>(),
        ["ÉWS01", "éWS01"]
    );
    assert_eq!(card(&cards, "ÉWS01").role.as_deref(), Some("jump host"));
    assert_eq!(card(&cards, "éWS01").role, None);
    for c in &cards {
        assert_eq!((c.datasets, c.rows), (1, 3), "{}", c.host);
    }
    let cov = coverage(&case, "UTC", &go()).unwrap();
    assert_eq!(cov.hosts, ["ÉWS01", "éWS01"]);
    for r in &cov.rows {
        assert_eq!(
            r.cells.iter().filter(|c| **c == rows(3)).count(),
            1,
            "{r:?}"
        );
    }
}

/// A tool name is matched by the same rule: with a relation of tool
/// `éTool`, a manifest's `ÉTool` is another tool, which has no relation and
/// is a row of its own; `éTool` reports in its relation's row.
#[test]
fn tools_differing_beyond_ascii_case_each_report() {
    let d = tempfile::tempdir().unwrap();
    let root = oxl_fixtures::two_hosts(d.path());
    // The prefetch dataset, as if a tool named éTool had written it.
    let inventory = root.join("duckdb").join("datasets.json");
    let text = std::fs::read_to_string(&inventory).unwrap();
    let renamed = text.replace("\"PETriage\"", "\"éTool\"");
    assert_ne!(renamed, text, "the inventory names PETriage");
    std::fs::write(&inventory, renamed).unwrap();
    oxl_fixtures::write_run_manifest(
        &root,
        "20260101000000-aaaa",
        &[
            oxl_fixtures::ManifestFile::tool(
                "WS01",
                "éTool",
                "Processed-WS01-20260101000000/Execution/pf.csv",
            ),
            oxl_fixtures::ManifestFile::tool(
                "WS01",
                "ÉTool",
                "Processed-WS01-20260101000000/Execution/pf.csv",
            ),
        ],
    );
    let mut case = oxl_fixtures::new_case(d.path());
    load_run(&mut case, &root, &analyst()).unwrap();
    let cov = coverage(&case, "UTC", &go()).unwrap();
    let pf = row(&cov, "petriage_timeline");
    assert_eq!(pf.tool.as_deref(), Some("éTool"));
    assert_eq!(cell(&cov, pf, "WS01"), rows(4));
    // The fixture's manifest says each tool wrote 8 records.
    assert_eq!(
        cov.tools
            .iter()
            .map(|t| (t.tool.as_str(), t.cells.clone()))
            .collect::<Vec<_>>(),
        [("ÉTool", vec![HostCell::NotRun, rows(8)])]
    );
    assert_eq!((cov.tools_total, cov.tools_truncated), (1, false));
}

/// Ruling R-7b: at most the limit of hosts, relations and tools, each cut
/// saying so with its total. A cut host list keeps the kept hosts' counts
/// exact and the relation's span whole.
#[test]
fn coverage_and_cards_are_bounded() {
    let (_d, case) = attention_case();
    let cov = coverage_tested(&case, "UTC", &go(), 1, None).unwrap();
    assert_eq!(cov.hosts, ["SRV01"]);
    assert_eq!((cov.hosts_total, cov.hosts_truncated), (2, true));
    assert_eq!(
        cov.rows
            .iter()
            .map(|r| r.relation.as_str())
            .collect::<Vec<_>>(),
        ["evtxtriage_events"]
    );
    assert_eq!((cov.relations_total, cov.relations_truncated), (2, true));
    assert_eq!(
        cov.tools
            .iter()
            .map(|t| t.tool.as_str())
            .collect::<Vec<_>>(),
        ["PETriage"]
    );
    assert_eq!((cov.tools_total, cov.tools_truncated), (2, true));
    let evtx = &cov.rows[0];
    assert_eq!(evtx.cells, [rows(10)]);
    assert_eq!(evtx.loose, HostCell::NotRun);
    // WS01, cut, still counts toward the span: its Application event of
    // 2025-10-01 is the earliest.
    assert_eq!(
        evtx.earliest.as_deref(),
        Some("2025-10-01T00:00:00.000000Z")
    );
    assert_eq!(cov.tools[0].cells, [HostCell::NotRun]);

    // At the limit, nothing is cut.
    let cov = coverage_tested(&case, "UTC", &go(), 2, None).unwrap();
    assert!(!cov.hosts_truncated && !cov.relations_truncated && !cov.tools_truncated);
    assert_eq!(cov.hosts.len(), 2);

    let cards = host_cards_within(&case, "UTC", 1).unwrap();
    assert_eq!((cards.total, cards.truncated), (2, true));
    assert_eq!(
        cards
            .cards
            .iter()
            .map(|c| c.host.as_str())
            .collect::<Vec<_>>(),
        ["SRV01"]
    );
    assert_eq!((cards.cards[0].datasets, cards.cards[0].rows), (1, 10));
}
