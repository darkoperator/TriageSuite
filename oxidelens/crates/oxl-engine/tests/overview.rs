//! The Overview's data (Q13): a card per host, and the coverage table of
//! every relation against every host. Every number here comes from the
//! fixtures' rows, as their doc comments list them.

mod common;

use common::{analyst, n};
use duckdb::types::Value;
use oxl_engine::Outcome;
use oxl_engine::{
    attention, count_view, coverage, coverage_tested, host_cards, host_cards_within,
    host_marks_relations_read, is_trace_relation, load_file, load_run, load_traces,
    mark_suspicious, relation, set_primary_time, upsert_host, Case, Coverage, CoverageRow,
    FileOptions, GridState, HostCard, HostCell, HostSpec, RelationKind, RunState, ScanEvent,
    TimeSemantics,
};
use oxl_fixtures::{trace_folder, IisHit, IisHost, IisRules, TraceSpec};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use triage_core::output::duckdb::sql::quote_ident;

fn go() -> AtomicBool {
    AtomicBool::new(false)
}

/// A new case with `attention_run` loaded (source 1).
fn attention_case() -> (oxl_fixtures::TempDir, Case) {
    let d = oxl_fixtures::tempdir().unwrap();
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
        None,
    )
    .and_then(Outcome::applied)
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
    let d = oxl_fixtures::tempdir().unwrap();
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

/// A trace is a reading of the logs and covers none of them: what the
/// Overview says of the evidence is the same before and after one is loaded.
/// Of the checks only `trace_gaps` is of the trace itself. The trace's times
/// lie past the end of `attention_run`'s.
#[test]
fn a_trace_changes_nothing_the_overview_says_of_the_evidence() {
    let (d, mut case) = attention_case();
    let checks = |case: &Case| {
        let mut runs = attention(case, "UTC", &go()).unwrap();
        runs.retain(|r| r.check != "trace_gaps");
        serde_json::to_value(runs).unwrap()
    };
    let axis = |c: &Coverage| {
        (
            [c.axis_from.clone(), c.axis_to.clone()],
            [c.axis_from_shown.clone(), c.axis_to_shown.clone()],
            [c.axis_from_us, c.axis_to_us],
        )
    };
    let cards_before = cards_of(&case, "UTC");
    let before = coverage(&case, "UTC", &go()).unwrap();
    let checks_before = checks(&case);
    let blackouts = checks_before
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["check"] == "blackout_gap")
        .unwrap();
    assert_ne!(blackouts["findings"], serde_json::json!([]));

    let spec = TraceSpec {
        name: "WS01-2026-03-14T101500Z",
        lead: "WS01",
        source_times: true,
    };
    load_traces(&mut case, &trace_folder(d.path(), spec), &analyst()).unwrap();

    assert_eq!(checks(&case), checks_before);
    let after = coverage(&case, "UTC", &go()).unwrap();
    assert_eq!(axis(&after), axis(&before));
    for old in &before.rows {
        let new = row(&after, &old.relation);
        for host in &before.hosts {
            assert_eq!(cell(&after, new, host), cell(&before, old, host));
        }
        let mut new = new.clone();
        new.cells.clone_from(&old.cells);
        assert_eq!(new, *old);
    }
    // The trace's relations are listed with their rows, and have no bar.
    let traced: Vec<&CoverageRow> = after
        .rows
        .iter()
        .filter(|r| is_trace_relation(&r.relation))
        .collect();
    assert_eq!(traced.len(), 5);
    assert!(traced
        .iter()
        .all(|r| (r.earliest_us, r.latest_us) == (None, None)));
    let actions = row(&after, "trace_actions");
    assert_eq!(cell(&after, actions, "WS01"), rows(1));
    assert_eq!(
        actions.earliest.as_deref(),
        Some("2026-01-05T02:15:44.380000Z")
    );
    // A host's card counts the trace's rows among its rows, and says the
    // same of its collection.
    let cards = cards_of(&case, "UTC");
    for old in &cards_before {
        let mut new = card(&cards, &old.host).clone();
        (new.datasets, new.rows) = (old.datasets, old.rows);
        assert_eq!(new, *old);
    }
}

/// A trace names hosts nobody collected. Such a host has a column and a card
/// of its own, and nothing the Overview says of the evidence changes.
#[test]
fn a_host_known_only_from_a_trace_is_not_called_collected() {
    let (d, mut case) = attention_case();
    let before = coverage(&case, "UTC", &go()).unwrap();
    assert!(!before.hosts.iter().any(|h| h == "FS02"));
    let spec = TraceSpec {
        name: "WS01-2026-03-14T101500Z",
        lead: "WS01",
        source_times: true,
    };
    load_traces(&mut case, &trace_folder(d.path(), spec), &analyst()).unwrap();

    let after = coverage(&case, "UTC", &go()).unwrap();
    assert!(after.hosts.iter().any(|h| h == "FS02"));
    assert_eq!(
        (after.axis_from_us, after.axis_to_us),
        (before.axis_from_us, before.axis_to_us)
    );
    for old in &before.rows {
        let new = row(&after, &old.relation);
        assert_eq!(cell(&after, new, "FS02"), HostCell::NotRun, "{new:?}");
        let mut new = new.clone();
        new.cells.clone_from(&old.cells);
        assert_eq!(new, *old);
    }

    let cards = cards_of(&case, "UTC");
    let fs = card(&cards, "FS02");
    assert_eq!(fs.run_state, RunState::Trace);
    assert_eq!((&fs.run_id, &fs.collected_at), (&None, &None));
    assert!(fs.rows > 0);
    // The run's host keeps what its run says.
    assert_ne!(card(&cards, "WS01").run_state, RunState::Trace);

    // With a loose file of its own, it is a host of loose files.
    let options = FileOptions {
        host: Some("FS02".to_string()),
        ..FileOptions::default()
    };
    let loose = oxl_fixtures::loose_fw_csv(d.path());
    load_file(&mut case, &loose, options, None, &analyst()).unwrap();
    let cards = cards_of(&case, "UTC");
    assert_eq!(card(&cards, "FS02").run_state, RunState::Loose);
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
    let d = oxl_fixtures::tempdir().unwrap();
    let mut case = oxl_fixtures::new_case(d.path());
    load_run(&mut case, &oxl_fixtures::two_hosts(d.path()), &analyst()).unwrap();
    load_file(
        &mut case,
        &oxl_fixtures::loose_fw_csv(d.path()),
        FileOptions::default(),
        None,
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
        None,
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
            highlight: Vec::new(),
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

/// Final review I7: a card's mark counts are read from the marked rows, not
/// from every relation: a cut card list counts only its own hosts' marks,
/// across every relation a marked row is in, and a marked row a later run
/// superseded is no longer counted. Turns red if a kept host's mark in a
/// second relation is missed, if another host's marks leak into a card, or
/// if a superseded row still counts.
#[test]
fn card_marks_count_the_kept_hosts_active_marked_rows() {
    let (d, mut case) = attention_case();
    let row_of = |case: &Case, relation: &str, host: &str| {
        n(
            case,
            &format!("SELECT min(_ox_row) FROM {relation} WHERE _triage_host = '{host}'"),
        )
    };
    let srv_event = row_of(&case, "evtxtriage_events", "SRV01");
    let ws_event = row_of(&case, "evtxtriage_events", "WS01");
    let ws_mft = row_of(&case, "mftriage_mft", "WS01");
    mark_suspicious(&mut case, &[srv_event, ws_event, ws_mft], &analyst()).unwrap();
    let marks = |cards: &[HostCard], host: &str| {
        let m = card(cards, host).marks;
        (m.suspicious, m.malicious, m.agent_malicious)
    };
    let cards = cards_of(&case, "UTC");
    assert_eq!(marks(&cards, "WS01"), (2, 0, 0));
    assert_eq!(marks(&cards, "SRV01"), (1, 0, 0));
    // Cut to SRV01: its own mark only.
    let cut = host_cards_within(&case, "UTC", 1).unwrap();
    assert_eq!(cut.cards.len(), 1);
    assert_eq!(marks(&cut.cards, "SRV01"), (1, 0, 0));
    // WS01's later run supersedes both its marked rows.
    load_run(
        &mut case,
        &oxl_fixtures::attention_rerun(d.path(), "WS01"),
        &analyst(),
    )
    .unwrap();
    let cards = cards_of(&case, "UTC");
    assert_eq!(marks(&cards, "WS01"), (0, 0, 0));
    assert_eq!(marks(&cards, "SRV01"), (1, 0, 0));
}

/// Final review I7, the part a count cannot show: the card marks read only
/// the relations holding a marked row (here `evtxtriage_events` and
/// `mftriage_mft`), never every relation with a host column (a second run
/// adds several), so the cost follows the marks and not the size of the
/// case.
#[test]
fn host_marks_reads_only_marked_relations() {
    let (d, mut case) = attention_case();
    // More relations with a host column, none of them marked.
    load_run(
        &mut case,
        &oxl_fixtures::candidate_sources_run(&d.path().join("more")),
        &analyst(),
    )
    .unwrap();
    let with_host = n(
        &case,
        "SELECT count(*) FROM ox.relation WHERE host_column IS NOT NULL",
    );
    assert!(with_host > 2, "the fixture has {with_host} relations");
    let first = |relation: &str| n(&case, &format!("SELECT min(_ox_row) FROM {relation}"));
    let marked = [
        first("evtxtriage_events"),
        first("evtxtriage_events") + 1,
        first("mftriage_mft"),
    ];
    mark_suspicious(&mut case, &marked, &analyst()).unwrap();
    cards_of(&case, "UTC");
    assert_eq!(host_marks_relations_read(), Some(2));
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
    // EventRecordId now, so it is not counted, and the catalog's advertised
    // columns agree with the view (final review I3: they listed it).
    assert_eq!(evtx.typed, 2);
    assert_eq!(view_typed(&case, "evtxtriage_events"), 2);
    let advertised = oxl_engine::columns(&case, "evtxtriage_events").unwrap();
    assert_eq!(
        advertised
            .iter()
            .filter(|c| c.typed_column.is_some())
            .count(),
        2
    );
    assert!(!advertised.iter().any(|c| c.name == "EventRecordId"));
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

    let d = oxl_fixtures::tempdir().unwrap();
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

/// Where `cancel_stops_a_running_scan`'s hook keeps a statement, inside
/// DuckDB, until the test lets it go on.
#[derive(Default)]
struct Hold {
    open: Mutex<bool>,
    opened: Condvar,
}

impl Hold {
    /// Wait until the test opens it. Given up after a minute, so a test
    /// that never opens it ends red instead of hanging.
    fn wait(&self) {
        let closed = self.open.lock().unwrap();
        let _open = self
            .opened
            .wait_timeout_while(closed, Duration::from_secs(60), |open| !*open)
            .unwrap();
    }

    fn open(&self) {
        *self.open.lock().unwrap() = true;
        self.opened.notify_all();
    }
}

/// What `cancel_stops_a_running_scan` hears from its hook, in this order.
#[derive(Debug, PartialEq, Eq)]
enum Heard {
    /// DuckDB is executing the statement, which now waits in the hook.
    Held,
    /// The hook let the statement go on; whether the cancel flag was set
    /// by then.
    Resumed { cancelled: bool },
    /// The statement ended with DuckDB's interrupt error.
    Interrupted,
}

/// Cancelling while a relation's statement runs stops it there, by
/// DuckDB's interrupt. The case has one relation, so the call runs one
/// statement. The hook is called from inside that statement as DuckDB
/// executes it and keeps it there; only then does the test set the flag,
/// and only after that does it let the statement go on. So the statement
/// was already running when the cancel landed, the flag was never read
/// before it, and nothing but an interrupt can end it: left alone it runs
/// until its own limit fails it. The hook hears that it ended interrupted,
/// and the call answers `cancelled` soon after the cancel.
///
/// Red without the watchdog on the worker's connection (`interruptible` in
/// `coverage_within`), however the flag is checked before or after the
/// statement, and red when the watchdog does not look at the flag.
#[test]
fn cancel_stops_a_running_scan() {
    let d = oxl_fixtures::tempdir().unwrap();
    let mut case = oxl_fixtures::new_case(d.path());
    load_file(
        &mut case,
        &oxl_fixtures::loose_fw_csv(d.path()),
        FileOptions::default(),
        None,
        &analyst(),
    )
    .unwrap();
    let relations: Vec<String> = coverage(&case, "UTC", &go())
        .unwrap()
        .rows
        .into_iter()
        .map(|r| r.relation)
        .collect();
    assert_eq!(relations, ["fw_csv"], "one relation, so one statement");

    let cancel = Arc::new(go());
    let hold = Arc::new(Hold::default());
    let (heard, events) = mpsc::channel::<Heard>();
    let hook: Arc<dyn Fn(ScanEvent) + Send + Sync> = {
        let (cancel, hold) = (Arc::clone(&cancel), Arc::clone(&hold));
        let (heard, held) = (Mutex::new(heard), AtomicBool::new(false));
        // An event after the test stopped listening is not an error.
        let say = move |event: Heard| drop(heard.lock().unwrap().send(event));
        Arc::new(move |event: ScanEvent| match event {
            // The statement's first batch of rows: it waits here.
            ScanEvent::Running if !held.swap(true, Ordering::SeqCst) => {
                say(Heard::Held);
                hold.wait();
                say(Heard::Resumed {
                    cancelled: cancel.load(Ordering::SeqCst),
                });
            }
            // Its later batches, which wait only while the first does.
            ScanEvent::Running => hold.wait(),
            ScanEvent::Interrupted => say(Heard::Interrupted),
        })
    };
    let (e, first, after_cancel, events) = std::thread::scope(|s| {
        let (cancel, hold) = (&cancel, &hold);
        let canceller = s.spawn(move || {
            // Generous: the statement only has to reach its first batch.
            let first = events.recv_timeout(Duration::from_secs(60));
            cancel.store(true, Ordering::SeqCst);
            let cancelled_at = Instant::now();
            hold.open();
            (first, cancelled_at, events)
        });
        let e = coverage_tested(&case, "UTC", cancel, 1000, Some(hook)).unwrap_err();
        let ended = Instant::now();
        let (first, cancelled_at, events) = canceller.join().unwrap();
        (e, first, ended - cancelled_at, events)
    });
    assert_eq!(first, Ok(Heard::Held), "the statement never ran");
    assert_eq!(e.to_string(), "invalid: cancelled");
    assert_eq!(
        events.try_iter().collect::<Vec<_>>(),
        [Heard::Resumed { cancelled: true }, Heard::Interrupted],
        "the one statement, held until the cancel, then interrupted"
    );
    assert!(
        after_cancel < Duration::from_secs(10),
        "stopped only {after_cancel:?} after the cancel"
    );
}

/// A host name is matched as the engine matches one everywhere: ASCII case
/// ignored and nothing more (`record/hosts.rs`). `ÉWS01` and `éWS01` are two
/// hosts, each with its own rows, and a host record for one gives its role
/// to that one alone.
#[test]
fn hosts_differing_beyond_ascii_case_stay_two() {
    let d = oxl_fixtures::tempdir().unwrap();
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
            None,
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
        None,
    )
    .and_then(Outcome::applied)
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
    let d = oxl_fixtures::tempdir().unwrap();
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

/// Ruling P17: a run the suite judged partial (`final_exit_status` 5) whose
/// failures are its external tools reads `Partial` with those tools, by the
/// key the suite's `--skip` takes (`hayabusa-csv` is `hayabusa`). External
/// tools do not change the suite's exit code, so the same failures in a run
/// that exited 0 leave the card as the in-process tools judge it. Turns red
/// if the external entries are not read, or are read whatever the status.
#[test]
fn final_status_5_with_failed_external_tool_reads_partial() {
    let d = oxl_fixtures::tempdir().unwrap();
    let mut case = oxl_fixtures::new_case(d.path());
    let run = oxl_fixtures::two_hosts_external_failed(&d.path().join("five"), 5);
    load_run(&mut case, &run, &analyst()).unwrap();
    let cards = cards_of(&case, "UTC");
    assert_eq!(
        card(&cards, "WS01").run_state,
        RunState::Partial {
            failed: vec!["hayabusa".into(), "takajo".into()]
        }
    );
    // SRV01 ran no external tool that failed.
    assert_eq!(card(&cards, "SRV01").run_state, RunState::Complete);

    let d0 = oxl_fixtures::tempdir().unwrap();
    let mut case = oxl_fixtures::new_case(d0.path());
    let run = oxl_fixtures::two_hosts_external_failed(&d0.path().join("zero"), 0);
    load_run(&mut case, &run, &analyst()).unwrap();
    let cards = cards_of(&case, "UTC");
    assert_eq!(card(&cards, "WS01").run_state, RunState::Complete);
}

const IIS_HIT: &[IisHit<'static>] = &[IisHit {
    rule_id: "r-high",
    title: "SQL injection",
    level: "high",
    hits: 2,
}];

fn iis_host(host: &str, access: Option<u32>) -> IisHost<'_> {
    IisHost {
        host,
        access,
        rules: IisRules::Hits(IIS_HIT),
    }
}

/// A `--detections-only` run read the requests and wrote none of them, so
/// a host with no other IIS run has no access rows because nobody asked for
/// them, not because it had none. Any full run of the host answers for its
/// requests, before or after the re-scan. Turns red if a detections-only
/// entry counts for the access relation, or hides the full run's.
#[test]
fn detections_only_run_leaves_access_not_run() {
    let d = oxl_fixtures::tempdir().unwrap();
    let mut case = oxl_fixtures::new_case(d.path());
    let load = |case: &mut Case, day: u32, hosts: &[IisHost<'_>], error: Option<&str>| {
        let run = oxl_fixtures::iis_run(d.path(), &format!("202602{day:02}000000-iiss"), hosts);
        if let Some(error) = error {
            let path = run.join("run_manifest.json");
            let mut manifest: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
            manifest["hosts"][0]["tools"][0]["error"] = error.into();
            std::fs::write(&path, manifest.to_string()).unwrap();
        }
        load_run(case, &run, &analyst()).unwrap();
    };
    // WEB01 has access rows, WEB02 ran in full and logged no request.
    load(
        &mut case,
        1,
        &[iis_host("WEB01", Some(3)), iis_host("WEB02", Some(0))],
        None,
    );
    // WEB04's full run failed.
    let failed = IisHost {
        rules: IisRules::Off,
        ..iis_host("WEB04", Some(0))
    };
    load(&mut case, 2, &[failed], Some("exit 5"));
    // Every host is re-scanned; WEB03 for the first time. WEB04 has no hit.
    let quiet = IisHost {
        rules: IisRules::NoHits,
        ..iis_host("WEB04", None)
    };
    load(
        &mut case,
        3,
        &[
            iis_host("WEB01", None),
            iis_host("WEB02", None),
            iis_host("WEB03", None),
            quiet,
        ],
        None,
    );
    let cov = coverage(&case, "UTC", &go()).unwrap();
    assert_eq!(cov.hosts, ["WEB01", "WEB02", "WEB03", "WEB04"]);
    assert_eq!(
        row(&cov, "iistriage_access").cells,
        [rows(3), HostCell::None, HostCell::NotRun, HostCell::Failed]
    );
    // The re-scan is what answers for the detections: WEB04's worked.
    assert_eq!(
        row(&cov, "iistriage_detections").cells,
        [rows(2), rows(2), rows(2), HostCell::None]
    );
    // The full run's failure still stands on the card: its requests are
    // still missing.
    assert_eq!(
        card(&cards_of(&case, "UTC"), "WEB04").run_state,
        RunState::Partial {
            failed: vec!["IISTriage".into()]
        }
    );

    // A later full run replaces both entries.
    load(&mut case, 4, &[iis_host("WEB04", Some(0))], None);
    let cov = coverage(&case, "UTC", &go()).unwrap();
    let access = row(&cov, "iistriage_access");
    assert_eq!(cell(&cov, access, "WEB04"), HostCell::None);
    assert_eq!(
        card(&cards_of(&case, "UTC"), "WEB04").run_state,
        RunState::Complete
    );
}

/// A cell of a detection relation says "none" only where the rules read a
/// log: a `--no-detect` host and one without IIS logs are not run, and
/// neither kind of run takes back an earlier one's result.
#[test]
fn detections_are_not_run_where_no_rule_read_a_log() {
    let d = oxl_fixtures::tempdir().unwrap();
    let mut case = oxl_fixtures::new_case(d.path());
    let host = |host, access, rules| IisHost {
        host,
        access: Some(access),
        rules,
    };
    for (day, hosts) in [
        (
            1,
            vec![
                iis_host("WEB01", Some(3)),
                host("WEB02", 2, IisRules::Off),
                host("WEB03", 2, IisRules::NoHits),
                host("WEB04", 2, IisRules::NoHits),
                host("WS01", 0, IisRules::NoLogs),
            ],
        ),
        (
            2,
            vec![
                host("WEB03", 2, IisRules::Off),
                host("WEB04", 0, IisRules::NoLogs),
            ],
        ),
    ] {
        let run = oxl_fixtures::iis_run(d.path(), &format!("202602{day:02}000000-iiss"), &hosts);
        load_run(&mut case, &run, &analyst()).unwrap();
    }
    let cov = coverage(&case, "UTC", &go()).unwrap();
    assert_eq!(cov.hosts, ["WEB01", "WEB02", "WEB03", "WEB04", "WS01"]);
    for (relation, found) in [
        ("iistriage_detections", 2),
        ("iistriage_detections_summary", 1),
    ] {
        assert_eq!(
            row(&cov, relation).cells,
            [
                rows(found),
                HostCell::NotRun,
                HostCell::None,
                HostCell::None,
                HostCell::NotRun
            ],
            "{relation}"
        );
    }
    // IISTriage itself ran on WS01, and found no request.
    let access = row(&cov, "iistriage_access");
    assert_eq!(cell(&cov, access, "WS01"), HostCell::None);
}
