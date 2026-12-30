//! Every command of the contract, called as the window calls it, over a
//! case with the two-host run and the host-zones run loaded. Each test
//! states the key fields of the answer with the engine tests' numbers; the
//! engine's own tests cover each rule in depth, these that the command
//! reaches it whole.

mod common;

use common::{grid, loaded, loaded_with_zones, state, Loaded};
use oxl_app::cmd::{self, case, grid as g, load, row, views, At};
use oxl_app::contract::COMMANDS;
use oxl_app::events::{CASE_CHANGED, JOB_FINISHED, JOB_STARTED};
use oxl_engine::{
    ChipOrigin, ColumnRole, FileOptions, FindRequest, GridState, MarkState, MergedSource,
    NotebookSet, PageOptions, RowStanding, SqlType, StackOrder, TimeSemantics, ValueOrder, ViewDoc,
    ViewKind,
};
use serde_json::json;
use std::collections::BTreeMap;

const EVENTS: &str = "evtxtriage_events";
const HAYABUSA: &str = "ext_hayabusa_csv_timeline";
const PREFETCH: &str = "petriage_timeline";
const NY: &str = "America/New_York";

/// Where a test's reads run.
fn at(slot: &str) -> At<'_> {
    At::new("q1", slot)
}

fn utc() -> PageOptions {
    serde_json::from_value(json!({})).unwrap()
}

fn in_zone(zone: &str) -> PageOptions {
    serde_json::from_value(json!({ "zone": zone })).unwrap()
}

fn state_json(value: serde_json::Value) -> GridState {
    serde_json::from_value(value).unwrap()
}

/// The first row of the events grid in its default order (the earliest
/// event, WS01's failed logon at 02:13:58.2040000Z).
fn first_event(l: &Loaded) -> i64 {
    let page = g::grid_page(&l.state, at("t1:page"), &grid(EVENTS), 1, 0, &utc()).unwrap();
    page.row_ids[0]
}

fn column(page: &oxl_engine::GridPage, name: &str) -> usize {
    page.columns.iter().position(|c| c.name == name).unwrap()
}

#[test]
fn commands_list_matches_the_handler() {
    assert_eq!(oxl_app::HANDLERS, COMMANDS);
    // The record commands among them, which the handler registers too.
    for name in [
        "mark_set",
        "rows_promote",
        "record_upsert",
        "ioc_sightings",
        "export_report",
    ] {
        assert!(oxl_app::HANDLERS.contains(&name), "{name}");
    }
}

#[test]
fn case_new_answers_the_summary() {
    let d = oxl_fixtures::tempdir().unwrap();
    let (events, state) = state();
    let summary = case::case_new(&state, &d.path().join("new.duckdb"), "WS01 triage").unwrap();
    assert_eq!(summary.name, "WS01 triage");
    assert_eq!(summary.format, 7);
    assert_eq!(summary.display_zone, "UTC");
    assert!(summary.relations.is_empty() && summary.sources.is_empty());
    assert_eq!(summary.case_id.len(), 32);
    assert!(events.names().is_empty(), "{:?}", events.names());
}

#[test]
fn case_open_reopens_a_closed_case() {
    let l = loaded_with_zones();
    case::case_close(&l.state).unwrap();
    let summary = case::case_open(&l.state, &l.case).unwrap();
    assert_eq!(summary.name, "WS01 triage");
    assert_eq!(summary.relations.len(), 4);
}

/// An older case opened in the window is upgraded under the app's analyst
/// (the one its settings name), and the upgrade's history says so.
#[test]
fn case_open_upgrades_under_the_apps_analyst() {
    let d = oxl_fixtures::tempdir().unwrap();
    let path = d.path().join("old.duckdb");
    let creator = oxl_engine::Actor::Analyst("creator".into());
    drop(oxl_engine::Case::create_at_format_4(&path, "WS01 triage", &creator).unwrap());
    let (_events, state) = state();
    state
        .settings
        .update(|s| s.analyst = Some("examiner".to_string()))
        .unwrap();
    case::case_open(&state, &path).unwrap();
    let by = state
        .read("q1", "history", |c| {
            c.scalar_text(
                "SELECT string_agg(DISTINCT \"by\") FROM ox.history WHERE action = 'case_upgrade'",
            )
        })
        .unwrap();
    assert_eq!(by.as_deref(), Some("analyst:examiner"));
}

#[test]
fn case_close_leaves_no_case() {
    let l = loaded();
    case::case_close(&l.state).unwrap();
    let err = case::case_summary(&l.state, at("summary")).unwrap_err();
    assert_eq!(err.code, "no_case");
    // Closing with nothing open is fine.
    case::case_close(&l.state).unwrap();
}

#[test]
fn case_summary_lists_relations_hosts_and_sources() {
    let l = loaded_with_zones();
    let s = case::case_summary(&l.state, at("summary")).unwrap();
    assert_eq!(s.hosts, ["SRV01", "WS01"]);
    let names: Vec<&str> = s.relations.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(
        names,
        [EVENTS, HAYABUSA, PREFETCH, "retriage_timezoneinfo_system"]
    );
    let events = &s.relations[0];
    assert_eq!(events.rows, 11);
    assert_eq!(events.hosts, ["SRV01", "WS01"]);
    assert_eq!(events.primary_time.as_deref(), Some("TimeCreated"));
    assert_eq!(s.sources.len(), 2);
    assert_eq!(s.sources[0].run_id.as_deref(), Some("20260101000000-aaaa"));
    assert_eq!(s.mark_counts.suspicious, 0);
    assert_eq!(s.display_zone, "UTC");
    assert_eq!(s.path, l.case.display().to_string());
}

#[test]
fn load_run_reports_what_it_loaded() {
    let d = oxl_fixtures::tempdir().unwrap();
    let (events, state) = state();
    case::case_new(&state, &d.path().join("case.duckdb"), "c").unwrap();
    let run = oxl_fixtures::two_hosts(d.path());
    let report = load::load_run(&state, &run).unwrap();
    let rows: Vec<(&str, u64)> = report
        .relations
        .iter()
        .map(|r| (r.name.as_str(), r.rows))
        .collect();
    assert_eq!(rows, [(EVENTS, 11), (PREFETCH, 5), (HAYABUSA, 5)]);
    assert_eq!(events.names(), [JOB_STARTED, JOB_FINISHED, CASE_CHANGED]);
}

/// A `--detections-only` re-scan that matched nothing writes no CSV, and the
/// window loads it all the same: it replaces the host's earlier detections.
#[test]
fn load_run_takes_a_rescan_that_matched_nothing() {
    use oxl_fixtures::{IisHit, IisHost, IisRules};
    let d = oxl_fixtures::tempdir().unwrap();
    let (events, state) = state();
    case::case_new(&state, &d.path().join("case.duckdb"), "c").unwrap();
    let hits = [IisHit {
        rule_id: "r-high",
        title: "SQL injection",
        level: "high",
        hits: 2,
    }];
    let load = |run_id: &str, access, rules| {
        let host = IisHost {
            host: "WS01",
            access,
            rules,
        };
        load::load_run(&state, &oxl_fixtures::iis_run(d.path(), run_id, &[host])).unwrap()
    };
    load("20260201000000-iiss", Some(3), IisRules::Hits(&hits));
    events.clear();
    let report = load("20260202000000-iiss", None, IisRules::NoHits);
    assert!(report.relations.is_empty());
    assert_eq!(report.superseded.len(), 2);
    assert_eq!(events.names(), [JOB_STARTED, JOB_FINISHED, CASE_CHANGED]);
    let s = case::case_summary(&state, at("summary")).unwrap();
    let rows: Vec<(&str, u64)> = s
        .relations
        .iter()
        .map(|r| (r.name.as_str(), r.rows))
        .collect();
    assert_eq!(
        rows,
        [
            ("iistriage_access", 3),
            ("iistriage_detections", 0),
            ("iistriage_detections_summary", 0)
        ]
    );
}

#[test]
fn load_file_takes_its_options() {
    let l = loaded();
    let file = oxl_fixtures::loose_fw_csv(l.dir.path());
    let options: FileOptions =
        serde_json::from_value(json!({ "name": "fw", "host": "WS01" })).unwrap();
    let report = load::load_file(&l.state, &file, options).unwrap();
    assert_eq!(report.relations.len(), 1);
    assert_eq!(report.relations[0].name, "fw");
    assert_eq!(report.relations[0].hosts, ["WS01"]);
    assert_eq!(report.relations[0].rows, 3);
}

/// A folder of traces is one job of kind `load_trace`. The window hears that
/// the sources changed when a trace loaded, also when another failed, and
/// hears nothing when none did.
#[test]
fn load_trace_reports_each_trace_and_tells_the_window() {
    let l = loaded();
    let good = oxl_fixtures::trace_without_findings(l.dir.path(), "WS01-1", "WS01");
    let bad = oxl_fixtures::trace_without_findings(l.dir.path(), "WS01-2", "WS01");
    std::fs::write(bad.join("trace.json"), "{").unwrap();
    let folder = good.parent().unwrap();
    l.events.clear();

    let report = load::load_trace(&l.state, folder).unwrap();
    assert_eq!(report.loaded.len(), 1);
    assert_eq!(report.loaded[0].trace, "WS01-1");
    assert_eq!(report.failed.len(), 1);
    assert_eq!(report.failed[0].trace, "WS01-2");
    assert_eq!(l.events.names(), [JOB_STARTED, JOB_FINISHED, CASE_CHANGED]);
    assert_eq!(
        l.events.named(JOB_STARTED)[0],
        json!({"kind": "load_trace", "label": "trace"})
    );
    let kinds = &l.events.named(CASE_CHANGED)[0]["kinds"];
    assert_eq!(kinds, &json!(load::KINDS));
    assert_eq!(oxl_cli::write_kinds("load trace"), Some(load::KINDS));
    let s = case::case_summary(&l.state, at("summary")).unwrap();
    assert!(s
        .sources
        .iter()
        .any(|x| x.kind == "trace" && x.run_id.as_deref() == Some("WS01-1")));

    l.events.clear();
    let report = load::load_trace(&l.state, folder).unwrap();
    assert_eq!((report.loaded.len(), report.already.len()), (0, 1));
    assert_eq!(report.failed.len(), 1);
    assert_eq!(l.events.names(), [JOB_STARTED, JOB_FINISHED]);
}

/// The window's removal: a job of kind `source_remove` that tells the
/// window `sources` changed, the kinds the CLI names for `source remove`.
/// The file loaded stays on disk.
#[test]
fn source_remove_removes_a_source_and_tells_the_window() {
    let l = loaded();
    let file = oxl_fixtures::loose_fw_csv(l.dir.path());
    let options: FileOptions = serde_json::from_value(json!({ "name": "fw" })).unwrap();
    let loose = load::load_file(&l.state, &file, options).unwrap();
    l.events.clear();

    let preview = load::source_removal_preview(&l.state, at("remove"), loose.source_id).unwrap();
    assert_eq!(preview.kind, "file");
    assert_eq!(preview.datasets, ["fw"]);
    assert_eq!(preview.annotations.total(), 0);
    assert!(l.events.events().is_empty(), "a preview changes nothing");

    let report = load::source_remove(&l.state, loose.source_id, false).unwrap();
    assert_eq!(report.total(), 0);
    assert_eq!(l.events.names(), [JOB_STARTED, JOB_FINISHED, CASE_CHANGED]);
    assert_eq!(l.events.named(JOB_STARTED)[0]["kind"], "source_remove");
    let kinds = &l.events.named(CASE_CHANGED)[0]["kinds"];
    assert_eq!(kinds, &json!(load::KINDS));
    assert_eq!(oxl_cli::write_kinds("source remove"), Some(load::KINDS));
    // The bridge still refuses it: an agent never removes a source.
    assert!(oxl_cli::BRIDGE_REFUSED.contains(&"source remove"));

    let s = case::case_summary(&l.state, at("summary")).unwrap();
    assert!(s.relations.iter().all(|r| r.name != "fw"));
    assert!(s
        .sources
        .iter()
        .any(|x| x.id == loose.source_id && x.removed));
    assert!(file.exists(), "the file on disk is not touched");

    // Removed already: refused, as is a preview of it; an unknown id is not found.
    let again = load::source_remove(&l.state, loose.source_id, true).unwrap_err();
    assert_eq!(again.code, "refused");
    let gone = load::source_removal_preview(&l.state, at("remove"), loose.source_id);
    assert_eq!(gone.unwrap_err().code, "refused");
    assert_eq!(
        load::source_remove(&l.state, 99, true).unwrap_err().code,
        "not_found"
    );
}

/// A source whose rows carry annotations is refused until the removal is
/// confirmed; the preview gives the window the count it asks about, and a
/// refusal changes nothing the window must re-read.
#[test]
fn source_remove_refuses_orphans_until_confirmed() {
    let l = loaded();
    cmd::record::mark_set(&l.state, &[first_event(&l)], None).unwrap();
    let source = case::case_summary(&l.state, at("summary")).unwrap().sources[0].id;
    let preview = load::source_removal_preview(&l.state, at("remove"), source).unwrap();
    assert_eq!(preview.annotations.orphaned_marks, 1);
    assert_eq!(preview.annotations.total(), 1);
    l.events.clear();

    let refused = load::source_remove(&l.state, source, false).unwrap_err();
    assert_eq!(refused.code, "refused");
    assert!(refused.message.contains("1 mark"), "{}", refused.message);
    assert!(l.events.named(CASE_CHANGED).is_empty());
    let s = case::case_summary(&l.state, at("summary")).unwrap();
    assert!(!s.sources[0].removed);
    assert!(s.relations.iter().any(|r| r.name == EVENTS));

    l.events.clear();
    let report = load::source_remove(&l.state, source, true).unwrap();
    assert_eq!(report.orphaned_marks, 1);
    assert_eq!(l.events.named(CASE_CHANGED).len(), 1);
    let s = case::case_summary(&l.state, at("summary")).unwrap();
    assert!(s.sources[0].removed);
    assert!(s.relations.is_empty());
}

#[test]
fn source_remove_with_no_case_answers_no_case() {
    let (events, state) = state();
    assert_eq!(
        load::source_remove(&state, 1, true).unwrap_err().code,
        "no_case"
    );
    let preview = load::source_removal_preview(&state, at("remove"), 1);
    assert_eq!(preview.unwrap_err().code, "no_case");
    assert!(events.events().is_empty());
}

/// Found loading an EDR's CSV export with a long file name: the dataset
/// opened with `invalid: a slot is 1 to 64 characters`, because the window
/// names a dataset tab's slots after its relation (`tab:dataset:<relation>
/// :page:<offset>`) and a loose file's relation is its whole file name.
#[test]
fn a_dataset_with_a_long_name_answers_its_tabs_reads() {
    let l = loaded();
    let stem = format!("edr_export_detections_{}", "x".repeat(170));
    let file = l.dir.path().join(format!("{stem}.csv"));
    std::fs::copy(oxl_fixtures::loose_fw_csv(l.dir.path()), &file).unwrap();
    let report = load::load_file(&l.state, &file, FileOptions::default()).unwrap();
    let relation = report.relations[0].name.clone();
    // The engine cuts a derived name to its cap; a case loaded before the
    // cap may hold longer ones, which the slot limit still takes.
    assert_eq!(relation.len(), oxl_engine::MAX_RELATION_NAME);

    // The slots the window builds for the tab (Grid.tsx, useGridData.ts).
    let tab = format!("tab:dataset:{relation}");
    let page = g::grid_page(
        &l.state,
        At::new("q-long-1", &format!("{tab}:page:0")),
        &grid(&relation),
        200,
        0,
        &utc(),
    )
    .unwrap();
    assert_eq!(page.row_ids.len(), 3);
    let histogram = g::grid_histogram(
        &l.state,
        At::new("q-long-2", &format!("{tab}:histogram")),
        &grid(&relation),
        None,
        50,
        "UTC",
    )
    .unwrap();
    assert_eq!(histogram.column, "time");
    assert_eq!(histogram.buckets.iter().map(|b| b.count).sum::<u64>(), 3);

    // Its layout and colour rules are kept in the settings under its name.
    let mut settings = cmd::settings::settings_get(&l.state).unwrap().settings;
    let layout: oxl_engine::ColumnLayout = serde_json::from_value(
        json!({ "order": [], "widths": { "time": 180 }, "hidden": [], "pinned": [] }),
    )
    .unwrap();
    settings.layouts.insert(relation.clone(), layout);
    let saved = cmd::settings::settings_update(&l.state, settings).unwrap();
    assert!(saved.settings.layouts.contains_key(&relation));
}

#[test]
fn columns_describe_the_relation() {
    let l = loaded();
    let cols = case::columns(&l.state, at("cols"), EVENTS).unwrap();
    let time = cols.iter().find(|c| c.name == "TimeCreated").unwrap();
    assert_eq!(time.role, ColumnRole::Data);
    assert_eq!(time.sql_type, Some(SqlType::Timestamp));
    assert_eq!(time.time_semantics, Some(TimeSemantics::Utc));
    assert!(cols.iter().any(|c| c.role == ColumnRole::Host));
    let err = case::columns(&l.state, at("cols"), "nowhere").unwrap_err();
    assert_eq!(err.code, "not_found");
}

#[test]
fn sessions_are_the_runs_session_files() {
    let l = loaded_with_zones();
    let sessions = case::sessions(&l.state, at("sessions")).unwrap();
    assert_eq!(sessions.len(), 1);
    let s = &sessions[0];
    assert_eq!(s.name, "Execution_Analysis");
    let fed: Vec<(&str, &str)> = s
        .relations
        .iter()
        .map(|r| (r.relation.as_str(), r.host.as_str()))
        .collect();
    // Each host's own Execution_Analysis, merged into one session.
    assert_eq!(
        fed,
        [
            (EVENTS, "SRV01"),
            (EVENTS, "WS01"),
            (PREFETCH, "SRV01"),
            (PREFETCH, "WS01")
        ]
    );
    assert_eq!(s.unmatched, 1);
}

#[test]
fn host_zones_name_each_hosts_zone() {
    let l = loaded_with_zones();
    let zones = case::host_zones(&l.state, at("zones")).unwrap();
    let got: Vec<(&str, &str, Option<&str>)> = zones
        .iter()
        .map(|z| (z.host.as_str(), z.windows_name.as_str(), z.iana.as_deref()))
        .collect();
    assert_eq!(
        got,
        [
            ("SRV01", "UTC", Some("Etc/UTC")),
            ("WS01", "Eastern Standard Time", Some(NY)),
        ]
    );
}

#[test]
fn zone_names_start_with_utc() {
    let names = case::zone_names();
    assert_eq!(names[0], "UTC");
    assert!(names.iter().any(|n| n == NY));
}

/// The I key's preselected type is the engine's `guess_ioc_type`, asked
/// with no case open: a hash, an address and an email each come back as
/// their type, and text that validates as none of them as no guess.
#[test]
fn ioc_guess_answers_the_engines_guess() {
    use oxl_engine::IocType;
    let sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    assert_eq!(case::ioc_guess(sha256), Some(IocType::Sha256));
    assert_eq!(case::ioc_guess("203.0.113.7"), Some(IocType::Ip));
    assert_eq!(case::ioc_guess("jdoe@acme.local"), Some(IocType::Email));
    assert_eq!(case::ioc_guess("not an indicator at all"), None);
}

/// The Timeline's tactic filter and the entry editor offer the engine's
/// fourteen tactics, in its order, asked with no case open.
#[test]
fn tactics_answers_the_engines_list() {
    let tactics = case::tactics();
    assert_eq!(tactics, oxl_engine::TACTICS.map(String::from).to_vec());
    assert_eq!(tactics.len(), 14);
}

#[test]
fn display_zone_set_is_a_write() {
    let l = loaded();
    case::display_zone_set(&l.state, NY).unwrap();
    let s = case::case_summary(&l.state, at("summary")).unwrap();
    assert_eq!(s.display_zone, NY);
    let changed = l.events.named(CASE_CHANGED);
    assert_eq!(changed.len(), 1);
    assert_eq!(changed[0]["kinds"], json!(["display_zone"]));
    let err = case::display_zone_set(&l.state, "Mars/Olympus").unwrap_err();
    assert_eq!(err.code, "invalid");
}

/// A loose file `fw` with its `time` column catalogued and no zone known,
/// and the events seen so far forgotten.
fn loaded_with_fw() -> Loaded {
    let l = loaded();
    let file = oxl_fixtures::loose_fw_csv(l.dir.path());
    let options: FileOptions = serde_json::from_value(json!({ "name": "fw" })).unwrap();
    load::load_file(&l.state, &file, options).unwrap();
    l.events.clear();
    l
}

/// The newest history row of relation `relation`.
fn last_history(l: &Loaded, relation: &str) -> oxl_engine::HistoryRow {
    cmd::record::history_list(
        &l.state,
        at("history"),
        Some("relation"),
        Some(relation),
        1,
        0,
    )
    .unwrap()
    .items
    .remove(0)
}

#[test]
fn column_declare_writes_the_catalog_and_says_so() {
    let l = loaded_with_fw();
    case::column_declare(
        &l.state,
        "fw",
        "time",
        SqlType::Timestamp,
        Some(TimeSemantics::Utc),
    )
    .unwrap();
    let cols = case::columns(&l.state, at("cols"), "fw").unwrap();
    let time = cols.iter().find(|c| c.name == "time").unwrap();
    assert_eq!(time.sql_type, Some(SqlType::Timestamp));
    assert_eq!(time.time_semantics, Some(TimeSemantics::Utc));
    let changed = l.events.named(CASE_CHANGED);
    assert_eq!(changed.len(), 1);
    assert_eq!(changed[0]["kinds"], json!(["catalog"]));
    let h = last_history(&l, "fw");
    assert_eq!(h.action, "declare_type");
    assert!(h.by.starts_with("analyst:"), "{}", h.by);

    // A refusal is the engine's, with nothing written and nothing announced.
    let err = case::column_declare(&l.state, "fw", "time", SqlType::Timestamp, None).unwrap_err();
    assert_eq!(err.code, "invalid");
    let err = case::column_declare(&l.state, "fw", "nowhere", SqlType::BigInt, None).unwrap_err();
    assert_eq!(err.code, "not_found");
    assert_eq!(l.events.named(CASE_CHANGED).len(), 1);
}

#[test]
fn primary_time_set_writes_the_catalog_and_says_so() {
    let l = loaded_with_fw();
    case::primary_time_set(&l.state, PREFETCH, None, None, None).unwrap();
    let summary = case::case_summary(&l.state, at("summary")).unwrap();
    let pf = summary
        .relations
        .iter()
        .find(|r| r.name == PREFETCH)
        .unwrap();
    assert_eq!(pf.primary_time, None);
    let changed = l.events.named(CASE_CHANGED);
    assert_eq!(changed.len(), 1);
    assert_eq!(changed[0]["kinds"], json!(["catalog"]));
    assert_eq!(last_history(&l, PREFETCH).action, "set_primary_time");

    case::primary_time_set(&l.state, PREFETCH, Some("RunTime"), None, None).unwrap();
    let summary = case::case_summary(&l.state, at("summary")).unwrap();
    let pf = summary
        .relations
        .iter()
        .find(|r| r.name == PREFETCH)
        .unwrap();
    assert_eq!(pf.primary_time.as_deref(), Some("RunTime"));
    assert_eq!(l.events.named(CASE_CHANGED).len(), 2);

    let err =
        case::primary_time_set(&l.state, PREFETCH, Some("ExecutableName"), None, None).unwrap_err();
    assert_eq!(err.code, "invalid");
    assert_eq!(l.events.named(CASE_CHANGED).len(), 2);
}

/// Ruling R-12c: typing a column as a time and making it the primary time
/// is one write, one `case-changed`, and nothing when a part is refused.
#[test]
fn primary_time_set_with_a_type_is_one_write() {
    let l = loaded_with_fw();
    let typing = |l: &Loaded| {
        let cols = case::columns(&l.state, at("cols"), "fw").unwrap();
        let c = cols.into_iter().find(|c| c.name == "action").unwrap();
        (c.sql_type, c.time_semantics)
    };
    let untyped = typing(&l);
    let history = |l: &Loaded| {
        cmd::record::history_list(
            &l.state,
            at("history"),
            Some("relation"),
            Some("fw"),
            100,
            0,
        )
        .unwrap()
        .items
        .len()
    };
    let before = history(&l);

    // The declaration is accepted, the primary time refused: nothing is written.
    let err = case::primary_time_set(&l.state, "fw", Some("action"), Some(SqlType::BigInt), None)
        .unwrap_err();
    assert_eq!(err.code, "invalid");
    assert_eq!(typing(&l), untyped);
    assert_eq!(history(&l), before);
    assert!(l.events.named(CASE_CHANGED).is_empty());
    // What cannot be one write is refused before anything runs.
    for err in [
        case::primary_time_set(&l.state, "fw", None, Some(SqlType::Timestamp), None),
        case::primary_time_set(
            &l.state,
            "fw",
            Some("action"),
            None,
            Some(TimeSemantics::Utc),
        ),
    ] {
        assert_eq!(err.unwrap_err().code, "invalid");
    }

    case::primary_time_set(
        &l.state,
        "fw",
        Some("time"),
        Some(SqlType::Timestamp),
        Some(TimeSemantics::Utc),
    )
    .unwrap();
    let summary = case::case_summary(&l.state, at("summary")).unwrap();
    let fw = summary.relations.iter().find(|r| r.name == "fw").unwrap();
    assert_eq!(fw.primary_time.as_deref(), Some("time"));
    let changed = l.events.named(CASE_CHANGED);
    assert_eq!(changed.len(), 1);
    assert_eq!(changed[0]["kinds"], json!(["catalog"]));
    assert_eq!(history(&l), before + 2);
}

#[test]
fn grid_page_shows_display_times_without_a_suffix() {
    let l = loaded();
    let page = g::grid_page(&l.state, at("t1:page"), &grid(EVENTS), 5, 0, &utc()).unwrap();
    assert_eq!(page.row_ids.len(), 5);
    assert!(page.truncated);
    assert_eq!(page.zone, "UTC");
    let t = column(&page, "TimeCreated");
    assert_eq!(
        page.cells[0][t].text.as_deref(),
        Some("2026-01-05T02:13:58.2040000Z")
    );
    assert_eq!(
        page.cells[0][t].display.as_deref(),
        Some("2026-01-05 02:13:58.2040000")
    );
    let ny = g::grid_page(&l.state, at("t1:page"), &grid(EVENTS), 5, 0, &in_zone(NY)).unwrap();
    assert_eq!(ny.row_ids, page.row_ids);
    assert_eq!(
        ny.cells[0][t].display.as_deref(),
        Some("2026-01-04 21:13:58.2040000")
    );
    let err = g::grid_page(&l.state, at("t1:page"), &grid(EVENTS), 0, 0, &utc()).unwrap_err();
    assert_eq!(err.code, "invalid");
}

#[test]
fn grid_counts_count_rows_and_failed_values() {
    let l = loaded();
    let c = g::grid_counts(&l.state, at("t1:count"), &grid(EVENTS)).unwrap();
    assert_eq!((c.rows, c.total, c.failed_values), (11, 11, 1));
    let ws01 = state_json(json!({ "relation": EVENTS, "hosts": ["WS01"] }));
    let c = g::grid_counts(&l.state, at("t1:count"), &ws01).unwrap();
    assert_eq!((c.rows, c.total), (8, 11));
}

#[test]
fn grid_groups_group_by_channel() {
    let l = loaded();
    let groups = g::grid_groups(
        &l.state,
        at("t1:groups"),
        &grid(EVENTS),
        &["Channel".to_string()],
        &[],
        10,
        0,
        "UTC",
    )
    .unwrap();
    let got: Vec<(Option<&str>, u64)> = groups
        .items
        .iter()
        .map(|g| (g.key.as_deref(), g.count))
        .collect();
    assert_eq!(got, [(Some("Security"), 8), (Some("Sysmon"), 3)]);
    assert!(!groups.truncated);
    let sysmon = &groups.items[1];
    assert_eq!(sysmon.first.as_deref(), Some("2026-01-05 02:15:44.3800000"));
    assert_eq!(sysmon.last.as_deref(), Some("2026-01-05 02:17:02.6450000"));
}

#[test]
fn grid_histogram_buckets_in_the_zone() {
    let l = loaded();
    let h = g::grid_histogram(&l.state, at("t1:hist"), &grid(EVENTS), None, 60, "UTC").unwrap();
    assert_eq!(h.column, "TimeCreated");
    assert_eq!(h.time_semantics, Some(TimeSemantics::Utc));
    assert_eq!(h.buckets.iter().map(|b| b.count).sum::<u64>(), 9);
    assert_eq!(h.untimed, 2);
    let ny = g::grid_histogram(&l.state, at("t1:hist"), &grid(EVENTS), None, 60, NY).unwrap();
    assert_eq!(ny.zone, NY);
    assert_eq!(ny.bucket_seconds, h.bucket_seconds);
    assert_eq!(ny.buckets[0].start, h.buckets[0].start);
    assert!(
        ny.buckets[0].label.starts_with("2026-01-04 21:"),
        "{}",
        ny.buckets[0].label
    );
}

#[test]
fn grid_values_count_a_columns_values() {
    let l = loaded();
    let values = g::grid_values(
        &l.state,
        at("t1:values"),
        &grid(EVENTS),
        "Channel",
        &[],
        None,
        ValueOrder::Commonest,
        10,
        0,
    )
    .unwrap();
    let got: Vec<(Option<&str>, u64)> = values
        .items
        .iter()
        .map(|v| (v.value.as_deref(), v.count))
        .collect();
    assert_eq!(got, [(Some("Security"), 8), (Some("Sysmon"), 3)]);
    // The chip on Channel is set aside, so its own values still count.
    let filtered = state_json(json!({
        "relation": EVENTS,
        "chips": [{ "id": "c1", "label": "Sysmon", "enabled": true, "origin": "values",
                    "filter": { "column": "Channel", "op": "eq", "value": "Sysmon" } }],
    }));
    let values = g::grid_values(
        &l.state,
        at("t1:values"),
        &filtered,
        "Channel",
        &["c1".to_string()],
        Some("sys"),
        ValueOrder::Value,
        10,
        0,
    )
    .unwrap();
    assert_eq!(values.items.len(), 1);
    assert_eq!(values.items[0].count, 3);
}

#[test]
fn grid_empty_columns_lists_columns_with_no_text() {
    let l = loaded();
    let sysmon = state_json(json!({
        "relation": EVENTS,
        "chips": [{ "id": "c1", "label": "no host", "enabled": true, "origin": "advanced",
                    "filter": { "column": "RemoteHost", "op": "is_empty" } }],
    }));
    // The fixture's events carry no identity metadata, so that column is
    // empty everywhere; RemoteHost only under the chip.
    let empty = g::grid_empty_columns(&l.state, at("t1:empty"), &sysmon).unwrap();
    assert_eq!(empty, ["_triage_identity", "RemoteHost"]);
    let all = g::grid_empty_columns(&l.state, at("t1:empty"), &grid(EVENTS)).unwrap();
    assert_eq!(all, ["_triage_identity"]);
}

#[test]
fn grid_matches_and_count_find_in_the_grids_order() {
    let l = loaded();
    let find = state_json(json!({
        "relation": EVENTS,
        "search": { "text": "rclone", "mode": "find" },
    }));
    let found = g::grid_matches(&l.state, at("t1:find"), &find, None, false, 10).unwrap();
    assert_eq!(found.items.len(), 1);
    assert_eq!(found.items[0].offset, 4);
    assert_eq!(found.items[0].ordinal, 1); // offset 4, but the first match
    assert!(!found.truncated);
    // Backward from nothing starts at the last match; from the only match there is nothing before it.
    let back = g::grid_matches(&l.state, at("t1:findb"), &find, None, true, 1).unwrap();
    assert_eq!(back.items[0].offset, 4);
    let before = g::grid_matches(&l.state, at("t1:findb"), &find, Some(4), true, 1).unwrap();
    assert!(before.items.is_empty());
    let n = g::grid_match_count(&l.state, at("t1:findn"), &find).unwrap();
    assert_eq!(n, 1);
    let err = g::grid_match_count(&l.state, at("t1:findn"), &grid(EVENTS)).unwrap_err();
    assert_eq!(err.code, "invalid");
}

#[test]
fn grid_row_offset_answers_the_rows_place_or_none() {
    let l = loaded();
    let state = grid(EVENTS);
    let page = g::grid_page(&l.state, at("t1:off"), &state, 20, 0, &utc()).unwrap();
    let id = page.row_ids[3];
    assert_eq!(
        g::grid_row_offset(&l.state, at("t1:offr"), &state, id).unwrap(),
        Some(3)
    );
    // A row id no source holds is not in the grid.
    assert_eq!(
        g::grid_row_offset(&l.state, at("t1:offr"), &state, -1).unwrap(),
        None
    );
}

#[test]
fn grid_row_ids_and_positions_turn_a_selection_into_ids_and_back() {
    let l = loaded();
    let state = grid(EVENTS);
    let page = g::grid_page(&l.state, at("t1:sel"), &state, 20, 0, &utc()).unwrap();
    let ids = g::grid_row_ids(&l.state, at("t1:selection"), &state, &[(3, 5)]).unwrap();
    assert_eq!(ids, page.row_ids[3..=5].to_vec());
    let back = g::grid_row_positions(&l.state, at("t1:selection"), &state, &[ids[1], -1]).unwrap();
    assert_eq!(back, vec![(ids[1], Some(4)), (-1, None)]);
    // More than 10,000 rows is refused with the count.
    let err = g::grid_row_ids(&l.state, at("t1:selection"), &state, &[(0, 10_000)]).unwrap_err();
    assert_eq!(err.code, "invalid");
    assert_eq!(
        err.message,
        "invalid: select at most 10,000 rows (you have 10,001)"
    );
}

#[test]
fn grid_export_is_a_job_that_writes_the_file() {
    let l = loaded();
    let out = l.dir.path().join("events.csv");
    let report = g::grid_export(&l.state, at("export"), &grid(EVENTS), &out, None).unwrap();
    assert_eq!(report.rows, 11);
    assert_eq!(report.path, out);
    let text = std::fs::read_to_string(&out).unwrap();
    assert_eq!(text.lines().count(), 12);
    assert_eq!(l.events.names(), [JOB_STARTED, JOB_FINISHED]);
    let started = &l.events.named(JOB_STARTED)[0];
    assert_eq!(started, &json!({ "kind": "export", "label": "events.csv" }));
    let finished = &l.events.named(JOB_FINISHED)[0];
    assert_eq!(finished["ok"], json!(true));
}

#[test]
fn grid_export_refuses_a_path_inside_the_run() {
    let l = loaded();
    let inside = l.run.join("events.csv");
    let err = g::grid_export(&l.state, at("export"), &grid(EVENTS), &inside, None).unwrap_err();
    assert_eq!(err.code, "refused");
    assert!(!inside.exists());
}

#[test]
fn grid_export_cancelled_before_it_starts_writes_nothing() {
    let l = loaded();
    let out = l.dir.path().join("events.csv");
    cmd::query_cancel(&l.state, &["export-1".to_string()]).unwrap();
    let err = g::grid_export(
        &l.state,
        At::new("export-1", "export"),
        &grid(EVENTS),
        &out,
        None,
    )
    .unwrap_err();
    assert_eq!(err.code, "interrupted");
    assert!(!out.exists());
    let mut partial = out.as_os_str().to_os_string();
    partial.push(".partial");
    assert!(!std::path::Path::new(&partial).exists());
    let finished = &l.events.named(JOB_FINISHED)[0];
    assert_eq!(finished["ok"], json!(false));
}

#[test]
fn date_range_chip_converts_from_the_zone() {
    let l = loaded();
    let chip = g::date_range_chip(
        &l.state,
        at("chip"),
        EVENTS,
        "TimeCreated",
        Some("2026-01-04 21:14:00"),
        Some("2026-01-04 21:20:00"),
        NY,
    )
    .unwrap();
    assert_eq!(chip.origin, ChipOrigin::DateRange);
    let mut st = grid(EVENTS);
    st.chips.push(chip);
    // 02:14:00Z to 02:20:59Z: 02:14:07, 02:15:44, 02:15:46 and 02:17:02.
    let c = g::grid_counts(&l.state, at("t1:count"), &st).unwrap();
    assert_eq!(c.rows, 4);
    let err = g::date_range_chip(
        &l.state,
        at("chip"),
        EVENTS,
        "TimeCreated",
        Some("2026-03-08 02:30:00"),
        None,
        NY,
    )
    .unwrap_err();
    assert_eq!(err.code, "invalid");
}

/// Ruling R-13a: a Find's typed bounds go through the date-range chip's own
/// conversion. Madrid is UTC+1 in January; a start is the instant itself,
/// an end the last instant of its second, as the chip's `lt to + 1 s`; the
/// hour the clocks went back (2025-10-26 02:00-03:00 in Madrid) is refused
/// with the engine's words.
#[test]
fn zone_to_utc_converts_as_the_date_range_chip_does() {
    let l = loaded();
    let madrid = "Europe/Madrid";
    let start = g::zone_to_utc(&l.state, at("utc"), "2026-01-05 03:14:00", madrid, false).unwrap();
    assert_eq!(start, "2026-01-05T02:14:00.000000Z");
    let end = g::zone_to_utc(&l.state, at("utc"), "2026-01-05 03:14:00", madrid, true).unwrap();
    assert_eq!(end, "2026-01-05T02:14:00.999999Z");
    let err =
        g::zone_to_utc(&l.state, at("utc"), "2025-10-26 02:30:00", madrid, false).unwrap_err();
    assert_eq!(err.code, "invalid");
    assert!(
        err.message.contains(
            "2025-10-26 02:30:00 happened twice in Europe/Madrid, at 2025-10-26T00:30:00.000000Z and at 2025-10-26T01:30:00.000000Z UTC"
        ),
        "{}",
        err.message
    );
    assert!(
        err.message
            .contains("choose a time outside the repeated hour"),
        "{}",
        err.message
    );
    let err = g::zone_to_utc(&l.state, at("utc"), "not a time", madrid, false).unwrap_err();
    assert_eq!(err.code, "invalid");
}

#[test]
fn default_colour_rules_for_hayabusa_only() {
    let l = loaded();
    let rules = g::default_colour_rules(&l.state, at("rules"), HAYABUSA).unwrap();
    let ids: Vec<&str> = rules.iter().map(|r| r.id.as_str()).collect();
    assert_eq!(
        ids,
        [
            "hayabusa-crit",
            "hayabusa-high",
            "hayabusa-med",
            "hayabusa-low"
        ]
    );
    assert!(g::default_colour_rules(&l.state, at("rules"), EVENTS)
        .unwrap()
        .is_empty());
}

#[test]
fn row_view_shows_the_row_in_the_zone() {
    let l = loaded();
    let id = first_event(&l);
    let view = row::row_view(&l.state, at("detail"), id, NY).unwrap();
    assert_eq!(view.zone, NY);
    assert_eq!(view.detail.row_id, id);
    assert_eq!(view.detail.relation, EVENTS);
    assert_eq!(view.detail.standing, Some(RowStanding::Active));
    let time = view
        .fields
        .iter()
        .find(|f| f.meta.name == "TimeCreated")
        .unwrap();
    assert_eq!(
        time.display.as_deref(),
        Some("2026-01-04 21:13:58.2040000 -05:00")
    );
    assert_eq!(view.provenance.host.as_deref(), Some("WS01"));
    assert_eq!(
        view.provenance.run_id.as_deref(),
        Some("20260101000000-aaaa")
    );
}

#[test]
fn cell_value_splits_a_packed_value() {
    let l = loaded();
    let page = g::grid_page(&l.state, at("t2:page"), &grid(HAYABUSA), 1, 0, &utc()).unwrap();
    let id = page.row_ids[0];
    let value = row::cell_value(&l.state, at("value"), id, "Details").unwrap();
    assert_eq!(
        value.text.as_deref(),
        Some("User: Administrator ¦ SrcIP: 203.0.113.7")
    );
    let keys: Vec<Option<&str>> = value.parts.iter().map(|p| p.key.as_deref()).collect();
    assert_eq!(keys, [Some("User"), Some("SrcIP")]);
}

#[test]
fn around_totals_count_the_hosts_rows_near_the_row() {
    let l = loaded();
    let id = first_event(&l);
    let totals = row::around_totals(&l.state, at("pivot"), id, &[60, 3600]).unwrap();
    let got: Vec<(u64, u64)> = totals.iter().map(|t| (t.seconds, t.rows)).collect();
    // ±60 s: two events and Hayabusa's alert at the same instant. ±1 h:
    // WS01's 7 timed events, 3 prefetch runs and 4 timed Hayabusa alerts
    // (its fifth time is not in the form the app map types).
    assert_eq!(got, [(60, 3), (3600, 14)]);
}

#[test]
fn merged_page_lists_rows_around_a_time() {
    let l = loaded();
    let source: MergedSource = serde_json::from_value(json!({
        "around": { "host": "WS01", "at": "2026-01-05T02:14:00Z", "window_seconds": 60 }
    }))
    .unwrap();
    let merged = row::merged_page(&l.state, at("merged"), &source, 50, 0, NY).unwrap();
    let got: Vec<(&str, Option<&str>)> = merged
        .items
        .iter()
        .map(|m| (m.row.relation.as_str(), m.display_time.as_deref()))
        .collect();
    // Hayabusa's timeline is timed through the app map, so its alert at the
    // same instant is among them; ties go by relation name.
    assert_eq!(
        got,
        [
            (EVENTS, Some("2026-01-04 21:13:58.204000")),
            (HAYABUSA, Some("2026-01-04 21:13:58.204000")),
            (EVENTS, Some("2026-01-04 21:14:07.911000")),
        ]
    );
    assert!(merged.items.iter().all(|m| m.row.mark.is_none()));
    let bad = serde_json::from_value::<MergedSource>(json!({
        "around": { "host": "WS01", "at": "2026-01-05T02:14:00Z", "window_seconds": 60, "x": 1 }
    }));
    assert!(bad.is_err(), "an unknown field is refused");
}

fn logons() -> ViewDoc {
    serde_json::from_value(json!({
        "chips": [{ "id": "c1", "label": "4624", "enabled": true, "origin": "cell",
                    "filter": { "column": "EventId", "op": "eq", "value": "4624" } }],
        "group_by": ["Channel"],
    }))
    .unwrap()
}

#[test]
fn view_save_and_views_list() {
    let l = loaded();
    let saved = views::view_save(
        &l.state,
        "Logons",
        ViewKind::View,
        "evtxtriage_*",
        &logons(),
    )
    .unwrap();
    assert_eq!(saved.name, "Logons");
    assert_eq!(saved.kind, ViewKind::View);
    assert_eq!(l.events.named(CASE_CHANGED)[0]["kinds"], json!(["views"]));
    let listed = views::views_list(&l.state, at("views"), Some(EVENTS), 10, 0).unwrap();
    assert_eq!(listed.items.len(), 1);
    assert_eq!(listed.items[0].id, saved.id);
    let none = views::views_list(&l.state, at("views"), Some(PREFETCH), 10, 0).unwrap();
    assert!(none.items.is_empty());
    let all = views::views_list(&l.state, at("views"), None, 10, 0).unwrap();
    assert_eq!(all.items.len(), 1);
}

#[test]
fn views_matching_lists_views_with_their_relations() {
    let l = loaded();
    views::view_save(
        &l.state,
        "Logons",
        ViewKind::View,
        "evtxtriage_*",
        &logons(),
    )
    .unwrap();
    views::view_save(&l.state, "Nowhere", ViewKind::View, "nomatch_*", &logons()).unwrap();
    let got = views::views_matching(&l.state, at("views"), 10, 0).unwrap();
    assert_eq!(got.items.len(), 1);
    assert_eq!(got.items[0].view.name, "Logons");
    assert_eq!(got.items[0].relations, [EVENTS]);
    assert!(!got.truncated);
}

#[test]
fn view_delete_removes_it() {
    let l = loaded();
    let saved = views::view_save(&l.state, "Logons", ViewKind::View, "*", &logons()).unwrap();
    views::view_delete(&l.state, saved.id).unwrap();
    let all = views::views_list(&l.state, at("views"), None, 10, 0).unwrap();
    assert!(all.items.is_empty());
    let changed = l.events.named(CASE_CHANGED);
    assert_eq!(changed.len(), 2);
    assert_eq!(changed[1]["kinds"], json!(["views"]));
    assert_eq!(
        views::view_delete(&l.state, saved.id).unwrap_err().code,
        "refused"
    );
}

/// A grid export cancelled part way through its file (once the partial file
/// has its first bytes, which the writer flushes only after the row-0 check)
/// answers `interrupted` and leaves neither the file nor its partial. The
/// cancel both sets the export's flag and interrupts DuckDB, so either one
/// stops it; the partial file is watched while it grows, and the bound on
/// what was seen says it stopped part way, not after all 400,000 rows. (The
/// engine's `export_stops_mid_file` pins the flag on its own.)
#[test]
fn grid_export_cancelled_mid_file_is_interrupted() {
    use std::sync::atomic::{AtomicBool, Ordering};
    const ROWS: u32 = 400_000;
    let l = loaded();
    let source = l.dir.path().join("many.csv");
    let mut text = String::from("n\n");
    for i in 0..ROWS {
        text.push_str(&format!("{i:07}\n"));
    }
    std::fs::write(&source, text).unwrap();
    let options: FileOptions = serde_json::from_value(json!({ "name": "many" })).unwrap();
    let rel = load::load_file(&l.state, &source, options)
        .unwrap()
        .relations[0]
        .name
        .clone();
    let mut state = grid(&rel);
    state.columns = Some(vec!["n".into()]);
    let out = l.dir.path().join("stopped.csv");
    let mut partial = out.as_os_str().to_os_string();
    partial.push(".partial");
    let partial = std::path::PathBuf::from(partial);

    let done = AtomicBool::new(false);
    let (answer, largest) = std::thread::scope(|s| {
        let watcher = s.spawn(|| {
            let (mut largest, mut cancelled) = (0u64, false);
            while !done.load(Ordering::SeqCst) {
                if let Ok(meta) = std::fs::metadata(&partial) {
                    largest = largest.max(meta.len());
                    if meta.len() > 0 && !cancelled {
                        cmd::query_cancel(&l.state, &["export-mid".to_string()]).unwrap();
                        cancelled = true;
                    }
                }
                std::thread::yield_now();
            }
            (largest, cancelled)
        });
        let answer = g::grid_export(
            &l.state,
            At::new("export-mid", "export"),
            &state,
            &out,
            None,
        );
        done.store(true, Ordering::SeqCst);
        (answer, watcher.join().unwrap())
    });
    let (largest, cancelled) = largest;
    assert!(cancelled, "the watcher never saw a byte");
    assert_eq!(answer.unwrap_err().code, "interrupted");
    assert!(!out.exists());
    assert!(!partial.exists());
    // Eight bytes a row: what was seen stayed far below the whole file.
    let whole = u64::from(ROWS) * 8;
    assert!(largest < whole / 2, "{largest} of {whole} bytes written");
}

#[test]
fn view_apply_disables_what_the_dataset_lacks() {
    let l = loaded();
    let saved = views::view_save(&l.state, "Logons", ViewKind::View, "*", &logons()).unwrap();
    let applied = views::view_apply(&l.state, at("apply"), saved.id, EVENTS).unwrap();
    assert_eq!(applied.state.relation, EVENTS);
    assert!(applied.state.chips[0].enabled);
    assert!(applied.warnings.is_empty());
    let applied = views::view_apply(&l.state, at("apply"), saved.id, PREFETCH).unwrap();
    assert!(!applied.state.chips[0].enabled);
    let parts: Vec<&str> = applied.warnings.iter().map(|w| w.part.as_str()).collect();
    assert_eq!(parts, ["chip:c1", "group_by"]);
}

#[test]
fn view_export_and_import_round_trip_through_a_file() {
    let l = loaded();
    let saved = views::view_save(&l.state, "Logons", ViewKind::View, "*", &logons()).unwrap();
    let file = l.dir.path().join("logons.oxlview.json");
    views::view_export(&l.state, at("vexport"), saved.id, &file).unwrap();
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(text.contains("\"oxidelens_view\": 1"), "{text}");
    views::view_delete(&l.state, saved.id).unwrap();
    let imported = views::view_import(&l.state, &file).unwrap();
    assert_eq!(imported.name, "Logons");
    assert_eq!(imported.doc, logons());
    // Never inside a loaded source; never over the cap.
    let inside = l.run.join("logons.json");
    let err = views::view_export(&l.state, at("vexport"), imported.id, &inside).unwrap_err();
    assert_eq!(err.code, "refused");
    assert!(!inside.exists());
    let big = l.dir.path().join("big.json");
    std::fs::write(&big, vec![b' '; oxl_engine::MAX_VIEW_FILE_BYTES + 1]).unwrap();
    assert_eq!(
        views::view_import(&l.state, &big).unwrap_err().code,
        "invalid"
    );
    assert_eq!(
        views::view_import(&l.state, &l.dir.path().join("missing.json"))
            .unwrap_err()
            .code,
        "not_found"
    );
}

/// A view export stays registered as its query until its file is in place:
/// cancelled while it waits for the write gate to rename (a write holds the
/// gate), it answers `interrupted`, removes its partial file and leaves
/// nothing at the path. Registered only while it read the case, its cancel
/// would be remembered for a query that never comes, and the file would
/// land once the write ended.
#[test]
fn view_export_can_be_cancelled() {
    use std::sync::mpsc;
    let l = loaded();
    let saved = views::view_save(&l.state, "Logons", ViewKind::View, "*", &logons()).unwrap();
    let file = l.dir.path().join("cancelled.oxlview.json");
    let mut partial = file.as_os_str().to_os_string();
    partial.push(".partial");
    let partial = std::path::PathBuf::from(partial);

    let (holding, held) = mpsc::channel::<()>();
    let (release, released) = mpsc::channel::<()>();
    std::thread::scope(|s| {
        let state = &l.state;
        let writer = s.spawn(move || {
            state.write(&[], |_| {
                holding.send(()).unwrap();
                released.recv().unwrap();
                Ok(())
            })
        });
        held.recv().unwrap();
        let export =
            s.spawn(|| views::view_export(state, At::new("vexport-1", "vexport"), saved.id, &file));
        // The partial file is written before the export waits for the gate.
        let start = std::time::Instant::now();
        while !partial.exists() {
            assert!(
                start.elapsed() < std::time::Duration::from_secs(30),
                "the export never wrote its partial file"
            );
            std::thread::yield_now();
        }
        cmd::query_cancel(state, &["vexport-1".to_string()]).unwrap();
        // The write ends after the cancel, so an export the cancel missed
        // gets the gate and lands its file.
        release.send(()).unwrap();
        writer.join().unwrap().unwrap();
        let answer = export.join().unwrap();
        assert_eq!(answer.unwrap_err().code, "interrupted");
    });
    assert!(!partial.exists());
    assert!(!file.exists());
}

#[test]
fn settings_get_and_update_answer_the_reply() {
    let l = loaded();
    let reply = cmd::settings::settings_get(&l.state).unwrap();
    assert_eq!(reply.settings.font_size, 12);
    assert!(reply.damaged.is_none());
    let mut settings = reply.settings;
    settings.font_size = 14;
    let reply = cmd::settings::settings_update(&l.state, settings).unwrap();
    assert_eq!(reply.settings.font_size, 14);
}

#[test]
fn query_cancel_checks_its_ids() {
    let l = loaded();
    cmd::query_cancel(&l.state, &["q1".to_string()]).unwrap();
    let err = case::case_summary(&l.state, At::new("q1", "summary")).unwrap_err();
    assert_eq!(err.code, "interrupted");
    assert_eq!(
        cmd::query_cancel(&l.state, &["a b".to_string()])
            .unwrap_err()
            .code,
        "invalid"
    );
}

#[test]
fn marks_reach_the_page() {
    // A mark set in the case shows on the page the command answers.
    let l = loaded();
    let id = first_event(&l);
    {
        let state = l.state.clone();
        state
            .write(&["marks"], |c| {
                oxl_engine::mark_suspicious(c, &[id], &oxl_engine::Actor::Analyst("a".into()))
            })
            .unwrap();
    }
    let page = g::grid_page(&l.state, at("t1:page"), &grid(EVENTS), 1, 0, &utc()).unwrap();
    assert_eq!(page.marks[0], Some(MarkState::Suspicious));
    let s = case::case_summary(&l.state, at("summary")).unwrap();
    assert_eq!(s.mark_counts.suspicious, 1);
}

// ---- the Overview, Find, Stack, SQL and the notebook ----

/// The values of a query with no placeholder.
fn no_params() -> BTreeMap<String, String> {
    BTreeMap::new()
}

/// What the case answers for `sql`, read directly on a reader.
fn scalar(l: &Loaded, sql: &str) -> i64 {
    l.state
        .read("direct", "direct", |c| c.scalar_i64(sql))
        .unwrap()
}

#[test]
fn the_overview_reads_answer_the_cards_the_coverage_and_the_checks() {
    let l = loaded();
    let cards = cmd::overview::host_cards(&l.state, at("overview:cards"), "UTC").unwrap();
    let hosts: Vec<&str> = cards.cards.iter().map(|c| c.host.as_str()).collect();
    assert_eq!(hosts, ["SRV01", "WS01"]);
    assert_eq!((cards.total, cards.truncated), (2, false));
    let coverage = cmd::overview::coverage(&l.state, at("overview:coverage"), "UTC").unwrap();
    assert_eq!(coverage.hosts, ["SRV01", "WS01"]);
    assert!(coverage.rows.iter().any(|r| r.relation == EVENTS));
    let checks = cmd::overview::attention(&l.state, at("overview:attention"), "UTC").unwrap();
    assert!(
        checks.iter().any(|c| c.check == "log_cleared"),
        "{checks:?}"
    );
    // The zone is the engine's to check, on each read.
    for answer in [
        cmd::overview::host_cards(&l.state, at("overview:cards"), "Not/AZone").map(|_| ()),
        cmd::overview::coverage(&l.state, at("overview:coverage"), "Not/AZone").map(|_| ()),
    ] {
        assert_eq!(answer.unwrap_err().code, "invalid");
    }
    // No case, no Overview.
    let (_e, empty) = state();
    let none = cmd::overview::host_cards(&empty, at("overview:cards"), "UTC");
    assert_eq!(none.unwrap_err().code, "no_case");
}

fn find_request(value: &str, mode: &str) -> FindRequest {
    serde_json::from_value(json!({ "value": value, "mode": mode, "from": null, "to": null }))
        .unwrap()
}

#[test]
fn find_row_ids_answers_each_row_once_and_refuses_over_its_cap() {
    let l = loaded();
    let req = find_request("203.0.113.7", "contains");
    let found = cmd::find::find_row_ids(&l.state, at("find:ids"), &req, 1000).unwrap();
    assert!(found.left_out.is_empty());
    let ids = found.ids;
    let mut unique = ids.clone();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(unique.len(), ids.len(), "an id twice: {ids:?}");
    let in_events = scalar(
        &l,
        "SELECT count(*) FROM evtxtriage_events WHERE RemoteHost = '203.0.113.7'",
    );
    assert!(ids.len() as i64 > in_events, "only {} ids", ids.len());
    let over = cmd::find::find_row_ids(&l.state, at("find:ids"), &req, 1).unwrap_err();
    assert_eq!(over.code, "invalid");
    assert!(over.message.contains(&ids.len().to_string()), "{over:?}");
}

#[test]
fn a_stack_its_sql_and_its_chips_agree() {
    let l = loaded();
    let by = vec!["Channel".to_string()];
    let order = StackOrder::Commonest;
    let stack = cmd::stack::stack(
        &l.state,
        at("stack"),
        &grid(EVENTS),
        &by,
        order,
        50,
        0,
        "UTC",
    )
    .unwrap();
    assert_eq!(stack.rows_counted, 11);
    // Its times on the zone asked for (ruling R-11d): Madrid is an hour
    // ahead in January.
    let madrid = cmd::stack::stack(
        &l.state,
        at("stack"),
        &grid(EVENTS),
        &by,
        order,
        50,
        0,
        "Europe/Madrid",
    )
    .unwrap();
    // Security, the commonest, from WS01's failed logon at 02:13:58.204.
    let shown = |s: &oxl_engine::Stack| s.rows[0].first_shown.clone();
    assert_eq!(shown(&stack).as_deref(), Some("2026-01-05 02:13:58.204000"));
    assert_eq!(
        shown(&madrid).as_deref(),
        Some("2026-01-05 03:13:58.204000")
    );
    assert!(stack.rows.len() >= 2, "{stack:?}");
    assert_eq!(stack.rows.iter().map(|r| r.count).sum::<u64>(), 11);
    // The stack as SQL, run through the SQL path, gives the same counts in
    // the same order.
    let sql = cmd::stack::stack_sql(&l.state, at("stack:sql"), &grid(EVENTS), &by, order).unwrap();
    let run = cmd::sql::sql_run(&l.state, at("sql"), &sql, &no_params(), 50, 0, None).unwrap();
    let count = run.columns.iter().position(|c| c == "count").unwrap();
    let counts: Vec<u64> = run
        .rows
        .iter()
        .map(|r| r[count].as_deref().unwrap().parse().unwrap())
        .collect();
    assert_eq!(
        counts,
        stack.rows.iter().map(|r| r.count).collect::<Vec<_>>()
    );
    // A combination's chips open exactly its rows.
    let rarest = stack.rows.last().unwrap();
    let chips =
        cmd::stack::stack_open_chips(&l.state, at("stack:open"), &grid(EVENTS), &by, &rarest.key)
            .unwrap();
    let mut opened = grid(EVENTS);
    opened.chips = chips;
    let counts = g::grid_counts(&l.state, at("t1:count"), &opened).unwrap();
    assert_eq!(counts.rows, rarest.count);
    let gone = "0".repeat(64);
    let unknown =
        cmd::stack::stack_open_chips(&l.state, at("stack:open"), &grid(EVENTS), &by, &gone);
    assert_eq!(unknown.unwrap_err().code, "not_found");
}

#[test]
fn sql_run_works_while_the_app_holds_the_case() {
    let l = loaded();
    let count = "SELECT count(*) AS n FROM evtxtriage_events";
    let n = cmd::sql::sql_run(&l.state, at("sql"), count, &no_params(), 10, 0, None).unwrap();
    assert_eq!(n.rows, vec![vec![Some("11".to_string())]]);
    // Placeholders are filled, inside a literal as text.
    let sql = "SELECT count(*) AS n FROM evtxtriage_events WHERE Channel = '[channel]'";
    let params = BTreeMap::from([("channel".to_string(), "Security".to_string())]);
    let security = cmd::sql::sql_run(&l.state, at("sql"), sql, &params, 10, 0, Some(30)).unwrap();
    let want = scalar(
        &l,
        "SELECT count(*) FROM evtxtriage_events WHERE Channel = 'Security'",
    );
    assert!(want > 0);
    assert_eq!(security.rows, vec![vec![Some(want.to_string())]]);
    // A value that tries to leave the literal is text inside it.
    let hostile = BTreeMap::from([(
        "channel".to_string(),
        "x'); DROP TABLE ox.entry; --".to_string(),
    )]);
    let none = cmd::sql::sql_run(&l.state, at("sql"), sql, &hostile, 10, 0, None).unwrap();
    assert_eq!(none.rows, vec![vec![Some("0".to_string())]]);
    assert_eq!(scalar(&l, "SELECT count(*) FROM ox.entry"), 0);
    // A missing value, a write and a time limit past the engine's are
    // refused.
    let missing = cmd::sql::sql_run(&l.state, at("sql"), sql, &no_params(), 10, 0, None);
    assert!(missing.unwrap_err().message.contains("[channel]"));
    let delete = "DELETE FROM ox.entry";
    let write = cmd::sql::sql_run(&l.state, at("sql"), delete, &no_params(), 10, 0, None);
    assert_eq!(write.unwrap_err().code, "invalid");
    let slow = cmd::sql::sql_run(
        &l.state,
        at("sql"),
        "SELECT 1",
        &no_params(),
        10,
        0,
        Some(601),
    );
    assert_eq!(slow.unwrap_err().code, "invalid");
    // Writes go on beside it: the app still holds the case read-write.
    cmd::record::mark_set(&l.state, &[first_event(&l)], None).unwrap();
    // The check says whether the text would run, running nothing.
    let ok = cmd::sql::sql_check(&l.state, at("sql:check"), "SELECT 1").unwrap();
    assert!(ok.ok && ok.message.is_none(), "{ok:?}");
    let bad = cmd::sql::sql_check(&l.state, at("sql:check"), "DROP TABLE ox.entry").unwrap();
    assert!(!bad.ok && bad.message.is_some(), "{bad:?}");
}

#[test]
fn schema_describe_lists_the_columns_each_view_really_has() {
    let l = loaded();
    let listing = cmd::sql::schema_describe(&l.state, at("sql:schema")).unwrap();
    // Bounded as the Overview is (ruling R-11e); the fixture's three are all in.
    assert_eq!((listing.total, listing.truncated), (3, false));
    let schema = &listing.items;
    let events = schema
        .iter()
        .find(|r| r.schema == "main" && r.name == EVENTS)
        .unwrap();
    assert_eq!((events.kind.as_str(), events.rows), ("view", Some(11)));
    let column = |name: &str| {
        events
            .columns
            .iter()
            .find(|c| c.name == name)
            .unwrap_or_else(|| panic!("no column {name}"))
    };
    // The typed time carries the catalog's semantics; its text companion,
    // the typed number and a text column carry none.
    assert_eq!(
        column("TimeCreated").time_semantics,
        Some(TimeSemantics::Utc)
    );
    assert_eq!(column("TimeCreated").sql_type, "TIMESTAMP");
    for name in [
        "TimeCreated__text",
        "EventId",
        "EventId__text",
        "Channel",
        "_ox_row",
    ] {
        assert_eq!(column(name).time_semantics, None, "{name}");
    }
    // Exactly the columns DuckDB says the view has, in its order: the
    // companions and the engine's columns a query can name, which the
    // catalog does not list as columns of their own.
    let real = l
        .state
        .read("direct", "direct", |c| {
            oxl_engine::describe_on(c, Some(EVENTS))
        })
        .unwrap();
    let names: Vec<&str> = events.columns.iter().map(|c| c.name.as_str()).collect();
    let want: Vec<&str> = real[0].columns.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, want);
    let catalogued = l
        .state
        .read("direct", "direct", |c| oxl_engine::columns(c, EVENTS))
        .unwrap();
    assert!(names.len() > catalogued.len(), "{names:?}");
    // The case tables come with their comments.
    let entry = schema
        .iter()
        .find(|r| r.schema == "ox" && r.name == "entry")
        .unwrap();
    assert!(entry.comment.is_some());
    assert!(
        entry.columns.iter().all(|c| c.comment.is_some()),
        "{:?}",
        entry.columns
    );
}

#[test]
fn the_sql_and_stack_exports_are_jobs_that_change_nothing() {
    let l = loaded();
    let out = l.dir.path().join("channels.csv");
    let sql = "SELECT Channel, count(*) AS n FROM evtxtriage_events \
               WHERE Channel <> '[skip]' GROUP BY 1";
    let skip = BTreeMap::from([("skip".to_string(), "none".to_string())]);
    let report = cmd::sql::sql_export(&l.state, at("sql:export"), sql, &skip, &out).unwrap();
    let written = std::fs::read_to_string(&out).unwrap();
    assert_eq!(report.rows as usize, written.lines().count() - 1);
    assert!(written.starts_with("Channel,n"), "{written}");
    let stacked = l.dir.path().join("stack.csv");
    let by = vec!["Channel".to_string()];
    let export = |path: &std::path::Path| {
        cmd::stack::stack_export(
            &l.state,
            at("stack:export"),
            &grid(EVENTS),
            &by,
            StackOrder::Rarest,
            path,
        )
    };
    let report = export(&stacked).unwrap();
    assert_eq!(report.path, stacked);
    let lines = std::fs::read_to_string(&stacked).unwrap().lines().count();
    assert_eq!(report.rows as usize, lines - 1);
    assert_eq!(
        l.events.names(),
        [JOB_STARTED, JOB_FINISHED, JOB_STARTED, JOB_FINISHED]
    );
    let kinds: Vec<_> = l
        .events
        .named(JOB_STARTED)
        .into_iter()
        .map(|e| e["kind"].clone())
        .collect();
    assert_eq!(kinds, [json!("export"), json!("export")]);
    // A missing placeholder fails before anything is written.
    let unfilled = l.dir.path().join("unfilled.csv");
    let missing = cmd::sql::sql_export(&l.state, at("sql:export"), sql, &no_params(), &unfilled);
    assert!(missing.unwrap_err().message.contains("[skip]"));
    assert!(!unfilled.exists());
}

#[test]
fn notebook_writes_emit_case_changed() {
    let l = loaded();
    let list = cmd::notebook::notebook_list(&l.state, at("notebook")).unwrap();
    let starters = list.len();
    assert!(starters > 0 && list.iter().all(|q| q.set == NotebookSet::Starter));
    let a = cmd::notebook::notebook_add(&l.state, "Logons", "SELECT 1", "").unwrap();
    let b = cmd::notebook::notebook_add(&l.state, "Channels", "SELECT 2", "two").unwrap();
    cmd::notebook::notebook_edit(&l.state, a, Some("Logons by host"), None, None).unwrap();
    cmd::notebook::notebook_move(&l.state, b, 0).unwrap();
    // The export is a read (ruling R-11a): it changes nothing and says so to
    // no one.
    let before = l.events.names().len();
    let file = l.dir.path().join("queries.oxlnotebook.json");
    let exported = cmd::notebook::notebook_export(&l.state, at("notebook:export"), &file);
    assert_eq!(exported.unwrap(), 2);
    assert_eq!(l.events.names().len(), before, "{:?}", l.events.names());
    cmd::notebook::notebook_remove(&l.state, a).unwrap();
    let imported = cmd::notebook::notebook_import(&l.state, &file).unwrap();
    assert_eq!((imported.added, imported.skipped.len()), (2, 0));
    let changed = l.events.named(CASE_CHANGED);
    assert_eq!(changed.len(), 6, "{changed:?}");
    for c in &changed {
        assert_eq!(c["kinds"], json!(["notebook"]), "{c}");
    }
    // The list after them: the moved query first, then the two imported.
    let list = cmd::notebook::notebook_list(&l.state, at("notebook")).unwrap();
    let titles: Vec<&str> = list[starters..].iter().map(|q| q.title.as_str()).collect();
    assert_eq!(titles, ["Channels", "Channels", "Logons by host"]);
    // A refused write is the engine's and announces nothing.
    l.events.clear();
    let bad = cmd::notebook::notebook_add(&l.state, "", "SELECT 1", "");
    assert_eq!(bad.unwrap_err().code, "invalid");
    assert!(l.events.names().is_empty());
}

#[test]
fn mark_set_with_kind_malicious_flags_rows() {
    let l = loaded();
    let before = case::case_summary(&l.state, at("summary")).unwrap();
    let row = first_event(&l);
    let out =
        cmd::record::mark_set(&l.state, &[row], Some(oxl_engine::MarkKind::Malicious)).unwrap();
    assert!(out.iter().all(|o| o.done), "{out:?}");
    let after = case::case_summary(&l.state, at("summary")).unwrap();
    assert_eq!(
        after.mark_counts.malicious_flagged,
        before.mark_counts.malicious_flagged + 1
    );
    assert_eq!(after.mark_counts.suspicious, before.mark_counts.suspicious);
    // U clears either mark.
    cmd::record::mark_clear(&l.state, &[row]).unwrap();
    let cleared = case::case_summary(&l.state, at("summary")).unwrap();
    assert_eq!(
        cleared.mark_counts.malicious_flagged,
        before.mark_counts.malicious_flagged
    );
}

#[test]
fn mark_set_without_kind_is_suspicious() {
    let l = loaded();
    let before = case::case_summary(&l.state, at("summary")).unwrap();
    cmd::record::mark_set(&l.state, &[first_event(&l)], None).unwrap();
    let after = case::case_summary(&l.state, at("summary")).unwrap();
    assert_eq!(
        after.mark_counts.suspicious,
        before.mark_counts.suspicious + 1
    );
    assert_eq!(
        after.mark_counts.malicious_flagged,
        before.mark_counts.malicious_flagged
    );
}
