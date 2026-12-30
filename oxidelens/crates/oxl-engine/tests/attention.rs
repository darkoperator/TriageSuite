//! Needs attention (Q2, Q3): each check is one starter query, run through
//! the app's SQL path and turned into findings. Every number here comes
//! from `attention_run`'s rows, as its doc comment lists them (R-P1).

mod common;

use common::{analyst, copy_tree};
use oxl_engine::{
    attention, attention_over, attention_paused, count_view, load_file, load_run, starter, Case,
    CheckRun, CheckState, Chip, FileOptions, Finding, FindingOpen, GridState, Severity,
};
use oxl_fixtures::{IisHit, IisHost, IisRules};
use std::sync::atomic::{AtomicBool, Ordering};

/// The checks of Q3, in the order the starter set lists them.
const CHECKS: [&str; 11] = [
    "log_cleared",
    "channel_window",
    "blackout_gap",
    "record_gap",
    "conversion_failures",
    "tool_failed",
    "tool_damaged",
    "tool_empty",
    "undeclared_zone",
    "inventory_notes",
    "web_detections",
];

/// What `web_detections` says of a case no detection file was loaded into.
const NO_DETECTIONS: &str = "the case has no iistriage_detections_summary";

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

fn run_all(case: &Case, zone: &str) -> Vec<CheckRun> {
    attention(case, zone, &go()).unwrap()
}

fn check<'a>(runs: &'a [CheckRun], id: &str) -> &'a CheckRun {
    runs.iter()
        .find(|r| r.check == id)
        .unwrap_or_else(|| panic!("no check {id} in {runs:?}"))
}

/// The findings of check `id`, which must have run.
fn findings<'a>(runs: &'a [CheckRun], id: &str) -> &'a [Finding] {
    let run = check(runs, id);
    assert_eq!(run.state, CheckState::Ran, "{id}");
    for f in &run.findings {
        assert_eq!(f.check, id);
    }
    &run.findings
}

fn reason(run: &CheckRun) -> &str {
    match &run.state {
        CheckState::NotRun { reason } => reason,
        CheckState::Ran => panic!("{} ran", run.check),
    }
}

/// The rows of `relation` a finding's chips select, scoped to `host`.
fn rows_opened(case: &Case, relation: &str, host: &Option<String>, chips: &[Chip]) -> u64 {
    let state = GridState {
        relation: relation.to_string(),
        chips: chips.to_vec(),
        search: Default::default(),
        hosts: host.iter().cloned().collect(),
        sort: Vec::new(),
        columns: None,
        highlight: Vec::new(),
    };
    count_view(case, &state).unwrap().rows
}

/// The parts of a `Dataset` open, or a panic.
type DatasetOpen<'a> = (
    &'a str,
    &'a Option<String>,
    &'a [Chip],
    &'a [String],
    &'a Option<(String, String)>,
);

fn dataset(f: &Finding) -> DatasetOpen<'_> {
    match &f.open {
        FindingOpen::Dataset {
            relation,
            host,
            chips,
            group_by,
            date_range,
            ..
        } => (relation, host, chips, group_by, date_range),
        other => panic!("{} opens {other:?}, not a dataset", f.text),
    }
}

fn labels(chips: &[Chip]) -> Vec<&str> {
    chips.iter().map(|c| c.label.as_str()).collect()
}

#[test]
fn log_clearing_is_red_and_opens_its_rows() {
    let (_d, case) = attention_case();
    let runs = run_all(&case, "UTC");
    let found = findings(&runs, "log_cleared");
    assert_eq!(found.len(), 1, "{found:?}");
    let f = &found[0];
    assert_eq!(f.severity, Severity::Red);
    assert_eq!(f.host.as_deref(), Some("WS01"));
    assert!(f.text.contains("2026-01-03 02:33:20"), "{}", f.text);
    assert!(f.text.contains("Security"), "{}", f.text);
    assert!(f.text.contains("1102"), "{}", f.text);
    assert!(!check(&runs, "log_cleared").truncated);

    let (relation, host, chips, group_by, date_range) = dataset(f);
    assert_eq!(relation, "evtxtriage_events");
    assert_eq!(host.as_deref(), Some("WS01"));
    assert_eq!(labels(chips), ["Channel = Security", "EventId = 1102"]);
    assert!(group_by.is_empty());
    assert!(date_range.is_none());
    // The chips select exactly the one event, as the grid applies them.
    assert_eq!(rows_opened(&case, relation, host, chips), 1);
}

#[test]
fn a_short_security_window_is_flagged() {
    let (_d, case) = attention_case();
    let runs = run_all(&case, "UTC");
    let found = findings(&runs, "channel_window");
    assert_eq!(found.len(), 1, "{found:?}");
    let f = &found[0];
    assert_eq!(f.severity, Severity::Amber);
    assert_eq!(f.host.as_deref(), Some("WS01"));
    for part in ["Security", "4 days", "Application", "95 days"] {
        assert!(f.text.contains(part), "{part:?} not in {}", f.text);
    }
    let (relation, host, chips, group_by, date_range) = dataset(f);
    assert_eq!(relation, "evtxtriage_events");
    assert_eq!(host.as_deref(), Some("WS01"));
    assert!(chips.is_empty());
    assert_eq!(group_by, ["Channel"]);
    assert!(date_range.is_none());
}

/// The blackout findings of `kind`'s severity.
fn gaps(runs: &[CheckRun], severity: Severity) -> Vec<&Finding> {
    findings(runs, "blackout_gap")
        .iter()
        .filter(|f| f.severity == severity)
        .collect()
}

#[test]
fn an_aligned_gap_reads_powered_off() {
    let (_d, case) = attention_case();
    let runs = run_all(&case, "UTC");
    assert_eq!(findings(&runs, "blackout_gap").len(), 2);
    let aligned = gaps(&runs, Severity::Info);
    assert_eq!(aligned.len(), 1, "{aligned:?}");
    let f = aligned[0];
    assert_eq!(f.host.as_deref(), Some("WS01"));
    for part in [
        "likely powered off",
        "26 h",
        "2026-01-02 00:00:00",
        "2026-01-03 02:00:00",
    ] {
        assert!(f.text.contains(part), "{part:?} not in {}", f.text);
    }
    let (relation, host, chips, group_by, date_range) = dataset(f);
    assert_eq!(relation, "evtxtriage_events");
    assert_eq!(host.as_deref(), Some("WS01"));
    assert!(group_by.is_empty());
    // The overlap, an hour wider at each end.
    assert_eq!(
        date_range.as_ref().unwrap(),
        &(
            "2026-01-01T23:00:00.000000Z".to_string(),
            "2026-01-03T03:00:00.000000Z".to_string()
        )
    );
    assert_eq!(chips.len(), 1);
    assert_eq!(
        chips[0].label,
        "TimeCreated 2026-01-01 23:00:00 → 2026-01-03 03:00:00 UTC"
    );
    // 01-02T00:00 and 01-03T02:00 in each of the four channels, and the
    // 1102 at 02:33:20.
    assert_eq!(rows_opened(&case, relation, host, chips), 9);
}

#[test]
fn a_single_channel_gap_is_amber() {
    let (_d, case) = attention_case();
    let runs = run_all(&case, "UTC");
    let single = gaps(&runs, Severity::Amber);
    assert_eq!(single.len(), 1, "{single:?}");
    let f = single[0];
    assert_eq!(f.host.as_deref(), Some("WS01"));
    for part in [
        "Security",
        "30 h",
        "2026-01-03 06:00:00",
        "2026-01-04 12:00:00",
        "System",
    ] {
        assert!(f.text.contains(part), "{part:?} not in {}", f.text);
    }
    assert!(!f.text.contains("powered off"), "{}", f.text);
    let (relation, host, chips, _, date_range) = dataset(f);
    assert_eq!(
        date_range.as_ref().unwrap(),
        &(
            "2026-01-03T05:00:00.000000Z".to_string(),
            "2026-01-04T13:00:00.000000Z".to_string()
        )
    );
    // Security 06:00 and 01-04T12:00; System 01-03T18:00, 01-04T06:00 and
    // 12:00; Sysmon 01-03T12:00, 01-04T00:00 and 10:00; Application
    // 01-03T06:00, 10:00, 14:00, 18:00, 21:00 and 01-04T00:00.
    assert_eq!(rows_opened(&case, relation, host, chips), 14);
}

#[test]
fn record_gap_counts_the_missing() {
    let (_d, case) = attention_case();
    let runs = run_all(&case, "UTC");
    let found = findings(&runs, "record_gap");
    assert_eq!(found.len(), 1, "{found:?}");
    let f = &found[0];
    assert_eq!(f.severity, Severity::Amber);
    assert_eq!(f.host.as_deref(), Some("WS01"));
    for part in ["3 records missing after record 4", "Security.evtx"] {
        assert!(f.text.contains(part), "{part:?} not in {}", f.text);
    }
    let (relation, host, chips, _, date_range) = dataset(f);
    assert_eq!(host.as_deref(), Some("WS01"));
    assert_eq!(
        chips[0].label,
        r"SourceFile = C:\Windows\System32\winevt\Logs\Security.evtx"
    );
    assert_eq!(
        date_range.as_ref().unwrap(),
        &(
            "2026-01-03T02:00:00.000000Z".to_string(),
            "2026-01-03T02:33:20.000000Z".to_string()
        )
    );
    // Records 4 and 8, the two around the gap, on WS01 only: SRV01 shares
    // the file's path.
    assert_eq!(rows_opened(&case, relation, host, chips), 2);
}

#[test]
fn failed_and_empty_tools_are_listed() {
    let (_d, case) = attention_case();
    let runs = run_all(&case, "UTC");
    let failed = findings(&runs, "tool_failed");
    assert_eq!(failed.len(), 1, "{failed:?}");
    assert_eq!(failed[0].severity, Severity::Amber);
    assert_eq!(failed[0].host.as_deref(), Some("WS01"));
    assert!(
        failed[0].text.contains("PETriage failed"),
        "{}",
        failed[0].text
    );
    assert!(failed[0].text.contains("exit 5"), "{}", failed[0].text);
    assert_eq!(
        failed[0].open,
        FindingOpen::ToolLog {
            source_id: 1,
            host: "WS01".into(),
            tool: "PETriage".into(),
            error: Some("exit 5".into()),
            reason_samples: vec!["PETriage exited with status 5".into()],
            records: 0,
            failed: 0,
        }
    );
    let empty = findings(&runs, "tool_empty");
    assert_eq!(empty.len(), 1, "{empty:?}");
    assert_eq!(empty[0].severity, Severity::Info);
    assert_eq!(empty[0].host.as_deref(), Some("WS01"));
    assert!(
        empty[0].text.contains("SrumETriage") && empty[0].text.contains("none"),
        "{}",
        empty[0].text
    );
    assert_eq!(
        empty[0].open,
        FindingOpen::ToolLog {
            source_id: 1,
            host: "WS01".into(),
            tool: "SrumETriage".into(),
            error: None,
            reason_samples: vec![],
            records: 0,
            failed: 0,
        }
    );
}

/// What `TriageSuite run` writes of event logs that lost chunks, on the
/// EvtxTriage entry of WS01.
#[test]
fn damaged_files_are_listed() {
    let load = |damaged: u64, samples: &[&str]| {
        let d = tempfile::tempdir().unwrap();
        let mut case = oxl_fixtures::new_case(d.path());
        let root = oxl_fixtures::attention_run(d.path());
        let path = root.join("run_manifest.json");
        let text = std::fs::read_to_string(&path).unwrap();
        let mut manifest: serde_json::Value = serde_json::from_str(&text).unwrap();
        let hosts = manifest["hosts"].as_array_mut().unwrap();
        let ws01 = hosts.iter_mut().find(|h| h["host"] == "WS01").unwrap();
        let tools = ws01["tools"].as_array_mut().unwrap();
        let evtx = tools.iter_mut().find(|t| t["tool"] == "EvtxTriage");
        let evtx = evtx.unwrap();
        evtx["damaged"] = damaged.into();
        evtx["damaged_samples"] = samples.into();
        std::fs::write(&path, manifest.to_string()).unwrap();
        load_run(&mut case, &root, &analyst()).unwrap();
        findings(&run_all(&case, "UTC"), "tool_damaged").to_vec()
    };
    let first = "/c/Security.evtx: lost 2 chunks (64 KB blocks)";
    let one = load(1, &[first]);
    assert_eq!(one.len(), 1, "{one:?}");
    assert_eq!(one[0].severity, Severity::Amber);
    assert_eq!(one[0].host.as_deref(), Some("WS01"));
    assert_eq!(
        one[0].text,
        format!("EvtxTriage on WS01: 1 damaged file, read only in part; {first}")
    );
    let FindingOpen::ToolLog {
        reason_samples,
        records,
        failed,
        ..
    } = &one[0].open
    else {
        panic!("{:?}", one[0].open);
    };
    assert_eq!(reason_samples, &[first]);
    assert_eq!((*records, *failed), (48, 0));

    let many = load(12, &[first, "/c/System.evtx: lost 1 record or more"]);
    assert_eq!(
        many[0].text,
        format!("EvtxTriage on WS01: 12 damaged files, read only in part; the first: {first}")
    );
}

#[test]
fn conversion_failures_name_the_column() {
    let (_d, case) = attention_case();
    let runs = run_all(&case, "UTC");
    let found = findings(&runs, "conversion_failures");
    assert_eq!(found.len(), 1, "{found:?}");
    let f = &found[0];
    assert_eq!(f.severity, Severity::Amber);
    assert!(f.text.contains("mftriage_mft.Created0x10"), "{}", f.text);
    assert!(f.text.contains("3 values"), "{}", f.text);
    assert_eq!(
        f.open,
        FindingOpen::ConversionFailures {
            relation: "mftriage_mft".into(),
            column: "Created0x10".into()
        }
    );
}

#[test]
fn undeclared_zone_on_a_loose_file() {
    let (d, mut case) = attention_case();
    assert!(findings(&run_all(&case, "UTC"), "undeclared_zone").is_empty());
    let notes = oxl_fixtures::untimed_file(d.path());
    load_file(&mut case, &notes, FileOptions::default(), None, &analyst()).unwrap();
    let runs = run_all(&case, "UTC");
    let found = findings(&runs, "undeclared_zone");
    assert_eq!(found.len(), 1, "{found:?}");
    let f = &found[0];
    assert_eq!(f.severity, Severity::Info);
    assert!(f.text.contains("notes_csv.When"), "{}", f.text);
    assert_eq!(
        f.open,
        FindingOpen::DeclareZone {
            relation: "notes_csv".into(),
            column: "When".into()
        }
    );
}

#[test]
fn inventory_warning_and_dropped_override_are_listed() {
    let (_d, case) = attention_case();
    let runs = run_all(&case, "UTC");
    let found = findings(&runs, "inventory_notes");
    assert_eq!(found.len(), 2, "{found:?}");
    for f in found {
        assert_eq!(f.severity, Severity::Amber);
        assert!(f.text.contains("20260120000000-nnnn"), "{}", f.text);
    }
    assert!(
        found[0].text.contains("mftriage_mft.ObjectIdBirthVolume")
            && found[0].text.contains("TIMESTAMP"),
        "{}",
        found[0].text
    );
    assert!(
        found[1]
            .text
            .contains("EvtxTriage / events: 1 file was skipped: no header"),
        "{}",
        found[1].text
    );
    let FindingOpen::Inventory {
        source_id,
        detail_json,
    } = &found[0].open
    else {
        panic!("{:?}", found[0].open);
    };
    assert_eq!(*source_id, 1);
    let detail: serde_json::Value = serde_json::from_str(detail_json).unwrap();
    assert_eq!(detail["column"], "ObjectIdBirthVolume");
    let FindingOpen::Inventory { detail_json, .. } = &found[1].open else {
        panic!("{:?}", found[1].open);
    };
    assert_eq!(
        detail_json,
        "\"EvtxTriage / events: 1 file was skipped: no header\""
    );
}

#[test]
fn srv01_has_no_findings_and_no_sysmon_is_not_an_error() {
    let (_d, case) = attention_case();
    let runs = run_all(&case, "UTC");
    assert_eq!(
        runs.iter().map(|r| r.check.as_str()).collect::<Vec<_>>(),
        CHECKS
    );
    for run in &runs {
        // The run has no web server log, which the last check says.
        if run.check == "web_detections" {
            assert_eq!(reason(run), NO_DETECTIONS);
            continue;
        }
        assert_eq!(run.state, CheckState::Ran, "{}", run.check);
        for f in &run.findings {
            assert_ne!(f.host.as_deref(), Some("SRV01"), "{f:?}");
        }
    }
    // Every check with a host gives WS01's findings only, and WS01 has
    // some in each that reads the event log.
    for id in [
        "log_cleared",
        "channel_window",
        "blackout_gap",
        "record_gap",
    ] {
        assert!(!findings(&runs, id).is_empty(), "{id}");
    }
}

/// System 104 is logged in System whichever log was cleared: the finding
/// names the log the map read (`PayloadData1`), and with none, names no log.
/// Neither calls it the System log.
#[test]
fn a_system_104_names_the_log_that_was_cleared() {
    let d = tempfile::tempdir().unwrap();
    let mut case = oxl_fixtures::new_case(d.path());
    load_run(
        &mut case,
        &oxl_fixtures::system_104_run(d.path()),
        &analyst(),
    )
    .unwrap();
    let runs = run_all(&case, "UTC");
    let texts: Vec<&str> = findings(&runs, "log_cleared")
        .iter()
        .map(|f| f.text.as_str())
        .collect();
    assert_eq!(
        texts,
        [
            "Application log cleared on WS01 at 2026-01-05 02:00:00 (System event 104)",
            "An event log was cleared on WS01 at 2026-01-05 03:00:00 (System event 104)",
        ]
    );
}

#[test]
fn every_check_says_why_it_did_not_run() {
    // Loose files only: no event log, no run, so no manifest or inventory.
    let d = tempfile::tempdir().unwrap();
    let mut loose = oxl_fixtures::new_case(d.path());
    load_file(
        &mut loose,
        &oxl_fixtures::untimed_file(d.path()),
        FileOptions::default(),
        None,
        &analyst(),
    )
    .unwrap();
    load_file(
        &mut loose,
        &oxl_fixtures::loose_fw_csv(d.path()),
        FileOptions::default(),
        None,
        &analyst(),
    )
    .unwrap();
    let runs = run_all(&loose, "UTC");
    assert_eq!(
        runs.iter().map(|r| r.check.as_str()).collect::<Vec<_>>(),
        CHECKS
    );
    for id in [
        "log_cleared",
        "channel_window",
        "blackout_gap",
        "record_gap",
    ] {
        assert_eq!(
            reason(check(&runs, id)),
            "the case has no evtxtriage_events",
            "{id}"
        );
    }
    for id in ["tool_failed", "tool_damaged", "tool_empty"] {
        assert_eq!(
            reason(check(&runs, id)),
            "the case has no loaded run, so no run_manifest.json to read",
            "{id}"
        );
    }
    assert_eq!(
        reason(check(&runs, "inventory_notes")),
        "the case has no loaded run, so no run inventory (datasets.json) to read"
    );
    // The two that read only what every load records ran, and said so.
    assert_eq!(check(&runs, "conversion_failures").state, CheckState::Ran);
    assert_eq!(check(&runs, "undeclared_zone").state, CheckState::Ran);
    assert!(!findings(&runs, "undeclared_zone").is_empty());

    // A run without run_manifest.json, whose event log has no
    // EventRecordId column.
    let d = tempfile::tempdir().unwrap();
    let mut plain = oxl_fixtures::new_case(d.path());
    load_run(&mut plain, &oxl_fixtures::two_hosts(d.path()), &analyst()).unwrap();
    let runs = run_all(&plain, "UTC");
    assert_eq!(
        runs.iter().map(|r| r.check.as_str()).collect::<Vec<_>>(),
        CHECKS
    );
    for id in ["tool_failed", "tool_damaged", "tool_empty"] {
        assert_eq!(
            reason(check(&runs, id)),
            "no loaded run has a run_manifest.json",
            "{id}"
        );
    }
    assert_eq!(
        reason(check(&runs, "record_gap")),
        "evtxtriage_events has no EventRecordId"
    );
    for id in [
        "log_cleared",
        "channel_window",
        "blackout_gap",
        "conversion_failures",
        "undeclared_zone",
        "inventory_notes",
    ] {
        assert_eq!(check(&runs, id).state, CheckState::Ran, "{id}");
    }
}

#[test]
fn findings_follow_the_display_zone() {
    let (_d, case) = attention_case();
    let runs = run_all(&case, "Europe/Madrid");
    let f = &findings(&runs, "log_cleared")[0];
    assert!(f.text.contains("2026-01-03 03:33:20"), "{}", f.text);
    assert!(!f.text.contains("02:33:20"), "{}", f.text);
    // The date-range chip's label is on Madrid's clock too, and its
    // filter still selects the same instants.
    let aligned = gaps(&runs, Severity::Info)[0];
    assert!(
        aligned.text.contains("2026-01-02 01:00:00"),
        "{}",
        aligned.text
    );
    let (relation, host, chips, _, date_range) = dataset(aligned);
    assert_eq!(
        chips[0].label,
        "TimeCreated 2026-01-02 00:00:00 → 2026-01-03 04:00:00 Europe/Madrid"
    );
    assert_eq!(
        date_range.as_ref().unwrap().0,
        "2026-01-01T23:00:00.000000Z"
    );
    assert_eq!(rows_opened(&case, relation, host, chips), 9);
    // An unknown zone is refused before anything runs.
    assert!(matches!(
        attention(&case, "Mars/Olympus", &go()),
        Err(oxl_engine::EngineError::Invalid(_))
    ));
}

#[test]
fn a_cancelled_attention_returns_what_ran() {
    let (_d, case) = attention_case();
    let cancel = go();
    let mut reached = Vec::new();
    let runs = attention_paused(&case, "UTC", &cancel, &mut |id| {
        reached.push(id.to_string());
        if id == "blackout_gap" {
            cancel.store(true, Ordering::SeqCst);
        }
    })
    .unwrap();
    // Every check is reached; those after the cancel do not run.
    assert_eq!(reached, CHECKS);
    assert_eq!(
        runs.iter().map(|r| r.check.as_str()).collect::<Vec<_>>(),
        CHECKS
    );
    // The three that ran before the cancel keep their findings.
    assert_eq!(findings(&runs, "log_cleared").len(), 1);
    assert_eq!(findings(&runs, "channel_window").len(), 1);
    assert_eq!(findings(&runs, "blackout_gap").len(), 2);
    for run in &runs[3..] {
        assert_eq!(reason(run), "cancelled", "{}", run.check);
        assert!(run.findings.is_empty());
    }
    // Set before the call, nothing runs, and every check says so.
    let runs = attention(&case, "UTC", &AtomicBool::new(true)).unwrap();
    assert!(runs.iter().all(|r| reason(r) == "cancelled"));
}

#[test]
fn a_check_whose_sql_fails_is_an_engine_fault_and_a_refused_one_is_not_run() {
    let (_d, case) = attention_case();
    let with = |id: &str, sql: &str| {
        starter()
            .into_iter()
            .map(|mut q| {
                if q.check.as_deref() == Some(id) {
                    q.sql = sql.to_string();
                }
                q
            })
            .collect::<Vec<_>>()
    };
    // A binder error in engine-authored SQL: Internal, naming the check,
    // never "not run".
    let broken = with(
        "log_cleared",
        "SELECT no_such_column AS host FROM evtxtriage_events",
    );
    match attention_over(&case, "UTC", &go(), broken) {
        Err(oxl_engine::EngineError::Internal(m)) => {
            assert!(m.contains("log_cleared"), "{m}");
            assert!(m.contains("no_such_column"), "{m}");
        }
        other => panic!("{other:?}"),
    }
    // A conversion error is the engine's too.
    let converting = with(
        "conversion_failures",
        "SELECT 'r' AS relation, 'c' AS \"column\", CAST('x' AS BIGINT) AS failures",
    );
    assert!(matches!(
        attention_over(&case, "UTC", &go(), converting),
        Err(oxl_engine::EngineError::Internal(_))
    ));
    // A refusal by the gate is a check that could not run, with its reason.
    let refused = with("undeclared_zone", "SELECT * FROM read_csv('C:/x.csv')");
    let runs = attention_over(&case, "UTC", &go(), refused).unwrap();
    let run = check(&runs, "undeclared_zone");
    assert!(reason(run).contains("read_csv"), "{}", reason(run));
    assert_eq!(check(&runs, "log_cleared").state, CheckState::Ran);
}

/// `attention_run` with WS01's `Security.evtx` path made `path_chars`
/// characters long and its inventory warning given `warning_tail` more.
fn long_values_case(path_chars: usize, warning_tail: &str) -> (tempfile::TempDir, Case, String) {
    let d = tempfile::tempdir().unwrap();
    let built = oxl_fixtures::attention_run(&d.path().join("built"));
    let root = d.path().join("run");
    copy_tree(&built, &root);
    let short = r"C:\Windows\System32\winevt\Logs\Security.evtx";
    let long = format!(
        r"C:\{}\Security.evtx",
        // `C:\`, the directory, then `\Security.evtx`.
        "d".repeat(path_chars - r"C:\".len() - r"\Security.evtx".len())
    );
    assert_eq!(long.chars().count(), path_chars);
    let evtx = root.join("Processed-WS01-20260120000000/EventLogs/evtx.csv");
    let text = std::fs::read_to_string(&evtx).unwrap();
    std::fs::write(&evtx, text.replace(short, &long)).unwrap();
    let inventory = root.join("duckdb/datasets.json");
    let text = std::fs::read_to_string(&inventory).unwrap();
    let skipped = "1 file was skipped: no header";
    assert!(text.contains(skipped));
    std::fs::write(
        &inventory,
        text.replace(skipped, &format!("{skipped}{warning_tail}")),
    )
    .unwrap();
    let mut case = oxl_fixtures::new_case(d.path());
    load_run(&mut case, &root, &analyst()).unwrap();
    (d, case, long)
}

#[test]
fn long_values_open_whole_with_labels_capped() {
    // Both past the SQL page's 2,000-character cell cap.
    let tail = format!(" {}", "x".repeat(3_000));
    let (_d, case, long) = long_values_case(2_500, &tail);
    let runs = run_all(&case, "UTC");

    let gap = &findings(&runs, "record_gap")[0];
    let (relation, host, chips, _, _) = dataset(gap);
    let file_chip = &chips[0];
    // The label is cut to what the grid takes; the filter keeps the whole
    // path, so the chips still select records 4 and 8.
    assert!(file_chip.label.chars().count() <= oxl_engine::MAX_CHIP_LABEL);
    assert!(file_chip.label.ends_with('…'), "{}", file_chip.label);
    let oxl_engine::FilterNode::Leaf(leaf) = &file_chip.filter else {
        panic!("{:?}", file_chip.filter);
    };
    assert_eq!(leaf.value, serde_json::Value::String(long.clone()));
    assert_eq!(rows_opened(&case, relation, host, chips), 2);
    assert!(gap.text.chars().count() < 600, "{}", gap.text.len());

    // The note's dialog text is the whole entry, exactly as the run held it.
    let warning = &findings(&runs, "inventory_notes")[1];
    let FindingOpen::Inventory { detail_json, .. } = &warning.open else {
        panic!("{:?}", warning.open);
    };
    assert_eq!(
        detail_json,
        &format!("\"EvtxTriage / events: 1 file was skipped: no header{tail}\"")
    );
    assert!(warning.text.chars().count() < 400, "{}", warning.text.len());
}

#[test]
fn a_run_without_a_manifest_is_listed_as_unchecked() {
    let (d, mut case) = attention_case();
    for id in ["tool_failed", "tool_damaged", "tool_empty"] {
        assert!(check(&run_all(&case, "UTC"), id).unchecked.is_empty());
    }
    // A second run, with no run_manifest.json.
    load_run(
        &mut case,
        &oxl_fixtures::two_hosts(&d.path().join("plain")),
        &analyst(),
    )
    .unwrap();
    let runs = run_all(&case, "UTC");
    for id in ["tool_failed", "tool_damaged", "tool_empty"] {
        let run = check(&runs, id);
        assert_eq!(run.state, CheckState::Ran, "{id}");
        assert_eq!(
            run.unchecked,
            ["run 20260101000000-aaaa (SRV01, WS01) has no run_manifest.json"],
            "{id}"
        );
    }
    // The first run's tools still report.
    assert_eq!(findings(&runs, "tool_failed").len(), 1);
    // The later run superseded both hosts' event logs with rows that have
    // no EventRecordId: the view lacks it, whatever the catalog keeps.
    assert_eq!(
        reason(check(&runs, "record_gap")),
        "evtxtriage_events has no EventRecordId"
    );
    // Only the manifest checks fill it.
    for run in runs.iter().filter(|r| !r.check.starts_with("tool_")) {
        assert!(run.unchecked.is_empty(), "{}", run.check);
    }
}

#[test]
fn an_engine_cell_over_its_ceiling_is_refused_not_cut() {
    let quoted = "\"EvtxTriage / events: 1 file was skipped: no header\"";
    let tail = |len: usize| "x".repeat(len - quoted.chars().count());
    // At the ceiling, the note's text is read whole.
    let (_d, case, _) = long_values_case(100, &tail(oxl_engine::ENGINE_CELL_MAX));
    let runs = run_all(&case, "UTC");
    let FindingOpen::Inventory { detail_json, .. } = &findings(&runs, "inventory_notes")[1].open
    else {
        panic!("not an inventory note");
    };
    assert_eq!(detail_json.chars().count(), oxl_engine::ENGINE_CELL_MAX);
    // One character over it: an engine fault naming the check, never a
    // note cut short.
    let (_d, case, _) = long_values_case(100, &tail(oxl_engine::ENGINE_CELL_MAX + 1));
    match attention(&case, "UTC", &go()) {
        Err(oxl_engine::EngineError::Internal(m)) => {
            assert!(m.contains("inventory_notes"), "{m}");
            assert!(m.contains("detail_json"), "{m}");
        }
        other => panic!("{:?}", other.map(|r| r.len())),
    }
}

#[test]
fn unchecked_runs_past_twenty_are_one_line() {
    let (d, mut case) = attention_case();
    // 22 runs with no manifest: `empty_dataset`, each copy given its own
    // run id, since a case takes a run once.
    let built = oxl_fixtures::empty_dataset(&d.path().join("built"));
    for i in 0..22 {
        let root = d.path().join(format!("plain{i}"));
        copy_tree(&built, &root);
        rename_run(
            &root,
            "20260103000000-cccc",
            &format!("202601030000{i:02}-cccc"),
        );
        load_run(&mut case, &root, &analyst()).unwrap();
    }
    let runs = run_all(&case, "UTC");
    for id in ["tool_failed", "tool_damaged", "tool_empty"] {
        let unchecked = &check(&runs, id).unchecked;
        assert_eq!(unchecked.len(), 21, "{id}: {unchecked:?}");
        assert!(unchecked[..20]
            .iter()
            .zip(0..)
            .all(|(l, i)| *l
                == format!("run 202601030000{i:02}-cccc (WS01) has no run_manifest.json")));
        assert_eq!(unchecked[20], "and 2 more runs have no run_manifest.json");
    }
}

/// Every file under `root` with `from` written `to`: a copied run given
/// another run id.
fn rename_run(root: &std::path::Path, from: &str, to: &str) {
    for entry in std::fs::read_dir(root).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rename_run(&path, from, to);
        } else if let Ok(text) = std::fs::read_to_string(&path) {
            std::fs::write(&path, text.replace(from, to)).unwrap();
        }
    }
}

/// A new case with `iis_run`s of `runs` loaded in order, sources 1, 2, ….
fn iis_case(runs: &[&[IisHost<'_>]]) -> (tempfile::TempDir, Case) {
    let d = tempfile::tempdir().unwrap();
    let mut case = oxl_fixtures::new_case(d.path());
    for (hosts, day) in runs.iter().zip(1..) {
        let run = oxl_fixtures::iis_run(d.path(), &format!("202602{day:02}000000-iiss"), hosts);
        load_run(&mut case, &run, &analyst()).unwrap();
    }
    (d, case)
}

const fn hit(
    rule_id: &'static str,
    title: &'static str,
    level: &'static str,
    hits: u32,
) -> IisHit<'static> {
    IisHit {
        rule_id,
        title,
        level,
        hits,
    }
}

/// Turns red if a level maps to another severity, a rule's link opens
/// another rule's or host's rows, or a low rule is dropped or listed alone.
#[test]
fn web_detections_maps_levels_to_severity() {
    let web01 = [
        hit("r-low", "Scanner", "low", 5),
        hit("r-med", "Odd verb", "medium", 9),
        hit("r-high", "SQL injection", "high", 2),
        hit("r-info", "Robots", "informational", 4),
        hit("r-crit", "Web shell", "critical", 1),
    ];
    let web02 = [
        hit("r-high", "SQL injection", "high", 3),
        hit("r-low", "Scanner", "low", 1),
        hit("r-none", "Never hit", "critical", 0),
    ];
    let host = |host, hits| IisHost {
        host,
        access: Some(3),
        rules: IisRules::Hits(hits),
    };
    let (_d, case) = iis_case(&[&[host("WEB01", &web01), host("WEB02", &web02)]]);
    let runs = run_all(&case, "Europe/Madrid");
    let found = findings(&runs, "web_detections");
    let listed: Vec<(Severity, &str, &str, u64)> = found
        .iter()
        .map(|f| {
            let (relation, host, chips, group_by, date_range) = dataset(f);
            assert_eq!(relation, "iistriage_detections");
            assert_eq!(*host, f.host);
            assert!(group_by.is_empty() && date_range.is_none());
            let rows = rows_opened(&case, relation, host, chips);
            (f.severity, host.as_deref().unwrap(), f.text.as_str(), rows)
        })
        .collect();
    use Severity::{Amber, Info, Red};
    // Times on Madrid's clock, an hour ahead of the log's UTC.
    assert_eq!(
        listed,
        [
            (
                Red,
                "WEB01",
                "Web shell (critical) on WEB01: 1 hit, 2026-01-05 11:00:00",
                1
            ),
            (
                Red,
                "WEB02",
                "SQL injection (high) on WEB02: 3 hits, 2026-01-05 11:00:00 to 2026-01-05 11:00:02",
                3
            ),
            (
                Red,
                "WEB01",
                "SQL injection (high) on WEB01: 2 hits, 2026-01-05 11:00:00 to 2026-01-05 11:00:01",
                2
            ),
            (
                Amber,
                "WEB01",
                "Odd verb (medium) on WEB01: 9 hits, 2026-01-05 11:00:00 to 2026-01-05 11:00:08",
                9
            ),
            // The link of a folded line is the host's whole dataset.
            (
                Info,
                "WEB01",
                "WEB01: 2 low/informational rules hit, 9 rows",
                21
            ),
            (
                Info,
                "WEB02",
                "WEB02: 1 low/informational rule hit, 1 row",
                4
            ),
        ]
    );
    let (_, _, chips, ..) = dataset(&found[0]);
    assert_eq!(labels(chips), ["RuleId = r-crit"]);
    assert!(dataset(&found[4]).2.is_empty());
    // Two rules became one line, which `truncated` says.
    assert!(check(&runs, "web_detections").truncated);
}

#[test]
fn web_detections_not_run_without_relation() {
    // No IIS log at all, then a run with the rules off.
    let (_d, case) = attention_case();
    let runs = run_all(&case, "UTC");
    assert_eq!(reason(check(&runs, "web_detections")), NO_DETECTIONS);

    let off = IisHost {
        host: "WEB01",
        access: Some(3),
        rules: IisRules::Off,
    };
    let (_d, case) = iis_case(&[&[off]]);
    let runs = run_all(&case, "UTC");
    assert_eq!(reason(check(&runs, "web_detections")), NO_DETECTIONS);

    // Rules that hit, but whose detection files are not in the case.
    let d = tempfile::tempdir().unwrap();
    let mut case = oxl_fixtures::new_case(d.path());
    let quiet = IisHost {
        rules: IisRules::NoHits,
        ..off
    };
    let run = oxl_fixtures::iis_run(d.path(), "20260201000000-iiss", &[quiet]);
    let path = run.join("run_manifest.json");
    let text = std::fs::read_to_string(&path).unwrap();
    let (from, to) = (r#""hits": {}"#, r#""hits": {"r-high": 2}"#);
    assert!(text.contains(from), "{text}");
    std::fs::write(&path, text.replace(from, to)).unwrap();
    load_run(&mut case, &run, &analyst()).unwrap();
    let runs = run_all(&case, "UTC");
    assert_eq!(reason(check(&runs, "web_detections")), NO_DETECTIONS);
}

/// The last run of a host is what counts: one that failed did not finish
/// looking, whatever an earlier one found, and is never a clean result.
#[test]
fn web_detections_follow_each_hosts_last_run() {
    let quiet = |host, access| IisHost {
        host,
        access,
        rules: IisRules::NoHits,
    };
    // `(hosts, whether the first of them failed)`, in load order. A run that
    // failed on its only host wrote nothing and does not load, so each failed
    // one also has a host that says nothing of the rules.
    let other_output = IisHost {
        host: "WEB09",
        access: Some(1),
        rules: IisRules::Off,
    };
    let case_of = |runs: &[(&[IisHost<'_>], bool)]| {
        let d = tempfile::tempdir().unwrap();
        let mut case = oxl_fixtures::new_case(d.path());
        for ((hosts, failed), day) in runs.iter().zip(1..) {
            let mut hosts = hosts.to_vec();
            if *failed {
                hosts.push(other_output);
            }
            let run =
                oxl_fixtures::iis_run(d.path(), &format!("202602{day:02}000000-iiss"), &hosts);
            if *failed {
                oxl_fixtures::fail_iis_run(&run, hosts[0].host);
            }
            load_run(&mut case, &run, &analyst()).unwrap();
        }
        (d, case)
    };
    let full = [quiet("WEB01", Some(3))];
    let rescan = [quiet("web01", None)];
    let other = [quiet("WEB02", Some(3))];
    let failed = "the last IISTriage run of web01 failed";

    // Failed alone, or after a full run that matched nothing.
    let (_d, case) = case_of(&[(&rescan, true)]);
    let runs = run_all(&case, "UTC");
    assert_eq!(reason(check(&runs, "web_detections")), failed);
    let (_d, case) = case_of(&[(&full, false), (&rescan, true)]);
    let runs = run_all(&case, "UTC");
    assert_eq!(reason(check(&runs, "web_detections")), failed);

    // After hits a clean re-scan had replaced, the relation is there, empty.
    let hits = [hit("r-high", "SQL injection", "high", 2)];
    let found = [IisHost {
        rules: IisRules::Hits(&hits),
        ..full[0]
    }];
    let (_d, case) = case_of(&[(&found, false), (&rescan, false), (&rescan, true)]);
    let runs = run_all(&case, "UTC");
    assert_eq!(reason(check(&runs, "web_detections")), failed);

    // Another host's clean result stands, and the failed one is named.
    let (_d, case) = case_of(&[(&full, false), (&other, false), (&rescan, true)]);
    let runs = run_all(&case, "UTC");
    assert!(findings(&runs, "web_detections").is_empty());
    assert_eq!(
        check(&runs, "web_detections").unchecked,
        ["the last IISTriage run of web01 failed, so its web detections may be missing or old"]
    );

    // A failure that a later run made good is over.
    let (_d, case) = case_of(&[(&rescan, true), (&rescan, false)]);
    let runs = run_all(&case, "UTC");
    assert!(findings(&runs, "web_detections").is_empty());
    assert!(check(&runs, "web_detections").unchecked.is_empty());
}

/// The rules are on by default, so a workstation's entry carries them too.
/// Where no log was read nothing was looked for: the check has not run, a
/// host that was read still has its result, and a later run of a host that
/// read nothing does not undo what an earlier one found.
#[test]
fn web_detections_need_a_log_to_have_been_read() {
    let no_logs = |host| IisHost {
        host,
        access: Some(0),
        rules: IisRules::NoLogs,
    };
    let off = IisHost {
        host: "WEB09",
        access: Some(1),
        rules: IisRules::Off,
    };
    let quiet = IisHost {
        host: "WEB01",
        access: Some(3),
        rules: IisRules::NoHits,
    };
    let (_d, case) = iis_case(&[&[no_logs("WS01"), off]]);
    let runs = run_all(&case, "UTC");
    assert_eq!(
        reason(check(&runs, "web_detections")),
        "no IIS log was read"
    );

    for hosts in [
        &[&[no_logs("WS01"), quiet][..]][..],
        &[&[quiet], &[no_logs("WEB01"), off]],
    ] {
        let (_d, case) = iis_case(hosts);
        let runs = run_all(&case, "UTC");
        assert!(findings(&runs, "web_detections").is_empty());
    }

    let hits = [hit("r-high", "SQL injection", "high", 2)];
    let found = IisHost {
        rules: IisRules::Hits(&hits),
        ..quiet
    };
    let (_d, case) = iis_case(&[&[found], &[no_logs("WEB01"), off]]);
    let runs = run_all(&case, "UTC");
    assert_eq!(findings(&runs, "web_detections").len(), 1);
}

/// Zero hits is a result. The suite then writes no detection file, so the
/// manifest is what says the rules ran; an empty relation says it too.
#[test]
fn web_detections_runs_with_zero_hits() {
    for rules in [IisRules::EmptyFiles, IisRules::NoHits] {
        for access in [Some(3), None] {
            let quiet = IisHost {
                host: "WEB01",
                access,
                rules,
            };
            let (_d, case) = iis_case(&[&[quiet]]);
            let runs = run_all(&case, "UTC");
            assert!(findings(&runs, "web_detections").is_empty(), "{quiet:?}");
            assert!(!check(&runs, "web_detections").truncated);
        }
    }
    // Cancelled comes first.
    let quiet = IisHost {
        host: "WEB01",
        access: Some(3),
        rules: IisRules::NoHits,
    };
    let (_d, case) = iis_case(&[&[quiet]]);
    let runs = attention(&case, "UTC", &AtomicBool::new(true)).unwrap();
    assert_eq!(reason(check(&runs, "web_detections")), "cancelled");
}
