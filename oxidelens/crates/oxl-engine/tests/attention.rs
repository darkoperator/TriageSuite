//! Needs attention (Q2, Q3): each check is one starter query, run through
//! the app's SQL path and turned into findings. Every number here comes
//! from `attention_run`'s rows, as its doc comment lists them (R-P1).

mod common;

use common::analyst;
use oxl_engine::{
    attention, attention_paused, count_view, load_file, load_run, Case, CheckRun, CheckState, Chip,
    FileOptions, Finding, FindingOpen, GridState, Severity,
};
use std::sync::atomic::{AtomicBool, Ordering};

/// The checks of Q3, in the order the starter set lists them.
const CHECKS: [&str; 9] = [
    "log_cleared",
    "channel_window",
    "blackout_gap",
    "record_gap",
    "conversion_failures",
    "tool_failed",
    "tool_empty",
    "undeclared_zone",
    "inventory_notes",
];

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
            tool: "PETriage".into()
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
            tool: "SrumETriage".into()
        }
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
    load_file(&mut case, &notes, FileOptions::default(), &analyst()).unwrap();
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

#[test]
fn every_check_says_why_it_did_not_run() {
    // Loose files only: no event log, no run, so no manifest or inventory.
    let d = tempfile::tempdir().unwrap();
    let mut loose = oxl_fixtures::new_case(d.path());
    load_file(
        &mut loose,
        &oxl_fixtures::untimed_file(d.path()),
        FileOptions::default(),
        &analyst(),
    )
    .unwrap();
    load_file(
        &mut loose,
        &oxl_fixtures::loose_fw_csv(d.path()),
        FileOptions::default(),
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
    for id in ["tool_failed", "tool_empty"] {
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
    for id in ["tool_failed", "tool_empty"] {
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
