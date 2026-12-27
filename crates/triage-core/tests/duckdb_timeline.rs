//! `timeline.sql` as a pure function of the inventory. `duckdb_e2e.rs` proves
//! it loads and what it returns.

use std::collections::BTreeMap;
use triage_core::output::duckdb::inventory::{
    Dataset, DatasetFile, DatasetReader, FileRole, Inventory, MetadataColumns, Status,
};
use triage_core::output::duckdb::timeline::{render_timeline, TIMELINE_VIEW};

fn dataset(tool: &str, dataset_id: &str, columns: &[&str]) -> Dataset {
    let view =
        format!("{}_{}", tool.to_lowercase(), dataset_id.to_lowercase()).replace(['-', '.'], "_");
    Dataset {
        view: view.clone(),
        raw_view: format!("raw_{view}"),
        tool: tool.into(),
        dataset_id: dataset_id.into(),
        source: "internal".into(),
        reader: DatasetReader::ReadCsv,
        metadata_columns: MetadataColumns {
            run_id: "_triage_run_id".into(),
            host: "_triage_host".into(),
            identity: "_triage_identity".into(),
            output_file: "_triage_output_file".into(),
        },
        evidence_path_column: None,
        columns: columns.iter().map(|c| (*c).to_string()).collect(),
        effective_types: BTreeMap::new(),
        files: vec![DatasetFile {
            run_id: None,
            path: std::path::PathBuf::from("H/a.csv"),
            host: "H".into(),
            identity: None,
            role: FileRole::Primary,
            included_in_view: true,
            derived_into: None,
            header: None,
            warnings: Vec::new(),
        }],
    }
}

fn prefetch() -> Dataset {
    dataset("PETriage", "timeline", &["RunTime", "ExecutableName"])
}

fn recycle_bin(columns: &[&str]) -> Dataset {
    dataset("RBTriage", "main", columns)
}

fn render(datasets: Vec<Dataset>) -> String {
    let mut inv = Inventory::empty(
        "RUN1",
        "RUN1-abc",
        "2026-10-18T12:00:00.0000000Z",
        std::path::Path::new("/abs/out"),
        Status::Ok,
    );
    inv.datasets = datasets;
    render_timeline(&inv)
}

fn legs(sql: &str) -> usize {
    sql.matches("\nUNION ALL\n").count() + usize::from(sql.contains(" AS source"))
}

#[test]
fn no_datasets_render_a_typed_empty_view() {
    let sql = render(vec![]);
    assert!(
        sql.contains(&format!("CREATE OR REPLACE VIEW {TIMELINE_VIEW}")),
        "{sql}"
    );
    assert!(sql.contains("WHERE false"), "{sql}");
}

#[test]
fn one_leg_per_present_dataset() {
    let sql = render(vec![
        prefetch(),
        recycle_bin(&["DeletedOn", "FileName", "TriageUser"]),
    ]);
    assert_eq!(legs(&sql), 2, "{sql}");
    assert!(sql.contains("'Prefetch' AS source"), "{sql}");
    assert!(sql.contains("'RecycleBin' AS source"), "{sql}");
}

#[test]
fn a_leg_with_a_missing_column_is_skipped() {
    let sql = render(vec![prefetch(), recycle_bin(&["FileName", "TriageUser"])]);
    assert!(!sql.contains("'RecycleBin'"), "{sql}");
    assert_eq!(legs(&sql), 1, "{sql}");
}

#[test]
fn a_missing_user_column_becomes_null() {
    let sql = render(vec![recycle_bin(&["DeletedOn", "FileName"])]);
    assert!(sql.contains("NULL::VARCHAR AS user_name"), "{sql}");
}

#[test]
fn dataset_id_matches_case_insensitively() {
    let sql = render(vec![dataset(
        "RETriage",
        "bamdam_system",
        &["Program", "ExecutionTime"],
    )]);
    assert!(sql.contains("'BAM' AS source"), "{sql}");
}

#[test]
fn the_json_sigma_timeline_is_preferred() {
    let cols = ["Timestamp", "Level", "RuleTitle", "Channel", "EventID"];
    let sql = render(vec![
        dataset("ext_hayabusa-csv", "timeline", &cols),
        dataset("ext_hayabusa-json", "timeline", &cols),
    ]);
    assert_eq!(sql.matches("'Sigma' AS source").count(), 1, "{sql}");
    assert!(
        sql.contains(r#"FROM "ext_hayabusa_json_timeline""#),
        "{sql}"
    );
    assert!(!sql.contains("ext_hayabusa_csv_timeline"), "{sql}");
}

#[test]
fn the_csv_sigma_timeline_is_the_fallback() {
    let cols = ["Timestamp", "Level", "RuleTitle", "Channel", "EventID"];
    let sql = render(vec![dataset("ext_hayabusa-csv", "timeline", &cols)]);
    assert!(sql.contains(r#"FROM "ext_hayabusa_csv_timeline""#), "{sql}");
}

#[test]
fn a_suffixed_host_column_is_used() {
    let mut ds = prefetch();
    ds.metadata_columns.host = "_triage_host_1".into();
    let sql = render(vec![ds]);
    assert!(
        sql.contains(r#""_triage_host_1"::VARCHAR AS host"#),
        "{sql}"
    );
}

#[test]
fn generated_sql_quotes_column_names() {
    let sql = render(vec![dataset(
        "MFTriage",
        "mft",
        &["ParentPath", "FileName", "Created0x30"],
    )]);
    assert!(
        sql.contains(r#"TRY_CAST("Created0x30" AS TIMESTAMP)"#),
        "{sql}"
    );
    assert!(sql.contains(r#""ParentPath"::VARCHAR"#), "{sql}");
}

#[test]
fn placeholder_epochs_are_cut_off_in_sql() {
    let sql = render(vec![prefetch()]);
    assert!(sql.contains(">= TIMESTAMP '1980-01-02 00:00:00'"), "{sql}");
}

#[test]
fn a_generation_with_a_newline_cannot_escape_its_comment() {
    let mut inv = Inventory::empty(
        "RUN1",
        "G\nDROP VIEW x",
        "t",
        std::path::Path::new("/abs/out"),
        Status::Ok,
    );
    inv.datasets = vec![prefetch()];
    let sql = render_timeline(&inv);
    assert!(
        !sql.lines().any(|l| l.trim_start().starts_with("DROP")),
        "{sql}"
    );
}

/// A cookie's expiry is a deadline, not an event: on a real host 2,773 of
/// 2,807 lay after the collection date and sorted to the end of every
/// timeline. The row type stays in the summary, so the remaining cookie,
/// download and history rows say which time they are.
#[test]
fn browser_cookie_expiry_is_not_an_event() {
    let sql = render(vec![dataset(
        "BrowserTriage",
        "timeline",
        &[
            "Timestamp",
            "Timestamp Type",
            "Artifact",
            "Value",
            "TriageUser",
        ],
    )]);
    assert!(
        sql.contains(r#"coalesce("Timestamp Type"::VARCHAR, '') NOT IN ('Cookie Expires')"#),
        "{sql}"
    );
    assert!(
        sql.contains(r#""Timestamp Type"::VARCHAR, "Artifact"::VARCHAR"#),
        "{sql}"
    );
}

/// An LNK to a URL or shell item has no LocalPath; its target lives in
/// TargetIDAbsolutePath. Without it the row for the Teams-delivered lure on a
/// real host had an empty summary.
#[test]
fn lnk_summary_includes_the_shell_item_target() {
    let sql = render(vec![dataset(
        "LETriage",
        "main",
        &[
            "SourceModified",
            "LocalPath",
            "TargetIDAbsolutePath",
            "Arguments",
            "TriageUser",
        ],
    )]);
    assert!(
        sql.contains(
            r#""LocalPath"::VARCHAR, "TargetIDAbsolutePath"::VARCHAR, "Arguments"::VARCHAR"#
        ),
        "{sql}"
    );
}

/// R3: every generated file names its generation and run id in comments.
#[test]
fn the_header_names_the_run_id() {
    let sql = render(vec![prefetch()]);
    assert!(sql.lines().any(|l| l == "-- run_id: RUN1"), "{sql}");
}
