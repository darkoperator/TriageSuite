//! `events.sql` as a pure function of the inventory. `duckdb_e2e.rs` proves
//! the map it builds.

use std::collections::BTreeMap;
use triage_core::output::duckdb::events::{render_events, EVENTS_VIEW};
use triage_core::output::duckdb::inventory::{
    Dataset, DatasetFile, DatasetReader, FileRole, Inventory, MetadataColumns, Status,
};

fn dataset(view: &str, tool: &str, dataset_id: &str, columns: &[&str], included: bool) -> Dataset {
    Dataset {
        view: view.into(),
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
        evidence_path_column: Some("SourceFile".into()),
        columns: columns.iter().map(|c| (*c).to_string()).collect(),
        effective_types: BTreeMap::new(),
        files: vec![DatasetFile {
            run_id: None,
            path: std::path::PathBuf::from("H/events.csv"),
            host: "H".into(),
            identity: None,
            role: FileRole::Primary,
            included_in_view: included,
            derived_into: None,
            header: None,
            warnings: Vec::new(),
        }],
    }
}

fn evtx(view: &str, columns: &[&str]) -> Dataset {
    dataset(view, "EvtxTriage", "events", columns, true)
}

fn inventory(generation: &str, datasets: Vec<Dataset>) -> Inventory {
    let mut inv = Inventory::empty(
        "RUN1",
        generation,
        "2026-10-18T12:00:00.0000000Z",
        std::path::Path::new("/abs/out"),
        Status::Ok,
    );
    inv.datasets = datasets;
    inv
}

#[test]
fn no_evtx_dataset_renders_nothing() {
    assert!(render_events(&inventory("RUN1-abc", vec![])).is_none());
}

#[test]
fn an_excluded_evtx_dataset_renders_nothing() {
    let ds = dataset(
        "evtxtriage_events",
        "EvtxTriage",
        "events",
        &["Payload"],
        false,
    );
    assert!(render_events(&inventory("RUN1-abc", vec![ds])).is_none());
}

#[test]
fn a_dataset_without_payload_renders_nothing() {
    let ds = evtx("evtxtriage_events", &["TimeCreated", "Channel"]);
    assert!(render_events(&inventory("RUN1-abc", vec![ds])).is_none());
}

#[test]
fn another_tools_payload_is_not_claimed() {
    let ds = dataset("other_events", "OtherTriage", "events", &["Payload"], true);
    assert!(render_events(&inventory("RUN1-abc", vec![ds])).is_none());
}

#[test]
fn the_view_reads_the_allocated_dataset_view() {
    let ds = evtx("evtxtriage_events_1", &["TimeCreated", "Payload"]);
    let sql = render_events(&inventory("RUN1-abc", vec![ds])).expect("sql");
    assert!(sql.contains(r#"FROM "evtxtriage_events_1""#), "{sql}");
    assert!(
        sql.contains(&format!("CREATE OR REPLACE VIEW {EVENTS_VIEW}")),
        "{sql}"
    );
    assert!(sql.contains(r#"AS "event_data""#), "{sql}");
}

#[test]
fn an_existing_event_data_column_is_not_shadowed() {
    let ds = evtx("evtxtriage_events", &["Payload", "event_data"]);
    let sql = render_events(&inventory("RUN1-abc", vec![ds])).expect("sql");
    assert!(sql.contains(r#"AS "event_data_1""#), "{sql}");
    assert!(sql.contains("-- map column: event_data_1"), "{sql}");
}

#[test]
fn a_lowercase_payload_column_is_found_and_quoted_as_spelled() {
    let ds = evtx("evtxtriage_events", &["payload"]);
    let sql = render_events(&inventory("RUN1-abc", vec![ds])).expect("sql");
    assert!(sql.contains(r#"json_valid("payload")"#), "{sql}");
}

#[test]
fn a_generation_with_a_newline_cannot_escape_its_comment() {
    let ds = evtx("evtxtriage_events", &["Payload"]);
    let sql = render_events(&inventory("G\nDROP VIEW x", vec![ds])).expect("sql");
    assert!(
        !sql.lines().any(|l| l.trim_start().starts_with("DROP")),
        "{sql}"
    );
}

#[test]
fn generated_sql_uses_lambda_syntax() {
    let ds = evtx("evtxtriage_events", &["Payload"]);
    let sql = render_events(&inventory("RUN1-abc", vec![ds])).expect("sql");
    assert!(sql.contains("lambda"), "{sql}");
    assert!(!sql.contains("->"), "{sql}");
}
