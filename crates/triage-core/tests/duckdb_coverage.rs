//! `coverage.sql` as a pure function of the inventory. `duckdb_e2e.rs` proves it loads.

use std::collections::BTreeMap;
use triage_core::output::duckdb::coverage::{render_coverage, COVERAGE_VIEW};
use triage_core::output::duckdb::inventory::{
    Dataset, DatasetFile, DatasetReader, EffectiveType, FileRole, Inventory, MetadataColumns,
    Status,
};
use triage_core::output::duckdb::types::{SqlType, TimeSemantics};

fn dataset(view: &str, tool: &str, host_col: &str, ts: &[&str], included: bool) -> Dataset {
    let mut types = BTreeMap::new();
    for c in ts {
        types.insert(
            (*c).to_string(),
            EffectiveType::new(
                SqlType::Timestamp,
                format!("{c}__text"),
                Some(TimeSemantics::Utc),
            ),
        );
    }
    Dataset {
        view: view.into(),
        raw_view: format!("raw_{view}"),
        tool: tool.into(),
        dataset_id: "main".into(),
        source: if tool.starts_with("ext_") {
            "external"
        } else {
            "internal"
        }
        .into(),
        reader: DatasetReader::ReadCsv,
        metadata_columns: MetadataColumns {
            run_id: "_triage_run_id".into(),
            host: host_col.into(),
            identity: "_triage_identity".into(),
            output_file: "_triage_output_file".into(),
        },
        evidence_path_column: None,
        columns: ts
            .iter()
            .map(|c| (*c).to_string())
            .chain(["Name".to_string()])
            .collect(),
        effective_types: types,
        files: vec![DatasetFile {
            run_id: None,
            path: std::path::PathBuf::from("H/a.csv"),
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

fn inventory(datasets: Vec<Dataset>) -> Inventory {
    let mut inv = Inventory::empty(
        "RUN1",
        "RUN1-abc",
        "2026-09-23T12:00:00.0000000Z",
        std::path::Path::new("/abs/out"),
        Status::Ok,
    );
    inv.datasets = datasets;
    inv
}

#[test]
fn one_leg_per_timestamp_column_grouped_by_host() {
    let sql = render_coverage(&inventory(vec![dataset(
        "mftriage_mft",
        "MFTriage",
        "_triage_host",
        &["Created0x10", "LastModified0x10"],
        true,
    )]));
    assert!(sql.contains(&format!("CREATE OR REPLACE VIEW {COVERAGE_VIEW} AS")));
    assert_eq!(
        sql.matches("FROM \"mftriage_mft\" GROUP BY \"_triage_host\"")
            .count(),
        2
    );
    assert!(sql.contains("'Created0x10' AS ts_column"));
    assert!(sql.contains("min(TRY_CAST(\"LastModified0x10\" AS TIMESTAMP))"));
}

#[test]
fn a_dataset_without_timestamps_reports_rows_only() {
    let sql = render_coverage(&inventory(vec![dataset(
        "x_v",
        "X",
        "_triage_host",
        &[],
        true,
    )]));
    assert!(sql.contains("NULL::VARCHAR AS ts_column"));
    assert!(sql.contains("count(*)::BIGINT AS row_count"));
}

#[test]
fn a_dataset_with_no_included_file_is_skipped() {
    let sql = render_coverage(&inventory(vec![dataset(
        "x_v",
        "X",
        "_triage_host",
        &["T"],
        false,
    )]));
    assert!(!sql.contains("\"x_v\""));
    assert!(
        sql.contains("WHERE false"),
        "an empty coverage view still loads: {sql}"
    );
}

#[test]
fn suffixed_host_column_is_grouped_on() {
    let sql = render_coverage(&inventory(vec![dataset(
        "x_v",
        "X",
        "_triage_host_1",
        &["T"],
        true,
    )]));
    assert!(sql.contains("GROUP BY \"_triage_host_1\""));
}

#[test]
fn hayabusa_timeline_timestamp_is_covered_though_untyped() {
    let mut d = dataset(
        "ext_hayabusa_csv_timeline",
        "ext_hayabusa-csv",
        "_triage_host",
        &[],
        true,
    );
    d.dataset_id = "timeline".into();
    d.columns = vec!["Timestamp".into(), "RuleTitle".into()];
    let sql = render_coverage(&inventory(vec![d]));
    assert!(sql.contains("'Timestamp' AS ts_column"));
    assert!(sql.contains("'utc' AS time_semantics"));
}

#[test]
fn a_generation_with_a_newline_cannot_escape_its_comment() {
    let mut inv = inventory(vec![]);
    inv.generation = "RUN1\nDROP VIEW x;".into();
    let sql = render_coverage(&inv);
    assert!(
        !sql.lines().any(|l| l.trim_start().starts_with("DROP")),
        "{sql}"
    );
}
