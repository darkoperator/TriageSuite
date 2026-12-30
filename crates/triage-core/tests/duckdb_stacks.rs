//! The stacks renderer and the JSON reader arm, as pure functions.
//!
//! Neither needs DuckDB: the renderers derive nothing the inventory does not
//! already state, which is the property that lets the shapes below be pinned
//! without a database. `duckdb_e2e.rs` proves the SQL actually loads.

use std::path::Path;
use triage_core::output::duckdb::build::{build, BuildRequest, ExternalOutputs, HostOutputs};
use triage_core::output::duckdb::inventory::DatasetReader;
use triage_core::output::duckdb::render::render_sql;
use triage_core::output::duckdb::stacks::render_stacks;

/// One JSONL line of Hayabusa timeline, in the exact shape Hayabusa 4.0.0
/// writes: `Details` an object, `EventID` and `RecordID` bare numbers.
fn timeline_line(event_id: i64, record_id: u64, rule: &str, level: &str, details: &str) -> String {
    format!(
        "{{ \"Timestamp\":\"2025-03-16T10:39:11.322471Z\",\"RuleTitle\":\"{rule}\",\
         \"Level\":\"{level}\",\"Computer\":\"HOST-A.example\",\"Channel\":\"Sec\",\
         \"EventID\":{event_id},\"RecordID\":{record_id},\"Details\":{details},\
         \"RuleID\":\"0f3b1343\" }}\n"
    )
}

fn write(root: &Path, rel: &str, body: &str) -> std::path::PathBuf {
    let path = root.join(rel);
    std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
    std::fs::write(&path, body).expect("write");
    path
}

fn external(tool: &str, path: std::path::PathBuf) -> ExternalOutputs {
    ExternalOutputs {
        tool: tool.to_string(),
        output_paths: vec![path],
    }
}

fn inventory_for(
    root: &Path,
    external: Vec<ExternalOutputs>,
) -> triage_core::output::duckdb::inventory::Inventory {
    let hosts = vec![HostOutputs {
        host: "HOST-A".to_string(),
        tools: Vec::new(),
        external,
    }];
    build(BuildRequest {
        run_id: "RUN1",
        generation: "RUN1-abc",
        generated_utc: "2026-09-21T12:00:00.0000000Z",
        out_root: root,
        hosts: &hosts,
    })
}

/// A JSONL external output used to be dropped with `external-not-csv`. It is
/// now a dataset, and its reader says so rather than the extension being
/// re-derived downstream.
#[test]
fn a_json_external_output_becomes_a_dataset() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = write(
        dir.path(),
        "H/EventLogs/timeline.jsonl",
        &timeline_line(1, 10, "Proc Exec", "info", "{\"Proc\":\"C:\\\\a.exe\"}"),
    );
    let inv = inventory_for(dir.path(), vec![external("hayabusa-json", path)]);

    let dataset = inv
        .datasets
        .iter()
        .find(|d| d.tool == "ext_hayabusa-json")
        .expect("the JSONL is a dataset");
    assert_eq!(dataset.reader, DatasetReader::ReadJsonAuto);
    assert_eq!(dataset.view, "ext_hayabusa_json_timeline");
    assert!(inv.inventory_only.is_empty(), "{:?}", inv.inventory_only);
    // The columns come from the object's keys, not from a CSV header parse,
    // which on a JSON line would have yielded one long garbage name.
    assert!(dataset.columns.contains(&"Details".to_string()));
    assert!(dataset.columns.contains(&"RecordID".to_string()));
}

/// Takajo's `ThreatHunting` is registered as a directory, so it has no
/// extension at all and must keep being inventoried rather than scanned --
/// the gate widened to JSON, it did not open.
#[test]
fn an_extensionless_external_output_is_still_inventory_only() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::create_dir_all(dir.path().join("H/ThreatHunting")).expect("mkdir");
    let inv = inventory_for(
        dir.path(),
        vec![external(
            "takajo-automagic",
            dir.path().join("H/ThreatHunting"),
        )],
    );
    assert!(inv.datasets.is_empty(), "{:?}", inv.datasets);
    assert_eq!(inv.inventory_only.len(), 1);
    assert_eq!(inv.inventory_only[0].reason, "external-not-viewable");
}

/// The JSON scan calls `read_json_auto`, never `read_csv`, and injects the
/// same four metadata columns the CSV path does -- a cross-host query over a
/// JSON dataset is only possible because of them.
#[test]
fn the_json_scan_calls_read_json_auto_and_injects_the_metadata_columns() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = write(
        dir.path(),
        "H/EventLogs/timeline.jsonl",
        &timeline_line(1, 10, "Proc Exec", "info", "{\"Proc\":\"C:\\\\a.exe\"}"),
    );
    let inv = inventory_for(dir.path(), vec![external("hayabusa-json", path)]);
    let sql = render_sql(&inv);

    assert!(sql.contains("read_json_auto(["), "{sql}");
    assert!(sql.contains("union_by_name=true"), "{sql}");
    // `all_varchar` would flatten `Details` to text and throw away the whole
    // reason for reading the JSONL.
    assert!(!sql.contains("all_varchar=true,\n"), "{sql}");
    for column in [
        "_triage_run_id",
        "_triage_host",
        "_triage_identity",
        "_triage_output_file",
    ] {
        assert!(sql.contains(&format!("AS \"{column}\"")), "{column}: {sql}");
    }
}

/// The common case: no Hayabusa, no file. DuckDB binds views eagerly, so an
/// empty or placeholder `stacks.sql` would be a file that fails to load.
#[test]
fn no_hayabusa_timeline_renders_no_stacks_at_all() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = write(dir.path(), "H/other.csv", "A,B\n1,2\n");
    let inv = inventory_for(dir.path(), vec![external("someothertool", path)]);
    assert!(!inv.datasets.is_empty(), "the CSV is still a dataset");
    assert!(render_stacks(&inv).is_none());
}

/// A timeline that does not carry the columns the stacks read is not a
/// timeline this renderer understands. Emitting anyway would produce SQL
/// that fails at `CREATE VIEW`, taking the whole `.read` with it.
#[test]
fn a_timeline_missing_a_required_column_renders_no_stacks() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = write(
        dir.path(),
        "H/EventLogs/timeline.jsonl",
        "{ \"Timestamp\":\"2025-03-16T10:39:11.322471Z\",\"EventID\":1 }\n",
    );
    let inv = inventory_for(dir.path(), vec![external("hayabusa-json", path)]);
    assert!(!inv.datasets.is_empty(), "the dataset itself still exists");
    assert!(render_stacks(&inv).is_none());
}

/// A dataset with no included file gets a comment from `render_sql` and no
/// view, so the stacks must not name it either.
#[test]
fn an_empty_timeline_file_renders_no_stacks() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = write(dir.path(), "H/EventLogs/timeline.jsonl", "");
    let inv = inventory_for(dir.path(), vec![external("hayabusa-json", path)]);
    assert!(render_stacks(&inv).is_none());
}

#[test]
fn a_hayabusa_timeline_renders_every_stack_view() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = write(
        dir.path(),
        "H/EventLogs/timeline.jsonl",
        &timeline_line(1, 10, "Proc Exec", "info", "{\"Proc\":\"C:\\\\a.exe\"}"),
    );
    let inv = inventory_for(dir.path(), vec![external("hayabusa-json", path)]);
    let sql = render_stacks(&inv).expect("stacks rendered");

    for view in [
        "stack_hayabusa_events",
        "stack_processes",
        "stack_services",
        "stack_logons_unfiltered",
        "stack_logons",
    ] {
        assert!(
            sql.contains(&format!("CREATE OR REPLACE VIEW {view} AS")),
            "{view} missing from:\n{sql}"
        );
    }
    // The base view reads the *typed* view that `views.sql` defines, not the
    // file, so a relocated collection needs no second regeneration.
    assert!(
        sql.contains("FROM \"ext_hayabusa_json_timeline\";"),
        "{sql}"
    );
    // Typed base, with the __text companion contract the rest of the view
    // layer documents.
    assert!(
        sql.contains("TRY_CAST(\"Timestamp\" AS TIMESTAMP) AS ts"),
        "{sql}"
    );
    assert!(sql.contains("AS ts__text"), "{sql}");
    assert!(
        sql.contains("TRY_CAST(\"RecordID\" AS UBIGINT) AS record_id"),
        "{sql}"
    );
    // The JSON source needs no Details unpacking.
    // The double cast is what makes a STRUCT-inferred Details and a
    // MAP-inferred one the same shape; see `details_expression`.
    assert!(
        sql.contains("map_entries(CAST(CAST(\"Details\" AS JSON) AS MAP(VARCHAR, JSON)))"),
        "{sql}"
    );
    assert!(!sql.contains("str_split"), "{sql}");
}

/// The CSV timeline is the fallback, and it is a real one: the same stack
/// views, over a `Details` unpacked from the packed `Key: value ¦ ...` form.
#[test]
fn a_csv_only_run_falls_back_to_the_packed_details() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = write(
        dir.path(),
        "H/EventLogs/timeline.csv",
        "Timestamp,RuleTitle,Level,Computer,Channel,EventID,RecordID,Details\n\
         2025-03-16T10:39:11.322471Z,Proc Exec,info,HOST-A,Sec,1,10,Proc: C:\\a.exe\n",
    );
    let inv = inventory_for(dir.path(), vec![external("hayabusa-csv", path)]);
    let sql = render_stacks(&inv).expect("stacks rendered");

    assert!(sql.contains("FROM \"ext_hayabusa_csv_timeline\";"), "{sql}");
    assert!(sql.contains("str_split"), "{sql}");
    assert!(!sql.contains("map_entries"), "{sql}");
}

/// Both timelines in one run is the default configuration, and the JSON one
/// wins: its `Details` is structured where the CSV's is a packed string that
/// a value containing the separator can forge a key in.
#[test]
fn the_json_timeline_is_preferred_over_the_csv_one() {
    let dir = tempfile::tempdir().expect("tempdir");
    let json = write(
        dir.path(),
        "H/EventLogs/timeline.jsonl",
        &timeline_line(1, 10, "Proc Exec", "info", "{\"Proc\":\"C:\\\\a.exe\"}"),
    );
    let csv = write(
        dir.path(),
        "H/EventLogs/timeline.csv",
        "Timestamp,RuleTitle,Level,Computer,Channel,EventID,RecordID,Details\n\
         2025-03-16T10:39:11.322471Z,Proc Exec,info,HOST-A,Sec,1,10,Proc: C:\\a.exe\n",
    );
    let inv = inventory_for(
        dir.path(),
        vec![
            external("hayabusa-csv", csv),
            external("hayabusa-json", json),
        ],
    );
    let sql = render_stacks(&inv).expect("stacks rendered");
    assert!(
        sql.contains("FROM \"ext_hayabusa_json_timeline\";"),
        "{sql}"
    );
}

/// Hayabusa's `verbose` profile adds MITRE and file columns. Extra columns
/// must not stop the stacks from rendering: only a missing required one may.
#[test]
fn a_verbose_profile_timeline_still_renders_stacks() {
    let dir = tempfile::tempdir().expect("tempdir");
    let line = "{ \"Timestamp\":\"2025-03-16T10:39:11.322471Z\",\"RuleTitle\":\"Proc Exec\",\
                \"Level\":\"info\",\"Computer\":\"HOST-A.example\",\"Channel\":\"Sec\",\
                \"EventID\":1,\"RecordID\":10,\"Details\":{\"Proc\":\"C:\\\\a.exe\"},\
                \"MitreTactics\":\"Exec\",\"MitreTags\":\"T1059\",\"OtherTags\":\"\",\
                \"RuleFile\":\"x.yml\",\"EvtxFile\":\"Security.evtx\",\"RuleID\":\"0f3b1343\" }\n";
    let path = write(dir.path(), "H/EventLogs/timeline.jsonl", line);
    let inv = inventory_for(dir.path(), vec![external("hayabusa-json", path)]);
    assert!(render_stacks(&inv).is_some());
}

/// Everything interpolated into a `--` comment is runtime data. A generation
/// string carrying a newline would end the comment and leave the rest of the
/// line as live SQL in a file an analyst runs against evidence.
#[test]
fn a_generation_with_a_newline_cannot_escape_its_comment() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = write(
        dir.path(),
        "H/EventLogs/timeline.jsonl",
        &timeline_line(1, 10, "Proc Exec", "info", "{\"Proc\":\"C:\\\\a.exe\"}"),
    );
    let hosts = vec![HostOutputs {
        host: "HOST-A".to_string(),
        tools: Vec::new(),
        external: vec![external("hayabusa-json", path)],
    }];
    let inv = build(BuildRequest {
        run_id: "RUN1",
        generation: "RUN1\nDROP TABLE evidence; --",
        generated_utc: "2026-09-21T12:00:00.0000000Z",
        out_root: dir.path(),
        hosts: &hosts,
    });
    let sql = render_stacks(&inv).expect("stacks rendered");
    assert!(
        sql.contains("-- generation: RUN1 DROP TABLE evidence; --"),
        "{sql}"
    );
    assert!(!sql.contains("RUN1\nDROP"), "{sql}");
}
