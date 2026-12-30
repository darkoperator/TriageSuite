//! Case format 5: the storage of the agent's review items. A format-4 case
//! (`Case::create_at_format_4`, step 4's tables made by the upgrade chain)
//! is upgraded in place, through format 5, when opened to change it:
//! proposals (`ox.proposal`), mark batches (`ox.agent_batch`), a mark's
//! `batch_id` and the `agent_reason` of entries and records. The `1 → 6`
//! chain is one transaction.
//!
//! Case format 6: `ox.row_state` reads a stored `malicious` mark as
//! `malicious_flagged` (what it derives is tested in `derived_marks.rs`). A
//! format-5 case (`Case::create_at_format_5`) is upgraded in place with its
//! marks unchanged.

mod common;

use common::{agent, analyst, n};
use oxl_engine::Outcome;
use oxl_engine::{
    history, load_run, mark_suspicious, marks, promote_rows, upsert_account, upsert_host,
    upsert_ioc, AccountSpec, Case, HostSpec, IocSpec, IocType,
};
use std::path::Path;

const SCHEMA_V1: &str = include_str!("fixtures/schema_v1.sql");

/// The tables format 5 adds, each with its columns in name order.
const NEW_TABLES: [(&str, &[&str]); 2] = [
    (
        "agent_batch",
        &[
            "created_at",
            "created_by",
            "decided_at",
            "decided_by",
            "id",
            "kind",
            "reason",
            "rows",
            "state",
        ],
    ),
    (
        "proposal",
        &[
            "after_json",
            "before_json",
            "created_at",
            "created_by",
            "decided_at",
            "decided_by",
            "id",
            "kind",
            "reason",
            "state",
            "target_id",
            "target_kind",
        ],
    ),
];

/// The columns format 5 adds to tables of earlier formats.
const NEW_COLUMNS: [(&str, &str); 5] = [
    ("row_mark", "batch_id"),
    ("entry", "agent_reason"),
    ("host", "agent_reason"),
    ("account", "agent_reason"),
    ("ioc", "agent_reason"),
];

/// The sequences format 5 adds.
const NEW_SEQUENCES: [&str; 2] = ["batch_seq", "proposal_seq"];

/// A scalar of the file at `path`, read with DuckDB alone.
fn raw_text(path: &Path, sql: &str) -> Option<String> {
    let conn = duckdb::Connection::open(path).unwrap();
    conn.query_row(sql, [], |r| r.get(0)).ok()
}

/// Every table, view and sequence in schema `ox`, by kind and name.
fn ox_objects(path: &Path) -> Vec<String> {
    let conn = duckdb::Connection::open(path).unwrap();
    conn.prepare(
        "SELECT 'table ' || table_name FROM duckdb_tables() WHERE schema_name = 'ox' \
         UNION ALL SELECT 'view ' || view_name FROM duckdb_views() WHERE schema_name = 'ox' \
         UNION ALL SELECT 'sequence ' || sequence_name FROM duckdb_sequences() \
           WHERE schema_name = 'ox' \
         UNION ALL SELECT 'column ' || table_name || '.' || column_name FROM duckdb_columns() \
           WHERE schema_name = 'ox' \
         ORDER BY 1",
    )
    .unwrap()
    .query_map([], |r| r.get(0))
    .unwrap()
    .collect::<Result<_, _>>()
    .unwrap()
}

/// The comment on column `table.column` of schema `ox`: `None` when the
/// column does not exist, `Some("")` when it has no comment.
fn column_comment(case: &Case, table: &str, column: &str) -> Option<String> {
    case.scalar_text(&format!(
        "SELECT coalesce(max(comment), '') FROM duckdb_columns() \
         WHERE schema_name = 'ox' AND table_name = '{table}' AND column_name = '{column}' \
         HAVING count(*) > 0"
    ))
    .ok()
    .flatten()
}

/// A format-4 case at `dir/v4.case.duckdb` as step 4 left one: two runs
/// loaded, three rows marked suspicious, an entry promoted by an agent and
/// one by the analyst, and a host, an account and an IOC record. Closed
/// again; returns its path.
fn step4_case(dir: &Path) -> std::path::PathBuf {
    let path = dir.join("v4.case.duckdb");
    let mut case = Case::create_at_format_4(&path, "IR-1", &analyst()).unwrap();
    assert_eq!(case.format(), 4);
    load_run(
        &mut case,
        &oxl_fixtures::two_hosts(&dir.join("a")),
        &analyst(),
    )
    .unwrap();
    load_run(
        &mut case,
        &oxl_fixtures::rerun_ws01_events(&dir.join("b")),
        &analyst(),
    )
    .unwrap();
    let rows: Vec<i64> = (0..3)
        .map(|k| {
            n(
                &case,
                &format!(
                    "SELECT _ox_row FROM petriage_timeline ORDER BY _ox_row LIMIT 1 OFFSET {k}"
                ),
            )
        })
        .collect();
    for row in &rows {
        assert!(mark_suspicious(&mut case, &[*row], &analyst()).unwrap()[0].done);
    }
    let event = |k: i64| {
        n(
            &case,
            &format!("SELECT _ox_row FROM evtxtriage_events ORDER BY _ox_row LIMIT 1 OFFSET {k}"),
        )
    };
    let (first, second) = (event(0), event(1));
    assert!(promote_rows(&mut case, &[first], &agent(), None).unwrap()[0].created);
    assert!(promote_rows(&mut case, &[second], &analyst(), None).unwrap()[0].created);
    upsert_host(
        &mut case,
        &HostSpec {
            name: "WS01".into(),
            ..Default::default()
        },
        &agent(),
        None,
    )
    .and_then(Outcome::applied)
    .unwrap();
    upsert_account(
        &mut case,
        &AccountSpec {
            name: "svc_backup".into(),
            domain: Some("acme".into()),
            ..Default::default()
        },
        &analyst(),
        None,
    )
    .and_then(Outcome::applied)
    .unwrap();
    upsert_ioc(
        &mut case,
        &IocSpec {
            id: None,
            ioc_type: IocType::Ip,
            value: "203.0.113.7".into(),
            tool: None,
            attack_ids: Vec::new(),
            note: String::new(),
        },
        &agent(),
        None,
    )
    .and_then(Outcome::applied)
    .unwrap();
    path
}

/// A format-4 case with two runs loaded, marks, entries and records opens
/// as format 6: no proposal and no batch, every mark it had without a
/// batch, every entry and record it had without an agent's reason, and a
/// `case_upgrade` history row from 4 to 5, then one from 5 to 6.
#[test]
fn a_format_4_case_upgrades_to_5() {
    let d = oxl_fixtures::tempdir().unwrap();
    let path = step4_case(d.path());
    let history_before = raw_text(&path, "SELECT CAST(count(*) AS VARCHAR) FROM ox.history");
    // Read-only, it is read as it is, and has none of format 5.
    let read = Case::open_read_only(&path).unwrap();
    assert_eq!(read.format(), 4);
    drop(read);
    assert!(!ox_objects(&path).iter().any(|o| o.contains("proposal")
        || o.contains("agent_batch")
        || o.contains("agent_reason")
        || o.contains("batch_id")));

    let case = Case::open(&path).unwrap();
    assert_eq!(case.format(), 7);
    assert_eq!(case.info().unwrap().format, 7);
    assert_eq!(n(&case, "SELECT count(*) FROM ox.proposal"), 0);
    assert_eq!(n(&case, "SELECT count(*) FROM ox.agent_batch"), 0);
    assert_eq!(n(&case, "SELECT count(*) FROM ox.row_mark"), 3);
    assert_eq!(
        n(
            &case,
            "SELECT count(*) FROM ox.row_mark WHERE batch_id IS NOT NULL"
        ),
        0
    );
    for table in ["entry", "host", "account", "ioc"] {
        assert!(
            n(&case, &format!("SELECT count(*) FROM ox.{table}")) > 0,
            "{table}"
        );
        assert_eq!(
            n(
                &case,
                &format!("SELECT count(*) FROM ox.{table} WHERE agent_reason IS NOT NULL")
            ),
            0,
            "{table}"
        );
    }
    assert_eq!(n(&case, "SELECT count(*) FROM ox.entry"), 2);
    // The new sequences start at 1.
    assert_eq!(n(&case, "SELECT nextval('ox.proposal_seq')"), 1);
    assert_eq!(n(&case, "SELECT nextval('ox.batch_seq')"), 1);
    let id = case.case_id().unwrap();
    let upgrades = history(&case, Some("case"), None, 50, 0).unwrap().items;
    assert_eq!(
        upgrades
            .iter()
            .map(|u| (
                u.action.as_str(),
                u.target_id.as_str(),
                u.before.clone(),
                u.after.clone()
            ))
            .collect::<Vec<_>>(),
        [
            (
                "case_upgrade",
                id.as_str(),
                Some(serde_json::json!({ "format": 6 })),
                Some(serde_json::json!({ "format": 7 }))
            ),
            (
                "case_upgrade",
                id.as_str(),
                Some(serde_json::json!({ "format": 5 })),
                Some(serde_json::json!({ "format": 6 }))
            ),
            (
                "case_upgrade",
                id.as_str(),
                Some(serde_json::json!({ "format": 4 })),
                Some(serde_json::json!({ "format": 5 }))
            ),
        ]
    );
    drop(case);
    assert_eq!(
        raw_text(&path, "SELECT CAST(count(*) AS VARCHAR) FROM ox.history")
            .unwrap()
            .parse::<i64>()
            .unwrap(),
        history_before.unwrap().parse::<i64>().unwrap() + 3
    );
    // Opened again: already format 7, nothing more is done.
    let case = Case::open(&path).unwrap();
    assert_eq!(
        history(&case, Some("case"), None, 50, 0)
            .unwrap()
            .items
            .len(),
        3
    );
}

/// Make the history insert of the `n`th upgrade step from now fail, by
/// taking the id `ox.history_seq` will hand that step: the step's last
/// statement, so everything before it in the transaction has been done.
fn fault_history_step(path: &Path, n: i64) {
    let conn = duckdb::Connection::open(path).unwrap();
    let next: i64 = conn
        .query_row("SELECT nextval('ox.history_seq')", [], |r| r.get(0))
        .unwrap();
    conn.execute(
        "INSERT INTO ox.history VALUES (?, '2026-01-01T00:00:00.000000Z', 'analyst:x', \
         'case', 'x', 'fault', NULL, NULL)",
        [next + n],
    )
    .unwrap();
}

/// A step 1 case goes `1 → 2 → 3 → 4 → 5 → 6` in one transaction: a fault
/// in the `4 → 5` step, after its tables and columns and its format change,
/// leaves the file at format 1 with nothing of any later format; without
/// the fault the same case opens at format 6 with five `case_upgrade` rows.
#[test]
fn format_1_upgrades_through_to_6_in_one_transaction() {
    let d = oxl_fixtures::tempdir().unwrap();
    let path = d.path().join("v1.case.duckdb");
    let mut case = Case::create_at_format_1(&path, SCHEMA_V1, "IR-1", &analyst()).unwrap();
    load_run(
        &mut case,
        &oxl_fixtures::two_hosts(&d.path().join("a")),
        &analyst(),
    )
    .unwrap();
    let row = n(&case, "SELECT min(_ox_row) FROM petriage_timeline");
    assert!(mark_suspicious(&mut case, &[row], &analyst()).unwrap()[0].done);
    drop(case);

    // Steps 1 → 2, 2 → 3 and 3 → 4 take the next three ids; the fault is on
    // 4 → 5's.
    fault_history_step(&path, 4);
    let objects = ox_objects(&path);
    let history_before = raw_text(&path, "SELECT CAST(count(*) AS VARCHAR) FROM ox.history");
    let marks_before = raw_text(
        &path,
        "SELECT string_agg(CAST(m AS VARCHAR), ';' ORDER BY row_id) FROM ox.row_mark AS m",
    );
    let e = Case::open(&path).err().expect("the upgrade succeeded");
    assert_eq!(e.code(), "engine", "{e}");
    assert_eq!(
        raw_text(&path, "SELECT value FROM ox.meta WHERE key = 'format'").as_deref(),
        Some("1")
    );
    assert_eq!(ox_objects(&path), objects);
    assert!(!objects.iter().any(|o| o.contains("saved_view")
        || o.contains("entry")
        || o.contains("notebook")
        || o.contains("proposal")
        || o.contains("agent_batch")
        || o.contains("batch_id")));
    assert_eq!(
        raw_text(&path, "SELECT CAST(count(*) AS VARCHAR) FROM ox.history"),
        history_before
    );
    assert_eq!(
        raw_text(
            &path,
            "SELECT string_agg(CAST(m AS VARCHAR), ';' ORDER BY row_id) FROM ox.row_mark AS m",
        ),
        marks_before
    );

    // Without the fault, the same chain ends at format 6.
    {
        let conn = duckdb::Connection::open(&path).unwrap();
        conn.execute("DELETE FROM ox.history WHERE action = 'fault'", [])
            .unwrap();
    }
    let case = Case::open(&path).unwrap();
    assert_eq!(case.format(), 7);
    let steps: Vec<_> = history(&case, Some("case"), None, 50, 0)
        .unwrap()
        .items
        .iter()
        .map(|u| (u.before.clone(), u.after.clone()))
        .collect();
    let format = |n: u32| Some(serde_json::json!({ "format": n }));
    assert_eq!(
        steps,
        [
            (format(6), format(7)),
            (format(5), format(6)),
            (format(4), format(5)),
            (format(3), format(4)),
            (format(2), format(3)),
            (format(1), format(2)),
        ]
    );
    assert_eq!(
        n(
            &case,
            "SELECT count(*) FROM ox.row_mark WHERE batch_id IS NULL"
        ),
        1
    );
}

/// Every table, column and sequence format 5 adds is there, with a
/// comment, in a new case and in one upgraded from format 4; the comment
/// sweep over all of `ox` (`case_file.rs`) counts the two new tables.
#[test]
fn every_new_object_has_a_comment() {
    let d = oxl_fixtures::tempdir().unwrap();
    let fresh = oxl_fixtures::new_case(d.path());
    let from_4 = d.path().join("v4.case.duckdb");
    drop(Case::create_at_format_4(&from_4, "IR-1", &analyst()).unwrap());
    let upgraded = Case::open(&from_4).unwrap();
    assert_eq!(upgraded.format(), 7);
    for case in [&fresh, &upgraded] {
        for (table, columns) in NEW_TABLES {
            let comment = case
                .scalar_text(&format!(
                    "SELECT coalesce(max(comment), '') FROM duckdb_tables() \
                     WHERE schema_name = 'ox' AND table_name = '{table}'"
                ))
                .unwrap()
                .unwrap_or_default();
            assert!(!comment.trim().is_empty(), "no COMMENT on ox.{table}");
            let names: Vec<String> = case
                .scalar_text(&format!(
                    "SELECT string_agg(column_name, ',' ORDER BY column_name) \
                     FROM duckdb_columns() WHERE schema_name = 'ox' AND table_name = '{table}'"
                ))
                .unwrap()
                .unwrap_or_default()
                .split(',')
                .map(str::to_string)
                .collect();
            assert_eq!(names, *columns, "ox.{table}");
            for column in columns {
                let comment = column_comment(case, table, column)
                    .unwrap_or_else(|| panic!("no ox.{table}.{column}"));
                assert!(
                    !comment.trim().is_empty(),
                    "no COMMENT on ox.{table}.{column}"
                );
            }
        }
        for (table, column) in NEW_COLUMNS {
            let comment = column_comment(case, table, column)
                .unwrap_or_else(|| panic!("no ox.{table}.{column}"));
            assert!(
                !comment.trim().is_empty(),
                "no COMMENT on ox.{table}.{column}"
            );
        }
        for sequence in NEW_SEQUENCES {
            assert_eq!(
                n(
                    case,
                    &format!(
                        "SELECT count(*) FROM duckdb_sequences() \
                         WHERE schema_name = 'ox' AND sequence_name = '{sequence}'"
                    )
                ),
                1,
                "{sequence}"
            );
        }
    }
}

/// An agent may never upgrade the case: `Case::open_by` an agent refuses a
/// format-4 case once its format is read, naming the rule, and leaves it at
/// format 4 with its objects and its history; read-only, the agent reads it
/// as it is. An analyst's `open_by` upgrades it, and the agent's then opens
/// it.
#[test]
fn an_agent_cannot_upgrade_the_case() {
    let d = oxl_fixtures::tempdir().unwrap();
    let path = step4_case(d.path());
    let objects = ox_objects(&path);
    let history_before = raw_text(&path, "SELECT CAST(count(*) AS VARCHAR) FROM ox.history");

    let e = Case::open_by(&path, &agent())
        .err()
        .expect("an agent upgraded the case");
    assert_eq!(e.code(), "refused", "{e}");
    assert!(
        e.to_string()
            .contains("an agent may not upgrade the case: an analyst must open it"),
        "{e}"
    );
    assert_eq!(
        raw_text(&path, "SELECT value FROM ox.meta WHERE key = 'format'").as_deref(),
        Some("4")
    );
    assert_eq!(ox_objects(&path), objects);
    assert_eq!(
        raw_text(&path, "SELECT CAST(count(*) AS VARCHAR) FROM ox.history"),
        history_before
    );
    assert_eq!(Case::open_read_only(&path).unwrap().format(), 4);

    assert_eq!(Case::open_by(&path, &analyst()).unwrap().format(), 7);
    assert_eq!(Case::open_by(&path, &agent()).unwrap().format(), 7);
}

/// An upgrade's history rows name the analyst who opened the case, not the
/// operating system user: `open_by` with `--as analyst:examiner` records
/// the format-4 to 5 and 5 to 6 steps under `analyst:examiner`.
#[test]
fn an_upgrade_is_recorded_under_the_opening_analyst() {
    let d = oxl_fixtures::tempdir().unwrap();
    let path = step4_case(d.path());
    let examiner = oxl_engine::Actor::Analyst("examiner".into());
    let case = Case::open_by(&path, &examiner).unwrap();
    assert_eq!(case.format(), 7);
    let upgrades: Vec<(String, String)> = history(&case, Some("case"), None, 50, 0)
        .unwrap()
        .items
        .into_iter()
        .filter(|h| h.action == "case_upgrade")
        .map(|h| (h.action, h.by))
        .collect();
    assert_eq!(
        upgrades,
        [
            ("case_upgrade".to_string(), "analyst:examiner".to_string()),
            ("case_upgrade".to_string(), "analyst:examiner".to_string()),
            ("case_upgrade".to_string(), "analyst:examiner".to_string())
        ]
    );
}

/// A format-5 case at `dir/v5.case.duckdb` (`Case::create_at_format_5`):
/// the two-host run loaded and three rows marked suspicious. Closed again;
/// returns its path.
fn step5_case(dir: &Path) -> std::path::PathBuf {
    let path = dir.join("v5.case.duckdb");
    let mut case = Case::create_at_format_5(&path, "IR-1", &analyst()).unwrap();
    assert_eq!(case.format(), 5);
    load_run(
        &mut case,
        &oxl_fixtures::two_hosts(&dir.join("a")),
        &analyst(),
    )
    .unwrap();
    for k in 0..3 {
        let row = n(
            &case,
            &format!("SELECT _ox_row FROM petriage_timeline ORDER BY _ox_row LIMIT 1 OFFSET {k}"),
        );
        assert!(mark_suspicious(&mut case, &[row], &analyst()).unwrap()[0].done);
    }
    path
}

/// Format 6 changes only `ox.row_state` (a stored `malicious` mark reads
/// `malicious_flagged`): a format-5 case's Suspicious marks read the same
/// once it is upgraded, with one `case_upgrade` history row from 5 to 6.
#[test]
fn a_format_5_case_upgrades_to_6_with_marks_unchanged() {
    let d = oxl_fixtures::tempdir().unwrap();
    let path = step5_case(d.path());
    let listed = |case: &Case| {
        marks(case, None, 50, 0)
            .unwrap()
            .items
            .into_iter()
            .map(|m| (m.row_id, m.mark, m.marked_by, m.marked_at, m.active))
            .collect::<Vec<_>>()
    };
    let read = Case::open_read_only(&path).unwrap();
    assert_eq!(read.format(), 5);
    let before = listed(&read);
    assert_eq!(before.len(), 3);
    drop(read);

    let case = Case::open(&path).unwrap();
    assert_eq!(case.format(), 7);
    assert_eq!(case.info().unwrap().format, 7);
    assert_eq!(listed(&case), before);
    let id = case.case_id().unwrap();
    let upgrades = history(&case, Some("case"), None, 50, 0).unwrap().items;
    assert_eq!(
        upgrades
            .iter()
            .map(|u| (
                u.action.as_str(),
                u.target_id.as_str(),
                u.before.clone(),
                u.after.clone()
            ))
            .collect::<Vec<_>>(),
        [
            (
                "case_upgrade",
                id.as_str(),
                Some(serde_json::json!({ "format": 6 })),
                Some(serde_json::json!({ "format": 7 }))
            ),
            (
                "case_upgrade",
                id.as_str(),
                Some(serde_json::json!({ "format": 5 })),
                Some(serde_json::json!({ "format": 6 }))
            )
        ]
    );
}
