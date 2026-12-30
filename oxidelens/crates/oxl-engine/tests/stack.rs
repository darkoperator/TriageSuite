//! Stacking: values counted rarest-first with host counts.

mod common;

use common::{analyst, loaded, n};
use oxl_engine::{
    count_view, load_file, load_run, mark_suspicious, parse_filter, promote_rows, query_sql_on,
    sql_check, stack, stack_export, stack_open_chips, stack_sql, Chip, ChipOrigin, EngineError,
    FileOptions, GridQuery, GridState, SearchState, StackOrder, ValueKind, CELL_CAP,
    SQL_TIME_LIMIT,
};
use oxl_fixtures::{empty_dataset, loose_fw_csv, new_case};
use std::sync::atomic::AtomicBool;

const EVENTS: &str = "evtxtriage_events";

fn q(relation: &str) -> GridQuery {
    GridQuery {
        relation: relation.into(),
        ..Default::default()
    }
}

fn s(names: &[&str]) -> Vec<String> {
    names.iter().map(|n| n.to_string()).collect()
}

#[test]
fn long_keys_are_clipped_in_groups_and_stacks() {
    let d = oxl_fixtures::tempdir().unwrap();
    let mut case = new_case(d.path());
    let long = "k".repeat(5_000);
    let p = d.path().join("long.csv");
    std::fs::write(&p, format!("a,b\n{long},1\n{long},2\nshort,3\n")).unwrap();
    load_file(&mut case, &p, FileOptions::default(), None, &analyst()).unwrap();
    let by = s(&["a"]);

    let g = oxl_engine::groups(&case, &q("long_csv"), &by, &[], 50, 0).unwrap();
    let top = &g.items[0];
    assert_eq!(top.count, 2);
    assert_eq!(
        top.key.as_deref().map(|k| k.chars().count()),
        Some(CELL_CAP)
    );
    assert!(top.key_clipped);
    assert!(!g.items[1].key_clipped);
    // The full key stays with the engine's caller and still selects the
    // group; the clipped text alone is a different key and selects nothing.
    assert_eq!(top.full_key.as_deref(), Some(long.as_str()));
    let full = vec![top.full_key.clone()];
    assert_eq!(
        oxl_engine::count(&case, &oxl_engine::group_filter(&q("long_csv"), &by, &full)).unwrap(),
        2
    );
    let clipped = vec![top.key.clone()];
    assert_eq!(
        oxl_engine::count(
            &case,
            &oxl_engine::group_filter(&q("long_csv"), &by, &clipped)
        )
        .unwrap(),
        0
    );
    // Serialised, a row carries the clipped key only.
    let json = serde_json::to_value(top).unwrap();
    assert!(json.get("full_key").is_none(), "{json}");

    let st = stack(
        &case,
        &q("long_csv"),
        &by,
        StackOrder::Commonest,
        50,
        0,
        "UTC",
    )
    .unwrap();
    assert!(st.cells_clipped);
    assert_eq!(
        st.rows[0].values[0].as_deref().map(|v| v.chars().count()),
        Some(CELL_CAP)
    );
    assert_eq!(st.rows[1].values[0].as_deref(), Some("short"));
    let short = stack(
        &case,
        &q("long_csv"),
        &s(&["b"]),
        StackOrder::Commonest,
        50,
        0,
        "UTC",
    )
    .unwrap();
    assert!(!short.cells_clipped);
}

#[test]
fn rarest_first_with_host_counts() {
    let (_d, case) = loaded();
    let st = stack(
        &case,
        &q("petriage_timeline"),
        &s(&["ExecutableName"]),
        StackOrder::Rarest,
        50,
        0,
        "UTC",
    )
    .unwrap();
    assert_eq!((st.hosts_total, st.distinct, st.rows_counted), (2, 4, 5));
    assert!(!st.truncated);
    assert_eq!(
        st.rows
            .iter()
            .map(|r| (r.values[0].clone().unwrap(), r.count, r.hosts))
            .collect::<Vec<_>>(),
        [
            ("RCLONE.EXE".to_string(), 1, 1),
            ("SVCH0ST.EXE".to_string(), 1, 1),
            ("WEVTUTIL.EXE".to_string(), 1, 1),
            ("CHROME.EXE".to_string(), 2, 2)
        ]
    );
    assert_eq!(
        (st.rows[3].first.as_deref(), st.rows[3].last.as_deref()),
        (
            Some("2026-01-03T08:00:00.000000Z"),
            Some("2026-01-04T09:00:00.000000Z")
        )
    );
}

#[test]
fn commonest_first_and_two_columns() {
    let (_d, case) = loaded();
    let c = stack(
        &case,
        &q("petriage_timeline"),
        &s(&["ExecutableName"]),
        StackOrder::Commonest,
        50,
        0,
        "UTC",
    )
    .unwrap();
    assert_eq!(c.rows[0].values[0].as_deref(), Some("CHROME.EXE"));
    assert_eq!(c.rows[1].values[0].as_deref(), Some("RCLONE.EXE"));

    let two = stack(
        &case,
        &q("evtxtriage_events"),
        &s(&["Channel", "EventId"]),
        StackOrder::Rarest,
        50,
        0,
        "UTC",
    )
    .unwrap();
    assert_eq!(two.distinct, 7);
    assert_eq!(two.rows[0].count, 1);
    assert_eq!(two.rows[0].values.len(), 2);
    assert_eq!(
        two.rows.iter().map(|r| r.count).sum::<u64>(),
        two.rows_counted
    );
}

#[test]
fn a_stack_respects_the_query_filter_and_paging() {
    let (_d, case) = loaded();
    let mut query = q("petriage_timeline");
    query.hosts = vec!["WS01".into()];
    let by = s(&["ExecutableName"]);
    let all = stack(&case, &query, &by, StackOrder::Rarest, 50, 0, "UTC").unwrap();
    assert_eq!((all.distinct, all.hosts_total), (4, 1));
    assert!(all.rows.iter().all(|r| r.hosts == 1));

    let page = stack(&case, &query, &by, StackOrder::Rarest, 2, 0, "UTC").unwrap();
    assert_eq!(page.rows.len(), 2);
    assert!(page.truncated);
    // The totals describe the whole stack, not the page.
    assert_eq!((page.distinct, page.rows_counted), (4, 4));
    let rest = stack(&case, &query, &by, StackOrder::Rarest, 2, 2, "UTC").unwrap();
    assert_eq!(rest.rows.len(), 2);
    assert!(!rest.truncated);
}

#[test]
fn marks_and_empty_values_are_counted() {
    let (_d, mut case) = loaded();
    let chrome = n(
        &case,
        "select _ox_row from petriage_timeline where \"ExecutableName\" = 'CHROME.EXE' \
         order by _ox_row limit 1",
    );
    assert!(mark_suspicious(&mut case, &[chrome], &analyst()).unwrap()[0].done);
    let st = stack(
        &case,
        &q("petriage_timeline"),
        &s(&["ExecutableName"]),
        StackOrder::Commonest,
        50,
        0,
        "UTC",
    )
    .unwrap();
    assert_eq!(st.rows[0].values[0].as_deref(), Some("CHROME.EXE"));
    assert_eq!(st.rows[0].suspicious, 1);
    assert_eq!(st.rows[1].suspicious, 0);

    // Empty cells stack as one absent value.
    let r = stack(
        &case,
        &q("evtxtriage_events"),
        &s(&["RemoteHost"]),
        StackOrder::Commonest,
        50,
        0,
        "UTC",
    )
    .unwrap();
    let absent = r.rows.iter().find(|r| r.values[0].is_none()).unwrap();
    assert_eq!(absent.count, 5);
    assert_eq!(r.rows_counted, 11);
}

#[test]
fn no_host_column_and_empty_inputs() {
    let d = oxl_fixtures::tempdir().unwrap();
    let mut case = new_case(d.path());
    let fw = loose_fw_csv(d.path());
    let report = load_file(&mut case, &fw, FileOptions::default(), None, &analyst()).unwrap();
    let rel = report.relations[0].name.clone();
    let st = stack(
        &case,
        &q(&rel),
        &s(&["action"]),
        StackOrder::Commonest,
        50,
        0,
        "UTC",
    )
    .unwrap();
    assert_eq!(st.hosts_total, 0);
    assert_eq!(
        st.rows
            .iter()
            .map(|r| (r.values[0].clone().unwrap(), r.count, r.hosts))
            .collect::<Vec<_>>(),
        [("allow".to_string(), 2, 0), ("deny".to_string(), 1, 0)]
    );

    let d2 = oxl_fixtures::tempdir().unwrap();
    let mut case2 = new_case(d2.path());
    load_run(&mut case2, &empty_dataset(d2.path()), &analyst()).unwrap();
    let e = stack(
        &case2,
        &q("rbtriage_main"),
        &s(&["FileName"]),
        StackOrder::Rarest,
        50,
        0,
        "UTC",
    )
    .unwrap();
    assert!(e.rows.is_empty());
    assert_eq!((e.distinct, e.rows_counted, e.hosts_total), (0, 0, 0));
    assert!(!e.truncated);
}

#[test]
fn bad_arguments_are_invalid() {
    let (_d, case) = loaded();
    let none: Vec<String> = vec![];
    let five = s(&["Channel", "EventId", "Computer", "UserName", "RemoteHost"]);
    for by in [none, five] {
        let e = stack(
            &case,
            &q("evtxtriage_events"),
            &by,
            StackOrder::Rarest,
            50,
            0,
            "UTC",
        )
        .unwrap_err();
        assert!(matches!(e, EngineError::Invalid(_)), "{e}");
    }
    let e = stack(
        &case,
        &q("evtxtriage_events"),
        &s(&["Nope"]),
        StackOrder::Rarest,
        50,
        0,
        "UTC",
    )
    .unwrap_err();
    assert!(matches!(e, EngineError::NotFound(_)), "{e}");
}

#[test]
fn a_filter_that_excludes_every_row_gives_an_empty_stack() {
    let (_d, case) = loaded();
    let mut query = q("petriage_timeline");
    // An unknown host is `not_found` now; a filter is what excludes rows.
    query.filter = Some(
        oxl_engine::parse_filter(
            r#"{"column":"ExecutableName","op":"eq","value":"no-such-program.exe"}"#,
        )
        .unwrap(),
    );
    let st = stack(
        &case,
        &query,
        &s(&["ExecutableName"]),
        StackOrder::Rarest,
        50,
        0,
        "UTC",
    )
    .unwrap();
    assert!(st.rows.is_empty());
    assert_eq!(
        (st.distinct, st.rows_counted, st.hosts_total, st.truncated),
        (0, 0, 0, false)
    );
}

/// A host cell that is empty is no host, as a group key's empty cell is no
/// value: it does not count as one more host.
#[test]
fn stack_counts_an_empty_host_as_no_host() {
    let d = oxl_fixtures::tempdir().unwrap();
    let run = oxl_fixtures::two_hosts(&d.path().join("a"));
    let copy = d.path().join("b");
    common::copy_tree(&run, &copy);
    // The Hayabusa file a second time, as a host with an empty name.
    let path = copy.join("duckdb").join("datasets.json");
    let mut json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let hayabusa = json["datasets"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|ds| ds["view"] == "ext_hayabusa_csv_timeline")
        .unwrap();
    let mut blank = hayabusa["files"][0].clone();
    blank["host"] = "".into();
    hayabusa["files"].as_array_mut().unwrap().push(blank);
    std::fs::write(&path, serde_json::to_string_pretty(&json).unwrap()).unwrap();

    let mut case = new_case(d.path());
    load_run(&mut case, &copy, &analyst()).unwrap();
    assert_eq!(
        n(
            &case,
            "select count(distinct _triage_host) from ext_hayabusa_csv_timeline"
        ),
        2
    );
    let st = stack(
        &case,
        &q("ext_hayabusa_csv_timeline"),
        &s(&["RuleTitle"]),
        StackOrder::Rarest,
        50,
        0,
        "UTC",
    )
    .unwrap();
    assert_eq!(st.hosts_total, 1);
    assert!(!st.rows.is_empty());
    for row in &st.rows {
        assert_eq!((row.count, row.hosts), (2, 1), "{row:?}");
    }
}

/// An empty cell in one column of a pair is that column's absent value and
/// nothing else: ("x", empty) and (empty, "x") are two combinations, not one,
/// and neither merges with a pair that is empty in both.
#[test]
fn multi_column_stack_keeps_empty_cells_apart() {
    let d = oxl_fixtures::tempdir().unwrap();
    let mut case = new_case(d.path());
    let p = d.path().join("gaps.csv");
    std::fs::write(&p, "a,b\nx,\nx,\n,x\n,\n,\nx,x\ny,\n").unwrap();
    load_file(&mut case, &p, FileOptions::default(), None, &analyst()).unwrap();
    let st = stack(
        &case,
        &q("gaps_csv"),
        &s(&["a", "b"]),
        StackOrder::Commonest,
        50,
        0,
        "UTC",
    )
    .unwrap();
    let got: Vec<(Vec<Option<&str>>, u64)> = st
        .rows
        .iter()
        .map(|r| (r.values.iter().map(|v| v.as_deref()).collect(), r.count))
        .collect();
    // Count descending, ties by the first column then the second, absent last.
    assert_eq!(
        got,
        vec![
            (vec![Some("x"), None], 2),
            (vec![None, None], 2),
            (vec![Some("x"), Some("x")], 1),
            (vec![Some("y"), None], 1),
            (vec![None, Some("x")], 1),
        ]
    );
    assert_eq!((st.distinct, st.rows_counted), (5, 7));
}

fn grid(relation: &str) -> GridState {
    GridState {
        relation: relation.into(),
        chips: Vec::new(),
        search: SearchState::default(),
        hosts: Vec::new(),
        sort: Vec::new(),
        columns: None,
        highlight: Vec::new(),
    }
}

fn chip(id: &str, filter: serde_json::Value) -> Chip {
    Chip {
        id: id.into(),
        label: id.into(),
        enabled: true,
        origin: ChipOrigin::Advanced,
        filter: parse_filter(&filter.to_string()).unwrap(),
    }
}

/// A case of its own holding `csv` loaded as `<name>.csv` (relation
/// `<name>_csv`), with the `column` cell of every row whose `id` cell is
/// in `blank` set to the empty string. A CSV file reads an empty field as
/// NULL, so the empty string is written into the loaded table by hand, with
/// the case closed: the case's own table, never a source file.
fn csv_case(
    name: &str,
    csv: &str,
    column: &str,
    blank: &[&str],
) -> (oxl_fixtures::TempDir, oxl_engine::Case) {
    let d = oxl_fixtures::tempdir().unwrap();
    let mut case = new_case(d.path());
    let p = d.path().join(format!("{name}.csv"));
    std::fs::write(&p, csv).unwrap();
    load_file(&mut case, &p, FileOptions::default(), None, &analyst()).unwrap();
    if blank.is_empty() {
        return (d, case);
    }
    let path = case.path().to_path_buf();
    drop(case);
    {
        let conn = duckdb::Connection::open(&path).unwrap();
        let (schema, table): (String, String) = conn
            .query_row(
                "SELECT schema_name, table_name FROM duckdb_tables() \
                 WHERE schema_name LIKE 'src_%'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        let ids: Vec<String> = blank.iter().map(|b| format!("'{b}'")).collect();
        let changed = conn
            .execute(
                &format!(
                    "UPDATE \"{schema}\".\"{table}\" SET \"{column}\" = '' WHERE id IN ({})",
                    ids.join(", ")
                ),
                [],
            )
            .unwrap();
        assert_eq!(changed, blank.len());
    }
    (d, oxl_engine::Case::open(&path).unwrap())
}

/// A cancel flag nothing sets.
fn go() -> AtomicBool {
    AtomicBool::new(false)
}

/// `case` reopened with the `column` cell of each `(id, value)` row set to
/// `value`, bound, written into the loaded table with the case closed (the
/// case's own table, never a source file), for values a CSV cannot carry.
fn set_cells(case: oxl_engine::Case, column: &str, cells: &[(String, &str)]) -> oxl_engine::Case {
    let path = case.path().to_path_buf();
    drop(case);
    {
        let conn = duckdb::Connection::open(&path).unwrap();
        let (schema, table): (String, String) = conn
            .query_row(
                "SELECT schema_name, table_name FROM duckdb_tables() \
                 WHERE schema_name LIKE 'src_%'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        for (id, value) in cells {
            let changed = conn
                .execute(
                    &format!("UPDATE \"{schema}\".\"{table}\" SET \"{column}\" = ? WHERE id = ?"),
                    duckdb::params![value, id],
                )
                .unwrap();
            assert_eq!(changed, 1, "{id}");
        }
    }
    oxl_engine::Case::open(&path).unwrap()
}

/// Review Focus 4: a NULL cell and an empty one are two values of a stack,
/// each said apart in `values_shown`; a cell whose text is "(null)" is
/// shown as written, and `values` tells it from NULL.
#[test]
fn stack_keeps_null_and_empty_apart() {
    let (_d, case) = csv_case(
        "gaps",
        "id,a\n1,x\n2,x\n3,x\n4,\n5,\n6,(null)\n7,\n8,(empty)\n",
        "a",
        &["1", "2"],
    );
    let st = stack(
        &case,
        &q("gaps_csv"),
        &s(&["a"]),
        StackOrder::Commonest,
        50,
        0,
        "UTC",
    )
    .unwrap();
    let got: Vec<(Option<&str>, ValueKind, u64)> = st
        .rows
        .iter()
        .map(|r| (r.values[0].as_deref(), r.kinds[0], r.count))
        .collect();
    // Count descending, ties by the value ascending with NULL last. The
    // texts "(empty)" and "(null)" are text: their kind, not their text, is
    // what sets them apart from the empty string and NULL.
    assert_eq!(
        got,
        [
            (None, ValueKind::Null, 3),
            (Some(""), ValueKind::Empty, 2),
            (Some("(empty)"), ValueKind::Text, 1),
            (Some("(null)"), ValueKind::Text, 1),
            (Some("x"), ValueKind::Text, 1),
        ]
    );
    // Nothing else is sent to draw a label from (ruling R-8b).
    let json = serde_json::to_value(&st.rows[2]).unwrap();
    assert!(json.get("values_shown").is_none(), "{json}");
    let json = serde_json::to_value(&st.rows[0]).unwrap();
    assert_eq!(json["kinds"], serde_json::json!(["null"]));
    let json = serde_json::to_value(&st.rows[1]).unwrap();
    assert_eq!(json["kinds"], serde_json::json!(["empty"]));
    assert_eq!((st.distinct, st.rows_counted), (5, 8));
}

/// Each value's rows by the mark `ox.row_state` gives them, one count per
/// state, each told apart: the oracle is the grid's own `_mark` filter over
/// the value's rows.
#[test]
fn stack_counts_marks_per_value() {
    let (_d, mut case) = loaded();
    let failed = n(
        &case,
        "select _ox_row from evtxtriage_events where MapDescription = 'Failed logon'",
    );
    let share = n(
        &case,
        "select _ox_row from evtxtriage_events where MapDescription = 'Network share accessed'",
    );
    let rclone = n(
        &case,
        "select _ox_row from evtxtriage_events \
         where PayloadData1 = 'rclone.exe' and _triage_host = 'WS01'",
    );
    // An analyst's M is malicious, an agent's agent_malicious, an S suspicious.
    assert!(promote_rows(&mut case, &[failed], &analyst(), None).unwrap()[0].created);
    assert!(promote_rows(&mut case, &[share], &common::agent(), None).unwrap()[0].created);
    assert!(mark_suspicious(&mut case, &[rclone], &analyst()).unwrap()[0].done);

    let by = s(&["MapDescription"]);
    let st = stack(&case, &q(EVENTS), &by, StackOrder::Commonest, 50, 0, "UTC").unwrap();
    let marked = |value: &Option<String>, mark: &str| {
        let mut leaves = vec![serde_json::json!({"column": "_mark", "op": "eq", "value": mark})];
        leaves.push(match value {
            Some(v) => serde_json::json!({"column": "MapDescription", "op": "eq",
                                          "value": v, "case_sensitive": true}),
            None => serde_json::json!({"column": "MapDescription", "op": "is_empty"}),
        });
        let query = GridQuery {
            filter: Some(parse_filter(&serde_json::json!({ "and": leaves }).to_string()).unwrap()),
            ..q(EVENTS)
        };
        oxl_engine::count(&case, &query).unwrap()
    };
    let mut totals = [0u64; 3];
    for row in &st.rows {
        let v = &row.values[0];
        let m = &row.marks;
        assert_eq!(
            [m.suspicious, m.malicious, m.agent_malicious],
            [
                marked(v, "suspicious"),
                marked(v, "malicious"),
                marked(v, "agent_malicious")
            ],
            "{v:?}"
        );
        assert_eq!(m.malicious_flagged, 0, "{v:?}");
        assert_eq!(
            row.suspicious,
            m.suspicious + m.malicious + m.malicious_flagged + m.agent_malicious
        );
        totals[0] += m.suspicious;
        totals[1] += m.malicious;
        totals[2] += m.agent_malicious;
    }
    assert_eq!(totals, [1, 1, 1]);
    let of = |d: &str| {
        st.rows
            .iter()
            .find(|r| r.values[0].as_deref() == Some(d))
            .unwrap()
            .marks
    };
    assert_eq!(of("Failed logon").malicious, 1);
    assert_eq!(of("Network share accessed").agent_malicious, 1);
}

/// A row with a stored `malicious` mark (format 6) is counted as
/// `malicious_flagged`, apart from a Malicious row on the Timeline, and is
/// in the stack row's any-mark total; a flag over an agent's entry counts
/// as flagged, not as Agent: malicious. The oracle is the `_mark` filter.
/// The flag is stored by SQL: there is no write path for it yet.
#[test]
fn stack_counts_malicious_flagged_rows() {
    let (_d, mut case) = loaded();
    let failed = n(
        &case,
        "select _ox_row from evtxtriage_events where MapDescription = 'Failed logon'",
    );
    let share = n(
        &case,
        "select _ox_row from evtxtriage_events where MapDescription = 'Network share accessed'",
    );
    let rclone = n(
        &case,
        "select _ox_row from evtxtriage_events \
         where PayloadData1 = 'rclone.exe' and _triage_host = 'WS01'",
    );
    let rclone_description = case
        .scalar_text(&format!(
            "select MapDescription from evtxtriage_events where _ox_row = {rclone}"
        ))
        .unwrap();
    assert!(promote_rows(&mut case, &[failed], &analyst(), None).unwrap()[0].created);
    assert!(promote_rows(&mut case, &[share], &common::agent(), None).unwrap()[0].created);
    let path = case.path().to_path_buf();
    drop(case);
    {
        let conn = duckdb::Connection::open(&path).unwrap();
        for row in [share, rclone] {
            conn.execute(
                "INSERT INTO ox.row_mark (row_id, mark, marked_by, marked_at) \
                 VALUES (?, 'malicious', 'analyst:tester', '2026-01-01T00:00:00.000000Z')",
                [row],
            )
            .unwrap();
        }
    }
    let case = oxl_engine::Case::open(&path).unwrap();
    let only_flagged = GridQuery {
        filter: Some(
            parse_filter(r#"{"column": "_mark", "op": "eq", "value": "malicious_flagged"}"#)
                .unwrap(),
        ),
        ..q(EVENTS)
    };
    assert_eq!(oxl_engine::count(&case, &only_flagged).unwrap(), 2);

    let by = s(&["MapDescription"]);
    let st = stack(&case, &q(EVENTS), &by, StackOrder::Commonest, 50, 0, "UTC").unwrap();
    let mut totals = [0u64; 4];
    for row in &st.rows {
        let m = &row.marks;
        assert_eq!(
            row.suspicious,
            m.suspicious + m.malicious + m.malicious_flagged + m.agent_malicious,
            "{:?}",
            row.values
        );
        totals[0] += m.suspicious;
        totals[1] += m.malicious;
        totals[2] += m.malicious_flagged;
        totals[3] += m.agent_malicious;
    }
    assert_eq!(totals, [0, 1, 2, 0]);
    let of = |d: Option<&str>| {
        st.rows
            .iter()
            .find(|r| r.values[0].as_deref() == d)
            .unwrap()
    };
    assert_eq!(of(Some("Failed logon")).marks.malicious, 1);
    let share_row = of(Some("Network share accessed"));
    assert_eq!(
        (
            share_row.marks.malicious_flagged,
            share_row.marks.agent_malicious
        ),
        (1, 0)
    );
    assert!(share_row.suspicious >= 1);
    let rclone_row = of(rclone_description.as_deref());
    assert!(rclone_row.marks.malicious_flagged >= 1);
    assert!(rclone_row.suspicious >= rclone_row.marks.malicious_flagged);

    // The stack's SQL an analyst keeps has the column too.
    let sql = stack_sql(&case, &grid(EVENTS), &by, StackOrder::Commonest).unwrap();
    assert!(sql.contains("\"malicious_flagged\""), "{sql}");
}

/// The stack's own rows as `query_sql_on` gives a result: text cells, in
/// the stack's order.
fn as_text(st: &oxl_engine::Stack) -> Vec<Vec<Option<String>>> {
    st.rows
        .iter()
        .map(|r| {
            let mut row = r.values.clone();
            row.push(Some(r.count.to_string()));
            row.push(Some(r.hosts.to_string()));
            row.push(r.first.clone());
            row.push(r.last.clone());
            for v in [
                r.marks.suspicious,
                r.marks.malicious,
                r.marks.malicious_flagged,
                r.marks.agent_malicious,
            ] {
                row.push(Some(v.to_string()));
            }
            row
        })
        .collect()
}

/// Q7: `stack_sql` is SQL an analyst can keep that gives the stack's rows:
/// it passes the gate, and through the app's SQL path gives the rows
/// `stack` does, in its order, over chips, hosts and a filter-mode search,
/// with a value holding `'` and `?` written as a literal.
#[test]
fn stack_sql_reproduces_the_stack() {
    let (_d, mut case) = csv_case(
        "who",
        "id,user,act\n\
         1,o'brien,login\n\
         2,o'brien,login\n\
         3,o'brien,logout\n\
         4,what?'s,login\n\
         5,x,login\n\
         6,,login\n\
         7,y,logon\n\
         8,,logon\n",
        "user",
        &["8"],
    );
    let first = n(&case, "select _ox_row from who_csv where id = '1'");
    assert!(mark_suspicious(&mut case, &[first], &analyst()).unwrap()[0].done);
    let mut who = grid("who_csv");
    who.chips.push(chip(
        "c1",
        serde_json::json!({"or": [
            {"column": "user", "op": "eq", "value": "o'brien", "case_sensitive": true},
            {"column": "user", "op": "in", "value": ["what?'s", "y"]},
            {"column": "user", "op": "is_empty"},
        ]}),
    ));
    who.search.text = "log".into();
    let (_d2, mut events) = loaded();
    let failed = n(
        &events,
        "select _ox_row from evtxtriage_events where MapDescription = 'Failed logon'",
    );
    assert!(promote_rows(&mut events, &[failed], &analyst(), None).unwrap()[0].created);
    let mut ev = grid(EVENTS);
    ev.hosts = s(&["ws01"]);
    ev.chips.push(chip(
        "c1",
        serde_json::json!({"column": "UserName", "op": "ne", "value": "o'x?"}),
    ));

    let cases: [(&oxl_engine::Case, &GridState, Vec<String>); 3] = [
        (&case, &who, s(&["user", "act"])),
        (&case, &who, s(&["act"])),
        (&events, &ev, s(&["Channel", "EventId", "MapDescription"])),
    ];
    for (case, state, by) in cases {
        for order in [StackOrder::Rarest, StackOrder::Commonest] {
            let sql = stack_sql(case, state, &by, order).unwrap();
            let check = sql_check(&sql).unwrap();
            assert!(check.ok, "{check:?}\n{sql}");
            let st = stack(case, &state.query().unwrap(), &by, order, 1000, 0, "UTC").unwrap();
            assert!(!st.rows.is_empty());
            let cancel = AtomicBool::new(false);
            let got = query_sql_on(case, &sql, 1000, 0, SQL_TIME_LIMIT, &cancel).unwrap();
            assert_eq!(got.rows, as_text(&st), "{sql}");
            assert_eq!(got.columns.len(), by.len() + 8);
            assert_eq!(&got.columns[..by.len()], by.as_slice());
        }
    }
    // The literal really is the value: the chip selects o'brien's rows.
    let sql = stack_sql(&case, &who, &s(&["user"]), StackOrder::Commonest).unwrap();
    assert!(sql.contains("'o''brien'"), "{sql}");
    assert!(sql.contains("'what?''s'"), "{sql}");
}

/// A literal cannot carry a value out of its quotes: control characters and
/// bidi overrides are written as `chr()`, so the text an analyst keeps
/// reads as what it does, and it still selects exactly that value.
#[test]
fn stack_sql_writes_hostile_values_as_literals() {
    let hostile = [
        "a'; DROP TABLE ox.entry; --",
        "line\nbreak",
        "x\u{202E}y",
        "nul\0",
        "'",
        "x?",
    ];
    // Row i holds hostile[i - 1], twice over for the last so counts differ;
    // two lookalike rows ("x", "line") are near misses of the values.
    let mut csv = String::from("id,a\n");
    for i in 1..=hostile.len() + 3 {
        csv.push_str(&format!("{i},plain\n"));
    }
    let (_d, case) = csv_case("v", &csv, "a", &[]);
    let mut cells: Vec<(String, &str)> = hostile
        .iter()
        .enumerate()
        .map(|(i, v)| ((i + 1).to_string(), *v))
        .collect();
    let n = hostile.len();
    cells.push(((n + 1).to_string(), hostile[n - 1]));
    cells.push(((n + 2).to_string(), "x"));
    cells.push(((n + 3).to_string(), "line"));
    let case = set_cells(case, "a", &cells);
    let rows = (n + 3) as u64;
    let cancel = AtomicBool::new(false);
    let run = |op: &str, value: &str| {
        let mut st = grid("v_csv");
        st.chips.push(chip(
            "c1",
            serde_json::json!({"column": "a", "op": op, "value": value, "case_sensitive": true}),
        ));
        let sql = stack_sql(&case, &st, &s(&["a"]), StackOrder::Rarest).unwrap();
        assert!(
            !sql.contains('\n') && !sql.contains('\u{202E}') && !sql.contains('\0'),
            "{sql}"
        );
        assert!(sql_check(&sql).unwrap().ok, "{sql}");
        let got = query_sql_on(&case, &sql, 1000, 0, SQL_TIME_LIMIT, &cancel).unwrap();
        // (value, count) per row of the stack.
        got.rows
            .iter()
            .map(|r| (r[0].clone(), r[1].clone().unwrap().parse::<u64>().unwrap()))
            .collect::<Vec<_>>()
    };
    for value in hostile {
        let want = if value == hostile[n - 1] { 2 } else { 1 };
        // `eq` selects exactly the rows holding the value, and only them.
        assert_eq!(
            run("eq", value),
            [(Some(value.to_string()), want)],
            "{value:?}"
        );
        // `ne` selects every other row.
        let others: u64 = run("ne", value).iter().map(|(_, c)| c).sum();
        assert_eq!(others, rows - want, "{value:?}");
    }
}

/// Review Focus 4: the chips that open one stack value select exactly the
/// rows the stack counted for it, under the chips already there: a value
/// with `'`, the empty string, and NULL (with the is-empty chip) alike.
#[test]
fn stack_open_chips_open_exactly_the_value() {
    let (_d, case) = csv_case(
        "who",
        "id,user,act\n\
         1,o'brien,login\n\
         2,O'BRIEN,login\n\
         3,o'brien,logout\n\
         4,,login\n\
         5,,login\n\
         6,,logout\n\
         7,x,login\n\
         8,x,other\n",
        "user",
        &["4"],
    );
    let mut state = grid("who_csv");
    state.chips.push(chip(
        "keep",
        serde_json::json!({"column": "act", "op": "ne", "value": "other"}),
    ));
    let filtered = count_view(&case, &state).unwrap().rows;
    for by in [s(&["user"]), s(&["user", "act"])] {
        let st = stack(
            &case,
            &state.query().unwrap(),
            &by,
            StackOrder::Rarest,
            50,
            0,
            "UTC",
        )
        .unwrap();
        assert_eq!(st.rows_counted, filtered);
        assert!(st.rows.iter().any(|r| r.values[0].is_none()));
        assert!(st.rows.iter().any(|r| r.values[0].as_deref() == Some("")));
        for row in &st.rows {
            let chips = stack_open_chips(&case, &state, &by, &row.key, &go()).unwrap();
            assert_eq!(chips.len(), by.len());
            let mut opened = state.clone();
            opened.chips.extend(chips.iter().cloned());
            assert_eq!(
                count_view(&case, &opened).unwrap().rows,
                row.count,
                "{:?} {chips:?}",
                row.values
            );
            if row.values[0].is_none() {
                let text = serde_json::to_string(&chips[0].filter).unwrap();
                assert!(text.contains("is_empty"), "{text}");
                assert!(chips[0].label.contains("(null)"), "{}", chips[0].label);
            }
        }
    }
    // A key is 64 lowercase hex digits; one no combination has is not found,
    // and so is a key of another stack (other columns).
    let by = s(&["user"]);
    let user_key = stack(
        &case,
        &state.query().unwrap(),
        &by,
        StackOrder::Rarest,
        50,
        0,
        "UTC",
    )
    .unwrap()
    .rows[0]
        .key
        .clone();
    for bad in ["", "zz", &"A".repeat(64), &"0".repeat(63)] {
        let e = stack_open_chips(&case, &state, &by, bad, &go()).unwrap_err();
        assert!(matches!(e, EngineError::Invalid(_)), "{bad:?}: {e}");
    }
    let e = stack_open_chips(&case, &state, &by, &"0".repeat(64), &go()).unwrap_err();
    assert!(matches!(e, EngineError::NotFound(_)), "{e}");
    let e = stack_open_chips(&case, &state, &s(&["user", "act"]), &user_key, &go()).unwrap_err();
    assert!(matches!(e, EngineError::NotFound(_)), "{e}");
    let e = stack_open_chips(&case, &state, &s(&["nope"]), &user_key, &go()).unwrap_err();
    assert!(matches!(e, EngineError::NotFound(_)), "{e}");
}

/// F1: a value longer than `CELL_CAP` is shown cut, but its key opens
/// exactly its own rows, never those of another value it shares the cut
/// prefix with, nor those of the prefix itself.
#[test]
fn stack_open_chips_open_a_value_past_the_cell_cap() {
    let prefix = "p".repeat(CELL_CAP);
    let a = format!("{prefix}AAAA");
    let b = format!("{prefix}BB");
    let (_d, case) = csv_case("long", "id,v\n1,x\n2,x\n3,x\n4,x\n5,x\n6,x\n", "v", &[]);
    let case = set_cells(
        case,
        "v",
        &[
            ("1".into(), a.as_str()),
            ("2".into(), a.as_str()),
            ("3".into(), a.as_str()),
            ("4".into(), b.as_str()),
            ("5".into(), b.as_str()),
            ("6".into(), prefix.as_str()),
        ],
    );
    let state = grid("long_csv");
    let by = s(&["v"]);
    let st = stack(
        &case,
        &state.query().unwrap(),
        &by,
        StackOrder::Commonest,
        50,
        0,
        "UTC",
    )
    .unwrap();
    assert!(st.cells_clipped);
    // Three values, all shown as the same cut text.
    assert_eq!(
        st.rows.iter().map(|r| r.count).collect::<Vec<_>>(),
        [3, 2, 1]
    );
    assert!(st
        .rows
        .iter()
        .all(|r| r.values[0].as_deref() == Some(prefix.as_str())));
    let keys: std::collections::BTreeSet<&str> = st.rows.iter().map(|r| r.key.as_str()).collect();
    assert_eq!(keys.len(), 3);
    for (row, whole) in st.rows.iter().zip([&a, &b, &prefix]) {
        let chips = stack_open_chips(&case, &state, &by, &row.key, &go()).unwrap();
        let mut opened = state.clone();
        opened.chips.extend(chips.iter().cloned());
        assert_eq!(count_view(&case, &opened).unwrap().rows, row.count);
        // The filter holds the whole value; the label is cut.
        assert!(serde_json::to_string(&chips[0].filter)
            .unwrap()
            .contains(whole.as_str()));
        assert!(chips[0].label.chars().count() <= oxl_engine::MAX_CHIP_LABEL);
    }
}

/// Review Focus 4: four columns over more than 1,000 combinations give a
/// page of 1,000 that says it is cut and how many there are.
#[test]
fn stack_over_four_columns_truncates_and_says_so() {
    let d = oxl_fixtures::tempdir().unwrap();
    let mut case = new_case(d.path());
    let p = d.path().join("wide.csv");
    let mut text = String::from("a,b,c,d\n");
    for i in 0..1_200 {
        text.push_str(&format!("{i},{},{},same\n", i % 2, i % 3));
    }
    std::fs::write(&p, text).unwrap();
    load_file(&mut case, &p, FileOptions::default(), None, &analyst()).unwrap();
    let by = s(&["a", "b", "c", "d"]);
    let first = stack(
        &case,
        &q("wide_csv"),
        &by,
        StackOrder::Rarest,
        1000,
        0,
        "UTC",
    )
    .unwrap();
    assert_eq!(first.rows.len(), 1000);
    assert!(first.truncated);
    assert_eq!((first.distinct, first.rows_counted), (1_200, 1_200));
    let rest = stack(
        &case,
        &q("wide_csv"),
        &by,
        StackOrder::Rarest,
        1000,
        1000,
        "UTC",
    )
    .unwrap();
    assert_eq!(rest.rows.len(), 200);
    assert!(!rest.truncated);
    let e = stack(
        &case,
        &q("wide_csv"),
        &s(&["a", "b", "c", "d", "a"]),
        StackOrder::Rarest,
        10,
        0,
        "UTC",
    )
    .unwrap_err();
    assert!(matches!(e, EngineError::Invalid(_)), "{e}");
}

/// The stack's export writes every combination, not a page, through the
/// guarded publish: the guard is taken, and a cancel seen after it stops
/// the file being published.
#[test]
fn stack_export_writes_every_combination() {
    let d = oxl_fixtures::tempdir().unwrap();
    let mut case = new_case(d.path());
    let p = d.path().join("wide.csv");
    let mut text = String::from("a,b\n");
    for i in 0..1_500 {
        text.push_str(&format!("{i},o'{}\n", i % 2));
    }
    std::fs::write(&p, text).unwrap();
    load_file(&mut case, &p, FileOptions::default(), None, &analyst()).unwrap();
    let state = grid("wide_csv");
    let by = s(&["b", "a"]);
    let out = d.path().join("stack.csv");
    let cancel = AtomicBool::new(false);
    let mut guarded = false;
    let rows = stack_export(
        &case,
        &state,
        &by,
        StackOrder::Commonest,
        &out,
        &cancel,
        |_| {
            guarded = true;
            Ok(())
        },
    )
    .unwrap();
    assert!(guarded);
    assert_eq!(rows, 1_500);
    let written = std::fs::read_to_string(&out).unwrap();
    let mut lines = written.lines();
    assert_eq!(
        lines.next(),
        Some("b,a,count,hosts,first,last,suspicious,malicious,malicious_flagged,agent_malicious")
    );
    assert_eq!(lines.count(), 1_500);

    // A cancel that comes while the guard is held leaves no file.
    let late = d.path().join("late.csv");
    let e = stack_export(
        &case,
        &state,
        &by,
        StackOrder::Commonest,
        &late,
        &cancel,
        |_| {
            cancel.store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        },
    )
    .unwrap_err();
    assert!(e.to_string().contains("cancelled"), "{e}");
    assert!(!late.exists());
}

/// Where `stack_open_chips_cancel_stops_a_running_read`'s hook keeps the
/// statement, inside DuckDB, until the test lets it go on.
#[derive(Default)]
struct Hold {
    open: std::sync::Mutex<bool>,
    opened: std::sync::Condvar,
}

impl Hold {
    /// Wait until the test opens it; given up after a minute, so a test
    /// that never opens it ends red instead of hanging.
    fn wait(&self) {
        let closed = self.open.lock().unwrap();
        let _open = self
            .opened
            .wait_timeout_while(closed, std::time::Duration::from_secs(60), |open| !*open)
            .unwrap();
    }

    fn open(&self) {
        *self.open.lock().unwrap() = true;
        self.opened.notify_all();
    }
}

/// What the hook hears, in order.
#[derive(Debug, PartialEq, Eq)]
enum Heard {
    Held,
    Resumed { cancelled: bool },
    Interrupted,
}

/// Cancelling the read-back behind a stack value's chips while it runs
/// stops it there, by DuckDB's interrupt, as
/// `mark_all_cancel_stops_a_running_statement` proves for mark all. The
/// hook is called from inside the statement as DuckDB executes it and keeps
/// it there; only then is the flag set, and only after that is the
/// statement let go on. Left alone the held statement runs until its own
/// limit fails it, so only the interrupt ends it in time. A flag set before
/// the call stops it before the read.
///
/// Red without `interruptible` around the read-back, however the flag is
/// read before or after it.
#[test]
fn stack_open_chips_cancel_stops_a_running_read() {
    use oxl_engine::ScanEvent;
    use std::sync::atomic::Ordering;
    use std::sync::{mpsc, Arc, Mutex};
    use std::time::{Duration, Instant};

    let (_d, case) = csv_case("who", "id,user\n1,x\n2,y\n", "user", &[]);
    let state = grid("who_csv");
    let by = s(&["user"]);
    let st = stack(
        &case,
        &state.query().unwrap(),
        &by,
        StackOrder::Rarest,
        50,
        0,
        "UTC",
    )
    .unwrap();
    let key = st.rows[0].key.clone();
    assert_eq!(
        stack_open_chips(&case, &state, &by, &key, &go())
            .unwrap()
            .len(),
        1
    );
    let e = stack_open_chips(&case, &state, &by, &key, &AtomicBool::new(true)).unwrap_err();
    assert_eq!(e.to_string(), "invalid: cancelled");

    let cancel = Arc::new(go());
    let hold = Arc::new(Hold::default());
    let (heard, events) = mpsc::channel::<Heard>();
    let hook: Arc<dyn Fn(ScanEvent) + Send + Sync> = {
        let (cancel, hold) = (Arc::clone(&cancel), Arc::clone(&hold));
        let (heard, held) = (Mutex::new(heard), AtomicBool::new(false));
        let say = move |event: Heard| drop(heard.lock().unwrap().send(event));
        Arc::new(move |event: ScanEvent| match event {
            ScanEvent::Running if !held.swap(true, Ordering::SeqCst) => {
                say(Heard::Held);
                hold.wait();
                say(Heard::Resumed {
                    cancelled: cancel.load(Ordering::SeqCst),
                });
            }
            ScanEvent::Running => hold.wait(),
            ScanEvent::Interrupted => say(Heard::Interrupted),
        })
    };
    let (e, first, after_cancel, events) = std::thread::scope(|s| {
        let (cancel, hold) = (&cancel, &hold);
        let canceller = s.spawn(move || {
            let first = events.recv_timeout(Duration::from_secs(60));
            cancel.store(true, Ordering::SeqCst);
            let cancelled_at = Instant::now();
            hold.open();
            (first, cancelled_at, events)
        });
        let e = oxl_engine::stack_open_chips_tested(&case, &state, &by, &key, cancel, hook)
            .unwrap_err();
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

/// Ruling R-11d: a combination's first and last times are also shown on
/// the request's display zone's clock; a time the catalog cannot place
/// (`?tz`) is shown as written, whatever the zone.
#[test]
fn stack_rows_show_their_times_on_the_display_zone() {
    let (d, mut case) = loaded();
    let by = s(&["Channel"]);
    let madrid = stack(
        &case,
        &q("evtxtriage_events"),
        &by,
        StackOrder::Rarest,
        50,
        0,
        "Europe/Madrid",
    )
    .unwrap();
    let utc = stack(
        &case,
        &q("evtxtriage_events"),
        &by,
        StackOrder::Rarest,
        50,
        0,
        "UTC",
    )
    .unwrap();
    // Sysmon, the rarest: 02:15:44.380 to 02:17:02.645 UTC, an hour later
    // in Madrid in January.
    let sysmon = &madrid.rows[0];
    assert_eq!(sysmon.values, [Some("Sysmon".to_string())]);
    assert_eq!(sysmon.first.as_deref(), Some("2026-01-05T02:15:44.380000Z"));
    assert_eq!(
        sysmon.first_shown.as_deref(),
        Some("2026-01-05 03:15:44.380000")
    );
    assert_eq!(
        sysmon.last_shown.as_deref(),
        Some("2026-01-05 03:17:02.645000")
    );
    assert_eq!(utc.rows[0].first, sysmon.first);
    assert_eq!(
        utc.rows[0].first_shown.as_deref(),
        Some("2026-01-05 02:15:44.380000")
    );
    // The firewall log's time has no zone: as written in either zone.
    load_file(
        &mut case,
        &loose_fw_csv(d.path()),
        FileOptions::default(),
        None,
        &analyst(),
    )
    .unwrap();
    let action = s(&["action"]);
    let fw = |zone: &str| {
        stack(
            &case,
            &q("fw_csv"),
            &action,
            StackOrder::Rarest,
            50,
            0,
            zone,
        )
        .unwrap()
    };
    let (fw_madrid, fw_utc) = (fw("Europe/Madrid"), fw("UTC"));
    assert!(fw_madrid.rows[0].first_shown.is_some());
    assert_eq!(
        fw_madrid
            .rows
            .iter()
            .map(|r| &r.first_shown)
            .collect::<Vec<_>>(),
        fw_utc
            .rows
            .iter()
            .map(|r| &r.first_shown)
            .collect::<Vec<_>>()
    );
    assert!(!fw_madrid.rows[0]
        .first_shown
        .as_deref()
        .unwrap()
        .ends_with('Z'));
    // A zone this build does not know is refused.
    let e = stack(
        &case,
        &q("evtxtriage_events"),
        &by,
        StackOrder::Rarest,
        50,
        0,
        "Not/AZone",
    )
    .unwrap_err();
    assert_eq!(e.code(), "invalid");
}
