//! The notebook (Q2, Q5, Q6, Q7): the triage starter set shipped with the
//! engine, the case's own saved queries, placeholders, and notebook export
//! and import.

mod common;

use common::{agent, analyst};
use oxl_engine::{
    fill, history, load_run, new_entry, notebook_add, notebook_edit, notebook_export,
    notebook_import, notebook_list, notebook_move, notebook_remove, params_of, query_sql_on,
    relations, sql_check, starter, starter_header, Case, EntryEdit, NotebookQuery, NotebookSet,
    SqlResult, MAX_NOTEBOOK_FILE_BYTES, MAX_NOTEBOOK_QUERIES, SQL_TIME_LIMIT,
};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::rc::Rc;
use std::sync::atomic::AtomicBool;

/// The checks of Q3, each of which is exactly one starter file.
const CHECKS: [&str; 12] = [
    "log_cleared",
    "channel_window",
    "blackout_gap",
    "record_gap",
    "tool_failed",
    "tool_damaged",
    "tool_empty",
    "conversion_failures",
    "undeclared_zone",
    "inventory_notes",
    "trace_gaps",
    "web_detections",
];

/// The guard of an export whose case's sources cannot change meanwhile: no
/// load runs in these tests while a file is written.
fn no_gate(_: &Case) -> oxl_engine::Result<()> {
    Ok(())
}

fn go() -> AtomicBool {
    AtomicBool::new(false)
}

fn on(case: &Case, sql: &str) -> oxl_engine::Result<SqlResult> {
    query_sql_on(case, sql, 1000, 0, SQL_TIME_LIMIT, &go())
}

/// A value for every placeholder the starter set uses.
fn samples() -> BTreeMap<String, String> {
    [
        ("time", "2026-01-05 02:18:40"),
        ("minutes", "5"),
        ("name", "rclone"),
        ("from", "2026-01-01 00:00:00"),
        ("to", "2026-01-06 00:00:00"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect()
}

fn values(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

/// Each row as its cells joined by `|`, a NULL as `∅`.
fn table(result: &SqlResult) -> Vec<String> {
    result
        .rows
        .iter()
        .map(|row| {
            row.iter()
                .map(|c| c.clone().unwrap_or_else(|| "∅".to_string()))
                .collect::<Vec<_>>()
                .join("|")
        })
        .collect()
}

/// A new case with `attention_run` then `hayabusa_stacks_run` loaded.
fn fixture_case() -> (oxl_fixtures::TempDir, Case) {
    let d = oxl_fixtures::tempdir().unwrap();
    let mut case = oxl_fixtures::new_case(d.path());
    load_run(
        &mut case,
        &oxl_fixtures::attention_run(d.path()),
        &analyst(),
    )
    .unwrap();
    load_run(
        &mut case,
        &oxl_fixtures::hayabusa_stacks_run(d.path()),
        &analyst(),
    )
    .unwrap();
    (d, case)
}

fn new_case(dir: &Path) -> Case {
    oxl_fixtures::new_case(dir)
}

fn case_set(case: &Case) -> Vec<NotebookQuery> {
    notebook_list(case)
        .unwrap()
        .into_iter()
        .filter(|q| q.set == NotebookSet::Case)
        .collect()
}

fn titles(case: &Case) -> Vec<String> {
    case_set(case).into_iter().map(|q| q.title).collect()
}

fn notebook_history(case: &Case) -> Vec<(String, String, String)> {
    history(case, Some("notebook_query"), None, 1000, 0)
        .unwrap()
        .items
        .into_iter()
        .rev()
        .map(|h| (h.by, h.action, h.target_id))
        .collect()
}

#[test]
fn every_starter_query_passes_the_check() {
    let set = starter();
    assert!(set.len() >= 20, "{} starter queries", set.len());
    let mut checks = Vec::new();
    let mut keys = BTreeSet::new();
    for q in &set {
        assert_eq!(q.set, NotebookSet::Starter, "{}", q.key);
        assert_eq!(q.id, None, "{}", q.key);
        assert!(q.key.starts_with("starter:"), "{}", q.key);
        assert!(keys.insert(q.key.clone()), "{} twice", q.key);
        assert!(
            !q.title.is_empty() && q.title.chars().count() <= 200,
            "{}",
            q.key
        );
        assert!(!q.description.is_empty(), "{} has no description", q.key);
        assert!(
            (q.agent, q.created_by.clone()) == (false, None),
            "{}",
            q.key
        );
        let header = starter_header(&q.sql);
        // The header's params line names exactly the placeholders the text
        // uses, in order, and the query's params are those.
        assert_eq!(header.params, params_of(&q.sql), "{}", q.key);
        assert_eq!(q.params, header.params, "{}", q.key);
        assert_eq!(q.check, header.check, "{}", q.key);
        assert_eq!(q.needs, header.needs, "{}", q.key);
        assert_eq!(
            q.stack,
            header.kind.as_deref() == Some("stack"),
            "{}",
            q.key
        );
        if let Some(check) = &q.check {
            assert!(CHECKS.contains(&check.as_str()), "{}: {check}", q.key);
            // A check file is <nn>-<id>.sql.
            assert!(q.key.ends_with(&format!("-{check}")), "{}", q.key);
            assert!(!header.columns.is_empty(), "{} names no columns", q.key);
            checks.push(check.clone());
        } else {
            assert!(
                header.columns.is_empty(),
                "{}: columns on a non-check",
                q.key
            );
        }
        let filled = fill(&q.sql, &samples()).unwrap_or_else(|e| panic!("{}: {e}", q.key));
        let check = sql_check(&filled).unwrap();
        assert!(check.ok, "{}: {:?}", q.key, check.message);
    }
    checks.sort();
    let mut expected: Vec<String> = CHECKS.iter().map(|c| c.to_string()).collect();
    expected.sort();
    assert_eq!(checks, expected, "one starter file per check");
    // The Takajo stacks Q7 lists are all there.
    for stack in [
        "processes",
        "services",
        "successful_logons",
        "failed_logons",
        "target_users",
        "scheduled_tasks",
        "dns_queries",
        "run_keys",
    ] {
        assert!(
            set.iter()
                .any(|q| q.key.ends_with(&format!("-takajo_{stack}"))),
            "no Takajo stack {stack}"
        );
    }
}

/// What each check returns on `attention_run` plus `hayabusa_stacks_run`
/// (R-P1): the rows its doc comment implies, in the order the file sorts.
/// Run as the analyst runs it, so its TIMESTAMPs are shown as typed,
/// without `Z` (ruling R-F1); the Overview's checks read them as UTC.
fn expected_check_rows(check: &str) -> Vec<&'static str> {
    match check {
        "log_cleared" => vec!["WS01|2026-01-03T02:33:20.000000|Security|1102|∅|1"],
        // Security spans 4 days, under 25 % of Application's 95.
        "channel_window" => vec![
            "WS01|Security|12|2026-01-01T00:00:00.000000|2026-01-05T00:00:00.000000|345600|Application|8208000",
        ],
        "blackout_gap" => vec![
            "WS01|aligned|Microsoft-Windows-Sysmon/Operational, Security, System|2026-01-02T00:00:00.000000|2026-01-03T02:00:00.000000|93600|∅|2026-01-01T23:00:00.000000|2026-01-03T03:00:00.000000",
            "WS01|single_channel|Security|2026-01-03T06:00:00.000000|2026-01-04T12:00:00.000000|108000|Microsoft-Windows-Sysmon/Operational, System|2026-01-03T05:00:00.000000|2026-01-04T13:00:00.000000",
        ],
        "record_gap" => vec![
            r"WS01|C:\Windows\System32\winevt\Logs\Security.evtx|4|8|3|2026-01-03T02:00:00.000000|2026-01-03T02:33:20.000000|1",
        ],
        "conversion_failures" => vec!["mftriage_mft|Created0x10|3"],
        "tool_failed" => vec![
            r#"1|20260120000000-nnnn|WS01|PETriage|exit 5|0|0|0|["PETriage exited with status 5"]"#,
        ],
        "tool_damaged" => vec![],
        "tool_empty" => vec!["1|20260120000000-nnnn|WS01|SrumETriage|∅|0|0|0|[]"],
        "undeclared_zone" => vec![],
        "inventory_notes" => vec!["dropped_override|mftriage_mft|mft", "warning|∅|∅"],
        other => panic!("no expectation for {other}"),
    }
}

#[test]
fn starter_queries_run_on_the_fixtures() {
    let (_d, case) = fixture_case();
    let present: BTreeSet<String> = relations(&case)
        .unwrap()
        .into_iter()
        .map(|r| r.name)
        .collect();
    let mut ran = 0;
    for q in starter() {
        let filled = fill(&q.sql, &samples()).unwrap();
        let missing: Vec<&String> = q.needs.iter().filter(|n| !present.contains(*n)).collect();
        let out = on(&case, &filled);
        if !missing.is_empty() {
            // It fails, and the failure names a relation it needs that the
            // case lacks.
            let e = out.expect_err(&format!("{} ran without {missing:?}", q.key));
            let text = e.to_string();
            assert!(
                missing.iter().any(|m| text.contains(m.as_str())),
                "{}: {text} names none of {missing:?}",
                q.key
            );
            continue;
        }
        let result = out.unwrap_or_else(|e| panic!("{}: {e}", q.key));
        ran += 1;
        let Some(check) = &q.check else {
            continue;
        };
        // A check's result has exactly the columns its header names.
        assert_eq!(result.columns, starter_header(&q.sql).columns, "{}", q.key);
        let rows = table(&result);
        if check == "inventory_notes" {
            let kinds: Vec<String> = result
                .rows
                .iter()
                .map(|r| {
                    [2, 3, 4]
                        .iter()
                        .map(|&i| r[i].clone().unwrap_or_else(|| "∅".into()))
                        .collect::<Vec<_>>()
                        .join("|")
                })
                .collect();
            assert_eq!(kinds, expected_check_rows(check), "{}", q.key);
            assert!(
                rows[1].contains("1 file was skipped: no header"),
                "{rows:?}"
            );
            assert!(rows[0].contains("ObjectIdBirthVolume"), "{rows:?}");
        } else {
            assert_eq!(rows, expected_check_rows(check), "{}", q.key);
        }
    }
    // Every check, the inventory, the coverage, the event-id map and the
    // eight stacks ran in full.
    assert!(ran >= 20, "only {ran} starter queries ran");
}

/// The check of a trace's gaps, as the analyst runs it from the notebook.
#[test]
fn the_trace_gaps_query_runs_on_a_trace() {
    let d = oxl_fixtures::tempdir().unwrap();
    let mut case = new_case(d.path());
    let spec = oxl_fixtures::TraceSpec {
        name: "WS01-2026-03-14T101500Z",
        lead: "WS01",
        source_times: true,
    };
    let folder = oxl_fixtures::trace_folder(d.path(), spec);
    oxl_engine::load_traces(&mut case, &folder, &analyst()).unwrap();
    let result = on(&case, &check_query("trace_gaps")).unwrap();
    assert_eq!(
        table(&result),
        [r#"WS01-2026-03-14T101500Z|FS02|amber|1|1|["a log was not collected"]"#]
    );
}

#[test]
fn takajo_processes_counts_match() {
    let (_d, case) = fixture_case();
    let set = starter();
    let sql = |stem: &str| {
        set.iter()
            .find(|q| q.key.ends_with(stem))
            .unwrap_or_else(|| panic!("no starter {stem}"))
            .sql
            .clone()
    };
    let processes = on(&case, &sql("-takajo_processes")).unwrap();
    assert_eq!(
        processes.columns,
        ["host", "Count", "processes", "Levels", "Alerts"]
    );
    assert_eq!(
        table(&processes),
        [
            r"WS01|2|C:\Users\svc_backup\svch0st.exe|high (2)|Proc Exec (2)",
            r"SRV01|1|C:\Windows\PSEXESVC.exe|high (1)|Proc Exec (1)",
            r"WS01|1|C:\Users\svc_backup\stage\rclone.exe|crit (1)|Rclone Execution (1)",
            r"WS01|1|C:\Windows\System32\cmd.exe|info (1)|Proc Exec (1)",
        ]
    );
    // Takajo's default filter keeps 2 of the 4 successful-logon stacks.
    let logons = on(&case, &sql("-takajo_successful_logons")).unwrap();
    let users: Vec<String> = logons
        .rows
        .iter()
        .map(|r| format!("{}|{}", r[0].clone().unwrap(), r[2].clone().unwrap()))
        .collect();
    assert_eq!(users, ["SRV01|svc_backup", "WS01|svc_backup"]);
}

#[test]
fn fill_quotes_inside_literals_and_refuses_text_outside() {
    // Inside a literal the value goes in as written, its quotes doubled.
    assert_eq!(
        fill(
            "SELECT TIMESTAMP '[time]'",
            &values(&[("time", "2026-01-05 02:18:40")])
        )
        .unwrap(),
        "SELECT TIMESTAMP '2026-01-05 02:18:40'"
    );
    assert_eq!(
        fill("SELECT '[name]'", &values(&[("name", "o'brien")])).unwrap(),
        "SELECT 'o''brien'"
    );
    // Outside a literal only a decimal number is taken.
    let e = fill("SELECT [minutes]", &values(&[("minutes", "5;")])).unwrap_err();
    assert_eq!(e.code(), "invalid");
    assert!(e.to_string().contains("[minutes]"), "{e}");
    assert_eq!(
        fill("SELECT [minutes] + 1", &values(&[("minutes", "2.5")])).unwrap(),
        "SELECT 2.5 + 1"
    );
    // A negative number is parenthesised, so `-[n]` never becomes a comment.
    assert_eq!(
        fill("SELECT 10 -[n]", &values(&[("n", "-5")])).unwrap(),
        "SELECT 10 -(-5)"
    );
    for bad in ["", "1e5", "0x10", "5 ", "--5", "1.", ".5", "1;DROP"] {
        let e = fill("SELECT [n]", &values(&[("n", bad)])).unwrap_err();
        assert_eq!(e.code(), "invalid", "{bad:?}");
    }
    // A missing value is named.
    let e = fill("SELECT '[name]', [n]", &values(&[("n", "1")])).unwrap_err();
    assert_eq!(e.code(), "invalid");
    assert!(e.to_string().contains("fill in [name]"), "{e}");
    // Comments and quoted identifiers hold no placeholders.
    let sql = "-- [time]\nSELECT \"[col]\" /* [x] /* [y] */ [z] */ FROM t";
    assert!(params_of(sql).is_empty(), "{:?}", params_of(sql));
    assert_eq!(fill(sql, &BTreeMap::new()).unwrap(), sql);
    // Not a placeholder: an upper-case letter, a digit first, a regex class,
    // a name over 32 characters.
    let sql = format!(
        "SELECT x[1], '[A]', '[^¦]*', '[a-z]', '[{}]'",
        "a".repeat(33)
    );
    assert!(params_of(&sql).is_empty(), "{:?}", params_of(&sql));
    assert_eq!(
        params_of(&format!("SELECT '[{}]', [b], '[b]', [a_1]", "a".repeat(32))),
        ["a".repeat(32), "b".to_string(), "a_1".to_string()]
    );
    // An escape string or a dollar-quoted string cannot be quoted into: a
    // placeholder there is refused, not filled.
    for sql in [
        r"SELECT E'\'[name]'",
        r"SELECT e'[name]'",
        "SELECT $$ '[name]' $$",
        "SELECT $q$ [name] $q$",
    ] {
        let e = fill(sql, &values(&[("name", "x")])).unwrap_err();
        assert_eq!(e.code(), "invalid", "{sql}");
        assert!(e.to_string().contains("[name]"), "{sql}: {e}");
    }
    // `e` inside a word does not start an escape string.
    assert_eq!(
        fill("SELECT name'[v]'", &values(&[("v", "x")])).unwrap(),
        "SELECT name'x'"
    );
}

/// The scanner's view of DuckDB's lexer, pinned against DuckDB itself: block
/// comments nest, an escape string ends past `\'`, a dollar-quoted string
/// holds a `'`. Each case goes through `params_of` and `fill`, and the filled
/// query runs, so DuckDB's answer shows it read the text the way the scanner
/// did: a placeholder the scanner put in code or in a literal is exactly
/// where DuckDB evaluates it.
#[test]
fn the_scanner_reads_quotes_and_comments_as_duckdb_does() {
    let d = oxl_fixtures::tempdir().unwrap();
    let case = new_case(d.path());
    let run = |sql: &str, pairs: &[(&str, &str)]| -> Vec<String> {
        let filled = fill(sql, &values(pairs)).unwrap_or_else(|e| panic!("{sql}: {e}"));
        table(&on(&case, &filled).unwrap_or_else(|e| panic!("{filled}: {e}")))
    };
    // Nested block comments: [x] is inside the comment, [y] past its end.
    let nested = "SELECT 1 /* a /* b */ [x] */ + [y] AS v";
    assert_eq!(params_of(nested), ["y"]);
    assert_eq!(run(nested, &[("y", "2")]), ["3"]);
    // Not nested, the same text would end the comment early and leave `c */`
    // as code, which DuckDB refuses.
    assert!(!sql_check("SELECT 1 /* a /* b */ c").unwrap().ok);
    // An escape string ends past `\'`: [x] inside it is sealed, [y] after it
    // is code.
    let escaped = r"SELECT E'a\'[x]' AS s, E'a\'b' || [y] AS v";
    assert_eq!(params_of(escaped), ["x", "y"]);
    let e = fill(escaped, &values(&[("x", "1"), ("y", "5")])).unwrap_err();
    assert!(
        e.to_string().contains("[x] is inside an escape string"),
        "{e}"
    );
    assert_eq!(run(r"SELECT E'a\'b' || [y] AS v", &[("y", "5")]), ["a'b5"]);
    // A dollar-quoted string holds a `'` without opening a literal, so the
    // literal after it is where the scanner says it is.
    for sql in [
        "SELECT $$it's$$ || '[x]' AS v",
        "SELECT $q$it's$q$ || '[x]' AS v",
    ] {
        assert_eq!(params_of(sql), ["x"], "{sql}");
        assert_eq!(run(sql, &[("x", "o'k")]), ["it'so'k"], "{sql}");
    }
    // A placeholder inside a dollar-quoted string is sealed.
    let e = fill("SELECT $q$ '[x]' $q$", &values(&[("x", "1")])).unwrap_err();
    assert!(e.to_string().contains("dollar-quoted"), "{e}");
    // A line comment runs to the end of its line only.
    let line = "SELECT [y] -- [x]\n + 1 AS v";
    assert_eq!(params_of(line), ["y"]);
    assert_eq!(run(line, &[("y", "1")]), ["2"]);
}

/// Ruling R-P2: a hostile value in a literal placeholder stays inside the
/// literal, and the query that results reads; `ox.entry` is as it was.
#[test]
fn a_hostile_placeholder_value_stays_inside_its_literal() {
    let d = oxl_fixtures::tempdir().unwrap();
    let mut case = new_case(d.path());
    let edit = EntryEdit {
        title: Some("Lateral movement from WS01".to_string()),
        ..Default::default()
    };
    new_entry(&mut case, &edit, &analyst(), None).unwrap();
    let hostile = "x'); DROP TABLE ox.entry; --";
    let sql = fill(
        "SELECT title FROM ox.entry WHERE title <> '[name]'",
        &values(&[("name", hostile)]),
    )
    .unwrap();
    assert_eq!(
        sql,
        "SELECT title FROM ox.entry WHERE title <> 'x''); DROP TABLE ox.entry; --'"
    );
    let result = on(&case, &sql).unwrap();
    assert_eq!(table(&result), ["Lateral movement from WS01"]);
    // The literal really held the value: it matches itself.
    let echo = on(
        &case,
        &fill("SELECT '[name]'", &values(&[("name", hostile)])).unwrap(),
    )
    .unwrap();
    assert_eq!(table(&echo), [hostile]);
    assert_eq!(common::n(&case, "SELECT count(*) FROM ox.entry"), 1);
    // Outside a literal the same value is refused.
    let e = fill("SELECT [name]", &values(&[("name", hostile)])).unwrap_err();
    assert_eq!(e.code(), "invalid");
}

#[test]
fn an_agent_adds_but_cannot_rename_move_edit_or_remove() {
    let d = oxl_fixtures::tempdir().unwrap();
    let mut case = new_case(d.path());
    let first = notebook_add(&mut case, &analyst(), "Mine", "SELECT 1", "").unwrap();
    let added = notebook_add(&mut case, &agent(), "Agent's", "SELECT 2", "why").unwrap();
    let set = case_set(&case);
    let theirs = set.iter().find(|q| q.id == Some(added)).unwrap();
    assert!(theirs.agent);
    assert_eq!(theirs.created_by.as_deref(), Some("agent:claude"));
    assert_eq!(theirs.key, format!("case:{added}"));
    let mine = set.iter().find(|q| q.id == Some(first)).unwrap();
    assert!(!mine.agent);
    assert_eq!(mine.created_by.as_deref(), Some("analyst:tester"));

    let before = case_set(&case);
    let history_before = notebook_history(&case).len();
    for id in [first, added] {
        let refusals = [
            notebook_edit(&mut case, &agent(), id, Some("renamed".into()), None, None),
            notebook_edit(&mut case, &agent(), id, None, Some("SELECT 3".into()), None),
            notebook_edit(&mut case, &agent(), id, None, None, Some("d".into())),
            notebook_move(&mut case, &agent(), id, 0),
            notebook_remove(&mut case, &agent(), id),
        ];
        for (i, refused) in refusals.into_iter().enumerate() {
            let e = refused.unwrap_err();
            assert_eq!(e.code(), "refused", "{id} #{i}");
            assert!(e.to_string().contains("analyst"), "{e}");
        }
    }
    assert_eq!(case_set(&case), before, "a refusal changed nothing");
    assert_eq!(notebook_history(&case).len(), history_before);

    // An analyst may do each, to the agent's query too, which stays the
    // agent's.
    notebook_edit(
        &mut case,
        &analyst(),
        added,
        Some("Renamed".into()),
        Some("SELECT 22".into()),
        Some("better".into()),
    )
    .unwrap();
    notebook_move(&mut case, &analyst(), added, 0).unwrap();
    let set = case_set(&case);
    assert_eq!(set[0].id, Some(added));
    assert_eq!(
        (
            set[0].title.as_str(),
            set[0].sql.as_str(),
            set[0].description.as_str()
        ),
        ("Renamed", "SELECT 22", "better")
    );
    assert!(set[0].agent);
    notebook_remove(&mut case, &analyst(), added).unwrap();
    assert_eq!(titles(&case), ["Mine"]);
}

#[test]
fn starter_queries_are_read_only() {
    let d = oxl_fixtures::tempdir().unwrap();
    let mut case = new_case(d.path());
    let shipped = starter();
    let listed: Vec<NotebookQuery> = notebook_list(&case).unwrap();
    // The starter set comes first, then the case's own.
    assert_eq!(listed, shipped);
    // No starter query has an id, so no edit can name one.
    assert!(shipped.iter().all(|q| q.id.is_none()));
    // "Copy to this case" is an add of its text, which makes an editable
    // case query; changing or removing the copy leaves the starter as it was.
    let original = &shipped[0];
    let copy = notebook_add(
        &mut case,
        &analyst(),
        &original.title,
        &original.sql,
        &original.description,
    )
    .unwrap();
    notebook_edit(
        &mut case,
        &analyst(),
        copy,
        None,
        Some("SELECT 1".into()),
        None,
    )
    .unwrap();
    let listed = notebook_list(&case).unwrap();
    assert_eq!(listed[..shipped.len()], shipped[..]);
    assert_eq!(listed.len(), shipped.len() + 1);
    let copied = &listed[shipped.len()];
    assert_eq!(
        (copied.set, copied.sql.as_str()),
        (NotebookSet::Case, "SELECT 1")
    );
    assert_eq!(copied.check, None, "a copy is not a check");
    notebook_remove(&mut case, &analyst(), copy).unwrap();
    assert_eq!(notebook_list(&case).unwrap(), shipped);
    assert_eq!(starter(), shipped);
    // Ids the case does not have, or no longer has, are not found.
    for id in [copy, 0, -1, i64::MAX] {
        let e = notebook_edit(&mut case, &analyst(), id, Some("x".into()), None, None).unwrap_err();
        assert_eq!(e.code(), "not_found", "{id}");
        assert_eq!(
            notebook_remove(&mut case, &analyst(), id)
                .unwrap_err()
                .code(),
            "not_found"
        );
        assert_eq!(
            notebook_move(&mut case, &analyst(), id, 0)
                .unwrap_err()
                .code(),
            "not_found"
        );
    }
}

#[test]
fn notebook_text_is_checked_before_it_is_kept() {
    let d = oxl_fixtures::tempdir().unwrap();
    let mut case = new_case(d.path());
    for title in ["", "a\u{7}b", "tab\there", &"t".repeat(201)] {
        let e = notebook_add(&mut case, &analyst(), title, "SELECT 1", "").unwrap_err();
        assert_eq!(e.code(), "invalid", "{title:?}");
    }
    notebook_add(&mut case, &analyst(), &"t".repeat(200), "SELECT 1", "").unwrap();
    for sql in ["", "   \n", &"x".repeat(oxl_engine::SQL_TEXT_MAX + 1)] {
        let e = notebook_add(&mut case, &analyst(), "t", sql, "").unwrap_err();
        assert_eq!(e.code(), "invalid", "{} chars", sql.len());
    }
    let e = notebook_add(&mut case, &analyst(), "t", "SELECT 1", "a\u{0}b").unwrap_err();
    assert_eq!(e.code(), "invalid");
    // A description keeps its lines.
    notebook_add(&mut case, &analyst(), "t", "SELECT 1", "one\ntwo").unwrap();
    let e = notebook_edit(&mut case, &analyst(), 1, None, None, None).unwrap_err();
    assert_eq!(e.code(), "invalid", "nothing to change");
    let e = notebook_move(&mut case, &analyst(), 1, 2).unwrap_err();
    assert_eq!(e.code(), "invalid", "past the last position");
    assert_eq!(case_set(&case).len(), 2);
}

#[test]
fn the_notebook_holds_at_most_its_cap() {
    let d = oxl_fixtures::tempdir().unwrap();
    let mut case = new_case(d.path());
    let queries: Vec<serde_json::Value> = (0..MAX_NOTEBOOK_QUERIES)
        .map(
            |i| serde_json::json!({"title": format!("q{i}"), "sql": "SELECT 1", "description": ""}),
        )
        .collect();
    let file = d.path().join("full.json");
    std::fs::write(
        &file,
        serde_json::json!({"format": "oxidelens-notebook", "version": 1, "queries": queries})
            .to_string(),
    )
    .unwrap();
    let report = notebook_import(&mut case, &analyst(), &file).unwrap();
    assert_eq!(report.added as usize, MAX_NOTEBOOK_QUERIES);
    let e = notebook_add(&mut case, &analyst(), "one more", "SELECT 1", "").unwrap_err();
    assert_eq!(e.code(), "refused");
    let report = notebook_import(&mut case, &analyst(), &file).unwrap();
    assert_eq!(report.added, 0);
    assert_eq!(report.skipped.len(), MAX_NOTEBOOK_QUERIES);
    assert!(
        report.skipped[0].reason.contains("500"),
        "{:?}",
        report.skipped[0]
    );
    // A removed query frees its place.
    let id = case_set(&case)[0].id.unwrap();
    notebook_remove(&mut case, &analyst(), id).unwrap();
    notebook_add(&mut case, &analyst(), "one more", "SELECT 1", "").unwrap();
}

#[test]
fn history_records_every_notebook_change() {
    let d = oxl_fixtures::tempdir().unwrap();
    let mut case = new_case(d.path());
    let a = notebook_add(&mut case, &analyst(), "A", "SELECT 1", "").unwrap();
    let b = notebook_add(&mut case, &agent(), "B", "SELECT 2", "").unwrap();
    notebook_edit(&mut case, &analyst(), a, Some("A2".into()), None, None).unwrap();
    notebook_move(&mut case, &analyst(), b, 0).unwrap();
    notebook_remove(&mut case, &analyst(), a).unwrap();
    let file = d.path().join("in.json");
    std::fs::write(
        &file,
        r#"{"format": "oxidelens-notebook", "version": 1,
            "queries": [{"title": "C", "sql": "SELECT 3", "description": "c"}]}"#,
    )
    .unwrap();
    notebook_import(&mut case, &agent(), &file).unwrap();
    let c = case_set(&case).last().unwrap().id.unwrap();
    let rows = notebook_history(&case);
    assert_eq!(
        rows,
        [
            (
                "analyst:tester".into(),
                "notebook_add".into(),
                a.to_string()
            ),
            ("agent:claude".into(), "notebook_add".into(), b.to_string()),
            (
                "analyst:tester".into(),
                "notebook_edit".into(),
                a.to_string()
            ),
            (
                "analyst:tester".into(),
                "notebook_move".into(),
                b.to_string()
            ),
            (
                "analyst:tester".into(),
                "notebook_remove".into(),
                a.to_string()
            ),
            (
                "agent:claude".into(),
                "notebook_import".into(),
                c.to_string()
            ),
        ]
    );
    // Each row holds the query before and after.
    let all = history(&case, Some("notebook_query"), None, 1000, 0)
        .unwrap()
        .items;
    let edit = all.iter().find(|h| h.action == "notebook_edit").unwrap();
    assert_eq!(edit.before.as_ref().unwrap()["title"], "A");
    assert_eq!(edit.after.as_ref().unwrap()["title"], "A2");
    let moved = all.iter().find(|h| h.action == "notebook_move").unwrap();
    assert_eq!(moved.before.as_ref().unwrap()["position"], 1);
    assert_eq!(moved.after.as_ref().unwrap()["position"], 0);
    let removed = all.iter().find(|h| h.action == "notebook_remove").unwrap();
    assert_eq!(removed.before.as_ref().unwrap()["removed"], false);
    assert_eq!(removed.after.as_ref().unwrap()["removed"], true);
    let added = all.iter().find(|h| h.action == "notebook_add").unwrap();
    assert!(added.before.is_none());
    let imported = all.iter().find(|h| h.action == "notebook_import").unwrap();
    assert_eq!(imported.after.as_ref().unwrap()["agent"], true);
}

fn notebook_file(queries: serde_json::Value) -> String {
    serde_json::json!({"format": "oxidelens-notebook", "version": 1, "queries": queries})
        .to_string()
}

#[test]
fn import_refuses_the_hostile_files() {
    let d = oxl_fixtures::tempdir().unwrap();
    let mut case = new_case(d.path());
    let edit = EntryEdit {
        title: Some("Lateral movement from WS01".to_string()),
        ..Default::default()
    };
    new_entry(&mut case, &edit, &analyst(), None).unwrap();
    let path = d.path().join("in.json");
    let import = |case: &mut Case, text: &str| {
        std::fs::write(&path, text).unwrap();
        notebook_import(case, &analyst(), &path)
    };

    // Over 1 MiB: refused by its size, before it is parsed (the text is not
    // JSON at all, and the error says nothing of parsing).
    let e = import(&mut case, &" ".repeat(MAX_NOTEBOOK_FILE_BYTES + 1)).unwrap_err();
    assert_eq!(e.code(), "invalid");
    assert!(e.to_string().contains("1048576"), "{e}");
    // Exactly at the cap, it is read and parsed (and is not a notebook).
    let e = import(&mut case, &" ".repeat(MAX_NOTEBOOK_FILE_BYTES)).unwrap_err();
    assert!(e.to_string().contains("not a notebook file"), "{e}");

    // An unknown format or version.
    for (text, what) in [
        (
            r#"{"format": "oxidelens-view", "version": 1, "queries": []}"#,
            "format",
        ),
        (
            r#"{"format": "oxidelens-notebook", "version": 2, "queries": []}"#,
            "version",
        ),
        (
            r#"{"format": "oxidelens-notebook", "version": 1, "queries": [], "x": 1}"#,
            "x",
        ),
        ("[]", "not a notebook file"),
    ] {
        let e = import(&mut case, text).unwrap_err();
        assert_eq!(e.code(), "invalid", "{text}");
        assert!(e.to_string().contains(what), "{text}: {e}");
    }

    // 501 queries.
    let many: Vec<serde_json::Value> = (0..=MAX_NOTEBOOK_QUERIES)
        .map(
            |i| serde_json::json!({"title": format!("q{i}"), "sql": "SELECT 1", "description": ""}),
        )
        .collect();
    let e = import(&mut case, &notebook_file(serde_json::json!(many))).unwrap_err();
    assert_eq!(e.code(), "invalid");
    assert!(e.to_string().contains("500"), "{e}");
    assert!(case_set(&case).is_empty(), "a refused file adds nothing");

    // Titles that would be markup or reverse the text are kept as text, byte
    // for byte; SQL that writes is kept and never run; a bad query is skipped
    // with its index and the rest are added.
    let img = "<img src=x onerror=alert(1)>";
    let rlo = "report\u{202E}fdp.exe";
    let writes = "DELETE FROM ox.entry";
    let report = import(
        &mut case,
        &notebook_file(serde_json::json!([
            {"title": img, "sql": "SELECT 1", "description": ""},
            {"title": rlo, "sql": "SELECT 2", "description": ""},
            {"title": "writes", "sql": writes, "description": ""},
            {"title": "bell\u{7}", "sql": "SELECT 3", "description": ""},
            {"title": "no sql", "sql": "", "description": ""},
            {"title": "extra", "sql": "SELECT 4", "description": "", "run": true},
            {"title": "long", "sql": "x".repeat(oxl_engine::SQL_TEXT_MAX + 1), "description": ""},
        ])),
    )
    .unwrap();
    assert_eq!(report.added, 3);
    let skipped: Vec<u32> = report.skipped.iter().map(|s| s.index).collect();
    assert_eq!(skipped, [3, 4, 5, 6], "{:?}", report.skipped);
    assert!(report.skipped.iter().all(|s| !s.reason.is_empty()));
    let set = case_set(&case);
    let kept: Vec<(&str, &str)> = set
        .iter()
        .map(|q| (q.title.as_str(), q.sql.as_str()))
        .collect();
    assert_eq!(
        kept,
        [(img, "SELECT 1"), (rlo, "SELECT 2"), ("writes", writes)]
    );
    assert_eq!(common::n(&case, "SELECT count(*) FROM ox.entry"), 1);
    assert!(!sql_check(writes).unwrap().ok);

    // What an agent imports is the agent's, and its rename is refused.
    std::fs::write(
        &path,
        notebook_file(serde_json::json!([{"title": "t", "sql": "SELECT 1", "description": ""}])),
    )
    .unwrap();
    notebook_import(&mut case, &agent(), &path).unwrap();
    let theirs = case_set(&case).last().unwrap().clone();
    assert!(theirs.agent);
    let id = theirs.id.unwrap();
    for refused in [
        notebook_edit(&mut case, &agent(), id, Some("r".into()), None, None),
        notebook_edit(&mut case, &agent(), id, None, Some("SELECT 9".into()), None),
        notebook_remove(&mut case, &agent(), id),
    ] {
        assert_eq!(refused.unwrap_err().code(), "refused");
    }

    // Not a file.
    let e = notebook_import(&mut case, &analyst(), d.path()).unwrap_err();
    assert_eq!(e.code(), "invalid");
    let e = notebook_import(&mut case, &analyst(), &d.path().join("absent.json")).unwrap_err();
    assert_eq!(e.code(), "not_found");
}

#[test]
fn export_then_import_round_trips() {
    let d = oxl_fixtures::tempdir().unwrap();
    let mut case = new_case(d.path());
    let a = notebook_add(&mut case, &analyst(), "Logons", "SELECT 1", "one\ntwo").unwrap();
    notebook_add(&mut case, &agent(), "O'Brien ¦ 東京", "SELECT 'it''s'", "").unwrap();
    let gone = notebook_add(&mut case, &analyst(), "gone", "SELECT 3", "").unwrap();
    notebook_add(&mut case, &analyst(), "Last", "SELECT [n]", "n rows").unwrap();
    notebook_remove(&mut case, &analyst(), gone).unwrap();
    notebook_move(&mut case, &analyst(), a, 2).unwrap();
    let path = d.path().join("notebook.json");
    assert_eq!(notebook_export(&case, &path, no_gate).unwrap(), 3);
    let file: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(file["format"], "oxidelens-notebook");
    assert_eq!(file["version"], 1);
    assert_eq!(file["queries"].as_array().unwrap().len(), 3);
    assert!(!std::path::PathBuf::from(format!("{}.partial", path.display())).exists());

    // Into another case: the same text, in the same order.
    let other_dir = oxl_fixtures::tempdir().unwrap();
    let mut other = new_case(other_dir.path());
    let report = notebook_import(&mut other, &analyst(), &path).unwrap();
    assert_eq!((report.added, report.skipped.len()), (3, 0));
    let text = |case: &Case| -> Vec<(String, String, String)> {
        case_set(case)
            .into_iter()
            .map(|q| (q.title, q.sql, q.description))
            .collect()
    };
    assert_eq!(text(&other), text(&case));
    assert_eq!(
        text(&other)
            .iter()
            .map(|t| t.0.as_str())
            .collect::<Vec<_>>(),
        ["O'Brien ¦ 東京", "Last", "Logons"]
    );
    // An export never lands inside a loaded run.
    let root = oxl_fixtures::two_hosts(d.path());
    load_run(&mut case, &root, &analyst()).unwrap();
    let e = notebook_export(&case, &root.join("notebook.json"), no_gate).unwrap_err();
    assert_eq!(e.code(), "refused");
    // Nor over something at its partial name.
    let blocked = d.path().join("blocked.json");
    std::fs::write(format!("{}.partial", blocked.display()), "keep").unwrap();
    assert_eq!(
        notebook_export(&case, &blocked, no_gate)
            .unwrap_err()
            .code(),
        "invalid"
    );
    assert!(!blocked.exists());
}

/// `fill` and `params_of` answer every text, never panicking: unterminated
/// quotes and comments, lone brackets and dollars, multi-byte text at every
/// edge, and values that are themselves hostile.
#[test]
fn fill_and_params_are_total() {
    let long_name = format!("[{}]", "a".repeat(40));
    let texts: Vec<&str> = vec![
        "",
        "[",
        "]",
        "[]",
        "[a",
        "[a]",
        "'[a]",
        "'[a]'",
        "'",
        "''",
        "\"",
        "\"[a]",
        "-",
        "--",
        "--[a]",
        "/*",
        "/* [a]",
        "/* /* */ [a]",
        "*/ [a]",
        "$",
        "$$",
        "$$[a]",
        "$a",
        "$a$",
        "$a$[a]$a",
        "$1[a]",
        "E",
        "E'",
        "E'\\",
        "E'\\'[a]",
        "e'[a]'",
        "¦[a]¦",
        "[¦]",
        "'¦[a]¦'",
        "東京[a]",
        "\u{0}[a]\u{0}",
        "[a]\u{202E}",
        &long_name,
    ];
    let hostile_values: Vec<&str> = vec![
        "",
        "'",
        "''",
        "x'); DROP TABLE ox.entry; --",
        "\\",
        "$$",
        "*/",
        "-1",
        "--1",
        "1.5",
        "¦",
        "\u{0}",
    ];
    triage_testkit::boundary::assert_total("notebook::params_of", &texts, params_of);
    triage_testkit::boundary::assert_total2(
        "notebook::fill",
        &texts,
        &hostile_values,
        |sql, value| {
            let map = values(&[("a", value)]);
            fill(sql, &map)
        },
    );
    // A value inside a plain literal never ends it: whatever went in, what
    // DuckDB reads back is the value itself.
    let d = oxl_fixtures::tempdir().unwrap();
    let case = new_case(d.path());
    for value in hostile_values.iter().filter(|v| !v.contains('\u{0}')) {
        let sql = fill("SELECT '[a]' AS v", &values(&[("a", value)])).unwrap();
        assert_eq!(table(&on(&case, &sql).unwrap()), [*value], "{value:?}");
    }
    // A filled query over SQL_TEXT_MAX is refused by fill itself.
    let big = "x".repeat(oxl_engine::SQL_TEXT_MAX);
    let e = fill("SELECT '[a]'", &values(&[("a", &big)])).unwrap_err();
    assert_eq!(e.code(), "invalid");
}

/// The SQL of the starter query that is check `check`.
fn check_query(check: &str) -> String {
    starter()
        .into_iter()
        .find(|q| q.check.as_deref() == Some(check))
        .unwrap_or_else(|| panic!("no check {check}"))
        .sql
}

/// Check `check` run on `case`, each row cut to the cells at `cells`.
fn check_rows(case: &Case, check: &str, cells: &[usize]) -> Vec<String> {
    let result = on(case, &check_query(check)).unwrap_or_else(|e| panic!("{check}: {e}"));
    result
        .rows
        .iter()
        .map(|r| {
            cells
                .iter()
                .map(|&i| r[i].clone().unwrap_or_else(|| "∅".into()))
                .collect::<Vec<_>>()
                .join("|")
        })
        .collect()
}

/// A case with `attention_run` (source 1), then `attention_rerun` of each
/// host in `reruns`, in order (sources 2, 3).
fn superseded_case(reruns: &[&str]) -> (oxl_fixtures::TempDir, Case) {
    let d = oxl_fixtures::tempdir().unwrap();
    let mut case = oxl_fixtures::new_case(d.path());
    load_run(
        &mut case,
        &oxl_fixtures::attention_run(d.path()),
        &analyst(),
    )
    .unwrap();
    for host in reruns {
        load_run(
            &mut case,
            &oxl_fixtures::attention_rerun(d.path(), host),
            &analyst(),
        )
        .unwrap();
    }
    (d, case)
}

/// Ruling R-5e: a run's manifest entry for a tool on a host reports until a
/// later run lists the same tool for the same host, which replaces it
/// whatever its own outcome; a later run without that tool there (another
/// tool's run, a Hayabusa-only run, a host it does not list) leaves it
/// reporting. An inventory note goes once the datasets it is about are all
/// superseded. A tool with no records, no error and failed inputs is in both
/// manifest checks (Q3 as written).
#[test]
fn the_attention_checks_follow_supersession() {
    // source_id, host, tool, error
    let tool_cells = [0, 2, 3, 4];
    let note_cells = [0, 2, 3];

    // A later run that lists no PETriage for WS01, the Hayabusa run (no
    // manifest, datasets for both hosts): source 1's failure still reports.
    let (_d, case) = fixture_case();
    assert_eq!(
        check_rows(&case, "tool_failed", &tool_cells),
        ["1|WS01|PETriage|exit 5"]
    );

    // WS01 rerun (source 2) lists PETriage for WS01: it replaces source 1's,
    // so source 1's "exit 5" is gone and source 2's "exit 7" reports. It
    // lists no SrumETriage for WS01, so source 1's empty SrumETriage stays.
    // It lists SRV01 with a SrumETriage that has failed inputs and no
    // records: in both checks.
    let (_d, case) = superseded_case(&["WS01"]);
    assert_eq!(
        check_rows(&case, "tool_failed", &tool_cells),
        ["2|SRV01|SrumETriage|∅", "2|WS01|PETriage|exit 7"]
    );
    assert_eq!(
        check_rows(&case, "tool_empty", &tool_cells),
        ["1|WS01|SrumETriage|∅", "2|SRV01|SrumETriage|∅"]
    );
    // The dropped override is about mftriage_mft, all of whose WS01 rows
    // are superseded; the warning names no view, and SRV01 is still active.
    assert_eq!(
        check_rows(&case, "inventory_notes", &note_cells),
        ["1|warning|∅"]
    );

    // SRV01 rerun: a later manifest that does not list WS01 at all leaves
    // source 1's WS01 PETriage failure and empty SrumETriage reporting.
    let (_d, case) = superseded_case(&["SRV01"]);
    assert_eq!(
        check_rows(&case, "tool_failed", &tool_cells),
        ["1|WS01|PETriage|exit 5", "2|SRV01|PETriage|exit 7"]
    );
    assert_eq!(
        check_rows(&case, "tool_empty", &tool_cells),
        ["1|WS01|SrumETriage|∅"]
    );
    assert_eq!(
        check_rows(&case, "inventory_notes", &note_cells),
        ["1|dropped_override|mftriage_mft", "1|warning|∅"]
    );

    // Both reruns: source 3 lists SrumETriage for SRV01, which ran cleanly,
    // so it replaces source 2's failed one, which no longer reports in
    // either check; source 3's own PETriage failure does.
    let (_d, case) = superseded_case(&["WS01", "SRV01"]);
    assert!(check_rows(&case, "inventory_notes", &note_cells).is_empty());
    assert_eq!(
        check_rows(&case, "tool_failed", &tool_cells),
        ["2|WS01|PETriage|exit 7", "3|SRV01|PETriage|exit 7"]
    );
    assert_eq!(
        check_rows(&case, "tool_empty", &tool_cells),
        ["1|WS01|SrumETriage|∅"]
    );
    // The checks that read the relation views already see only active rows:
    // source 1's 1102 left with WS01.
    assert!(check_rows(&case, "log_cleared", &[0]).is_empty());
    assert!(check_rows(&case, "conversion_failures", &[0]).is_empty());
}

/// The WS01 rerun with its manifest's host and tool names rewritten by
/// `respell`, loaded after `attention_run` (source 2).
fn respelled_rerun(respell: impl Fn(&mut serde_json::Value)) -> (oxl_fixtures::TempDir, Case) {
    let d = oxl_fixtures::tempdir().unwrap();
    let mut case = oxl_fixtures::new_case(d.path());
    load_run(
        &mut case,
        &oxl_fixtures::attention_run(d.path()),
        &analyst(),
    )
    .unwrap();
    let rerun = oxl_fixtures::attention_rerun(d.path(), "WS01");
    let path = rerun.join("run_manifest.json");
    let mut manifest: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    for host in manifest["hosts"].as_array_mut().unwrap() {
        respell(host);
    }
    std::fs::write(&path, serde_json::to_string_pretty(&manifest).unwrap()).unwrap();
    load_run(&mut case, &rerun, &analyst()).unwrap();
    (d, case)
}

/// Final review I4: R-5e's later-run match folds host and tool names as the
/// rest of the engine folds a host (ASCII case only, `host_fold_sql`), so a
/// later run that spells WS01 `ws01`, or PETriage `PETRIAGE`, still replaces
/// source 1's entry. Turns red if either comparison is exact again: source
/// 1's obsolete "exit 5" reports beside the rerun's own.
#[test]
fn a_later_run_spelling_the_host_or_tool_in_another_case_replaces_the_entry() {
    let tool_cells = [0, 2, 3, 4];
    let (_d, case) = respelled_rerun(|host| {
        if host["host"] == "WS01" {
            host["host"] = "ws01".into();
        }
    });
    assert_eq!(
        check_rows(&case, "tool_failed", &tool_cells),
        ["2|SRV01|SrumETriage|∅", "2|ws01|PETriage|exit 7"]
    );
    // Source 1's empty SrumETriage on WS01 is not listed by the rerun in any
    // spelling, so it still stands.
    assert_eq!(
        check_rows(&case, "tool_empty", &tool_cells),
        ["1|WS01|SrumETriage|∅", "2|SRV01|SrumETriage|∅"]
    );

    let (_d, case) = respelled_rerun(|host| {
        for tool in host["tools"].as_array_mut().unwrap() {
            if tool["tool"] == "PETriage" {
                tool["tool"] = "PETRIAGE".into();
            }
        }
    });
    assert_eq!(
        check_rows(&case, "tool_failed", &tool_cells),
        ["2|SRV01|SrumETriage|∅", "2|WS01|PETRIAGE|exit 7"]
    );
}

/// Final review Minor (T5): the analyst-facing note of the inventory check
/// states R-5e as it is, per host and tool, not "latest run per host".
/// Turns red if the wrong rule is described again.
#[test]
fn the_inventory_notes_check_describes_the_per_host_and_tool_rule() {
    let sql = check_query("inventory_notes");
    assert!(!sql.contains("latest-run-per-host"), "{sql}");
    let words = sql.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        words.contains("same tool on the -- same host replaces"),
        "{sql}"
    );
}

/// The lines from `-- begin shared: <name>` to `-- end shared: <name>`, both
/// included.
fn shared_block<'a>(sql: &'a str, name: &str) -> &'a str {
    let begin = format!("-- begin shared: {name}");
    let end = format!("-- end shared: {name}");
    let start = sql.find(&begin).unwrap_or_else(|| panic!("no {begin}"));
    let stop = sql[start..]
        .find(&end)
        .unwrap_or_else(|| panic!("no {end}"))
        + start;
    &sql[start..stop + end.len()]
}

/// Ruling R-5b: each starter file stands alone, and the manifest-to-tools
/// decoding the manifest checks carry is the same text in each.
#[test]
fn the_manifest_checks_share_one_decoding() {
    let failed = check_query("tool_failed");
    let damaged = check_query("tool_damaged");
    let empty = check_query("tool_empty");
    let block = shared_block(&failed, "manifest tools");
    for sql in [&damaged, &empty] {
        assert_eq!(block, shared_block(sql, "manifest tools"));
    }
    // It is the whole query but each check's own last SELECT.
    assert!(block.contains("WITH m AS") && block.contains("tools AS"));
    assert!(
        block.contains("later.tool_doc"),
        "the later-run filter (R-5e) is shared"
    );
    for sql in [&failed, &damaged, &empty] {
        let after = &sql[sql.find(block).unwrap() + block.len()..];
        assert!(after.trim_start().starts_with("SELECT"), "{after}");
        assert_eq!(sql.matches("-- begin shared:").count(), 1);
    }
}

/// Ruling R-5c: the guard is taken once the file is written, before the
/// rename; its error ends the export with the partial file removed and the
/// target as it was.
#[test]
fn the_export_guard_is_held_across_the_rename() {
    let d = oxl_fixtures::tempdir().unwrap();
    let mut case = new_case(d.path());
    notebook_add(&mut case, &analyst(), "Q", "SELECT 1", "").unwrap();
    let path = d.path().join("notebook.json");
    let partial = std::path::PathBuf::from(format!("{}.partial", path.display()));
    std::fs::write(&path, "before").unwrap();
    let mut saw = None;
    let e = notebook_export(&case, &path, |_| {
        saw = Some((
            std::fs::read_to_string(&partial).unwrap_or_default(),
            std::fs::read_to_string(&path).unwrap(),
        ));
        Err::<(), _>(oxl_engine::EngineError::Refused("a load is running".into()))
    })
    .unwrap_err();
    assert_eq!(e.code(), "refused");
    let (written, target) = saw.expect("the guard was taken");
    assert!(
        written.contains("oxidelens-notebook"),
        "taken after the write"
    );
    assert_eq!(target, "before", "taken before the rename");
    assert!(!partial.exists());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "before");
    // A guard that lets it through is held until the file is in place:
    // released only after the rename, as `Held` records when it is dropped.
    let target = d.path().join("held.json");
    let seen = Rc::new(Cell::new(None));
    assert_eq!(
        notebook_export(&case, &target, |_| {
            assert!(!target.exists(), "published before the guard was taken");
            Ok(Held {
                target: target.clone(),
                published_while_held: Rc::clone(&seen),
            })
        })
        .unwrap(),
        1
    );
    assert_eq!(
        seen.get(),
        Some(true),
        "the guard was released before the rename"
    );
    assert!(std::fs::read_to_string(&target).unwrap().contains("\"Q\""));
}

/// An export guard that records, when it is dropped, whether the target is
/// already in place: `Some(true)` only if it was held across the rename.
struct Held {
    target: std::path::PathBuf,
    published_while_held: Rc<Cell<Option<bool>>>,
}

impl Drop for Held {
    fn drop(&mut self) {
        self.published_while_held.set(Some(self.target.exists()));
    }
}

/// The ready-made stacks the Stack tab lists are exactly the starter files
/// marked `-- kind: stack`: Takajo's eight stacks, and nothing else.
#[test]
fn the_ready_made_stacks_are_takajos() {
    let stacks: Vec<String> = starter()
        .into_iter()
        .filter(|q| q.stack)
        .map(|q| q.key)
        .collect();
    assert_eq!(
        stacks,
        [
            "starter:17-takajo_processes",
            "starter:18-takajo_services",
            "starter:19-takajo_successful_logons",
            "starter:20-takajo_failed_logons",
            "starter:21-takajo_target_users",
            "starter:22-takajo_scheduled_tasks",
            "starter:23-takajo_dns_queries",
            "starter:24-takajo_run_keys",
        ]
    );
    // A header's kind is read, and a file without one is no stack.
    assert_eq!(
        starter_header("-- title: t\n-- kind: stack\nSELECT 1")
            .kind
            .as_deref(),
        Some("stack")
    );
    assert_eq!(starter_header("-- title: t\nSELECT 1").kind, None);
}
