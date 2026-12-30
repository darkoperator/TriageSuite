//! SQL inside the app (ruling Q1): one read-only SELECT over a case the
//! process holds open read-write, on a dedicated connection to the app's own
//! DuckDB instance, inside a transaction that is rolled back. The same parse
//! gate as the locked path (`query_sql`), with replacement scans refused, and
//! the time limit and cancel enforced by interrupting that connection alone.

mod common;

use common::{analyst, loaded, n};
use oxl_engine::{
    describe, describe_on, load_run, mark_suspicious, new_entry, query_sql, query_sql_on, sources,
    sql_check, sql_export, Case, EntryEdit, SqlResult, CASE_MEMORY_LIMIT, CASE_SPILL_MAX,
    SQL_TIME_LIMIT,
};
use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// Billions of row pairs and no row out: runs for minutes unless stopped.
const RUNAWAY: &str = "select a.range from range(300000) a, range(300000) b \
                       where a.range * b.range = -1";

fn go() -> AtomicBool {
    AtomicBool::new(false)
}

fn s(text: &str) -> Option<String> {
    Some(text.to_string())
}

fn on(case: &Case, sql: &str) -> oxl_engine::Result<SqlResult> {
    query_sql_on(case, sql, 100, 0, SQL_TIME_LIMIT, &go())
}

/// The guard of an export whose case's sources cannot change meanwhile.
fn no_gate(_: &Case) -> oxl_engine::Result<()> {
    Ok(())
}

fn partial(path: &Path) -> PathBuf {
    let mut p = path.as_os_str().to_owned();
    p.push(".partial");
    PathBuf::from(p)
}

/// A loaded case with one entry, so `ox.entry` has a row to lose.
fn with_entry() -> (oxl_fixtures::TempDir, Case) {
    let (d, mut case) = loaded();
    let edit = EntryEdit {
        title: Some("Lateral movement from WS01".to_string()),
        ..Default::default()
    };
    new_entry(&mut case, &edit, &analyst(), None).unwrap();
    (d, case)
}

/// What a write would change: `ox.entry`'s row count, `ox.history`'s last id.
fn written(case: &Case) -> (i64, i64) {
    (
        n(case, "SELECT count(*) FROM ox.entry"),
        n(case, "SELECT coalesce(max(id), 0) FROM ox.history"),
    )
}

fn first_row(case: &Case) -> i64 {
    n(case, "SELECT min(_ox_row) FROM evtxtriage_events")
}

#[test]
fn a_select_runs_while_the_case_is_open_for_writing() {
    let (_d, case) = loaded();
    // The locked path cannot attach a file this process holds read-write,
    // which is why the app has a path of its own. Only Windows refuses it
    // within one process: POSIX `fcntl` locks are per process, so on Unix
    // the second open in the same process succeeds.
    if cfg!(windows) {
        assert_eq!(
            query_sql(case.path(), "select 1", 10, 0)
                .unwrap_err()
                .code(),
            "case_locked"
        );
    }
    let r = on(&case, "select count(*) as n from evtxtriage_events").unwrap();
    assert_eq!(
        (r.columns, r.rows),
        (vec!["n".to_string()], vec![vec![s("11")]])
    );
    // Pages as the locked path does.
    let ordered = "select _ox_row from evtxtriage_events order by _ox_row";
    let all = query_sql_on(&case, ordered, 100, 0, SQL_TIME_LIMIT, &go()).unwrap();
    let second = query_sql_on(&case, ordered, 1, 1, SQL_TIME_LIMIT, &go()).unwrap();
    assert!(second.truncated);
    assert_eq!(second.rows, vec![all.rows[1].clone()]);
    // The limits are checked as on the locked path.
    for (limit, offset, time) in [
        (0, 0, SQL_TIME_LIMIT),
        (1001, 0, SQL_TIME_LIMIT),
        (10, u64::MAX, SQL_TIME_LIMIT),
        (10, 0, Duration::from_millis(999)),
    ] {
        let e = query_sql_on(&case, "select 1", limit, offset, time, &go()).unwrap_err();
        assert_eq!(e.code(), "invalid", "{limit} {offset} {time:?}: {e}");
    }
}

/// The app's schema panel: `describe` cannot attach a case this process
/// holds open, so `describe_on` reads the same catalog over the open case's
/// own connection, and answers what `describe` answers once it is closed.
#[test]
fn describe_on_reads_the_case_the_app_holds() {
    let (_d, case) = loaded();
    let path = case.path().to_path_buf();
    // Refused within one process on Windows only (`fcntl` locks are per
    // process on Unix), as in the test above.
    if cfg!(windows) {
        assert_eq!(describe(&path, None).unwrap_err().code(), "case_locked");
    }
    let open = describe_on(&case, None).unwrap();
    let names: Vec<(&str, &str)> = open
        .iter()
        .map(|d| (d.schema.as_str(), d.name.as_str()))
        .collect();
    assert!(names.contains(&("main", "evtxtriage_events")), "{names:?}");
    assert!(names.contains(&("ox", "entry")), "{names:?}");
    let events = open.iter().find(|d| d.name == "evtxtriage_events").unwrap();
    assert_eq!(events.rows, Some(11));
    let one = describe_on(&case, Some("evtxtriage_events")).unwrap();
    assert_eq!(one.len(), 1);
    assert_eq!(
        describe_on(&case, Some("no_such_relation"))
            .unwrap_err()
            .code(),
        "not_found"
    );
    drop(case);
    let closed = describe(&path, None).unwrap();
    assert_eq!(
        serde_json::to_value(&open).unwrap(),
        serde_json::to_value(&closed).unwrap()
    );
}

/// Review Focus 1: every SQL form that tries to leave the read-only path.
/// The placeholder value `x'); DROP TABLE ox.entry; --` is pinned in Task 5
/// once `fill` exists (ruling R-P2); its text as a whole query is here.
#[test]
fn the_hostile_suite_is_refused_in_the_app() {
    let (_d, case) = with_entry();
    let before = written(&case);
    assert_eq!(before.0, 1);
    let scratch = oxl_fixtures::tempdir().unwrap();
    let out = scratch.path().join("x.csv");
    let out = out.to_str().unwrap();
    let db = scratch.path().join("x.duckdb");
    let db = db.to_str().unwrap();
    for sql in [
        format!("COPY ox.entry TO '{out}'"),
        format!("COPY (SELECT * FROM ox.entry) TO '{out}'"),
        format!("ATTACH '{db}' AS x"),
        "INSTALL httpfs".to_string(),
        "LOAD httpfs".to_string(),
        "SET enable_external_access = false".to_string(),
        "SET memory_limit = '1TB'".to_string(),
        "PRAGMA database_list".to_string(),
        "CALL pragma_version()".to_string(),
        "select 1; select 2".to_string(),
        "select 1; DROP TABLE ox.entry".to_string(),
        "select 1; -- harmless\nDROP TABLE ox.entry".to_string(),
        "DROP TABLE ox.entry".to_string(),
        "DELETE FROM ox.entry".to_string(),
        "select * from read_csv('C:/x.csv')".to_string(),
        "select * from read_text('C:/x.csv')".to_string(),
        "select * from 'C:\\x.csv'".to_string(),
        "select * from \"x.parquet\"".to_string(),
        "select nextval('ox.history_seq')".to_string(),
        "select currval('ox.history_seq')".to_string(),
        "select current_setting('secret_directory')".to_string(),
        "select \"CURRENT_SETTING\"('secret_directory')".to_string(),
        "select getenv('PATH')".to_string(),
        "select write_log('x')".to_string(),
        "x'); DROP TABLE ox.entry; --".to_string(),
    ] {
        let e = on(&case, &sql).unwrap_err();
        assert_eq!(e.code(), "invalid", "{sql}: {e}");
        assert_eq!(written(&case), before, "{sql}");
    }
    assert_eq!(
        std::fs::read_dir(scratch.path()).unwrap().count(),
        0,
        "a refused query wrote a file"
    );
}

/// The instance's settings (paths under the OS user's profile among them),
/// secrets and extensions are refused by the walk on both paths, the error
/// naming what was refused. The app's instance, which the agent's SQL
/// reaches, holds no lockdown, so the walk is all that refuses them there.
#[test]
fn settings_functions_are_refused() {
    let cases = [
        ("SELECT * FROM duckdb_settings()", "duckdb_settings"),
        ("SELECT * FROM pg_catalog.pg_settings", "pg_settings"),
        ("SELECT * FROM duckdb_secrets()", "duckdb_secrets"),
        ("SELECT * FROM duckdb_extensions()", "duckdb_extensions"),
        // A built-in view over a refused function: its body is not walked,
        // so the view itself is refused by name.
        ("SELECT * FROM duckdb_logs", "duckdb_logs"),
    ];
    let (_d, case) = loaded();
    for (sql, name) in cases {
        let e = on(&case, sql).unwrap_err();
        assert_eq!(e.code(), "invalid", "app: {sql}: {e}");
        assert!(e.to_string().contains(name), "app: {sql}: {e}");
    }
    let path = case.path().to_path_buf();
    drop(case);
    for (sql, name) in cases {
        let e = query_sql(&path, sql, 100, 0).unwrap_err();
        assert_eq!(e.code(), "invalid", "locked: {sql}: {e}");
        assert!(e.to_string().contains(name), "locked: {sql}: {e}");
    }
}

/// DuckDB answers a name it cannot find with a scan of the file the whole
/// qualified name spells; the app's instance has external access on, so
/// every such name is refused before it runs.
#[test]
fn a_replacement_scan_of_a_path_is_refused() {
    let (_d, case) = loaded();
    for sql in [
        "select * from 'x.csv'",
        "select * from \"C:\\x.csv\"",
        "select * from x.parquet",
        "select * from 'C:/x.csv'",
        "select * from \"evidence/x.json\"",
    ] {
        let e = on(&case, sql).unwrap_err();
        assert_eq!(e.code(), "invalid", "{sql}: {e}");
        assert!(
            e.to_string().contains("may not name the table"),
            "{sql}: {e}"
        );
    }
    // A qualifier the walk allows, with a file's extension as the table:
    // not a relation of the case, so refused as one, never looked up.
    for sql in [
        "select * from main.csv",
        "select * from ox.parquet",
        "select * from ox_case.csv",
        "select * from src_1.json",
        "select * from system.main.csv",
        "select * from temp.csv",
        "select * from information_schema.csv",
        "describe main.csv",
        "summarize ox.csv",
        "select * from (describe main.csv)",
        "with c as (select 1) select * from c, main.csv",
    ] {
        let e = on(&case, sql).unwrap_err();
        assert_eq!(e.code(), "invalid", "{sql}: {e}");
        assert!(e.to_string().contains("not a relation"), "{sql}: {e}");
    }
    // The case's own qualified names still run.
    for (sql, expected) in [
        ("select count(*) from main.evtxtriage_events", "11"),
        ("select count(*) from MAIN.evtxtriage_events", "11"),
        ("select count(*) from ox.source", "1"),
        ("select count(*) from Ox.Source", "1"),
        (
            "select count(*) > 0 from information_schema.tables where table_schema = 'ox'",
            "true",
        ),
    ] {
        let r = on(&case, sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
        assert_eq!(r.rows, vec![vec![s(expected)]], "{sql}");
    }
}

/// The locked path attaches the case as `ox_case`; in the app the case is
/// the instance's default database. A name qualified by `ox_case` is not a
/// relation there and is refused, so it reads nothing else instead.
#[test]
fn the_case_catalog_is_named_only_on_the_locked_path() {
    let (_d, case) = loaded();
    for sql in [
        "select count(*) from ox_case.evtxtriage_events",
        "select count(*) from ox_case.main.evtxtriage_events",
    ] {
        let e = on(&case, sql).unwrap_err();
        assert_eq!(e.code(), "invalid", "{sql}: {e}");
        assert!(e.to_string().contains("ox_case"), "{sql}: {e}");
    }
    // The app's own name for its default database is no qualifier either.
    let own = case
        .scalar_text("SELECT current_database()")
        .unwrap()
        .unwrap();
    let e = on(
        &case,
        &format!("select count(*) from \"{own}\".main.evtxtriage_events"),
    )
    .unwrap_err();
    assert_eq!(e.code(), "invalid", "{e}");
}

/// The app's instance can hold what the locked one never had: a database
/// another connection attached, and that connection's temporary tables.
#[test]
fn other_databases_of_the_app_instance_are_refused() {
    let (d, case) = loaded();
    let other = d.path().join("other.duckdb");
    // Executed for its effect; it answers no row.
    let _ = case.scalar_text(&format!(
        "ATTACH '{}' AS other",
        other.to_str().unwrap().replace('\'', "''")
    ));
    let _ = case.scalar_text("CREATE TABLE other.main.t AS SELECT 42 AS x");
    let _ = case.scalar_text("CREATE TEMP TABLE tt AS SELECT 42 AS x");
    assert_eq!(n(&case, "SELECT x FROM other.main.t"), 42);
    assert_eq!(n(&case, "SELECT x FROM temp.tt"), 42);
    for sql in [
        "select * from other.t",
        "select * from other.main.t",
        "select * from temp.tt",
        "select * from temp.main.tt",
        "show tables from other",
        "show tables from other.main",
    ] {
        let e = on(&case, sql).unwrap_err();
        assert_eq!(e.code(), "invalid", "{sql}: {e}");
    }
}

#[test]
fn a_long_query_is_interrupted_at_its_limit() {
    let (_d, case) = loaded();
    let started = Instant::now();
    let e = query_sql_on(&case, RUNAWAY, 10, 0, Duration::from_secs(1), &go()).unwrap_err();
    let took = started.elapsed();
    assert_eq!(e.code(), "invalid", "{e}");
    assert!(e.to_string().contains("time limit of 1 s"), "{e}");
    assert!(
        took < Duration::from_secs(10),
        "stopped only after {took:?}"
    );
    // The next query is not stopped by it.
    assert_eq!(
        query_sql_on(&case, "select 1", 10, 0, Duration::from_secs(1), &go())
            .unwrap()
            .rows,
        vec![vec![s("1")]]
    );
}

#[test]
fn cancel_stops_a_running_query() {
    let (_d, case) = loaded();
    let cancel = go();
    let started = Instant::now();
    let e = std::thread::scope(|s| {
        s.spawn(|| {
            std::thread::sleep(Duration::from_millis(300));
            cancel.store(true, Ordering::SeqCst);
        });
        query_sql_on(&case, RUNAWAY, 10, 0, SQL_TIME_LIMIT, &cancel).unwrap_err()
    });
    let took = started.elapsed();
    assert_eq!(e.code(), "invalid", "{e}");
    assert!(e.to_string().contains("cancelled"), "{e}");
    assert!(took >= Duration::from_millis(300), "{took:?}");
    assert!(took < Duration::from_secs(5), "stopped only after {took:?}");
    // A query whose cancel is already set does not run.
    let set = AtomicBool::new(true);
    let e = query_sql_on(&case, "select 1", 10, 0, SQL_TIME_LIMIT, &set).unwrap_err();
    assert!(e.to_string().contains("cancelled"), "{e}");
}

/// The interrupt that stops a query reaches its dedicated connection only:
/// a statement running on another connection to the same instance keeps
/// running until it is interrupted on its own connection.
#[test]
fn an_interrupt_stops_only_the_query_connection() {
    let (_d, case) = loaded();
    let other = case.try_clone().unwrap();
    let handle = other.interrupt_handle();
    let (done, finished) = mpsc::channel();
    let runner = std::thread::spawn(move || {
        // Minutes of work uninterrupted.
        let _ = done.send(other.scalar_i64("SELECT max(range % 7) FROM range(10000000000)"));
    });
    std::thread::sleep(Duration::from_millis(200));
    let cancel = go();
    let e = std::thread::scope(|s| {
        s.spawn(|| {
            std::thread::sleep(Duration::from_millis(300));
            cancel.store(true, Ordering::SeqCst);
        });
        query_sql_on(&case, RUNAWAY, 10, 0, SQL_TIME_LIMIT, &cancel).unwrap_err()
    });
    assert!(e.to_string().contains("cancelled"), "{e}");
    // An instance-wide interrupt would have ended it by now.
    assert!(
        matches!(
            finished.recv_timeout(Duration::from_millis(750)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ),
        "the other connection's statement was stopped by the query's interrupt"
    );
    let first = Instant::now();
    let result = loop {
        handle.interrupt();
        match finished.recv_timeout(Duration::from_millis(50)) {
            Ok(result) => break result,
            Err(mpsc::RecvTimeoutError::Timeout) if first.elapsed() < Duration::from_secs(5) => {}
            Err(e) => panic!("the other statement did not stop: {e}"),
        }
    };
    assert!(result.unwrap_err().to_string().contains("INTERRUPT"));
    runner.join().unwrap();
}

/// The writer is the connection the test passes in. A query that ran on it
/// and left its transaction open when it failed or was interrupted (`BEGIN`
/// without the `ROLLBACK`) would fail the mark that follows: DuckDB refuses
/// the mark's own transaction inside it.
#[test]
fn the_writer_still_works_after_a_refused_query() {
    let (_d, mut case) = with_entry();
    let row = first_row(&case);
    for sql in [
        "DROP TABLE ox.entry",
        "select 1; select 2",
        "select * from main.csv",
        "select cast('not a number' as integer)",
        "select * from no_such_relation",
    ] {
        assert_eq!(on(&case, sql).unwrap_err().code(), "invalid", "{sql}");
    }
    assert!(query_sql_on(&case, RUNAWAY, 10, 0, Duration::from_secs(1), &go()).is_err());
    let marked = mark_suspicious(&mut case, &[row], &analyst()).unwrap();
    assert!(marked[0].done, "{marked:?}");
    // And reads still see what the writer committed.
    assert_eq!(
        on(&case, "select count(*) from ox.row_mark").unwrap().rows,
        vec![vec![s("1")]]
    );
}

#[test]
fn check_reports_the_position() {
    let c = sql_check("SELEC 1").unwrap();
    assert!(!c.ok);
    assert_eq!(c.position, Some(0));
    assert!(c.message.unwrap().contains("SELEC"));
    // DuckDB 2.0's parser points at the `from` that lacks its table, where
    // 1.x pointed past the end of the text.
    let c = sql_check("select 1 from").unwrap();
    assert_eq!((c.ok, c.position), (false, Some(9)));
    // A refusal of the walk points at what it refused, in characters.
    let c = sql_check("select * from read_text('x')").unwrap();
    assert_eq!((c.ok, c.position), (false, Some(14)));
    let c = sql_check("select 'éé', read_text('x')").unwrap();
    assert_eq!((c.ok, c.position), (false, Some(13)));
    assert!(c.message.unwrap().contains("read_text"));
    // Not a SELECT, or two: refused, wherever DuckDB says.
    assert!(!sql_check("drop table ox.entry").unwrap().ok);
    assert!(!sql_check("select 1; select 2").unwrap().ok);
    assert!(
        !sql_check(&"x".repeat(oxl_engine::SQL_TEXT_MAX + 1))
            .unwrap()
            .ok
    );
    let fine = sql_check("select count(*) from evtxtriage_events").unwrap();
    assert_eq!((fine.ok, fine.message, fine.position), (true, None, None));
    assert!(fine.params.is_empty());
}

#[test]
fn check_names_the_placeholders_in_order_of_first_use() {
    // The SQL tab's fill-in boxes come from here, so the window never parses a placeholder itself: the names are
    // `params_of`'s, each once, in the order first used, and a comment's or a quoted identifier's are not counted.
    let c = sql_check(
        "-- [ignored]\nselect '[host]' as h, \"[nope]\" from t where n > [min] and h = '[host]' and m < [max]",
    )
    .unwrap();
    assert_eq!(c.params, vec!["host", "min", "max"]);
    // A refused text still names them: the boxes do not vanish while the analyst is typing.
    let refused = sql_check("select [n] from").unwrap();
    assert!(!refused.ok);
    assert_eq!(refused.params, vec!["n"]);
    // A text over the cap is not scanned: it names none.
    let long = format!("select [a] {}", " ".repeat(oxl_engine::SQL_TEXT_MAX));
    let over = sql_check(&long).unwrap();
    assert!(!over.ok && over.params.is_empty());
}

/// Final review I5, ruling R-F1: a DuckDB TIMESTAMP holds no zone, so its
/// text has no `Z` and the result says it is zone-unknown; a TIMESTAMP WITH
/// TIME ZONE is an instant, shown as UTC with `Z`. Neither is converted to a
/// display zone (R-15a). The precisions of TIMESTAMP are zone-unknown alike,
/// and a catalogued column typed TIMESTAMP is one too: SQL sees its type,
/// not the catalog. Turns red if a zone-unknown time gets a `Z` again, or if
/// a column's semantics is not the one its type gives.
#[test]
fn a_zone_unknown_timestamp_is_shown_without_z_and_a_utc_one_with_it() {
    use oxl_engine::TimeSemantics::{Unknown, Utc};
    let (d, case) = loaded();
    let r = on(
        &case,
        "SELECT TIMESTAMP '2026-01-05 02:15:44.5' AS plain, \
                TIMESTAMPTZ '2026-01-05 04:15:44.5+02:00' AS instant, \
                CAST(TIMESTAMP '2026-01-05 02:15:44' AS TIMESTAMP_MS) AS ms, \
                'text' AS v, \
                CAST(NULL AS TIMESTAMP) AS nothing",
    )
    .unwrap();
    assert_eq!(
        r.types,
        [
            "TIMESTAMP",
            "TIMESTAMP WITH TIME ZONE",
            "TIMESTAMP_MS",
            "VARCHAR",
            "TIMESTAMP"
        ]
    );
    assert_eq!(
        r.rows,
        vec![vec![
            s("2026-01-05T02:15:44.500000"),
            s("2026-01-05T02:15:44.500000Z"),
            s("2026-01-05T02:15:44.000000"),
            s("text"),
            None,
        ]]
    );
    assert_eq!(
        r.time_semantics,
        [Some(Unknown), Some(Utc), Some(Unknown), None, Some(Unknown)]
    );
    // A catalogued UTC column is a TIMESTAMP to SQL: shown as typed.
    let r = on(&case, "SELECT min(TimeCreated) AS t FROM evtxtriage_events").unwrap();
    assert_eq!(r.rows, vec![vec![s("2026-01-05T02:13:58.204000")]]);
    assert_eq!(r.time_semantics, [Some(Unknown)]);
    // An infinite timestamp is DuckDB's own text, unchanged.
    let r = on(&case, "SELECT 'infinity'::TIMESTAMP AS t").unwrap();
    assert_eq!(r.rows, vec![vec![s("infinity")]]);

    // The CSV export writes DuckDB's own text of each: the zone-unknown
    // time as written, the instant in UTC with its `+00` offset.
    let path = d.path().join("times.csv");
    sql_export(
        &case,
        "SELECT TIMESTAMP '2026-01-05 02:15:44.5' AS plain, \
                TIMESTAMPTZ '2026-01-05 04:15:44.5+02:00' AS instant",
        &path,
        &go(),
        no_gate,
    )
    .unwrap();
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        "plain,instant\n2026-01-05 02:15:44.5,2026-01-05 02:15:44.5+00\n"
    );
}

/// Final review Minor (T17): a starter query over a relation the case does
/// not have says which relation that is, from its own `-- needs:` line (the
/// starter's `needs`), not DuckDB's catalog error; and the code is said
/// once. A query without that line, or whose needs the case has, keeps
/// DuckDB's reason. Turns red if the raw catalog error comes back for a
/// starter query, or if a relation the case has is named as missing.
#[test]
fn a_starter_query_over_a_missing_relation_names_what_the_case_lacks() {
    let (_d, case) = loaded();
    let journal = oxl_engine::starter()
        .into_iter()
        .find(|q| q.title == "Deletion evidence from the journal")
        .unwrap();
    assert_eq!(journal.needs, ["mftriage_usn"]);
    let params = std::collections::BTreeMap::from([
        ("from".to_string(), "2026-01-01 00:00:00".to_string()),
        ("to".to_string(), "2026-01-31 00:00:00".to_string()),
    ]);
    let sql = oxl_engine::fill(&journal.sql, &params).unwrap();
    let e = on(&case, &sql).unwrap_err();
    assert_eq!(e.code(), "invalid");
    assert_eq!(
        e.to_string(),
        "invalid: the case has no mftriage_usn, which this query needs (its `-- needs:` line)"
    );
    assert_eq!(e.to_string().matches("invalid:").count(), 1);

    // Its needs named, but only those the case lacks.
    let both = "-- needs: evtxtriage_events, mftriage_usn\nSELECT count(*) FROM mftriage_usn, evtxtriage_events";
    assert_eq!(
        on(&case, both).unwrap_err().to_string(),
        "invalid: the case has no mftriage_usn, which this query needs (its `-- needs:` line)"
    );
    // No `-- needs:` line: DuckDB's own reason.
    let plain = on(&case, "SELECT * FROM mftriage_usn")
        .unwrap_err()
        .to_string();
    assert!(
        plain.contains("Table with name mftriage_usn does not exist"),
        "{plain}"
    );
    // Needs the case has: whatever else is missing is DuckDB's to say.
    let other = on(
        &case,
        "-- needs: evtxtriage_events\nSELECT * FROM not_loaded_yet",
    )
    .unwrap_err()
    .to_string();
    assert!(
        other.contains("Table with name not_loaded_yet does not exist"),
        "{other}"
    );
}

#[test]
fn export_writes_every_row() {
    let (d, case) = loaded();
    let path = d.path().join("rows.csv");
    let sql = "select range as n, 'v' || range as label, NULL as nothing from range(2500)";
    assert_eq!(sql_export(&case, sql, &path, &go(), no_gate).unwrap(), 2500);
    let text = std::fs::read_to_string(&path).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2501);
    assert_eq!(lines[0], "n,label,nothing");
    assert_eq!(lines[1], "0,v0,");
    assert_eq!(lines[1001], "1000,v1000,");
    assert_eq!(lines[2500], "2499,v2499,");
    assert!(!partial(&path).exists());

    // DuckDB's text of each value, a timestamp included.
    let times = d.path().join("times.csv");
    let rows = sql_export(
        &case,
        "select TIMESTAMP '2026-01-05 02:15:44' as t, [1, 2] as l",
        &times,
        &go(),
        no_gate,
    )
    .unwrap();
    assert_eq!(rows, 1);
    assert_eq!(
        std::fs::read_to_string(&times).unwrap(),
        "t,l\n2026-01-05 02:15:44,\"[1, 2]\"\n"
    );

    // Cancelled: nothing at the target, no partial file left.
    let cancelled = d.path().join("cancelled.csv");
    let e = sql_export(&case, sql, &cancelled, &AtomicBool::new(true), no_gate).unwrap_err();
    assert!(e.to_string().contains("cancelled"), "{e}");
    assert!(!cancelled.exists() && !partial(&cancelled).exists());

    // Through the same gate as a query: nothing is written.
    let refused = d.path().join("refused.csv");
    for bad in [
        "select * from main.csv",
        "select getenv('PATH')",
        "DROP TABLE ox.entry",
    ] {
        let e = sql_export(&case, bad, &refused, &go(), no_gate).unwrap_err();
        assert_eq!(e.code(), "invalid", "{bad}: {e}");
        assert!(!refused.exists() && !partial(&refused).exists(), "{bad}");
    }

    // Never into a run folder or over the case file (step 3's rule).
    let run = PathBuf::from(&sources(&case).unwrap()[0].path);
    let inside = run.join("rows.csv");
    assert_eq!(
        sql_export(&case, "select 1", &inside, &go(), no_gate)
            .unwrap_err()
            .code(),
        "refused"
    );
    assert!(!inside.exists());
    assert_eq!(
        sql_export(&case, "select 1", case.path(), &go(), no_gate)
            .unwrap_err()
            .code(),
        "refused"
    );
}

#[test]
fn export_stops_when_cancelled_while_it_runs() {
    let (d, case) = loaded();
    let path = d.path().join("runaway.csv");
    let cancel = go();
    let e = std::thread::scope(|s| {
        s.spawn(|| {
            std::thread::sleep(Duration::from_millis(300));
            cancel.store(true, Ordering::SeqCst);
        });
        sql_export(&case, RUNAWAY, &path, &cancel, no_gate).unwrap_err()
    });
    assert!(e.to_string().contains("cancelled"), "{e}");
    assert!(!path.exists() && !partial(&path).exists());
}

/// A load that made the target's folder a source while the rows were
/// written is seen by the second check, made once the guard is taken: the
/// export is refused and nothing lands inside the run. The load is run as
/// the guard is taken, standing for one that finished just before the app's
/// write gate was free; that the guard is then held across the check and
/// the rename is `an_export_holds_its_guard_across_the_rename`'s.
#[test]
fn an_export_refuses_a_target_a_load_made_part_of_a_source_meanwhile() {
    let (d, mut case) = loaded();
    let reader = case.try_clone().unwrap();
    let run = oxl_fixtures::app_timed(&d.path().join("later"));
    let target = run.join("rows.csv");
    let e = sql_export(&reader, "select 1 as n", &target, &go(), |_| {
        load_run(&mut case, &run, &analyst())
    })
    .unwrap_err();
    assert_eq!(e.code(), "refused", "{e}");
    assert!(!target.exists() && !partial(&target).exists());
    // The guard's own error ends the export the same way.
    let elsewhere = d.path().join("rows.csv");
    let e = sql_export(&reader, "select 1 as n", &elsewhere, &go(), |_| {
        Err::<(), _>(oxl_engine::EngineError::Invalid("cancelled".into()))
    })
    .unwrap_err();
    assert!(e.to_string().contains("cancelled"), "{e}");
    assert!(!elsewhere.exists() && !partial(&elsewhere).exists());
    // With nothing in the way it lands.
    let rows = sql_export(&reader, "select 1 as n", &elsewhere, &go(), |_| Ok(()));
    assert_eq!(rows.unwrap(), 1);
}

/// What a test's guard records when it is released: whether the export's
/// file was already in place, i.e. whether the guard was held across the
/// second check and the rename.
struct Held {
    target: PathBuf,
    published_while_held: Rc<Cell<Option<bool>>>,
}

impl Drop for Held {
    fn drop(&mut self) {
        self.published_while_held.set(Some(self.target.exists()));
    }
}

/// The guard is held until the file is in place: released only after the
/// rename, never before the second check or between it and the rename.
#[test]
fn an_export_holds_its_guard_across_the_rename() {
    let (d, case) = loaded();
    let target = d.path().join("held.csv");
    let seen = Rc::new(Cell::new(None));
    let rows = sql_export(&case, "select 1 as n", &target, &go(), |_| {
        assert!(!target.exists(), "published before the guard was taken");
        Ok(Held {
            target: target.clone(),
            published_while_held: Rc::clone(&seen),
        })
    })
    .unwrap();
    assert_eq!(rows, 1);
    assert_eq!(
        seen.get(),
        Some(true),
        "the guard was released before the rename"
    );
}

/// A cancel that comes once the rows are written, while the export waits
/// for its guard, still stops the file being published.
#[test]
fn a_cancel_while_the_guard_is_awaited_stops_the_publish() {
    let (d, case) = loaded();
    let target = d.path().join("late.csv");
    std::fs::write(
        &target,
        "an earlier export
",
    )
    .unwrap();
    let cancel = go();
    let e = sql_export(&case, "select 1 as n", &target, &cancel, |_| {
        cancel.store(true, Ordering::SeqCst);
        Ok(())
    })
    .unwrap_err();
    assert!(e.to_string().contains("cancelled"), "{e}");
    assert_eq!(
        std::fs::read_to_string(&target).unwrap(),
        "an earlier export
"
    );
    assert!(!partial(&target).exists());
}

/// A partial file the export cannot remove is reported beside the error that
/// ended the export, not dropped.
#[test]
fn an_export_says_when_its_partial_file_could_not_be_removed() {
    let (d, case) = loaded();
    let target = d.path().join("stuck.csv");
    let stuck = partial(&target);
    let e = sql_export(&case, "select 1 as n", &target, &go(), |_| {
        // Something else takes the partial file's name meanwhile, and a
        // folder with a file in it is not removed as a file.
        std::fs::remove_file(&stuck).unwrap();
        std::fs::create_dir(&stuck).unwrap();
        std::fs::write(stuck.join("theirs"), b"not ours").unwrap();
        Err::<(), _>(oxl_engine::EngineError::Invalid("the guard said no".into()))
    })
    .unwrap_err();
    let text = e.to_string();
    assert!(text.contains("the guard said no"), "{text}");
    assert!(text.contains("could not be removed"), "{text}");
    assert_eq!(std::fs::read(stuck.join("theirs")).unwrap(), b"not ours");
    assert!(!target.exists());
}

#[test]
fn a_result_with_the_row_id_says_which_column() {
    let (_d, case) = loaded();
    for (sql, expected) in [
        ("select EventId, _ox_row from evtxtriage_events", Some(1)),
        ("select _ox_row, EventId from evtxtriage_events", Some(0)),
        ("select EventId from evtxtriage_events", None),
        // Named so but not the BIGINT row id.
        (
            "select CAST(_ox_row AS VARCHAR) AS _ox_row from evtxtriage_events",
            None,
        ),
        ("select 1 AS _ox_row", None),
        // The BIGINT row id under another name.
        ("select _ox_row AS row_id from evtxtriage_events", None),
    ] {
        let r = on(&case, sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
        assert_eq!(r.row_id_column, expected, "{sql}: {:?}", r.types);
    }
    // The locked path says the same.
    let path = case.path().to_path_buf();
    drop(case);
    let r = query_sql(
        &path,
        "select EventId, _ox_row from evtxtriage_events",
        10,
        0,
    )
    .unwrap();
    assert_eq!(r.row_id_column, Some(1));
}

#[test]
fn the_extension_settings_are_off_on_every_open() {
    let (_d, case) = loaded();
    let path = case.path().to_path_buf();
    let settings = |case: &Case| {
        case.scalar_text(
            "SELECT string_agg(name || '=' || value, ',' ORDER BY name) FROM duckdb_settings() \
             WHERE name IN ('autoinstall_known_extensions', 'autoload_known_extensions', \
                            'allow_community_extensions')",
        )
        .unwrap()
        .unwrap()
    };
    const OFF: &str = "allow_community_extensions=false,autoinstall_known_extensions=false,\
                       autoload_known_extensions=false";
    // Created (the fixture), and through a clone of it.
    assert_eq!(settings(&case), OFF);
    assert_eq!(settings(&case.try_clone().unwrap()), OFF);
    drop(case);
    // Opened to change it, and opened to read it.
    assert_eq!(settings(&Case::open(&path).unwrap()), OFF);
    assert_eq!(settings(&Case::open_read_only(&path).unwrap()), OFF);
}

/// A size as DuckDB writes one (`"12.3 GiB"`), in bytes, as written; `None`
/// for a text that states no size.
fn shown_bytes(text: &str) -> Option<f64> {
    let (n, unit) = text.split_once(' ')?;
    let scale = match unit {
        "bytes" => 1.0,
        "KiB" => 1024.0,
        "MiB" => 1024.0 * 1024.0,
        "GiB" => 1024.0 * 1024.0 * 1024.0,
        "TiB" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => return None,
    };
    Some(n.parse::<f64>().ok()? * scale)
}

/// The instance's memory and spill bounds (ruling R-4a) are in force on
/// every open, each no looser than its cap nor than the default DuckDB
/// computes on this machine (read from a fresh instance). Spilling into the
/// case's own temporary directory stays allowed: loads need it.
#[test]
fn the_memory_and_spill_limits_are_set_on_every_open() {
    let setting = |conn: &duckdb::Connection, name: &str| -> String {
        conn.query_row(
            "SELECT value FROM duckdb_settings() WHERE name = ?",
            [name],
            |r| r.get(0),
        )
        .unwrap()
    };
    let fresh = duckdb::Connection::open_in_memory().unwrap();
    let defaults = [
        (
            "memory_limit",
            setting(&fresh, "memory_limit"),
            CASE_MEMORY_LIMIT,
        ),
        (
            "max_temp_directory_size",
            setting(&fresh, "max_temp_directory_size"),
            CASE_SPILL_MAX,
        ),
    ];
    let (_d, case) = loaded();
    let path = case.path().to_path_buf();
    let check = |case: &Case| {
        for (name, default, cap) in &defaults {
            let shown = case
                .scalar_text(&format!(
                    "SELECT value FROM duckdb_settings() WHERE name = '{name}'"
                ))
                .unwrap()
                .unwrap();
            let in_force = shown_bytes(&shown).unwrap_or_else(|| panic!("{name} = {shown}"));
            // Shown to one decimal: allow that rounding.
            let slack = in_force / 100.0;
            assert!(
                in_force <= *cap as f64 + slack,
                "{name} = {shown}, cap {cap}"
            );
            if let Some(default) = shown_bytes(default) {
                assert!(
                    in_force <= default + slack,
                    "{name} = {shown}, default {default}"
                );
                // And not needlessly tighter than both.
                let expected = default.min(*cap as f64);
                assert!(
                    in_force >= expected * 0.98,
                    "{name} = {shown}, expected {expected}"
                );
            } else {
                // DuckDB states no size until it first spills: the cap.
                assert!(in_force >= *cap as f64 * 0.99, "{name} = {shown}");
            }
        }
    };
    check(&case);
    check(&case.try_clone().unwrap());
    // The temporary directory is the case data folder's `tmp`, not none.
    let temp = case
        .scalar_text("SELECT value FROM duckdb_settings() WHERE name = 'temp_directory'")
        .unwrap()
        .unwrap();
    assert!(
        temp.ends_with(".data/tmp") || temp.ends_with(".data\\tmp"),
        "{temp}"
    );
    drop(case);
    check(&Case::open(&path).unwrap());
    check(&Case::open_read_only(&path).unwrap());
}

/// The SQL statements of the repo's `docs/DuckDB.md`, in order: every
/// statement of every `sql` block that is a SELECT (or a WITH … SELECT).
fn documented_selects() -> Vec<String> {
    let doc = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../docs/DuckDB.md");
    let doc = std::fs::read_to_string(&doc).unwrap_or_else(|e| panic!("{}: {e}", doc.display()));
    let mut out = Vec::new();
    let mut fence: Option<String> = None;
    let mut block = String::new();
    for line in doc.lines() {
        if let Some(lang) = line.trim().strip_prefix("```") {
            match fence.take() {
                Some(open) => {
                    if open == "sql" {
                        out.extend(selects_of(&block));
                    }
                    block.clear();
                }
                None => fence = Some(lang.to_string()),
            }
            continue;
        }
        if fence.is_some() {
            block.push_str(line);
            block.push('\n');
        }
    }
    out
}

fn selects_of(block: &str) -> Vec<String> {
    block
        .split(';')
        .filter_map(|statement| {
            let code: String = statement
                .lines()
                .skip_while(|l| l.trim().is_empty() || l.trim_start().starts_with("--"))
                .collect::<Vec<_>>()
                .join("\n");
            let head = code.trim_start().to_ascii_lowercase();
            (head.starts_with("select") || head.starts_with("with")).then_some(code)
        })
        .collect()
}

/// The doc's timeline around an anchor, with the two legs the fixture has.
const AROUND: &str = "WITH anchor AS (SELECT TIMESTAMP '2026-01-05 02:15:44' AS t,                       INTERVAL 1 MINUTE AS w)      SELECT e.ts, e.src, e.what, e.who FROM (        SELECT TimeCreated AS ts, 'EVTX' AS src,               Channel || ' ' || EventId || ' ' || coalesce(MapDescription, '') AS what,               coalesce(UserName, '') AS who FROM evtxtriage_events        UNION ALL SELECT RunTime, 'Prefetch', ExecutableName, '' FROM petriage_timeline      ) e, anchor p      WHERE e.ts BETWEEN p.t - p.w AND p.t + p.w ORDER BY e.ts";

/// The doc's statements the fixture cannot run, each named by text only it
/// contains, with the error both paths must give: the relation (or column)
/// the fixture lacks, or the refusal of a statement that reads a file. No
/// fixture is added for them (ruling R-4b).
const CANNOT_RUN: [(&str, &str); 21] = [
    (
        "WHERE KeyLastWriteTimestamp > TIMESTAMP",
        "Table with name amcachetriage_device_containers does not exist",
    ),
    (
        "FROM raw_amcachetriage_device_containers",
        "Table with name raw_amcachetriage_device_containers does not exist",
    ),
    (
        "WHERE \"KeyLastWriteTimestamp\" IS NULL",
        "Table with name amcachetriage_device_containers does not exist",
    ),
    (
        "SELECT KeyLastWriteTimestamp, KeyLastWriteTimestamp__text",
        "Table with name amcachetriage_device_containers does not exist",
    ),
    (
        "FROM letriage_main",
        "Table with name letriage_main does not exist",
    ),
    (
        "read_json('duckdb/datasets.json')",
        "may not read from the table function read_json",
    ),
    (
        "FROM triage_coverage",
        "Table with name triage_coverage does not exist",
    ),
    (
        "FROM jletriage_auto",
        "Table with name jletriage_auto does not exist",
    ),
    (
        "lag(EventRecordId)",
        "Referenced column \"EventRecordId\" not found",
    ),
    (
        "SELECT Provider, EventId",
        "Referenced column \"Provider\" not found",
    ),
    (
        "FROM triage_timeline, anchor",
        "Table with name triage_timeline does not exist",
    ),
    (
        "FROM amcachetriage_unassociated_file_entries",
        "Table with name amcachetriage_unassociated_file_entries does not exist",
    ),
    (
        "LIKE '%FileDelete%'",
        "Table with name mftriage_usn does not exist",
    ),
    (
        "FROM some_untyped_view",
        "Table with name some_untyped_view does not exist",
    ),
    (
        "FROM stack_hayabusa_events",
        "Table with name stack_hayabusa_events does not exist",
    ),
    (
        "FROM ext_hayabusa_json_timeline",
        "Table with name ext_hayabusa_json_timeline does not exist",
    ),
    (
        "FROM stack_logons_unfiltered",
        "Table with name stack_logons_unfiltered does not exist",
    ),
    (
        "FROM triage_events",
        "Table with name triage_events does not exist",
    ),
    (
        "FROM triage_timeline\nWHERE",
        "Table with name triage_timeline does not exist",
    ),
    (
        "FROM mftriage_mft",
        "Table with name mftriage_mft does not exist",
    ),
    (
        "FROM rbtriage_main",
        "Table with name rbtriage_main does not exist",
    ),
];

/// Every SELECT of `docs/DuckDB.md` answers the same through `query_sql_on`,
/// on the case open read-write, as through `query_sql` on the case closed:
/// the same columns, types and rows. A statement the fixture cannot run is
/// named in `CANNOT_RUN` and fails on both with the error it names.
#[test]
fn the_documented_selects_answer_the_same_on_both_paths() {
    let mut selects = documented_selects();
    let documented = selects.len();
    // Two of the doc's shapes the fixture can only answer adapted, as
    // `duckdb_md_queries.rs` runs them: the raw view, and the timeline
    // around an anchor with the legs the fixture has.
    selects.push("SELECT * FROM raw_evtxtriage_events LIMIT 5".to_string());
    selects.push(AROUND.to_string());
    let (_d, case) = loaded();
    let path = case.path().to_path_buf();
    let in_app: Vec<_> = selects.iter().map(|sql| on(&case, sql)).collect();
    drop(case);
    let locked: Vec<_> = selects
        .iter()
        .map(|sql| query_sql(&path, sql, 100, 0))
        .collect();
    let mut answered = Vec::new();
    let mut failed = Vec::new();
    for ((sql, app), lock) in selects.iter().zip(&in_app).zip(&locked) {
        match (app, lock) {
            (Ok(a), Ok(l)) => {
                answered.push(sql.lines().next().unwrap_or_default().trim().to_string());
                // Rows compared as a set: several of the doc's statements
                // order by a count that ties, and DuckDB orders ties as its
                // threads finish, on either path.
                let sorted = |r: &SqlResult| {
                    let mut rows = r.rows.clone();
                    rows.sort();
                    rows
                };
                assert_eq!(
                    (
                        &a.columns,
                        &a.types,
                        sorted(a),
                        a.truncated,
                        a.row_id_column
                    ),
                    (
                        &l.columns,
                        &l.types,
                        sorted(l),
                        l.truncated,
                        l.row_id_column
                    ),
                    "{sql}"
                );
            }
            (Err(a), Err(l)) => {
                // Exactly one entry of `CANNOT_RUN` names this statement,
                // and both paths fail it with the error that entry names.
                let entry: Vec<_> = CANNOT_RUN
                    .iter()
                    .filter(|(label, _)| sql.contains(label))
                    .collect();
                let [(label, error)] = entry[..] else {
                    panic!(
                        "{sql}
failed on both paths without one CANNOT_RUN entry: {entry:?}
{a}"
                    )
                };
                for e in [a, l] {
                    assert_eq!(e.code(), "invalid", "{sql}: {e}");
                    assert!(
                        e.to_string().contains(error),
                        "{sql}
expected {error:?}: {e}"
                    );
                }
                failed.push(*label);
            }
            (a, l) => panic!(
                "{sql}\napp: {:?}\nlocked: {:?}",
                a.as_ref().map(|_| "ok"),
                l.as_ref().map(|_| "ok")
            ),
        }
    }
    // Pinned so that a doc change, or a path that starts refusing what it
    // answered, is seen: the doc's SELECTs, every one that cannot run (each
    // `CANNOT_RUN` entry once, in the doc's order), and those the fixture
    // answers (by their first line).
    assert_eq!(documented, 28, "{selects:#?}");
    let expected: Vec<&str> = CANNOT_RUN.iter().map(|(label, _)| *label).collect();
    assert_eq!(failed, expected);
    assert_eq!(
        answered,
        [
            "SELECT Channel, count(*) AS events,",
            "WITH e AS (",
            "SELECT TimeCreated, Channel, EventId, MapDescription, UserName, Computer",
            "SELECT count(*) FILTER (WHERE TimeCreated IS NULL AND TimeCreated__text <> '') AS cast_failures,",
            "WITH e AS (",
            "SELECT _triage_host AS host, count(*) AS \"Count\", Channel, EventID,",
            "SELECT _triage_host AS host, count(*) AS \"Count\",",
            "SELECT * FROM raw_evtxtriage_events LIMIT 5",
            AROUND,
        ]
    );
}

/// Ruling R-11e: the SQL tab's schema carries each relation view's stored
/// active row count, which is what the grid counts, and the columns DuckDB
/// says the view has, as `describe_on` reads them; the case tables come
/// after.
#[test]
fn describe_case_counts_from_the_catalog_and_lists_the_real_columns() {
    let (_d, case) = loaded();
    let described = oxl_engine::describe_case(&case).unwrap();
    assert_eq!((described.total, described.truncated), (3, false));
    let views: Vec<&oxl_engine::Described> = described
        .items
        .iter()
        .filter(|d| d.schema == "main")
        .collect();
    assert_eq!(views.len(), 6, "each relation's view and its raw view");
    for d in &views {
        let relation = d.name.strip_prefix("raw_").unwrap_or(&d.name);
        let grid: oxl_engine::GridState =
            serde_json::from_value(serde_json::json!({ "relation": relation })).unwrap();
        let counted = oxl_engine::count_view(&case, &grid).unwrap().rows;
        assert_eq!(d.rows, Some(counted), "{}", d.name);
        let real = describe_on(&case, Some(&d.name)).unwrap();
        assert_eq!(
            serde_json::to_value(&d.columns).unwrap(),
            serde_json::to_value(&real[0].columns).unwrap(),
            "{}",
            d.name
        );
    }
    let entry = described
        .items
        .iter()
        .find(|d| d.schema == "ox" && d.name == "entry")
        .unwrap();
    assert_eq!(entry.rows, Some(0));
    assert!(
        described.items.iter().rposition(|d| d.schema == "main")
            < described.items.iter().position(|d| d.schema == "ox")
    );
}

/// Ruling R-11e: the count is the stored one, never a scan of the view. A
/// stored count moved away from the rows (a test write, the rows untouched)
/// is what `describe_case` answers, while `count_view` still counts the
/// rows; a `count(*)` of the view would answer the rows.
#[test]
fn describe_case_answers_the_stored_count_not_a_count_of_the_view() {
    let (_d, case) = loaded();
    let grid: oxl_engine::GridState =
        serde_json::from_value(serde_json::json!({ "relation": "evtxtriage_events" })).unwrap();
    let real = oxl_engine::count_view(&case, &grid).unwrap().rows;
    // Every active dataset of the relation, 1,000 rows more than it holds.
    n(
        &case,
        "UPDATE ox.source_dataset SET rows = rows + 1000 \
         WHERE relation = 'evtxtriage_events' RETURNING rows",
    );
    let stored = n(
        &case,
        "SELECT sum(sd.rows) FROM ox.source_dataset sd JOIN ox.source s ON s.id = sd.source_id \
         WHERE sd.relation = 'evtxtriage_events' AND sd.active AND NOT s.removed",
    );
    let stored = u64::try_from(stored).unwrap();
    assert!(stored >= real + 1000, "{stored} {real}");
    let described = oxl_engine::describe_case(&case).unwrap();
    for name in ["evtxtriage_events", "raw_evtxtriage_events"] {
        let d = described.items.iter().find(|d| d.name == name).unwrap();
        assert_eq!(d.rows, Some(stored), "{name}");
    }
    assert_eq!(oxl_engine::count_view(&case, &grid).unwrap().rows, real);
}

/// Ruling R-11e: bounded as the Overview is, by relation name, saying how
/// many there are and that some were left out; the case tables are always
/// listed.
#[test]
fn describe_case_is_bounded_by_relations() {
    let (_d, case) = loaded();
    let cut = oxl_engine::describe_case_bounded(&case, 2).unwrap();
    assert_eq!((cut.total, cut.truncated), (3, true));
    let relations: std::collections::BTreeSet<&str> = cut
        .items
        .iter()
        .filter(|d| d.schema == "main")
        .map(|d| d.name.strip_prefix("raw_").unwrap_or(&d.name))
        .collect();
    let mut first_two: Vec<String> = oxl_engine::relations(&case)
        .unwrap()
        .into_iter()
        .map(|r| r.name)
        .collect();
    first_two.truncate(2);
    assert_eq!(relations.into_iter().collect::<Vec<_>>(), first_two);
    assert!(cut.items.iter().any(|d| d.schema == "ox"));
    let whole = oxl_engine::describe_case_bounded(&case, 3).unwrap();
    assert_eq!((whole.total, whole.truncated), (3, false));
}
