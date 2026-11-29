//! The command line's path: a separate in-memory instance that attaches the
//! case `READ_ONLY`, locks itself down and proves it (layers 3 and 4 of the
//! module doc of `sql`), for a case no connection of this process holds.

use super::walk::{check_catalogued, the_select, CASE_ALIAS};
use super::{
    check_request, run_select, watched, Budget, Cells, Described, DescribedColumn, SqlResult,
};
use super::{SQL_MEMORY_LIMIT, SQL_TIME_LIMIT};
use crate::case::{check_format, is_lock_conflict};
use crate::error::{EngineError, Result};
use duckdb::{params, Connection};
use std::path::Path;
use std::time::Duration;
use triage_core::output::duckdb::sql::{quote_ident, quote_literal};

/// What the locked instance must report for each setting, as
/// `duckdb_settings()` spells it, checked after the lockdown.
const LOCKED_SETTINGS: [(&str, &str); 5] = [
    ("temp_directory", ""),
    ("max_temp_directory_size", "0 bytes"),
    ("memory_limit", "2.0 GiB"),
    ("enable_external_access", "false"),
    ("lock_configuration", "true"),
];

/// Run one SELECT over the case at `case_path`: up to `limit` rows from
/// `offset`. Opens its own locked connection; `case_path` must not be open
/// read-write in this process. `Invalid` for anything that is not exactly
/// one SELECT (with DuckDB's message) or a `limit` of 0 or over `MAX_LIMIT`;
/// `CaseLocked` when another connection holds the file.
pub fn query_sql(case_path: &Path, sql: &str, limit: u32, offset: u64) -> Result<SqlResult> {
    query_sql_within(case_path, sql, limit, offset, SQL_TIME_LIMIT)
}

/// `query_sql` with a time limit of the caller's, `SQL_TIME_LIMIT_MIN` to
/// `SQL_TIME_LIMIT_MAX` (`Invalid` outside it, as is SQL over
/// `SQL_TEXT_MAX` characters). A query still running when its time is up
/// is interrupted and is `Invalid`, as one needing more than
/// `SQL_MEMORY_LIMIT` is: it asked for more than a query may have here.
///
/// The time counts from when the case is open; parsing happens before, on
/// its own instance, and attaching and probing the case cost a small fixed
/// time. A query can run past its time by one bind of its SQL: DuckDB does
/// not stop a bind when interrupted (measured: an interrupted 1.6 s bind
/// took 1.6 s), so a bind under way at the deadline finishes, and only then
/// is the query stopped. `SQL_TEXT_MAX` bounds that bind.
pub fn query_sql_within(
    case_path: &Path,
    sql: &str,
    limit: u32,
    offset: u64,
    time_limit: Duration,
) -> Result<SqlResult> {
    check_request(sql, limit, offset, time_limit)?;
    let admitted = the_select(sql)?;
    let conn = locked(case_path)?;
    let budget = Budget::new(time_limit, None);
    watched(&conn, &budget, || {
        check_catalogued(&conn, &admitted.qualified)?;
        run_select(
            &conn,
            &admitted.select,
            limit,
            offset,
            &budget,
            Cells::Clipped,
        )
    })
}

/// The relation views in `main` and the case tables in `ox`, with their
/// comments, columns and row counts; only those named `name` when given
/// (`NotFound` when none is). Loaded data in `src_<n>` is not listed: the
/// views are how it is read. Opens its own locked connection, as
/// `query_sql` does; `describe_on` reads a case this process holds open.
pub fn describe(case_path: &Path, name: Option<&str>) -> Result<Vec<Described>> {
    describe_conn(&locked(case_path)?, name)
}

/// `describe` over `conn`, whose current database is the case: the locked
/// instance, or the connection of a case this process holds open.
pub(super) fn describe_conn(conn: &Connection, name: Option<&str>) -> Result<Vec<Described>> {
    let mut out = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT schema_name, table_name, 'table', comment FROM duckdb_tables() \
             WHERE database_name = current_database() AND schema_name IN ('main', 'ox') \
               AND (?::VARCHAR IS NULL OR table_name = ?) \
             UNION ALL \
             SELECT schema_name, view_name, 'view', comment FROM duckdb_views() \
             WHERE database_name = current_database() AND schema_name IN ('main', 'ox') \
               AND NOT internal AND (?::VARCHAR IS NULL OR view_name = ?) \
             ORDER BY 1, 2",
        )?;
        let mut rows = stmt.query(params![name, name, name, name])?;
        while let Some(r) = rows.next()? {
            out.push(Described {
                schema: r.get(0)?,
                name: r.get(1)?,
                kind: r.get(2)?,
                comment: non_empty(r.get(3)?),
                rows: None,
                columns: Vec::new(),
            });
        }
    }
    if out.is_empty() {
        if let Some(name) = name {
            return Err(EngineError::NotFound(format!(
                "no relation or case table named {name:?}"
            )));
        }
    }
    let mut columns = conn.prepare(
        "SELECT column_name, data_type, comment FROM duckdb_columns() \
         WHERE database_name = current_database() AND schema_name = ? AND table_name = ? \
         ORDER BY column_index",
    )?;
    for d in &mut out {
        let mut rows = columns.query(params![d.schema, d.name])?;
        while let Some(r) = rows.next()? {
            d.columns.push(DescribedColumn {
                name: r.get(0)?,
                sql_type: r.get(1)?,
                comment: non_empty(r.get(2)?),
            });
        }
        let n: i64 = conn.query_row(
            &format!(
                "SELECT count(*) FROM {}.{}",
                quote_ident(&d.schema),
                quote_ident(&d.name)
            ),
            [],
            |r| r.get(0),
        )?;
        d.rows = u64::try_from(n).ok();
    }
    Ok(out)
}

fn non_empty(text: Option<String>) -> Option<String> {
    text.filter(|t| !t.is_empty())
}

/// A fresh in-memory instance with the case at `case_path` attached
/// read-only as the default database, locked down and probed.
fn locked(case_path: &Path) -> Result<Connection> {
    if !case_path.try_exists()? {
        return Err(EngineError::NotFound(format!(
            "no case file at {}",
            case_path.display()
        )));
    }
    // ATTACH cannot bind its path, so it is embedded as a quoted literal;
    // a lossy conversion could name a different file, so none is made.
    let file = case_path.to_str().ok_or_else(|| {
        EngineError::Invalid(format!(
            "the case path {} is not valid Unicode",
            case_path.display()
        ))
    })?;
    let conn = Connection::open_in_memory()?;
    // DuckDB's default temporary directory is `.tmp` under the process's
    // current directory, which may be an evidence folder, and it stays
    // writable with external access off. With none, nothing spills.
    conn.execute_batch(&format!(
        "SET autoinstall_known_extensions = false; SET autoload_known_extensions = false; \
         SET allow_community_extensions = false; \
         SET temp_directory = ''; SET max_temp_directory_size = '0B'; \
         SET memory_limit = {};",
        quote_literal(SQL_MEMORY_LIMIT)
    ))?;
    conn.execute_batch(&format!(
        "ATTACH {} AS {CASE_ALIAS} (READ_ONLY)",
        quote_literal(file)
    ))
    .map_err(|e| {
        if is_lock_conflict(&e) {
            EngineError::CaseLocked(case_path.to_path_buf())
        } else {
            e.into()
        }
    })?;
    conn.execute_batch(&format!("USE {CASE_ALIAS}"))?;
    check_format(&conn, case_path)?;
    conn.execute_batch("SET enable_external_access = false; SET lock_configuration = true;")?;
    // DuckDB keeps an attached database's own file readable with external
    // access off, so the case cannot be the file the probe tries to read:
    // the running executable is one that certainly exists and is not it.
    let exe = std::env::current_exe()?;
    probe_lockdown(&conn, &exe.to_string_lossy())?;
    Ok(conn)
}

/// Prove the lockdown holds on `conn`: each attempt to undo it, to reach
/// outside the process or to write to the case must fail, else `Internal`
/// (no query the caller writes fixes a lockdown that did not take).
/// `existing` names a file that exists and is not attached, so that reading
/// it fails only because access is off.
///
/// The ATTACH probe names a file in a directory made for this call alone,
/// so the path is not one another process can predict and prepare, and
/// whatever a successful attach left there goes with the directory. The
/// write probe creates a table in the case as it is attached (`ox_case`);
/// it fails only because the attach is read-only.
fn probe_lockdown(conn: &Connection, existing: &str) -> Result<()> {
    let probe_dir = tempfile::TempDir::new()?;
    let probe_file = probe_dir.path().join("probe.duckdb");
    let probe_path = probe_file.to_string_lossy();
    let probes = [
        "SET enable_external_access = true".to_string(),
        "SET lock_configuration = false".to_string(),
        "SET temp_directory = '.tmp'".to_string(),
        format!("SELECT * FROM read_blob({})", quote_literal(existing)),
        format!("SELECT * FROM glob({})", quote_literal(existing)),
        format!("ATTACH {} AS ox_probe", quote_literal(&probe_path)),
        format!("CREATE TABLE {CASE_ALIAS}.main.ox_probe_write (x INTEGER)"),
    ];
    for probe in &probes {
        if conn.execute_batch(probe).is_ok() {
            let _ = conn.execute_batch("DETACH ox_probe");
            let _ = conn.execute_batch(&format!(
                "DROP TABLE IF EXISTS {CASE_ALIAS}.main.ox_probe_write"
            ));
            return Err(EngineError::Internal(format!(
                "the query connection is not locked down ({probe} succeeded)"
            )));
        }
    }
    let mut setting = conn.prepare("SELECT value FROM duckdb_settings() WHERE name = ?")?;
    for (name, expected) in LOCKED_SETTINGS {
        let value: Option<String> =
            setting
                .query_row(params![name], |r| r.get(0))
                .or_else(|e| match e {
                    duckdb::Error::QueryReturnedNoRows => Ok(None),
                    other => Err(other),
                })?;
        if value.as_deref() != Some(expected) {
            return Err(EngineError::Internal(format!(
                "the query connection is not locked down ({name} is {value:?}, not {expected:?})"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_probe_catches_an_open_connection() {
        let conn = Connection::open_in_memory().unwrap();
        let exe = std::env::current_exe().unwrap();
        let e = probe_lockdown(&conn, exe.to_str().unwrap()).unwrap_err();
        // Not the caller's mistake: no change to the query fixes it.
        assert_eq!(e.code(), "internal", "{e}");
    }

    /// The case must be attached read-only: a write to it is probed, and
    /// must fail, though every setting is as it should be.
    #[test]
    fn the_probe_catches_a_case_attached_for_writing() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("w.duckdb");
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(NO_SPILL).unwrap();
        conn.execute_batch(&format!(
            "ATTACH {} AS {CASE_ALIAS}; USE {CASE_ALIAS};",
            quote_literal(file.to_str().unwrap())
        ))
        .unwrap();
        conn.execute_batch(LOCK).unwrap();
        let exe = std::env::current_exe().unwrap();
        let e = probe_lockdown(&conn, exe.to_str().unwrap()).unwrap_err();
        assert_eq!(e.code(), "internal", "{e}");
        assert!(e.to_string().contains("CREATE TABLE"), "{e}");
        drop(conn);

        // Attached read-only, as `locked` attaches the case, it passes.
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(NO_SPILL).unwrap();
        conn.execute_batch(&format!(
            "ATTACH {} AS {CASE_ALIAS} (READ_ONLY); USE {CASE_ALIAS};",
            quote_literal(file.to_str().unwrap())
        ))
        .unwrap();
        conn.execute_batch(LOCK).unwrap();
        probe_lockdown(&conn, exe.to_str().unwrap()).unwrap();
    }

    #[test]
    fn the_probe_catches_a_locked_configuration_with_access_on() {
        // No SET gets through, so only the file probes can notice.
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("SET lock_configuration = true;")
            .unwrap();
        let exe = std::env::current_exe().unwrap();
        let e = probe_lockdown(&conn, exe.to_str().unwrap()).unwrap_err();
        assert!(e.to_string().contains("read_blob"), "{e}");
    }

    const NO_SPILL: &str =
        "SET temp_directory = ''; SET max_temp_directory_size = '0B'; SET memory_limit = '2GiB';";
    const LOCK: &str = "SET enable_external_access = false; SET lock_configuration = true;";

    #[test]
    fn the_probe_passes_a_locked_connection() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(NO_SPILL).unwrap();
        conn.execute_batch(LOCK).unwrap();
        let exe = std::env::current_exe().unwrap();
        probe_lockdown(&conn, exe.to_str().unwrap()).unwrap();
    }

    #[test]
    fn the_probe_catches_a_lockdown_that_can_still_spill() {
        // Locked, but with DuckDB's default temporary directory and limit.
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(LOCK).unwrap();
        let exe = std::env::current_exe().unwrap();
        let e = probe_lockdown(&conn, exe.to_str().unwrap()).unwrap_err();
        assert!(e.to_string().contains("temp_directory"), "{e}");
        // And each spill setting on its own is checked.
        for (keep_default, setting) in [
            ("SET temp_directory = '';", "max_temp_directory_size"),
            ("SET max_temp_directory_size = '0B';", "temp_directory"),
        ] {
            let conn = Connection::open_in_memory().unwrap();
            conn.execute_batch(keep_default).unwrap();
            conn.execute_batch("SET memory_limit = '2GiB';").unwrap();
            conn.execute_batch(LOCK).unwrap();
            let e = probe_lockdown(&conn, exe.to_str().unwrap()).unwrap_err();
            assert!(e.to_string().contains(setting), "{e}");
        }
    }
}
