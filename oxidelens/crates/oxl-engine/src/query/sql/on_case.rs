//! The app's path (ruling Q1): one SELECT over a case this process holds
//! open, on a dedicated connection to the case's own instance, inside a
//! transaction that is rolled back. The module doc of `sql` says what it
//! shares with the locked path and what it does not have.

use super::locked::describe_conn;
use super::walk::{admit, check_catalogued, the_select};
use super::{
    cancelled, check_request, check_text, columns_of, run_select, watched, Budget, Cells,
    Described, SqlResult, SQL_TIME_LIMIT_MAX,
};
use crate::case::Case;
use crate::error::{EngineError, Result};
use crate::view::write_guarded;
use duckdb::arrow::array::{Array, AsArray};
use duckdb::arrow::compute::cast;
use duckdb::arrow::datatypes::DataType;
use duckdb::Connection;
use std::fs::File;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use triage_core::output::duckdb::sql::quote_ident;

/// Run one SELECT over `case`, a case this process holds open (read-write
/// or read-only), as the app does: up to `limit` rows from `offset`, within
/// `time_limit`, stopped when `cancel` is set (`Invalid`, `cancelled`).
///
/// The query passes the same parse gate as `query_sql`, with each qualified
/// table name looked up so that none is answered by a file. It then runs on
/// a connection made for this call alone (`Case::try_clone`), inside
/// `BEGIN … ROLLBACK`; the time limit and the cancel interrupt that
/// connection only, never `case`'s or any other. The limits, the errors
/// and the result are `query_sql_within`'s.
pub fn query_sql_on(
    case: &Case,
    sql: &str,
    limit: u32,
    offset: u64,
    time_limit: Duration,
    cancel: &AtomicBool,
) -> Result<SqlResult> {
    check_request(sql, limit, offset, time_limit)?;
    let budget = Budget::new(time_limit, Some(cancel));
    let ran = select_on(case, sql, limit, offset, &budget, Cells::Clipped)
        .map_err(|e| unmet_needs(case, sql, e))?;
    match ran {
        Ok(result) => Ok(result),
        Err(SqlStop::Refused(message) | SqlStop::TimeUp(message)) => {
            Err(EngineError::Invalid(message))
        }
        Err(SqlStop::Cancelled) => Err(cancelled()),
    }
}

/// `e`, or, when `e` is DuckDB's catalog error for a table it cannot find
/// and `sql` names its relations in a `-- needs:` line (a starter query's
/// header, `starter_header`) of which the case lacks some, the refusal
/// naming those relations: what the analyst can act on, in place of the
/// name DuckDB tripped over first (final review, T17). The relations the
/// case has are those with a view in `main`.
fn unmet_needs(case: &Case, sql: &str, e: EngineError) -> EngineError {
    let EngineError::Invalid(message) = &e else {
        return e;
    };
    if !message.contains("Catalog Error: Table with name") {
        return e;
    }
    let needs = crate::notebook::starter_header(sql).needs;
    let lacking: Vec<&str> = needs
        .iter()
        .map(String::as_str)
        .filter(|relation| {
            crate::catalog::view_column_names(case.conn(), relation)
                .map(|columns| columns.is_empty())
                .unwrap_or(false)
        })
        .collect();
    if lacking.is_empty() {
        return e;
    }
    EngineError::Invalid(format!(
        "the case has no {}, which this query needs (its `-- needs:` line)",
        lacking.join(", ")
    ))
}

/// `describe` over `case`, a case this process holds open: its relation
/// views and case tables with their comments, columns and row counts, read
/// on `case`'s own connection (`describe` cannot attach a file this process
/// holds read-write). The answer is `describe`'s for the same case.
/// `NotFound` when `name` names neither a relation nor a case table.
pub fn describe_on(case: &Case, name: Option<&str>) -> Result<Vec<Described>> {
    describe_conn(case.conn(), name)
}

/// How an engine-authored SELECT on the app's path ended without rows,
/// when it was not a fault: the outcomes `query_sql_on` reports as
/// `Invalid` that say nothing is wrong with the engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SqlStop {
    /// The parse gate refused it (layers 1 and 2), with the walk's reason.
    Refused(String),
    /// It ran past its time limit, with the message saying so.
    TimeUp(String),
    /// `cancel` stopped it.
    Cancelled,
}

/// `query_sql_on` for SQL the engine wrote itself (the Needs-attention
/// checks): the same gate, connection, transaction, time limit and cancel,
/// from offset 0, with every cell read whole. A refusal by the gate, the
/// time limit and the cancel come back as `SqlStop`; anything else that
/// stops the query, a binder or conversion error included, is the `Err`
/// it is, which for engine-authored SQL is a fault of the engine.
pub(crate) fn query_sql_engine(
    case: &Case,
    sql: &str,
    limit: u32,
    time_limit: Duration,
    cancel: &AtomicBool,
) -> Result<std::result::Result<SqlResult, SqlStop>> {
    check_request(sql, limit, 0, time_limit)?;
    let budget = Budget::new(time_limit, Some(cancel));
    select_on(case, sql, limit, 0, &budget, Cells::Whole)
}

/// The body both share, once the request is checked: `budget` holds the
/// time limit and the cancel flag.
fn select_on(
    case: &Case,
    sql: &str,
    limit: u32,
    offset: u64,
    budget: &Budget<'_>,
    cells: Cells,
) -> Result<std::result::Result<SqlResult, SqlStop>> {
    let admitted = match admit(sql)? {
        Ok(admitted) => admitted,
        Err(refusal) => return Ok(Err(SqlStop::Refused(refusal.message))),
    };
    if budget.cancel.is_some_and(|c| c.load(Ordering::SeqCst)) {
        return Ok(Err(SqlStop::Cancelled));
    }
    let own = case.try_clone()?;
    let conn = own.conn();
    let out = rolled_back(conn, || {
        watched(conn, budget, || {
            check_catalogued(conn, &admitted.qualified)?;
            run_select(conn, &admitted.select, limit, offset, budget, cells)
        })
    });
    // `watched` and the budget's own checks end a query they stopped with
    // exactly these two errors; a failure of the query itself is worded by
    // `query_failure`, never as either.
    let spent = budget.spent();
    let stopped = cancelled();
    match out {
        Ok(result) => Ok(Ok(result)),
        Err(EngineError::Invalid(m)) if matches!(&stopped, EngineError::Invalid(c) if *c == m) => {
            Ok(Err(SqlStop::Cancelled))
        }
        Err(EngineError::Invalid(m)) if matches!(&spent, EngineError::Invalid(t) if *t == m) => {
            Ok(Err(SqlStop::TimeUp(m)))
        }
        Err(e) => Err(e),
    }
}

/// How many rows are written between two looks at the cancel flag, besides
/// the interrupt that stops DuckDB itself.
const CANCEL_EVERY: u64 = 1_000;

/// Write every row of one SELECT over `case` to `path` as CSV: UTF-8, a
/// header of the column names, then each value as DuckDB's text of it (an
/// empty field for NULL); the number of rows written.
///
/// The query goes through `query_sql_on`'s checks, connection and
/// transaction, with `SQL_TIME_LIMIT_MAX` as its time and `cancel` read
/// throughout. The file is written as the grid's export writes one
/// (`write_guarded`): `Refused` inside a source or over the case file,
/// written to `<path>.partial`, created new; then `guard` is taken and held
/// across a last look at `cancel`, a second check of the target and the
/// rename over `path`, as `export_csv_guarded` holds it. A caller in which
/// the case's sources can change meanwhile passes a guard that keeps them
/// from changing (the app, its write gate), so that a load which made the
/// target part of a source while the rows were written is seen and the
/// export is `Refused`. There is no form without a guard, so no caller can
/// leave it out; one whose sources cannot change (the CLI, which holds the
/// case alone) passes `|_| Ok(())` and says why. `guard`'s error ends the
/// export as any other does: the partial file is removed and what was at
/// `path` is left as it was.
pub fn sql_export<G>(
    case: &Case,
    sql: &str,
    path: &Path,
    cancel: &AtomicBool,
    guard: impl FnOnce(&Case) -> Result<G>,
) -> Result<u64> {
    check_text(sql)?;
    let admitted = the_select(sql)?;
    if cancel.load(Ordering::SeqCst) {
        return Err(cancelled());
    }
    let own = case.try_clone()?;
    let conn = own.conn();
    let budget = Budget::new(SQL_TIME_LIMIT_MAX, Some(cancel));
    write_guarded(
        case,
        path,
        cancel,
        |file| {
            rolled_back(conn, || {
                watched(conn, &budget, || {
                    check_catalogued(conn, &admitted.qualified)?;
                    write_csv(conn, &admitted.select, file, &budget)
                })
            })
        },
        guard,
    )
}

/// `run` inside a transaction on `conn` that is rolled back whatever it
/// does: nothing a query did can be committed. A rollback that fails is an
/// `internal` error, which names the run's own error too when it failed.
fn rolled_back<T>(conn: &Connection, run: impl FnOnce() -> Result<T>) -> Result<T> {
    conn.execute_batch("BEGIN TRANSACTION")?;
    let out = run();
    match (out, conn.execute_batch("ROLLBACK")) {
        (out, Ok(())) => out,
        (Ok(_), Err(left)) => Err(EngineError::Internal(format!(
            "the query's transaction could not be rolled back ({left})"
        ))),
        (Err(e), Err(left)) => Err(EngineError::Internal(format!(
            "{e}; and the query's transaction could not be rolled back ({left})"
        ))),
    }
}

/// Stream every row of `select` into `file` as CSV, each value cast to text
/// by DuckDB; the number of data rows.
fn write_csv(conn: &Connection, select: &str, file: File, budget: &Budget<'_>) -> Result<u64> {
    let (columns, _) = columns_of(conn, select)?;
    budget.check()?;
    let aliases: Vec<String> = (0..columns.len())
        .map(|i| quote_ident(&format!("ox_c{i}")))
        .collect();
    let cells: Vec<String> = aliases
        .iter()
        .map(|c| format!("CAST({c} AS VARCHAR)"))
        .collect();
    let sql = format!(
        "SELECT {} FROM ({select}) AS ox_q({})",
        cells.join(", "),
        aliases.join(", ")
    );
    let mut out = csv::Writer::from_writer(file);
    out.write_record(columns.iter().map(String::as_bytes))
        .map_err(csv_error)?;
    let mut stmt = conn.prepare(&sql).map_err(super::query_failure)?;
    // Executed as a stream: each `step` fetches the next chunk, so the rows
    // are never all in memory. The iterator `stream_arrow` returns panics on
    // a failed fetch, so it is dropped and the chunks are read by `step`,
    // which returns the error.
    drop(stmt.stream_arrow([]).map_err(super::query_failure)?);
    let mut rows: u64 = 0;
    while let Some(chunk) = stmt.step().map_err(super::query_failure)? {
        let texts = chunk
            .columns()
            .iter()
            .map(|column| {
                cast(column, &DataType::Utf8).map_err(|e| {
                    EngineError::Internal(format!("an exported column is not text: {e}"))
                })
            })
            .collect::<Result<Vec<_>>>()?;
        for i in 0..chunk.len() {
            if rows.is_multiple_of(CANCEL_EVERY) {
                budget.check()?;
            }
            for text in &texts {
                let text = text.as_string::<i32>();
                let field = if text.is_null(i) { "" } else { text.value(i) };
                out.write_field(field).map_err(csv_error)?;
            }
            out.write_record(None::<&[u8]>).map_err(csv_error)?;
            rows += 1;
        }
    }
    budget.check()?;
    let file = out
        .into_inner()
        .map_err(|e| EngineError::Io(std::io::Error::other(e.to_string())))?;
    file.sync_all()?;
    Ok(rows)
}

fn csv_error(e: csv::Error) -> EngineError {
    EngineError::Io(e.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A rollback that fails is reported, beside the query's own error when
    /// the query failed too, never dropped.
    #[test]
    fn a_rollback_that_fails_is_reported() {
        let conn = Connection::open_in_memory().unwrap();
        // The run ends the transaction itself, so the ROLLBACK after it fails.
        let e = rolled_back(&conn, || -> Result<()> {
            conn.execute_batch("ROLLBACK")?;
            Err(EngineError::Invalid("the query failed".into()))
        })
        .unwrap_err();
        let text = e.to_string();
        assert!(text.contains("the query failed"), "{text}");
        assert!(text.contains("could not be rolled back"), "{text}");
        let e = rolled_back(&conn, || -> Result<i32> {
            conn.execute_batch("ROLLBACK")?;
            Ok(1)
        })
        .unwrap_err();
        assert!(e.to_string().contains("could not be rolled back"), "{e}");
        // And a rollback that works leaves the run's outcome as it was.
        assert_eq!(rolled_back(&conn, || Ok(2)).unwrap(), 2);
    }
}
