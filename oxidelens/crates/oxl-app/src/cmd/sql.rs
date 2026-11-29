//! SQL on the app's path (ruling Q1): one read-only SELECT over the case the
//! app holds open, its placeholders filled first (`notebook::fill`, ruling
//! Q6), with every check the engine's SQL path makes (`query_sql_on`); the
//! text checked without running it (`sql_check`); a query's every row
//! written to a CSV file (`sql_export`); and the schema the SQL tab
//! completes from (`schema_describe`).
//!
//! `query_sql_on` runs on a connection made for that query alone, which the
//! reader's interrupt does not reach, so `sql_run` and `sql_export` carry a
//! cancel flag that `query_cancel`, a newer query on the slot or the case
//! closing sets, and the engine stops the query through it.

use super::grid::{job_label, EXPORT_JOB};
use super::At;
use crate::error::CmdError;
use crate::state::{AppState, Point};
use oxl_engine::{
    Described, EngineError, ExportReport, SqlCheck, SqlResult, TimeSemantics, SQL_TIME_LIMIT,
};
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

/// What `schema_describe` answers (ruling R-11e): the first `MAX_LIMIT`
/// relations' views and the case's own tables, how many relations the case
/// has, and whether some were left out, as `describe_case` reads them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ts_rs::TS)]
pub struct SchemaListing {
    pub items: Vec<SchemaRelation>,
    pub total: u64,
    pub truncated: bool,
}

/// One relation view or case table the SQL tab can name, as
/// `describe_case` reads it, with what the catalog adds to its columns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ts_rs::TS)]
pub struct SchemaRelation {
    /// `main` (a relation's views) or `ox` (the case's own tables).
    pub schema: String,
    pub name: String,
    /// `table` or `view`.
    pub kind: String,
    pub comment: Option<String>,
    /// A relation view's stored active row count (the Datasets list's);
    /// a case table's count; `None` for a case view.
    pub rows: Option<u64>,
    /// Every column DuckDB says it has, in its order.
    pub columns: Vec<SchemaColumn>,
}

/// One column a query can name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ts_rs::TS)]
pub struct SchemaColumn {
    pub name: String,
    /// DuckDB's type name.
    pub sql_type: String,
    /// The comment DuckDB holds on it, when it has one.
    pub comment: Option<String>,
    /// How the catalog says the time in it is zoned: only on a relation's
    /// typed timestamp column; `None` on everything else, its `__text`
    /// companion included.
    #[ts(as = "Option<oxl_engine::ts::TimeSemanticsTs>")]
    pub time_semantics: Option<TimeSemantics>,
}

/// The time a query may run: `seconds`, or the engine's default.
fn time_limit(seconds: Option<u32>) -> Duration {
    seconds.map_or(SQL_TIME_LIMIT, |s| Duration::from_secs(u64::from(s)))
}

/// Up to `limit` rows from `offset` of `sql` with its placeholders filled
/// from `params`, within `time_limit_seconds` (the engine's default when
/// `None`; 1 to 600) (`fill`, then `query_sql_on`).
// The query's own request (`query_sql_on` takes the same, with the values
// `fill` puts in first) after where the read runs.
#[allow(clippy::too_many_arguments)]
pub fn sql_run(
    state: &AppState,
    at: At<'_>,
    sql: &str,
    params: &BTreeMap<String, String>,
    limit: u32,
    offset: u64,
    time_limit_seconds: Option<u32>,
) -> Result<SqlResult, CmdError> {
    let cancel = Arc::new(AtomicBool::new(false));
    state.read_with_flag(at.slot, at.query_id, cancel.clone(), |c| {
        let filled = oxl_engine::fill(sql, params)?;
        let limit_time = time_limit(time_limit_seconds);
        oxl_engine::query_sql_on(c, &filled, limit, offset, limit_time, &cancel)
    })
}

/// Whether `sql` passes the SQL gate, and why not, running nothing
/// (`sql_check`). A placeholder is checked as written.
pub fn sql_check(state: &AppState, at: At<'_>, sql: &str) -> Result<SqlCheck, CmdError> {
    at.read(state, |_| oxl_engine::sql_check(sql))
}

/// Every row of `sql`, its placeholders filled from `params`, to `path` as
/// CSV (`sql_export`), as a job, as `grid_export` runs one: on a reader
/// under `at` with its cancel flag registered with the query, the rows
/// written beside any write, and the target's second check and the rename
/// under the write gate (the engine's guard, ruling R-4c), so a load that
/// made the target part of a source meanwhile is seen and the export is
/// `refused`. No `case-changed`: the case is unchanged.
pub fn sql_export(
    state: &AppState,
    at: At<'_>,
    sql: &str,
    params: &BTreeMap<String, String>,
    path: &Path,
) -> Result<ExportReport, CmdError> {
    state.current()?;
    state.announced(EXPORT_JOB, &job_label(path), || {
        let cancel = Arc::new(AtomicBool::new(false));
        state.read_to_completion(at.slot, at.query_id, cancel.clone(), |c| {
            let filled = oxl_engine::fill(sql, params)?;
            let rows = oxl_engine::sql_export(c, &filled, path, &cancel, |_| {
                state.hook(Point::BeforeRename);
                let gate = state.wait_for_gate(&cancel)?;
                state.hook(Point::GateHeld);
                Ok(gate)
            })?;
            Ok(ExportReport {
                rows,
                path: path.to_path_buf(),
            })
        })
    })
}

/// The relation views of the open case's first `MAX_LIMIT` relations and
/// its own tables, with their columns, for the SQL tab's completion
/// (`describe_case`, on the reader): bounded, said so when cut, and with no
/// view scanned for its count (ruling R-11e). The columns
/// are the ones each view really has, as DuckDB describes it: a typed
/// column, its `__text` companion and the engine's `_ox_*` columns
/// included, which the catalog does not list as columns of their own. To
/// each the catalog adds how its time is zoned; a relation's other views
/// (`raw_<name>`, all text) and the case tables have none.
pub fn schema_describe(state: &AppState, at: At<'_>) -> Result<SchemaListing, CmdError> {
    at.read(state, |c| {
        let described = oxl_engine::describe_case(c)?;
        Ok(SchemaListing {
            items: described
                .items
                .into_iter()
                .map(|d| schema_relation(c, d))
                .collect::<oxl_engine::Result<_>>()?,
            total: described.total,
            truncated: described.truncated,
        })
    })
}

fn schema_relation(case: &oxl_engine::Case, d: Described) -> oxl_engine::Result<SchemaRelation> {
    let catalogued = if d.schema == "main" {
        match oxl_engine::columns(case, &d.name) {
            Ok(columns) => columns,
            // A view that is not a relation's own (`raw_<name>`).
            Err(EngineError::NotFound(_)) => Vec::new(),
            Err(e) => return Err(e),
        }
    } else {
        Vec::new()
    };
    let semantics = |name: &str| {
        catalogued
            .iter()
            .find(|c| {
                c.typed_column
                    .as_deref()
                    .is_some_and(|t| t.eq_ignore_ascii_case(name))
            })
            .and_then(|c| c.time_semantics)
    };
    Ok(SchemaRelation {
        columns: d
            .columns
            .into_iter()
            .map(|col| SchemaColumn {
                time_semantics: semantics(&col.name),
                name: col.name,
                sql_type: col.sql_type,
                comment: col.comment,
            })
            .collect(),
        schema: d.schema,
        name: d.name,
        kind: d.kind,
        comment: d.comment,
        rows: d.rows,
    })
}

/// The Tauri wrappers. The app's state is `app`, as in the grid's.
// Each wrapper's parameters are the command's IPC arguments, named as the
// window sends them; Tauri takes them one by one, not as a struct.
#[allow(clippy::too_many_arguments)]
pub mod commands {
    use super::SchemaListing;
    use crate::cmd::At;
    use crate::error::CmdError;
    use crate::state::AppState;
    use oxl_engine::{ExportReport, SqlCheck, SqlResult};
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use tauri::State;

    #[tauri::command(async)]
    pub fn sql_run(
        app: State<'_, AppState>,
        query_id: String,
        slot: String,
        sql: String,
        params: BTreeMap<String, String>,
        limit: u32,
        offset: u64,
        time_limit_seconds: Option<u32>,
    ) -> Result<SqlResult, CmdError> {
        let at = At::new(&query_id, &slot);
        super::sql_run(&app, at, &sql, &params, limit, offset, time_limit_seconds)
    }

    #[tauri::command(async)]
    pub fn sql_check(
        app: State<'_, AppState>,
        query_id: String,
        slot: String,
        sql: String,
    ) -> Result<SqlCheck, CmdError> {
        super::sql_check(&app, At::new(&query_id, &slot), &sql)
    }

    #[tauri::command(async)]
    pub fn sql_export(
        app: State<'_, AppState>,
        query_id: String,
        slot: String,
        sql: String,
        params: BTreeMap<String, String>,
        path: PathBuf,
    ) -> Result<ExportReport, CmdError> {
        super::sql_export(&app, At::new(&query_id, &slot), &sql, &params, &path)
    }

    #[tauri::command(async)]
    pub fn schema_describe(
        app: State<'_, AppState>,
        query_id: String,
        slot: String,
    ) -> Result<SchemaListing, CmdError> {
        super::schema_describe(&app, At::new(&query_id, &slot))
    }
}
