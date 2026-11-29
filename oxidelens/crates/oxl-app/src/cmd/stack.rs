//! Stack: the rows a grid selects counted by the combinations of one to four
//! of its columns (`stack`), that stack as one SELECT the analyst can keep
//! and run (`stack_sql`, ruling Q7), the chips that open one combination's
//! rows (`stack_open_chips`), and every combination written to a CSV file
//! (`stack_export`). Each takes the grid's whole `GridState`, as the grid's
//! commands do.

use super::grid::{job_label, EXPORT_JOB};
use super::At;
use crate::error::CmdError;
use crate::state::{AppState, Point};
use oxl_engine::{Chip, ExportReport, GridState, Stack, StackOrder};
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

/// Up to `limit` combinations of `by` from `offset` over the rows `grid`
/// selects, by count, each one's times also shown in `zone` (`stack`).
// The stack's own request (`stack` takes the same: the grid, its columns,
// order, page and zone) after where the read runs.
#[allow(clippy::too_many_arguments)]
pub fn stack(
    state: &AppState,
    at: At<'_>,
    grid: &GridState,
    by: &[String],
    order: StackOrder,
    limit: u32,
    offset: u64,
    zone: &str,
) -> Result<Stack, CmdError> {
    at.read(state, |c| {
        oxl_engine::stack(c, &grid.query()?, by, order, limit, offset, zone)
    })
}

/// The stack of `by` over `grid` as one SELECT, every combination, in
/// `stack`'s order (`stack_sql`).
pub fn stack_sql(
    state: &AppState,
    at: At<'_>,
    grid: &GridState,
    by: &[String],
    order: StackOrder,
) -> Result<String, CmdError> {
    at.read(state, |c| oxl_engine::stack_sql(c, grid, by, order))
}

/// The chips that open exactly the rows of combination `key` (a
/// `StackRow::key` of the stack of `by` over `grid`), for the window to add
/// to the grid's chips (`stack_open_chips`); `not_found` once no
/// combination has that key. The read-back carries a cancel flag the
/// engine's own interrupt follows.
pub fn stack_open_chips(
    state: &AppState,
    at: At<'_>,
    grid: &GridState,
    by: &[String],
    key: &str,
) -> Result<Vec<Chip>, CmdError> {
    let cancel = Arc::new(AtomicBool::new(false));
    state.read_with_flag(at.slot, at.query_id, cancel.clone(), |c| {
        oxl_engine::stack_open_chips(c, grid, by, key, &cancel)
    })
}

/// Every combination of the stack of `by` over `grid` to `path` as CSV
/// (`stack_export`), as a job, as `grid_export` runs one: on a reader under
/// `at` with its cancel flag registered with the query, the rows written
/// beside any write, and the target's second check and the rename under
/// the write gate (the engine's guard), so a load that made the target part
/// of a source meanwhile is seen and the export is `refused`. No
/// `case-changed`: the case is unchanged.
pub fn stack_export(
    state: &AppState,
    at: At<'_>,
    grid: &GridState,
    by: &[String],
    order: StackOrder,
    path: &Path,
) -> Result<ExportReport, CmdError> {
    state.current()?;
    state.announced(EXPORT_JOB, &job_label(path), || {
        let cancel = Arc::new(AtomicBool::new(false));
        state.read_to_completion(at.slot, at.query_id, cancel.clone(), |c| {
            let rows = oxl_engine::stack_export(c, grid, by, order, path, &cancel, |_| {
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

/// The Tauri wrappers. The app's state is `app`, because the window's
/// argument `state` is the grid's `GridState`.
// Each wrapper's parameters are the command's IPC arguments, named as the
// window sends them; Tauri takes them one by one, not as a struct.
#[allow(clippy::too_many_arguments)]
pub mod commands {
    use crate::cmd::At;
    use crate::error::CmdError;
    use crate::state::AppState;
    use oxl_engine::{Chip, ExportReport, GridState, Stack, StackOrder};
    use std::path::PathBuf;
    use tauri::State;

    #[tauri::command(async)]
    pub fn stack(
        app: State<'_, AppState>,
        query_id: String,
        slot: String,
        state: GridState,
        by: Vec<String>,
        order: StackOrder,
        limit: u32,
        offset: u64,
        zone: String,
    ) -> Result<Stack, CmdError> {
        let at = At::new(&query_id, &slot);
        super::stack(&app, at, &state, &by, order, limit, offset, &zone)
    }

    #[tauri::command(async)]
    pub fn stack_sql(
        app: State<'_, AppState>,
        query_id: String,
        slot: String,
        state: GridState,
        by: Vec<String>,
        order: StackOrder,
    ) -> Result<String, CmdError> {
        super::stack_sql(&app, At::new(&query_id, &slot), &state, &by, order)
    }

    #[tauri::command(async)]
    pub fn stack_open_chips(
        app: State<'_, AppState>,
        query_id: String,
        slot: String,
        state: GridState,
        by: Vec<String>,
        key: String,
    ) -> Result<Vec<Chip>, CmdError> {
        super::stack_open_chips(&app, At::new(&query_id, &slot), &state, &by, &key)
    }

    #[tauri::command(async)]
    pub fn stack_export(
        app: State<'_, AppState>,
        query_id: String,
        slot: String,
        state: GridState,
        by: Vec<String>,
        order: StackOrder,
        path: PathBuf,
    ) -> Result<ExportReport, CmdError> {
        let at = At::new(&query_id, &slot);
        super::stack_export(&app, at, &state, &by, order, &path)
    }
}
