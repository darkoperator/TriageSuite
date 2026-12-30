//! Loading a run, a loose file or traces, and removing a loaded source: each
//! is a job. The window hears `job-started`, then `job-finished` when the job
//! ends, then (when it changed the case) `case-changed` with kinds
//! `["sources"]`, the kinds the CLI names for `load run`, `load file`,
//! `load trace` and `source remove` (`oxl_cli::write_kinds`).
//!
//! Removing a source is the analyst's, from the window: the engine refuses
//! an agent, and the bridge refuses `source remove` before it reaches the
//! engine. The file or run folder on disk is never touched.

use super::At;
use crate::error::CmdError;
use crate::state::AppState;
use oxl_engine::{Case, FileOptions, LoadReport, RemovalPreview, RemoveReport, TraceLoadReport};
use std::path::Path;

/// What changed when a load or a removal succeeds.
pub const KINDS: &[&str] = &["sources"];

/// The job's label: the name of the folder or file being loaded.
fn label(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string())
}

/// Load the TriageSuite run whose output folder is `path`.
pub fn load_run(state: &AppState, path: &Path) -> Result<LoadReport, CmdError> {
    let actor = state.actor();
    state.job("load_run", &label(path), KINDS, |case| {
        oxl_engine::load_run(case, path, &actor)
    })
}

/// Load one CSV, TSV or XLSX file; a workbook loads its first worksheet
/// (choosing another in the app is a later step).
pub fn load_file(
    state: &AppState,
    path: &Path,
    options: FileOptions,
) -> Result<LoadReport, CmdError> {
    let actor = state.actor();
    state.job("load_file", &label(path), KINDS, |case| {
        oxl_engine::load_file(case, path, options, None, &actor)
    })
}

/// Load the trace in the folder `path`, or each trace in it. A trace that
/// cannot be loaded is in the report's `failed`, and the others load: the
/// window hears `case-changed` when any did.
pub fn load_trace(state: &AppState, path: &Path) -> Result<TraceLoadReport, CmdError> {
    let actor = state.actor();
    let work = |case: &mut Case| oxl_engine::load_traces(case, path, &actor);
    state.job_if("load_trace", &label(path), KINDS, work, |report| {
        !report.loaded.is_empty()
    })
}

/// What removing source `id` would touch: its path, the datasets it feeds
/// and the annotations on its rows (`oxl_engine::removal_preview`). The
/// window reads it before it asks the analyst to confirm, and passes
/// `confirm_orphans` to `source_remove` when any annotation is counted.
pub fn source_removal_preview(
    state: &AppState,
    at: At<'_>,
    id: i64,
) -> Result<RemovalPreview, CmdError> {
    at.read(state, |case| oxl_engine::removal_preview(case, id))
}

/// Remove source `id` from the case, as the app's analyst
/// (`oxl_engine::remove_source`): a job of kind `source_remove`. `refused`
/// when the source's rows carry annotations and `confirm_orphans` is not
/// set (nothing changes and the window hears no `case-changed`), for a
/// source already removed, and for an agent; `not_found` for an unknown id.
pub fn source_remove(
    state: &AppState,
    id: i64,
    confirm_orphans: bool,
) -> Result<RemoveReport, CmdError> {
    let actor = state.actor();
    state.job("source_remove", &format!("source {id}"), KINDS, |case| {
        oxl_engine::remove_source(case, id, confirm_orphans, &actor)
    })
}

pub mod commands {
    use crate::cmd::At;
    use crate::error::CmdError;
    use crate::state::AppState;
    use oxl_engine::{FileOptions, LoadReport, RemovalPreview, RemoveReport, TraceLoadReport};
    use std::path::PathBuf;
    use tauri::State;

    #[tauri::command(async)]
    pub fn source_removal_preview(
        state: State<'_, AppState>,
        query_id: String,
        slot: String,
        id: i64,
    ) -> Result<RemovalPreview, CmdError> {
        super::source_removal_preview(&state, At::new(&query_id, &slot), id)
    }

    #[tauri::command(async)]
    pub fn source_remove(
        state: State<'_, AppState>,
        id: i64,
        confirm_orphans: bool,
    ) -> Result<RemoveReport, CmdError> {
        super::source_remove(&state, id, confirm_orphans)
    }

    #[tauri::command(async)]
    pub fn load_run(state: State<'_, AppState>, path: PathBuf) -> Result<LoadReport, CmdError> {
        super::load_run(&state, &path)
    }

    #[tauri::command(async)]
    pub fn load_file(
        state: State<'_, AppState>,
        path: PathBuf,
        options: Option<FileOptions>,
    ) -> Result<LoadReport, CmdError> {
        super::load_file(&state, &path, options.unwrap_or_default())
    }

    #[tauri::command(async)]
    pub fn load_trace(
        state: State<'_, AppState>,
        path: PathBuf,
    ) -> Result<TraceLoadReport, CmdError> {
        super::load_trace(&state, &path)
    }
}
