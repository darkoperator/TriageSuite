//! The notebook: the starter set and the case's own saved queries
//! (`notebook_list`), and the analyst's changes to the case's set. Every
//! rule is the engine's (ruling Q5): the starter set is read-only, and
//! renaming, reordering, editing and removing are an analyst's alone; the
//! app's changes are always the analyst's (`AppState::actor`).
//!
//! Each change is a write, after which the window hears `case-changed`
//! with the kind `notebook`. `notebook_export` changes nothing in the case:
//! it is a read (ruling R-11a), on a reader under the window's query id,
//! that holds the write gate only as the engine's guard, across the second
//! check of its target and the rename (ruling R-5c), as `sql_export` does;
//! so a load that made the target part of a source meanwhile is seen. It
//! sends no `case-changed`, and it is no job: the file is at most 1 MiB.

use super::At;
use crate::error::CmdError;
use crate::state::{AppState, Point};
use oxl_engine::{ImportReport, NotebookQuery};
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

/// What every notebook write touches, as `case-changed` names it.
const NOTEBOOK: &[&str] = &["notebook"];

/// The starter set, then the case's queries by position (`notebook_list`).
pub fn notebook_list(state: &AppState, at: At<'_>) -> Result<Vec<NotebookQuery>, CmdError> {
    at.read(state, oxl_engine::notebook_list)
}

/// Add a query after the case's last; its id (`notebook_add`). The SQL is
/// kept as text, not run.
pub fn notebook_add(
    state: &AppState,
    title: &str,
    sql: &str,
    description: &str,
) -> Result<i64, CmdError> {
    let actor = state.actor();
    state.write(NOTEBOOK, |c| {
        oxl_engine::notebook_add(c, &actor, title, sql, description)
    })
}

/// Change case query `id`'s title, SQL or description, each `None` to
/// leave it (`notebook_edit`).
pub fn notebook_edit(
    state: &AppState,
    id: i64,
    title: Option<&str>,
    sql: Option<&str>,
    description: Option<&str>,
) -> Result<(), CmdError> {
    let actor = state.actor();
    let own = |text: Option<&str>| text.map(str::to_string);
    state.write(NOTEBOOK, |c| {
        oxl_engine::notebook_edit(c, &actor, id, own(title), own(sql), own(description))
    })
}

/// Move case query `id` to `position` among the case's queries, from 0
/// (`notebook_move`).
pub fn notebook_move(state: &AppState, id: i64, position: u32) -> Result<(), CmdError> {
    let actor = state.actor();
    state.write(NOTEBOOK, |c| {
        oxl_engine::notebook_move(c, &actor, id, position)
    })
}

/// Remove case query `id` (`notebook_remove`).
pub fn notebook_remove(state: &AppState, id: i64) -> Result<(), CmdError> {
    let actor = state.actor();
    state.write(NOTEBOOK, |c| oxl_engine::notebook_remove(c, &actor, id))
}

/// Add the queries of the notebook file at `path` after the case's own;
/// what was added and what was skipped, and why (`notebook_import`).
pub fn notebook_import(state: &AppState, path: &Path) -> Result<ImportReport, CmdError> {
    let actor = state.actor();
    state.write(NOTEBOOK, |c| oxl_engine::notebook_import(c, &actor, path))
}

/// Write the case's queries to `path` as a notebook file; how many
/// (`notebook_export`). A read: the write gate is the engine's guard
/// (module doc), waited for until the query is stopped. Stopped after its
/// file was renamed into place, it answers the count, because the file is
/// there.
pub fn notebook_export(state: &AppState, at: At<'_>, path: &Path) -> Result<u32, CmdError> {
    let cancel = Arc::new(AtomicBool::new(false));
    state.read_to_completion(at.slot, at.query_id, cancel.clone(), |c| {
        oxl_engine::notebook_export(c, path, |_| {
            state.hook(Point::BeforeRename);
            let gate = state.wait_for_gate(&cancel)?;
            state.hook(Point::GateHeld);
            Ok(gate)
        })
    })
}

/// The Tauri wrappers. The app's state is `app`, as in the grid's.
pub mod commands {
    use crate::cmd::At;
    use crate::error::CmdError;
    use crate::state::AppState;
    use oxl_engine::{ImportReport, NotebookQuery};
    use std::path::PathBuf;
    use tauri::State;

    #[tauri::command(async)]
    pub fn notebook_list(
        app: State<'_, AppState>,
        query_id: String,
        slot: String,
    ) -> Result<Vec<NotebookQuery>, CmdError> {
        super::notebook_list(&app, At::new(&query_id, &slot))
    }

    #[tauri::command(async)]
    pub fn notebook_add(
        app: State<'_, AppState>,
        title: String,
        sql: String,
        description: String,
    ) -> Result<i64, CmdError> {
        super::notebook_add(&app, &title, &sql, &description)
    }

    #[tauri::command(async)]
    pub fn notebook_edit(
        app: State<'_, AppState>,
        id: i64,
        title: Option<String>,
        sql: Option<String>,
        description: Option<String>,
    ) -> Result<(), CmdError> {
        super::notebook_edit(
            &app,
            id,
            title.as_deref(),
            sql.as_deref(),
            description.as_deref(),
        )
    }

    #[tauri::command(async)]
    pub fn notebook_move(app: State<'_, AppState>, id: i64, position: u32) -> Result<(), CmdError> {
        super::notebook_move(&app, id, position)
    }

    #[tauri::command(async)]
    pub fn notebook_remove(app: State<'_, AppState>, id: i64) -> Result<(), CmdError> {
        super::notebook_remove(&app, id)
    }

    #[tauri::command(async)]
    pub fn notebook_import(
        app: State<'_, AppState>,
        path: PathBuf,
    ) -> Result<ImportReport, CmdError> {
        super::notebook_import(&app, &path)
    }

    #[tauri::command(async)]
    pub fn notebook_export(
        app: State<'_, AppState>,
        query_id: String,
        slot: String,
        path: PathBuf,
    ) -> Result<u32, CmdError> {
        super::notebook_export(&app, At::new(&query_id, &slot), &path)
    }
}
