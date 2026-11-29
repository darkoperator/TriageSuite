//! The notebook: the starter set and the case's own saved queries
//! (`notebook_list`), and the analyst's changes to the case's set. Every
//! rule is the engine's (ruling Q5): the starter set is read-only, and
//! renaming, reordering, editing and removing are an analyst's alone; the
//! app's changes are always the analyst's (`AppState::actor`).
//!
//! Each change is a write, after which the window hears `case-changed`
//! with the kind `notebook`. That includes `notebook_export`, which changes
//! nothing in the case: it holds the write gate for all its work, so no
//! load can make its target part of a source between the engine's two
//! checks of it, and the gate is the guard the engine asks for (ruling
//! R-5c). The notebook is at most 500 queries and one MiB, read whole
//! quickly, so holding the gate costs a write that arrives meanwhile a
//! `busy`, as any write does.

use super::At;
use crate::error::CmdError;
use crate::state::AppState;
use oxl_engine::{ImportReport, NotebookQuery};
use std::path::Path;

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
/// (`notebook_export`). The write gate is held throughout (module doc),
/// which is the guard the engine takes before its second check of `path`
/// and the rename; so the guard itself has nothing left to wait for.
pub fn notebook_export(state: &AppState, path: &Path) -> Result<u32, CmdError> {
    state.write(NOTEBOOK, |c| {
        oxl_engine::notebook_export(c, path, |_| Ok(()))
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
    pub fn notebook_export(app: State<'_, AppState>, path: PathBuf) -> Result<u32, CmdError> {
        super::notebook_export(&app, &path)
    }
}
