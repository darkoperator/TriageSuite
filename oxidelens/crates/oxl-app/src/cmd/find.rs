//! Find everywhere: one value in every relation and host (`find_run`,
//! ruling Q8), and the ids of every row it finds, for *mark all hits*
//! (`find_row_ids`, ruling Q11).
//!
//! `find_run` streams. After each relation it searches, in the order it
//! searches them, the window hears `find-progress` with the query's id, the
//! relation and the hits found there; the command's own answer is the whole
//! `FindResult` after the last. The relations are searched several at a
//! time, each on a connection of its own, which the reader's interrupt does
//! not reach, so the find carries a cancel flag, set when the query is
//! superseded, cancelled or its case closes, and the engine stops at the
//! next relation once it is. A stopped find still answers what it found,
//! with `cancelled: true` and the relations it searched, so the tab can say
//! "stopped after n of N datasets"; the window draws it only while it is
//! the find the tab shows, as it draws any answer.

use super::At;
use crate::error::CmdError;
use crate::events::{FindProgress, FIND_PROGRESS};
use crate::state::AppState;
use oxl_engine::{FindRequest, FindResult, FindRowIds};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// Find `request.value` in every relation in scope, each hit's times also
/// shown in `zone` (`find`), sending `find-progress` after each relation
/// with how many are searched and how many will be (ruling R-11c).
pub fn find_run(
    state: &AppState,
    at: At<'_>,
    request: &FindRequest,
    zone: &str,
) -> Result<FindResult, CmdError> {
    let cancel = Arc::new(AtomicBool::new(false));
    state.read_to_completion(at.slot, at.query_id, cancel.clone(), |c| {
        oxl_engine::find(c, request, zone, &mut |step| {
            state.emit(
                FIND_PROGRESS,
                &FindProgress {
                    query_id: at.query_id.to_string(),
                    relation: step.relation.to_string(),
                    hits: step.hits.to_vec(),
                    common: step.common.cloned(),
                    searched: step.searched,
                    total: step.total,
                },
            );
            !cancel.load(Ordering::SeqCst)
        })
    })
}

/// The ids of the rows `request` finds, each once, at most `cap` of them
/// (1 to `MAX_ACTION_ROWS`); more is `invalid` naming the count, never cut,
/// and the relations left out of them as found in too many rows
/// (`find_row_ids`). Its statements run under the engine's own interrupt,
/// so the cancel flag stops the one running.
pub fn find_row_ids(
    state: &AppState,
    at: At<'_>,
    request: &FindRequest,
    cap: u32,
) -> Result<FindRowIds, CmdError> {
    let cancel = Arc::new(AtomicBool::new(false));
    state.read_with_flag(at.slot, at.query_id, cancel.clone(), |c| {
        oxl_engine::find_row_ids(c, request, cap, &cancel)
    })
}

/// The Tauri wrappers. The app's state is `app`, as in the grid's.
pub mod commands {
    use crate::cmd::At;
    use crate::error::CmdError;
    use crate::state::AppState;
    use oxl_engine::{FindRequest, FindResult, FindRowIds};
    use tauri::State;

    #[tauri::command(async)]
    pub fn find_run(
        app: State<'_, AppState>,
        query_id: String,
        slot: String,
        request: FindRequest,
        zone: String,
    ) -> Result<FindResult, CmdError> {
        super::find_run(&app, At::new(&query_id, &slot), &request, &zone)
    }

    #[tauri::command(async)]
    pub fn find_row_ids(
        app: State<'_, AppState>,
        query_id: String,
        slot: String,
        request: FindRequest,
        cap: u32,
    ) -> Result<FindRowIds, CmdError> {
        super::find_row_ids(&app, At::new(&query_id, &slot), &request, cap)
    }
}
