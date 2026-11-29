//! The Overview's reads: a card per host, the coverage table, and the
//! Needs-attention checks. Each is a whole-case summary, bounded by the
//! engine (ruling R-7b: at most `MAX_LIMIT` hosts, relations and tools, cut
//! with `truncated` and the total), with its times shown in `zone`, the
//! display zone the window is showing.
//!
//! The coverage table and the checks read relation after relation, each on
//! a connection of its own, which the reader's interrupt does not reach; so
//! each carries a cancel flag the engine looks at between relations (and,
//! for a check, inside its query), set when the query is superseded,
//! cancelled or its case closes. The cards read on the reader itself and
//! are stopped by its interrupt, as any read is.

use super::At;
use crate::error::CmdError;
use crate::state::AppState;
use oxl_engine::{CheckRun, Coverage, HostCards};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

/// A card for each of the case's first `MAX_LIMIT` hosts, its times shown in
/// `zone` (`host_cards`).
pub fn host_cards(state: &AppState, at: At<'_>, zone: &str) -> Result<HostCards, CmdError> {
    at.read(state, |c| oxl_engine::host_cards(c, zone))
}

/// The coverage table: relations by hosts, tools by hosts, and the time
/// axis, its times shown in `zone` (`coverage`).
pub fn coverage(state: &AppState, at: At<'_>, zone: &str) -> Result<Coverage, CmdError> {
    let cancel = Arc::new(AtomicBool::new(false));
    state.read_with_flag(at.slot, at.query_id, cancel.clone(), |c| {
        oxl_engine::coverage(c, zone, &cancel)
    })
}

/// Every Needs-attention check, run or saying why not, its times shown in
/// `zone` (`attention`).
pub fn attention(state: &AppState, at: At<'_>, zone: &str) -> Result<Vec<CheckRun>, CmdError> {
    let cancel = Arc::new(AtomicBool::new(false));
    state.read_with_flag(at.slot, at.query_id, cancel.clone(), |c| {
        oxl_engine::attention(c, zone, &cancel)
    })
}

/// The Tauri wrappers. The app's state is `app`, as in the grid's.
pub mod commands {
    use crate::cmd::At;
    use crate::error::CmdError;
    use crate::state::AppState;
    use oxl_engine::{CheckRun, Coverage, HostCards};
    use tauri::State;

    #[tauri::command(async)]
    pub fn host_cards(
        app: State<'_, AppState>,
        query_id: String,
        slot: String,
        zone: String,
    ) -> Result<HostCards, CmdError> {
        super::host_cards(&app, At::new(&query_id, &slot), &zone)
    }

    #[tauri::command(async)]
    pub fn coverage(
        app: State<'_, AppState>,
        query_id: String,
        slot: String,
        zone: String,
    ) -> Result<Coverage, CmdError> {
        super::coverage(&app, At::new(&query_id, &slot), &zone)
    }

    #[tauri::command(async)]
    pub fn attention(
        app: State<'_, AppState>,
        query_id: String,
        slot: String,
        zone: String,
    ) -> Result<Vec<CheckRun>, CmdError> {
        super::attention(&app, At::new(&query_id, &slot), &zone)
    }
}
