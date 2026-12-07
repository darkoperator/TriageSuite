//! The Review tab's commands (rulings S6–S8): the queue of what an agent
//! added or proposed and waits for the analyst, how many of each kind it
//! holds, one proposal, and the rows a mark batch still marks. Each is a
//! read under the window's query id and slot. *Open rows* on an entry or a
//! batch is `merged_page` with `{"entry": {id}}` or `{"batch": {id}}`.
//!
//! Accepting and rejecting an item are writes under the app's analyst; only
//! an analyst decides, which is the engine's rule (rule 5). A decision can
//! touch an entry (its status, or its deletion), the rows its evidence
//! marks, a record, a batch's marks, or anything a proposal changes, so the
//! window hears `case-changed` with all of those and `review`, the queue
//! itself: `DECIDE`, the kinds the CLI's `review accept` and `review
//! reject` name over the bridge (`oxl-cli/src/cmd/kinds.rs`).

use super::At;
use crate::error::CmdError;
use crate::state::AppState;
use oxl_engine::{Listing, Proposal, ReviewCounts, ReviewItem, ReviewKind, ReviewRef};

/// What deciding a review item touches, as `case-changed` names it.
pub const DECIDE: &[&str] = &["entries", "marks", "records", "review"];

/// Up to `limit` items of the review queue from `offset`, oldest first:
/// only those of `kind` and only those `agent` made, when given
/// (`review_queue`).
pub fn review_queue(
    state: &AppState,
    at: At<'_>,
    kind: Option<ReviewKind>,
    agent: Option<&str>,
    limit: u32,
    offset: u64,
) -> Result<Listing<ReviewItem>, CmdError> {
    at.read(state, |c| {
        oxl_engine::review_queue(c, kind, agent, limit, offset)
    })
}

/// How many items of each kind the review queue holds (`review_counts`).
pub fn review_counts(state: &AppState, at: At<'_>) -> Result<ReviewCounts, CmdError> {
    at.read(state, oxl_engine::review_counts)
}

/// Accept review item `item` as the analyst; `edited_after`, for an edit's
/// proposal, the analyst's own values (Accept and edit). The item as it now
/// is (`review_accept`).
pub fn review_accept(
    state: &AppState,
    item: &ReviewRef,
    edited_after: Option<serde_json::Value>,
) -> Result<ReviewItem, CmdError> {
    let actor = state.actor();
    state.write(DECIDE, |c| {
        oxl_engine::review_accept(c, item, edited_after, &actor)
    })
}

/// Reject review item `item` as the analyst. The item as it now is
/// (`review_reject`).
pub fn review_reject(state: &AppState, item: &ReviewRef) -> Result<ReviewItem, CmdError> {
    let actor = state.actor();
    state.write(DECIDE, |c| oxl_engine::review_reject(c, item, &actor))
}

/// Proposal `id`, its change shown before and after (`proposal_show`).
pub fn proposal_show(state: &AppState, at: At<'_>, id: i64) -> Result<Proposal, CmdError> {
    at.read(state, |c| oxl_engine::proposal_show(c, id))
}

/// Up to `limit` of the rows batch `id` still marks for its agent, by row
/// id, from `offset` (`batch_rows`).
pub fn batch_rows(
    state: &AppState,
    at: At<'_>,
    id: i64,
    limit: u32,
    offset: u64,
) -> Result<Listing<i64>, CmdError> {
    at.read(state, |c| oxl_engine::batch_rows(c, id, limit, offset))
}

// Each wrapper's parameters are the command's IPC arguments, named as the
// window sends them; Tauri takes them one by one, not as a struct.
#[allow(clippy::too_many_arguments)]
pub mod commands {
    use crate::cmd::At;
    use crate::error::CmdError;
    use crate::state::AppState;
    use oxl_engine::{Listing, Proposal, ReviewCounts, ReviewItem, ReviewKind, ReviewRef};
    use tauri::State;

    #[tauri::command(async)]
    pub fn review_queue(
        app: State<'_, AppState>,
        query_id: String,
        slot: String,
        kind: Option<ReviewKind>,
        agent: Option<String>,
        limit: u32,
        offset: u64,
    ) -> Result<Listing<ReviewItem>, CmdError> {
        let at = At::new(&query_id, &slot);
        super::review_queue(&app, at, kind, agent.as_deref(), limit, offset)
    }

    #[tauri::command(async)]
    pub fn review_counts(
        app: State<'_, AppState>,
        query_id: String,
        slot: String,
    ) -> Result<ReviewCounts, CmdError> {
        super::review_counts(&app, At::new(&query_id, &slot))
    }

    #[tauri::command(async)]
    pub fn review_accept(
        app: State<'_, AppState>,
        item: ReviewRef,
        edited_after: Option<serde_json::Value>,
    ) -> Result<ReviewItem, CmdError> {
        super::review_accept(&app, &item, edited_after)
    }

    #[tauri::command(async)]
    pub fn review_reject(
        app: State<'_, AppState>,
        item: ReviewRef,
    ) -> Result<ReviewItem, CmdError> {
        super::review_reject(&app, &item)
    }

    #[tauri::command(async)]
    pub fn proposal_show(
        app: State<'_, AppState>,
        query_id: String,
        slot: String,
        id: i64,
    ) -> Result<Proposal, CmdError> {
        super::proposal_show(&app, At::new(&query_id, &slot), id)
    }

    #[tauri::command(async)]
    pub fn batch_rows(
        app: State<'_, AppState>,
        query_id: String,
        slot: String,
        id: i64,
        limit: u32,
        offset: u64,
    ) -> Result<Listing<i64>, CmdError> {
        super::batch_rows(&app, At::new(&query_id, &slot), id, limit, offset)
    }
}
