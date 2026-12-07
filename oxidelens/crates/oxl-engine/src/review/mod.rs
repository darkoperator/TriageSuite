//! The analyst's review of what an agent wrote (job 11).
//!
//! Every decision is the analyst's (spec rule 5): an agent's mark call is a
//! batch the analyst accepts or rejects, its change to the analyst's work a
//! proposal the analyst accepts or rejects, and nothing here lets an agent
//! decide either. What an agent wrote stays labelled as its own.
//!
//! An agent's reason (`--reason`) is its own words, checked here once for
//! every item that takes one (ruling S9).
//!
//! The review queue lists every item waiting for the analyst, of every
//! kind, and decides each through the writer that already decides it
//! (ruling S8).

mod batch;
mod proposal;
mod queue;

pub(crate) use batch::batch_show;
pub use batch::{
    batch_accept, batch_list, batch_reject, batch_rows, mark_set_with_reason, AgentBatch,
    BatchState,
};
pub(crate) use proposal::{changed_fields, check_reason_opt, propose, stale_reason, target_shown};
pub use proposal::{
    proposal_accept, proposal_list, proposal_reject, proposal_show, proposal_withdraw, Outcome,
    Proposal, ProposalKind, ProposalState,
};
pub use queue::{
    review_accept, review_counts, review_queue, review_reject, LinkPreview, ReviewCounts,
    ReviewItem, ReviewKind, ReviewRef, MAX_LINK_PREVIEWS,
};

use crate::actor::Actor;
use crate::annot::MAX_NOTE;
use crate::error::{EngineError, Result};

/// The first case format with the review tables (`ox.agent_batch`,
/// `ox.proposal`) and `ox.row_mark.batch_id`.
pub(crate) const REVIEW_FORMAT: u32 = 5;

/// A reason, checked (ruling S9): 1 to `MAX_NOTE` characters, and no
/// control character but line feed and tab. `Invalid` otherwise.
pub(crate) fn check_reason(reason: &str) -> Result<()> {
    let n = reason.chars().count();
    if !(1..=MAX_NOTE).contains(&n) {
        return Err(EngineError::Invalid(format!(
            "a reason is 1 to {MAX_NOTE} characters, not {n}"
        )));
    }
    if reason
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\t'))
    {
        return Err(EngineError::Invalid(
            "a reason holds no control character but line feed and tab".to_string(),
        ));
    }
    Ok(())
}

/// `Refused` for an agent trying to decide `what` (spec rule 5).
pub(crate) fn refuse_agent_decision(actor: &Actor, what: &str) -> Result<()> {
    if actor.is_agent() {
        return Err(EngineError::Refused(format!(
            "an agent may not accept or reject {what}; an analyst must \
             (rule 5: every decision is the analyst's)"
        )));
    }
    Ok(())
}
