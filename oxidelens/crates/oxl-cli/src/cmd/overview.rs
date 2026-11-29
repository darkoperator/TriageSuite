//! `overview` and `attention`: the Overview screen's two reads and the
//! Needs-attention checks, as JSON. Host names, relation names, dates the
//! manifest wrote and the checks' finding texts come from evidence, so all
//! of it goes inside the `untrusted` wrapper; counts, totals and flags,
//! which the engine computed, stay outside.

use super::{Ctx, Reply};
use crate::envelope::wrap;
use oxl_engine::{CheckState, Result};
use serde_json::json;
use std::sync::atomic::AtomicBool;

/// The host cards and the coverage table, both on the case's display zone.
/// Each is bounded (`MAX_LIMIT` hosts, relations and tools) and says when it
/// was cut, with the true total.
pub fn overview(ctx: &Ctx) -> Result<Reply> {
    let case = ctx.read_case()?;
    let zone = oxl_engine::display_zone(&case)?;
    let cards = oxl_engine::host_cards(&case, &zone)?;
    // One process, nobody to cancel it: the command ends when it is done.
    let never = AtomicBool::new(false);
    let coverage = oxl_engine::coverage(&case, &zone, &never)?;
    let truncated = cards.truncated
        || coverage.hosts_truncated
        || coverage.relations_truncated
        || coverage.tools_truncated;
    Ok(Reply {
        data: json!({
            "zone": zone,
            "hosts_total": cards.total,
            "hosts_truncated": cards.truncated,
            "relations_total": coverage.relations_total,
            "relations_truncated": coverage.relations_truncated,
            "tools_total": coverage.tools_total,
            "tools_truncated": coverage.tools_truncated,
            "untrusted": wrap(&json!({"hosts": cards.cards, "coverage": coverage})),
        }),
        truncated,
    })
}

/// Every check, run or not, in the starter set's order. A check that did not
/// run says why, and a check that ran with nothing found has no findings:
/// the two are never the same reply.
pub fn attention(ctx: &Ctx) -> Result<Reply> {
    let case = ctx.read_case()?;
    let zone = oxl_engine::display_zone(&case)?;
    let never = AtomicBool::new(false);
    let runs = oxl_engine::attention(&case, &zone, &never)?;
    let ran = runs
        .iter()
        .filter(|r| matches!(r.state, CheckState::Ran))
        .count();
    Ok(Reply {
        data: json!({
            "checks": runs.len(),
            "ran": ran,
            "not_run": runs.len() - ran,
            "findings": runs.iter().map(|r| r.findings.len()).sum::<usize>(),
            "untrusted": wrap(&json!({"checks": runs})),
        }),
        truncated: runs.iter().any(|r| r.truncated),
    })
}
