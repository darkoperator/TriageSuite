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
    // Nobody to cancel it here: the command ends when it is done, or, held,
    // when the app interrupts the read.
    let never = AtomicBool::new(false);
    let (zone, cards, coverage) = ctx.read(|case| {
        let zone = oxl_engine::display_zone(case)?;
        let cards = oxl_engine::host_cards(case, &zone)?;
        let coverage = oxl_engine::coverage(case, &zone, &never)?;
        Ok((zone, cards, coverage))
    })?;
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
        failed: None,
    })
}

/// Every check, run or not, in the starter set's order. A check that did not
/// run says why, and a check that ran with nothing found has no findings:
/// the two are never the same reply.
pub fn attention(ctx: &Ctx) -> Result<Reply> {
    let never = AtomicBool::new(false);
    let runs = ctx.read(|case| {
        let zone = oxl_engine::display_zone(case)?;
        oxl_engine::attention(case, &zone, &never)
    })?;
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
        failed: None,
    })
}
