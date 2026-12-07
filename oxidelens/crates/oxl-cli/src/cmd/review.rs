//! The review commands: what an agent wrote that waits for the analyst
//! (`review`), an agent's changes to the analyst's work (`proposal`), and
//! its mark calls (`batch`). Every rule (who may decide, what is stale, what
//! a rejection undoes) is the engine's; this file parses arguments and
//! shapes replies.
//!
//! What goes where in a reply. Outside the wrapper: ids, kinds, counts,
//! states, times and actor labels, which the engine mints or validates
//! against a fixed alphabet. Inside `untrusted`: every word an agent wrote
//! or took from evidence: an item's title and reason, a link's one-line
//! text, a proposal's before, after and reason, a batch's reason. Each
//! item's text keeps the `item` or `id` of its safe half, so the two can be
//! joined; a link's text its `index` in `links_on_accept`.

use super::record::{list_reply, one_reply, parts, proposal_reply, Parts, PROPOSAL_TEXT};
use super::{Ctx, Reply};
use crate::args::PageArgs;
use oxl_engine::{
    AgentBatch, BatchState, EngineError, ProposalState, Result, ReviewItem, ReviewKind, ReviewRef,
};
use serde_json::{json, Value};

/// A review item as `parts` splits it, with each link's text moved inside
/// the wrapper too, joined by its position in `links_on_accept`.
fn item_parts(item: &ReviewItem) -> Parts {
    let mut p = parts(item, "item", &["title", "reason"]);
    let mut links_text = Vec::new();
    if let Some(Value::Array(links)) = p.safe.get_mut("links_on_accept") {
        for (index, link) in links.iter_mut().enumerate() {
            if let Value::Object(map) = link {
                let text = map.remove("text").unwrap_or(Value::Null);
                map.insert("index".to_string(), json!(index));
                links_text.push(json!({"index": index, "text": text}));
            }
        }
    }
    p.text
        .insert("links_on_accept".to_string(), Value::Array(links_text));
    p
}

pub fn list(
    ctx: &Ctx,
    kind: Option<ReviewKind>,
    agent: Option<&str>,
    page: &PageArgs,
) -> Result<Reply> {
    ctx.read(|case| {
        let listed = oxl_engine::review_queue(case, kind, agent, page.limit, page.offset)?;
        let items = listed.items.iter().map(item_parts).collect();
        Ok(list_reply("items", items, listed.truncated))
    })
}

pub fn counts(ctx: &Ctx) -> Result<Reply> {
    ctx.read(|case| {
        let c = oxl_engine::review_counts(case)?;
        Ok(Reply::new(json!({
            "entries": c.entries,
            "records": c.records,
            "batches": c.batches,
            "proposals": c.proposals,
            "total": c.total,
        })))
    })
}

/// The item as it now is, with the decision made.
fn decided(item: &ReviewItem, decision: &str) -> Reply {
    let mut p = item_parts(item);
    p.safe.insert("decision".to_string(), json!(decision));
    one_reply(p)
}

pub fn accept(ctx: &Ctx, item: &ReviewRef, edited: Option<&str>) -> Result<Reply> {
    let edited = edited
        .map(|text| {
            serde_json::from_str::<Value>(text)
                .map_err(|e| EngineError::Invalid(format!("--edited is not JSON: {e}")))
        })
        .transpose()?;
    ctx.write(|case| {
        let done = oxl_engine::review_accept(case, item, edited, &ctx.actor)?;
        Ok(decided(&done, "accepted"))
    })
}

pub fn reject(ctx: &Ctx, item: &ReviewRef) -> Result<Reply> {
    ctx.write(|case| {
        let done = oxl_engine::review_reject(case, item, &ctx.actor)?;
        Ok(decided(&done, "rejected"))
    })
}

pub fn proposal_list(ctx: &Ctx, state: Option<ProposalState>, page: &PageArgs) -> Result<Reply> {
    ctx.read(|case| {
        let listed = oxl_engine::proposal_list(case, state, None, page.limit, page.offset)?;
        let items = listed
            .items
            .iter()
            .map(|p| parts(p, "id", PROPOSAL_TEXT))
            .collect();
        Ok(list_reply("proposals", items, listed.truncated))
    })
}

pub fn proposal_show(ctx: &Ctx, id: i64) -> Result<Reply> {
    ctx.read(|case| Ok(proposal_reply(&oxl_engine::proposal_show(case, id)?, None)))
}

pub fn proposal_withdraw(ctx: &Ctx, id: i64) -> Result<Reply> {
    ctx.write(|case| {
        let p = oxl_engine::proposal_withdraw(case, id, &ctx.actor)?;
        Ok(proposal_reply(&p, None))
    })
}

fn batch_parts(b: &AgentBatch) -> Parts {
    parts(b, "id", &["reason"])
}

pub fn batch_list(ctx: &Ctx, state: Option<BatchState>, page: &PageArgs) -> Result<Reply> {
    ctx.read(|case| {
        let listed = oxl_engine::batch_list(case, state, page.limit, page.offset)?;
        let items = listed.items.iter().map(batch_parts).collect();
        Ok(list_reply("batches", items, listed.truncated))
    })
}

pub fn batch_rows(ctx: &Ctx, id: i64, page: &PageArgs) -> Result<Reply> {
    ctx.read(|case| {
        let listed = oxl_engine::batch_rows(case, id, page.limit, page.offset)?;
        Ok(Reply {
            data: json!({"id": id, "count": listed.items.len(), "row_ids": listed.items}),
            truncated: listed.truncated,
        })
    })
}
