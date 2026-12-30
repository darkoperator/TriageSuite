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

/// The most bytes `--edited` may be, checked before it is parsed. The engine
/// sets no limit on an edit's JSON, only on each value in it (a description
/// is at most 10,000 characters, 60,000 bytes when written as escapes), so
/// this is room for every value an edit holds, and no more.
pub const MAX_EDITED_BYTES: usize = 128 * 1024;

/// `--edited` as JSON: its size is checked first, so oversize input is never
/// parsed.
fn parse_edited(text: &str) -> Result<Value> {
    if text.len() > MAX_EDITED_BYTES {
        return Err(EngineError::Invalid(format!(
            "--edited is at most {MAX_EDITED_BYTES} bytes, not {}",
            text.len()
        )));
    }
    serde_json::from_str::<Value>(text)
        .map_err(|e| EngineError::Invalid(format!("--edited is not JSON: {e}")))
}

pub fn accept(ctx: &Ctx, item: &ReviewRef, edited: Option<&str>) -> Result<Reply> {
    let edited = edited.map(parse_edited).transpose()?;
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
            failed: None,
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edited_values_are_bounded_before_they_are_parsed() {
        assert!(parse_edited(r#"{"title":"x"}"#).is_ok());
        // Valid JSON of exactly the limit passes; one byte more is refused.
        let pad = |n: usize| format!(r#"{{"description":"{}"}}"#, "a".repeat(n - 18));
        assert!(parse_edited(&pad(MAX_EDITED_BYTES)).is_ok());
        let e = parse_edited(&pad(MAX_EDITED_BYTES + 1)).unwrap_err();
        assert!(matches!(e, EngineError::Invalid(_)), "{e:?}");
        assert!(e.to_string().contains("at most"), "{e}");
        // Input that is both too large and not JSON says it is too large:
        // it was not parsed.
        let e = parse_edited(&"{".repeat(MAX_EDITED_BYTES + 1)).unwrap_err();
        assert!(e.to_string().contains("at most"), "{e}");
        assert!(parse_edited("{")
            .unwrap_err()
            .to_string()
            .contains("not JSON"));
    }
}
