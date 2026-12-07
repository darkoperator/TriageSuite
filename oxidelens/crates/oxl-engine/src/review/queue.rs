//! The review queue (ruling S8).
//!
//! One list of everything an agent added or proposed that waits for the
//! analyst, oldest first: its unreviewed entries and records, its open mark
//! batches, and its open and stale proposals. Each item is named by a
//! `ReviewRef`, and the analyst accepts or rejects it here through the
//! writer that already decides it: an entry's or record's status setter
//! and delete, a batch's and a proposal's own accept and reject. Only an
//! analyst decides (rule 5).

use super::{
    batch_accept, batch_reject, batch_show, proposal_accept, proposal_reject, proposal_show,
    refuse_agent_decision, stale_reason, target_shown, ProposalKind, ProposalState, REVIEW_FORMAT,
};
use crate::actor::Actor;
use crate::case::{stored_zone, Case};
use crate::error::{EngineError, Result};
use crate::listing::{check_limit, fetch_limit, Listing};
use crate::query::check_offset;
use crate::record::{
    agent_reason_sql, delete_entry, delete_record, has_records, set_entry_status,
    set_record_status, EntryStatus, RecordKind, RecordStatus,
};
use crate::view::instant_shown;
use duckdb::types::Value as SqlValue;
use duckdb::{params, params_from_iter, Connection, OptionalExt};

/// What a review item is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum ReviewKind {
    /// An agent's unreviewed timeline entry.
    Entry,
    /// An agent's unreviewed host, account or IOC record.
    Record,
    /// An agent's open mark batch.
    Batch,
    /// An agent's open or stale proposal.
    Proposal,
}

impl ReviewKind {
    /// Its place among items made at the same moment: the queue's order
    /// after the time.
    fn rank(self) -> i32 {
        match self {
            ReviewKind::Entry => 0,
            ReviewKind::Record => 1,
            ReviewKind::Batch => 2,
            ReviewKind::Proposal => 3,
        }
    }
}

/// One review item, by kind and id. The id is an entry's `E-<n>`, a
/// record's `H-<n>`, `A-<n>` or `I-<n>`, and a batch's or a proposal's
/// number.
#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct ReviewRef {
    pub kind: ReviewKind,
    pub id: String,
}

/// One link that accepting an item makes part of the analyst's record.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct LinkPreview {
    pub kind: RecordKind,
    pub record_id: i64,
    pub entry_id: i64,
    /// The link as one line: `IOC 203.0.113.7 ↔ E-1`. The record's name or
    /// value is text from the case.
    pub text: String,
}

/// One item of the review queue, as the Review tab lists it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct ReviewItem {
    pub item: ReviewRef,
    /// The agent that made it (actor label).
    pub agent: String,
    /// When it was made (UTC text).
    pub at: String,
    /// `at` as the case's display zone shows it.
    pub at_shown: String,
    /// An entry's title; a record's name (an account's `domain\name`, an
    /// IOC's value); a batch's `Marked n rows Suspicious`; a proposal's
    /// `<kind> on <target>` (`entry_edit on E-1`). An entry's or record's is
    /// text the agent wrote or took from evidence.
    pub title: String,
    /// The agent's own words (`--reason`); `None` when it gave none.
    pub reason: Option<String>,
    /// A stale proposal's reason, read again from the case: which item of
    /// its target changed since it was proposed (`E-1 changed since this was
    /// proposed`, `row 12 changed…`). `None` for any other item, and for a
    /// stale proposal whose target now reads as it did.
    #[cfg_attr(feature = "ts", ts(optional))]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stale_reason: Option<String>,
    /// Where it is: an entry or record `unreviewed`, `reviewed` or
    /// `deleted`; a batch `open`, `accepted` or `rejected`; a proposal as
    /// its state is spelled.
    pub state: String,
    /// What accepting it links, while accepting it is possible: an entry's
    /// live links (once it has a time), the live entries a record is linked
    /// to, an open `link_add` proposal's link to a live record. At most
    /// `MAX_LINK_PREVIEWS`; none for a batch, another proposal, a stale
    /// one, or an item no longer waiting.
    pub links_on_accept: Vec<LinkPreview>,
    /// How many more links accepting it makes than `links_on_accept` shows.
    pub links_more: u64,
}

/// The most links one review item previews (`links_on_accept`); the rest
/// are counted in `links_more`, so an item's read stays bounded however
/// many links it has.
pub const MAX_LINK_PREVIEWS: u32 = 20;

/// How many items of each kind the queue holds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct ReviewCounts {
    pub entries: u64,
    pub records: u64,
    pub batches: u64,
    pub proposals: u64,
    pub total: u64,
}

/// The most characters of the queue's agent filter.
const MAX_AGENT_FILTER: usize = 1_000;

/// Up to `limit` items of the review queue from `offset`, oldest first (by
/// when each was made, then entries, records, batches, proposals, then id):
/// only those of `kind`, and only those `agent` made (its name, `claude`,
/// or its label, `agent:claude`), when given. A case without the record
/// tables has none; one below format 5 has no batch or proposal.
///
/// `Invalid` for an agent filter that is not a valid agent name or label,
/// a `limit` of 0 or over `MAX_LIMIT`, or an `offset` past `i64::MAX`.
pub fn review_queue(
    case: &Case,
    kind: Option<ReviewKind>,
    agent: Option<&str>,
    limit: u32,
    offset: u64,
) -> Result<Listing<ReviewItem>> {
    check_limit(limit)?;
    check_offset(offset)?;
    let by = agent.map(agent_label).transpose()?;
    let Some(waiting) = waiting_sql(case, kind) else {
        return Ok(Listing {
            items: Vec::new(),
            truncated: false,
        });
    };
    let mut params = Vec::new();
    let filter = match by {
        Some(label) => {
            params.push(SqlValue::Text(label));
            "WHERE w.created_by = ?"
        }
        None => "",
    };
    params.push(SqlValue::BigInt(fetch_limit(limit)));
    params.push(SqlValue::UBigInt(offset));
    let conn = case.conn();
    let listed: Vec<(i32, String, i64)> = conn
        .prepare(&format!(
            "SELECT w.rank, w.tag, w.id FROM ({waiting}) AS w {filter} \
             ORDER BY w.created_at, w.rank, w.tag, w.id LIMIT ? OFFSET ?"
        ))?
        .query_map(params_from_iter(params), |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })?
        .collect::<std::result::Result<_, _>>()?;
    let page = Listing::from_fetched(listed, limit);
    let zone = stored_zone(conn)?;
    let items = page
        .items
        .into_iter()
        .map(|(_, tag, id)| item_of(case, &zone, &Target::listed(&tag, id)?))
        .collect::<Result<_>>()?;
    Ok(Listing {
        items,
        truncated: page.truncated,
    })
}

/// How many items of each kind the review queue holds.
pub fn review_counts(case: &Case) -> Result<ReviewCounts> {
    let Some(waiting) = waiting_sql(case, None) else {
        return Ok(ReviewCounts::default());
    };
    let counted: Vec<(i32, i64)> = case
        .conn()
        .prepare(&format!(
            "SELECT w.rank, count(*) FROM ({waiting}) AS w GROUP BY w.rank"
        ))?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<std::result::Result<_, _>>()?;
    let mut counts = ReviewCounts::default();
    for (rank, n) in counted {
        let n = u64::try_from(n).unwrap_or_default();
        let slot = match rank {
            0 => &mut counts.entries,
            1 => &mut counts.records,
            2 => &mut counts.batches,
            _ => &mut counts.proposals,
        };
        *slot += n;
        counts.total += n;
    }
    Ok(counts)
}

/// Accept review item `item` as `actor`. An entry or record becomes
/// `reviewed` through its status setter, still labelled the agent's (rule
/// 1); an entry's evidence rows then read Malicious, the analyst's verdict.
/// A batch is accepted as `batch_accept` does, a proposal as
/// `proposal_accept` does, with `edited_after` (Accept and edit) as the
/// analyst's own values. Returns the item as it now is.
///
/// `Refused` for an agent (rule 5), for an entry that needs a time, and as
/// the writer refuses (a stale proposal); `Invalid` for an id that does not
/// name an item of its kind, an entry or record not waiting for review,
/// edited values for anything but a proposal, and as the writer finds;
/// `NotFound` for no such item.
pub fn review_accept(
    case: &mut Case,
    item: &ReviewRef,
    edited_after: Option<serde_json::Value>,
    actor: &Actor,
) -> Result<ReviewItem> {
    refuse_agent_decision(actor, "a review item")?;
    let target = Target::of(item)?;
    if edited_after.is_some() && !matches!(target, Target::Proposal(_)) {
        return Err(EngineError::Invalid(
            "only a proposal is accepted with edited values; an entry or record is \
             edited once it is accepted"
                .to_string(),
        ));
    }
    match target {
        Target::Entry(id) => {
            waiting_entry(case.conn(), id)?;
            set_entry_status(case, id, EntryStatus::Reviewed, actor)?;
        }
        Target::Record(kind, id) => {
            waiting_record(case.conn(), kind, id)?;
            set_record_status(case, kind, id, RecordStatus::Reviewed, actor)?;
        }
        Target::Batch(id) => {
            batch_accept(case, id, actor)?;
        }
        Target::Proposal(id) => {
            proposal_accept(case, id, edited_after, actor)?;
        }
    }
    item_of(case, &stored_zone(case.conn())?, &target)
}

/// Reject review item `item` as `actor`. An entry or record is deleted (the
/// tombstone, its links removed, with history); an entry's evidence rows
/// then lose its mark. A batch is rejected as `batch_reject` does, its
/// marks cleared; a proposal as `proposal_reject` does, nothing applied.
/// Returns the item as it now is.
///
/// `Refused` for an agent (rule 5); `Invalid` for an id that does not name
/// an item of its kind, an item not waiting for review, and as the writer
/// finds; `NotFound` for no such item.
pub fn review_reject(case: &mut Case, item: &ReviewRef, actor: &Actor) -> Result<ReviewItem> {
    refuse_agent_decision(actor, "a review item")?;
    let target = Target::of(item)?;
    match target {
        Target::Entry(id) => {
            waiting_entry(case.conn(), id)?;
            delete_entry(case, id, actor, None)?.applied()?;
        }
        Target::Record(kind, id) => {
            waiting_record(case.conn(), kind, id)?;
            delete_record(case, kind, id, actor, None)?.applied()?;
        }
        Target::Batch(id) => {
            batch_reject(case, id, actor)?;
        }
        Target::Proposal(id) => {
            proposal_reject(case, id, actor)?;
        }
    }
    item_of(case, &stored_zone(case.conn())?, &target)
}

/// What a `ReviewRef` names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Target {
    Entry(i64),
    Record(RecordKind, i64),
    Batch(i64),
    Proposal(i64),
}

impl Target {
    /// The item `r` names. Total: any id gives a target or `Invalid`.
    fn of(r: &ReviewRef) -> Result<Target> {
        let invalid = |form: &str| {
            EngineError::Invalid(format!(
                "{:?} is not a {} item's id; one is {form}",
                r.id.chars().take(64).collect::<String>(),
                kind_name(r.kind)
            ))
        };
        match r.kind {
            ReviewKind::Entry => {
                r.id.strip_prefix("E-")
                    .and_then(number)
                    .map(Target::Entry)
                    .ok_or_else(|| invalid("E-<n>"))
            }
            ReviewKind::Record => {
                let (prefix, n) =
                    r.id.split_once('-')
                        .ok_or_else(|| invalid("H-, A- or I-<n>"))?;
                let kind = RecordKind::ALL
                    .into_iter()
                    .find(|k| k.prefix() == prefix)
                    .ok_or_else(|| invalid("H-, A- or I-<n>"))?;
                number(n)
                    .map(|id| Target::Record(kind, id))
                    .ok_or_else(|| invalid("H-, A- or I-<n>"))
            }
            ReviewKind::Batch => number(&r.id)
                .map(Target::Batch)
                .ok_or_else(|| invalid("its number")),
            ReviewKind::Proposal => number(&r.id)
                .map(Target::Proposal)
                .ok_or_else(|| invalid("its number")),
        }
    }

    /// The item a `waiting_sql` row names, by its tag.
    fn listed(tag: &str, id: i64) -> Result<Target> {
        Ok(match tag {
            "entry" => Target::Entry(id),
            "batch" => Target::Batch(id),
            "proposal" => Target::Proposal(id),
            other => Target::Record(RecordKind::parse(other)?, id),
        })
    }
}

/// `ReviewKind`'s name in a message.
fn kind_name(kind: ReviewKind) -> &'static str {
    match kind {
        ReviewKind::Entry => "entry",
        ReviewKind::Record => "record",
        ReviewKind::Batch => "batch",
        ReviewKind::Proposal => "proposal",
    }
}

/// `text` as a positive id: 1 to 19 ASCII digits that fit an `i64`, not
/// 0. `None` for anything else.
fn number(text: &str) -> Option<i64> {
    if text.is_empty() || text.len() > 19 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok().filter(|&n| n > 0)
}

/// The actor label the queue's agent filter names: `agent:claude` as it
/// is, or `claude` as `agent:claude`. `Invalid` for anything that is not an
/// agent's name or label, or is over `MAX_AGENT_FILTER` characters.
fn agent_label(agent: &str) -> Result<String> {
    let n = agent.chars().count();
    if n > MAX_AGENT_FILTER {
        return Err(EngineError::Invalid(format!(
            "an agent filter is at most {MAX_AGENT_FILTER} characters, not {n}"
        )));
    }
    let actor = if agent.contains(':') {
        Actor::parse(agent)?
    } else {
        Actor::parse(&format!("agent:{agent}"))?
    };
    Ok(actor.label())
}

/// SQL listing every waiting item of `kind` (all kinds when `None`) in the
/// columns `rank, tag, id, created_by, created_at`, `tag` naming its table
/// (`entry`, `host`, `account`, `ioc`, `batch`, `proposal`); `None` for a
/// case with nothing of that kind to wait. Fixed text, no value from input.
fn waiting_sql(case: &Case, kind: Option<ReviewKind>) -> Option<String> {
    if !has_records(case) {
        return None;
    }
    let wanted = |k: ReviewKind| kind.is_none_or(|w| w == k);
    let agents = "starts_with(created_by, 'agent:')";
    let mut parts = Vec::new();
    if wanted(ReviewKind::Entry) {
        parts.push(format!(
            "SELECT {rank}, 'entry', id, created_by, created_at FROM ox.entry \
             WHERE NOT deleted AND status = 'unreviewed' AND {agents}",
            rank = ReviewKind::Entry.rank()
        ));
    }
    if wanted(ReviewKind::Record) {
        for k in RecordKind::ALL {
            parts.push(format!(
                "SELECT {rank}, '{tag}', id, created_by, created_at FROM {table} \
                 WHERE NOT deleted AND status = 'unreviewed' AND {agents}",
                rank = ReviewKind::Record.rank(),
                tag = k.as_str(),
                table = k.table(),
            ));
        }
    }
    if case.format() >= REVIEW_FORMAT {
        if wanted(ReviewKind::Batch) {
            parts.push(format!(
                "SELECT {}, 'batch', id, created_by, created_at FROM ox.agent_batch \
                 WHERE state = 'open'",
                ReviewKind::Batch.rank()
            ));
        }
        if wanted(ReviewKind::Proposal) {
            parts.push(format!(
                "SELECT {}, 'proposal', id, created_by, created_at FROM ox.proposal \
                 WHERE state IN ('open', 'stale')",
                ReviewKind::Proposal.rank()
            ));
        }
    }
    if parts.is_empty() {
        return None;
    }
    Some(format!(
        "SELECT * FROM ({}) AS u(rank, tag, id, created_by, created_at)",
        parts.join(" UNION ALL ")
    ))
}

/// SQL of a record's one-line name, over alias `r`: a host's name, an
/// account's `domain\name` (its name alone without a domain), an IOC's
/// value.
fn record_name_sql(kind: RecordKind) -> &'static str {
    match kind {
        RecordKind::Host => "r.name",
        RecordKind::Account => {
            "CASE WHEN r.domain IS NULL THEN r.name ELSE r.domain || '\\' || r.name END"
        }
        RecordKind::Ioc => "r.value",
    }
}

/// A record kind as a preview names it.
fn kind_word(kind: RecordKind) -> &'static str {
    match kind {
        RecordKind::Host => "Host",
        RecordKind::Account => "Account",
        RecordKind::Ioc => "IOC",
    }
}

/// The preview of a link from entry `entry_id` to record `record_id` of
/// `kind`, named `name`.
fn preview(kind: RecordKind, record_id: i64, name: &str, entry_id: i64) -> LinkPreview {
    LinkPreview {
        kind,
        record_id,
        entry_id,
        text: format!("{} {name} ↔ E-{entry_id}", kind_word(kind)),
    }
}

/// `Invalid` unless entry `id` waits for review: an agent's, unreviewed and
/// not deleted. `NotFound` for none.
fn waiting_entry(conn: &Connection, id: i64) -> Result<()> {
    let head: Option<(String, String, bool)> = conn
        .query_row(
            "SELECT created_by, status, deleted FROM ox.entry WHERE id = ?",
            params![id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let (created_by, status, deleted) =
        head.ok_or_else(|| EngineError::NotFound(format!("no entry E-{id}")))?;
    waiting(&format!("E-{id}"), &created_by, &status, deleted)
}

/// `Invalid` unless record `id` of `kind` waits for review, as
/// `waiting_entry`. `NotFound` for none.
fn waiting_record(conn: &Connection, kind: RecordKind, id: i64) -> Result<()> {
    let head: Option<(String, String, bool)> = conn
        .query_row(
            &format!(
                "SELECT created_by, status, deleted FROM {} WHERE id = ?",
                kind.table()
            ),
            params![id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let shown = kind.shown(id);
    let (created_by, status, deleted) =
        head.ok_or_else(|| EngineError::NotFound(format!("no {shown}")))?;
    waiting(&shown, &created_by, &status, deleted)
}

/// `Invalid` unless the item `shown`, made by `created_by`, in `status`,
/// waits for review.
fn waiting(shown: &str, created_by: &str, status: &str, deleted: bool) -> Result<()> {
    let not_waiting =
        |why: String| EngineError::Invalid(format!("{shown} {why}; it is not in the review queue"));
    if deleted {
        return Err(not_waiting("was deleted".to_string()));
    }
    if !Actor::parse(created_by).is_ok_and(|a| a.is_agent()) {
        return Err(not_waiting(format!("is {created_by}'s, not an agent's")));
    }
    if status != "unreviewed" {
        return Err(not_waiting(format!("is already {status}")));
    }
    Ok(())
}

/// The item `target` names, as it now is, whatever its state.
fn item_of(case: &Case, zone: &str, target: &Target) -> Result<ReviewItem> {
    let conn = case.conn();
    match *target {
        Target::Entry(id) => entry_item(conn, zone, id),
        Target::Record(kind, id) => record_item(conn, zone, kind, id),
        Target::Batch(id) => {
            let b = batch_show(case, id)?;
            let rows = if b.rows == 1 { "row" } else { "rows" };
            Ok(ReviewItem {
                item: ReviewRef {
                    kind: ReviewKind::Batch,
                    id: id.to_string(),
                },
                agent: b.created_by,
                at_shown: b.created_at_shown,
                at: b.created_at,
                title: format!("Marked {} {rows} Suspicious", b.rows),
                reason: b.reason,
                stale_reason: None,
                state: b.state.as_str().to_string(),
                links_on_accept: Vec::new(),
                links_more: 0,
            })
        }
        Target::Proposal(id) => {
            let p = proposal_show(case, id)?;
            let stale_reason = if p.state == ProposalState::Stale {
                stale_reason(conn, case.format(), id)?
            } else {
                None
            };
            // A stale or decided proposal cannot be accepted: it previews nothing.
            let links_on_accept =
                if p.kind == ProposalKind::LinkAdd && p.state == ProposalState::Open {
                    proposed_link(conn, &p.target_id, &p.after)?
                } else {
                    Vec::new()
                };
            Ok(ReviewItem {
                item: ReviewRef {
                    kind: ReviewKind::Proposal,
                    id: id.to_string(),
                },
                title: format!(
                    "{} on {}",
                    p.kind.as_str(),
                    target_shown(&p.target_kind, &p.target_id)
                ),
                agent: p.created_by,
                at_shown: p.created_at_shown,
                at: p.created_at,
                reason: p.reason,
                stale_reason,
                state: p.state.as_str().to_string(),
                links_on_accept,
                links_more: 0,
            })
        }
    }
}

/// Entry `id` as a review item, deleted or not.
fn entry_item(conn: &Connection, zone: &str, id: i64) -> Result<ReviewItem> {
    type Row = (String, String, String, String, bool, Option<String>, bool);
    let row: Option<Row> = conn
        .query_row(
            &format!(
                "SELECT e.title, e.created_by, e.created_at, e.status, e.deleted, {}, \
                 e.\"time\" IS NOT NULL FROM ox.entry e WHERE e.id = ?",
                agent_reason_sql("e")
            ),
            params![id],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            },
        )
        .optional()?;
    let (title, created_by, created_at, status, deleted, reason, dated) =
        row.ok_or_else(|| EngineError::NotFound(format!("no entry E-{id}")))?;
    let (links_on_accept, links_more) = if !deleted && status == "unreviewed" && dated {
        entry_links(conn, id)?
    } else {
        (Vec::new(), 0)
    };
    Ok(ReviewItem {
        item: ReviewRef {
            kind: ReviewKind::Entry,
            id: format!("E-{id}"),
        },
        agent: created_by,
        at_shown: instant_shown(&created_at, zone, true),
        at: created_at,
        title,
        reason,
        stale_reason: None,
        state: if deleted {
            "deleted".to_string()
        } else {
            status
        },
        links_on_accept,
        links_more,
    })
}

/// The first `MAX_LINK_PREVIEWS` live links of entry `id` (hosts, then
/// accounts, then IOCs, each in the order linked) as previews, and how
/// many more it has: read with a limit and a count, never all of them.
fn entry_links(conn: &Connection, id: i64) -> Result<(Vec<LinkPreview>, u64)> {
    let parts: Vec<String> = RecordKind::ALL
        .iter()
        .enumerate()
        .map(|(ord, kind)| {
            format!(
                "SELECT {ord} AS ord, '{tag}' AS kind, r.id AS id, {name} AS name, \
                 l.linked_at AS linked_at FROM {links} l JOIN {table} r ON r.id = l.record_id \
                 WHERE l.entry_id = ? AND NOT r.deleted",
                tag = kind.as_str(),
                name = record_name_sql(*kind),
                links = kind.link_table(),
                table = kind.table(),
            )
        })
        .collect();
    let all = parts.join(" UNION ALL ");
    let shown: Vec<(String, i64, String)> = conn
        .prepare(&format!(
            "SELECT kind, id, name FROM ({all}) ORDER BY ord, linked_at, id LIMIT ?"
        ))?
        .query_map(params![id, id, id, MAX_LINK_PREVIEWS], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })?
        .collect::<std::result::Result<_, _>>()?;
    let total: i64 = conn.query_row(
        &format!("SELECT count(*) FROM ({all})"),
        params![id, id, id],
        |r| r.get(0),
    )?;
    let previews = shown
        .into_iter()
        .map(|(kind, record, name)| Ok(preview(RecordKind::parse(&kind)?, record, &name, id)))
        .collect::<Result<Vec<_>>>()?;
    let rest = more(total, previews.len());
    Ok((previews, rest))
}

/// How many of `total` links are past the `shown` previewed.
fn more(total: i64, shown: usize) -> u64 {
    u64::try_from(total)
        .unwrap_or_default()
        .saturating_sub(u64::try_from(shown).unwrap_or(u64::MAX))
}

/// Record `id` of `kind` as a review item, deleted or not.
fn record_item(conn: &Connection, zone: &str, kind: RecordKind, id: i64) -> Result<ReviewItem> {
    let shown = kind.shown(id);
    let row: Option<(String, String, String, String, bool, Option<String>)> = conn
        .query_row(
            &format!(
                "SELECT {name}, r.created_by, r.created_at, r.status, r.deleted, {reason} \
                 FROM {table} r WHERE r.id = ?",
                name = record_name_sql(kind),
                reason = agent_reason_sql("r"),
                table = kind.table(),
            ),
            params![id],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            },
        )
        .optional()?;
    let (name, created_by, created_at, status, deleted, reason) =
        row.ok_or_else(|| EngineError::NotFound(format!("no {shown}")))?;
    let linked = format!(
        "FROM {} l JOIN ox.entry e ON e.id = l.entry_id \
         WHERE l.record_id = ? AND NOT e.deleted",
        kind.link_table()
    );
    let (entries, total): (Vec<i64>, i64) = if !deleted && status == "unreviewed" {
        let entries = conn
            .prepare(&format!(
                "SELECT l.entry_id {linked} ORDER BY l.entry_id LIMIT ?"
            ))?
            .query_map(params![id, MAX_LINK_PREVIEWS], |r| r.get(0))?
            .collect::<std::result::Result<_, _>>()?;
        let total = conn.query_row(&format!("SELECT count(*) {linked}"), params![id], |r| {
            r.get(0)
        })?;
        (entries, total)
    } else {
        (Vec::new(), 0)
    };
    let links_more = more(total, entries.len());
    Ok(ReviewItem {
        item: ReviewRef {
            kind: ReviewKind::Record,
            id: shown,
        },
        agent: created_by,
        at_shown: instant_shown(&created_at, zone, true),
        at: created_at,
        links_on_accept: entries
            .into_iter()
            .map(|entry| preview(kind, id, &name, entry))
            .collect(),
        links_more,
        title: name,
        reason,
        stale_reason: None,
        state: if deleted {
            "deleted".to_string()
        } else {
            status
        },
    })
}

/// The link a `link_add` proposal on entry `entry` (its target id) would
/// make, from its `after` (`{"kind", "record_id", "linked": true}`), named
/// as the record is now named; none when the record is deleted or gone, as
/// accepting it would then be refused.
fn proposed_link(
    conn: &Connection,
    entry: &str,
    after: &serde_json::Value,
) -> Result<Vec<LinkPreview>> {
    let internal = || EngineError::Internal(format!("a link proposal on entry {entry} is damaged"));
    let entry_id: i64 = entry.parse().map_err(|_| internal())?;
    let kind = after
        .get("kind")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(internal)?;
    let kind = RecordKind::parse(kind).map_err(|_| internal())?;
    let record_id = after
        .get("record_id")
        .and_then(serde_json::Value::as_i64)
        .ok_or_else(internal)?;
    let name: Option<String> = conn
        .query_row(
            &format!(
                "SELECT {} FROM {} r WHERE r.id = ? AND NOT r.deleted",
                record_name_sql(kind),
                kind.table()
            ),
            params![record_id],
            |r| r.get(0),
        )
        .optional()?;
    Ok(name
        .map(|name| preview(kind, record_id, &name, entry_id))
        .into_iter()
        .collect())
}
