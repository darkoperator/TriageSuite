//! Proposals (ruling S6).
//!
//! When an agent's command would change an item it may not change (an
//! analyst's entry, a reviewed record), the writer stores a proposal in its
//! own transaction and returns it, instead of refusing: `before` holds the
//! changed fields as they were, `after` the values asked for or the
//! operation's arguments. The analyst accepts one, which re-reads those
//! fields and, when they still hold, runs the same writer as the analyst in
//! one transaction with the proposal's history row; or rejects it. A target
//! that changed or is gone makes the proposal stale, and a stale proposal is
//! only rejected. The agent that proposed one may withdraw it while it is
//! open. Proposals never merge: each is decided on its own.

use super::{check_reason, refuse_agent_decision, REVIEW_FORMAT};
use crate::actor::Actor;
use crate::annot::{check_batch, record, Change};
use crate::case::{stored_zone, Case};
use crate::error::{EngineError, Result};
use crate::listing::{check_limit, fetch_limit, Listing};
use crate::query::check_offset;
use crate::record::{
    attach_rows_in, delete_entry_in, delete_record_in, deleted_change, detach_row_in,
    edit_entry_in, entry_edit_from, entry_now, entry_version, evidence_present, first_unattachable,
    link_in, linked, merge_change, merge_records_in, record_live, record_now, record_version,
    unlink_in, upsert_record_in, Act, RecordKind,
};
use crate::time::now_iso;
use crate::view::instant_shown;
use duckdb::types::Value as SqlValue;
use duckdb::{params, params_from_iter, Connection};
use serde_json::{Map, Value};

/// What a proposal would change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum ProposalKind {
    /// `entry edit`: the fields it changes.
    EntryEdit,
    /// `entry delete`.
    EntryDelete,
    /// `entry attach`: the rows it would attach.
    EvidenceAttach,
    /// `entry detach`: the row.
    EvidenceDetach,
    /// `link add` from an entry.
    LinkAdd,
    /// `link remove` from an entry.
    LinkRemove,
    /// `host|account|ioc edit`: the fields it changes.
    RecordEdit,
    /// `host|account|ioc delete`.
    RecordDelete,
    /// `host|account|ioc merge`: the target is the record merged away.
    RecordMerge,
}

impl ProposalKind {
    const ALL: [ProposalKind; 9] = [
        ProposalKind::EntryEdit,
        ProposalKind::EntryDelete,
        ProposalKind::EvidenceAttach,
        ProposalKind::EvidenceDetach,
        ProposalKind::LinkAdd,
        ProposalKind::LinkRemove,
        ProposalKind::RecordEdit,
        ProposalKind::RecordDelete,
        ProposalKind::RecordMerge,
    ];

    /// The spelling stored in `ox.proposal.kind`.
    pub fn as_str(&self) -> &'static str {
        match self {
            ProposalKind::EntryEdit => "entry_edit",
            ProposalKind::EntryDelete => "entry_delete",
            ProposalKind::EvidenceAttach => "evidence_attach",
            ProposalKind::EvidenceDetach => "evidence_detach",
            ProposalKind::LinkAdd => "link_add",
            ProposalKind::LinkRemove => "link_remove",
            ProposalKind::RecordEdit => "record_edit",
            ProposalKind::RecordDelete => "record_delete",
            ProposalKind::RecordMerge => "record_merge",
        }
    }

    fn parse(text: &str) -> Result<ProposalKind> {
        ProposalKind::ALL
            .into_iter()
            .find(|k| k.as_str() == text)
            .ok_or_else(|| {
                EngineError::Internal(format!("a proposal holds the unknown kind {text:?}"))
            })
    }

    /// Whether the analyst may accept it with values of their own: an
    /// edit's. Every other kind is accepted as proposed.
    fn editable(self) -> bool {
        matches!(self, ProposalKind::EntryEdit | ProposalKind::RecordEdit)
    }
}

/// Where a proposal is in its review.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum ProposalState {
    /// For the analyst to decide.
    Open,
    /// Applied, as the analyst who accepted it.
    Accepted,
    /// Nothing applied.
    Rejected,
    /// Taken back by the agent that proposed it; nothing applied.
    Withdrawn,
    /// Its target changed or is gone since it was proposed; it can only be
    /// rejected.
    Stale,
}

impl ProposalState {
    /// The spelling stored in `ox.proposal.state`.
    pub fn as_str(&self) -> &'static str {
        match self {
            ProposalState::Open => "open",
            ProposalState::Accepted => "accepted",
            ProposalState::Rejected => "rejected",
            ProposalState::Withdrawn => "withdrawn",
            ProposalState::Stale => "stale",
        }
    }

    fn parse(text: &str) -> Result<ProposalState> {
        match text {
            "open" => Ok(ProposalState::Open),
            "accepted" => Ok(ProposalState::Accepted),
            "rejected" => Ok(ProposalState::Rejected),
            "withdrawn" => Ok(ProposalState::Withdrawn),
            "stale" => Ok(ProposalState::Stale),
            other => Err(EngineError::Internal(format!(
                "a proposal holds the unknown state {other:?}"
            ))),
        }
    }
}

/// One proposal, as the review shows it: the change shown before → after.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct Proposal {
    pub id: i64,
    pub kind: ProposalKind,
    /// What the change is to: `entry`, `host`, `account` or `ioc`.
    pub target_kind: String,
    /// The target's id, as text.
    pub target_id: String,
    /// The changed fields as they were when proposed, an object.
    pub before: Value,
    /// The values asked for, or the operation's arguments, an object: the
    /// agent's words.
    pub after: Value,
    /// The agent's own words (`--reason`); `None` when it gave none.
    pub reason: Option<String>,
    /// The agent that proposed it (actor label).
    pub created_by: String,
    /// When (UTC text).
    pub created_at: String,
    /// `created_at` as the case's display zone shows it.
    pub created_at_shown: String,
    pub state: ProposalState,
    /// Who accepted, rejected or withdrew it (actor label).
    pub decided_by: Option<String>,
    /// When (UTC text).
    pub decided_at: Option<String>,
}

/// What a change to the record came to: written, or stored as a proposal
/// for an analyst to decide (ruling S6). Only an agent's change is ever
/// proposed.
#[derive(Debug, Clone, PartialEq, Eq)]
// One outcome is returned per write call and never held in a collection, so
// the size of a `Proposal` beside an applied `()` costs nothing; boxing it
// would only add an indirection to every caller's match.
#[allow(clippy::large_enum_variant)]
pub enum Outcome<T> {
    Applied(T),
    Proposed(Proposal),
}

impl<T> Outcome<T> {
    /// What the change wrote; `Refused` for a change stored as a proposal,
    /// for a caller that only ever applies (an analyst's).
    pub fn applied(self) -> Result<T> {
        match self {
            Outcome::Applied(t) => Ok(t),
            Outcome::Proposed(p) => Err(EngineError::Refused(format!(
                "the change was not applied: it is proposal {} for an analyst to accept \
                 or reject",
                p.id
            ))),
        }
    }

    /// The applied value mapped by `f`; a proposal as it is.
    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> Outcome<U> {
        match self {
            Outcome::Applied(t) => Outcome::Applied(f(t)),
            Outcome::Proposed(p) => Outcome::Proposed(p),
        }
    }
}

/// `reason`, when given, checked as `check_reason` checks it.
pub(crate) fn check_reason_opt(reason: Option<&str>) -> Result<()> {
    reason.map_or(Ok(()), check_reason)
}

/// The fields of `next` that differ from `current`: `(before, after)`, each
/// holding those fields only, `before` with `current`'s values.
pub(crate) fn changed_fields(
    current: &Map<String, Value>,
    next: &Map<String, Value>,
) -> (Map<String, Value>, Map<String, Value>) {
    let mut before = Map::new();
    let mut after = Map::new();
    for (k, v) in next {
        let was = current.get(k).cloned().unwrap_or(Value::Null);
        if was != *v {
            before.insert(k.clone(), was);
            after.insert(k.clone(), v.clone());
        }
    }
    (before, after)
}

/// Store an open proposal of `kind` by `act`'s agent on `target_kind`
/// `target_id`, `change` its `(before, after)`, with `act`'s reason, and its
/// `proposal_create` history row, in the caller's transaction.
pub(crate) fn propose(
    conn: &Connection,
    act: &Act<'_>,
    kind: ProposalKind,
    target_kind: &str,
    target_id: i64,
    change: (Map<String, Value>, Map<String, Value>),
) -> Result<Proposal> {
    let (before, after) = change;
    let id: i64 = conn.query_row("SELECT nextval('ox.proposal_seq')", [], |r| r.get(0))?;
    let created = Stored {
        id,
        kind,
        target_kind: target_kind.to_string(),
        target_id: target_id.to_string(),
        before: Value::Object(before),
        after: Value::Object(after),
        reason: act.reason.map(str::to_string),
        created_by: act.actor.label(),
        created_at: act.at.to_string(),
        state: ProposalState::Open,
        decided_by: None,
        decided_at: None,
    };
    conn.execute(
        "INSERT INTO ox.proposal (id, kind, target_kind, target_id, before_json, after_json, \
         reason, created_by, created_at, state) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        params![
            created.id,
            created.kind.as_str(),
            created.target_kind,
            created.target_id,
            created.before.to_string(),
            created.after.to_string(),
            created.reason,
            created.created_by,
            created.created_at,
            created.state.as_str()
        ],
    )?;
    record(
        conn,
        act.actor,
        act.at,
        created.change("proposal_create", None, None),
    )?;
    Ok(created.shown(&stored_zone(conn)?))
}

/// The most characters of a target id `proposal_list` takes, as `history`.
const MAX_TARGET_ID: usize = 1_000;

/// The target kinds a proposal names.
const TARGET_KINDS: [&str; 4] = ["entry", "host", "account", "ioc"];

/// Up to `limit` proposals from `offset`, oldest first: every one, or only
/// those in `state`, and only those on `target` (`("entry", "1")`) when
/// given. A case below format 5 has none. `Invalid` for a target kind not
/// `entry`, `host`, `account` or `ioc`, a target id over 1,000 characters,
/// a `limit` of 0 or over `MAX_LIMIT`, or an `offset` past `i64::MAX`.
pub fn proposal_list(
    case: &Case,
    state: Option<ProposalState>,
    target: Option<(&str, &str)>,
    limit: u32,
    offset: u64,
) -> Result<Listing<Proposal>> {
    check_limit(limit)?;
    check_offset(offset)?;
    let mut filters = Vec::new();
    let mut params = Vec::new();
    if let Some(state) = state {
        filters.push("state = ?");
        params.push(SqlValue::Text(state.as_str().to_string()));
    }
    if let Some((kind, id)) = target {
        if !TARGET_KINDS.contains(&kind) {
            return Err(EngineError::Invalid(format!(
                "a proposal's target is one of {}, not {:?}",
                TARGET_KINDS.join(", "),
                kind.chars().take(64).collect::<String>()
            )));
        }
        let n = id.chars().count();
        if n > MAX_TARGET_ID {
            return Err(EngineError::Invalid(format!(
                "a target id is at most {MAX_TARGET_ID} characters, not {n}"
            )));
        }
        filters.push("target_kind = ? AND target_id = ?");
        params.push(SqlValue::Text(kind.to_string()));
        params.push(SqlValue::Text(id.to_string()));
    }
    if case.format() < REVIEW_FORMAT {
        return Ok(Listing {
            items: Vec::new(),
            truncated: false,
        });
    }
    let conn = case.conn();
    let filter = if filters.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", filters.join(" AND "))
    };
    params.push(SqlValue::BigInt(fetch_limit(limit)));
    params.push(SqlValue::UBigInt(offset));
    let zone = stored_zone(conn)?;
    let fetched = read_proposals(
        conn,
        &format!("{filter} ORDER BY id LIMIT ? OFFSET ?"),
        params,
    )?
    .into_iter()
    .map(|p| p.shown(&zone))
    .collect();
    Ok(Listing::from_fetched(fetched, limit))
}

/// Proposal `id`. `NotFound` for none, which a case below format 5 never
/// has.
pub fn proposal_show(case: &Case, id: i64) -> Result<Proposal> {
    let conn = case.conn();
    Ok(find(conn, case.format(), id)?.shown(&stored_zone(conn)?))
}

/// Accept proposal `id` as `actor`. Its target's changed fields are read
/// again: when they differ from `before`, or the target is gone, the
/// proposal becomes `stale` (history `proposal_stale`, committed) and the
/// accept is `RefusedAfterWrite` (code `refused`) naming the item that
/// changed: the refusal kept a write, which `EngineError::wrote` reports. Otherwise the change
/// is applied by the writer the agent's command ran, as `actor`, in one
/// transaction with the proposal's `proposal_accept` history row, and the
/// proposal becomes `accepted`. `edited_after`, for an edit's proposal,
/// replaces `after`: the analyst's own values (Accept and edit), checked
/// and applied as their own edit, and recorded as `applied` in the
/// history row; the stored proposal keeps the agent's words.
///
/// `Refused` for an agent (rule 5), for a stale proposal, and as the writer
/// refuses; `Invalid` for a proposal already decided, edited values for a
/// kind that takes none, or values that do not hold; `NotFound` for no such
/// proposal.
pub fn proposal_accept(
    case: &mut Case,
    id: i64,
    edited_after: Option<Value>,
    actor: &Actor,
) -> Result<Proposal> {
    refuse_agent_decision(actor, "a proposal")?;
    let at = now_iso();
    let format = case.format();
    let tx = case.conn_mut().transaction()?;
    let before = find(&tx, format, id)?;
    match before.state {
        ProposalState::Open => {}
        ProposalState::Stale => {
            return Err(EngineError::Refused(stale_why(id, &before.target_shown())))
        }
        decided => {
            return Err(EngineError::Invalid(format!(
                "proposal {id} is already {}",
                decided.as_str()
            )))
        }
    }
    let after = match edited_after {
        None => before.after.clone(),
        Some(_) if !before.kind.editable() => {
            return Err(EngineError::Invalid(format!(
                "a {} proposal is accepted as proposed; only an edit's values can be edited",
                before.kind.as_str()
            )))
        }
        Some(edited) => edited,
    };
    if let Some(changed) = changed_item(&tx, &before)? {
        let stale = decide(&tx, &before, ProposalState::Stale, None, &at)?;
        record(
            &tx,
            actor,
            &at,
            stale.change("proposal_stale", Some(&before), None),
        )?;
        tx.commit()?;
        // The stale state is kept: the refusal says the case changed.
        return Err(EngineError::RefusedAfterWrite(stale_why(id, &changed)));
    }
    let act = Act {
        actor,
        at: &at,
        format,
        reason: None,
    };
    apply(&tx, &before, &after, &act)?;
    let label = actor.label();
    let accepted = decide(&tx, &before, ProposalState::Accepted, Some(&label), &at)?;
    record(
        &tx,
        actor,
        &at,
        accepted.change("proposal_accept", Some(&before), Some(&after)),
    )?;
    let shown = accepted.shown(&stored_zone(&tx)?);
    tx.commit()?;
    Ok(shown)
}

/// Reject proposal `id` as `actor`: it becomes `rejected`, decided by
/// `actor`, and nothing is applied. An open or a stale proposal can be
/// rejected. History `proposal_reject`.
///
/// `Refused` for an agent (rule 5); `Invalid` for a proposal already
/// accepted, rejected or withdrawn; `NotFound` for no such proposal.
pub fn proposal_reject(case: &mut Case, id: i64, actor: &Actor) -> Result<Proposal> {
    refuse_agent_decision(actor, "a proposal")?;
    let at = now_iso();
    let format = case.format();
    let tx = case.conn_mut().transaction()?;
    let before = find(&tx, format, id)?;
    if !matches!(before.state, ProposalState::Open | ProposalState::Stale) {
        return Err(already(&before));
    }
    let label = actor.label();
    let rejected = decide(&tx, &before, ProposalState::Rejected, Some(&label), &at)?;
    record(
        &tx,
        actor,
        &at,
        rejected.change("proposal_reject", Some(&before), None),
    )?;
    let shown = rejected.shown(&stored_zone(&tx)?);
    tx.commit()?;
    Ok(shown)
}

/// Withdraw proposal `id`: only the agent that proposed it, while it is
/// open. It becomes `withdrawn`, decided by that agent, and nothing is
/// applied. History `proposal_withdraw`.
///
/// `Refused` for an analyst (who rejects it instead) and for any other
/// agent; `Invalid` for a proposal no longer open; `NotFound` for no such
/// proposal.
pub fn proposal_withdraw(case: &mut Case, id: i64, actor: &Actor) -> Result<Proposal> {
    let at = now_iso();
    let format = case.format();
    let tx = case.conn_mut().transaction()?;
    let before = find(&tx, format, id)?;
    let label = actor.label();
    if !actor.is_agent() {
        return Err(EngineError::Refused(format!(
            "an analyst rejects proposal {id}; only the agent that proposed it withdraws it"
        )));
    }
    if label != before.created_by {
        return Err(EngineError::Refused(format!(
            "proposal {id} is {}'s; only the agent that proposed it withdraws it",
            before.created_by
        )));
    }
    if before.state != ProposalState::Open {
        return Err(already(&before));
    }
    let withdrawn = decide(&tx, &before, ProposalState::Withdrawn, Some(&label), &at)?;
    record(
        &tx,
        actor,
        &at,
        withdrawn.change("proposal_withdraw", Some(&before), None),
    )?;
    let shown = withdrawn.shown(&stored_zone(&tx)?);
    tx.commit()?;
    Ok(shown)
}

/// `Invalid`: `p` is decided already.
fn already(p: &Stored) -> EngineError {
    EngineError::Invalid(format!("proposal {} is already {}", p.id, p.state.as_str()))
}

/// Why an accept is refused: proposal `id`'s `item` changed since it was
/// proposed.
fn stale_why(id: i64, item: &str) -> String {
    format!(
        "{item} changed since this was proposed; proposal {id} is stale and can only be \
         rejected"
    )
}

/// Set `p`'s state to `to`, decided by `by` (none for `stale`, which is no
/// decision), stamped `at`; the proposal as it now is.
fn decide(
    conn: &Connection,
    p: &Stored,
    to: ProposalState,
    by: Option<&str>,
    at: &str,
) -> Result<Stored> {
    let at = by.map(|_| at);
    conn.execute(
        "UPDATE ox.proposal SET state = ?, decided_by = ?, decided_at = ? WHERE id = ?",
        params![to.as_str(), by, at, p.id],
    )?;
    Ok(Stored {
        state: to,
        decided_by: by.map(str::to_string),
        decided_at: at.map(str::to_string),
        ..p.clone()
    })
}

/// Why stale proposal `id` cannot be accepted, read again from the case:
/// `<item> changed since this was proposed`, naming the item of its target
/// that changed (`E-1`, `row 12`, `I-4`). `None` for a proposal that is not
/// stale, or whose target now reads as it did when it was proposed.
pub(crate) fn stale_reason(conn: &Connection, format: u32, id: i64) -> Result<Option<String>> {
    let p = find(conn, format, id)?;
    if p.state != ProposalState::Stale {
        return Ok(None);
    }
    Ok(changed_item(conn, &p)?.map(|item| format!("{item} changed since this was proposed")))
}

/// The item of `p`'s target that is not as `before` says, shown (`E-1`,
/// `I-4`): gone, or one of the fields `before` names changed. `None` when
/// every one is as it was.
fn changed_item(conn: &Connection, p: &Stored) -> Result<Option<String>> {
    let target = p.target_shown();
    let target_id = p.target_number()?;
    let before = p.before_object()?;
    let after = p.after_object()?;
    let now: Option<Map<String, Value>> = match p.kind {
        ProposalKind::EntryEdit => entry_now(conn, target_id)?.map(|now| pick(&now, before)),
        ProposalKind::EntryDelete => {
            entry_version(conn, target_id)?.map(|version| deleted_change(version).0)
        }
        ProposalKind::EvidenceAttach | ProposalKind::EvidenceDetach => {
            match entry_now(conn, target_id)? {
                None => None,
                Some(_) => {
                    if p.kind == ProposalKind::EvidenceAttach {
                        // A row whose run was superseded or whose source was
                        // removed since can no longer be attached.
                        if let Some(row) = first_unattachable(conn, &rows_of(after)?)? {
                            return Ok(Some(format!("row {row}")));
                        }
                    }
                    let mut rows = rows_of(before)?;
                    rows.extend(rows_of(after)?);
                    rows.sort_unstable();
                    rows.dedup();
                    let present = evidence_present(conn, target_id, &rows)?;
                    Some(Map::from_iter([(
                        "evidence".to_string(),
                        Value::from(present),
                    )]))
                }
            }
        }
        ProposalKind::LinkAdd | ProposalKind::LinkRemove => {
            let (kind, record_id) = link_of(after)?;
            match entry_now(conn, target_id)? {
                None => None,
                Some(_) if !record_live(conn, kind, record_id)? => {
                    return Ok(Some(format!("{}-{record_id}", kind.prefix())));
                }
                Some(_) => {
                    let mut now = after.clone();
                    let is = linked(conn, target_id, kind, record_id)?;
                    now.insert("linked".to_string(), Value::Bool(is));
                    Some(now)
                }
            }
        }
        ProposalKind::RecordEdit => {
            record_now(conn, p.record_kind()?, target_id)?.map(|now| pick(&now, before))
        }
        ProposalKind::RecordDelete => record_version(conn, p.record_kind()?, target_id)?
            .map(|version| deleted_change(version).0),
        ProposalKind::RecordMerge => {
            let kind = p.record_kind()?;
            let into = field_i64(after, "merged_into")?;
            let into_now = record_version(conn, kind, into)?;
            if into_now.map(Value::from).as_ref() != before.get("into_version") {
                // `into` changed or is gone: name it.
                return Ok(Some(format!("{}-{into}", kind.prefix())));
            }
            record_version(conn, kind, target_id)?
                .zip(into_now)
                .map(|versions| merge_change(into, versions).0)
        }
    };
    Ok(match now {
        Some(now) if now == *before => None,
        _ => Some(target),
    })
}

/// Apply `p`'s change with `after` as `act`'s actor (an analyst), in the
/// caller's transaction, through the writer the agent's command ran.
fn apply(conn: &Connection, p: &Stored, after: &Value, act: &Act<'_>) -> Result<()> {
    let target = p.target_number()?;
    let fields = || {
        after.as_object().ok_or_else(|| {
            EngineError::Invalid(format!(
                "a {} proposal's values are an object",
                p.kind.as_str()
            ))
        })
    };
    match p.kind {
        ProposalKind::EntryEdit => {
            let edit = entry_edit_from(after)?;
            applied(edit_entry_in(conn, target, &edit, act)?)
        }
        ProposalKind::EntryDelete => applied(delete_entry_in(conn, target, act)?),
        ProposalKind::EvidenceAttach => {
            let rows = check_batch(&rows_of(fields()?)?, act.actor)?;
            match attach_rows_in(conn, target, &rows, act)? {
                Outcome::Applied(outcomes) => match outcomes.iter().find(|o| !o.done) {
                    // The staleness check found every row attachable; one
                    // that is not is a broken invariant, and nothing is
                    // committed.
                    Some(o) => Err(EngineError::Internal(format!(
                        "accepting proposal {} could not attach row {}: {}",
                        p.id,
                        o.row_id,
                        o.reason.as_deref().unwrap_or("not done")
                    ))),
                    None => Ok(()),
                },
                proposed => applied(proposed),
            }
        }
        ProposalKind::EvidenceDetach => {
            let keep = rows_of(fields()?)?;
            for row in rows_of(p.before_object()?)? {
                if !keep.contains(&row) {
                    applied(detach_row_in(conn, target, row, act)?)?;
                }
            }
            Ok(())
        }
        ProposalKind::LinkAdd => applied(link_in(conn, target, link_of(fields()?)?, act)?),
        ProposalKind::LinkRemove => applied(unlink_in(conn, target, link_of(fields()?)?, act)?),
        ProposalKind::RecordEdit => applied(upsert_record_in(
            conn,
            p.record_kind()?,
            target,
            after,
            act,
        )?),
        ProposalKind::RecordDelete => {
            applied(delete_record_in(conn, p.record_kind()?, target, act)?)
        }
        ProposalKind::RecordMerge => {
            let into = field_i64(fields()?, "merged_into")?;
            applied(merge_records_in(
                conn,
                p.record_kind()?,
                (target, into),
                act,
            )?)
        }
    }
}

/// `Ok` for a change written; `Internal` for one proposed again, which an
/// analyst's never is.
fn applied<T>(outcome: Outcome<T>) -> Result<()> {
    match outcome {
        Outcome::Applied(_) => Ok(()),
        Outcome::Proposed(p) => Err(EngineError::Internal(format!(
            "accepting a proposal was itself proposed, as proposal {}",
            p.id
        ))),
    }
}

/// The fields of `now` that `before` names.
fn pick(now: &Map<String, Value>, before: &Map<String, Value>) -> Map<String, Value> {
    before
        .keys()
        .map(|k| (k.clone(), now.get(k).cloned().unwrap_or(Value::Null)))
        .collect()
}

/// The row ids of an evidence proposal's side (`{"evidence": [...]}`).
fn rows_of(side: &Map<String, Value>) -> Result<Vec<i64>> {
    let invalid =
        || EngineError::Invalid("an evidence proposal names its rows as a list of ids".to_string());
    side.get("evidence")
        .and_then(Value::as_array)
        .ok_or_else(invalid)?
        .iter()
        .map(|v| v.as_i64().ok_or_else(invalid))
        .collect()
}

/// The record a link proposal's side names (`{"kind", "record_id", ...}`).
fn link_of(side: &Map<String, Value>) -> Result<(RecordKind, i64)> {
    let kind = side
        .get("kind")
        .and_then(Value::as_str)
        .ok_or_else(|| EngineError::Invalid("a link proposal names its kind".to_string()))?;
    Ok((RecordKind::parse(kind)?, field_i64(side, "record_id")?))
}

/// Integer field `key` of `side`.
fn field_i64(side: &Map<String, Value>, key: &str) -> Result<i64> {
    side.get(key)
        .and_then(Value::as_i64)
        .ok_or_else(|| EngineError::Invalid(format!("a proposal gives {key} as an id")))
}

/// A proposal as `ox.proposal` stores it.
#[derive(Clone)]
struct Stored {
    id: i64,
    kind: ProposalKind,
    target_kind: String,
    target_id: String,
    before: Value,
    after: Value,
    reason: Option<String>,
    created_by: String,
    created_at: String,
    state: ProposalState,
    decided_by: Option<String>,
    decided_at: Option<String>,
}

impl Stored {
    fn json(&self) -> Value {
        serde_json::json!({
            "id": self.id, "kind": self.kind.as_str(),
            "target_kind": self.target_kind, "target_id": self.target_id,
            "before": self.before, "after": self.after, "reason": self.reason,
            "created_by": self.created_by, "created_at": self.created_at,
            "state": self.state.as_str(),
            "decided_by": self.decided_by, "decided_at": self.decided_at,
        })
    }

    /// The history entry for `action` on this proposal, as it now is, from
    /// `before`; `applied`, the values an accept applied, recorded beside
    /// it.
    fn change(
        &self,
        action: &'static str,
        before: Option<&Stored>,
        applied: Option<&Value>,
    ) -> Change<'static> {
        let mut after = self.json();
        if let (Some(applied), Some(object)) = (applied, after.as_object_mut()) {
            object.insert("applied".to_string(), applied.clone());
        }
        Change {
            target_kind: "proposal",
            target_id: self.id.to_string(),
            action,
            before: before.map(Stored::json),
            after: Some(after),
        }
    }

    /// The proposal as the review shows it.
    fn shown(self, zone: &str) -> Proposal {
        Proposal {
            created_at_shown: instant_shown(&self.created_at, zone, true),
            id: self.id,
            kind: self.kind,
            target_kind: self.target_kind,
            target_id: self.target_id,
            before: self.before,
            after: self.after,
            reason: self.reason,
            created_by: self.created_by,
            created_at: self.created_at,
            state: self.state,
            decided_by: self.decided_by,
            decided_at: self.decided_at,
        }
    }

    /// The target's id, which the engine stored from an integer.
    fn target_number(&self) -> Result<i64> {
        self.target_id.parse().map_err(|_| {
            EngineError::Internal(format!(
                "proposal {} names the target id {:?}",
                self.id, self.target_id
            ))
        })
    }

    /// The record kind of a record proposal's target.
    fn record_kind(&self) -> Result<RecordKind> {
        RecordKind::parse(&self.target_kind).map_err(|_| {
            EngineError::Internal(format!(
                "proposal {} names the record kind {:?}",
                self.id, self.target_kind
            ))
        })
    }

    /// The target as it is shown: `E-1`, `H-3`, `A-7`, `I-40`.
    fn target_shown(&self) -> String {
        target_shown(&self.target_kind, &self.target_id)
    }

    fn before_object(&self) -> Result<&Map<String, Value>> {
        object_of(self.id, &self.before)
    }

    fn after_object(&self) -> Result<&Map<String, Value>> {
        object_of(self.id, &self.after)
    }
}

/// A proposal's target, `target_kind` `target_id`, as it is shown: `E-1`,
/// `H-3`, `A-7`, `I-40`.
pub(crate) fn target_shown(target_kind: &str, target_id: &str) -> String {
    let prefix = match target_kind {
        "entry" => "E",
        "host" => "H",
        "account" => "A",
        "ioc" => "I",
        other => other,
    };
    format!("{prefix}-{target_id}")
}

/// `value`, a stored side of proposal `id`, as the object the engine wrote.
fn object_of(id: i64, value: &Value) -> Result<&Map<String, Value>> {
    value
        .as_object()
        .ok_or_else(|| EngineError::Internal(format!("proposal {id} holds a side not an object")))
}

/// Proposal `id`. `NotFound` for none, which a case below format 5 never
/// has.
fn find(conn: &Connection, format: u32, id: i64) -> Result<Stored> {
    let missing = || EngineError::NotFound(format!("no proposal {id}"));
    if format < REVIEW_FORMAT {
        return Err(missing());
    }
    read_proposals(conn, "WHERE id = ?", vec![SqlValue::BigInt(id)])?
        .into_iter()
        .next()
        .ok_or_else(missing)
}

/// The proposals `tail` (a `WHERE`, then any order and page) selects, with
/// `params` bound to it.
fn read_proposals(conn: &Connection, tail: &str, params: Vec<SqlValue>) -> Result<Vec<Stored>> {
    type Raw = (
        (i64, String, String, String, String, String),
        (Option<String>, String, String, String),
        (Option<String>, Option<String>),
    );
    let mut stmt = conn.prepare(&format!(
        "SELECT id, kind, target_kind, target_id, before_json, after_json, reason, \
         created_by, created_at, state, decided_by, decided_at FROM ox.proposal {tail}"
    ))?;
    let raw = stmt.query_map(params_from_iter(params), |r| -> duckdb::Result<Raw> {
        Ok((
            (
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
            ),
            (r.get(6)?, r.get(7)?, r.get(8)?, r.get(9)?),
            (r.get(10)?, r.get(11)?),
        ))
    })?;
    let mut out = Vec::new();
    for row in raw {
        let ((id, kind, target_kind, target_id, before, after), rest, decided) = row?;
        let (reason, created_by, created_at, state) = rest;
        let (decided_by, decided_at) = decided;
        // The engine writes both sides itself, as objects.
        let side = |text: &str| -> Result<Value> {
            serde_json::from_str(text).map_err(|e| {
                EngineError::Internal(format!(
                    "proposal {id} holds a side that does not parse: {e}"
                ))
            })
        };
        out.push(Stored {
            id,
            kind: ProposalKind::parse(&kind)?,
            target_kind,
            target_id,
            before: side(&before)?,
            after: side(&after)?,
            reason,
            created_by,
            created_at,
            state: ProposalState::parse(&state)?,
            decided_by,
            decided_at,
        });
    }
    Ok(out)
}
