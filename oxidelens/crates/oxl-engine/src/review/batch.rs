//! Agent mark batches (ruling S7).
//!
//! Every agent mark-set call that sets a mark is one `ox.agent_batch`, and
//! the marks it set carry the batch's id. An analyst's call makes none. The
//! analyst accepts a batch, keeping its marks (still the agent's), or
//! rejects it, clearing every mark of it the agent still holds, one history
//! row per mark as `mark clear` writes. A mark the analyst took over has
//! left the batch; one the agent cleared itself is gone, and the batch stays
//! open with its live count.

use super::{check_reason, refuse_agent_decision, REVIEW_FORMAT};
use crate::actor::Actor;
use crate::annot::{
    check_batch, clear_batch, mark_rows, record, record_all, Change, MarkKind, RowOutcome,
};
use crate::case::{stored_zone, Case};
use crate::error::{EngineError, Result};
use crate::listing::{check_limit, fetch_limit, Listing};
use crate::query::check_offset;
use crate::time::now_iso;
use crate::view::instant_shown;
use duckdb::types::Value as SqlValue;
use duckdb::{params, params_from_iter, Connection};

/// Where a batch is in its review.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum BatchState {
    /// For the analyst to decide.
    Open,
    /// Kept: its marks stay, still the agent's.
    Accepted,
    /// Its marks the agent still held were cleared.
    Rejected,
}

impl BatchState {
    /// The spelling stored in `ox.agent_batch.state`.
    pub fn as_str(&self) -> &'static str {
        match self {
            BatchState::Open => "open",
            BatchState::Accepted => "accepted",
            BatchState::Rejected => "rejected",
        }
    }

    fn parse(text: &str) -> Result<BatchState> {
        match text {
            "open" => Ok(BatchState::Open),
            "accepted" => Ok(BatchState::Accepted),
            "rejected" => Ok(BatchState::Rejected),
            other => Err(EngineError::Internal(format!(
                "a batch holds the unknown state {other:?}"
            ))),
        }
    }
}

/// One agent mark call, as the review shows it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct AgentBatch {
    pub id: i64,
    /// What the call set: `mark`.
    pub kind: String,
    /// The agent that made the call (actor label).
    pub created_by: String,
    /// When (UTC text).
    pub created_at: String,
    /// `created_at` as the case's display zone shows it.
    pub created_at_shown: String,
    /// The agent's own words (`--reason`); `None` when it gave none.
    pub reason: Option<String>,
    /// How many marks the call set.
    pub rows: u64,
    /// How many of them the agent still holds.
    pub live_rows: u64,
    pub state: BatchState,
}

/// Mark set (`mark_suspicious`), with the reason the caller gave. An
/// agent's call that sets at least one mark writes one open batch, in the
/// marks' transaction, with `reason` and the number of marks set, and its
/// marks carry its id; history `batch_create`. An analyst's call makes no
/// batch: its reason is checked and kept nowhere (ruling S9).
///
/// `Invalid` for a reason that is not 1 to `MAX_NOTE` characters or holds a
/// control character but line feed and tab, and as `mark_suspicious`.
pub fn mark_set_with_reason(
    case: &mut Case,
    rows: &[i64],
    reason: Option<&str>,
    actor: &Actor,
) -> Result<Vec<RowOutcome>> {
    if let Some(reason) = reason {
        check_reason(reason)?;
    }
    let rows = &check_batch(rows, actor)?;
    let at = now_iso();
    let format = case.format();
    let tx = case.conn_mut().transaction()?;
    let out = mark_rows(
        &tx,
        rows,
        MarkKind::Suspicious,
        actor,
        &at,
        format,
        |conn, set| {
            if !actor.is_agent() || set == 0 || format < REVIEW_FORMAT {
                return Ok(None);
            }
            open_batch(conn, actor, &at, reason, set).map(Some)
        },
    )?;
    tx.commit()?;
    Ok(out)
}

/// Write a new open mark batch of `set` marks by `actor`, and its history.
fn open_batch(
    conn: &Connection,
    actor: &Actor,
    at: &str,
    reason: Option<&str>,
    set: u64,
) -> Result<i64> {
    let id: i64 = conn.query_row("SELECT nextval('ox.batch_seq')", [], |r| r.get(0))?;
    let stored = Stored {
        id,
        kind: "mark".to_string(),
        created_by: actor.label(),
        created_at: at.to_string(),
        reason: reason.map(str::to_string),
        rows: set,
        state: BatchState::Open,
        decided_by: None,
        decided_at: None,
    };
    conn.execute(
        "INSERT INTO ox.agent_batch (id, kind, created_by, created_at, reason, rows, state) \
         VALUES (?, ?, ?, ?, ?, ?, ?)",
        params![
            stored.id,
            stored.kind,
            stored.created_by,
            stored.created_at,
            stored.reason,
            stored.rows,
            stored.state.as_str()
        ],
    )?;
    record(conn, actor, at, stored.change("batch_create", None))?;
    Ok(id)
}

/// Up to `limit` batches from `offset`, oldest first: every one, or only
/// those in `state`. A case below format 5 has none. `Invalid` when `limit`
/// is 0 or over `MAX_LIMIT`, or `offset` past `i64::MAX`.
pub fn batch_list(
    case: &Case,
    state: Option<BatchState>,
    limit: u32,
    offset: u64,
) -> Result<Listing<AgentBatch>> {
    check_limit(limit)?;
    check_offset(offset)?;
    if case.format() < REVIEW_FORMAT {
        return Ok(Listing {
            items: Vec::new(),
            truncated: false,
        });
    }
    let conn = case.conn();
    let mut params = Vec::new();
    let filter = match state {
        Some(state) => {
            params.push(SqlValue::Text(state.as_str().to_string()));
            "WHERE b.state = ?"
        }
        None => "",
    };
    params.push(SqlValue::BigInt(fetch_limit(limit)));
    params.push(SqlValue::UBigInt(offset));
    let zone = stored_zone(conn)?;
    let fetched = read_batches(
        conn,
        &format!("{filter} ORDER BY b.id LIMIT ? OFFSET ?"),
        params,
    )?
    .into_iter()
    .map(|(stored, live)| stored.shown(live, &zone))
    .collect::<Result<Vec<_>>>()?;
    Ok(Listing::from_fetched(fetched, limit))
}

/// Up to `limit` of the rows batch `id` still marks for its agent, by row
/// id, from `offset`. `NotFound` for no such batch; `Invalid` for `limit`
/// and `offset` as `batch_list`.
pub fn batch_rows(case: &Case, id: i64, limit: u32, offset: u64) -> Result<Listing<i64>> {
    check_limit(limit)?;
    check_offset(offset)?;
    let conn = case.conn();
    let (stored, _) = find(conn, case.format(), id)?;
    let rows: Vec<i64> = conn
        .prepare(
            "SELECT DISTINCT row_id FROM ox.row_mark WHERE batch_id = ? AND marked_by = ? \
             ORDER BY row_id LIMIT ? OFFSET ?",
        )?
        .query_map(
            params_from_iter([
                SqlValue::BigInt(stored.id),
                SqlValue::Text(stored.created_by),
                SqlValue::BigInt(fetch_limit(limit)),
                SqlValue::UBigInt(offset),
            ]),
            |r| r.get(0),
        )?
        .collect::<std::result::Result<_, _>>()?;
    Ok(Listing::from_fetched(rows, limit))
}

/// Batch `id`, as the review shows it. `NotFound` for no such batch.
pub(crate) fn batch_show(case: &Case, id: i64) -> Result<AgentBatch> {
    let conn = case.conn();
    let (stored, live) = find(conn, case.format(), id)?;
    stored.shown(live, &stored_zone(conn)?)
}

/// Accept batch `id`: it becomes `accepted`, decided by `actor`, and its
/// marks stay, still the agent's. History `batch_accept`.
///
/// `Refused` for an agent (rule 5); `NotFound` for no such batch; `Invalid`
/// for a batch already decided.
pub fn batch_accept(case: &mut Case, id: i64, actor: &Actor) -> Result<AgentBatch> {
    decide(case, id, actor, BatchState::Accepted)
}

/// Reject batch `id`: it becomes `rejected`, decided by `actor`, and every
/// mark of it its agent still holds is cleared, each with its own
/// `mark_clear` history row, in one transaction with the batch's
/// `batch_reject` row. A mark the analyst took over stays.
///
/// The refusals are `batch_accept`'s.
pub fn batch_reject(case: &mut Case, id: i64, actor: &Actor) -> Result<AgentBatch> {
    decide(case, id, actor, BatchState::Rejected)
}

fn decide(case: &mut Case, id: i64, actor: &Actor, to: BatchState) -> Result<AgentBatch> {
    refuse_agent_decision(actor, "a batch")?;
    let action = match to {
        BatchState::Accepted => "batch_accept",
        BatchState::Rejected => "batch_reject",
        // Only `batch_accept` and `batch_reject` call this.
        BatchState::Open => {
            return Err(EngineError::Internal(
                "a batch is decided to accepted or rejected, not open".to_string(),
            ))
        }
    };
    let at = now_iso();
    let format = case.format();
    let tx = case.conn_mut().transaction()?;
    let (before, _) = find(&tx, format, id)?;
    if before.state != BatchState::Open {
        return Err(EngineError::Invalid(format!(
            "batch {id} is already {}",
            before.state.as_str()
        )));
    }
    let mut changes = if to == BatchState::Rejected {
        clear_batch(&tx, id, &before.created_by)?
    } else {
        Vec::new()
    };
    let label = actor.label();
    tx.execute(
        "UPDATE ox.agent_batch SET state = ?, decided_by = ?, decided_at = ? WHERE id = ?",
        params![to.as_str(), label, at, id],
    )?;
    let (after, live) = find(&tx, format, id)?;
    changes.push(after.change(action, Some(&before)));
    record_all(&tx, actor, &at, changes)?;
    let shown = after.shown(live, &stored_zone(&tx)?)?;
    tx.commit()?;
    Ok(shown)
}

/// A batch as `ox.agent_batch` stores it.
struct Stored {
    id: i64,
    kind: String,
    created_by: String,
    created_at: String,
    reason: Option<String>,
    rows: u64,
    state: BatchState,
    decided_by: Option<String>,
    decided_at: Option<String>,
}

impl Stored {
    fn json(&self) -> serde_json::Value {
        serde_json::json!({
            "id": self.id, "kind": self.kind,
            "created_by": self.created_by, "created_at": self.created_at,
            "reason": self.reason, "rows": self.rows, "state": self.state.as_str(),
            "decided_by": self.decided_by, "decided_at": self.decided_at,
        })
    }

    /// The history entry for `action` on this batch, as it now is, from
    /// `before`.
    fn change(&self, action: &'static str, before: Option<&Stored>) -> Change<'static> {
        Change {
            target_kind: "agent_batch",
            target_id: self.id.to_string(),
            action,
            before: before.map(Stored::json),
            after: Some(self.json()),
        }
    }

    /// The batch as the review shows it, with `live` marks still held.
    fn shown(self, live: i64, zone: &str) -> Result<AgentBatch> {
        let live_rows = u64::try_from(live).map_err(|_| {
            EngineError::Internal(format!("batch {} counts {live} live marks", self.id))
        })?;
        Ok(AgentBatch {
            created_at_shown: instant_shown(&self.created_at, zone, true),
            id: self.id,
            kind: self.kind,
            created_by: self.created_by,
            created_at: self.created_at,
            reason: self.reason,
            rows: self.rows,
            live_rows,
            state: self.state,
        })
    }
}

/// Batch `id` and how many of its marks its agent still holds. `NotFound`
/// for no such batch, which a case below format 5 never has.
fn find(conn: &Connection, format: u32, id: i64) -> Result<(Stored, i64)> {
    let missing = || EngineError::NotFound(format!("no batch {id}"));
    if format < REVIEW_FORMAT {
        return Err(missing());
    }
    read_batches(conn, "WHERE b.id = ?", vec![SqlValue::BigInt(id)])?
        .into_iter()
        .next()
        .ok_or_else(missing)
}

/// The batches `tail` (a `WHERE`, then any order and page, over `b`)
/// selects, with `params` bound to it, each with its live mark count.
fn read_batches(
    conn: &Connection,
    tail: &str,
    params: Vec<SqlValue>,
) -> Result<Vec<(Stored, i64)>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT b.id, b.kind, b.created_by, b.created_at, b.reason, b.rows, b.state, \
         b.decided_by, b.decided_at, \
         (SELECT count(DISTINCT m.row_id) FROM ox.row_mark AS m \
          WHERE m.batch_id = b.id AND m.marked_by = b.created_by) \
         FROM ox.agent_batch AS b {tail}"
    ))?;
    let raw = stmt.query_map(params_from_iter(params), |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, Option<String>>(4)?,
            r.get::<_, i64>(5)?,
            r.get::<_, String>(6)?,
            r.get::<_, Option<String>>(7)?,
            r.get::<_, Option<String>>(8)?,
            r.get::<_, i64>(9)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in raw {
        let (id, kind, created_by, created_at, reason, rows, state, decided_by, decided_at, live) =
            row?;
        let rows = u64::try_from(rows)
            .map_err(|_| EngineError::Internal(format!("batch {id} counts {rows} rows")))?;
        out.push((
            Stored {
                id,
                kind,
                created_by,
                created_at,
                reason,
                rows,
                state: BatchState::parse(&state)?,
                decided_by,
                decided_at,
            },
            live,
        ));
    }
    Ok(out)
}
