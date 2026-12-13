//! Stored marks (Suspicious and Malicious), and the marks listing.
//!
//! A row carries at most one stored mark, and the engine keeps it so:
//! `ox.row_mark` has no uniqueness constraint (supersession repoints
//! `row_id`), so a mark is inserted only where none exists, a take-over
//! rewrites the one there, and rebinding never moves a mark onto a row that
//! already has one.
//!
//! An agent's mark is provisional: an analyst marking the row takes it
//! over, and an agent clears only a mark it set itself. An agent never
//! stores `malicious`.
//!
//! A row that is evidence on an analyst's live entry is Malicious, derived
//! from the timeline (ruling S2): S leaves it, naming the entry to detach it
//! from; X stores a flag under it, so a later detach leaves it Malicious; U
//! removes that flag and names the entry, or with nothing stored is refused.
//! A row that is evidence only on an agent's unreviewed entries is Agent:
//! malicious: an agent may not mark it (it is marked), and U on it without
//! a stored mark is done with nothing to do, as on an unmarked row, since
//! U clears only what is stored. An analyst's stored `malicious` outranks
//! the agent's entry: the row reads Malicious (flagged), and every decision
//! here treats it as that mark and not as the entry's. Everything that shows
//! a mark reads `ox.row_state` (`record::marks_relation`); the decisions
//! here follow the spec's "Mark actions" table and agree with that view.

use super::history::{record_all, Change};
use super::{
    bind_ids, check_batch, locate_rows, no_row, per_id_chunk, unwritable, who_may_undo, write_rows,
    LocatedRow, RowOutcome, Standing, IDS_PER_STATEMENT,
};
use crate::actor::Actor;
use crate::case::Case;
use crate::error::{EngineError, Result};
use crate::listing::{check_limit, fetch_limit, Listing};
use crate::query::{check_offset, read_mark, MarkState, MARK_MALICIOUS, MARK_SUSPICIOUS};
use crate::record::{detach_there, has_records, holders, marks_relation, Holder, RECORD_FORMAT};
use crate::review::REVIEW_FORMAT;
use crate::time::now_iso;
use duckdb::types::Value as SqlValue;
use duckdb::{params_from_iter, Connection};
use std::collections::HashMap;

#[derive(Debug, Clone, serde::Serialize)]
pub struct MarkedRow {
    pub row_id: i64,
    /// Empty only for a mark on a row id no source range covers, which a
    /// case the engine wrote never holds (as `RowDetail::relation`).
    pub relation: String,
    /// `None` for a relation without a host column, or a row of a removed
    /// source, whose data is gone.
    pub host: Option<String>,
    pub mark: MarkState,
    /// Who the mark is from: its setter, or the creator of the entry that
    /// gives it (`ox.row_state."by"`).
    pub marked_by: String,
    /// When it was set, or when the row was first attached to a live entry
    /// by that creator.
    pub marked_at: String,
    /// The row is in its relation's view, as `RowDetail::active` says: false
    /// once a later run superseded it or its source was removed.
    pub active: bool,
}

/// The mark on a row, as stored.
#[derive(Clone)]
pub(super) struct Mark {
    pub mark: String,
    pub marked_by: String,
    pub marked_at: String,
    /// The agent batch the mark is in: `None` for an analyst's mark, and
    /// for every mark below format 5.
    pub batch_id: Option<i64>,
}

impl Mark {
    fn json(&self, row_id: i64) -> serde_json::Value {
        let mut json = serde_json::json!({
            "row_id": row_id, "mark": self.mark,
            "marked_by": self.marked_by, "marked_at": self.marked_at,
        });
        if let (Some(batch), Some(fields)) = (self.batch_id, json.as_object_mut()) {
            fields.insert("batch_id".to_string(), batch.into());
        }
        json
    }
}

/// The mark an analyst stores on a row: S sets Suspicious, X Malicious.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum MarkKind {
    Suspicious,
    Malicious,
}

impl MarkKind {
    /// The kind a stored `ox.row_mark.mark` spells; `None` for any other text.
    pub(crate) fn parse(text: &str) -> Option<MarkKind> {
        match text {
            MARK_SUSPICIOUS => Some(MarkKind::Suspicious),
            MARK_MALICIOUS => Some(MarkKind::Malicious),
            _ => None,
        }
    }

    /// The spelling stored in `ox.row_mark.mark`.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            MarkKind::Suspicious => MARK_SUSPICIOUS,
            MarkKind::Malicious => MARK_MALICIOUS,
        }
    }
}

/// Mark each of `rows` suspicious. An unknown or inactive row is not done.
/// A Malicious row is not done, the reason naming its entry; nor, for an
/// agent, an Agent: malicious row. An unmarked row is marked. A row an
/// agent marked is taken over by an analyst; a row an analyst marked
/// Suspicious stays theirs, done and unchanged (with no reason when the
/// caller is that analyst, else the reason naming them). An analyst's own Malicious
/// flag is downgraded to Suspicious; another analyst's stays, done and
/// unchanged, the reason naming who flagged it. An agent never changes a
/// marked row: not done, "already marked". A row id
/// given more than once is one row, with one outcome, at its first place.
/// `Invalid` for an empty list; `Refused` for an agent passing more than
/// `AGENT_ROWS_PER_CALL` distinct rows.
///
/// This is mark set with no reason: an agent's call is one batch for the
/// analyst to decide (`review::mark_set_with_reason`).
pub fn mark_suspicious(case: &mut Case, rows: &[i64], actor: &Actor) -> Result<Vec<RowOutcome>> {
    crate::review::mark_set_with_reason(case, rows, None, actor)
}

/// X: mark each of `rows` Malicious, a stored flag that reads
/// `malicious_flagged` until the row is evidence on an analyst's entry.
/// An agent may not: every row is not done, with the reason, and nothing is
/// written. An unknown or inactive row is not done. An unmarked row, a
/// Suspicious one (whoever marked it) and an Agent: malicious one are
/// flagged; a row already flagged is done and unchanged, "already marked"
/// naming who flagged it (no reason when it is the caller's own flag);
/// a row that is evidence on an analyst's entry is flagged under it, so a
/// later detach leaves it Malicious. Makes no agent batch. The whole-call
/// checks are `mark_suspicious`'s.
pub fn mark_malicious(case: &mut Case, rows: &[i64], actor: &Actor) -> Result<Vec<RowOutcome>> {
    let rows = &check_batch(rows, actor)?;
    let at = now_iso();
    let format = case.format();
    let tx = case.conn_mut().transaction()?;
    let out = mark_rows(
        &tx,
        rows,
        MarkKind::Malicious,
        actor,
        &at,
        format,
        |_, _| Ok(None),
    )?;
    tx.commit()?;
    Ok(out)
}

/// Mark each of `rows` (already through `check_batch`) `kind` in the
/// caller's transaction, stamped `at`, as `mark_suspicious` or
/// `mark_malicious` decides each.
/// Once every row is decided and before anything is written,
/// `open_batch(conn, set)` is told how many marks the call sets and returns
/// the agent batch they carry, if any: the marks set are written with its
/// id. `format` is the case's: a case below format 5 has no batches.
// Each input is distinct and needed: the kind joins the six the Suspicious
// path already took, and a struct of them would only rename the arguments.
#[allow(clippy::too_many_arguments)]
pub(crate) fn mark_rows(
    conn: &Connection,
    rows: &[i64],
    kind: MarkKind,
    actor: &Actor,
    at: &str,
    format: u32,
    open_batch: impl FnOnce(&Connection, u64) -> Result<Option<i64>>,
) -> Result<Vec<RowOutcome>> {
    let mut batch = MarkBatch::new(conn, rows, kind, actor, at, format)?;
    let out = rows.iter().map(|&row| batch.mark(row)).collect();
    let set = u64::try_from(batch.inserts.len()).unwrap_or(u64::MAX);
    let batch_id = open_batch(conn, set)?;
    batch.write(batch_id)?;
    Ok(out)
}

/// U: clear the stored mark, Suspicious or Malicious, on each of `rows`. An
/// analyst clears any; an agent only one it set. A row that is evidence on
/// an analyst's entry keeps reading Malicious: a mark stored under it is
/// cleared, done, the reason saying so and naming the entry to detach it
/// from; with none stored it is not done, the reason naming the entry. An
/// active row with nothing stored and no analyst's evidence, unmarked or
/// Agent: malicious, is done with nothing to do and no reason. A row out of
/// the view may still be cleared: the mark it carries was left behind
/// there; with none it is not done, as an unknown row is not. The
/// whole-call checks are `mark_suspicious`'s.
pub fn clear_mark(case: &mut Case, rows: &[i64], actor: &Actor) -> Result<Vec<RowOutcome>> {
    let rows = &check_batch(rows, actor)?;
    let at = now_iso();
    let format = case.format();
    let tx = case.conn_mut().transaction()?;
    // The kind is unused by a clear, which removes either.
    let mut batch = MarkBatch::new(&tx, rows, MarkKind::Suspicious, actor, &at, format)?;
    let out = rows.iter().map(|&row| batch.clear(row)).collect();
    batch.write(None)?;
    tx.commit()?;
    Ok(out)
}

/// `clear_mark`, under the name it had while a Suspicious mark was the only
/// one stored.
pub fn clear_suspicious(case: &mut Case, rows: &[i64], actor: &Actor) -> Result<Vec<RowOutcome>> {
    clear_mark(case, rows, actor)
}

/// One call's mark change over its rows, each named once. It reads what it
/// needs about them up front, decides each row in order, and writes every
/// change at the end a few statements at a time.
struct MarkBatch<'a> {
    conn: &'a Connection,
    /// What `mark` stores.
    kind: MarkKind,
    actor: &'a Actor,
    at: &'a str,
    /// The case has `ox.row_mark.batch_id` (format 5).
    batches: bool,
    located: HashMap<i64, LocatedRow>,
    /// The entry each row that is evidence is on, by evidence alone
    /// (`holders`); `holder` weighs it against the stored mark.
    held: HashMap<i64, Holder>,
    /// The mark on each row, as the batch has left it so far.
    marked: HashMap<i64, Mark>,
    inserts: Vec<(i64, Mark)>,
    /// Marks rewritten in place: a take-over, a downgrade or a replacement.
    rewrites: Vec<(i64, Mark)>,
    clears: Vec<i64>,
    history: Vec<Change<'static>>,
}

impl<'a> MarkBatch<'a> {
    /// `format`: the case's. From format 3 it has entries, so a row may be
    /// evidence; from format 5 a mark may carry a batch.
    fn new(
        conn: &'a Connection,
        rows: &[i64],
        kind: MarkKind,
        actor: &'a Actor,
        at: &'a str,
        format: u32,
    ) -> Result<Self> {
        Ok(MarkBatch {
            conn,
            kind,
            actor,
            at,
            batches: format >= REVIEW_FORMAT,
            located: locate_rows(conn, rows)?,
            held: if format >= RECORD_FORMAT {
                holders(conn, rows)?
            } else {
                HashMap::new()
            },
            marked: marks_on(conn, rows, format)?,
            inserts: Vec::new(),
            rewrites: Vec::new(),
            clears: Vec::new(),
            history: Vec::new(),
        })
    }

    /// The entry that gives `row` its mark, as `ox.row_state` decides it
    /// from what the batch has left so far: an analyst's entry always; an
    /// agent's only while no `malicious` is stored, which outranks it.
    fn holder(&self, row: i64) -> Option<&Holder> {
        match self.held.get(&row) {
            Some(Holder::Agents(_))
                if self
                    .marked
                    .get(&row)
                    .is_some_and(|m| m.mark == MARK_MALICIOUS) =>
            {
                None
            }
            held => held,
        }
    }

    fn mark(&mut self, row: i64) -> RowOutcome {
        if self.kind == MarkKind::Malicious && self.actor.is_agent() {
            return RowOutcome::refused(row, "an agent may not mark a row Malicious".to_string());
        }
        if let Some(reason) = unwritable(&self.located, row) {
            return RowOutcome::refused(row, reason);
        }
        match (self.kind, self.holder(row)) {
            // X stores its flag under the analyst's evidence.
            (MarkKind::Suspicious, Some(Holder::Analysts(entry))) => {
                return RowOutcome::refused(row, detach_there(*entry));
            }
            (_, Some(Holder::Agents(entry))) if self.actor.is_agent() => {
                return RowOutcome::refused(
                    row,
                    format!("already marked Agent: malicious as evidence on entry E-{entry}"),
                );
            }
            _ => {}
        }
        let wanted = Mark {
            mark: self.kind.as_str().to_string(),
            marked_by: self.actor.label(),
            marked_at: self.at.to_string(),
            batch_id: None,
        };
        let Some(existing) = self.marked.get(&row).cloned() else {
            self.history
                .push(change(row, "mark_set", None, Some(&wanted)));
            self.inserts.push((row, wanted.clone()));
            self.marked.insert(row, wanted);
            return RowOutcome::changed(row);
        };
        let flagged = existing.mark == MARK_MALICIOUS;
        if self.actor.is_agent() {
            return RowOutcome::refused(row, format!("already marked by {}", existing.marked_by));
        }
        let agents = Actor::parse(&existing.marked_by).is_ok_and(|owner| owner.is_agent());
        let rewrite = match self.kind {
            // X replaces a Suspicious mark, whoever set it.
            MarkKind::Malicious => !flagged,
            // S takes over an agent's mark and downgrades the analyst's own
            // flag; another analyst's mark stays theirs.
            MarkKind::Suspicious => agents || (flagged && existing.marked_by == wanted.marked_by),
        };
        if !rewrite {
            // The caller's own mark of this kind: a quiet no-op, nothing to report.
            if existing.mark == wanted.mark && existing.marked_by == wanted.marked_by {
                return RowOutcome::already(row);
            }
            let what = if flagged { "Malicious " } else { "" };
            return RowOutcome::unchanged(
                row,
                format!("already marked {what}by {}", existing.marked_by),
            );
        }
        let action = if existing.mark == wanted.mark {
            "mark_take_over"
        } else {
            "mark_change"
        };
        self.history
            .push(change(row, action, Some(&existing), Some(&wanted)));
        self.rewrites.push((row, wanted.clone()));
        self.marked.insert(row, wanted);
        RowOutcome::changed(row)
    }

    fn clear(&mut self, row: i64) -> RowOutcome {
        // The analyst's entry the row reads Malicious from, if any.
        let evidence = match self.holder(row) {
            Some(Holder::Analysts(entry)) => Some(*entry),
            _ => None,
        };
        let Some(existing) = self.marked.get(&row).cloned() else {
            // Nothing stored: an active row with no analyst's evidence is
            // already as U leaves it, Agent: malicious or not.
            let active = self
                .located
                .get(&row)
                .is_some_and(|located| located.standing == Standing::Active);
            if active && evidence.is_none() {
                return RowOutcome::already(row);
            }
            let reason = if let Some(holder) = self.holder(row) {
                detach_there(holder.entry())
            } else if self.located.contains_key(&row) {
                format!("row {row} is not marked")
            } else {
                no_row(row)
            };
            return RowOutcome::refused(row, reason);
        };
        if self.actor.is_agent() && existing.marked_by != self.actor.label() {
            let reason = match evidence {
                Some(entry) => detach_there(entry),
                _ => format!(
                    "marked by {}; only {} can clear it",
                    existing.marked_by,
                    who_may_undo(&existing.marked_by)
                ),
            };
            return RowOutcome::refused(row, reason);
        }
        self.history
            .push(change(row, "mark_clear", Some(&existing), None));
        self.clears.push(row);
        self.marked.remove(&row);
        match evidence {
            Some(entry) => RowOutcome::changed_with(
                row,
                format!(
                    "cleared the {} mark stored under it; still Malicious as {}",
                    existing.mark,
                    detach_there(entry)
                ),
            ),
            None => RowOutcome::changed(row),
        }
    }

    /// Write every change the batch decided, and its history. The marks it
    /// sets carry `batch_id`; one it rewrites leaves its batch, as an
    /// analyst's mark has none.
    fn write(mut self, batch_id: Option<i64>) -> Result<()> {
        if let Some(batch) = batch_id {
            for (_, mark) in &mut self.inserts {
                mark.batch_id = Some(batch);
            }
            for change in &mut self.history {
                if change.action != "mark_set" {
                    continue;
                }
                if let Some(fields) = change.after.as_mut().and_then(|a| a.as_object_mut()) {
                    fields.insert("batch_id".to_string(), batch.into());
                }
            }
        }
        let conn = self.conn;
        per_id_chunk(
            conn,
            "DELETE FROM ox.row_mark WHERE row_id IN {ids}",
            &[],
            &self.clears,
        )?;
        let batches = self.batches;
        let values = |marks: &[(i64, Mark)], with_batch: bool| -> Vec<Vec<SqlValue>> {
            marks
                .iter()
                .map(|(row, m)| {
                    let mut values = vec![
                        SqlValue::BigInt(*row),
                        SqlValue::Text(m.mark.clone()),
                        SqlValue::Text(m.marked_by.clone()),
                        SqlValue::Text(m.marked_at.clone()),
                    ];
                    if with_batch {
                        values.push(m.batch_id.map_or(SqlValue::Null, SqlValue::BigInt));
                    }
                    values
                })
                .collect()
        };
        // A rewrite makes the mark the analyst's, which has no batch.
        let leave_batch = if batches { ", batch_id = NULL" } else { "" };
        write_rows(
            conn,
            &format!(
                "UPDATE ox.row_mark AS m \
                 SET mark = v.mark, marked_by = v.marked_by, marked_at = v.marked_at{leave_batch} \
                 FROM (VALUES {{values}}) AS v(row_id, mark, marked_by, marked_at) \
                 WHERE m.row_id = v.row_id"
            ),
            "(CAST(? AS BIGINT), CAST(? AS VARCHAR), CAST(? AS VARCHAR), CAST(? AS VARCHAR))",
            &values(&self.rewrites, false),
        )?;
        if batches {
            write_rows(
                conn,
                "INSERT INTO ox.row_mark (row_id, mark, marked_by, marked_at, batch_id) \
                 VALUES {values}",
                "(?, ?, ?, ?, CAST(? AS BIGINT))",
                &values(&self.inserts, true),
            )?;
        } else {
            write_rows(
                conn,
                "INSERT INTO ox.row_mark (row_id, mark, marked_by, marked_at) VALUES {values}",
                "(?, ?, ?, ?)",
                &values(&self.inserts, false),
            )?;
        }
        record_all(conn, self.actor, self.at, self.history)
    }
}

/// Clear, in the caller's transaction, the Suspicious mark on each of
/// `rows` that `actor` may clear: an analyst any, an agent only its own.
/// A mark the actor may not clear stays, under whatever higher mark the
/// row has; a row with no mark is left, and so is a stored `malicious`,
/// which a later detach falls back to. Returns the history of each clear
/// for the caller to record with the rest of its batch. M goes through
/// here, so promoting a row clears its Suspicious mark by the rule U
/// follows.
/// `format` is the case's, as `marks_on` takes it.
pub(crate) fn clear_where_allowed(
    conn: &Connection,
    rows: &[i64],
    actor: &Actor,
    format: u32,
) -> Result<Vec<Change<'static>>> {
    let label = actor.label();
    let mut marked: Vec<(i64, Mark)> = marks_on(conn, rows, format)?
        .into_iter()
        .filter(|(_, mark)| mark.mark == MARK_SUSPICIOUS)
        .filter(|(_, mark)| !actor.is_agent() || mark.marked_by == label)
        .collect();
    marked.sort_by_key(|(row, _)| *row);
    let cleared: Vec<i64> = marked.iter().map(|(row, _)| *row).collect();
    per_id_chunk(
        conn,
        // The mark is bound before the ids, as `per_id_chunk` binds them.
        "DELETE FROM ox.row_mark WHERE mark = ? AND row_id IN {ids}",
        &[SqlValue::Text(MARK_SUSPICIOUS.to_string())],
        &cleared,
    )?;
    Ok(marked
        .iter()
        .map(|(row, mark)| change(*row, "mark_clear", Some(mark), None))
        .collect())
}

/// Clear, in the caller's transaction, every mark of agent batch `batch`
/// that `owner` (the batch's agent, as a label) still holds: one an
/// analyst took over has left the batch, and one the agent cleared is gone.
/// Returns the history of each clear, by row, as `clear_mark` writes
/// it, for the caller to record with the rest of its change.
pub(crate) fn clear_batch(
    conn: &Connection,
    batch: i64,
    owner: &str,
) -> Result<Vec<Change<'static>>> {
    let held: Vec<(i64, Mark)> = conn
        .prepare(
            "SELECT row_id, mark, marked_by, marked_at FROM ox.row_mark \
             WHERE batch_id = ? AND marked_by = ? ORDER BY row_id",
        )?
        .query_map(duckdb::params![batch, owner], |r| {
            Ok((
                r.get(0)?,
                Mark {
                    mark: r.get(1)?,
                    marked_by: r.get(2)?,
                    marked_at: r.get(3)?,
                    batch_id: Some(batch),
                },
            ))
        })?
        .collect::<std::result::Result<_, _>>()?;
    conn.execute(
        "DELETE FROM ox.row_mark WHERE batch_id = ? AND marked_by = ?",
        duckdb::params![batch, owner],
    )?;
    Ok(held
        .iter()
        .map(|(row, mark)| change(*row, "mark_clear", Some(mark), None))
        .collect())
}

/// The mark on each of `rows` that has one: its earliest, should a row
/// carry more than one. Every reader of one row's mark goes through here.
/// From format 5 (`format`, the case's) each carries the batch it holds, so
/// the history of a clear or a take-over records the mark as it was.
pub(super) fn marks_on(conn: &Connection, rows: &[i64], format: u32) -> Result<HashMap<i64, Mark>> {
    // Below format 5 there is no batch column.
    let batch = if format >= REVIEW_FORMAT {
        "batch_id"
    } else {
        "CAST(NULL AS BIGINT)"
    };
    let mut out = HashMap::new();
    for chunk in rows.chunks(IDS_PER_STATEMENT) {
        let (fragment, bound) = bind_ids(chunk);
        let mut stmt = conn.prepare(&format!(
            "SELECT row_id, mark, marked_by, marked_at, {batch} FROM ox.row_mark \
             WHERE row_id IN {fragment} \
             QUALIFY row_number() OVER (PARTITION BY row_id ORDER BY marked_at) = 1"
        ))?;
        let marks = stmt.query_map([bound], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                Mark {
                    mark: r.get(1)?,
                    marked_by: r.get(2)?,
                    marked_at: r.get(3)?,
                    batch_id: r.get(4)?,
                },
            ))
        })?;
        for mark in marks {
            let (row, mark) = mark?;
            out.insert(row, mark);
        }
    }
    Ok(out)
}

/// When the mark on the listed row `s` was set: its stored mark's time
/// (Suspicious, or Malicious not on the Timeline), or, for a derived mark,
/// when its giver (`s."by"`) first attached the row to a live entry. Below
/// format 3 there are no entries.
fn marked_at_sql(records: bool) -> &'static str {
    if records {
        "COALESCE(\
           (SELECT min(m.marked_at) FROM ox.row_mark AS m \
            WHERE m.row_id = s.row_id AND s.mark IN ('suspicious', 'malicious_flagged')), \
           (SELECT min(v.attached_at) FROM ox.evidence AS v \
            JOIN ox.entry AS e ON e.id = v.entry_id \
            WHERE v.row_id = s.row_id AND NOT e.deleted AND e.created_by = s.\"by\"), '')"
    } else {
        "(SELECT min(m.marked_at) FROM ox.row_mark AS m WHERE m.row_id = s.row_id)"
    }
}

/// The history entry for a change to `row`'s mark.
fn change<'a>(
    row: i64,
    action: &'a str,
    before: Option<&Mark>,
    after: Option<&Mark>,
) -> Change<'a> {
    Change {
        target_kind: "row_mark",
        target_id: row.to_string(),
        action,
        before: before.map(|m| m.json(row)),
        after: after.map(|m| m.json(row)),
    }
}

/// Up to `limit` marked rows from `offset`, as `ox.row_state` gives them,
/// every mark or only those from `by`, in the order they were marked. A row
/// out of the view is listed, with `active` false. `Invalid` when `limit`
/// is 0 or over `MAX_LIMIT`, or `offset` past `i64::MAX`.
pub fn marks(
    case: &Case,
    by: Option<&Actor>,
    limit: u32,
    offset: u64,
) -> Result<Listing<MarkedRow>> {
    check_limit(limit)?;
    check_offset(offset)?;
    let conn = case.conn();
    let mut params = Vec::new();
    let filter = match by {
        Some(actor) => {
            params.push(SqlValue::Text(actor.label()));
            "WHERE s.\"by\" = ?"
        }
        None => "",
    };
    params.push(SqlValue::BigInt(fetch_limit(limit)));
    params.push(SqlValue::UBigInt(offset));
    let stored: Vec<(i64, String, String, String)> = conn
        .prepare(&format!(
            "SELECT s.row_id, s.mark, s.\"by\", {at} AS ox_at FROM {marks} AS s {filter} \
             ORDER BY ox_at, s.row_id LIMIT ? OFFSET ?",
            marks = marks_relation(case),
            at = marked_at_sql(has_records(case)),
        ))?
        .query_map(params_from_iter(params), |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })?
        .collect::<std::result::Result<_, _>>()?;
    let stored = Listing::from_fetched(stored, limit);
    let ids: Vec<i64> = stored.items.iter().map(|(id, ..)| *id).collect();
    let located = locate_rows(conn, &ids)?;
    let mut out = Vec::with_capacity(stored.items.len());
    for (row_id, mark, marked_by, marked_at) in stored.items {
        let mark = read_mark(Some(mark))?.ok_or_else(|| {
            EngineError::Internal(format!("the mark on row {row_id} read back as none"))
        })?;
        // Removing a source keeps its rows' ranges, so a mark the engine
        // wrote always locates. One that does not (a case edited by hand)
        // is listed as out of every view, as `row_detail` shows it, rather
        // than failing the listing: its relation is empty and its host
        // unknown.
        let (relation, host, active) = match located.get(&row_id) {
            Some(row) => (
                row.relation.clone(),
                row.host.clone(),
                row.standing == Standing::Active,
            ),
            None => (String::new(), None, false),
        };
        out.push(MarkedRow {
            row_id,
            relation,
            host,
            mark,
            marked_by,
            marked_at,
            active,
        });
    }
    Ok(Listing {
        items: out,
        truncated: stored.truncated,
    })
}
