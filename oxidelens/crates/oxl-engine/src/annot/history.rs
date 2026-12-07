//! The append-only change log, `ox.history`: written here for marks, tags,
//! notes and the case's settings, read back newest first. Nothing updates or
//! deletes it.

use super::{text_or_null, write_rows};
use crate::actor::Actor;
use crate::case::Case;
use crate::error::{EngineError, Result};
use crate::listing::{check_limit, fetch_limit, Listing};
use crate::query::check_offset;
use duckdb::types::Value as SqlValue;
use duckdb::{params, params_from_iter, Connection};

/// Every target kind a history row names (ruling R2), as the comment on
/// `ox.history.target_kind` lists them.
const TARGET_KINDS: [&str; 16] = [
    "source",
    "relation",
    "row_mark",
    "row_tag",
    "note",
    "case",
    "saved_view",
    "entry",
    "evidence",
    "host",
    "account",
    "ioc",
    "link",
    "notebook_query",
    "agent_batch",
    "proposal",
];

#[derive(Debug, Clone, serde::Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct HistoryRow {
    pub id: i64,
    pub at: String,
    pub by: String,
    pub target_kind: String,
    pub target_id: String,
    pub action: String,
    pub before: Option<serde_json::Value>,
    pub after: Option<serde_json::Value>,
}

/// One change to record: what it touched, what was done, and the object
/// before and after (`None` when it did not exist, or no longer does).
pub(crate) struct Change<'a> {
    pub target_kind: &'a str,
    pub target_id: String,
    pub action: &'a str,
    pub before: Option<serde_json::Value>,
    pub after: Option<serde_json::Value>,
}

/// Write `change`'s history row in the caller's transaction, stamped `at`
/// and by `actor`.
pub(crate) fn record(conn: &Connection, actor: &Actor, at: &str, change: Change<'_>) -> Result<()> {
    record_all(conn, actor, at, vec![change])
}

/// Write one history row per change, in the caller's transaction, stamped
/// `at` and by `actor`, their ids rising in the order given: the order a
/// batch made the changes, as one statement per change would have numbered
/// them.
pub(crate) fn record_all(
    conn: &Connection,
    actor: &Actor,
    at: &str,
    changes: Vec<Change<'_>>,
) -> Result<()> {
    if changes.is_empty() {
        return Ok(());
    }
    let count = i64::try_from(changes.len()).unwrap_or(i64::MAX);
    let mut ids: Vec<i64> = conn
        .prepare("SELECT nextval('ox.history_seq') FROM range(?)")?
        .query_map(params![count], |r| r.get(0))?
        .collect::<std::result::Result<_, _>>()?;
    ids.sort_unstable();
    let label = actor.label();
    let rows: Vec<Vec<SqlValue>> = ids
        .into_iter()
        .zip(changes)
        .map(|(id, change)| {
            vec![
                SqlValue::BigInt(id),
                SqlValue::Text(at.to_string()),
                SqlValue::Text(label.clone()),
                SqlValue::Text(change.target_kind.to_string()),
                SqlValue::Text(change.target_id),
                SqlValue::Text(change.action.to_string()),
                text_or_null(change.before.map(|v| v.to_string())),
                text_or_null(change.after.map(|v| v.to_string())),
            ]
        })
        .collect();
    write_rows(
        conn,
        "INSERT INTO ox.history \
         (id, \"at\", \"by\", target_kind, target_id, action, before_json, after_json) \
         VALUES {values}",
        "(?, ?, ?, ?, ?, ?, ?, ?)",
        &rows,
    )
}

/// The most characters of a target id `history` takes: past every id the
/// engine writes (a link's is two ids and a kind).
const MAX_TARGET_ID: usize = 1_000;

/// Up to `limit` history rows from `offset`, newest first: of one target
/// kind or of all, and with `target_id` of that one target only (an
/// entry's or a record's history panel: `Some("entry")`, `Some("12")`).
/// `Invalid` for an unknown target kind, a target id with no kind (an id
/// names a target only within its kind) or over 1,000 characters, a
/// `limit` of 0 or over `MAX_LIMIT`, or an `offset` past `i64::MAX`.
pub fn history(
    case: &Case,
    target_kind: Option<&str>,
    target_id: Option<&str>,
    limit: u32,
    offset: u64,
) -> Result<Listing<HistoryRow>> {
    check_limit(limit)?;
    check_offset(offset)?;
    let mut params = Vec::new();
    let mut filters = Vec::new();
    match target_kind {
        None => {}
        Some(kind) if TARGET_KINDS.contains(&kind) => {
            params.push(SqlValue::Text(kind.to_string()));
            filters.push("target_kind = ?");
        }
        Some(kind) => {
            return Err(EngineError::Invalid(format!(
                "{kind:?} is not a target kind; one of {}",
                TARGET_KINDS.join(", ")
            )))
        }
    }
    if let Some(id) = target_id {
        if target_kind.is_none() {
            return Err(EngineError::Invalid(
                "a target id names a target only with its target kind".to_string(),
            ));
        }
        let n = id.chars().count();
        if n > MAX_TARGET_ID {
            return Err(EngineError::Invalid(format!(
                "a target id is at most {MAX_TARGET_ID} characters, not {n}"
            )));
        }
        params.push(SqlValue::Text(id.to_string()));
        filters.push("target_id = ?");
    }
    let filter = if filters.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", filters.join(" AND "))
    };
    params.push(SqlValue::BigInt(fetch_limit(limit)));
    params.push(SqlValue::UBigInt(offset));
    let mut stmt = case.conn().prepare(&format!(
        "SELECT id, \"at\", \"by\", target_kind, target_id, action, before_json, after_json \
         FROM ox.history {filter} ORDER BY id DESC LIMIT ? OFFSET ?"
    ))?;
    let mut rows = stmt.query(params_from_iter(params))?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let id: i64 = row.get(0)?;
        out.push(HistoryRow {
            id,
            at: row.get(1)?,
            by: row.get(2)?,
            target_kind: row.get(3)?,
            target_id: row.get(4)?,
            action: row.get(5)?,
            before: json(id, row.get(6)?)?,
            after: json(id, row.get(7)?)?,
        });
    }
    Ok(Listing::from_fetched(out, limit))
}

fn json(id: i64, text: Option<String>) -> Result<Option<serde_json::Value>> {
    text.map(|text| {
        // The engine writes every history row's JSON itself.
        serde_json::from_str(&text).map_err(|e| {
            EngineError::Internal(format!(
                "history row {id} holds JSON that does not parse: {e}"
            ))
        })
    })
    .transpose()
}
