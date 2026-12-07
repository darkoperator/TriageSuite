//! What host, account and IOC records share: their kind and status, who
//! may change one (ruling S3), the columns computed from their linked
//! entries, and the changes that work the same for every kind: delete,
//! merge, status, link and unlink.
//!
//! A record's history rows carry the record as stored (`row_json`), before
//! and after; a link's carry the link, as `entry.rs` writes them.

use super::accounts::{read_account, upsert_account_in, AccountSpec};
use super::entry::{deleted_change, entry_access, list_entries, EntryOrder};
use super::hosts::{evidence_holder, link_hosts, read_host, refuse_evidence_name, upsert_host_in};
use super::iocs::{read_ioc, upsert_ioc_in, IocSpec};
use super::{clip, has_records, require_records, Access, Act, Entry, HostSpec};
use crate::actor::Actor;
use crate::annot::{record, record_all, Change};
use crate::case::Case;
use crate::error::{EngineError, Result};
use crate::listing::{check_limit, Listing};
use crate::query::check_offset;
use crate::review::{changed_fields, check_reason_opt, propose, Outcome, Proposal, ProposalKind};
use crate::time::now_iso;
use duckdb::types::Value as SqlValue;
use duckdb::{params, Connection, OptionalExt};
use serde_json::{Map, Value};

/// What a record sheet orders by (a header click), before paging: one
/// value per column a sheet shows, each allowed only for the kinds that
/// have it (`order_by`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum RecordOrderBy {
    /// A host's name, an account's `DOMAIN\name` (case ignored); not an
    /// IOC's.
    Name,
    /// A host's role (case ignored); only a host's.
    Role,
    /// An account's SID; only an account's. None sorts last.
    Sid,
    /// An account's privilege, as stored (`domain_admin`, `local_admin`,
    /// ...); only an account's.
    Privilege,
    /// How many hosts its entries link, then their names as the sheet shows
    /// them (sorted, joined with `", "`); an account's or an IOC's.
    HostsSeen,
    /// An IOC's tool (case ignored); only an IOC's. None sorts last.
    Tool,
    /// The review status as stored (`reviewed` before `unreviewed`).
    Status,
    /// The live entries linked to it.
    Entries,
    /// The earliest dated linked entry; a record with none sorts last.
    FirstSeen,
    /// The latest dated linked entry; a record with none sorts last.
    LastSeen,
    /// An IOC's type; only an IOC's.
    Type,
    /// An IOC's value (case ignored); only an IOC's.
    Value,
}

/// A record list's order: one column, either way, then the record id
/// (ascending), so equal values page stably.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct RecordOrder {
    pub by: RecordOrderBy,
    pub descending: bool,
}

/// The `ORDER BY` of a listing of `kind` in `order`, over the aliases
/// `seen_columns` selects (`name` is the kind's name expression). `Invalid`
/// for a column the kind does not have.
pub(super) fn order_by(kind: RecordKind, order: RecordOrder, name: &str) -> Result<String> {
    if let Some(by_hosts) = hosts_seen_order(kind, order) {
        return Ok(by_hosts);
    }
    let column = match (order.by, kind) {
        (RecordOrderBy::Name, RecordKind::Host | RecordKind::Account) => format!("lower({name})"),
        (RecordOrderBy::Role, RecordKind::Host) => "lower(r.role)".to_string(),
        (RecordOrderBy::Sid, RecordKind::Account) => "r.sid".to_string(),
        (RecordOrderBy::Privilege, RecordKind::Account) => "r.privilege".to_string(),
        (RecordOrderBy::Tool, RecordKind::Ioc) => "lower(r.tool)".to_string(),
        (RecordOrderBy::Status, _) => "r.status".to_string(),
        (RecordOrderBy::Entries, _) => "seen_entries".to_string(),
        (RecordOrderBy::FirstSeen, _) => "seen_first".to_string(),
        (RecordOrderBy::LastSeen, _) => "seen_last".to_string(),
        (RecordOrderBy::Type, RecordKind::Ioc) => "r.type".to_string(),
        (RecordOrderBy::Value, RecordKind::Ioc) => "lower(r.value)".to_string(),
        (by, kind) => {
            return Err(EngineError::Invalid(format!(
                "{} records do not order by {by:?}",
                kind.as_str()
            )))
        }
    };
    let dir = if order.descending { "DESC" } else { "ASC" };
    Ok(format!("{column} {dir} NULLS LAST, r.id"))
}

/// The `ORDER BY` for `hosts_seen`: the number of hosts, then the names as
/// the sheet shows them, then the id. `None` for an order by anything else,
/// or for a host (which has no hosts seen).
fn hosts_seen_order(kind: RecordKind, order: RecordOrder) -> Option<String> {
    if order.by != RecordOrderBy::HostsSeen || kind == RecordKind::Host {
        return None;
    }
    let dir = if order.descending { "DESC" } else { "ASC" };
    Some(format!(
        "seen_host_count {dir}, seen_hosts_shown {dir} NULLS LAST, r.id"
    ))
}

/// Which kind of record: the three sheets beside the Timeline.
// Ordered as the variants are written, hosts first: a candidate's key
// (`CandidateKey`) orders by it, so moving a variant moves a page's
// boundary. Said here and not in the doc comment, which the window's
// generated contract carries.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum RecordKind {
    Host,
    Account,
    Ioc,
}

impl RecordKind {
    pub const ALL: [RecordKind; 3] = [RecordKind::Host, RecordKind::Account, RecordKind::Ioc];

    /// `host`, `account` or `ioc`: the history target kind, and the kind a
    /// link's history row names.
    pub fn as_str(&self) -> &'static str {
        match self {
            RecordKind::Host => "host",
            RecordKind::Account => "account",
            RecordKind::Ioc => "ioc",
        }
    }

    /// The kind `as_str` spells `text`; `Invalid` otherwise.
    pub fn parse(text: &str) -> Result<RecordKind> {
        RecordKind::ALL
            .into_iter()
            .find(|k| k.as_str() == text)
            .ok_or_else(|| {
                EngineError::Invalid(format!(
                    "{:?} is not a record kind; one of host, account, ioc",
                    clip(text, 64)
                ))
            })
    }

    /// The letter its ids are shown with: `H-3`, `A-7`, `I-40` (ruling S1).
    pub fn prefix(&self) -> &'static str {
        match self {
            RecordKind::Host => "H",
            RecordKind::Account => "A",
            RecordKind::Ioc => "I",
        }
    }

    /// Record `id` as it is shown.
    pub(crate) fn shown(&self, id: i64) -> String {
        format!("{}-{id}", self.prefix())
    }

    /// The table its records are in.
    pub(crate) fn table(&self) -> &'static str {
        match self {
            RecordKind::Host => "ox.host",
            RecordKind::Account => "ox.account",
            RecordKind::Ioc => "ox.ioc",
        }
    }

    /// The table linking entries to its records.
    pub(crate) fn link_table(&self) -> &'static str {
        match self {
            RecordKind::Host => "ox.entry_host",
            RecordKind::Account => "ox.entry_account",
            RecordKind::Ioc => "ox.entry_ioc",
        }
    }

    pub(super) fn sequence(&self) -> &'static str {
        match self {
            RecordKind::Host => "ox.host_seq",
            RecordKind::Account => "ox.account_seq",
            RecordKind::Ioc => "ox.ioc_seq",
        }
    }

    /// The history action `<kind>_<verb>`: `host_create`, `ioc_merge`.
    pub(super) fn action(&self, verb: &str) -> String {
        format!("{}_{verb}", self.as_str())
    }
}

/// A record's review state. An analyst's records are `reviewed` from the
/// start; an agent's are `unreviewed` until an analyst reviews them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum RecordStatus {
    Unreviewed,
    Reviewed,
}

impl RecordStatus {
    /// The spelling stored in the record's `status`.
    pub fn as_str(&self) -> &'static str {
        match self {
            RecordStatus::Unreviewed => "unreviewed",
            RecordStatus::Reviewed => "reviewed",
        }
    }

    /// The status `as_str` spells `text`; `Invalid` otherwise.
    pub fn parse(text: &str) -> Result<RecordStatus> {
        match text {
            "unreviewed" => Ok(RecordStatus::Unreviewed),
            "reviewed" => Ok(RecordStatus::Reviewed),
            other => Err(EngineError::Invalid(format!(
                "{:?} is not a record status; unreviewed or reviewed",
                clip(other, 64)
            ))),
        }
    }

    /// What a new record of `actor`'s starts as.
    pub(super) fn initial(actor: &Actor) -> RecordStatus {
        if actor.is_agent() {
            RecordStatus::Unreviewed
        } else {
            RecordStatus::Reviewed
        }
    }

    /// The status a stored record holds; `Internal` for one the engine
    /// never writes.
    pub(super) fn stored(text: &str) -> Result<RecordStatus> {
        RecordStatus::parse(text)
            .map_err(|_| EngineError::Internal(format!("a record holds the status {text:?}")))
    }
}

/// Whether the actor `created_by` names is an agent: the "added by agent"
/// label, which review does not remove.
pub(super) fn agent_added(created_by: &str) -> bool {
    Actor::parse(created_by).is_ok_and(|a| a.is_agent())
}

/// What every change to a record checks first.
pub(super) struct Head {
    pub status: RecordStatus,
    pub created_by: String,
    pub deleted: bool,
}

/// Record `id` of `kind`'s head; `NotFound` when there is none.
pub(super) fn read_head(conn: &Connection, kind: RecordKind, id: i64) -> Result<Head> {
    let row: Option<(String, String, bool)> = conn
        .query_row(
            &format!(
                "SELECT status, created_by, deleted FROM {} WHERE id = ?",
                kind.table()
            ),
            params![id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let (status, created_by, deleted) =
        row.ok_or_else(|| EngineError::NotFound(format!("no {}", kind.shown(id))))?;
    Ok(Head {
        status: RecordStatus::stored(&status)?,
        created_by,
        deleted,
    })
}

/// Record `id` of `kind`, which `actor` means to change: `Refused` once it
/// is deleted, and for an agent unless it is the agent's own and still
/// unreviewed (ruling S3). What the status setter checks: a status change
/// is never a proposal (rule 5).
pub(super) fn changeable_record(
    conn: &Connection,
    kind: RecordKind,
    id: i64,
    actor: &Actor,
) -> Result<Head> {
    let head = live_head(conn, kind, id)?;
    match owner_refusal(kind, id, &head, actor) {
        Some(refusal) => Err(refusal),
        None => Ok(head),
    }
}

/// How `act`'s change to record `id` of `kind` goes in: directly, or for an
/// agent's change to a record not its own unreviewed one, as a proposal
/// (ruling S6). `Refused` once it is deleted; `NotFound` for none.
pub(super) fn record_access(
    conn: &Connection,
    kind: RecordKind,
    id: i64,
    act: &Act<'_>,
) -> Result<Access> {
    let head = live_head(conn, kind, id)?;
    act.access(owner_refusal(kind, id, &head, act.actor))
}

/// Record `id` of `kind`'s head, not deleted: `Refused` once it is.
fn live_head(conn: &Connection, kind: RecordKind, id: i64) -> Result<Head> {
    let head = read_head(conn, kind, id)?;
    if head.deleted {
        return Err(EngineError::Refused(format!(
            "{} was deleted",
            kind.shown(id)
        )));
    }
    Ok(head)
}

/// Why `actor` may not change record `id` itself: an agent changes only its
/// own unreviewed records. `None` when it may.
fn owner_refusal(kind: RecordKind, id: i64, head: &Head, actor: &Actor) -> Option<EngineError> {
    let own = head.created_by == actor.label() && head.status == RecordStatus::Unreviewed;
    if !actor.is_agent() || own {
        return None;
    }
    let reviewed = if head.status == RecordStatus::Reviewed {
        ", reviewed"
    } else {
        ""
    };
    Some(EngineError::Refused(format!(
        "{} is {}'s{reviewed}; an agent changes only its own unreviewed records, \
         and its changes to others arrive as proposals with the Review tab",
        kind.shown(id),
        head.created_by
    )))
}

/// A merge proposal's change into record `into`, with the versions
/// (`record_version`) of the record merged away and of `into`:
/// `{"merged_into": null, "version", "into_version"}` to
/// `{"merged_into": into}`. A write to either since makes the proposal
/// stale.
pub(crate) fn merge_change(
    into: i64,
    (from_version, into_version): (i64, i64),
) -> (Map<String, Value>, Map<String, Value>) {
    let before = Map::from_iter([
        ("merged_into".to_string(), Value::Null),
        ("version".to_string(), Value::from(from_version)),
        ("into_version".to_string(), Value::from(into_version)),
    ]);
    let after = Map::from_iter([("merged_into".to_string(), Value::from(into))]);
    (before, after)
}

/// Record `id` of `kind`'s version: the id of the latest history row of a
/// write to it or to its links (`entry_<kind>:<entry>:<record>`). Every
/// write to a record writes such a row in its own transaction and history
/// ids only rise, so the version changes with every write, whatever the
/// clock says. `None` once it is deleted or when there is none.
pub(crate) fn record_version(conn: &Connection, kind: RecordKind, id: i64) -> Result<Option<i64>> {
    if !record_live(conn, kind, id)? {
        return Ok(None);
    }
    let text = id.to_string();
    let version: i64 = conn.query_row(
        "SELECT coalesce(max(id), 0) FROM ox.history WHERE          (target_kind = ? AND target_id = ?)          OR (target_kind = 'link' AND split_part(target_id, ':', 1) = ?              AND split_part(target_id, ':', 3) = ?)",
        params![kind.as_str(), text, format!("entry_{}", kind.as_str()), text],
        |r| r.get(0),
    )?;
    Ok(Some(version))
}

/// Whether record `id` of `kind` exists and is not deleted.
pub(crate) fn record_live(conn: &Connection, kind: RecordKind, id: i64) -> Result<bool> {
    match read_head(conn, kind, id) {
        Ok(head) => Ok(!head.deleted),
        Err(EngineError::NotFound(_)) => Ok(false),
        Err(e) => Err(e),
    }
}

/// The fields an edit of a record of `kind` sets: its spec's (`HostSpec`,
/// `AccountSpec`, `IocSpec`) but the id, as the record serializes them and
/// as a record-edit proposal's `before` and `after` name them.
fn edit_fields(kind: RecordKind) -> &'static [&'static str] {
    match kind {
        RecordKind::Host => &["name", "role", "note"],
        RecordKind::Account => &["name", "domain", "sid", "description", "privilege", "note"],
        RecordKind::Ioc => &["ioc_type", "value", "tool", "attack_ids", "note"],
    }
}

/// `kind`'s `edit_fields` of `record` (a `HostRecord`, `AccountRecord` or
/// `IocRecord`).
fn pick_fields(kind: RecordKind, record: &impl serde::Serialize) -> Result<Map<String, Value>> {
    let Value::Object(all) = serde_json::to_value(record)
        .map_err(|e| EngineError::Internal(format!("a record does not serialize: {e}")))?
    else {
        return Err(EngineError::Internal(
            "a record serializes to an object".to_string(),
        ));
    };
    Ok(edit_fields(kind)
        .iter()
        .map(|k| {
            (
                (*k).to_string(),
                all.get(*k).cloned().unwrap_or(Value::Null),
            )
        })
        .collect())
}

/// Record `id` of `kind`'s `edit_fields` as stored now; `None` once it is
/// deleted or when there is none: what a proposal's staleness check
/// compares.
pub(crate) fn record_now(
    conn: &Connection,
    kind: RecordKind,
    id: i64,
) -> Result<Option<Map<String, Value>>> {
    let read = match kind {
        RecordKind::Host => read_host(conn, id).map(|r| (r.deleted, pick_fields(kind, &r))),
        RecordKind::Account => read_account(conn, id).map(|r| (r.deleted, pick_fields(kind, &r))),
        RecordKind::Ioc => read_ioc(conn, id).map(|r| (r.deleted, pick_fields(kind, &r))),
    };
    match read {
        Ok((false, fields)) => fields.map(Some),
        Ok((true, _)) | Err(EngineError::NotFound(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

/// A `record_edit` proposal of the fields `next` (the edit's values, as
/// the record would store them) changes in `current`, record `id` of
/// `kind` as it is.
pub(super) fn propose_edit(
    conn: &Connection,
    act: &Act<'_>,
    kind: RecordKind,
    id: i64,
    current: &impl serde::Serialize,
    next: Value,
) -> Result<Proposal> {
    let Value::Object(next) = next else {
        return Err(EngineError::Internal(
            "a record edit's values are an object".to_string(),
        ));
    };
    let change = changed_fields(&pick_fields(kind, current)?, &next);
    propose(
        conn,
        act,
        ProposalKind::RecordEdit,
        kind.as_str(),
        id,
        change,
    )
}

/// Edit record `id` of `kind` as `after` says, in the caller's transaction:
/// every field it names set to its value, every other kept. What accepting
/// a `record_edit` proposal runs. `Invalid` for a field the kind's edit does
/// not set or a value of the wrong shape; `Refused` for a deleted record;
/// otherwise as `upsert_host`, `upsert_account` and `upsert_ioc`.
pub(crate) fn upsert_record_in(
    conn: &Connection,
    kind: RecordKind,
    id: i64,
    after: &Value,
    act: &Act<'_>,
) -> Result<Outcome<()>> {
    let invalid = |why: String| EngineError::Invalid(format!("a {} edit {why}", kind.as_str()));
    let Value::Object(after) = after else {
        return Err(invalid("is an object of the fields it sets".to_string()));
    };
    if after.is_empty() {
        return Err(invalid("sets at least one field".to_string()));
    }
    let fields = edit_fields(kind);
    if let Some(other) = after.keys().find(|k| !fields.contains(&k.as_str())) {
        return Err(invalid(format!(
            "sets only {}, not {:?}",
            fields.join(", "),
            clip(other, 64)
        )));
    }
    let mut spec = record_now(conn, kind, id)?
        .ok_or_else(|| EngineError::Refused(format!("{} was deleted", kind.shown(id))))?;
    spec.extend(after.clone());
    spec.insert("id".to_string(), Value::from(id));
    let spec = Value::Object(spec);
    let shape = |e: serde_json::Error| invalid(format!("does not hold: {e}"));
    let out = match kind {
        RecordKind::Host => {
            let spec: HostSpec = serde_json::from_value(spec).map_err(shape)?;
            upsert_host_in(conn, &spec, act)?.map(|_| ())
        }
        RecordKind::Account => {
            let spec: AccountSpec = serde_json::from_value(spec).map_err(shape)?;
            upsert_account_in(conn, &spec, act)?.map(|_| ())
        }
        RecordKind::Ioc => {
            let spec: IocSpec = serde_json::from_value(spec).map_err(shape)?;
            upsert_ioc_in(conn, &spec, act)?.map(|_| ())
        }
    };
    Ok(out)
}

/// Record `id` of `kind` as stored, every column, as its history rows
/// carry it.
pub(super) fn row_json(conn: &Connection, kind: RecordKind, id: i64) -> Result<serde_json::Value> {
    let text: String = conn.query_row(
        &format!(
            "SELECT CAST(to_json(r) AS VARCHAR) FROM {} r WHERE r.id = ?",
            kind.table()
        ),
        params![id],
        |r| r.get(0),
    )?;
    serde_json::from_str(&text).map_err(|e| {
        EngineError::Internal(format!(
            "{} does not read back as JSON: {e}",
            kind.shown(id)
        ))
    })
}

/// The history of a change to record `id` of `kind`.
pub(super) fn record_change(
    kind: RecordKind,
    id: i64,
    action: &str,
    before: Option<serde_json::Value>,
    after: Option<serde_json::Value>,
) -> Change<'_> {
    Change {
        target_kind: kind.as_str(),
        target_id: id.to_string(),
        action,
        before,
        after,
    }
}

/// The history id of the link from entry `entry_id` to record `record_id`.
fn link_id(kind: RecordKind, entry_id: i64, record_id: i64) -> String {
    format!("entry_{}:{entry_id}:{record_id}", kind.as_str())
}

/// The history of a link appearing (`after`) or going (`before`).
fn link_change(
    kind: RecordKind,
    entry_id: i64,
    record_id: i64,
    (linked_by, linked_at): (&str, &str),
    added: bool,
) -> Change<'static> {
    let link = serde_json::json!({
        "kind": kind.as_str(), "entry_id": entry_id, "record_id": record_id,
        "linked_by": linked_by, "linked_at": linked_at,
    });
    let (action, before, after) = if added {
        ("link_add", None, Some(link))
    } else {
        ("link_remove", Some(link), None)
    };
    Change {
        target_kind: "link",
        target_id: link_id(kind, entry_id, record_id),
        action,
        before,
        after,
    }
}

/// Record `record_id`'s links: `(entry_id, linked_by, linked_at)`, by entry.
fn links_of(
    conn: &Connection,
    kind: RecordKind,
    record_id: i64,
) -> Result<Vec<(i64, String, String)>> {
    Ok(conn
        .prepare(&format!(
            "SELECT entry_id, linked_by, linked_at FROM {} WHERE record_id = ? \
             ORDER BY entry_id",
            kind.link_table()
        ))?
        .query_map(params![record_id], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })?
        .collect::<std::result::Result<_, _>>()?)
}

/// Why a record is tombstoned, which names its history row.
enum Tombstone {
    /// `<kind>_delete`.
    Delete,
    /// `<kind>_merge`, its after naming the record it went into as
    /// `merged_into`.
    MergedInto(i64),
}

/// Tombstone record `id` of `kind`, whose head `changeable_record` gave:
/// flagged deleted, its links removed, each with its history row, then the
/// record's own row, as `why` says.
fn tombstone(
    conn: &Connection,
    kind: RecordKind,
    id: i64,
    why: Tombstone,
    actor: &Actor,
    at: &str,
) -> Result<()> {
    let before = row_json(conn, kind, id)?;
    let label = actor.label();
    conn.execute(
        &format!(
            "UPDATE {} SET deleted = true, modified_by = ?, modified_at = ? WHERE id = ?",
            kind.table()
        ),
        params![label, at, id],
    )?;
    let mut after = row_json(conn, kind, id)?;
    let verb = match why {
        Tombstone::Delete => "delete",
        Tombstone::MergedInto(into) => {
            if let Some(object) = after.as_object_mut() {
                object.insert("merged_into".to_string(), serde_json::Value::from(into));
            }
            "merge"
        }
    };
    let mut history: Vec<Change<'_>> = Vec::new();
    for (entry_id, linked_by, linked_at) in links_of(conn, kind, id)? {
        history.push(link_change(
            kind,
            entry_id,
            id,
            (&linked_by, &linked_at),
            false,
        ));
    }
    conn.execute(
        &format!("DELETE FROM {} WHERE record_id = ?", kind.link_table()),
        params![id],
    )?;
    let action = kind.action(verb);
    history.push(record_change(kind, id, &action, Some(before), Some(after)));
    record_all(conn, actor, at, history)
}

/// Delete record `id` of `kind`: a tombstone. The record is kept and
/// flagged; its links to entries are removed, each with its history row.
/// A deleted record's name is free for a new one. An agent's delete of a
/// record not its own unreviewed one is stored as a `record_delete`
/// proposal with `reason` (ruling S6). `Refused` for a record already
/// deleted; `Invalid` for a reason as `edit_entry`'s; `NotFound` for an
/// unknown id.
pub fn delete_record(
    case: &mut Case,
    kind: RecordKind,
    id: i64,
    actor: &Actor,
    reason: Option<&str>,
) -> Result<Outcome<()>> {
    require_records(case)?;
    check_reason_opt(reason)?;
    let at = now_iso();
    let format = case.format();
    let tx = case.conn_mut().transaction()?;
    let act = Act {
        actor,
        at: &at,
        format,
        reason,
    };
    let out = delete_record_in(&tx, kind, id, &act)?;
    tx.commit()?;
    Ok(out)
}

/// `delete_record` in the caller's transaction.
pub(crate) fn delete_record_in(
    conn: &Connection,
    kind: RecordKind,
    id: i64,
    act: &Act<'_>,
) -> Result<Outcome<()>> {
    if record_access(conn, kind, id, act)? == Access::Propose {
        let change = deleted_change(record_version(conn, kind, id)?.unwrap_or_default());
        let p = propose(
            conn,
            act,
            ProposalKind::RecordDelete,
            kind.as_str(),
            id,
            change,
        )?;
        return Ok(Outcome::Proposed(p));
    }
    tombstone(conn, kind, id, Tombstone::Delete, act.actor, act.at)?;
    Ok(Outcome::Applied(()))
}

/// Merge record `from` into record `into`, both of `kind`: every entry
/// linked to `from` ends linked to `into` once (a link `into` already has
/// is kept, `from`'s dropped; any other is repointed, keeping who linked it
/// and when), and `from` is tombstoned with `merged_into` in its history.
/// `into`'s fields are left as they are. An agent's merge where either
/// side is not its own unreviewed record is stored as a `record_merge`
/// proposal on `from` with `reason` (ruling S6). `Invalid` for a record
/// merged into itself or a reason as `edit_entry`'s; `Refused` for a
/// deleted record; `NotFound` for an unknown id.
pub fn merge_records(
    case: &mut Case,
    kind: RecordKind,
    from: i64,
    into: i64,
    actor: &Actor,
    reason: Option<&str>,
) -> Result<Outcome<()>> {
    require_records(case)?;
    check_reason_opt(reason)?;
    let at = now_iso();
    let format = case.format();
    let tx = case.conn_mut().transaction()?;
    let act = Act {
        actor,
        at: &at,
        format,
        reason,
    };
    let out = merge_records_in(&tx, kind, (from, into), &act)?;
    tx.commit()?;
    Ok(out)
}

/// `merge_records` in the caller's transaction, `(from, into)`.
pub(crate) fn merge_records_in(
    conn: &Connection,
    kind: RecordKind,
    (from, into): (i64, i64),
    act: &Act<'_>,
) -> Result<Outcome<()>> {
    if from == into {
        return Err(EngineError::Invalid(format!(
            "{} cannot be merged into itself",
            kind.shown(from)
        )));
    }
    let from_access = record_access(conn, kind, from, act)?;
    let into_access = record_access(conn, kind, into, act)?;
    if kind == RecordKind::Host {
        // S7: evidence keeps a host's links on a record of its name.
        let name = |id: i64| -> Result<String> {
            Ok(
                conn.query_row("SELECT name FROM ox.host WHERE id = ?", params![id], |r| {
                    r.get(0)
                })?,
            )
        };
        let (from_name, into_name) = (name(from)?, name(into)?);
        if !from_name.eq_ignore_ascii_case(&into_name) {
            if let Some(entry) = evidence_holder(conn, from, &from_name)? {
                return Err(refuse_evidence_name(
                    entry,
                    from,
                    &from_name,
                    &format!(
                        "merged into {} ({})",
                        kind.shown(into),
                        clip(&into_name, 64)
                    ),
                ));
            }
        }
    }
    if from_access == Access::Propose || into_access == Access::Propose {
        let versions = (
            record_version(conn, kind, from)?.unwrap_or_default(),
            record_version(conn, kind, into)?.unwrap_or_default(),
        );
        let change = merge_change(into, versions);
        let p = propose(
            conn,
            act,
            ProposalKind::RecordMerge,
            kind.as_str(),
            from,
            change,
        )?;
        return Ok(Outcome::Proposed(p));
    }
    let (actor, at) = (act.actor, act.at);
    let kept: std::collections::HashSet<i64> = links_of(conn, kind, into)?
        .into_iter()
        .map(|(entry, _, _)| entry)
        .collect();
    let mut history: Vec<Change<'_>> = Vec::new();
    for (entry_id, linked_by, linked_at) in links_of(conn, kind, from)? {
        let by_at = (linked_by.as_str(), linked_at.as_str());
        history.push(link_change(kind, entry_id, from, by_at, false));
        if kept.contains(&entry_id) {
            conn.execute(
                &format!(
                    "DELETE FROM {} WHERE entry_id = ? AND record_id = ?",
                    kind.link_table()
                ),
                params![entry_id, from],
            )?;
        } else {
            conn.execute(
                &format!(
                    "UPDATE {} SET record_id = ? WHERE entry_id = ? AND record_id = ?",
                    kind.link_table()
                ),
                params![into, entry_id, from],
            )?;
            history.push(link_change(kind, entry_id, into, by_at, true));
        }
    }
    record_all(conn, actor, at, history)?;
    tombstone(conn, kind, from, Tombstone::MergedInto(into), actor, at)?;
    Ok(Outcome::Applied(()))
}

/// Set record `id`'s status. Only an analyst does: an agent is `Refused`,
/// naming the owner when the record is not its own (S3). Setting the
/// status it has writes nothing. `Refused` for a deleted record;
/// `NotFound` for an unknown id.
pub fn set_record_status(
    case: &mut Case,
    kind: RecordKind,
    id: i64,
    status: RecordStatus,
    actor: &Actor,
) -> Result<()> {
    require_records(case)?;
    let at = now_iso();
    let tx = case.conn_mut().transaction()?;
    let head = changeable_record(&tx, kind, id, actor)?;
    if actor.is_agent() {
        return Err(EngineError::Refused(format!(
            "only an analyst sets a record's status: {} stays unreviewed until an analyst \
             reviews it",
            kind.shown(id)
        )));
    }
    if head.status == status {
        return Ok(());
    }
    let before = row_json(&tx, kind, id)?;
    tx.execute(
        &format!(
            "UPDATE {} SET status = ?, modified_by = ?, modified_at = ? WHERE id = ?",
            kind.table()
        ),
        params![status.as_str(), actor.label(), at, id],
    )?;
    let after = row_json(&tx, kind, id)?;
    let action = kind.action("status");
    record(
        &tx,
        actor,
        &at,
        record_change(kind, id, &action, Some(before), Some(after)),
    )?;
    tx.commit()?;
    Ok(())
}

/// Link entry `entry_id` to record `record_id` of `kind`, with its history
/// row; a link already there writes nothing. The record may be anyone's,
/// but not deleted (`Refused`). An agent's link from an entry not its own
/// unreviewed one is stored as a `link_add` proposal on the entry with
/// `reason` (ruling S6). `Refused` for a deleted entry; `Invalid` for a
/// reason as `edit_entry`'s; `NotFound` for an unknown entry or record.
pub fn link(
    case: &mut Case,
    entry_id: i64,
    kind: RecordKind,
    record_id: i64,
    actor: &Actor,
    reason: Option<&str>,
) -> Result<Outcome<()>> {
    require_records(case)?;
    check_reason_opt(reason)?;
    let at = now_iso();
    let format = case.format();
    let tx = case.conn_mut().transaction()?;
    let act = Act {
        actor,
        at: &at,
        format,
        reason,
    };
    let out = link_in(&tx, entry_id, (kind, record_id), &act)?;
    tx.commit()?;
    Ok(out)
}

/// `link` in the caller's transaction, to `(kind, record_id)`.
pub(crate) fn link_in(
    conn: &Connection,
    entry_id: i64,
    (kind, record_id): (RecordKind, i64),
    act: &Act<'_>,
) -> Result<Outcome<()>> {
    let (_, access) = entry_access(conn, entry_id, act)?;
    if read_head(conn, kind, record_id)?.deleted {
        return Err(EngineError::Refused(format!(
            "{} was deleted",
            kind.shown(record_id)
        )));
    }
    let present = link_of(conn, kind, entry_id, record_id)?.is_some();
    if access == Access::Propose {
        if present {
            return Ok(Outcome::Applied(()));
        }
        let change = (
            link_side(kind, record_id, false),
            link_side(kind, record_id, true),
        );
        let p = propose(conn, act, ProposalKind::LinkAdd, "entry", entry_id, change)?;
        return Ok(Outcome::Proposed(p));
    }
    let (actor, at) = (act.actor, act.at);
    if kind == RecordKind::Host {
        // The same writer attaching evidence uses (S7).
        link_hosts(conn, &[(entry_id, record_id)], actor, at)?;
    } else if !present {
        let label = actor.label();
        conn.execute(
            &format!(
                "INSERT INTO {} (entry_id, record_id, linked_by, linked_at) VALUES (?, ?, ?, ?)",
                kind.link_table()
            ),
            params![entry_id, record_id, label, at],
        )?;
        record(
            conn,
            actor,
            at,
            link_change(kind, entry_id, record_id, (&label, at), true),
        )?;
    }
    Ok(Outcome::Applied(()))
}

/// One side of a link proposal: `{"kind", "record_id", "linked"}`.
fn link_side(kind: RecordKind, record_id: i64, linked: bool) -> Map<String, Value> {
    Map::from_iter([
        ("kind".to_string(), Value::from(kind.as_str())),
        ("record_id".to_string(), Value::from(record_id)),
        ("linked".to_string(), Value::Bool(linked)),
    ])
}

/// Whether entry `entry_id` links record `record_id` of `kind`.
pub(crate) fn linked(
    conn: &Connection,
    entry_id: i64,
    kind: RecordKind,
    record_id: i64,
) -> Result<bool> {
    Ok(link_of(conn, kind, entry_id, record_id)?.is_some())
}

/// Who linked entry `entry_id` to record `record_id`, and when; `None`
/// when they are not linked.
fn link_of(
    conn: &Connection,
    kind: RecordKind,
    entry_id: i64,
    record_id: i64,
) -> Result<Option<(String, String)>> {
    Ok(conn
        .query_row(
            &format!(
                "SELECT linked_by, linked_at FROM {} WHERE entry_id = ? AND record_id = ? \
                 LIMIT 1",
                kind.link_table()
            ),
            params![entry_id, record_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?)
}

/// Remove the link from entry `entry_id` to record `record_id` of `kind`,
/// with its history row. A host is `Refused` while the entry holds
/// evidence from it (ruling S7: the evidence keeps it linked). An agent's
/// unlink from an entry not its own unreviewed one is stored as a
/// `link_remove` proposal on the entry with `reason` (ruling S6). `Refused`
/// for a deleted entry; `Invalid` for a reason as `edit_entry`'s;
/// `NotFound` for an unknown entry, or a record the entry is not linked to.
pub fn unlink(
    case: &mut Case,
    entry_id: i64,
    kind: RecordKind,
    record_id: i64,
    actor: &Actor,
    reason: Option<&str>,
) -> Result<Outcome<()>> {
    require_records(case)?;
    check_reason_opt(reason)?;
    let at = now_iso();
    let format = case.format();
    let tx = case.conn_mut().transaction()?;
    let act = Act {
        actor,
        at: &at,
        format,
        reason,
    };
    let out = unlink_in(&tx, entry_id, (kind, record_id), &act)?;
    tx.commit()?;
    Ok(out)
}

/// `unlink` in the caller's transaction, from `(kind, record_id)`.
pub(crate) fn unlink_in(
    conn: &Connection,
    entry_id: i64,
    (kind, record_id): (RecordKind, i64),
    act: &Act<'_>,
) -> Result<Outcome<()>> {
    let (_, access) = entry_access(conn, entry_id, act)?;
    let Some((linked_by, linked_at)) = link_of(conn, kind, entry_id, record_id)? else {
        return Err(EngineError::NotFound(format!(
            "E-{entry_id} is not linked to {}",
            kind.shown(record_id)
        )));
    };
    if kind == RecordKind::Host {
        let name: String = conn.query_row(
            "SELECT name FROM ox.host WHERE id = ?",
            params![record_id],
            |r| r.get(0),
        )?;
        let hosts: Vec<String> = conn
            .prepare(
                "SELECT DISTINCT host FROM ox.evidence WHERE entry_id = ? AND host IS NOT NULL",
            )?
            .query_map(params![entry_id], |r| r.get(0))?
            .collect::<std::result::Result<_, _>>()?;
        if hosts.iter().any(|h| h.eq_ignore_ascii_case(&name)) {
            return Err(EngineError::Refused(format!(
                "E-{entry_id} holds evidence from {}; detach it before unlinking {}",
                clip(&name, 64),
                kind.shown(record_id)
            )));
        }
    }
    if access == Access::Propose {
        let change = (
            link_side(kind, record_id, true),
            link_side(kind, record_id, false),
        );
        let p = propose(
            conn,
            act,
            ProposalKind::LinkRemove,
            "entry",
            entry_id,
            change,
        )?;
        return Ok(Outcome::Proposed(p));
    }
    conn.execute(
        &format!(
            "DELETE FROM {} WHERE entry_id = ? AND record_id = ?",
            kind.link_table()
        ),
        params![entry_id, record_id],
    )?;
    record(
        conn,
        act.actor,
        act.at,
        link_change(kind, entry_id, record_id, (&linked_by, &linked_at), false),
    )?;
    Ok(Outcome::Applied(()))
}

/// Up to `limit` live entries from `offset` linked to record `id` of
/// `kind`, in the Timeline's order. A case without the record tables has
/// none. `NotFound` for an unknown record; `Invalid` for a `limit` of 0 or
/// over `MAX_LIMIT`, or an `offset` past `i64::MAX`.
pub fn record_entries(
    case: &Case,
    kind: RecordKind,
    id: i64,
    limit: u32,
    offset: u64,
) -> Result<Listing<Entry>> {
    check_limit(limit)?;
    check_offset(offset)?;
    if !has_records(case) {
        return Ok(Listing {
            items: Vec::new(),
            truncated: false,
        });
    }
    read_head(case.conn(), kind, id)?;
    list_entries(
        case,
        vec![format!(
            "EXISTS (SELECT 1 FROM {} l WHERE l.entry_id = e.id AND l.record_id = ?)",
            kind.link_table()
        )],
        vec![SqlValue::BigInt(id)],
        EntryOrder::Timeline,
        limit,
        offset,
    )
}

/// What every record's computed columns are: its live linked entries, the
/// earliest and latest of their times (undated entries left out), and the
/// names of the live host records those entries link, as a JSON list.
/// Four select expressions over a record aliased `r`, read by `Seen::read`;
/// then two that only an order by hosts seen reads (`hosts_seen_order`): how
/// many hosts, and their names as the sheet shows them (sorted, joined with
/// `", "`).
pub(super) fn seen_columns(kind: RecordKind) -> String {
    let linked = format!(
        "FROM {} l JOIN ox.entry e ON e.id = l.entry_id WHERE l.record_id = r.id AND NOT e.deleted",
        kind.link_table()
    );
    let hosts = format!(
        "FROM {} l JOIN ox.entry e ON e.id = l.entry_id \
         JOIN ox.entry_host eh ON eh.entry_id = e.id JOIN ox.host h ON h.id = eh.record_id \
         WHERE l.record_id = r.id AND NOT e.deleted AND NOT h.deleted",
        kind.link_table()
    );
    format!(
        "(SELECT count(*) {linked}) AS seen_entries, \
         (SELECT min(e.\"time\") {linked}) AS seen_first, \
         (SELECT max(e.\"time\") {linked}) AS seen_last, \
         (SELECT CAST(to_json(list(DISTINCT h.name ORDER BY h.name)) AS VARCHAR) {hosts}) \
          AS seen_hosts, \
         (SELECT count(DISTINCT h.name) {hosts}) AS seen_host_count, \
         (SELECT array_to_string(list(DISTINCT h.name ORDER BY h.name), ', ') {hosts}) \
          AS seen_hosts_shown"
    )
}

/// A record's computed columns, as `seen_columns` selects them.
pub(super) struct Seen {
    pub entries: u64,
    pub first_seen: Option<String>,
    pub last_seen: Option<String>,
    /// `first_seen` and `last_seen` as the case's display zone shows them.
    pub first_seen_shown: Option<String>,
    pub last_seen_shown: Option<String>,
    pub hosts_seen: Vec<String>,
}

/// `seen_columns`' four values as a row holds them, before decoding.
pub(super) type RawSeen = (i64, Option<String>, Option<String>, Option<String>);

impl Seen {
    /// The four columns from `at` on.
    pub(super) fn raw(r: &duckdb::Row<'_>, at: usize) -> duckdb::Result<RawSeen> {
        Ok((r.get(at)?, r.get(at + 1)?, r.get(at + 2)?, r.get(at + 3)?))
    }

    /// The columns decoded, the times also rendered in `zone` (the case's
    /// display zone, as an entry's `time_shown` is).
    pub(super) fn decode(kind: RecordKind, id: i64, raw: RawSeen, zone: &str) -> Result<Seen> {
        let (entries, first_seen, last_seen, hosts) = raw;
        let hosts_seen = match hosts {
            Some(json) => serde_json::from_str(&json).map_err(|e| {
                EngineError::Internal(format!("{}'s host names do not parse: {e}", kind.shown(id)))
            })?,
            None => Vec::new(),
        };
        let shown = |t: &Option<String>| {
            t.as_deref()
                .and_then(|t| triage_core::timestamp::zone::render_utc_text(t, zone))
                .map(|r| r.local)
        };
        Ok(Seen {
            entries: u64::try_from(entries).unwrap_or_default(),
            first_seen_shown: shown(&first_seen),
            last_seen_shown: shown(&last_seen),
            first_seen,
            last_seen,
            hosts_seen,
        })
    }
}

/// The id of the live record of `kind` that `same` says is a duplicate,
/// among the live records `sql` selects as `(id, key…)` with `params`; the
/// lowest such id. `sql` narrows with SQL's `lower()`, which folds more
/// than ASCII; `same` decides, ignoring ASCII case only.
pub(super) fn duplicate<T>(
    conn: &Connection,
    sql: &str,
    params: &[SqlValue],
    read: impl Fn(&duckdb::Row<'_>) -> duckdb::Result<(i64, T)>,
    same: impl Fn(&T) -> bool,
) -> Result<Option<i64>> {
    let rows: Vec<(i64, T)> = conn
        .prepare(sql)?
        .query_map(duckdb::params_from_iter(params), |r| read(r))?
        .collect::<std::result::Result<_, _>>()?;
    Ok(rows
        .into_iter()
        .filter(|(_, key)| same(key))
        .map(|(id, _)| id)
        .min())
}

/// `Refused` naming the live record `existing` of `kind` that already has
/// what `what` describes.
pub(super) fn refuse_duplicate(kind: RecordKind, existing: i64, what: &str) -> EngineError {
    EngineError::Refused(format!(
        "{} already {what}; edit or merge that one",
        kind.shown(existing)
    ))
}

/// A new id for a record of `kind`.
pub(super) fn next_id(conn: &Connection, kind: RecordKind) -> Result<i64> {
    Ok(
        conn.query_row(&format!("SELECT nextval('{}')", kind.sequence()), [], |r| {
            r.get(0)
        })?,
    )
}

/// `Some(text)`, or `None` for an empty one: how an optional field the
/// analyst left blank is stored.
pub(super) fn non_empty(text: &Option<String>) -> Option<String> {
    text.as_ref().filter(|t| !t.is_empty()).cloned()
}
