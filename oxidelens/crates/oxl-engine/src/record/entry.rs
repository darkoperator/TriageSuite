//! Timeline entries: made by hand or by M, edited, reviewed, deleted, and
//! listed in the Timeline's order.
//!
//! An entry's time is UTC text or nothing (ruling S8). One with none
//! "needs a time": it sorts after every dated entry and cannot be reviewed
//! until it has one. Only an analyst sets a status; an agent's entries are
//! `unreviewed` from the start and stay so until an analyst reviews them.

use super::hosts::host_link_id;
use super::RecordKind;
use super::{
    check_tactic, clip, has_records, is_technique_id, kept_reason, require_records,
    store_agent_reason, Access, Act,
};
use crate::actor::Actor;
use crate::annot::{record, record_all, Change};
use crate::case::{stored_zone, Case};
use crate::error::{EngineError, Result};
use crate::listing::{check_limit, fetch_limit, Listing};
use crate::query::{check_offset, MarkState};
use crate::review::{changed_fields, check_reason_opt, propose, Outcome, ProposalKind};
use crate::time::{now_iso, parse_utc_text};
use duckdb::types::Value as SqlValue;
use duckdb::{params, params_from_iter, Connection};
use serde_json::{Map, Value};

/// The most characters an entry's title holds. A title M takes from a row's
/// summary is cut to it.
pub const MAX_TITLE: usize = 200;
/// The most characters an entry's description holds.
pub const MAX_DESCRIPTION: usize = 10_000;
/// The most technique ids one entry carries.
pub const MAX_TECHNIQUES: usize = 64;
/// The most characters of a Timeline filter's text or host.
const MAX_FILTER: usize = 1_000;

/// An entry's review state.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum EntryStatus {
    /// An analyst's, not yet reviewed.
    Draft,
    /// An agent's (everything an agent makes starts here), not yet reviewed.
    Unreviewed,
    /// Reviewed by an analyst.
    Reviewed,
}

impl EntryStatus {
    /// The spelling stored in `ox.entry.status`.
    pub fn as_str(&self) -> &'static str {
        match self {
            EntryStatus::Draft => "draft",
            EntryStatus::Unreviewed => "unreviewed",
            EntryStatus::Reviewed => "reviewed",
        }
    }

    fn parse(text: &str) -> Result<EntryStatus> {
        match text {
            "draft" => Ok(EntryStatus::Draft),
            "unreviewed" => Ok(EntryStatus::Unreviewed),
            "reviewed" => Ok(EntryStatus::Reviewed),
            other => Err(EngineError::Internal(format!(
                "an entry holds the unknown status {other:?}"
            ))),
        }
    }

    /// What a new entry of `actor`'s starts as.
    pub(super) fn initial(actor: &Actor) -> EntryStatus {
        if actor.is_agent() {
            EntryStatus::Unreviewed
        } else {
            EntryStatus::Draft
        }
    }
}

/// One timeline entry, as the Timeline shows it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct Entry {
    pub id: i64,
    /// When it happened, UTC text (`YYYY-MM-DDTHH:MM:SS.ffffffZ`); `None`
    /// until it is known.
    pub time: Option<String>,
    /// `row` (an evidence row's primary time) or `typed` (entered by hand);
    /// `None` with no time.
    pub time_source: Option<String>,
    /// No time yet: badged "needs a time", in the undated group at the end,
    /// and not reviewable until it has one.
    pub needs_time: bool,
    pub title: String,
    /// Empty when there is none.
    pub description: String,
    pub tactic: Option<String>,
    pub technique_ids: Vec<String>,
    pub status: EntryStatus,
    pub created_by: String,
    pub created_at: String,
    pub modified_by: String,
    pub modified_at: String,
    pub reviewed_by: Option<String>,
    /// An agent created it ("added by agent: <name>", from `created_by`);
    /// still true once an analyst has reviewed it.
    pub agent_added: bool,
    /// The reason the agent gave when it made the entry (`--reason`): the
    /// agent's own words; `None` when it gave none, and for an analyst's.
    pub agent_reason: Option<String>,
    /// Rows attached to it as evidence.
    pub evidence_rows: u64,
    /// The names of the live host records it links, sorted.
    pub hosts: Vec<String>,
    /// `time` as the case's display zone shows it (`YYYY-MM-DD HH:MM:SS`
    /// and the fraction as stored), what the Timeline's Time column shows;
    /// `None` with no time.
    pub time_shown: Option<String>,
    /// `time` as microseconds since the Unix epoch (UTC), as the engine
    /// reads it: what places the entry on the Host lanes' time axis, so the
    /// front end parses no date. `None` with no time.
    pub time_us: Option<i64>,
    /// Every live record it links: hosts, then accounts, then IOCs, each
    /// kind in the order it was linked (the first account is the Timeline's
    /// Account column).
    pub links: Vec<EntryLink>,
    /// The mark it gives its evidence rows (ruling S2): `agent_malicious`
    /// while it is an agent's and unreviewed, else `malicious`; `None` with
    /// no evidence. The glyph the Timeline draws beside it.
    pub mark: Option<MarkState>,
}

/// One live record an entry links, as the entry's editor lists it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct EntryLink {
    pub kind: RecordKind,
    pub id: i64,
    /// The record as one line: a host's name, an account's `domain\name`
    /// (its name alone without a domain), an IOC's type and value. Text
    /// from the case.
    pub label: String,
}

/// The fields a new entry or an edit sets; `None` leaves a field as it is
/// (a new entry's default: no description, time, tactic or technique).
/// `time` and `tactic` take `Some(None)` to clear them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EntryEdit {
    pub title: Option<String>,
    pub description: Option<String>,
    /// UTC text (`YYYY-MM-DDTHH:MM:SS[.f]Z`), typed by hand.
    pub time: Option<Option<String>>,
    /// One of `TACTICS`.
    pub tactic: Option<Option<String>>,
    /// Each `T1234` or `T1234.001`; a repeated id is kept once.
    pub technique_ids: Option<Vec<String>>,
}

/// The order a list of entries comes in.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum EntryOrder {
    /// The Timeline's: by time, the undated after every dated one, then by
    /// id.
    #[default]
    Timeline,
    /// The most recently created or changed first (`modified_at`, which a
    /// new entry starts with), then the newest id: the attach picker's.
    Recent,
}

impl EntryOrder {
    /// The `ORDER BY` of `ox.entry e`: fixed text, never from input.
    fn sql(self) -> &'static str {
        match self {
            EntryOrder::Timeline => "e.\"time\" ASC NULLS LAST, e.id",
            EntryOrder::Recent => "e.modified_at DESC, e.id DESC",
        }
    }
}

/// Which entries the Timeline lists. Every field narrows; the default
/// lists every live entry.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct EntryQuery {
    /// Any of these statuses; empty for any status.
    pub status: Vec<EntryStatus>,
    /// Linked to the live host record of this name (ASCII case ignored).
    pub host: Option<String>,
    /// This tactic, one of `TACTICS`.
    pub tactic: Option<String>,
    /// In the title or description, case ignored.
    pub text: Option<String>,
    /// Holding row `row` (its `_ox_row`) as evidence: the entries a row's
    /// detail lists.
    pub row: Option<i64>,
    /// The order of the list; `None` is the Timeline's.
    pub order: Option<EntryOrder>,
}

/// An entry as stored, deleted or not: what history records and what a
/// change starts from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Stored {
    pub id: i64,
    pub time: Option<String>,
    pub time_source: Option<String>,
    pub title: String,
    pub description: String,
    pub tactic: Option<String>,
    pub technique_ids: Vec<String>,
    pub status: EntryStatus,
    pub created_by: String,
    pub created_at: String,
    pub modified_by: String,
    pub modified_at: String,
    pub reviewed_by: Option<String>,
    pub reviewed_at: Option<String>,
    pub deleted: bool,
    /// The agent's reason, kept when it made the entry.
    pub agent_reason: Option<String>,
}

impl Stored {
    /// A new entry of `actor`'s, made `at`, with nothing set but its title.
    pub(super) fn new(id: i64, title: String, actor: &Actor, at: &str) -> Stored {
        Stored {
            id,
            time: None,
            time_source: None,
            title,
            description: String::new(),
            tactic: None,
            technique_ids: Vec::new(),
            status: EntryStatus::initial(actor),
            created_by: actor.label(),
            created_at: at.to_string(),
            modified_by: actor.label(),
            modified_at: at.to_string(),
            reviewed_by: None,
            reviewed_at: None,
            deleted: false,
            agent_reason: None,
        }
    }

    /// The entry as its history rows record it; an agent's reason only when
    /// it gave one, so an analyst's entry records as it always has.
    pub(super) fn json(&self) -> serde_json::Value {
        let mut json = serde_json::json!({
            "id": self.id,
            "time": self.time,
            "time_source": self.time_source,
            "title": self.title,
            "description": self.description,
            "tactic": self.tactic,
            "technique_ids": self.technique_ids,
            "status": self.status.as_str(),
            "created_by": self.created_by,
            "created_at": self.created_at,
            "modified_by": self.modified_by,
            "modified_at": self.modified_at,
            "reviewed_by": self.reviewed_by,
            "reviewed_at": self.reviewed_at,
            "deleted": self.deleted,
        });
        if let (Some(reason), Some(fields)) = (&self.agent_reason, json.as_object_mut()) {
            fields.insert("agent_reason".to_string(), reason.clone().into());
        }
        json
    }

    /// One `INSERT_SQL` row.
    pub(super) fn insert_values(&self) -> Vec<SqlValue> {
        let text = |t: &str| SqlValue::Text(t.to_string());
        let maybe = |t: &Option<String>| t.as_deref().map_or(SqlValue::Null, text);
        vec![
            SqlValue::BigInt(self.id),
            maybe(&self.time),
            maybe(&self.time_source),
            text(&self.title),
            text(&self.description),
            maybe(&self.tactic),
            text(&techniques_json(&self.technique_ids)),
            text(self.status.as_str()),
            text(&self.created_by),
            text(&self.created_at),
            text(&self.modified_by),
            text(&self.modified_at),
            maybe(&self.reviewed_by),
            maybe(&self.reviewed_at),
            SqlValue::Boolean(self.deleted),
        ]
    }

    /// The history of creating it.
    pub(super) fn created(&self) -> Change<'static> {
        Change {
            target_kind: "entry",
            target_id: self.id.to_string(),
            action: "entry_create",
            before: None,
            after: Some(self.json()),
        }
    }
}

/// Writes `Stored::insert_values` rows, through `write_rows`.
pub(super) const INSERT_SQL: &str = "INSERT INTO ox.entry \
     (id, \"time\", time_source, title, description, tactic, technique_ids, status, \
      created_by, created_at, modified_by, modified_at, reviewed_by, reviewed_at, deleted) \
     VALUES {values}";
pub(super) const INSERT_ROW: &str = "(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";

fn techniques_json(ids: &[String]) -> String {
    serde_json::Value::from(ids).to_string()
}

/// `count` new entry ids, rising.
pub(super) fn next_ids(conn: &Connection, count: usize) -> Result<Vec<i64>> {
    if count == 0 {
        return Ok(Vec::new());
    }
    let count = i64::try_from(count).unwrap_or(i64::MAX);
    let mut ids: Vec<i64> = conn
        .prepare("SELECT nextval('ox.entry_seq') FROM range(?)")?
        .query_map(params![count], |r| r.get(0))?
        .collect::<std::result::Result<_, _>>()?;
    ids.sort_unstable();
    Ok(ids)
}

/// What every read of an entry selects, in `read_entry_row`'s order: the
/// stored columns, then its evidence count, its live hosts' names as a
/// JSON list, and its live links as a JSON list of `{kind, id, label}`
/// (`EntryLink`), then its time in epoch microseconds, then the agent's
/// reason, read as `agent_reason_sql` reads it.
const ENTRY_SELECT: &str = "SELECT e.id, e.\"time\", e.time_source, e.title, e.description, \
     e.tactic, e.technique_ids, e.status, e.created_by, e.created_at, e.modified_by, \
     e.modified_at, e.reviewed_by, e.reviewed_at, e.deleted, \
     (SELECT count(*) FROM ox.evidence v WHERE v.entry_id = e.id), \
     (SELECT CAST(to_json(list(DISTINCT h.name ORDER BY h.name)) AS VARCHAR) \
      FROM ox.entry_host l JOIN ox.host h ON h.id = l.record_id \
      WHERE l.entry_id = e.id AND NOT h.deleted), \
     (SELECT CAST(to_json(list({'kind': k.kind, 'id': k.id, 'label': k.label} \
       ORDER BY k.ord, k.linked_at, k.id)) AS VARCHAR) FROM ( \
       SELECT 'host' AS kind, h.id, h.name AS label, 0 AS ord, l.linked_at \
        FROM ox.entry_host l JOIN ox.host h ON h.id = l.record_id \
        WHERE l.entry_id = e.id AND NOT h.deleted \
       UNION ALL SELECT 'account', a.id, \
        CASE WHEN a.domain IS NULL THEN a.name ELSE a.domain || '\\' || a.name END, \
        1, l.linked_at \
        FROM ox.entry_account l JOIN ox.account a ON a.id = l.record_id \
        WHERE l.entry_id = e.id AND NOT a.deleted \
       UNION ALL SELECT 'ioc', i.id, i.type || ' ' || i.value, 2, l.linked_at \
        FROM ox.entry_ioc l JOIN ox.ioc i ON i.id = l.record_id \
        WHERE l.entry_id = e.id AND NOT i.deleted) k), \
     epoch_us(CAST(e.\"time\" AS TIMESTAMP)), \
     json_extract_string(to_json(e), '$.agent_reason') \
     FROM ox.entry e";

/// An entry as `ENTRY_SELECT` reads it, before decoding.
type RawEntry = (
    (
        i64,
        Option<String>,
        Option<String>,
        String,
        String,
        Option<String>,
        String,
        String,
    ),
    (
        String,
        String,
        String,
        String,
        Option<String>,
        Option<String>,
        bool,
        i64,
        Option<String>,
        Option<String>,
        Option<i64>,
        Option<String>,
    ),
);

fn raw_entry(r: &duckdb::Row<'_>) -> duckdb::Result<RawEntry> {
    Ok((
        (
            r.get(0)?,
            r.get(1)?,
            r.get(2)?,
            r.get(3)?,
            r.get(4)?,
            r.get(5)?,
            r.get(6)?,
            r.get(7)?,
        ),
        (
            r.get(8)?,
            r.get(9)?,
            r.get(10)?,
            r.get(11)?,
            r.get(12)?,
            r.get(13)?,
            r.get(14)?,
            r.get(15)?,
            r.get(16)?,
            r.get(17)?,
            r.get(18)?,
            r.get(19)?,
        ),
    ))
}

/// What an entry's read gives besides the stored columns.
struct Derived {
    evidence_rows: u64,
    hosts: Vec<String>,
    links: Vec<EntryLink>,
    time_us: Option<i64>,
}

/// The stored entry and what is derived for it.
fn decode(raw: RawEntry) -> Result<(Stored, Derived)> {
    let ((id, time, time_source, title, description, tactic, techniques, status), rest) = raw;
    let (created_by, created_at, modified_by, modified_at, reviewed_by, reviewed_at, deleted) =
        (rest.0, rest.1, rest.2, rest.3, rest.4, rest.5, rest.6);
    let (evidence_rows, hosts, links, time_us) = (rest.7, rest.8, rest.9, rest.10);
    let agent_reason = rest.11;
    // The engine writes both lists itself.
    let technique_ids: Vec<String> = serde_json::from_str(&techniques).map_err(|e| {
        EngineError::Internal(format!(
            "entry {id} holds technique ids that do not parse: {e}"
        ))
    })?;
    let hosts: Vec<String> = match hosts {
        Some(json) => serde_json::from_str(&json).map_err(|e| {
            EngineError::Internal(format!("entry {id}'s host names do not parse: {e}"))
        })?,
        None => Vec::new(),
    };
    let links: Vec<EntryLink> = match links {
        Some(json) => serde_json::from_str(&json)
            .map_err(|e| EngineError::Internal(format!("entry {id}'s links do not parse: {e}")))?,
        None => Vec::new(),
    };
    let stored = Stored {
        id,
        time,
        time_source,
        title,
        description,
        tactic,
        technique_ids,
        status: EntryStatus::parse(&status)?,
        created_by,
        created_at,
        modified_by,
        modified_at,
        reviewed_by,
        reviewed_at,
        deleted,
        agent_reason,
    };
    let derived = Derived {
        evidence_rows: u64::try_from(evidence_rows).unwrap_or_default(),
        hosts,
        links,
        time_us,
    };
    Ok((stored, derived))
}

/// The entry as the Timeline shows it, its time rendered in `zone`.
fn shown(stored: Stored, derived: Derived, zone: &str) -> Entry {
    let time_shown = stored
        .time
        .as_deref()
        .and_then(|t| triage_core::timestamp::zone::render_utc_text(t, zone))
        .map(|r| r.local);
    let mark = (derived.evidence_rows > 0).then(|| {
        let agents = Actor::parse(&stored.created_by).is_ok_and(|a| a.is_agent());
        if agents && stored.status != EntryStatus::Reviewed {
            MarkState::AgentMalicious
        } else {
            MarkState::Malicious
        }
    });
    Entry {
        id: stored.id,
        needs_time: stored.time.is_none(),
        time: stored.time,
        time_source: stored.time_source,
        title: stored.title,
        description: stored.description,
        tactic: stored.tactic,
        technique_ids: stored.technique_ids,
        status: stored.status,
        agent_added: Actor::parse(&stored.created_by).is_ok_and(|a| a.is_agent()),
        agent_reason: stored.agent_reason,
        created_by: stored.created_by,
        created_at: stored.created_at,
        modified_by: stored.modified_by,
        modified_at: stored.modified_at,
        reviewed_by: stored.reviewed_by,
        evidence_rows: derived.evidence_rows,
        hosts: derived.hosts,
        time_shown,
        links: derived.links,
        time_us: derived.time_us,
        mark,
    }
}

/// Entry `id` as stored, deleted or not; `NotFound` when there is none.
pub(super) fn read_stored(conn: &Connection, id: i64) -> Result<Stored> {
    Ok(read_full(conn, id)?.0)
}

fn read_full(conn: &Connection, id: i64) -> Result<(Stored, Derived)> {
    let raw = conn
        .prepare(&format!("{ENTRY_SELECT} WHERE e.id = ?"))?
        .query_map(params![id], raw_entry)?
        .next()
        .transpose()?
        .ok_or_else(|| EngineError::NotFound(format!("no entry E-{id}")))?;
    decode(raw)
}

/// Entry `id` as the Timeline shows it.
fn read_entry(conn: &Connection, id: i64) -> Result<Entry> {
    let (stored, derived) = read_full(conn, id)?;
    Ok(shown(stored, derived, &stored_zone(conn)?))
}

/// Entry `id`, which `actor` means to change: `Refused` once it is deleted,
/// and for an agent unless it is the agent's own and still unreviewed
/// (ruling S3). What the status setter checks: a status change is never a
/// proposal (rule 5).
pub(super) fn changeable(conn: &Connection, id: i64, actor: &Actor) -> Result<Stored> {
    let stored = live(conn, id)?;
    match owner_refusal(&stored, actor) {
        Some(refusal) => Err(refusal),
        None => Ok(stored),
    }
}

/// Entry `id`, which `act`'s actor means to change, and how the change goes
/// in: directly, or for an agent's change to an entry not its own unreviewed
/// one, as a proposal (ruling S6). `Refused` once it is deleted.
pub(super) fn entry_access(conn: &Connection, id: i64, act: &Act<'_>) -> Result<(Stored, Access)> {
    let stored = live(conn, id)?;
    let access = act.access(owner_refusal(&stored, act.actor))?;
    Ok((stored, access))
}

/// Entry `id`, not deleted: `Refused` once it is, `NotFound` for none.
fn live(conn: &Connection, id: i64) -> Result<Stored> {
    let stored = read_stored(conn, id)?;
    if stored.deleted {
        return Err(EngineError::Refused(format!("E-{id} was deleted")));
    }
    Ok(stored)
}

/// Why `actor` may not change `stored` itself: an agent changes only its own
/// unreviewed entries. `None` when it may.
fn owner_refusal(stored: &Stored, actor: &Actor) -> Option<EngineError> {
    let own = stored.created_by == actor.label() && stored.status == EntryStatus::Unreviewed;
    if !actor.is_agent() || own {
        return None;
    }
    let owner = match &stored.reviewed_by {
        Some(reviewer) if stored.status == EntryStatus::Reviewed => {
            format!("{}, reviewed by {reviewer}", stored.created_by)
        }
        _ => stored.created_by.clone(),
    };
    Some(EngineError::Refused(format!(
        "E-{} is {owner}'s; an agent changes only its own unreviewed entries, and \
         its changes to others arrive as proposals with the Review tab",
        stored.id
    )))
}

/// The fields an edit sets (`EntryEdit`'s), as an entry-edit proposal's
/// `before` and `after` name them.
const EDIT_FIELDS: [&str; 5] = ["title", "description", "time", "tactic", "technique_ids"];

/// `stored`'s `EDIT_FIELDS`.
fn edit_fields(stored: &Stored) -> Map<String, Value> {
    let all = stored.json();
    EDIT_FIELDS
        .iter()
        .map(|k| {
            (
                (*k).to_string(),
                all.get(*k).cloned().unwrap_or(Value::Null),
            )
        })
        .collect()
}

/// Entry `id`'s `EDIT_FIELDS` as stored now; `None` once it is deleted or
/// when there is none: what a proposal's staleness check compares.
pub(crate) fn entry_now(conn: &Connection, id: i64) -> Result<Option<Map<String, Value>>> {
    match read_stored(conn, id) {
        Ok(stored) if !stored.deleted => Ok(Some(edit_fields(&stored))),
        Ok(_) | Err(EngineError::NotFound(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

/// The edit an entry-edit proposal's `after` (or the analyst's edited
/// values for it) names: an object of one or more `EDIT_FIELDS`, `title` and
/// `description` text, `time` and `tactic` text or `null` (cleared),
/// `technique_ids` a list of text. `Invalid` for anything else; the values
/// themselves are checked as any edit's.
pub(crate) fn entry_edit_from(after: &Value) -> Result<EntryEdit> {
    let invalid = |why: String| EngineError::Invalid(format!("an entry edit {why}"));
    let Value::Object(fields) = after else {
        return Err(invalid("is an object of the fields it sets".to_string()));
    };
    if fields.is_empty() {
        return Err(invalid("sets at least one field".to_string()));
    }
    let text = |k: &str, v: &Value| -> Result<String> {
        v.as_str()
            .map(str::to_string)
            .ok_or_else(|| invalid(format!("gives {k} as text")))
    };
    let clearable = |k: &str, v: &Value| -> Result<Option<String>> {
        match v {
            Value::Null => Ok(None),
            v => text(k, v).map(Some),
        }
    };
    let mut edit = EntryEdit::default();
    for (k, v) in fields {
        match k.as_str() {
            "title" => edit.title = Some(text(k, v)?),
            "description" => edit.description = Some(text(k, v)?),
            "time" => edit.time = Some(clearable(k, v)?),
            "tactic" => edit.tactic = Some(clearable(k, v)?),
            "technique_ids" => {
                let ids = v
                    .as_array()
                    .ok_or_else(|| invalid("gives technique_ids as a list".to_string()))?;
                if ids.len() > MAX_TECHNIQUES {
                    return Err(invalid(format!(
                        "carries at most {MAX_TECHNIQUES} technique ids, not {}",
                        ids.len()
                    )));
                }
                edit.technique_ids = Some(ids.iter().map(|id| text(k, id)).collect::<Result<_>>()?);
            }
            other => {
                return Err(invalid(format!(
                    "sets only {}, not {:?}",
                    EDIT_FIELDS.join(", "),
                    clip(other, 64)
                )))
            }
        }
    }
    Ok(edit)
}

/// `title`, checked: not blank, at most `MAX_TITLE` characters.
fn check_title(title: &str) -> Result<()> {
    if title.trim().is_empty() {
        return Err(EngineError::Invalid("an entry needs a title".to_string()));
    }
    let n = title.chars().count();
    if n > MAX_TITLE {
        return Err(EngineError::Invalid(format!(
            "a title is at most {MAX_TITLE} characters, not {n}"
        )));
    }
    Ok(())
}

/// `edit` applied to `stored`, each field checked; `Invalid` for the first
/// that does not hold, and nothing applied.
fn apply(stored: &Stored, edit: &EntryEdit) -> Result<Stored> {
    let mut next = stored.clone();
    if let Some(title) = &edit.title {
        check_title(title)?;
        next.title = title.clone();
    }
    if let Some(description) = &edit.description {
        let n = description.chars().count();
        if n > MAX_DESCRIPTION {
            return Err(EngineError::Invalid(format!(
                "a description is at most {MAX_DESCRIPTION} characters, not {n}"
            )));
        }
        next.description = description.clone();
    }
    match &edit.time {
        None => {}
        Some(None) => {
            next.time = None;
            next.time_source = None;
        }
        Some(Some(text)) => {
            let time = parse_utc_text(text).ok_or_else(|| {
                EngineError::Invalid(format!(
                    "{:?} is not UTC text (YYYY-MM-DDTHH:MM:SS[.f]Z); a time with no \
                     zone is never guessed",
                    clip(text, 64)
                ))
            })?;
            next.time = Some(time);
            next.time_source = Some("typed".to_string());
        }
    }
    match &edit.tactic {
        None => {}
        Some(None) => next.tactic = None,
        Some(Some(tactic)) => {
            check_tactic(tactic)?;
            next.tactic = Some(tactic.clone());
        }
    }
    if let Some(ids) = &edit.technique_ids {
        if ids.len() > MAX_TECHNIQUES {
            return Err(EngineError::Invalid(format!(
                "an entry carries at most {MAX_TECHNIQUES} technique ids, not {}",
                ids.len()
            )));
        }
        let mut kept: Vec<String> = Vec::with_capacity(ids.len());
        for id in ids {
            if !is_technique_id(id) {
                return Err(EngineError::Invalid(format!(
                    "{:?} is not an ATT&CK technique id (T1234 or T1234.001)",
                    clip(id, 64)
                )));
            }
            if !kept.contains(id) {
                kept.push(id.clone());
            }
        }
        next.technique_ids = kept;
    }
    Ok(next)
}

/// A new entry of `actor`'s from `edit`, which must give it a title: an
/// analyst's is a `draft`, an agent's `unreviewed`. With no time it needs
/// one; a typed time is `time_source = "typed"`. An agent's `reason` is
/// kept with it as its own words (`agent_reason`); an analyst's is checked
/// and kept nowhere (ruling S9). `Invalid` for a field that does not hold
/// or a reason that is not 1 to `MAX_NOTE` characters without a control
/// character but line feed and tab.
pub fn new_entry(
    case: &mut Case,
    edit: &EntryEdit,
    actor: &Actor,
    reason: Option<&str>,
) -> Result<Entry> {
    require_records(case)?;
    check_reason_opt(reason)?;
    let Some(title) = &edit.title else {
        return Err(EngineError::Invalid("an entry needs a title".to_string()));
    };
    let at = now_iso();
    let kept = kept_reason(actor, case.format(), reason);
    // Checked before an id is taken, so a refused entry uses none.
    let draft = apply(&Stored::new(0, title.clone(), actor, &at), edit)?;
    let tx = case.conn_mut().transaction()?;
    let id = next_ids(&tx, 1)?[0];
    let stored = Stored {
        id,
        agent_reason: kept.map(str::to_string),
        ..draft
    };
    crate::annot::write_rows(&tx, INSERT_SQL, INSERT_ROW, &[stored.insert_values()])?;
    if let Some(reason) = kept {
        store_agent_reason(&tx, "ox.entry", &[id], reason)?;
    }
    record(&tx, actor, &at, stored.created())?;
    let entry = read_entry(&tx, id)?;
    tx.commit()?;
    Ok(entry)
}

/// Change entry `id` as `edit` says. An edit that changes nothing writes
/// nothing. An agent's edit of an entry not its own unreviewed one is
/// stored as an `entry_edit` proposal of the fields it changes, with
/// `reason` (ruling S6), and the entry is left as it is. `Refused` for a
/// deleted entry and for clearing a reviewed entry's time; `Invalid` for a
/// field that does not hold or a reason that is not 1 to `MAX_NOTE`
/// characters without a control character but line feed and tab;
/// `NotFound` for an unknown id.
pub fn edit_entry(
    case: &mut Case,
    id: i64,
    edit: &EntryEdit,
    actor: &Actor,
    reason: Option<&str>,
) -> Result<Outcome<Entry>> {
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
    let out = edit_entry_in(&tx, id, edit, &act)?;
    tx.commit()?;
    Ok(out)
}

/// `edit_entry` in the caller's transaction.
pub(crate) fn edit_entry_in(
    conn: &Connection,
    id: i64,
    edit: &EntryEdit,
    act: &Act<'_>,
) -> Result<Outcome<Entry>> {
    let (before, access) = entry_access(conn, id, act)?;
    let mut after = apply(&before, edit)?;
    if after == before {
        return read_entry(conn, id).map(Outcome::Applied);
    }
    if after.status == EntryStatus::Reviewed && after.time.is_none() {
        return Err(EngineError::Refused(format!(
            "E-{id} is reviewed and keeps a time; set it back to draft to clear it"
        )));
    }
    if access == Access::Propose {
        let (was, asked) = changed_fields(&edit_fields(&before), &edit_fields(&after));
        if was.is_empty() {
            // Only how the time was set would change; there is nothing to show.
            return read_entry(conn, id).map(Outcome::Applied);
        }
        let p = propose(
            conn,
            act,
            ProposalKind::EntryEdit,
            "entry",
            id,
            (was, asked),
        )?;
        return Ok(Outcome::Proposed(p));
    }
    let actor = act.actor;
    let at = act.at;
    after.modified_by = actor.label();
    after.modified_at = at.to_string();
    conn.execute(
        "UPDATE ox.entry SET \"time\" = ?, time_source = ?, title = ?, description = ?, \
         tactic = ?, technique_ids = ?, modified_by = ?, modified_at = ? WHERE id = ?",
        params![
            after.time,
            after.time_source,
            after.title,
            after.description,
            after.tactic,
            techniques_json(&after.technique_ids),
            after.modified_by,
            after.modified_at,
            id
        ],
    )?;
    // An agent's edit of its own unreviewed entry: the reason it gives now
    // explains the entry under review, and the history row carries it.
    if let Some(reason) = act.agent_reason() {
        store_agent_reason(conn, "ox.entry", &[id], reason)?;
        after.agent_reason = Some(reason.to_string());
    }
    record(conn, actor, at, change(id, "entry_edit", &before, &after))?;
    read_entry(conn, id).map(Outcome::Applied)
}

/// Set entry `id`'s status. Only an analyst does: an agent is `Refused`,
/// for its own entries too. `reviewed` is `Refused` for an entry with no
/// time (it needs one first); it records who reviewed it, which any other
/// status clears. Setting the status it has writes nothing.
pub fn set_entry_status(
    case: &mut Case,
    id: i64,
    status: EntryStatus,
    actor: &Actor,
) -> Result<Entry> {
    require_records(case)?;
    let at = now_iso();
    let tx = case.conn_mut().transaction()?;
    let before = changeable(&tx, id, actor)?;
    // Only after the owner check, so a refusal for someone else's entry names its owner.
    if actor.is_agent() {
        return Err(EngineError::Refused(
            "only an analyst sets an entry's status: an agent's entries stay unreviewed \
             until an analyst reviews them"
                .to_string(),
        ));
    }
    if before.status == status {
        return read_entry(&tx, id);
    }
    if status == EntryStatus::Reviewed && before.time.is_none() {
        return Err(EngineError::Refused(format!(
            "E-{id} needs a time before it can be reviewed"
        )));
    }
    let mut after = before.clone();
    after.status = status;
    (after.reviewed_by, after.reviewed_at) = if status == EntryStatus::Reviewed {
        (Some(actor.label()), Some(at.clone()))
    } else {
        (None, None)
    };
    after.modified_by = actor.label();
    after.modified_at = at.clone();
    tx.execute(
        "UPDATE ox.entry SET status = ?, reviewed_by = ?, reviewed_at = ?, modified_by = ?, \
         modified_at = ? WHERE id = ?",
        params![
            status.as_str(),
            after.reviewed_by,
            after.reviewed_at,
            after.modified_by,
            after.modified_at,
            id
        ],
    )?;
    record(&tx, actor, &at, change(id, "entry_status", &before, &after))?;
    let entry = read_entry(&tx, id)?;
    tx.commit()?;
    Ok(entry)
}

/// The record link tables an entry's links live in, by the kind each
/// `link` history row names.
const LINK_TABLES: [(&str, &str); 3] = [
    ("host", "ox.entry_host"),
    ("account", "ox.entry_account"),
    ("ioc", "ox.entry_ioc"),
];

/// Delete entry `id`: a tombstone. The entry is kept and flagged; its links
/// to host, account and IOC records are removed, each with its history row;
/// its evidence rows are kept with their snapshots, and a deleted entry
/// marks no row. An agent's delete of an entry not its own unreviewed one is
/// stored as an `entry_delete` proposal with `reason` (ruling S6).
/// `Refused` for an entry already deleted; `Invalid` for a reason as
/// `edit_entry`'s; `NotFound` for an unknown id.
pub fn delete_entry(
    case: &mut Case,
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
    let out = delete_entry_in(&tx, id, &act)?;
    tx.commit()?;
    Ok(out)
}

/// `delete_entry` in the caller's transaction.
pub(crate) fn delete_entry_in(conn: &Connection, id: i64, act: &Act<'_>) -> Result<Outcome<()>> {
    let (before, access) = entry_access(conn, id, act)?;
    if access == Access::Propose {
        let change = deleted_change(entry_version(conn, id)?.unwrap_or_default());
        let p = propose(conn, act, ProposalKind::EntryDelete, "entry", id, change)?;
        return Ok(Outcome::Proposed(p));
    }
    let (actor, at) = (act.actor, act.at);
    let mut history = Vec::new();
    let mut after = before.clone();
    after.deleted = true;
    after.modified_by = actor.label();
    after.modified_at = at.to_string();
    conn.execute(
        "UPDATE ox.entry SET deleted = true, modified_by = ?, modified_at = ? WHERE id = ?",
        params![after.modified_by, after.modified_at, id],
    )?;
    history.push(change(id, "entry_delete", &before, &after));
    for (kind, table) in LINK_TABLES {
        let links: Vec<(i64, String, String)> = conn
            .prepare(&format!(
                "SELECT record_id, linked_by, linked_at FROM {table} \
                 WHERE entry_id = ? ORDER BY record_id"
            ))?
            .query_map(params![id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<std::result::Result<_, _>>()?;
        conn.execute(
            &format!("DELETE FROM {table} WHERE entry_id = ?"),
            params![id],
        )?;
        for (record_id, linked_by, linked_at) in links {
            let target_id = if kind == "host" {
                host_link_id(id, record_id)
            } else {
                format!("entry_{kind}:{id}:{record_id}")
            };
            history.push(Change {
                target_kind: "link",
                target_id,
                action: "link_remove",
                before: Some(serde_json::json!({
                    "kind": kind, "entry_id": id, "record_id": record_id,
                    "linked_by": linked_by, "linked_at": linked_at,
                })),
                after: None,
            });
        }
    }
    record_all(conn, actor, at, history)?;
    Ok(Outcome::Applied(()))
}

/// A delete proposal's change of a target at `version` (`entry_version`,
/// `record_version`): `{"deleted": false, "version"}` to
/// `{"deleted": true}`. Any write to the target since makes the proposal
/// stale, so a delete is never applied to an item changed after the agent
/// saw it.
pub(crate) fn deleted_change(version: i64) -> (Map<String, Value>, Map<String, Value>) {
    let before = Map::from_iter([
        ("deleted".to_string(), Value::Bool(false)),
        ("version".to_string(), Value::from(version)),
    ]);
    let after = Map::from_iter([("deleted".to_string(), Value::Bool(true))]);
    (before, after)
}

/// Entry `id`'s version: the id of the latest history row of a write to
/// it, its evidence (`<entry>:<row>`) or its links (`entry_<kind>:<entry>:
/// <record>`). Every write to an entry writes such a row in its own
/// transaction and history ids only rise, so the version changes with every
/// write, whatever the clock says. `None` once it is deleted or when there
/// is none.
pub(crate) fn entry_version(conn: &Connection, id: i64) -> Result<Option<i64>> {
    match read_stored(conn, id) {
        Ok(stored) if !stored.deleted => {}
        Ok(_) | Err(EngineError::NotFound(_)) => return Ok(None),
        Err(e) => return Err(e),
    }
    let id = id.to_string();
    let version: i64 = conn.query_row(
        "SELECT coalesce(max(id), 0) FROM ox.history WHERE \
         (target_kind = 'entry' AND target_id = ?) \
         OR (target_kind = 'evidence' AND split_part(target_id, ':', 1) = ?) \
         OR (target_kind = 'link' AND split_part(target_id, ':', 2) = ?)",
        params![id, id, id],
        |r| r.get(0),
    )?;
    Ok(Some(version))
}

/// The history of a change to entry `id`.
fn change(id: i64, action: &'static str, before: &Stored, after: &Stored) -> Change<'static> {
    Change {
        target_kind: "entry",
        target_id: id.to_string(),
        action,
        before: Some(before.json()),
        after: Some(after.json()),
    }
}

/// Live entry `id` as the Timeline shows it. `NotFound` for an unknown or
/// deleted id, and in a case without the record tables.
pub fn entry(case: &Case, id: i64) -> Result<Entry> {
    let missing = || EngineError::NotFound(format!("no entry E-{id}"));
    if !has_records(case) {
        return Err(missing());
    }
    let (stored, derived) = read_full(case.conn(), id)?;
    if stored.deleted {
        return Err(missing());
    }
    Ok(shown(stored, derived, &stored_zone(case.conn())?))
}

/// Up to `limit` live entries from `offset` that `q` selects, in the
/// Timeline's order: by time, the undated after every dated one, then by
/// id. A case without the record tables has none. `Invalid` for a tactic
/// not in `TACTICS`, a text or host over 1,000 characters, a `limit` of 0
/// or over `MAX_LIMIT`, or an `offset` past `i64::MAX`.
pub fn entries(case: &Case, q: &EntryQuery, limit: u32, offset: u64) -> Result<Listing<Entry>> {
    check_limit(limit)?;
    check_offset(offset)?;
    let mut filters: Vec<String> = Vec::new();
    let mut params: Vec<SqlValue> = Vec::new();
    if !q.status.is_empty() {
        filters.push(format!(
            "e.status IN ({})",
            vec!["?"; q.status.len()].join(", ")
        ));
        params.extend(q.status.iter().map(|s| SqlValue::Text(s.as_str().into())));
    }
    if let Some(host) = &q.host {
        check_filter("host", host)?;
        filters.push(
            "EXISTS (SELECT 1 FROM ox.entry_host l JOIN ox.host h ON h.id = l.record_id \
             WHERE l.entry_id = e.id AND NOT h.deleted AND lower(h.name) = lower(?))"
                .to_string(),
        );
        params.push(SqlValue::Text(host.clone()));
    }
    if let Some(tactic) = &q.tactic {
        check_tactic(tactic)?;
        filters.push("e.tactic = ?".to_string());
        params.push(SqlValue::Text(tactic.clone()));
    }
    if let Some(text) = &q.text {
        check_filter("text", text)?;
        filters.push(
            "(contains(lower(e.title), lower(?)) OR contains(lower(e.description), lower(?)))"
                .to_string(),
        );
        params.push(SqlValue::Text(text.clone()));
        params.push(SqlValue::Text(text.clone()));
    }
    if let Some(row) = q.row {
        filters.push(
            "EXISTS (SELECT 1 FROM ox.evidence ev WHERE ev.entry_id = e.id AND ev.row_id = ?)"
                .to_string(),
        );
        params.push(SqlValue::BigInt(row));
    }
    if !has_records(case) {
        return Ok(Listing {
            items: Vec::new(),
            truncated: false,
        });
    }
    list_entries(
        case,
        filters,
        params,
        q.order.unwrap_or_default(),
        limit,
        offset,
    )
}

/// Up to `limit` live entries from `offset` that every one of `filters`
/// (SQL over `ox.entry e`, its values in `params`) selects, in `order`. The caller has checked the case has the record
/// tables, `limit` and `offset`.
pub(super) fn list_entries(
    case: &Case,
    mut filters: Vec<String>,
    mut params: Vec<SqlValue>,
    order: EntryOrder,
    limit: u32,
    offset: u64,
) -> Result<Listing<Entry>> {
    filters.insert(0, "NOT e.deleted".to_string());
    params.push(SqlValue::BigInt(fetch_limit(limit)));
    params.push(SqlValue::UBigInt(offset));
    let raw: Vec<RawEntry> = case
        .conn()
        .prepare(&format!(
            "{ENTRY_SELECT} WHERE {} ORDER BY {} LIMIT ? OFFSET ?",
            filters.join(" AND "),
            order.sql()
        ))?
        .query_map(params_from_iter(params), raw_entry)?
        .collect::<std::result::Result<_, _>>()?;
    let zone = stored_zone(case.conn())?;
    let items = raw
        .into_iter()
        .map(|raw| decode(raw).map(|(s, d)| shown(s, d, &zone)))
        .collect::<Result<Vec<_>>>()?;
    Ok(Listing::from_fetched(items, limit))
}

fn check_filter(what: &str, text: &str) -> Result<()> {
    let n = text.chars().count();
    if n > MAX_FILTER {
        return Err(EngineError::Invalid(format!(
            "a Timeline {what} filter is at most {MAX_FILTER} characters, not {n}"
        )));
    }
    Ok(())
}
