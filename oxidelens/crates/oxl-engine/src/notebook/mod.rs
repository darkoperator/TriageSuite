//! The notebook: saved SQL queries. Two sets are listed together, the
//! triage starter set shipped with the engine first, then the case's own
//! (`ox.notebook_query`) by position.
//!
//! **The starter set** (ruling Q2) is one file per query under
//! `notebook/starter/`, compiled in (`starter.rs`). Each Needs-attention
//! check is one of them, `<nn>-<id>.sql`; the rest are the inventory, the
//! intact-evidence and hunting queries of `docs/DuckDB.md` and Takajo's
//! stacks (ruling Q7). A file starts with header comment lines:
//!
//! - `-- title: …`;
//! - `-- check: <id>`, only on a check;
//! - `-- needs: <relation>[, <relation>]`, the relations it reads, when it
//!   reads any outside `ox`; a check whose relations the case lacks is
//!   `not_run`, naming them;
//! - `-- params: [name] …`, the placeholders it uses, when it uses any;
//! - `-- columns: <name>[, <name>]`, only on a check: **its result columns,
//!   in order**. This line is how a check documents what its rows carry; the
//!   check's Rust function reads its findings from those columns by name,
//!   and `tests/notebook.rs` holds each check's result to its line;
//! - any other comment lines, which are the query's description.
//!
//! A starter query's `sql` is the whole file, header included (comments
//! never reach DuckDB: the parse gate runs DuckDB's re-rendering of the one
//! SELECT), so a copy keeps its documentation. The starter set is read-only
//! for everyone (ruling Q5): its queries have no id, so no call here can
//! name one; "Copy to this case" is `notebook_add` of its text.
//!
//! **The case set** holds the analyst's and the agent's own queries. An
//! agent may list, show, run and add; what it adds is marked `agent` and
//! keeps its label. Renaming, reordering, editing and removing are an
//! analyst's alone, whoever added the query (ruling Q5, D20). A query is
//! stored as text and never run on the way in; it runs only through the
//! SQL path, with every check that path makes. Every change writes a
//! history row (`notebook_query`). Removal is soft, so the history row that
//! removed a query still has its before.
//!
//! **Placeholders** (ruling Q6) are `fill.rs`'s. **Files** (export and
//! import) are `file.rs`'s.

mod file;
mod fill;
mod starter;

pub use file::{
    notebook_export, notebook_import, ImportReport, ImportSkip, MAX_NOTEBOOK_FILE_BYTES,
};
pub use fill::{fill, params_of};
pub(crate) use starter::manifest_tools;
pub use starter::{starter, starter_header, StarterHeader};

use crate::actor::Actor;
use crate::annot::{record, Change};
use crate::case::{Case, CASE_FORMAT, FORMAT_4};
use crate::error::{EngineError, Result};
use crate::query::SQL_TEXT_MAX;
use crate::time::now_iso;
use duckdb::{params, Connection};

/// The most characters of a notebook query's title.
pub const MAX_NOTEBOOK_TITLE: usize = 200;
/// The most characters of a notebook query's description.
pub const MAX_NOTEBOOK_DESCRIPTION: usize = 10_000;
/// The most queries a case's notebook holds, and an import file carries.
/// One bound for both, so a whole notebook always exports to one file an
/// import takes, and the case set is always one listing.
pub const MAX_NOTEBOOK_QUERIES: usize = 500;

/// Which set a notebook query belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum NotebookSet {
    /// Shipped with the engine; read-only.
    Starter,
    /// The case's own.
    Case,
}

/// One notebook query, of either set.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct NotebookQuery {
    /// The case query's id; `None` for a starter query.
    pub id: Option<i64>,
    pub set: NotebookSet,
    /// `starter:<file stem>` or `case:<id>`: unique across both sets.
    pub key: String,
    pub title: String,
    pub sql: String,
    pub description: String,
    /// The placeholders the text uses, each once, in order (`params_of`).
    pub params: Vec<String>,
    /// The Needs-attention check a starter query is; `None` otherwise.
    pub check: Option<String>,
    /// The relations a starter query reads (`-- needs:`); empty for a case
    /// query.
    pub needs: Vec<String>,
    /// An agent added it: shown as "added by agent: <name>".
    pub agent: bool,
    /// Who added it (actor label); `None` for a starter query.
    pub created_by: Option<String>,
    /// A ready-made stack: a starter query whose header says `-- kind:
    /// stack` (Takajo's stacks), which the Stack tab lists as a button.
    /// Always false for a case query.
    pub stack: bool,
}

/// The starter set, then the case's queries that are not removed, by
/// position (then id). A case below format 4, opened read-only, has only
/// the starter set.
pub fn notebook_list(case: &Case) -> Result<Vec<NotebookQuery>> {
    let mut out = starter();
    if case.format() < FORMAT_4 {
        return Ok(out);
    }
    out.extend(live(case.conn())?.into_iter().map(Stored::query));
    Ok(out)
}

/// Add a query to the case's notebook, after the last; its id. Any actor:
/// what an agent adds is marked `agent`. History `notebook_add`.
///
/// `Invalid` for a title that is not 1 to `MAX_NOTEBOOK_TITLE` characters
/// or holds a control character, SQL that is blank or over `SQL_TEXT_MAX`
/// characters, or a description over `MAX_NOTEBOOK_DESCRIPTION` characters
/// or holding a control character other than a line break or tab.
/// `Refused` when the notebook already holds `MAX_NOTEBOOK_QUERIES`, and for
/// a case opened read-only. The SQL is kept as text, not run or checked.
pub fn notebook_add(
    case: &mut Case,
    actor: &Actor,
    title: &str,
    sql: &str,
    description: &str,
) -> Result<i64> {
    check_title(title)?;
    check_sql(sql)?;
    check_description(description)?;
    check_writable(case)?;
    let at = now_iso();
    let tx = case.conn_mut().transaction()?;
    if live_count(&tx)? >= MAX_NOTEBOOK_QUERIES {
        return Err(full());
    }
    let stored = insert(&tx, actor, &at, title, sql, description)?;
    record(&tx, actor, &at, change(&stored, "notebook_add", None))?;
    tx.commit()?;
    Ok(stored.id)
}

/// Change a case query's title, SQL or description; each `None` is left as
/// it is. An analyst's alone. History `notebook_edit`.
///
/// `Refused` for an agent, whoever added the query, and for a case opened
/// read-only; `NotFound` for an id the notebook does not have (or no longer
/// has); `Invalid` when all three are `None`, and for a value `notebook_add`
/// would refuse.
pub fn notebook_edit(
    case: &mut Case,
    actor: &Actor,
    id: i64,
    title: Option<String>,
    sql: Option<String>,
    description: Option<String>,
) -> Result<()> {
    analyst_only(actor, "renaming or editing a notebook query")?;
    if title.is_none() && sql.is_none() && description.is_none() {
        return Err(EngineError::Invalid(
            "nothing to change: give a title, SQL or description".to_string(),
        ));
    }
    if let Some(title) = &title {
        check_title(title)?;
    }
    if let Some(sql) = &sql {
        check_sql(sql)?;
    }
    if let Some(description) = &description {
        check_description(description)?;
    }
    check_writable(case)?;
    let tx = case.conn_mut().transaction()?;
    let before = live_one(&tx, id)?;
    let after = Stored {
        title: title.unwrap_or_else(|| before.title.clone()),
        sql: sql.unwrap_or_else(|| before.sql.clone()),
        description: description.unwrap_or_else(|| before.description.clone()),
        ..before.clone()
    };
    tx.execute(
        "UPDATE ox.notebook_query SET title = ?, sql = ?, description = ? WHERE id = ?",
        params![after.title, after.sql, after.description, id],
    )?;
    record(
        &tx,
        actor,
        &now_iso(),
        change(&after, "notebook_edit", Some(&before)),
    )?;
    tx.commit()?;
    Ok(())
}

/// Move a case query to `position` among the queries not removed, counted
/// from 0; the rest keep their order around it. An analyst's alone. History
/// `notebook_move`, with the query's position before and after.
///
/// `Refused` for an agent and for a case opened read-only; `NotFound` for
/// an id the notebook does not have; `Invalid` for a position past the
/// last.
pub fn notebook_move(case: &mut Case, actor: &Actor, id: i64, position: u32) -> Result<()> {
    analyst_only(actor, "reordering the notebook")?;
    check_writable(case)?;
    let tx = case.conn_mut().transaction()?;
    let mut order = live(&tx)?;
    let Some(from) = order.iter().position(|q| q.id == id) else {
        return Err(not_found(id));
    };
    let to = position as usize;
    if to >= order.len() {
        return Err(EngineError::Invalid(format!(
            "position {position} is past the last, {}",
            order.len() - 1
        )));
    }
    let moving = order.remove(from);
    order.insert(to, moving);
    let mut before = None;
    let mut after = None;
    for (index, query) in order.iter().enumerate() {
        // At most MAX_NOTEBOOK_QUERIES, so every index fits.
        let new_position = i32::try_from(index).unwrap_or(i32::MAX);
        if query.position != new_position {
            tx.execute(
                "UPDATE ox.notebook_query SET position = ? WHERE id = ?",
                params![new_position, query.id],
            )?;
        }
        if query.id == id {
            before = Some(query.clone());
            after = Some(Stored {
                position: new_position,
                ..query.clone()
            });
        }
    }
    let (Some(before), Some(after)) = (before, after) else {
        return Err(not_found(id));
    };
    record(
        &tx,
        actor,
        &now_iso(),
        change(&after, "notebook_move", Some(&before)),
    )?;
    tx.commit()?;
    Ok(())
}

/// Remove a case query; its row is kept, marked removed. An analyst's
/// alone. History `notebook_remove`.
///
/// `Refused` for an agent and for a case opened read-only; `NotFound` for
/// an id the notebook does not have (or no longer has).
pub fn notebook_remove(case: &mut Case, actor: &Actor, id: i64) -> Result<()> {
    analyst_only(actor, "removing a notebook query")?;
    check_writable(case)?;
    let tx = case.conn_mut().transaction()?;
    let before = live_one(&tx, id)?;
    tx.execute(
        "UPDATE ox.notebook_query SET removed = true WHERE id = ?",
        params![id],
    )?;
    let after = Stored {
        removed: true,
        ..before.clone()
    };
    record(
        &tx,
        actor,
        &now_iso(),
        change(&after, "notebook_remove", Some(&before)),
    )?;
    tx.commit()?;
    Ok(())
}

/// `Refused` for an agent: the rule of ruling Q5 (D20), named.
fn analyst_only(actor: &Actor, what: &str) -> Result<()> {
    if actor.is_agent() {
        return Err(EngineError::Refused(format!(
            "{what} is an analyst's alone (rule D20): an agent may list, show, run and add \
             notebook queries, but not rename, reorder, edit or remove them"
        )));
    }
    Ok(())
}

/// `Refused` for a case below the current format, opened read-only.
fn check_writable(case: &Case) -> Result<()> {
    if case.format() < CASE_FORMAT {
        return Err(EngineError::Refused(format!(
            "the case is format {}, opened read-only; open it to change it, which upgrades \
             it to format {CASE_FORMAT}",
            case.format()
        )));
    }
    Ok(())
}

pub(crate) fn check_title(title: &str) -> Result<()> {
    let length = title.chars().count();
    if !(1..=MAX_NOTEBOOK_TITLE).contains(&length) {
        return Err(EngineError::Invalid(format!(
            "a notebook title is 1 to {MAX_NOTEBOOK_TITLE} characters, not {length}"
        )));
    }
    if title.chars().any(char::is_control) {
        return Err(EngineError::Invalid(
            "a notebook title holds no control characters".to_string(),
        ));
    }
    Ok(())
}

pub(crate) fn check_sql(sql: &str) -> Result<()> {
    if sql.trim().is_empty() {
        return Err(EngineError::Invalid(
            "a notebook query needs its SQL".to_string(),
        ));
    }
    let length = sql.chars().count();
    if length > SQL_TEXT_MAX {
        return Err(EngineError::Invalid(format!(
            "a notebook query is at most {SQL_TEXT_MAX} characters of SQL, not {length}"
        )));
    }
    Ok(())
}

pub(crate) fn check_description(description: &str) -> Result<()> {
    let length = description.chars().count();
    if length > MAX_NOTEBOOK_DESCRIPTION {
        return Err(EngineError::Invalid(format!(
            "a notebook description is at most {MAX_NOTEBOOK_DESCRIPTION} characters, not \
             {length}"
        )));
    }
    if description
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    {
        return Err(EngineError::Invalid(
            "a notebook description holds no control characters but line breaks and tabs"
                .to_string(),
        ));
    }
    Ok(())
}

/// `Refused`: the notebook is full.
pub(crate) fn full() -> EngineError {
    EngineError::Refused(format!(
        "the notebook holds at most {MAX_NOTEBOOK_QUERIES} queries; remove one to add another"
    ))
}

fn not_found(id: i64) -> EngineError {
    EngineError::NotFound(format!("the notebook has no query {id}"))
}

/// A row of `ox.notebook_query`.
#[derive(Debug, Clone)]
pub(crate) struct Stored {
    pub(crate) id: i64,
    pub(crate) title: String,
    pub(crate) sql: String,
    pub(crate) description: String,
    position: i32,
    created_by: String,
    agent: bool,
    created_at: String,
    removed: bool,
}

impl Stored {
    fn query(self) -> NotebookQuery {
        NotebookQuery {
            id: Some(self.id),
            set: NotebookSet::Case,
            key: format!("case:{}", self.id),
            params: params_of(&self.sql),
            title: self.title,
            sql: self.sql,
            description: self.description,
            check: None,
            needs: Vec::new(),
            agent: self.agent,
            created_by: Some(self.created_by),
            stack: false,
        }
    }

    /// The query as its history rows record it.
    fn json(&self) -> serde_json::Value {
        serde_json::json!({
            "id": self.id, "title": self.title, "sql": self.sql,
            "description": self.description, "position": self.position,
            "created_by": self.created_by, "agent": self.agent,
            "created_at": self.created_at, "removed": self.removed,
        })
    }
}

/// The history entry for a change that left query `after` as it is.
pub(crate) fn change<'a>(after: &Stored, action: &'a str, before: Option<&Stored>) -> Change<'a> {
    Change {
        target_kind: "notebook_query",
        target_id: after.id.to_string(),
        action,
        before: before.map(Stored::json),
        after: Some(after.json()),
    }
}

/// How many queries the notebook holds, removed ones not counted.
pub(crate) fn live_count(conn: &Connection) -> Result<usize> {
    let n: i64 = conn.query_row(
        "SELECT count(*) FROM ox.notebook_query WHERE NOT removed",
        [],
        |r| r.get(0),
    )?;
    Ok(usize::try_from(n).unwrap_or(usize::MAX))
}

/// Add one query after the last, in the caller's transaction.
pub(crate) fn insert(
    conn: &Connection,
    actor: &Actor,
    at: &str,
    title: &str,
    sql: &str,
    description: &str,
) -> Result<Stored> {
    let (id, position): (i64, i32) = conn.query_row(
        "INSERT INTO ox.notebook_query \
         (id, title, sql, description, position, created_by, agent, created_at, removed) \
         SELECT nextval('ox.notebook_seq'), ?, ?, ?, \
                coalesce((SELECT max(position) + 1 FROM ox.notebook_query WHERE NOT removed), 0), \
                ?, ?, ?, false \
         RETURNING id, position",
        params![title, sql, description, actor.label(), actor.is_agent(), at],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    Ok(Stored {
        id,
        title: title.to_string(),
        sql: sql.to_string(),
        description: description.to_string(),
        position,
        created_by: actor.label(),
        agent: actor.is_agent(),
        created_at: at.to_string(),
        removed: false,
    })
}

const COLUMNS: &str =
    "id, title, sql, description, position, created_by, agent, created_at, removed";

fn row(r: &duckdb::Row<'_>) -> duckdb::Result<Stored> {
    Ok(Stored {
        id: r.get(0)?,
        title: r.get(1)?,
        sql: r.get(2)?,
        description: r.get(3)?,
        position: r.get(4)?,
        created_by: r.get(5)?,
        agent: r.get(6)?,
        created_at: r.get(7)?,
        removed: r.get(8)?,
    })
}

/// The queries not removed, by position then id: at most
/// `MAX_NOTEBOOK_QUERIES`, which every add and import holds the notebook
/// to, so one more is read only to see that a case holds more than the
/// engine ever writes (`Internal`).
pub(crate) fn live(conn: &Connection) -> Result<Vec<Stored>> {
    let cap = i64::try_from(MAX_NOTEBOOK_QUERIES).unwrap_or(i64::MAX);
    let rows: Vec<Stored> = conn
        .prepare(&format!(
            "SELECT {COLUMNS} FROM ox.notebook_query WHERE NOT removed \
             ORDER BY position, id LIMIT ?"
        ))?
        .query_map(params![cap + 1], row)?
        .collect::<std::result::Result<_, _>>()?;
    if rows.len() > MAX_NOTEBOOK_QUERIES {
        return Err(EngineError::Internal(format!(
            "the notebook holds more than {MAX_NOTEBOOK_QUERIES} queries, which the engine \
             never writes"
        )));
    }
    Ok(rows)
}

/// Query `id` if the notebook has it and it is not removed.
fn live_one(conn: &Connection, id: i64) -> Result<Stored> {
    conn.query_row(
        &format!("SELECT {COLUMNS} FROM ox.notebook_query WHERE id = ? AND NOT removed"),
        params![id],
        row,
    )
    .map_err(|e| match e {
        duckdb::Error::QueryReturnedNoRows => not_found(id),
        other => other.into(),
    })
}
