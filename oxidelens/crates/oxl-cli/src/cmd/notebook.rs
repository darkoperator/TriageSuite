//! The notebook commands. A query is named by its key, `starter:<name>` or
//! `case:<id>`. The rules (who may rename, move, edit or remove, the
//! placeholders, the caps) are the engine's; this file turns arguments into
//! engine calls and the replies into JSON.
//!
//! What came from the case goes inside the `untrusted` wrapper: a query's
//! title, SQL and description, the placeholders it names, who added it, and
//! a run's cell text. An agent can add any of these, and the starter set's
//! text rides in the same place so a reader treats both alike. Keys, ids,
//! the set, the `agent` flag and the check id are the tool's own and stay
//! outside.

use super::read::text_arg;
use super::{Ctx, Reply};
use crate::args::PageArgs;
use crate::envelope::wrap;
use oxl_engine::{EngineError, NotebookQuery, Result, MAX_LIMIT};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

/// The query a key names.
enum Key {
    Starter,
    Case(i64),
}

fn parse_key(text: &str) -> Result<Key> {
    let bad = || {
        EngineError::Invalid(format!(
            "{text:?} is not a notebook key: use starter:<name> or case:<id>"
        ))
    };
    if text.strip_prefix("starter:").is_some_and(|n| !n.is_empty()) {
        return Ok(Key::Starter);
    }
    let id = text.strip_prefix("case:").ok_or_else(bad)?;
    // Digits only, so `case:+1` and `case: 1` are not keys.
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    id.parse().map(Key::Case).map_err(|_| bad())
}

/// The id of the case query `key` names, for a change. The starter set has
/// no id: it is read-only for everyone (rule Q5), so a change to it ends here.
fn case_id(key: &str, what: &str) -> Result<i64> {
    match parse_key(key)? {
        Key::Case(id) => Ok(id),
        Key::Starter => Err(EngineError::Refused(format!(
            "{what}: the starter set is read-only for everyone (rule Q5); \
             `notebook add` makes an editable copy in this case"
        ))),
    }
}

/// The query `key` names, from the starter set or the case's own.
fn find(queries: Vec<NotebookQuery>, key: &str) -> Result<NotebookQuery> {
    let want = match parse_key(key)? {
        // A starter key is matched as written: its stem is a file name.
        Key::Starter => key.to_string(),
        Key::Case(id) => format!("case:{id}"),
    };
    queries
        .into_iter()
        .find(|q| q.key == want)
        .ok_or_else(|| EngineError::NotFound(format!("the notebook has no query {key}")))
}

/// What the tool says about a query, outside the wrapper.
fn facts(q: &NotebookQuery) -> Value {
    json!({"key": q.key, "id": q.id, "set": q.set, "agent": q.agent, "check": q.check})
}

/// What the case's text says about a query; `full` adds the SQL and the
/// description.
fn texts(q: &NotebookQuery, full: bool) -> Value {
    let mut v = json!({
        "key": q.key,
        "title": q.title,
        "params": q.params,
        "needs": q.needs,
        "created_by": q.created_by,
    });
    if full {
        v["sql"] = json!(q.sql);
        v["description"] = json!(q.description);
    }
    v
}

pub fn list(ctx: &Ctx, page: &PageArgs) -> Result<Reply> {
    if page.limit > MAX_LIMIT {
        return Err(EngineError::Invalid(format!(
            "--limit is at most {MAX_LIMIT}, not {}",
            page.limit
        )));
    }
    let all = oxl_engine::notebook_list(&ctx.read_case()?)?;
    let total = all.len();
    let offset = usize::try_from(page.offset).unwrap_or(usize::MAX);
    let shown: Vec<&NotebookQuery> = all.iter().skip(offset).take(page.limit as usize).collect();
    Ok(Reply {
        data: json!({
            "total": total,
            "queries": shown.iter().map(|q| facts(q)).collect::<Vec<_>>(),
            "untrusted": wrap(&json!({
                "queries": shown.iter().map(|q| texts(q, false)).collect::<Vec<_>>(),
            })),
        }),
        truncated: offset.saturating_add(shown.len()) < total,
    })
}

pub fn show(ctx: &Ctx, key: &str) -> Result<Reply> {
    let q = find(oxl_engine::notebook_list(&ctx.read_case()?)?, key)?;
    let mut data = facts(&q);
    data["untrusted"] = json!(wrap(&texts(&q, true)));
    Ok(Reply::new(data))
}

pub fn add(ctx: &Ctx, title: &str, sql: &str, description: &str) -> Result<Reply> {
    let (sql, description) = (text_arg(sql)?, text_arg(description)?);
    let mut case = ctx.open_case()?;
    let id = oxl_engine::notebook_add(&mut case, &ctx.actor, title, &sql, &description)?;
    Ok(Reply::new(json!({"id": id, "key": format!("case:{id}")})))
}

pub fn edit(
    ctx: &Ctx,
    key: &str,
    title: Option<&str>,
    sql: Option<&str>,
    description: Option<&str>,
) -> Result<Reply> {
    let id = case_id(key, "editing a notebook query")?;
    let sql = sql.map(text_arg).transpose()?;
    let description = description.map(text_arg).transpose()?;
    let mut case = ctx.open_case()?;
    let title = title.map(str::to_string);
    oxl_engine::notebook_edit(&mut case, &ctx.actor, id, title, sql, description)?;
    Ok(Reply::new(json!({"id": id, "key": format!("case:{id}")})))
}

pub fn move_to(ctx: &Ctx, key: &str, position: u32) -> Result<Reply> {
    let id = case_id(key, "reordering the notebook")?;
    let mut case = ctx.open_case()?;
    oxl_engine::notebook_move(&mut case, &ctx.actor, id, position)?;
    Ok(Reply::new(json!({"id": id, "position": position})))
}

pub fn remove(ctx: &Ctx, key: &str) -> Result<Reply> {
    let id = case_id(key, "removing a notebook query")?;
    let mut case = ctx.open_case()?;
    oxl_engine::notebook_remove(&mut case, &ctx.actor, id)?;
    Ok(Reply::new(json!({"id": id})))
}

pub fn export(ctx: &Ctx, path: &Path) -> Result<Reply> {
    let case = ctx.read_case()?;
    // The guard keeps the case's sources from changing between the export's
    // two looks at `path`. This process loads nothing while it runs and no
    // other process may load into a case it holds, so there is nothing to
    // keep still: a guard that does nothing.
    let queries = oxl_engine::notebook_export(&case, path, |_| Ok(()))?;
    Ok(Reply::new(json!({
        "queries": queries,
        "untrusted": wrap(&json!({"path": path.to_string_lossy()})),
    })))
}

pub fn import(ctx: &Ctx, path: &Path) -> Result<Reply> {
    let mut case = ctx.open_case()?;
    let report = oxl_engine::notebook_import(&mut case, &ctx.actor, path)?;
    // A skip's reason can quote the file's own text.
    let skipped: Vec<Value> = report
        .skipped
        .iter()
        .map(|s| json!({"index": s.index, "reason": s.reason}))
        .collect();
    Ok(Reply::new(json!({
        "added": report.added,
        "skipped": skipped.len(),
        "untrusted": wrap(&json!({"skipped": skipped})),
    })))
}

/// `name=value` pairs as a map. A name given twice is a mistake, not a
/// choice between two values.
fn param_map(params: &[String]) -> Result<BTreeMap<String, String>> {
    let mut values = BTreeMap::new();
    for text in params {
        let (name, value) = text.split_once('=').ok_or_else(|| {
            EngineError::Invalid(format!(
                "--param {text:?} is not name=value (for [name] in the query)"
            ))
        })?;
        if values.insert(name.to_string(), value.to_string()).is_some() {
            return Err(EngineError::Invalid(format!(
                "--param {name} is given more than once"
            )));
        }
    }
    Ok(values)
}

/// Fill the query's placeholders and run it through the locked SQL path, as
/// `query` does. No `Case` is held while it runs: `query_sql_within` takes
/// its own locked connection to the file.
pub fn run(
    ctx: &Ctx,
    key: &str,
    params: &[String],
    timeout_seconds: u64,
    page: &PageArgs,
) -> Result<Reply> {
    let values = param_map(params)?;
    let sql = {
        let query = find(oxl_engine::notebook_list(&ctx.read_case()?)?, key)?;
        oxl_engine::fill(&query.sql, &values)?
    };
    let r = oxl_engine::query_sql_within(
        ctx.case_path()?,
        &sql,
        page.limit,
        page.offset,
        Duration::from_secs(timeout_seconds),
    )?;
    Ok(Reply {
        data: json!({
            "rows_returned": r.rows.len(),
            "cells_clipped": r.cells_clipped,
            "untrusted": wrap(&json!({"columns": r.columns, "types": r.types, "rows": r.rows})),
        }),
        truncated: r.truncated,
    })
}
