//! The schema the app's SQL tab completes from (ruling R-11e): the
//! relation views and the case's own tables of a case this process holds
//! open, bounded like the Overview at `MAX_LIMIT` relations, and read
//! without scanning a view.
//!
//! `describe` and `describe_on` count every view with `count(*)`, which on a
//! large case scans every relation. Here a relation's views carry the
//! stored count of its active datasets (`ox.source_dataset.rows`, summed
//! as the left pane's Datasets list sums them, `catalog::relations`, read
//! here without the hosts that list also gathers), and only the case's own
//! tables are counted. Each view's columns are the
//! ones DuckDB says it has, its companions and the engine's columns
//! included.

use super::{Described, DescribedColumn};
use crate::case::Case;
use crate::catalog::{self, Names, RelationInfo};
use crate::error::Result;
use crate::query::MAX_LIMIT;
use duckdb::{params, Connection};
use triage_core::output::duckdb::sql::quote_ident;

/// What `describe_case` answers: the first relations by name, with their
/// views, then the case's own tables and views; how many relations the
/// case has; and whether some were left out.
#[derive(Debug, Clone, serde::Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct DescribedCase {
    /// Each kept relation's view `main."<name>"` and its all-text view
    /// `main."raw_<name>"` (whichever exist), by relation name, then every
    /// table and view of schema `ox`.
    pub items: Vec<Described>,
    /// Relations the case has, kept or not.
    pub total: u64,
    /// More relations exist than `items` describes.
    pub truncated: bool,
}

/// The relation views of the case's first `MAX_LIMIT` relations by name,
/// and the case's own tables and views, as the SQL tab completes from
/// them. A relation's views carry its stored active row count, not a count
/// of the view; a case table is counted, a case view is not (`rows`
/// `None`). A relation with no active dataset has no views and no entry.
pub fn describe_case(case: &Case) -> Result<DescribedCase> {
    describe_case_within(case, usize::try_from(MAX_LIMIT).unwrap_or(usize::MAX))
}

/// `describe_case` with at most `limit` relations in place of
/// `MAX_LIMIT`: a test cuts a small case. Built only with `test-support`.
#[cfg(feature = "test-support")]
pub fn describe_case_bounded(case: &Case, limit: usize) -> Result<DescribedCase> {
    describe_case_within(case, limit)
}

fn describe_case_within(case: &Case, limit: usize) -> Result<DescribedCase> {
    let conn = case.conn();
    let total: i64 = conn.query_row("SELECT count(*) FROM ox.relation", [], |r| r.get(0))?;
    let total = u64::try_from(total).unwrap_or_default();
    let relations = first_relations(case, limit)?;
    let truncated = total > relations.len() as u64;
    let mut items = Vec::new();
    let mut view = conn.prepare(
        "SELECT comment FROM duckdb_views() \
         WHERE database_name = current_database() AND schema_name = 'main' \
           AND NOT internal AND view_name = ?",
    )?;
    for relation in &relations {
        for name in [relation.name.clone(), format!("raw_{}", relation.name)] {
            let comment: Option<Option<String>> = view
                .query_map(params![name], |r| r.get(0))?
                .next()
                .transpose()?;
            let Some(comment) = comment else {
                continue;
            };
            items.push(Described {
                columns: columns_of(conn, "main", &name)?,
                schema: "main".to_string(),
                name,
                kind: "view".to_string(),
                comment: non_empty(comment),
                rows: Some(relation.rows),
            });
        }
    }
    let own: Vec<(String, String, Option<String>)> = conn
        .prepare(
            "SELECT table_name, 'table', comment FROM duckdb_tables() \
             WHERE database_name = current_database() AND schema_name = 'ox' \
             UNION ALL \
             SELECT view_name, 'view', comment FROM duckdb_views() \
             WHERE database_name = current_database() AND schema_name = 'ox' AND NOT internal \
             ORDER BY 1",
        )?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<std::result::Result<_, _>>()?;
    for (name, kind, comment) in own {
        let rows = if kind == "table" {
            let n: i64 = conn.query_row(
                &format!("SELECT count(*) FROM ox.{}", quote_ident(&name)),
                [],
                |r| r.get(0),
            )?;
            u64::try_from(n).ok()
        } else {
            None
        };
        items.push(Described {
            columns: columns_of(conn, "ox", &name)?,
            schema: "ox".to_string(),
            name,
            kind,
            comment: non_empty(comment),
            rows,
        });
    }
    Ok(DescribedCase {
        items,
        total,
        truncated,
    })
}

/// The first `limit` relations by name, with their stored counts: only
/// those are read, as `subjects_first` reads them.
fn first_relations(case: &Case, limit: usize) -> Result<Vec<RelationInfo>> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let offset = i64::try_from(limit - 1).unwrap_or(i64::MAX);
    let last: Option<String> = case
        .conn()
        .prepare("SELECT name FROM ox.relation ORDER BY name LIMIT 1 OFFSET ?")?
        .query_map(params![offset], |r| r.get(0))?
        .next()
        .transpose()?;
    // Only the names and stored counts are used: no relation's hosts are
    // read, however many it has.
    let which = match &last {
        None => Names::All,
        Some(last) => Names::UpTo(last),
    };
    catalog::relations_without_hosts(case.conn(), which)
}

fn columns_of(conn: &Connection, schema: &str, name: &str) -> Result<Vec<DescribedColumn>> {
    let mut stmt = conn.prepare(
        "SELECT column_name, data_type, comment FROM duckdb_columns() \
         WHERE database_name = current_database() AND schema_name = ? AND table_name = ? \
         ORDER BY column_index",
    )?;
    let rows = stmt.query_map(params![schema, name], |r| {
        Ok(DescribedColumn {
            name: r.get(0)?,
            sql_type: r.get(1)?,
            comment: non_empty(r.get(2)?),
        })
    })?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

fn non_empty(text: Option<String>) -> Option<String> {
    text.filter(|t| !t.is_empty())
}
