//! The time pivot and the merged row list.
//!
//! `around` counts what happened on one host in a window around a moment,
//! in every relation that has a host and a time. `merged_rows` lists the
//! rows of such a window, or of a find, across every relation at once, in
//! time order, each with a one-line summary: the rows a pivot opens.
//!
//! The merged list is ordered and paged by one query: each relation
//! contributes a self-contained part with the same columns (row id,
//! relation, time), the parts are joined with `UNION ALL`, and the union is
//! ordered and paged in SQL, so a page never holds more than it shows. What
//! a row shows besides (host, summary, mark) is then read for the rows of
//! the page alone, from each relation the page has rows of: working it out
//! for every row of the pivot before paging cost several times the paging.

use super::fan::in_order;
use super::find::{
    cap_of, capped_ids, cells_sql, resolved, targets, unordered, FindRequest, FIND_BREAKDOWN_CAP,
};
use super::group::{as_count, primary_time_semantics, typed_primary_time};
use super::page::{mark_sql, read_mark};
use super::{
    check_offset, resolve_hosts, scope_of, subjects, GridQuery, MarkState, Scope, ISO_FORMAT,
    ROW_ALIAS,
};
use crate::annot::locate;
use crate::case::Case;
use crate::catalog::appmap::{summary_end_for, summary_for};
use crate::catalog::{self, physical_columns, ColumnInfo, ColumnRole, SqlType, TimeSemantics};
use crate::error::{EngineError, Result};
use crate::listing::{check_limit, fetch_limit, Listing};
use crate::load::stage::source_schema;
use crate::time::parse_utc_text;
use duckdb::types::Value as SqlValue;
use duckdb::{params, params_from_iter, Connection};
use std::collections::{BTreeMap, BTreeSet};
use triage_core::output::duckdb::sql::quote_ident;

#[derive(Debug, Clone, serde::Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct AroundCount {
    pub relation: String,
    pub count: u64,
    /// How the relation's primary time is zoned. An `unknown` time was
    /// compared with the window as written.
    #[cfg_attr(feature = "ts", ts(as = "Option<crate::ts::TimeSemanticsTs>"))]
    pub time_semantics: Option<TimeSemantics>,
}

/// Rows on `host` whose primary time is within `at ± window_seconds`, per
/// relation, for every relation with a host column and a primary time, in
/// relation order; zero counts included. `Invalid` when `at` is not UTC
/// text or the window does not fit the timestamp range.
pub fn around(case: &Case, host: &str, at: &str, window_seconds: u64) -> Result<Vec<AroundCount>> {
    let scopes = around_scopes(case, host, at, window_seconds)?;
    let mut out = Vec::new();
    in_order(
        case.conn(),
        &scopes,
        |conn, scope| -> Result<i64> {
            Ok(conn.query_row(
                &format!(
                    "SELECT count(*) FROM {} WHERE {}",
                    scope.from_sql, scope.where_sql
                ),
                params_from_iter(&scope.params),
                |r| r.get(0),
            )?)
        },
        |scope, n| {
            out.push(AroundCount {
                time_semantics: primary_time_semantics(
                    &scope.relation.primary_time,
                    &scope.columns,
                ),
                relation: scope.relation.name.clone(),
                count: as_count(n),
            });
            true
        },
    )?;
    Ok(out)
}

/// The host and UTC primary time of row `row_id`, the anchor of a pivot
/// from it. `NotFound` when no source holds the row, or the one that did was
/// removed; `Invalid` when the row has no host or no usable time.
///
/// The row is read from its own source's table, not from the view: a row a
/// later run of its host superseded still says where and when it was, and
/// the pivot from there counts the rows active now.
pub fn anchor_of(case: &Case, row_id: i64) -> Result<(String, String)> {
    let conn = case.conn();
    let not_found = || EngineError::NotFound(format!("no row {row_id} in the case"));
    let Some((source, name, table)) = locate(conn, row_id)? else {
        return Err(not_found());
    };
    let removed: bool = conn.query_row(
        "SELECT removed FROM ox.source WHERE id = ?",
        params![source],
        |r| r.get(0),
    )?;
    if removed {
        return Err(EngineError::NotFound(format!(
            "no row {row_id} in the case: source {source}, which held it, was removed"
        )));
    }
    // A live source's table means its relation is still catalogued.
    let relation = catalog::relation(case, &name)?;
    let columns = catalog::columns(case, &name)?;
    // A column a later source brought is not in an earlier source's table.
    let present = physical_columns(conn, &source_schema(source), &name)?;
    let has = |column: &str| present.contains(&column.to_lowercase());
    let host = match relation.host_column.as_deref().filter(|h| has(h)) {
        Some(h) => format!("CAST({ROW_ALIAS}.{} AS VARCHAR)", quote_ident(h)),
        None => "CAST(NULL AS VARCHAR)".into(),
    };
    let time = match typed_primary_time(&relation.primary_time, &columns).filter(|t| has(t)) {
        Some(t) => format!("strftime({ROW_ALIAS}.{}, '{ISO_FORMAT}')", quote_ident(t)),
        None => "CAST(NULL AS VARCHAR)".into(),
    };
    let found: Option<(Option<String>, Option<String>)> = conn
        .prepare(&format!(
            "SELECT {host}, {time} FROM {table} AS {ROW_ALIAS} WHERE {ROW_ALIAS}._ox_row = ?"
        ))?
        .query_map(params![row_id], |r| Ok((r.get(0)?, r.get(1)?)))?
        .next()
        .transpose()?;
    let (host, time) = found.ok_or_else(not_found)?;
    let host = host.filter(|h| !h.is_empty()).ok_or_else(|| {
        EngineError::Invalid(format!(
            "row {row_id} of {} has no host to pivot on",
            relation.name
        ))
    })?;
    let time = time.ok_or_else(|| {
        EngineError::Invalid(format!(
            "row {row_id} of {} has no usable {} time to pivot on",
            relation.name,
            relation.primary_time.as_deref().unwrap_or("primary")
        ))
    })?;
    Ok((host, time))
}

/// Where and when a row happened, as `MergedSource::Around` takes it: the
/// row's host and its primary time as R1 UTC text, from `anchor_of`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct RowAnchor {
    pub host: String,
    pub at: String,
}

/// The anchor of row `row_id` (`anchor_of`), or `None` for a row that has no
/// host or no usable primary time, or whose source was removed.
pub fn row_anchor(case: &Case, row_id: i64) -> Result<Option<RowAnchor>> {
    match anchor_of(case, row_id) {
        Ok((host, at)) => Ok(Some(RowAnchor { host, at })),
        Err(EngineError::Invalid(_) | EngineError::NotFound(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

/// The one-line summary of row `row_id`, by the rule a merged row's summary
/// follows (`summary_sql`), read from the row's own source table. `None` for
/// a row of a removed source, an unknown row, or a summary with no text.
pub fn row_summary(case: &Case, row_id: i64) -> Result<Option<String>> {
    let conn = case.conn();
    let Some((source, name, table)) = locate(conn, row_id)? else {
        return Ok(None);
    };
    let removed: bool = conn.query_row(
        "SELECT removed FROM ox.source WHERE id = ?",
        params![source],
        |r| r.get(0),
    )?;
    if removed {
        return Ok(None);
    }
    // The rule is the merged list's, over the relation's columns; a column a
    // later source brought is not in an earlier source's table, so there it
    // reads as an empty cell, as it does through the relation's view.
    let present = physical_columns(conn, &source_schema(source), &name)?;
    let columns = catalog::columns(case, &name)?;
    let sql = format!(
        "SELECT {} FROM {table} AS {ROW_ALIAS} WHERE {ROW_ALIAS}._ox_row = ?",
        summary_sql(&name, &columns, Some(&present))
    );
    let text: Option<String> = conn
        .prepare(&sql)?
        .query_map(params![row_id], |r| r.get(0))?
        .next()
        .transpose()?;
    Ok(text.filter(|t| !t.is_empty()))
}

#[derive(Debug, Clone, serde::Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct MergedRow {
    pub row_id: i64,
    pub relation: String,
    /// The row's primary time, rendered with a `Z`; `None` when it has none.
    /// Only `time_semantics` says whether it really is UTC.
    pub time: Option<String>,
    /// How the relation's primary time is zoned; `None` without one. Rows
    /// with an `unknown` time sort by their written value.
    #[cfg_attr(feature = "ts", ts(as = "Option<crate::ts::TimeSemanticsTs>"))]
    pub time_semantics: Option<TimeSemantics>,
    pub host: Option<String>,
    pub summary: String,
    pub mark: Option<MarkState>,
    /// The row is from a trace (`RelationInfo::is_trace`): it was read from event
    /// records and is none itself, and the records may be listed too.
    pub derived: bool,
}

/// The rows a merged list shows. The app sends one as JSON,
/// `{"find": FindRequest}`, `{"around": {host, at, window_seconds}}`,
/// `{"marked": {"marks": [MarkState, ...]}}`, `{"entry": {"id": n}}` or
/// `{"batch": {"id": n}}`; unknown fields are refused.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
#[serde(deny_unknown_fields)]
pub enum MergedSource {
    /// The rows a find counts.
    Find(FindRequest),
    /// The rows `around` counts.
    Around {
        host: String,
        at: String,
        window_seconds: u64,
    },
    /// Every row in its relation's view whose mark (`ox.row_state`) is one
    /// of `marks`, across all relations: the worklist a mark count opens.
    /// No marks is no rows.
    Marked { marks: Vec<MarkState> },
    /// The rows live entry `id` holds as evidence that the case still
    /// holds: what *Open rows as a tab* opens for an entry under review.
    Entry { id: i64 },
    /// The rows mark batch `id` still marks for its agent (`batch_rows`):
    /// what *Open rows as a tab* opens for a batch under review.
    Batch { id: i64 },
}

/// Up to a page of merged rows, whether more follow, and the relations a
/// find left out of them because the value is found in more than
/// `FIND_BREAKDOWN_CAP` of their rows (`find::left_out_note` says so). A
/// left-out relation takes no place in the page: `left_out` names every
/// one, on every page, so a caller can report them whichever page it reads.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct MergedListing<T> {
    pub items: Vec<T>,
    /// More items exist past this page.
    pub truncated: bool,
    /// Relation names, in relation order; empty for a source not a find.
    pub left_out: Vec<String>,
}

/// Characters of a merged row's summary.
const SUMMARY_CAP: usize = 300;
/// The most characters of the end of a summary (`summary_end_sql`).
const SUMMARY_END_CAP: usize = 32;
/// What stands between the values of a summary.
pub(crate) const SUMMARY_JOIN: &str = " · ";
/// Values a summary takes when the relation has no `SUMMARY` entry.
const FALLBACK_VALUES: usize = 4;

/// Up to `limit` rows of `source` from `offset`, across every relation it
/// covers: time ascending, untimed last, then relation name, then row id.
/// `Invalid` when `limit` is 0 or over `MAX_LIMIT`, `offset` is past
/// `i64::MAX`, or for what `find` or `around` would refuse; `NotFound` for
/// an entry that is unknown or deleted, or a batch that is unknown.
///
/// A find leaves out each relation it finds in more than
/// `FIND_BREAKDOWN_CAP` rows of, unless it names it in `break_down`, and
/// lists it in `left_out`. Its stage one is read once, in the same
/// statement as the page, under the cap, as ids only (`find::capped_ids`).
pub fn merged_rows(
    case: &Case,
    source: &MergedSource,
    limit: u32,
    offset: u64,
) -> Result<MergedListing<MergedRow>> {
    merged_rows_within(case, source, limit, offset, FIND_BREAKDOWN_CAP)
}

/// `merged_rows` with `breakdown` in place of `FIND_BREAKDOWN_CAP`. Built
/// only with `test-support`.
#[cfg(feature = "test-support")]
pub fn merged_rows_with_cap(
    case: &Case,
    source: &MergedSource,
    limit: u32,
    offset: u64,
    breakdown: u64,
) -> Result<MergedListing<MergedRow>> {
    merged_rows_within(case, source, limit, offset, breakdown)
}

fn merged_rows_within(
    case: &Case,
    source: &MergedSource,
    limit: u32,
    offset: u64,
    breakdown: u64,
) -> Result<MergedListing<MergedRow>> {
    check_limit(limit)?;
    check_offset(offset)?;
    let mut parts = Vec::new();
    let mut params = Vec::new();
    // The scope of each part, by its relation's name.
    let mut scopes: BTreeMap<String, Scope> = BTreeMap::new();
    // A capped find's CTEs, with their parameters, which come first; and
    // for each, the relation and the branch naming it when it is over.
    let mut with: Vec<String> = Vec::new();
    let mut with_params: Vec<SqlValue> = Vec::new();
    let mut overs: Vec<(String, String)> = Vec::new();
    match source {
        MergedSource::Find(req) => {
            let req = &resolved(case, req)?;
            let subjects = subjects(case)?;
            for target in targets(case, req, &subjects)? {
                let mut cell_params = Vec::new();
                let rows = match cap_of(&target, breakdown) {
                    // Only the ids of its matching rows, read once.
                    Some(cap) => {
                        let tag = overs.len().to_string();
                        let Some((ctes, ctes_params)) = capped_ids(req, &target, cap, &tag)? else {
                            continue;
                        };
                        with.push(ctes);
                        with_params.extend(ctes_params);
                        overs.push((
                            target.scope.relation.name.clone(),
                            format!("SELECT {tag} AS k FROM ox_over{tag} WHERE over"),
                        ));
                        format!(
                            "SELECT _ox_row FROM ox_ids{tag} \
                             WHERE NOT (SELECT over FROM ox_over{tag})"
                        )
                    }
                    None => match cells_sql(req, &target, &mut cell_params)? {
                        Some(cells) => format!("SELECT ox_c._ox_row FROM {cells} AS ox_c"),
                        None => continue,
                    },
                };
                let matched = format!("{ROW_ALIAS}._ox_row IN ({rows})");
                parts.push(part_sql(&target.scope, &matched, &mut params));
                params.extend(cell_params);
                scopes.insert(target.scope.relation.name.clone(), target.scope);
            }
        }
        MergedSource::Around {
            host,
            at,
            window_seconds,
        } => {
            for scope in around_scopes(case, host, at, *window_seconds)? {
                parts.push(part_sql(&scope, &scope.where_sql, &mut params));
                params.extend(scope.params.iter().cloned());
                scopes.insert(scope.relation.name.clone(), scope);
            }
        }
        MergedSource::Marked { marks } => {
            for scope in marked_scopes(case, marks)? {
                parts.push(part_sql(&scope, &scope.where_sql, &mut params));
                params.extend(scope.params.iter().cloned());
                scopes.insert(scope.relation.name.clone(), scope);
            }
        }
        MergedSource::Entry { id } => {
            crate::record::entry(case, *id)?;
            let rows = "SELECT row_id FROM ox.evidence WHERE entry_id = ?";
            for scope in listed_scopes(case, rows, &[SqlValue::BigInt(*id)])? {
                parts.push(part_sql(&scope, &scope.where_sql, &mut params));
                params.extend(scope.params.iter().cloned());
                scopes.insert(scope.relation.name.clone(), scope);
            }
        }
        MergedSource::Batch { id } => {
            crate::review::batch_show(case, *id)?;
            let rows = "SELECT m.row_id FROM ox.row_mark AS m \
                        JOIN ox.agent_batch AS b ON b.id = m.batch_id \
                        WHERE m.batch_id = ? AND m.marked_by = b.created_by";
            for scope in listed_scopes(case, rows, &[SqlValue::BigInt(*id)])? {
                parts.push(part_sql(&scope, &scope.where_sql, &mut params));
                params.extend(scope.params.iter().cloned());
                scopes.insert(scope.relation.name.clone(), scope);
            }
        }
    }
    if parts.is_empty() {
        return Ok(MergedListing {
            items: Vec::new(),
            truncated: false,
            left_out: Vec::new(),
        });
    }

    // Which rows the page holds, in order.
    let order = "ORDER BY _ox_t ASC NULLS LAST, _ox_rel ASC, _ox_row ASC";
    let paged = format!(
        "SELECT _ox_row, _ox_rel, _ox_t, strftime(_ox_t, '{ISO_FORMAT}') AS _ox_ts \
         FROM ({}) AS ox_merged {order} LIMIT ? OFFSET ?",
        parts.join(" UNION ALL ")
    );
    // A capped find also names the relations it found over the cap, from
    // the same CTEs, on a row of their own when the page is empty.
    let sql = if overs.is_empty() {
        format!("SELECT _ox_row, _ox_rel, _ox_ts, NULL FROM ({paged}) AS ox_page {order}")
    } else {
        let branches: Vec<&str> = overs.iter().map(|(_, b)| b.as_str()).collect();
        format!(
            "WITH {with}, ox_left AS (\
               SELECT string_agg(CAST(k AS VARCHAR), ',') AS ks FROM ({branches}) AS ox_k\
             ) \
             SELECT _ox_row, _ox_rel, _ox_ts, ox_left.ks \
             FROM ox_left LEFT JOIN ({paged}) AS ox_page ON TRUE {order}",
            with = with.join(", "),
            branches = branches.join(" UNION ALL "),
        )
    };
    with_params.extend(params);
    let mut params = with_params;
    params.push(SqlValue::BigInt(fetch_limit(limit)));
    params.push(SqlValue::UBigInt(offset));
    type Key = (Option<i64>, Option<String>, Option<String>, Option<String>);
    let conn = case.conn();
    let read_page = || -> Result<Vec<Key>> {
        Ok(conn
            .prepare(&sql)?
            .query_map(params_from_iter(params), |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })?
            .collect::<std::result::Result<_, _>>()?)
    };
    // The page is ordered (`order`) and the over parts read as a set.
    let read: Vec<Key> = if overs.is_empty() {
        read_page()?
    } else {
        unordered(conn, read_page)?
    };
    let over: BTreeSet<usize> = read
        .first()
        .and_then(|(_, _, _, ks)| ks.as_deref())
        .into_iter()
        .flat_map(|ks| ks.split(','))
        .map(|k| {
            k.parse()
                .map_err(|_| EngineError::Internal(format!("merged list named over part {k:?}")))
        })
        .collect::<Result<_>>()?;
    let left_out: Vec<String> = overs
        .into_iter()
        .enumerate()
        .filter(|(k, _)| over.contains(k))
        .map(|(_, (name, _))| name)
        .collect();
    let keys: Vec<(i64, String, Option<String>)> = read
        .into_iter()
        .filter_map(|(row, rel, time, _)| Some((row?, rel?, time)))
        .collect();
    let page = Listing::from_fetched(keys, limit);

    // What those rows show, read from each relation the page has rows of.
    let mut on_page: BTreeMap<&str, Vec<i64>> = BTreeMap::new();
    for (row_id, relation, _) in &page.items {
        on_page.entry(relation).or_default().push(*row_id);
    }
    let wanted: Vec<(&Scope, Vec<i64>)> = on_page
        .into_iter()
        .filter_map(|(relation, ids)| Some((scopes.get(relation)?, ids)))
        .collect();
    let mut shown: BTreeMap<i64, Shown> = BTreeMap::new();
    in_order(
        case.conn(),
        &wanted,
        |conn, (scope, ids)| shown_rows(conn, scope, ids),
        |_, rows| {
            shown.extend(rows);
            true
        },
    )?;

    let items = page
        .items
        .into_iter()
        .map(|(row_id, relation, time)| {
            let scope = scopes.get(&relation);
            let (host, summary, mark) = shown.remove(&row_id).ok_or_else(|| {
                EngineError::Internal(format!(
                    "row {row_id} of {relation} was listed but could not be read back"
                ))
            })?;
            Ok(MergedRow {
                row_id,
                time_semantics: scope
                    .and_then(|s| primary_time_semantics(&s.relation.primary_time, &s.columns)),
                derived: scope.is_some_and(|s| s.relation.is_trace()),
                relation,
                time,
                host,
                summary,
                mark,
            })
        })
        .collect::<Result<_>>()?;
    Ok(MergedListing {
        items,
        truncated: page.truncated,
        left_out,
    })
}

/// The scope of every relation, narrowed to its rows whose mark is one of
/// `marks`; none when `marks` is empty.
fn marked_scopes(case: &Case, marks: &[MarkState]) -> Result<Vec<Scope>> {
    let mut wanted: Vec<&'static str> = marks.iter().map(MarkState::as_str).collect();
    wanted.sort_unstable();
    wanted.dedup();
    if wanted.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for subject in subjects(case)? {
        let mut scope = scope_of(
            case,
            &subject,
            &GridQuery {
                relation: subject.relation.name.clone(),
                ..Default::default()
            },
        )?;
        scope.where_sql = format!(
            "({}) AND EXISTS (SELECT 1 FROM {} AS ox_wm \
             WHERE ox_wm.row_id = {ROW_ALIAS}._ox_row AND ox_wm.mark IN ({}))",
            scope.where_sql,
            scope.marks,
            vec!["?"; wanted.len()].join(", ")
        );
        scope
            .params
            .extend(wanted.iter().map(|m| SqlValue::Text((*m).to_string())));
        out.push(scope);
    }
    Ok(out)
}

/// The scope of every relation, narrowed to its rows whose id `rows` (SQL
/// selecting row ids, `bound` its parameters) lists.
fn listed_scopes(case: &Case, rows: &str, bound: &[SqlValue]) -> Result<Vec<Scope>> {
    let mut out = Vec::new();
    for subject in subjects(case)? {
        let mut scope = scope_of(
            case,
            &subject,
            &GridQuery {
                relation: subject.relation.name.clone(),
                ..Default::default()
            },
        )?;
        scope.where_sql = format!("({}) AND {ROW_ALIAS}._ox_row IN ({rows})", scope.where_sql);
        scope.params.extend(bound.iter().cloned());
        out.push(scope);
    }
    Ok(out)
}

/// One relation's part of the merged union: its rows that satisfy
/// `where_sql`, as row id, relation and time, which is all that ordering
/// and paging them takes. Pushes the relation name, which the part binds
/// before `where_sql`'s own parameters; the caller pushes those next.
fn part_sql(scope: &Scope, where_sql: &str, params: &mut Vec<SqlValue>) -> String {
    let relation = &scope.relation;
    let time = match typed_primary_time(&relation.primary_time, &scope.columns) {
        Some(t) => format!("CAST({ROW_ALIAS}.{} AS TIMESTAMP)", quote_ident(t)),
        None => "CAST(NULL AS TIMESTAMP)".into(),
    };
    params.push(SqlValue::Text(relation.name.clone()));
    format!(
        "SELECT {ROW_ALIAS}._ox_row AS _ox_row, CAST(? AS VARCHAR) AS _ox_rel, \
         {time} AS _ox_t FROM {from} WHERE {where_sql}",
        from = scope.from_sql,
    )
}

/// What a merged row shows besides its time: host, summary and mark.
type Shown = (Option<String>, String, Option<MarkState>);

/// The rows `ids` of `scope`'s relation as the merged list shows them.
fn shown_rows(conn: &Connection, scope: &Scope, ids: &[i64]) -> Result<Vec<(i64, Shown)>> {
    let relation = &scope.relation;
    let host = match &relation.host_column {
        Some(h) => format!("CAST({ROW_ALIAS}.{} AS VARCHAR)", quote_ident(h)),
        None => "CAST(NULL AS VARCHAR)".into(),
    };
    let sql = format!(
        "SELECT {ROW_ALIAS}._ox_row, {host}, {summary}, {mark} \
         FROM {from} WHERE {ROW_ALIAS}._ox_row IN ({slots})",
        summary = summary_sql(&relation.name, &scope.columns, None),
        mark = mark_sql(scope.marks),
        from = scope.from_sql,
        slots = vec!["?"; ids.len()].join(", "),
    );
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query(params_from_iter(ids))?;
    let mut out = Vec::with_capacity(ids.len());
    while let Some(row) = rows.next()? {
        out.push((
            row.get(0)?,
            (row.get(1)?, row.get(2)?, read_mark(row.get(3)?)?),
        ));
    }
    Ok(out)
}

/// SQL for a row's summary: the `SUMMARY` columns' non-empty texts, or, for
/// a relation without an entry (or none of whose listed columns it has),
/// the first four non-empty values among its columns that are neither
/// metadata nor timestamps, in catalog order; joined by ` · ` and cut to
/// `SUMMARY_CAP` characters, before its end (`summary_end_sql`) when it has
/// one. `present`, when given, names (lower-cased) the columns the table read
/// has; any other column reads as NULL.
pub(crate) fn summary_sql(
    relation: &str,
    all: &[ColumnInfo],
    present: Option<&BTreeSet<String>>,
) -> String {
    let listed: Vec<&ColumnInfo> = summary_for(relation)
        .unwrap_or_default()
        .iter()
        .filter(|name| summary_end_for(relation) != Some(**name))
        .filter_map(|name| all.iter().find(|c| c.name == *name))
        .collect();
    let (columns, take) = if listed.is_empty() {
        let plain: Vec<&ColumnInfo> = all
            .iter()
            .filter(|c| c.role == ColumnRole::Data && c.sql_type != Some(SqlType::Timestamp))
            .filter(|c| summary_end_for(relation) != Some(&c.name))
            .collect();
        (plain, Some(FALLBACK_VALUES))
    } else {
        (listed, None)
    };
    if columns.is_empty() {
        return "CAST('' AS VARCHAR)".into();
    }
    let texts: Vec<String> = columns.iter().map(|c| text_sql(c, present)).collect();
    let mut kept = format!(
        "list_filter([{}], lambda ox_x: ox_x <> '')",
        texts.join(", ")
    );
    if let Some(n) = take {
        kept = format!("list_slice({kept}, 1, {n})");
    }
    let text = format!("array_to_string({kept}, ' · ')");
    let Some(end) = summary_end_sql(relation, all, present) else {
        return format!("left({text}, {SUMMARY_CAP})");
    };
    format!(
        "CASE WHEN {end} = '' THEN left({text}, {SUMMARY_CAP}) WHEN {text} = '' THEN {end} \
         ELSE left({text}, {SUMMARY_CAP} - {} - length({end})) || '{SUMMARY_JOIN}' || {end} END",
        SUMMARY_JOIN.chars().count()
    )
}

/// The text of column `c` in SQL, NULL when `present` lacks it.
fn text_sql(c: &ColumnInfo, present: Option<&BTreeSet<String>>) -> String {
    if present.is_some_and(|p| !p.contains(&c.text_column.to_lowercase())) {
        return "CAST(NULL AS VARCHAR)".to_string();
    }
    let text = quote_ident(&c.text_column);
    format!("CAST({ROW_ALIAS}.{text} AS VARCHAR)")
}

/// SQL for what a summary of `relation` ends with whatever is cut before it
/// (`summary_end_for`), '' in a row that has none; `None` for a relation
/// whose summaries have no such end. It is text of a file like any other, so
/// it is bounded too.
pub(crate) fn summary_end_sql(
    relation: &str,
    all: &[ColumnInfo],
    present: Option<&BTreeSet<String>>,
) -> Option<String> {
    let name = summary_end_for(relation)?;
    let column = all.iter().find(|c| c.name == name)?;
    let text = text_sql(column, present);
    Some(format!("left(coalesce({text}, ''), {SUMMARY_END_CAP})"))
}

/// `text` before `end`, a summary's, cut so that both fit `max` characters.
pub(crate) fn summary_of(text: &str, end: &str, max: usize) -> String {
    let first = |text: &str, n: usize| text.chars().take(n).collect::<String>();
    let end = first(end, SUMMARY_END_CAP);
    if text.is_empty() || end.is_empty() {
        return first(if text.is_empty() { &end } else { text }, max);
    }
    let room = max.saturating_sub(SUMMARY_JOIN.chars().count() + end.chars().count());
    format!("{}{SUMMARY_JOIN}{end}", first(text, room))
}

/// The scope of every relation with a host column and a typed primary time,
/// in relation order, narrowed to `host` and to the rows whose time is in
/// `at ± window_seconds`. The window is computed in SQL; `Invalid` when `at`
/// is not UTC text or the window does not fit the timestamp range.
fn around_scopes(case: &Case, host: &str, at: &str, window_seconds: u64) -> Result<Vec<Scope>> {
    let at = parse_utc_text(at).ok_or_else(|| {
        EngineError::Invalid(format!("{at:?} is not UTC text (YYYY-MM-DDTHH:MM:SS[.f]Z)"))
    })?;
    let out_of_range = || {
        EngineError::Invalid(format!(
            "a window of {window_seconds} seconds around {at} is outside the timestamp range"
        ))
    };
    let seconds = i64::try_from(window_seconds).map_err(|_| out_of_range())?;
    let window_params = || {
        [
            SqlValue::Text(at.clone()),
            SqlValue::BigInt(seconds),
            SqlValue::Text(at.clone()),
            SqlValue::BigInt(seconds),
        ]
    };
    // The same bounds every count uses, computed once on their own so that
    // a window past the timestamp range is `Invalid` rather than an engine
    // error from the first count.
    case.conn()
        .query_row(
            &format!("SELECT ({LOW}) <= ({HIGH})"),
            params_from_iter(window_params()),
            |r| r.get::<_, Option<bool>>(0),
        )
        .map_err(|_| out_of_range())?;

    // As the case spells it, once for every relation.
    let hosts = resolve_hosts(case, &[host.to_string()])?;
    let mut out = Vec::new();
    for subject in subjects(case)? {
        if subject.relation.host_column.is_none() {
            continue;
        }
        let mut scope = scope_of(
            case,
            &subject,
            &GridQuery {
                relation: subject.relation.name.clone(),
                hosts: hosts.clone(),
                ..Default::default()
            },
        )?;
        let Some(t) = typed_primary_time(&scope.relation.primary_time, &scope.columns) else {
            continue;
        };
        scope.where_sql = format!(
            "({}) AND {ROW_ALIAS}.{} BETWEEN {LOW} AND {HIGH}",
            scope.where_sql,
            quote_ident(t)
        );
        scope.params.extend(window_params());
        out.push(scope);
    }
    Ok(out)
}

/// The window's bounds: the anchor and the window's seconds bound in turn.
const LOW: &str = "CAST(? AS TIMESTAMP) - INTERVAL (?) SECOND";
const HIGH: &str = "CAST(? AS TIMESTAMP) + INTERVAL (?) SECOND";
