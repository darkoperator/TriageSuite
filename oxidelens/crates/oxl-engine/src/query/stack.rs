//! Stacking: the values of one or more columns counted rarest-first, with
//! how many hosts each appears on and how many of each value's rows carry
//! each mark. The frequency analysis analysts otherwise do in a spreadsheet
//! pivot.
//!
//! A stack is one statement over the grid's scope, which `stack` pages with
//! bound values and `stack_sql` writes out whole, its values as literals, as
//! SQL an analyst can keep (ruling Q7) and `stack_export` writes to a file.
//! Both are built by `stack_select`, so the kept SQL cannot drift from the
//! stack it was made from. `stack_open_chips` gives the chips that open one
//! value's rows in the grid.
//!
//! A cell's value is its text as it is: NULL and the empty string are two
//! values, each with its own `ValueKind`, so a stack of a column that holds
//! both says how many of each there are, and a cell whose text is "(null)"
//! is text.
//!
//! A row's values are cut to `CELL_CAP` characters for display, so they
//! cannot open the row's cells: two values that share their first
//! `CELL_CAP` characters show the same. Each row carries `key` instead, a
//! digest of its whole values; `stack_open_chips` reads the whole values
//! back by it.

use super::group::{as_count, first_last_sql, primary_time_semantics, MAX_BY};
use super::page::clip_text;
use super::sql::{interruptible, is_interrupt, sql_export, SQL_TEXT_MAX};
use super::{
    check_offset, find_column, mark_sql, scope, GridQuery, Scope, MARK_AGENT_MALICIOUS,
    MARK_MALICIOUS, MARK_MALICIOUS_FLAGGED, MARK_SUSPICIOUS, ROW_ALIAS,
};
use crate::case::Case;
use crate::catalog::{ColumnInfo, TimeSemantics};
use crate::error::{EngineError, Result};
use crate::filter::{FilterNode, Leaf, Op};
use crate::listing::check_limit;
use crate::overview::{ScanEvent, ScanHook, HELD_FN};
use crate::view::{
    chip_label, instant_shown, random_hex, with_commas, Chip, ChipOrigin, GridState, MAX_CHIPS,
};
use duckdb::types::Value as SqlValue;
use duckdb::{params_from_iter, Connection};
use serde_json::Value;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use triage_core::output::duckdb::sql::quote_ident;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum StackOrder {
    Rarest,
    Commonest,
}

/// What a chip names a NULL value by, the word the window draws for a
/// `ValueKind::Null` value (ruling R-8b).
pub const SHOWN_NULL: &str = "(null)";
/// What a chip names an empty value by, the word the window draws for a
/// `ValueKind::Empty` value.
pub const SHOWN_EMPTY: &str = "(empty)";

/// What one value of a stack row is, apart from its text: the window draws
/// a `Null` or `Empty` value as a placeholder ("(null)", "(empty)") and a
/// `Text` value exactly as `values` gives it, so no text can pass for
/// either (ruling R-8b).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum ValueKind {
    /// The cell is NULL.
    Null,
    /// The cell is the empty string.
    Empty,
    /// The cell holds text, shown as written.
    Text,
}

/// Hex digits in a `StackRow::key` (a SHA-256 digest).
const KEY_LEN: usize = 64;

#[derive(Debug, Clone, serde::Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct StackRow {
    /// One entry per `by` column, cut to `CELL_CAP` characters; `None` for
    /// a NULL cell, `Some("")` for an empty one.
    pub values: Vec<Option<String>>,
    /// What each of `values` is, which is what the window draws the label
    /// from: a `text` value is shown as written, even one that reads
    /// "(null)".
    pub kinds: Vec<ValueKind>,
    /// Which combination this is, whole values and all: what
    /// `stack_open_chips` takes to open its rows. SHA-256, in hex, of the
    /// whole values as a JSON list (`null` for NULL).
    pub key: String,
    pub count: u64,
    /// Distinct hosts the combination appears on, an empty host cell not
    /// counted; 0 without a host column.
    pub hosts: u64,
    pub first: Option<String>,
    pub last: Option<String>,
    /// `first` and `last` as the analyst reads them, on the request's
    /// display zone's clock when the primary time is UTC, as written
    /// otherwise (`view::instant_shown`).
    pub first_shown: Option<String>,
    pub last_shown: Option<String>,
    /// Rows with a mark of any state: the sum of `marks`. The name predates
    /// the derived marks.
    pub suspicious: u64,
    /// The combination's rows by the mark `ox.row_state` gives them.
    pub marks: StackMarks,
}

/// A stack row's rows by mark, as `ox.row_state` spells it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct StackMarks {
    pub suspicious: u64,
    pub malicious: u64,
    pub malicious_flagged: u64,
    pub agent_malicious: u64,
}

#[derive(Debug, Clone, serde::Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct Stack {
    pub by: Vec<String>,
    /// Distinct hosts among the filtered rows, counted as `hosts` is; 0
    /// without a host column.
    pub hosts_total: u64,
    /// Distinct value combinations in the whole stack, not the page.
    pub distinct: u64,
    /// Rows the whole stack counts, not the page.
    pub rows_counted: u64,
    pub rows: Vec<StackRow>,
    /// More combinations follow this page.
    pub truncated: bool,
    /// Some value on this page was longer than `CELL_CAP` characters and
    /// was cut.
    pub cells_clipped: bool,
    /// How the relation's primary time, which `first` and `last` show, is
    /// zoned; `None` without one.
    #[cfg_attr(feature = "ts", ts(as = "Option<crate::ts::TimeSemanticsTs>"))]
    pub time_semantics: Option<TimeSemantics>,
}

/// Up to `limit` combinations from `offset` of `by` (1 to 4 columns) over
/// the rows `q` selects, ordered by count (ties by the values ascending,
/// NULL last), each one's times also shown on `zone`'s clock. `Invalid` for
/// a zone this build does not know, a bad column count, a `limit` of 0 or
/// over `MAX_LIMIT`, or an `offset` past `i64::MAX`; `NotFound` for a
/// column the relation lacks.
// The stack's request (the grid's query, its columns, order and page) and
// the zone its times are shown in, as `groups_view` takes them.
#[allow(clippy::too_many_arguments)]
pub fn stack(
    case: &Case,
    q: &GridQuery,
    by: &[String],
    order: StackOrder,
    limit: u32,
    offset: u64,
    zone: &str,
) -> Result<Stack> {
    super::check_zone(zone)?;
    check_limit(limit)?;
    check_offset(offset)?;
    let (scope, by_cols) = stack_scope(case, q, by)?;
    let all = &scope.all;
    let keys: Vec<String> = by_cols.iter().map(value_sql).collect();
    let key_list = keys.join(", ");
    let host = hosts_sql(&scope);
    let from = &scope.from_sql;
    let where_sql = &scope.where_sql;
    let conn = case.conn();

    // Totals over the whole stack, independent of the page asked for.
    let (rows_counted, hosts_total): (i64, i64) = conn.query_row(
        &format!("SELECT count(*), {host} FROM {from} WHERE ({where_sql})"),
        params_from_iter(scope.params.clone()),
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let distinct: i64 = conn.query_row(
        &format!(
            "SELECT count(*) FROM \
             (SELECT 1 FROM {from} WHERE ({where_sql}) GROUP BY {key_list})"
        ),
        params_from_iter(scope.params.clone()),
        |r| r.get(0),
    )?;

    let sql = format!(
        "{} LIMIT ? OFFSET ?",
        stack_select(&scope, &by_cols, order, true)
    );
    let mut params = scope.params.clone();
    params.push(SqlValue::BigInt(i64::from(limit)));
    params.push(SqlValue::UBigInt(offset));

    let n = by.len();
    let time_semantics = primary_time_semantics(&scope.relation.primary_time, all);
    let converts = time_semantics == Some(TimeSemantics::Utc);
    let shown = |t: &Option<String>| t.as_deref().map(|t| instant_shown(t, zone, converts));
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query(params_from_iter(params))?;
    let mut out = Vec::new();
    let mut cells_clipped = false;
    while let Some(row) = rows.next()? {
        let mut values = Vec::with_capacity(n);
        for i in 0..n {
            let (value, clipped) = clip_text(row.get::<_, Option<String>>(i)?);
            cells_clipped |= clipped;
            values.push(value);
        }
        let marks = StackMarks {
            suspicious: as_count(row.get(n + 4)?),
            malicious: as_count(row.get(n + 5)?),
            malicious_flagged: as_count(row.get(n + 6)?),
            agent_malicious: as_count(row.get(n + 7)?),
        };
        let (first, last): (Option<String>, Option<String>) = (row.get(n + 2)?, row.get(n + 3)?);
        out.push(StackRow {
            kinds: values.iter().map(value_kind).collect(),
            key: row.get(n + 8)?,
            values,
            count: as_count(row.get(n)?),
            hosts: as_count(row.get(n + 1)?),
            first_shown: shown(&first),
            last_shown: shown(&last),
            first,
            last,
            suspicious: marks
                .suspicious
                .saturating_add(marks.malicious)
                .saturating_add(marks.malicious_flagged)
                .saturating_add(marks.agent_malicious),
            marks,
        });
    }
    let distinct = as_count(distinct);
    let shown = offset.saturating_add(out.len() as u64);
    Ok(Stack {
        by: by.to_vec(),
        hosts_total: as_count(hosts_total),
        distinct,
        rows_counted: as_count(rows_counted),
        truncated: shown < distinct,
        rows: out,
        cells_clipped,
        time_semantics,
    })
}

/// The stack of `by` over the rows `state` selects, as one SELECT an
/// analyst can keep and run (ruling Q7): every combination, not a page, in
/// `stack`'s order, with the columns `by…`, `count`, `hosts`, `first`,
/// `last`, `suspicious`, `malicious`, `malicious_flagged` and
/// `agent_malicious`. It reads the relation's view (`main."<relation>"`)
/// and `ox.row_state`, as `stack` does, and gives `stack`'s rows through
/// `query_sql_on`.
///
/// The state's values (chips, hosts, a filter-mode search) are written as
/// escaped literals (`literal_sql`), never as text spliced from the state;
/// columns come from the catalog through `quote_ident`. `Invalid` for what
/// `stack` refuses and for SQL over `SQL_TEXT_MAX` characters, which the
/// SQL path would not take.
pub fn stack_sql(
    case: &Case,
    state: &GridState,
    by: &[String],
    order: StackOrder,
) -> Result<String> {
    let (scope, by_cols) = stack_scope(case, &state.query()?, by)?;
    let sql = inline_params(&stack_select(&scope, &by_cols, order, false), &scope.params)?;
    let chars = sql.chars().count();
    if chars > SQL_TEXT_MAX {
        return Err(EngineError::Invalid(format!(
            "this stack's SQL would be {} characters, over the {} a query may be",
            with_commas(chars as u128),
            with_commas(SQL_TEXT_MAX as u128)
        )));
    }
    Ok(sql)
}

/// Write every combination of the stack of `by` over the rows `state`
/// selects to `path` as CSV: `stack_sql`'s SQL, run and written as
/// `sql_export` writes a query (its gate, time limit and `cancel`, and the
/// guarded publish: `guard` is taken and held across a last look at
/// `cancel`, a second check of the target and the rename). The number of
/// combinations written. `Invalid` for what `stack_sql` refuses.
// The stack's own request (state, columns, order) and `sql_export`'s
// (path, cancel, guard), which the guarded exports all take as they are.
#[allow(clippy::too_many_arguments)]
pub fn stack_export<G>(
    case: &Case,
    state: &GridState,
    by: &[String],
    order: StackOrder,
    path: &Path,
    cancel: &AtomicBool,
    guard: impl FnOnce(&Case) -> Result<G>,
) -> Result<u64> {
    let sql = stack_sql(case, state, by, order)?;
    sql_export(case, &sql, path, cancel, guard)
}

/// The chips that open the rows of the stack combination `key`
/// (`StackRow::key`, from the stack of `by` over `state`), for the grid to
/// add to `state`'s chips: one enabled chip per column, so that with them
/// the grid shows exactly the rows the stack counted for the combination.
/// The whole values are read back by `key` under `state`, so a value cut to
/// `CELL_CAP` in the stack still opens exactly its own rows, never those of
/// another value it shares a prefix with. A value is matched as written,
/// case and all (`eq`, case-sensitive); the empty string is `eq ""`; NULL is
/// `is_empty` and not `""`, since `is_empty` alone also takes the empty
/// cells, which are a value of their own. Each filter holds the whole
/// value; each label is cut to `MAX_CHIP_LABEL` characters.
///
/// `Invalid` for a bad state, a bad column count, a key that is not 64
/// lowercase hex digits, or chips that would take the state past
/// `MAX_CHIPS`; `NotFound` for a column the relation lacks, or a key no
/// combination of the stack has (the rows changed since it was read).
///
/// The read-back runs under `interruptible`: setting `cancel` stops it in
/// the middle of its run, and the call answers `Invalid` "cancelled"; a
/// flag already set stops it before it starts.
pub fn stack_open_chips(
    case: &Case,
    state: &GridState,
    by: &[String],
    key: &str,
    cancel: &AtomicBool,
) -> Result<Vec<Chip>> {
    stack_open_chips_within(case, state, by, key, cancel, None)
}

/// `stack_open_chips` with its read-back a held scan, as `coverage_tested`
/// makes one: every batch of its rows calls `hook` with
/// `ScanEvent::Running` from inside DuckDB, and the statement runs until
/// something stops it; the hook hears `ScanEvent::Interrupted` when
/// DuckDB's interrupt ended it. Built only with `test-support`.
#[cfg(feature = "test-support")]
pub fn stack_open_chips_tested(
    case: &Case,
    state: &GridState,
    by: &[String],
    key: &str,
    cancel: &AtomicBool,
    hook: std::sync::Arc<ScanHook>,
) -> Result<Vec<Chip>> {
    crate::overview::held::register(case.conn(), std::sync::Arc::clone(&hook))?;
    stack_open_chips_within(case, state, by, key, cancel, Some(hook.as_ref()))
}

fn stack_open_chips_within(
    case: &Case,
    state: &GridState,
    by: &[String],
    key: &str,
    cancel: &AtomicBool,
    hook: Option<&ScanHook>,
) -> Result<Vec<Chip>> {
    let (scope, by_cols) = stack_scope(case, &state.query()?, by)?;
    if key.len() != KEY_LEN || !key.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(EngineError::Invalid(format!(
            "a stack key is {KEY_LEN} lowercase hex digits"
        )));
    }
    if state.chips.len() + by.len() > MAX_CHIPS {
        return Err(EngineError::Invalid(format!(
            "a grid has at most {MAX_CHIPS} chips; it has {} and this value needs {} more",
            state.chips.len(),
            by.len()
        )));
    }
    if cancel.load(Ordering::SeqCst) {
        return Err(EngineError::Invalid("cancelled".to_string()));
    }
    let conn = case.conn();
    let values = interruptible(conn, cancel, || {
        let read = whole_values(conn, &scope, &by_cols, key, hook.is_some());
        if let (Some(hook), Err(EngineError::Db(e))) = (hook, &read) {
            if is_interrupt(e) {
                hook(ScanEvent::Interrupted);
            }
        }
        read
    })?;
    let base = random_hex()?;
    let leaf = |column: &str, op: Op, value: Value| {
        FilterNode::Leaf(Leaf {
            column: column.to_string(),
            op,
            value,
            case_sensitive: true,
        })
    };
    Ok(by_cols
        .iter()
        .zip(values)
        .enumerate()
        .map(|(i, (c, value))| {
            let column = c.name.as_str();
            let (filter, label) = match value.as_deref() {
                None => (
                    FilterNode::And(vec![
                        leaf(column, Op::IsEmpty, Value::Null),
                        leaf(column, Op::Ne, Value::String(String::new())),
                    ]),
                    format!("{column} is {SHOWN_NULL}"),
                ),
                Some("") => (
                    leaf(column, Op::Eq, Value::String(String::new())),
                    format!("{column} is {SHOWN_EMPTY}"),
                ),
                Some(text) => (
                    leaf(column, Op::Eq, Value::String(text.to_string())),
                    format!("{column} = {text}"),
                ),
            };
            Chip {
                id: format!("st-{base}-{i}"),
                label: chip_label(&label),
                enabled: true,
                origin: ChipOrigin::Values,
                filter,
            }
        })
        .collect())
}

/// The whole values of the combination of `by_cols` over `scope` whose
/// key (`key_sql`) is `key`. `NotFound` when none has it.
fn whole_values(
    conn: &Connection,
    scope: &Scope,
    by_cols: &[ColumnInfo],
    key: &str,
    held: bool,
) -> Result<Vec<Option<String>>> {
    let keys: Vec<String> = by_cols.iter().map(value_sql).collect();
    // A held scan (`stack_open_chips_tested`): each row joined to a range
    // no machine finishes, every batch calling `HELD_FN`, which answers
    // NULL.
    let (from, where_sql) = if held {
        (
            format!(
                "{} CROSS JOIN range(100000000000) AS ox_held(n)",
                scope.from_sql
            ),
            format!("({}) AND {HELD_FN}(ox_held.n) IS NULL", scope.where_sql),
        )
    } else {
        (scope.from_sql.clone(), scope.where_sql.clone())
    };
    let sql = format!(
        "SELECT {list} FROM {from} WHERE ({where_sql}) GROUP BY {list} \
         HAVING {key} = ? LIMIT 2",
        list = keys.join(", "),
        key = key_sql(&keys),
    );
    let mut params = scope.params.clone();
    params.push(SqlValue::Text(key.to_string()));
    let n = by_cols.len();
    let found: Vec<Vec<Option<String>>> = conn
        .prepare(&sql)?
        .query_map(params_from_iter(params), |r| {
            (0..n).map(|i| r.get(i)).collect()
        })?
        .collect::<std::result::Result<_, _>>()?;
    match found.len() {
        1 => Ok(found.into_iter().next().unwrap_or_default()),
        0 => Err(EngineError::NotFound(
            "no rows of the grid have this stack value now; read the stack again".to_string(),
        )),
        // Two combinations with one SHA-256 digest.
        _ => Err(EngineError::Internal(
            "two stack values have the same key".to_string(),
        )),
    }
}

/// The key of a combination whose values are `keys` (SQL): the SHA-256 of
/// the values as a JSON list, in hex. JSON keeps NULL (`null`), the empty
/// string (`""`) and the column boundaries apart, so two combinations have
/// one key only if their digests collide.
fn key_sql(keys: &[String]) -> String {
    format!("sha256(CAST(to_json([{}]) AS VARCHAR))", keys.join(", "))
}

/// The scope of `q` and the `by` columns in it. `Invalid` for a bad column
/// count; `NotFound` for a column the relation lacks.
fn stack_scope(case: &Case, q: &GridQuery, by: &[String]) -> Result<(Scope, Vec<ColumnInfo>)> {
    if by.is_empty() || by.len() > MAX_BY {
        return Err(EngineError::Invalid(format!(
            "stack needs 1 to {MAX_BY} columns (got {})",
            by.len()
        )));
    }
    let scope = scope(case, q)?;
    let by_cols = by
        .iter()
        .map(|name| find_column(&scope.all, &scope.relation.name, name).cloned())
        .collect::<Result<_>>()?;
    Ok((scope, by_cols))
}

/// A cell's stack value: its text as it is, NULL and `''` apart.
fn value_sql(c: &ColumnInfo) -> String {
    format!(
        "CAST({ROW_ALIAS}.{} AS VARCHAR)",
        quote_ident(&c.text_column)
    )
}

/// What a stack value is.
fn value_kind(value: &Option<String>) -> ValueKind {
    match value.as_deref() {
        None => ValueKind::Null,
        Some("") => ValueKind::Empty,
        Some(_) => ValueKind::Text,
    }
}

/// Distinct hosts among a group's rows; an empty host cell is no host, as
/// it is everywhere a host is counted. 0 without a host column.
fn hosts_sql(scope: &Scope) -> String {
    match &scope.relation.host_column {
        Some(h) => format!(
            "count(DISTINCT NULLIF(CAST({ROW_ALIAS}.{} AS VARCHAR), ''))",
            quote_ident(h)
        ),
        None => "CAST(0 AS BIGINT)".to_string(),
    }
}

/// The name each row's mark goes under in `stack_select`; `_ox_` names are
/// the engine's, so no catalogued column has it.
const MARK: &str = "_ox_mark";

/// The SELECT of every combination of `by_cols` over `scope`, in `order`
/// (count, then the values ascending with NULL last), with no LIMIT. Its
/// `?`s are the scope's, in order. Each row's mark is read once, in a
/// subquery over the scope, so the four mark counts do not each look it
/// up again. `with_key` adds the combination's key (`key_sql`) last, which
/// `stack` reads and the SQL an analyst keeps leaves out.
fn stack_select(
    scope: &Scope,
    by_cols: &[ColumnInfo],
    order: StackOrder,
    with_key: bool,
) -> String {
    let keys: Vec<String> = by_cols.iter().map(value_sql).collect();
    let named: Vec<String> = keys
        .iter()
        .zip(by_cols)
        .map(|(key, c)| format!("{key} AS {}", quote_ident(&c.name)))
        .collect();
    let (first, last) = first_last_sql(&scope.relation.primary_time, &scope.all);
    let mark = format!("{ROW_ALIAS}.{}", quote_ident(MARK));
    // The marks are the engine's constants, never values.
    let counts: Vec<String> = [
        MARK_SUSPICIOUS,
        MARK_MALICIOUS,
        MARK_MALICIOUS_FLAGGED,
        MARK_AGENT_MALICIOUS,
    ]
    .iter()
    .map(|m| {
        format!(
            "count(*) FILTER (WHERE {mark} = '{m}') AS {}",
            quote_ident(m)
        )
    })
    .collect();
    let direction = match order {
        StackOrder::Rarest => "ASC",
        StackOrder::Commonest => "DESC",
    };
    // Ordinals 1..=n are the key columns of the select list.
    let tiebreak: Vec<String> = (1..=by_cols.len())
        .map(|i| format!("{i} ASC NULLS LAST"))
        .collect();
    let key = if with_key {
        format!(", {} AS \"_ox_key\"", key_sql(&keys))
    } else {
        String::new()
    };
    format!(
        "SELECT {named}, count(*) AS \"count\", {host} AS \"hosts\", \
         {first} AS \"first\", {last} AS \"last\", {counts}{key} \
         FROM (SELECT {ROW_ALIAS}.*, {marked} AS {mark_name} \
               FROM {from} WHERE ({where_sql})) AS {ROW_ALIAS} \
         GROUP BY {keys} ORDER BY count(*) {direction}, {tiebreak}",
        named = named.join(", "),
        host = hosts_sql(scope),
        counts = counts.join(", "),
        marked = mark_sql(scope.marks),
        mark_name = quote_ident(MARK),
        from = scope.from_sql,
        where_sql = scope.where_sql,
        keys = keys.join(", "),
        tiebreak = tiebreak.join(", "),
    )
}

/// `sql` with each `?` outside a quoted string or identifier replaced by
/// the next of `params` as a literal (`literal_sql`). `Internal` when the
/// placeholders and the values do not pair up, which would be the engine's
/// own fault: the SQL and its values are both the engine's.
fn inline_params(sql: &str, params: &[SqlValue]) -> Result<String> {
    let mut out = String::with_capacity(sql.len());
    let mut values = params.iter();
    // The quote character of the string or identifier the scan is inside.
    // A doubled quote inside one closes and reopens it, which leaves the
    // scan inside it, as it should.
    let mut inside: Option<char> = None;
    for ch in sql.chars() {
        match inside {
            Some(quote) => {
                if ch == quote {
                    inside = None;
                }
                out.push(ch);
            }
            None if ch == '\'' || ch == '"' => {
                inside = Some(ch);
                out.push(ch);
            }
            None if ch == '?' => {
                let value = values.next().ok_or_else(|| {
                    EngineError::Internal("a stack's SQL has more ? than values".to_string())
                })?;
                out.push_str(&literal_sql(value)?);
            }
            None => out.push(ch),
        }
    }
    if values.next().is_some() || inside.is_some() {
        return Err(EngineError::Internal(
            "a stack's SQL has fewer ? than values, or an unclosed quote".to_string(),
        ));
    }
    Ok(out)
}

/// `value` as a SQL literal of the type it is bound as. A text is quoted
/// with `'` doubled; a character that would not read as itself in the text
/// an analyst keeps (a control character, a bidi control, a zero-width
/// character) is written as `chr(n)` beside the quoted runs, so no value
/// can end the literal or disguise what the SQL does. `Internal` for a kind
/// of value the engine's filters never bind.
fn literal_sql(value: &SqlValue) -> Result<String> {
    Ok(match value {
        SqlValue::Null => "NULL".to_string(),
        SqlValue::Boolean(b) => if *b { "TRUE" } else { "FALSE" }.to_string(),
        SqlValue::BigInt(n) => format!("CAST({n} AS BIGINT)"),
        SqlValue::UBigInt(n) => format!("CAST({n} AS UBIGINT)"),
        SqlValue::Double(f) if f.is_finite() => format!("CAST('{f:?}' AS DOUBLE)"),
        SqlValue::Text(text) => text_literal(text),
        other => {
            return Err(EngineError::Internal(format!(
                "a stack's filter bound a value of an unexpected kind ({other:?})"
            )))
        }
    })
}

/// `text` as a SQL string expression: quoted runs, with `'` doubled, and
/// `chr(n)` for each character `hidden` names, joined by `||`.
fn text_literal(text: &str) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut run = String::new();
    for ch in text.chars() {
        if hidden(ch) {
            if !run.is_empty() {
                parts.push(format!("'{}'", run.replace('\'', "''")));
                run.clear();
            }
            parts.push(format!("chr({})", u32::from(ch)));
        } else {
            run.push(ch);
        }
    }
    if !run.is_empty() || parts.is_empty() {
        parts.push(format!("'{}'", run.replace('\'', "''")));
    }
    match parts.as_slice() {
        [one] => one.clone(),
        _ => format!("({})", parts.join(" || ")),
    }
}

/// A character that does not read as itself in SQL text: a control
/// character (line breaks, NUL, escape), a bidi control, a zero-width
/// character or a byte order mark.
fn hidden(ch: char) -> bool {
    ch.is_control()
        || matches!(ch,
            '\u{061C}' | '\u{200B}'..='\u{200F}' | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{2069}' | '\u{FEFF}')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_text_literal_cannot_leave_its_quotes() {
        assert_eq!(text_literal(""), "''");
        assert_eq!(text_literal("o'brien"), "'o''brien'");
        assert_eq!(text_literal("a\nb"), "('a' || chr(10) || 'b')");
        assert_eq!(text_literal("\u{202E}"), "chr(8238)");
        assert_eq!(text_literal("x?"), "'x?'");
    }

    #[test]
    fn placeholders_inside_quotes_are_text() {
        let sql = "SELECT '?', \"?\" WHERE a = ? AND b = 'it''s ?' AND c = ?";
        let out =
            inline_params(sql, &[SqlValue::Text("v'?".into()), SqlValue::BigInt(-3)]).unwrap();
        assert_eq!(
            out,
            "SELECT '?', \"?\" WHERE a = 'v''?' AND b = 'it''s ?' AND c = CAST(-3 AS BIGINT)"
        );
        assert!(inline_params("a = ?", &[]).is_err());
        assert!(inline_params("a = 1", &[SqlValue::Null]).is_err());
        assert!(inline_params("a = '", &[]).is_err());
    }
}
