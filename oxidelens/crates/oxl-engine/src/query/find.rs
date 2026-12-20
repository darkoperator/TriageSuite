//! Find everywhere: one value looked up in every relation and host of the
//! case at once, with each hit attributed to the dataset, column and host
//! it was found in.
//!
//! Each relation is searched with one query in two stages. The first keeps
//! the rows with a cell that can match: for `Contains` the search box's own
//! unscoped term, for `Exact` a cell equal to the value. The second
//! unpivots only those rows into one row per cell and keeps the cells that
//! match, which is what attributes a hit to a column. An exact find asks
//! for equality from the start because a value common inside cells (`_`
//! is in most paths) would otherwise keep nearly every row for the second
//! stage.
//! A cell matches the way a filter leaf does: `eq` (`Exact`) or `contains`
//! (`Contains`), without regard to case, on the cell's text. A /24 find
//! (`Subnet24`, ruling Q9) keeps in stage one the rows with a cell that
//! contains the /24's first three octets and a dot, which every match does,
//! and in stage two the cells matching the boundary regex
//! (`subnet_pattern`), so it runs a regex only on rows that already hold
//! the prefix.
//!
//! Stage one stops at `FIND_BREAKDOWN_CAP` rows and one more, inside the
//! same statement (`capped_sql`): a relation with more matching rows than
//! that is not broken down, and gets a note (`FindCommon`) instead of hits,
//! unless the request names it in `break_down`.
//!
//! The searched columns are the data columns: the search box's searchable
//! columns without the host column, since a hit there would only restate
//! the host the hit is already attributed to.

use super::fan::in_order_set;
use super::group::{as_count, first_last_sql, primary_time_semantics, typed_primary_time};
use super::prune::Pruner;
use super::sql::{interruptible, is_interrupt};
use super::{resolve_hosts, scope_of, subjects, GridQuery, Scope, Subject, ROW_ALIAS};
use crate::case::Case;
use crate::catalog::{ColumnInfo, ColumnRole, TimeSemantics};
use crate::error::{EngineError, Result};
use crate::filter::{
    compile_filter, literal_eq_sql, null_safe, FilterNode, Leaf, Op, SqlFragment, MAX_LEAVES,
};
use crate::overview::{ScanEvent, ScanHook, HELD_FN};
use crate::search::{compile_search, Search, SearchExpr, SearchOptions, Term};
use crate::time::parse_utc_text;
use crate::view::{instant_shown, with_commas, Chip, ChipOrigin, MAX_ACTION_ROWS, MAX_CHIP_LABEL};
use duckdb::types::Value as SqlValue;
use duckdb::{params_from_iter, Connection};
use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use triage_core::output::duckdb::sql::quote_ident;

/// Characters in one find value.
pub const MAX_VALUE: usize = 1_000;

/// Matching rows in one relation past which a find answers with a note
/// (`FindCommon`) instead of breaking the relation down by column and host,
/// unless the request names it in `break_down`.
pub const FIND_BREAKDOWN_CAP: u64 = 1_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum FindMode {
    /// The cell's whole text is the value, without regard to case.
    Exact,
    /// The cell's text contains the value literally, without regard to case.
    Contains,
    /// The cell holds an IPv4 address in the /24 of the value, which must
    /// be an IPv4 address: anywhere in the text, but not inside a longer
    /// run of digits and dots (`1203.0.113.7` is not in 203.0.113.0/24).
    Subnet24,
}

/// A find across every relation. The app sends one inside a
/// `MergedSource`; unknown fields are refused.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct FindRequest {
    pub value: String,
    pub mode: FindMode,
    /// Empty means every host; otherwise relations without a host column
    /// are not searched.
    #[serde(default)]
    pub hosts: Vec<String>,
    /// UTC text bounding the rows' primary time, inclusive. Either bound
    /// leaves out the relations that have no primary time.
    pub from: Option<String>,
    pub to: Option<String>,
    /// The relations to search, each a relation of the case; empty means
    /// every relation.
    #[serde(default)]
    pub relations: Vec<String>,
    /// Relations broken down by column and host however many rows the
    /// value is found in (`FIND_BREAKDOWN_CAP`), each a relation of the case.
    #[serde(default)]
    pub break_down: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct FindHit {
    pub relation: String,
    pub column: String,
    /// `None` for a relation with no host column, or a row with no host.
    pub host: Option<String>,
    /// Rows whose cell in `column` matches.
    pub count: u64,
    /// The earliest and latest primary time among those rows, rendered with
    /// a `Z`; `time_semantics` says whether they really are UTC.
    pub first: Option<String>,
    pub last: Option<String>,
    /// `first` and `last` as the analyst reads them, on the request's
    /// display zone's clock when the time is UTC, as written otherwise
    /// (`view::instant_shown`, as entries and findings show theirs).
    pub first_shown: Option<String>,
    pub last_shown: Option<String>,
    /// How the relation's primary time is zoned; `None` without one. An
    /// `unknown` time was compared with `from`/`to` as written.
    #[cfg_attr(feature = "ts", ts(as = "Option<crate::ts::TimeSemanticsTs>"))]
    pub time_semantics: Option<TimeSemantics>,
    /// The chips that open exactly this hit's rows in the relation's grid
    /// (ruling R-13b): the cell match on `column` as the find tests it, the
    /// host (or no host), and the find's time bounds on the primary time.
    /// Applied as given, they select `count` rows.
    pub open: Vec<Chip>,
}

/// A relation the value was found in more than the breakdown cap's rows
/// of (`FIND_BREAKDOWN_CAP`): a note in place of its hits, with no count
/// per column or host and no first or last time.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct FindCommon {
    pub relation: String,
    /// The cap it was found past: it has more matching rows than this.
    pub rows_at_least: u64,
    /// The chips that open the rows the note is about in the relation's
    /// grid: a cell of any searched column matching as the find tests it,
    /// the request's hosts when it names any, and the find's time bounds.
    /// Empty when those would be more conditions than a grid takes
    /// (`MAX_LEAVES`).
    pub open: Vec<Chip>,
}

#[derive(Debug, Clone, serde::Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct FindResult {
    /// Ordered by relation, column, host.
    pub hits: Vec<FindHit>,
    /// The relations found past the breakdown cap, in relation order; they
    /// have no hits and are not in `no_hit`.
    pub common: Vec<FindCommon>,
    /// The relations searched, in the order they were.
    pub searched: Vec<String>,
    /// The searched relations without a hit or a note.
    pub no_hit: Vec<String>,
    /// Hosts of the searched relations (narrowed to the request's hosts)
    /// that no hit came from, sorted. A host only a relation left out of
    /// the search has (by time span or host, or not reached before a
    /// cancel) is not listed: it was never looked at. Neither is any host
    /// of a common relation, whatever other relations have it: that
    /// relation was not looked at in full.
    pub hosts_not_seen: Vec<String>,
    /// How many relations the find set out to search, known before the
    /// first: `searched` reaches it unless the find was cancelled.
    pub total: u32,
    /// The progress callback stopped the search before every relation was.
    pub cancelled: bool,
}

/// One relation a find has searched, as its progress callback hears it:
/// the relation, its hits or its note, how many relations are searched
/// with it, and how many the find set out to search.
#[derive(Debug, Clone, Copy)]
pub struct FindStep<'a> {
    pub relation: &'a str,
    /// Empty when the relation has none, or has a note.
    pub hits: &'a [FindHit],
    /// The relation's note when it was found past the breakdown cap.
    pub common: Option<&'a FindCommon>,
    pub searched: u32,
    pub total: u32,
}

/// Find `req.value` in every relation in scope, each hit's times also shown
/// on `zone`'s clock. Several relations are searched at a time; `progress`
/// is called once per relation, in relation order, as soon as it and every
/// relation before it is done, with how many are searched and how many
/// will be (`FindStep`), and returning false cancels the rest. `Invalid`
/// for a zone this build does not know, an empty value, one over
/// `MAX_VALUE` characters, a `Subnet24` value that is not an IPv4 address,
/// a `from`/`to` that is not UTC text, or a name in `relations` or
/// `break_down` that is not a relation of the case.
///
/// A relation found in more than `FIND_BREAKDOWN_CAP` rows, unless named in
/// `break_down`, gets a note in `common` instead of hits.
pub fn find(
    case: &Case,
    req: &FindRequest,
    zone: &str,
    progress: &mut dyn FnMut(&FindStep<'_>) -> bool,
) -> Result<FindResult> {
    find_pruned(case, req, zone, FIND_BREAKDOWN_CAP, progress, Prune::Yes)
}

/// `find` with `cap` in place of `FIND_BREAKDOWN_CAP`. Built only with
/// `test-support`.
#[cfg(feature = "test-support")]
pub fn find_with_cap(
    case: &Case,
    req: &FindRequest,
    zone: &str,
    cap: u64,
    progress: &mut dyn FnMut(&FindStep<'_>) -> bool,
) -> Result<FindResult> {
    find_pruned(case, req, zone, cap, progress, Prune::Yes)
}

/// `find` with every data column searched, none left out as unable to
/// match (`Pruner::searchable`): what pruning must agree with. Built only
/// with `test-support`.
#[cfg(feature = "test-support")]
pub fn find_unpruned(
    case: &Case,
    req: &FindRequest,
    zone: &str,
    progress: &mut dyn FnMut(&FindStep<'_>) -> bool,
) -> Result<FindResult> {
    find_pruned(case, req, zone, FIND_BREAKDOWN_CAP, progress, Prune::No)
}

/// The relations `req` searches, each with the columns it searches in it,
/// in order. Built only with `test-support`.
#[cfg(feature = "test-support")]
pub fn find_searched(case: &Case, req: &FindRequest) -> Result<Vec<(String, Vec<String>)>> {
    let req = &resolved(case, req)?;
    let subjects = subjects(case)?;
    Ok(targets_pruned(case, req, &subjects, Prune::Yes)?
        .into_iter()
        .map(|t| {
            let columns = t.searched.into_iter().map(|c| c.name).collect();
            (t.scope.relation.name, columns)
        })
        .collect())
}

/// Whether a find leaves out the columns that cannot match.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Prune {
    Yes,
    // Only `find_unpruned` asks for every column.
    #[cfg_attr(not(feature = "test-support"), allow(dead_code))]
    No,
}

fn find_pruned(
    case: &Case,
    req: &FindRequest,
    zone: &str,
    cap: u64,
    progress: &mut dyn FnMut(&FindStep<'_>) -> bool,
    prune: Prune,
) -> Result<FindResult> {
    super::check_zone(zone)?;
    let req = &resolved(case, req)?;
    let subjects = subjects(case)?;
    let targets = targets_pruned(case, req, &subjects, prune)?;
    // At most one per relation of the case, far below u32::MAX.
    let total = u32::try_from(targets.len()).unwrap_or(u32::MAX);
    let mut out = FindResult {
        hits: Vec::new(),
        common: Vec::new(),
        searched: Vec::new(),
        no_hit: Vec::new(),
        hosts_not_seen: Vec::new(),
        total,
        cancelled: false,
    };
    // Hosts seen among the rows read of each common relation.
    let mut common_seen: Vec<Option<String>> = Vec::new();
    // The workers' connections are the find's alone and end with it.
    let finished = in_order_set(
        case.conn(),
        Some(UNORDERED),
        &targets,
        |conn, target| relation_hits(conn, req, zone, target, cap_of(target, cap)),
        |target, outcome| {
            let name = &target.scope.relation.name;
            out.searched.push(name.clone());
            let searched = u32::try_from(out.searched.len()).unwrap_or(u32::MAX);
            match outcome {
                RelationOutcome::Hits(hits) => {
                    if hits.is_empty() {
                        out.no_hit.push(name.clone());
                    }
                    let more = progress(&FindStep {
                        relation: name,
                        hits: &hits,
                        common: None,
                        searched,
                        total,
                    });
                    out.hits.extend(hits);
                    more
                }
                RelationOutcome::Common(note, hosts) => {
                    let more = progress(&FindStep {
                        relation: name,
                        hits: &[],
                        common: Some(&note),
                        searched,
                        total,
                    });
                    out.common.push(note);
                    common_seen.extend(hosts);
                    more
                }
            }
        },
    )?;
    out.cancelled = !finished;
    // `subjects` is sorted by name and each relation's hits by column and
    // host, so the hits are already in their documented order.
    let common: Vec<&str> = out.common.iter().map(|c| c.relation.as_str()).collect();
    let seen: BTreeSet<&str> = out
        .hits
        .iter()
        .filter_map(|h| h.host.as_deref())
        .chain(common_seen.iter().filter_map(Option::as_deref))
        .collect();
    out.hosts_not_seen = hosts_not_seen(&targets, &out.searched, &common, &req.hosts, &seen);
    Ok(out)
}

/// The hosts the search looked at and found nothing on: those of the
/// relations it searched in full (`searched` less `common`, so a relation
/// it left out, by time span or host, never reached after a cancel, or
/// only sampled to its note, adds none), narrowed to `wanted` when that is
/// not empty, less the hosts in `seen` (a hit, or a common relation's row,
/// came from them) and less every host of a common relation: its rows past
/// the cap were never read, so any of its hosts may hold the value there
/// (spec: its other hosts are not listed as not seen). Sorted.
fn hosts_not_seen(
    targets: &[Target],
    searched: &[String],
    common: &[&str],
    wanted: &[String],
    seen: &BTreeSet<&str>,
) -> Vec<String> {
    let looked_at: BTreeSet<&str> = targets
        .iter()
        .filter(|t| searched.contains(&t.scope.relation.name))
        .filter(|t| !common.contains(&t.scope.relation.name.as_str()))
        .flat_map(|t| t.scope.relation.hosts.iter().map(String::as_str))
        .collect();
    let sampled: BTreeSet<&str> = targets
        .iter()
        .filter(|t| common.contains(&t.scope.relation.name.as_str()))
        .flat_map(|t| t.scope.relation.hosts.iter().map(String::as_str))
        .collect();
    looked_at
        .into_iter()
        .filter(|h| wanted.is_empty() || wanted.iter().any(|w| w == h))
        .filter(|h| !seen.contains(h) && !sampled.contains(h))
        .map(str::to_string)
        .collect()
}

/// `req` with its hosts as the case spells them (`resolve_hosts`).
pub(super) fn resolved(case: &Case, req: &FindRequest) -> Result<FindRequest> {
    Ok(FindRequest {
        hosts: resolve_hosts(case, &req.hosts)?,
        ..req.clone()
    })
}

/// One relation a find searches: its scope, narrowed to the request's hosts
/// and time span, and the columns searched in it.
pub(super) struct Target {
    pub scope: Scope,
    pub searched: Vec<ColumnInfo>,
    /// The request names it in `break_down`: broken down past the cap.
    pub break_down: bool,
}

/// The relations `req` searches, from `subjects`, in order, each with the
/// data columns that could hold the value (`Pruner::searchable`). Checks
/// the request first, so an invalid one fails before any search runs.
pub(super) fn targets(case: &Case, req: &FindRequest, subjects: &[Subject]) -> Result<Vec<Target>> {
    targets_pruned(case, req, subjects, Prune::Yes)
}

fn targets_pruned(
    case: &Case,
    req: &FindRequest,
    subjects: &[Subject],
    prune: Prune,
) -> Result<Vec<Target>> {
    if req.value.is_empty() {
        return Err(EngineError::Invalid("find needs a value".into()));
    }
    if req.value.chars().count() > MAX_VALUE {
        return Err(EngineError::Invalid(format!(
            "a find value is at most {MAX_VALUE} characters"
        )));
    }
    // What every match holds literally: the value, or a /24's prefix and
    // the dot after it.
    let needle = match req.mode {
        FindMode::Subnet24 => format!("{}.", subnet_prefix(&req.value)?),
        FindMode::Exact | FindMode::Contains => req.value.clone(),
    };
    let from = req.from.as_deref().map(utc_bound).transpose()?;
    let to = req.to.as_deref().map(utc_bound).transpose()?;
    let timed = from.is_some() || to.is_some();
    for name in req.relations.iter().chain(&req.break_down) {
        if !subjects.iter().any(|s| s.relation.name == *name) {
            return Err(EngineError::Invalid(format!("no relation named {name:?}")));
        }
    }

    let pruner = match prune {
        Prune::Yes => Some(Pruner::read(case.conn())?),
        Prune::No => None,
    };
    let mut out = Vec::new();
    for subject in subjects {
        if !req.relations.is_empty() && !req.relations.contains(&subject.relation.name) {
            continue;
        }
        if !req.hosts.is_empty() && subject.relation.host_column.is_none() {
            continue;
        }
        let mut scope = scope_of(
            case,
            subject,
            &GridQuery {
                relation: subject.relation.name.clone(),
                hosts: req.hosts.clone(),
                ..Default::default()
            },
        )?;
        if timed {
            let Some(t) = typed_primary_time(&scope.relation.primary_time, &scope.columns) else {
                continue;
            };
            let t = format!("{ROW_ALIAS}.{}", quote_ident(t));
            for (bound, cmp) in [(&from, ">="), (&to, "<=")] {
                if let Some(bound) = bound {
                    scope.where_sql =
                        format!("({}) AND {t} {cmp} CAST(? AS TIMESTAMP)", scope.where_sql);
                    scope.params.push(SqlValue::Text(bound.clone()));
                }
            }
        }
        let data: Vec<ColumnInfo> = scope
            .columns
            .iter()
            .filter(|c| c.role == ColumnRole::Data)
            .cloned()
            .collect();
        let searched = match &pruner {
            Some(p) => p.searchable(case.conn(), &scope.relation.name, data, &needle, req.mode)?,
            None => data,
        };
        let break_down = req.break_down.contains(&scope.relation.name);
        out.push(Target {
            scope,
            searched,
            break_down,
        });
    }
    Ok(out)
}

/// What a /24 find of anything but an IPv4 address is refused with.
const SUBNET_NEEDS: &str = "/24 needs an IPv4 address, such as 203.0.113.7";

/// The first three octets of the IPv4 address `value`, dotted (`a.b.c`):
/// four decimal octets of 0 to 255 and nothing else, as `Ipv4Addr` parses
/// them, so no space, prefix length, leading zero or other notation. Only
/// digits and dots come back, which is what lets `subnet_pattern` write
/// them into a pattern. `Invalid` for anything else.
fn subnet_prefix(value: &str) -> Result<String> {
    let ip: Ipv4Addr = value
        .parse()
        .map_err(|_| EngineError::Invalid(SUBNET_NEEDS.to_string()))?;
    let [a, b, c, _] = ip.octets();
    Ok(format!("{a}.{b}.{c}"))
}

/// The boundary regex of ruling Q9 for the /24 `prefix` (`a.b.c` from
/// `subnet_prefix`, digits and dots only): the prefix, then an octet of 0
/// to 255 without a leading zero, with neither a digit nor a dot on either
/// side. It is bound as a value, never written into SQL.
fn subnet_pattern(prefix: &str) -> String {
    format!(
        r"(^|[^0-9.]){}\.(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])($|[^0-9.])",
        prefix.replace('.', r"\.")
    )
}

fn utc_bound(text: &str) -> Result<String> {
    parse_utc_text(text).ok_or_else(|| {
        EngineError::Invalid(format!(
            "{text:?} is not UTC text (YYYY-MM-DDTHH:MM:SS[.f]Z)"
        ))
    })
}

/// The name each unpivoted cell's text goes under; `_ox_` names are the
/// engine's, so no catalogued column has it.
const CELL: &str = "_ox_v";

/// The parts of a find's statement over one relation: stage one, the
/// rows with a cell that can match, and stage two's test of one cell.
struct Stages {
    /// `CAST(… AS VARCHAR) AS _ox_h`: the row's host.
    host: String,
    /// `, ox_r."<time>"` for the typed primary time, or empty.
    time: String,
    /// The searched cells' text, in `target.searched`'s order.
    cells: Vec<String>,
    /// `FROM … WHERE …` of stage one.
    rows: String,
    rows_params: Vec<SqlValue>,
    /// Stage two's test of the cell named `CELL`.
    test: SqlFragment,
}

/// `Stages` of `target`, or `None` when it has no searched column.
fn stages(req: &FindRequest, target: &Target) -> Result<Option<Stages>> {
    if target.searched.is_empty() {
        return Ok(None);
    }
    let scope = &target.scope;
    let host = match &scope.relation.host_column {
        Some(h) => format!("CAST({ROW_ALIAS}.{} AS VARCHAR)", quote_ident(h)),
        None => "CAST(NULL AS VARCHAR)".into(),
    };
    let time = typed_primary_time(&scope.relation.primary_time, &scope.columns)
        .map(|t| format!(", {ROW_ALIAS}.{}", quote_ident(t)))
        .unwrap_or_default();
    let cells: Vec<String> = target
        .searched
        .iter()
        .map(|c| {
            format!(
                "CAST({ROW_ALIAS}.{} AS VARCHAR)",
                quote_ident(&c.text_column)
            )
        })
        .collect();

    // Stage one: the rows with a cell that can match.
    let contains = |text: String| {
        compile_search(
            &Search::Terms(SearchExpr {
                any: vec![Term { text, column: None }],
                ..Default::default()
            }),
            SearchOptions::default(),
            &target.searched,
        )
    };
    // A /24 match holds the prefix and the dot after it, literally.
    let prefix = match req.mode {
        FindMode::Subnet24 => Some(subnet_prefix(&req.value)?),
        FindMode::Exact | FindMode::Contains => None,
    };
    let rows = match (req.mode, &prefix) {
        (FindMode::Subnet24, Some(prefix)) => contains(format!("{prefix}."))?,
        (FindMode::Contains | FindMode::Subnet24, _) => contains(req.value.clone())?,
        (FindMode::Exact, _) => {
            let mut params = Vec::new();
            let tests: Vec<String> = cells
                .iter()
                .map(|cell| null_safe(&literal_eq_sql(cell, &req.value, false, &mut params)))
                .collect();
            SqlFragment {
                sql: format!("({})", tests.join(" OR ")),
                params,
            }
        }
    };
    // Stage two: which of their cells match.
    let cell = ColumnInfo {
        name: CELL.into(),
        role: ColumnRole::Data,
        text_column: CELL.into(),
        typed_column: None,
        sql_type: None,
        time_semantics: None,
        origin: None,
    };
    let test = compile_filter(&FilterNode::Leaf(cell_test(req, CELL)?), &[cell])?;

    let mut rows_params = scope.params.clone();
    rows_params.extend(rows.params);
    Ok(Some(Stages {
        host,
        time,
        cells,
        rows: format!(
            "FROM {} WHERE ({}) AND {}",
            scope.from_sql, scope.where_sql, rows.sql
        ),
        rows_params,
        test,
    }))
}

/// A subquery holding one row per matching cell of `target`: `_ox_row`,
/// `_ox_h` (the host), the relation's typed primary time under its own
/// name when it has one, `_ox_i` (the cell's index in `target.searched`)
/// and the cell's text. `None` when the relation has no searched column.
/// Its parameters are pushed onto `params` in order.
pub(super) fn cells_sql(
    req: &FindRequest,
    target: &Target,
    params: &mut Vec<SqlValue>,
) -> Result<Option<String>> {
    let Some(st) = stages(req, target)? else {
        return Ok(None);
    };
    params.extend(st.rows_params);
    params.extend(st.test.params);
    Ok(Some(format!(
        "(SELECT * FROM (\
           SELECT {ROW_ALIAS}._ox_row, {host} AS _ox_h{time}, \
           unnest(range({n})) AS _ox_i, unnest([{cells}]) AS {cell_ident} \
           {rows}\
         ) AS ox_u WHERE {test_sql})",
        host = st.host,
        time = st.time,
        n = st.cells.len(),
        cells = st.cells.join(", "),
        cell_ident = quote_ident(CELL),
        rows = st.rows,
        test_sql = st.test.sql,
    )))
}

/// `target`'s stages with stage one's FROM/WHERE narrowed to the rows that
/// truly match (Ruling L), and its parameters: for `Exact` and `Contains`
/// stage one is already the cell test; for `Subnet24`, whose stage one keeps
/// any row holding the prefix, it also asks for a cell passing the boundary
/// regex, run only on those rows. A capped CTE reads these rows, so the cap
/// counts them. `None` when the relation has no searched column.
fn matching_rows(
    req: &FindRequest,
    target: &Target,
) -> Result<Option<(Stages, String, Vec<SqlValue>)>> {
    let Some(mut st) = stages(req, target)? else {
        return Ok(None);
    };
    let mut rows = std::mem::take(&mut st.rows);
    let mut params = std::mem::take(&mut st.rows_params);
    if req.mode == FindMode::Subnet24 {
        // One leaf at a time: a relation may have more searched columns
        // than one filter takes conditions (`MAX_LEAVES`).
        let mut tests = Vec::new();
        for c in &target.searched {
            let leaf = FilterNode::Leaf(cell_test(req, &c.name)?);
            let test = compile_filter(&leaf, std::slice::from_ref(c))?;
            tests.push(test.sql);
            params.extend(test.params);
        }
        rows = format!("{rows} AND ({})", tests.join(" OR "));
    }
    Ok(Some((st, rows, params)))
}

/// What turns insertion order off for one connection's session only.
const UNORDERED: &str = "SET SESSION preserve_insertion_order = false";
/// What puts it back to the database's setting (on, `load::stage` keeps it
/// so). A plain global `SET` does not undo a session's own value.
const ORDERED: &str = "RESET SESSION preserve_insertion_order";

/// Put `case`'s connection back to keeping insertion order, as `unordered`
/// leaves it. `unordered`'s own reset runs while whoever stopped the call
/// may still be interrupting the connection (the app interrupts a stopped
/// query again and again until it returns), and an interrupt that lands on
/// the reset fails it twice over only rarely, but can; so a caller that
/// hands a connection on runs this first, when nothing interrupts it.
/// Harmless on a connection that already keeps insertion order.
pub fn restore_insertion_order(case: &Case) -> Result<()> {
    Ok(case.conn().execute_batch(ORDERED)?)
}

/// `case`'s connection left not keeping insertion order, as an `unordered`
/// call whose reset was interrupted leaves it.
#[cfg(feature = "test-support")]
pub fn insertion_order_off(case: &Case) -> Result<()> {
    Ok(case.conn().execute_batch(UNORDERED)?)
}

/// `run`, with `conn`'s session not keeping insertion order, as every
/// statement over a capped CTE (`capped_ids`, `capped_sql`) is run: a
/// `LIMIT` over a filtered scan that keeps insertion order runs on about
/// one thread (measured on a 150M-row relation: 120 s against 7 s), and
/// which `cap + 1` rows a capped CTE keeps does not matter, since it keeps
/// them all whenever there are no more than `cap`. Every such statement
/// orders what it answers itself, or its reader does. `SET SESSION` is this
/// connection's alone (not its clones', nor the database's), and the guard
/// resets it however `run` ends, trying twice: an interrupt meant for `run`
/// can land on the first try. Should both fail, the session keeps the
/// setting until `restore_insertion_order`, which the app runs on every
/// reader it hands out.
pub(super) fn unordered<T>(conn: &Connection, run: impl FnOnce() -> Result<T>) -> Result<T> {
    struct Reset<'a>(&'a Connection);
    impl Drop for Reset<'_> {
        fn drop(&mut self) {
            // Nothing more to do on a second failure: until a restore, the
            // session only reorders statements that order nothing.
            if self.0.execute_batch(ORDERED).is_err() {
                let _ = self.0.execute_batch(ORDERED);
            }
        }
    }
    conn.execute_batch(UNORDERED)?;
    let _reset = Reset(conn);
    run()
}

/// The ids of `target`'s matching rows (`matching_rows`), at most `cap + 1`
/// of them, as the CTEs `ox_ids{tag} AS MATERIALIZED (SELECT _ox_row …),
/// ox_over{tag} AS (SELECT count(*) > cap AS over …)` to follow `WITH`, with
/// their parameters: what all hits and mark all read, one scan of the
/// relation however many readers, holding only ids (a matching row is a row
/// with a matching cell, so its id is one the find's cells would name).
/// `tag` lets several share a statement. `None` when the relation has no
/// searched column.
pub(super) fn capped_ids(
    req: &FindRequest,
    target: &Target,
    cap: u64,
    tag: &str,
) -> Result<Option<(String, Vec<SqlValue>)>> {
    let Some((_, rows, params)) = matching_rows(req, target)? else {
        return Ok(None);
    };
    Ok(Some((
        format!(
            "ox_ids{tag} AS MATERIALIZED (\
               SELECT {ROW_ALIAS}._ox_row {rows} LIMIT {limit}\
             ), ox_over{tag} AS (SELECT count(*) > {cap} AS over FROM ox_ids{tag})",
            limit = cap.saturating_add(1),
        ),
        params,
    )))
}

/// The cap `target` is searched under: `cap`, or none when the request
/// names it in `break_down`.
pub(super) fn cap_of(target: &Target, cap: u64) -> Option<u64> {
    (!target.break_down).then_some(cap)
}

/// The statement `relation_hits` runs over `target` with a cap: stage one
/// computed once, as a CTE of at most `cap + 1` matching rows
/// (`matching_rows`) holding each row's id, host, typed primary time and
/// searched cells' text. While the CTE holds at most `cap` rows, the
/// statement unpivots and groups them as the uncapped one does, each row
/// `FALSE, _ox_i, _ox_h, count, first, last`; over it, it answers instead
/// one row `TRUE, NULL, _ox_h, …` per host among the CTE's rows. `None`
/// when the relation has no searched column.
fn capped_sql(
    req: &FindRequest,
    target: &Target,
    cap: u64,
    params: &mut Vec<SqlValue>,
) -> Result<Option<String>> {
    let Some((st, rows, rows_params)) = matching_rows(req, target)? else {
        return Ok(None);
    };
    let scope = &target.scope;
    // The time under its own name, read from the CTE.
    let time = typed_primary_time(&scope.relation.primary_time, &scope.columns)
        .map(|t| format!(", {}", quote_ident(t)))
        .unwrap_or_default();
    let kept: Vec<String> = st
        .cells
        .iter()
        .enumerate()
        .map(|(i, cell)| format!("{cell} AS _ox_c{i}"))
        .collect();
    let read: Vec<String> = (0..st.cells.len()).map(|i| format!("_ox_c{i}")).collect();
    let (first, last) = first_last_sql(&scope.relation.primary_time, &scope.columns);
    params.extend(rows_params);
    params.extend(st.test.params);
    Ok(Some(format!(
        "WITH ox_rows AS MATERIALIZED (\
           SELECT {ROW_ALIAS}._ox_row, {host} AS _ox_h{row_time}, {kept} \
           {rows} LIMIT {limit}\
         ), ox_over AS (SELECT count(*) > {cap} AS over FROM ox_rows) \
         SELECT FALSE, {ROW_ALIAS}._ox_i, {ROW_ALIAS}._ox_h, count(*), {first}, {last} \
         FROM (SELECT * FROM (\
           SELECT _ox_row, _ox_h{time}, \
           unnest(range({n})) AS _ox_i, unnest([{read}]) AS {cell_ident} \
           FROM ox_rows WHERE NOT (SELECT over FROM ox_over)\
         ) AS ox_u WHERE {test_sql}) AS {ROW_ALIAS} \
         GROUP BY {ROW_ALIAS}._ox_i, {ROW_ALIAS}._ox_h \
         UNION ALL \
         SELECT DISTINCT TRUE, NULL, _ox_h, NULL, NULL, NULL \
         FROM ox_rows WHERE (SELECT over FROM ox_over)",
        host = st.host,
        row_time = st.time,
        kept = kept.join(", "),
        limit = cap.saturating_add(1),
        n = st.cells.len(),
        read = read.join(", "),
        cell_ident = quote_ident(CELL),
        test_sql = st.test.sql,
    )))
}

/// The leaf a cell of `column` matches `req` by: `eq` (`Exact`) or
/// `contains` (`Contains`) without regard to case, or the /24's boundary
/// regex (`Subnet24`). The find's second stage and a hit's `open` chips
/// both take it from here, so the rows a hit opens are the rows it counts.
fn cell_test(req: &FindRequest, column: &str) -> Result<Leaf> {
    let (op, value, case_sensitive) = match req.mode {
        FindMode::Subnet24 => (Op::Regex, subnet_pattern(&subnet_prefix(&req.value)?), true),
        FindMode::Exact => (Op::Eq, req.value.clone(), false),
        FindMode::Contains => (Op::Contains, req.value.clone(), false),
    };
    Ok(Leaf {
        column: column.to_string(),
        op,
        value: serde_json::Value::String(value),
        case_sensitive,
    })
}

/// `text` cut to `MAX_CHIP_LABEL` characters, with an ellipsis when cut.
fn chip_label(text: String) -> String {
    if text.chars().count() <= MAX_CHIP_LABEL {
        return text;
    }
    let mut cut: String = text.chars().take(MAX_CHIP_LABEL - 1).collect();
    cut.push('…');
    cut
}

fn chip(id: &str, label: String, origin: ChipOrigin, filter: FilterNode) -> Chip {
    Chip {
        id: id.to_string(),
        label: chip_label(label),
        enabled: true,
        origin,
        filter,
    }
}

/// The chips that open exactly the rows of one hit (`FindHit::open`): the
/// cell match on `column`; on a relation with a host column, that host, or
/// for a hit with no host the rows whose host is NULL (an empty text is a
/// host of its own, as the find groups them); and the find's time bounds
/// on the primary time, as it applied them.
fn hit_chips(
    req: &FindRequest,
    scope: &Scope,
    column: &str,
    host: Option<&str>,
) -> Result<Vec<Chip>> {
    let matched = match req.mode {
        FindMode::Exact => format!("{column} = \"{}\"", req.value),
        FindMode::Contains => format!("{column} contains \"{}\"", req.value),
        FindMode::Subnet24 => format!("{column} in {}.0/24", subnet_prefix(&req.value)?),
    };
    let mut out = vec![chip(
        "find-match",
        matched,
        ChipOrigin::Cell,
        FilterNode::Leaf(cell_test(req, column)?),
    )];
    if let Some(h) = &scope.relation.host_column {
        out.push(match host {
            Some(host) => chip(
                "find-host",
                format!("{h} = {host}"),
                ChipOrigin::Cell,
                leaf(h, Op::Eq, text(host), true),
            ),
            None => chip(
                "find-host",
                format!("{h} has no host"),
                ChipOrigin::Cell,
                FilterNode::And(vec![
                    leaf(h, Op::IsEmpty, serde_json::Value::Null, false),
                    leaf(h, Op::Ne, text(""), true),
                ]),
            ),
        });
    }
    out.extend(time_chip(req, scope)?);
    Ok(out)
}

fn leaf(column: &str, op: Op, value: serde_json::Value, case_sensitive: bool) -> FilterNode {
    FilterNode::Leaf(Leaf {
        column: column.to_string(),
        op,
        value,
        case_sensitive,
    })
}

fn text(v: &str) -> serde_json::Value {
    serde_json::Value::String(v.to_string())
}

/// The chip of the find's time bounds on the relation's primary time, as
/// the find applied them; `None` without bounds or a primary time.
fn time_chip(req: &FindRequest, scope: &Scope) -> Result<Option<Chip>> {
    let from = req.from.as_deref().map(utc_bound).transpose()?;
    let to = req.to.as_deref().map(utc_bound).transpose()?;
    if let (Some(time), true) = (&scope.relation.primary_time, from.is_some() || to.is_some()) {
        let mut bounds = Vec::new();
        if let Some(from) = &from {
            bounds.push(leaf(time, Op::Gte, text(from), false));
        }
        if let Some(to) = &to {
            bounds.push(leaf(time, Op::Lte, text(to), false));
        }
        let label = format!(
            "{time} {} → {} UTC",
            from.as_deref().unwrap_or("…"),
            to.as_deref().unwrap_or("…")
        );
        let filter = if bounds.len() == 1 {
            bounds.remove(0)
        } else {
            FilterNode::And(bounds)
        };
        return Ok(Some(chip(
            "find-time",
            label,
            ChipOrigin::DateRange,
            filter,
        )));
    }
    Ok(None)
}

/// How many leaves `node` has.
fn leaves(node: &FilterNode) -> usize {
    match node {
        FilterNode::Leaf(_) => 1,
        FilterNode::Not(inner) => leaves(inner),
        FilterNode::And(children) | FilterNode::Or(children) => children.iter().map(leaves).sum(),
    }
}

/// The chips that open the rows a common relation's note is about
/// (`FindCommon::open`, Ruling I): a cell of any searched column matching
/// as the find tests it; the request's hosts when it names any; and the
/// find's time bounds, as `hit_chips` builds them. Empty when together they
/// are more than `MAX_LEAVES` conditions.
fn common_chips(req: &FindRequest, target: &Target) -> Result<Vec<Chip>> {
    let scope = &target.scope;
    let matched = match req.mode {
        FindMode::Exact => format!("a column = \"{}\"", req.value),
        FindMode::Contains => format!("a column contains \"{}\"", req.value),
        FindMode::Subnet24 => format!("a column in {}.0/24", subnet_prefix(&req.value)?),
    };
    let tests = target
        .searched
        .iter()
        .map(|c| Ok(FilterNode::Leaf(cell_test(req, &c.name)?)))
        .collect::<Result<Vec<_>>>()?;
    let mut out = vec![chip(
        "find-match",
        matched,
        ChipOrigin::Cell,
        FilterNode::Or(tests),
    )];
    // Only a relation with a host column is searched for named hosts.
    if let (Some(h), false) = (&scope.relation.host_column, req.hosts.is_empty()) {
        out.push(match req.hosts.as_slice() {
            [host] => chip(
                "find-host",
                format!("{h} = {host}"),
                ChipOrigin::Cell,
                leaf(h, Op::Eq, text(host), true),
            ),
            hosts => chip(
                "find-host",
                format!("{h} in {}", hosts.join(", ")),
                ChipOrigin::Cell,
                leaf(
                    h,
                    Op::In,
                    serde_json::Value::Array(hosts.iter().map(|h| text(h)).collect()),
                    true,
                ),
            ),
        });
    }
    out.extend(time_chip(req, scope)?);
    if out.iter().map(|c| leaves(&c.filter)).sum::<usize>() > MAX_LEAVES {
        return Ok(Vec::new());
    }
    Ok(out)
}

/// What a find answers for one relation.
enum RelationOutcome {
    /// Its hits, ordered by column and host; empty when it has none.
    Hits(Vec<FindHit>),
    /// Its note, found past the cap, and the hosts of the rows read before
    /// the find stopped counting.
    Common(FindCommon, Vec<Option<String>>),
}

/// The hits of `req` in one relation, ordered by column and host, or with
/// `cap` and more than `cap` matching rows, its note instead.
fn relation_hits(
    conn: &Connection,
    req: &FindRequest,
    zone: &str,
    target: &Target,
    cap: Option<u64>,
) -> Result<RelationOutcome> {
    let mut params = Vec::new();
    let scope = &target.scope;
    // The cells keep the typed primary time under its own name, so the
    // group span reads it the way every other query does.
    let (first, last) = first_last_sql(&scope.relation.primary_time, &scope.columns);
    let sql = match cap {
        Some(cap) => capped_sql(req, target, cap, &mut params)?,
        None => cells_sql(req, target, &mut params)?.map(|cells| {
            format!(
                "SELECT FALSE, {ROW_ALIAS}._ox_i, {ROW_ALIAS}._ox_h, count(*), {first}, {last} \
                 FROM {cells} AS {ROW_ALIAS} GROUP BY {ROW_ALIAS}._ox_i, {ROW_ALIAS}._ox_h"
            )
        }),
    };
    let Some(sql) = sql else {
        return Ok(RelationOutcome::Hits(Vec::new()));
    };
    let time_semantics = primary_time_semantics(&scope.relation.primary_time, &scope.columns);
    let converts = time_semantics == Some(TimeSemantics::Utc);
    let shown = |t: &Option<String>| t.as_deref().map(|t| instant_shown(t, zone, converts));
    // `conn` is a worker's of `find_pruned`, set `UNORDERED`: the capped
    // statement's LIMIT runs on every thread (`unordered`).
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query(params_from_iter(params))?;
    let mut out = Vec::new();
    let mut common_hosts: Option<Vec<Option<String>>> = None;
    while let Some(row) = rows.next()? {
        if row.get::<_, bool>(0)? {
            common_hosts.get_or_insert_with(Vec::new).push(row.get(2)?);
            continue;
        }
        let index: i64 = row.get(1)?;
        let column = usize::try_from(index)
            .ok()
            .and_then(|i| target.searched.get(i))
            .ok_or_else(|| {
                EngineError::Internal(format!("find produced an unknown cell index {index}"))
            })?;
        let (first, last): (Option<String>, Option<String>) = (row.get(4)?, row.get(5)?);
        let host: Option<String> = row.get(2)?;
        out.push(FindHit {
            open: hit_chips(req, scope, &column.name, host.as_deref())?,
            relation: scope.relation.name.clone(),
            column: column.name.clone(),
            host,
            count: as_count(row.get(3)?),
            first_shown: shown(&first),
            last_shown: shown(&last),
            first,
            last,
            time_semantics,
        });
    }
    if let (Some(hosts), Some(cap)) = (common_hosts, cap) {
        let note = FindCommon {
            relation: scope.relation.name.clone(),
            rows_at_least: cap,
            open: common_chips(req, target)?,
        };
        return Ok(RelationOutcome::Common(note, hosts));
    }
    out.sort_by(|a, b| {
        (&a.column, a.host.is_none(), &a.host).cmp(&(&b.column, b.host.is_none(), &b.host))
    });
    Ok(RelationOutcome::Hits(out))
}

/// What `find_row_ids` answers: the ids of the rows marked, and the
/// relations left out of them because the value is found in more than
/// `FIND_BREAKDOWN_CAP` of their rows (`left_out_note` says so).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct FindRowIds {
    /// By relation and then id.
    pub ids: Vec<i64>,
    /// Relation names, in relation order.
    pub left_out: Vec<String>,
}

/// What all hits and mark all say of a relation they left out
/// (`FindRowIds::left_out`, `MergedListing::left_out`).
pub fn left_out_note(relation: &str) -> String {
    format!(
        "{relation} not included: found in more than {} rows. Break it down to include it.",
        with_commas(u128::from(FIND_BREAKDOWN_CAP))
    )
}

/// The ids of the rows `req` finds, each once however many of its cells
/// match, by relation and then id: what *mark all hits* marks (ruling
/// Q11). A relation the value is found in more than `FIND_BREAKDOWN_CAP`
/// rows of is left out, and named in `left_out`, unless the request names
/// it in `break_down`. At most `cap` ids, which is 1 to `MAX_ACTION_ROWS`;
/// a find with more rows in the relations it includes is `Invalid` naming
/// how many it has, never cut. Each relation is asked for at most the ids
/// there is still room for and one more, so no more than `cap + 1` ids are
/// ever held; only a refusal counts the whole find. `Invalid` too for
/// whatever `find` refuses.
///
/// Every statement runs under `interruptible`, so setting `cancel` stops
/// the one running, in the middle of its run, and the call answers
/// `Invalid` "cancelled"; the flag is also read before each statement.
pub fn find_row_ids(
    case: &Case,
    req: &FindRequest,
    cap: u32,
    cancel: &AtomicBool,
) -> Result<FindRowIds> {
    find_row_ids_within(case, req, cap, FIND_BREAKDOWN_CAP, cancel, None)
}

/// `find_row_ids` with `breakdown` in place of `FIND_BREAKDOWN_CAP`. Built
/// only with `test-support`.
#[cfg(feature = "test-support")]
pub fn find_row_ids_with_cap(
    case: &Case,
    req: &FindRequest,
    cap: u32,
    breakdown: u64,
    cancel: &AtomicBool,
) -> Result<FindRowIds> {
    find_row_ids_within(case, req, cap, breakdown, cancel, None)
}

/// `find_row_ids` with each statement a held scan, as `coverage_tested`
/// makes one: every batch of its rows calls `hook` with
/// `ScanEvent::Running` from inside DuckDB, and the statement runs until
/// something stops it; the hook hears `ScanEvent::Interrupted` when
/// DuckDB's interrupt ended it. Built only with `test-support`.
#[cfg(feature = "test-support")]
pub fn find_row_ids_tested(
    case: &Case,
    req: &FindRequest,
    cap: u32,
    cancel: &AtomicBool,
    hook: std::sync::Arc<ScanHook>,
) -> Result<FindRowIds> {
    crate::overview::held::register(case.conn(), std::sync::Arc::clone(&hook))?;
    find_row_ids_within(
        case,
        req,
        cap,
        FIND_BREAKDOWN_CAP,
        cancel,
        Some(hook.as_ref()),
    )
}

/// What a cancelled `find_row_ids` answers, as a cancelled SQL query does.
fn cancelled() -> EngineError {
    EngineError::Invalid("cancelled".to_string())
}

/// `cells` (a `cells_sql` subquery) as the FROM of a statement over its
/// cells, aliased `ROW_ALIAS`, with the condition every row must meet:
/// as it is, or with `held` a held scan (`find_row_ids_tested`).
fn cells_from(cells: &str, held: bool) -> (String, String) {
    if held {
        (
            format!("{cells} AS {ROW_ALIAS} CROSS JOIN range(100000000000) AS ox_held(n)"),
            // `HELD_FN` answers NULL for every row.
            format!("{HELD_FN}(ox_held.n) IS NULL"),
        )
    } else {
        (format!("{cells} AS {ROW_ALIAS}"), "TRUE".to_string())
    }
}

/// Run one of `find_row_ids`' statements on `conn` under `cancel`, telling
/// `hook` when DuckDB's interrupt ended it.
fn watched_read<T>(
    conn: &Connection,
    cancel: &AtomicBool,
    hook: Option<&ScanHook>,
    run: impl FnOnce() -> Result<T>,
) -> Result<T> {
    if cancel.load(Ordering::SeqCst) {
        return Err(cancelled());
    }
    interruptible(conn, cancel, || {
        let out = run();
        if let (Some(hook), Err(EngineError::Db(e))) = (hook, &out) {
            if is_interrupt(e) {
                hook(ScanEvent::Interrupted);
            }
        }
        out
    })
}

/// A statement over one relation's matching rows, each once, as
/// `find_row_ids` and `hit_rows` run it: `select` is given the FROM, the
/// condition and the id expression of a statement over the relation's
/// matching rows (`cells_from`; the expression is `DISTINCT`-qualified when
/// a row may come more than once), and answers a SELECT whose rows each
/// start with a boolean, FALSE. Under a cap (`cap_of`), the relation's
/// matching ids are read once (`capped_ids`) and, when they are over the
/// cap, the statement answers a single row whose boolean is TRUE instead.
/// Broken down, it reads the find's cells (`cells_sql`), one per matching
/// cell. `None` when the relation has no searched column. Its parameters
/// are pushed onto `params`; `select` may add its own after them.
fn per_relation_sql(
    req: &FindRequest,
    target: &Target,
    cap: Option<u64>,
    held: bool,
    params: &mut Vec<SqlValue>,
    select: impl FnOnce(&str, &str, &str) -> String,
) -> Result<Option<String>> {
    match cap {
        Some(cap) => {
            let Some((with, with_params)) = capped_ids(req, target, cap, "")? else {
                return Ok(None);
            };
            params.extend(with_params);
            let ids = "(SELECT _ox_row FROM ox_ids WHERE NOT (SELECT over FROM ox_over))";
            let (from, cond) = cells_from(ids, held);
            Ok(Some(format!(
                "WITH {with} {inner} UNION ALL SELECT TRUE, NULL FROM ox_over WHERE over",
                inner = select(&from, &cond, &format!("{ROW_ALIAS}._ox_row")),
            )))
        }
        None => {
            let Some(cells) = cells_sql(req, target, params)? else {
                return Ok(None);
            };
            let (from, cond) = cells_from(&cells, held);
            Ok(Some(select(
                &from,
                &cond,
                &format!("DISTINCT {ROW_ALIAS}._ox_row"),
            )))
        }
    }
}

fn find_row_ids_within(
    case: &Case,
    req: &FindRequest,
    cap: u32,
    breakdown: u64,
    cancel: &AtomicBool,
    hook: Option<&ScanHook>,
) -> Result<FindRowIds> {
    let most = usize::try_from(cap).unwrap_or(usize::MAX);
    if most == 0 || most > MAX_ACTION_ROWS {
        return Err(EngineError::Invalid(format!(
            "mark all hits takes 1 to {} rows, not {cap}",
            with_commas(MAX_ACTION_ROWS as u128)
        )));
    }
    let req = &resolved(case, req)?;
    let subjects = subjects(case)?;
    let targets = targets(case, req, &subjects)?;
    let conn = case.conn();
    // Every statement here orders its ids (`ORDER BY 1`) or only counts.
    unordered(conn, || {
        let mut out = FindRowIds {
            ids: Vec::new(),
            left_out: Vec::new(),
        };
        for target in &targets {
            let mut params = Vec::new();
            let sql = per_relation_sql(
                req,
                target,
                cap_of(target, breakdown),
                hook.is_some(),
                &mut params,
                |from, held, id| {
                    format!(
                        "SELECT FALSE, _ox_row FROM (\
                           SELECT {id} AS _ox_row FROM {from} WHERE {held} ORDER BY 1 LIMIT ?\
                         )"
                    )
                },
            )?;
            let Some(sql) = sql else {
                continue;
            };
            // `ids` never holds more than `most` here, so the room is at least 1.
            let room = most + 1 - out.ids.len();
            params.push(SqlValue::BigInt(i64::try_from(room).unwrap_or(i64::MAX)));
            let read = watched_read(conn, cancel, hook, || {
                Ok(conn
                    .prepare(&sql)?
                    .query_map(params_from_iter(params), |r| {
                        Ok((r.get::<_, bool>(0)?, r.get::<_, Option<i64>>(1)?))
                    })?
                    .collect::<std::result::Result<Vec<_>, _>>()?)
            })?;
            if read.iter().any(|(over, _)| *over) {
                out.left_out.push(target.scope.relation.name.clone());
                continue;
            }
            let mut found: Vec<i64> = read.into_iter().filter_map(|(_, id)| id).collect();
            found.sort_unstable();
            out.ids.extend(found);
            if out.ids.len() > most {
                let (total, left_out) = hit_rows(conn, req, &targets, breakdown, cancel, hook)?;
                // What the count leaves out, in the words the action uses.
                let notes = left_out
                    .iter()
                    .map(|r| format!(" {}", left_out_note(r)))
                    .collect::<String>();
                return Err(EngineError::Invalid(format!(
                    "mark all hits takes at most {} rows; this find has {}.{notes}",
                    with_commas(u128::from(cap)),
                    with_commas(u128::from(total))
                )));
            }
        }
        if cancel.load(Ordering::SeqCst) {
            return Err(cancelled());
        }
        Ok(out)
    })
}

/// How many rows `req` finds in `targets`, each once, leaving out the
/// relations it finds in more than `breakdown` rows of (as `find_row_ids`
/// does), and the names of those, in relation order; each statement run as
/// `find_row_ids` runs its own.
fn hit_rows(
    conn: &Connection,
    req: &FindRequest,
    targets: &[Target],
    breakdown: u64,
    cancel: &AtomicBool,
    hook: Option<&ScanHook>,
) -> Result<(u64, Vec<String>)> {
    let mut total: u64 = 0;
    let mut left_out = Vec::new();
    for target in targets {
        let mut params = Vec::new();
        let sql = per_relation_sql(
            req,
            target,
            cap_of(target, breakdown),
            hook.is_some(),
            &mut params,
            |from, held, id| format!("SELECT FALSE, count({id}) FROM {from} WHERE {held}"),
        )?;
        let Some(sql) = sql else {
            continue;
        };
        let read = watched_read(conn, cancel, hook, || {
            Ok(conn
                .prepare(&sql)?
                .query_map(params_from_iter(params), |r| {
                    Ok((r.get::<_, bool>(0)?, r.get::<_, Option<i64>>(1)?))
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?)
        })?;
        if read.iter().any(|(over, _)| *over) {
            left_out.push(target.scope.relation.name.clone());
            continue;
        }
        let n = read.iter().filter_map(|(_, n)| *n).sum::<i64>();
        total = total.saturating_add(as_count(n));
    }
    Ok((total, left_out))
}
