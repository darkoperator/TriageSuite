//! The relations a trace report feeds.
//!
//! A trace is TriageSuite's reading of the event logs of several hosts: its
//! rows say what follows from records and are no records themselves.
//! `trace_sources` names the records each row rests on.

use crate::annot::{bind_ids, find_row, no_row, LocatedRow, Standing};
use crate::case::Case;
use crate::catalog::{self, ColumnInfo, ColumnRole, SqlType};
use crate::error::{EngineError, Result};
use crate::listing::{check_limit, fetch_limit, Listing};
use crate::load::stage::source_schema;
use crate::load::trace_hosts::HostNames;
use crate::query::check_offset;
use crate::record::host_key;
use duckdb::types::Value;
use duckdb::{params, params_from_iter, Connection};
use std::collections::{BTreeMap, BTreeSet};
use triage_core::output::duckdb::sql::{quote_ident, quote_literal};

/// The relation of event records, which a run feeds.
pub const EVENT_RELATION: &str = "evtxtriage_events";

/// How many rows `RecordMatch::Several` lists at most.
const MAX_RECORD_MATCHES: usize = 20;

/// How many names `RecordMatch::HostUnclear` lists at most.
const MAX_UNCLEAR_HOSTS: usize = 20;

/// The relations `load_traces` feeds: the four CSV files of a trace, and
/// every record its rows cite.
pub const TRACE_RELATIONS: [&str; 5] = [
    "trace_sessions",
    "trace_actions",
    "trace_edges",
    "trace_gaps",
    "trace_sources",
];

/// The relation of the records the rows of the others cite.
const SOURCES: &str = TRACE_RELATIONS[4];

/// Whether `name` is one kept for a relation of traces. Of a relation in the
/// case ask `RelationInfo::is_trace`: a case of before the names were kept
/// can have a loose file under one.
pub fn is_trace_relation(name: &str) -> bool {
    TRACE_RELATIONS.contains(&name)
}

/// A record a trace row cites, and the event row it is in the case.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct SourceRecord {
    /// The host by the case's spelling, or by the trace's when the case does
    /// not have it or the names do not tell (`RecordMatch::HostUnclear`).
    pub host: String,
    pub file: String,
    /// `None` for a file that is no event log.
    pub channel: Option<String>,
    pub event_id: Option<i64>,
    pub record_id: Option<i64>,
    /// When the record was written, as the trace says it.
    pub time: Option<String>,
    pub found: RecordMatch,
}

/// What the case has of a cited record.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RecordMatch {
    /// One event row. `time_checked` is false when the trace gives no time to
    /// compare: record numbers start again when a log is cleared, so the row
    /// can then be another record.
    Row { row_id: i64, time_checked: bool },
    /// `total` event rows, more than one, of which the first
    /// `MAX_RECORD_MATCHES` are listed.
    Several {
        row_ids: Vec<i64>,
        total: u64,
        time_checked: bool,
    },
    /// No active event row is this record, and `total` rows of earlier runs
    /// of the host, which newer ones replaced, are: the first
    /// `MAX_RECORD_MATCHES` of them. They are in the case, and in no view of
    /// it. One record can be in more than one run.
    Superseded {
        row_ids: Vec<i64>,
        total: u64,
        time_checked: bool,
    },
    /// The host has event rows in the case, and none is this record, of a
    /// run that was replaced neither.
    NotFound,
    /// The case has no event row of the host, or does not have the host.
    HostNotInCase,
    /// The names do not tell whether the host is one of `hosts`: the first
    /// `MAX_UNCLEAR_HOSTS` of the case it can be, with event rows or without.
    HostUnclear { hosts: Vec<String> },
    /// The trace cites a log or file as a whole, and no record of it.
    LogOnly,
}

/// The records the trace row `row_id` cites, in the trace's order, each with
/// the event row it is in the case. Up to `limit` from `offset`.
///
/// A record is an active row of `EVENT_RELATION` with its host, channel,
/// record number, event ID and time. One that has all but the time is
/// another record. The times are compared as `TIMESTAMP`s, so their seventh
/// decimal and their format do not decide. Only for a record that no active
/// row is are the rows looked in, by the same rules, that a newer run of the
/// host replaced (`RecordMatch::Superseded`); never those of a removed run.
///
/// The host is looked for among those the case has now (`case_hosts`), by the
/// rules a trace is loaded by (`HostNames`): its events can have come after
/// the trace, under another spelling. A host without event rows counts, since
/// a name can be its as well.
///
/// The records of a host whose own run lacks a column a record is known by
/// read `NotFound`. That no run looked in has it is an error.
///
/// A row of `trace_sources` cites the one record it names. A row of a removed
/// trace has none, as `row_view` shows it without its fields. `NotFound` for
/// a row no source loaded; `Invalid` for one that is not from a trace, and
/// when no events looked in have a column a record is known by.
pub fn source_records(
    case: &Case,
    row_id: i64,
    limit: u32,
    offset: u64,
) -> Result<Listing<SourceRecord>> {
    check_limit(limit)?;
    check_offset(offset)?;
    let row =
        find_row(case.conn(), row_id)?.ok_or_else(|| EngineError::NotFound(no_row(row_id)))?;
    if !row.derived {
        return Err(EngineError::Invalid(format!(
            "row {row_id} is not from a trace, so it cites no records"
        )));
    }
    if row.standing == Standing::Removed {
        return Ok(Listing::from_fetched(Vec::new(), limit));
    }
    // The table of the row's own source: another trace has rows of the same
    // ids, and after a removal even the same name.
    let sources = format!(
        "{}.{}",
        quote_ident(&source_schema(row.source_id)),
        quote_ident(SOURCES)
    );
    let mut page = cited(case, &row, &sources, limit, offset)?;
    find_records(case, row.source_id, &sources, &mut page.items)?;
    Ok(Listing {
        items: page.items.into_iter().map(|c| c.record).collect(),
        truncated: page.truncated,
    })
}

/// A cited record and what a lookup needs of it.
struct Cited {
    /// Its row of `trace_sources`.
    row_id: i64,
    /// Whole, also where `SourceRecord::record_id` cannot hold it.
    number: Option<u64>,
    has_time: bool,
    record: SourceRecord,
}

/// The records `row` cites, by its source's `sources` table, none looked up.
fn cited(
    case: &Case,
    row: &LocatedRow,
    sources: &str,
    limit: u32,
    offset: u64,
) -> Result<Listing<Cited>> {
    let citing = if row.relation == SOURCES {
        "_ox_row = ?".to_string()
    } else {
        format!(
            "row_table = {} AND row_id = (SELECT id FROM {} WHERE _ox_row = ?)",
            quote_literal(&row.relation),
            row.table
        )
    };
    let mut stmt = case.conn().prepare(&format!(
        "SELECT _ox_row, coalesce(host, ''), file, channel, event_id, {SOURCE_NUMBER}, \
                time_utc__text, {SOURCE_TIME} IS NOT NULL \
         FROM {sources} WHERE {citing} ORDER BY _ox_row LIMIT ? OFFSET ?"
    ))?;
    let rows = stmt
        .query_map(params![row.row_id, fetch_limit(limit), offset], |r| {
            let number: Option<u64> = r.get(5)?;
            Ok(Cited {
                row_id: r.get(0)?,
                number,
                has_time: r.get(7)?,
                record: SourceRecord {
                    host: r.get(1)?,
                    file: r.get(2)?,
                    channel: r.get(3)?,
                    event_id: r.get(4)?,
                    record_id: number.and_then(|n| i64::try_from(n).ok()),
                    time: r.get(6)?,
                    found: RecordMatch::LogOnly,
                },
            })
        })?
        .collect::<std::result::Result<_, _>>()?;
    Ok(Listing::from_fetched(rows, limit))
}

/// Set `found` of each of `page`, records of source `source_id` in its table
/// `sources`.
fn find_records(case: &Case, source_id: i64, sources: &str, page: &mut [Cited]) -> Result<()> {
    let in_case = case_hosts(case.conn())?;
    let (names, lead) = trace_hosts(case.conn(), source_id)?;
    let known: BTreeSet<String> = in_case.keys().cloned().collect();
    let hosts = HostNames::new(&names, &lead, &known);
    // The spellings of each host, by its key.
    let mut spellings: BTreeMap<String, Vec<&String>> = BTreeMap::new();
    for host in in_case.keys() {
        spellings.entry(host_key(host)).or_default().push(host);
    }
    // A cited host, and each spelling of it that has events.
    let mut active = BTreeSet::new();
    let mut superseded = BTreeSet::new();
    for Cited { number, record, .. } in page.iter_mut() {
        let name = record.host.clone();
        let host = hosts.known(&name);
        if let Some(host) = host {
            record.host = host.to_string();
        }
        if number.is_none() {
            continue;
        }
        let Some(host) = host else {
            let unclear = hosts.unclear(&name).into_iter().map(String::from);
            let hosts: Vec<String> = unclear.take(MAX_UNCLEAR_HOSTS).collect();
            record.found = if hosts.is_empty() {
                RecordMatch::HostNotInCase
            } else {
                RecordMatch::HostUnclear { hosts }
            };
            continue;
        };
        record.found = RecordMatch::HostNotInCase;
        for spelling in spellings.get(&host_key(host)).into_iter().flatten() {
            let pair = || (name.clone(), spelling.to_string());
            let has = in_case.get(*spelling).copied().unwrap_or_default();
            if has.active {
                active.insert(pair());
            }
            if has.superseded {
                superseded.insert(pair());
            }
            if has.active || has.superseded {
                record.found = RecordMatch::NotFound;
            }
        }
    }

    let mut lacking = None;
    let mut looked = false;
    for (pairs, is_active) in [(active, true), (superseded, false)] {
        let is_open = |c: &Cited| c.record.found == RecordMatch::NotFound;
        if pairs.is_empty() || !page.iter().any(is_open) {
            continue;
        }
        let places = if is_active {
            active_events(case, &pairs)
        } else {
            superseded_events(case, &pairs)
        };
        let places = match places {
            Ok(places) => places,
            Err(e @ EngineError::Invalid(_)) => {
                lacking.get_or_insert(e);
                continue;
            }
            Err(e) => return Err(e),
        };
        looked = true;
        let mut matches = matches(case.conn(), sources, page, &pairs, &places)?;
        for cited in page.iter_mut() {
            if let Some((total, row_ids)) = matches.remove(&cited.row_id) {
                cited.record.found = outcome(row_ids, total, cited.has_time, is_active);
            }
        }
    }
    match lacking {
        Some(e) if !looked => Err(e),
        _ => Ok(()),
    }
}

/// What the event rows a record is in say of it.
fn outcome(row_ids: Vec<i64>, total: u64, time_checked: bool, is_active: bool) -> RecordMatch {
    match row_ids.as_slice() {
        _ if !is_active => RecordMatch::Superseded {
            row_ids,
            total,
            time_checked,
        },
        [row_id] if total == 1 => RecordMatch::Row {
            row_id: *row_id,
            time_checked,
        },
        _ => RecordMatch::Several {
            row_ids,
            total,
            time_checked,
        },
    }
}

/// Event rows to look in: those of `hosts` in `table`.
struct Place {
    table: String,
    columns: EventColumns,
    hosts: BTreeSet<String>,
}

/// The active event rows of the hosts of `pairs`. `Invalid`, naming the
/// column, when they lack one.
fn active_events(case: &Case, pairs: &BTreeSet<(String, String)>) -> Result<Vec<Place>> {
    let present = catalog::view_column_names(case.conn(), EVENT_RELATION)?;
    let columns = catalog::catalogued_columns(case, EVENT_RELATION)?;
    Ok(vec![Place {
        table: format!("main.{}", quote_ident(EVENT_RELATION)),
        columns: EventColumns::read(&columns, &present)?,
        hosts: pairs.iter().map(|(_, host)| host.clone()).collect(),
    }])
}

/// The event rows of the hosts of `pairs` that newer runs replaced, by the
/// run they are of. A run that lacks a column is left out; `Invalid`, naming
/// it, when each one does.
fn superseded_events(case: &Case, pairs: &BTreeSet<(String, String)>) -> Result<Vec<Place>> {
    let wanted: BTreeSet<&str> = pairs.iter().map(|(_, host)| host.as_str()).collect();
    let mut by_source: BTreeMap<i64, BTreeSet<String>> = BTreeMap::new();
    let mut stmt = case.conn().prepare(
        "SELECT d.source_id, d.host FROM ox.source_dataset d \
         JOIN ox.source s ON s.id = d.source_id \
         WHERE d.relation = ? AND NOT d.active AND NOT s.removed AND s.kind = 'run' \
           AND d.rows > 0 AND d.host IS NOT NULL",
    )?;
    let rows = stmt.query_map(params![EVENT_RELATION], |r| {
        Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
    })?;
    for row in rows {
        let (source, host) = row?;
        if wanted.contains(host.as_str()) {
            by_source.entry(source).or_default().insert(host);
        }
    }
    let catalogued = catalog::catalogued_columns(case, EVENT_RELATION)?;
    let mut places = Vec::new();
    let mut lacking = None;
    for (source, hosts) in by_source {
        let schema = source_schema(source);
        let present = catalog::physical_columns(case.conn(), &schema, EVENT_RELATION)?;
        match EventColumns::read(&catalogued, &present) {
            Ok(columns) => places.push(Place {
                table: format!("{}.{}", quote_ident(&schema), quote_ident(EVENT_RELATION)),
                columns,
                hosts,
            }),
            Err(e) => lacking = Some(e),
        }
    }
    match lacking {
        Some(e) if places.is_empty() => Err(e),
        _ => Ok(places),
    }
}

/// The event rows in `places` that are the records of `page` still
/// `NotFound`: by the record's row in `sources`, how many there are and the
/// first `MAX_RECORD_MATCHES`. `pairs` has each spelling a cited host has.
fn matches(
    conn: &Connection,
    sources: &str,
    page: &[Cited],
    pairs: &BTreeSet<(String, String)>,
    places: &[Place],
) -> Result<BTreeMap<i64, (u64, Vec<i64>)>> {
    let open = || {
        let open = page.iter();
        open.filter(|c| c.record.found == RecordMatch::NotFound)
    };
    let numbers: BTreeSet<u64> = open().filter_map(|c| c.number).collect();
    let (Some(first), Some(last)) = (numbers.first(), numbers.last()) else {
        return Ok(BTreeMap::new());
    };
    let text = |host: &String| Value::Text(host.clone());
    let mut bound: Vec<Value> = pairs.iter().flat_map(|(a, b)| [text(a), text(b)]).collect();
    // The conditions on the host and the numbers repeat the join's, so that
    // DuckDB can skip the files and row groups that hold none of them.
    let mut arms = Vec::new();
    for Place {
        table,
        columns: e,
        hosts,
    } in places
    {
        arms.push(format!(
            "SELECT _ox_row AS row_id, {host} AS host, {channel} AS channel, \
                    {number} AS number, {event_id} AS event_id, {time} AS time \
             FROM {table} \
             WHERE {host} IN ({host_marks}) AND {number} BETWEEN ? AND ? \
               AND {number} IN ({number_marks})",
            host = e.host,
            channel = e.channel,
            number = e.number,
            event_id = e.event_id,
            time = e.time,
            host_marks = marks(hosts.len()),
            number_marks = marks(numbers.len()),
        ));
        bound.extend(hosts.iter().map(text));
        let range = [first, last].into_iter().chain(&numbers);
        bound.extend(range.map(|n| Value::UBigInt(*n)));
    }
    let (ids, bound_ids) = bind_ids(&open().map(|c| c.row_id).collect::<Vec<_>>());
    bound.push(Value::Text(bound_ids));
    let sql = format!(
        "SELECT s._ox_row, count(*), \
                CAST(to_json(min(e.row_id, {MAX_RECORD_MATCHES})) AS VARCHAR) \
         FROM {sources} s \
         JOIN (VALUES {pair_marks}) h(cited, host) ON h.cited = s.host \
         JOIN ({events}) e ON e.host = h.host AND e.channel = s.channel \
            AND e.number = {SOURCE_NUMBER} AND e.event_id = s.event_id \
            AND ({SOURCE_TIME} IS NULL OR e.time = {SOURCE_TIME}) \
         WHERE s._ox_row IN {ids} GROUP BY s._ox_row",
        pair_marks = vec!["(?, ?)"; pairs.len()].join(", "),
        events = arms.join(" UNION ALL "),
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params_from_iter(bound), |r| {
        Ok((r.get(0)?, r.get(1)?, r.get::<_, String>(2)?))
    })?;
    let mut found = BTreeMap::new();
    for row in rows {
        let (id, total, row_ids) = row?;
        let row_ids = serde_json::from_str(&row_ids)
            .map_err(|e| EngineError::Internal(format!("a list of row ids: {e}")))?;
        found.insert(id, (total, row_ids));
    }
    Ok(found)
}

/// The number and the time of a row of `trace_sources`, from their texts, by
/// the casts `EventColumns` makes too.
const SOURCE_NUMBER: &str = "TRY_CAST(record_id__text AS UBIGINT)";
const SOURCE_TIME: &str = "TRY_CAST(time_utc__text AS TIMESTAMP)";

/// The SQL of what a record is known by, over the columns of `EVENT_RELATION`.
struct EventColumns {
    host: String,
    channel: String,
    number: String,
    event_id: String,
    time: String,
}

impl EventColumns {
    /// Of `columns`, by those `present` in the rows, in lower case. `Invalid`,
    /// naming the column, when they lack one.
    fn read(columns: &[ColumnInfo], present: &BTreeSet<String>) -> Result<EventColumns> {
        let has = |name: &str| present.contains(&name.to_lowercase());
        let mut own = columns.iter().filter(|c| has(&c.text_column));
        let column = |name: &str| {
            own.clone().find(|c| c.name == name).ok_or_else(|| {
                EngineError::Invalid(format!(
                    "{EVENT_RELATION} has no column {name}, so no record can be found in it"
                ))
            })
        };
        let text = |name: &str| Ok::<_, EngineError>(quote_ident(&column(name)?.text_column));
        // The typed column where there is one: only it has the statistics that
        // let DuckDB skip a row group.
        let number = |name: &str| {
            let info = column(name)?;
            let typed = info
                .typed_column
                .as_deref()
                .filter(|typed| has(typed))
                .filter(|_| matches!(info.sql_type, Some(SqlType::BigInt | SqlType::UBigInt)));
            Ok::<_, EngineError>(match typed {
                Some(typed) => quote_ident(typed),
                None => format!("TRY_CAST({} AS UBIGINT)", quote_ident(&info.text_column)),
            })
        };
        let (channel, number_of, event_id) = (
            text("Channel")?,
            number("EventRecordId")?,
            number("EventId")?,
        );
        let time = format!("TRY_CAST({} AS TIMESTAMP)", text("TimeCreated")?);
        let host = own
            .find(|c| c.role == ColumnRole::Host)
            .ok_or_else(|| EngineError::Internal(format!("{EVENT_RELATION} has no host column")))?;
        Ok(EventColumns {
            host: quote_ident(&host.text_column),
            channel,
            number: number_of,
            event_id,
            time,
        })
    }
}

/// Whether a host has event rows in the case.
#[derive(Debug, Clone, Copy, Default)]
struct HasEvents {
    active: bool,
    /// Of a run that a newer one replaced.
    superseded: bool,
}

/// The hosts a source other than a trace gives the case, each with whether
/// it has event rows. A trace's own do not count: they are names it read, and
/// would make every one it cites exact. A loose file under the name of the
/// events holds none.
fn case_hosts(conn: &Connection) -> Result<BTreeMap<String, HasEvents>> {
    const EVENTS: &str = "d.relation = $1 AND r.kind = 'dataset' AND d.rows > 0";
    let sql = format!(
        "SELECT d.host, bool_or(d.active AND {EVENTS}), \
                bool_or(NOT d.active AND s.kind = 'run' AND {EVENTS}) \
         FROM ox.source_dataset d \
         JOIN ox.source s ON s.id = d.source_id \
         JOIN ox.relation r ON r.name = d.relation \
         WHERE NOT s.removed AND s.kind <> 'trace' AND d.host IS NOT NULL \
         GROUP BY d.host"
    );
    Ok(conn
        .prepare(&sql)?
        .query_map(params![EVENT_RELATION], |r| {
            let has = HasEvents {
                active: r.get(1)?,
                superseded: r.get(2)?,
            };
            Ok((r.get(0)?, has))
        })?
        .collect::<std::result::Result<_, _>>()?)
}

/// Every host name in the rows of the trace `source_id`, as it spells them,
/// and its lead. What the case made of them when it was loaded does not
/// count: a host that came later can make the name unclear.
fn trace_hosts(conn: &Connection, source_id: i64) -> Result<(BTreeSet<String>, String)> {
    let schema = quote_ident(&source_schema(source_id));
    let names = TRACE_RELATIONS.map(|relation| {
        let table = quote_ident(relation);
        let lead = if relation == SOURCES {
            "NULL"
        } else {
            "trace_lead"
        };
        format!("SELECT host, {lead} AS lead FROM {schema}.{table}")
    });
    // A trace without rows but its sources' has no lead stored, and no row
    // that cites one.
    let sql = format!(
        "SELECT DISTINCT host, lead FROM ({})",
        names.join(" UNION ALL ")
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, Option<String>>(0)?,
            r.get::<_, Option<String>>(1)?,
        ))
    })?;
    let mut hosts = BTreeSet::new();
    let mut found = String::new();
    for row in rows {
        let (host, lead) = row?;
        hosts.extend(host);
        found = lead.unwrap_or(found);
    }
    Ok((hosts, found))
}

/// `n` parameters of a list in SQL.
fn marks(n: usize) -> String {
    vec!["?"; n].join(", ")
}
