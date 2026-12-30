//! Occurrence numbers, worked out only where they are needed.
//!
//! Two byte-identical rows of one source's relation share an `_ox_hash`;
//! their occurrence numbers tell them apart: 1, 2, ... in `_ox_row` order,
//! as `stage::materialize` numbers `_ox_occ`. Supersession and a row's
//! standing match rows across runs on (hash, occurrence).
//!
//! A table source stores both. A Parquet source stores neither: its view
//! computes the hash, and the occurrence is numbered here, over as few
//! rows as can hold every repeat. Rows with the same hash have the same
//! text in every column, so the same host and the same primary time; the
//! rows to hash are those whose host and primary-time text equal a wanted
//! row's (the host's rows when the relation has no primary time, or either
//! source does not have its column), and those are found by plain column
//! filters, which a Parquet read prunes by.

use super::stage::{host_column, source_schema};
use crate::annot::{bind_ids, IDS_PER_STATEMENT};
use crate::catalog::physical_columns;
use crate::error::Result;
use duckdb::types::Value as SqlValue;
use duckdb::{params, params_from_iter, Connection};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use triage_core::output::duckdb::sql::quote_ident;

/// The most (host, time) pairs one candidate read names.
const KEYS_PER_STATEMENT: usize = 256;

/// A row's content hash and occurrence, and what narrows a search for rows
/// that may share them: its host and its primary time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Occurrence {
    pub hash: String,
    pub occ: i64,
    pub host: Option<String>,
    pub time: TimeKey,
}

/// A row's primary time as it narrows a search: its text, NULL, or nothing
/// known because the row's source has no such column. Only the first two
/// narrow; a NULL time narrows to the rows whose time is NULL.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum TimeKey {
    Text(String),
    Null,
    NoColumn,
}

impl TimeKey {
    /// The time read for a row of `shape`'s source: `text`, or `NoColumn`
    /// when the source has no primary-time column (and `text` is the NULL
    /// read in its place).
    fn read(shape: &Shape, text: Option<String>) -> TimeKey {
        match (&shape.time, text) {
            (None, _) => TimeKey::NoColumn,
            (Some(_), Some(text)) => TimeKey::Text(text),
            (Some(_), None) => TimeKey::Null,
        }
    }
}

/// For each of `rows` (ids of source `source_id`'s `relation`), its
/// hash and occurrence. An id the source does not hold has no entry.
pub(crate) fn occurrences(
    conn: &Connection,
    source_id: i64,
    relation: &str,
    rows: &[i64],
) -> Result<HashMap<i64, Occurrence>> {
    let mut out = HashMap::new();
    if rows.is_empty() {
        return Ok(out);
    }
    let shape = Shape::of(conn, source_id, relation)?;
    let parquet = super::parquet::is_parquet(conn, source_id, relation)?;
    // A Parquet row's hash is read with its candidates below, so that it is
    // computed only for them.
    let stored = if parquet { "" } else { ", _ox_hash, _ox_occ" };
    // (row, host, time, stored hash and occurrence)
    type Located = (i64, Option<String>, Option<String>, Option<(String, i64)>);
    let mut located: Vec<Located> = Vec::new();
    for chunk in rows.chunks(IDS_PER_STATEMENT) {
        let (fragment, bound) = bind_ids(chunk);
        let mut stmt = conn.prepare(&format!(
            "SELECT _ox_row, {host}, {time}{stored} FROM {table} WHERE _ox_row IN {fragment}",
            host = shape.host_text(),
            time = shape.time_text(),
            table = shape.table,
        ))?;
        let read = stmt.query_map([bound], |r| {
            let kept = if parquet {
                None
            } else {
                Some((r.get::<_, String>(3)?, r.get::<_, i64>(4)?))
            };
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, kept))
        })?;
        for row in read {
            located.push(row?);
        }
    }
    if !parquet {
        for (row, host, time, kept) in located {
            if let Some((hash, occ)) = kept {
                out.insert(
                    row,
                    Occurrence {
                        hash,
                        occ,
                        host,
                        time: TimeKey::read(&shape, time),
                    },
                );
            }
        }
        return Ok(out);
    }

    let keys: BTreeSet<Key> = located
        .iter()
        .map(|(_, host, time, _)| (host.clone(), TimeKey::read(&shape, time.clone())))
        .collect();
    let numbered = numbered(conn, &shape, &keys)?;
    let by_row: HashMap<i64, (&String, i64)> = numbered
        .iter()
        .flat_map(|(hash, ids)| ids.iter().zip(1..).map(move |(id, occ)| (*id, (hash, occ))))
        .collect();
    for (row, host, time, _) in located {
        if let Some((hash, occ)) = by_row.get(&row) {
            out.insert(
                row,
                Occurrence {
                    hash: (*hash).clone(),
                    occ: *occ,
                    host,
                    time: TimeKey::read(&shape, time),
                },
            );
        }
    }
    Ok(out)
}

/// The `_ox_row` of source `source_id`'s `relation` with each wanted
/// (hash, occurrence), keyed by them; one with no such row has no entry.
/// `wanted` comes from `occurrences` over another source's rows: its host
/// and time narrow the rows read here.
pub(crate) fn find_matches(
    conn: &Connection,
    source_id: i64,
    relation: &str,
    wanted: &[Occurrence],
) -> Result<HashMap<(String, i64), i64>> {
    let mut out = HashMap::new();
    if wanted.is_empty() {
        return Ok(out);
    }
    let shape = Shape::of(conn, source_id, relation)?;
    let keys: BTreeSet<Key> = wanted
        .iter()
        .map(|w| (w.host.clone(), w.time.clone()))
        .collect();
    let want: BTreeSet<(&str, i64)> = wanted.iter().map(|w| (w.hash.as_str(), w.occ)).collect();
    if super::parquet::is_parquet(conn, source_id, relation)? {
        for (hash, ids) in numbered(conn, &shape, &keys)? {
            for (id, occ) in ids.into_iter().zip(1..) {
                if want.contains(&(hash.as_str(), occ)) {
                    out.insert((hash.clone(), occ), id);
                }
            }
        }
        return Ok(out);
    }
    for (row, hash, occ) in candidates(conn, &shape, &keys, true)? {
        let occ = occ.unwrap_or(1);
        if want.contains(&(hash.as_str(), occ)) {
            out.insert((hash, occ), row);
        }
    }
    Ok(out)
}

/// A (host, primary time) pair that narrows a search.
type Key = (Option<String>, TimeKey);

/// How one source's relation is read here.
struct Shape {
    /// Schema-qualified and quoted.
    table: String,
    /// The quoted host column, when the relation has one.
    host: Option<String>,
    /// The quoted text column of the relation's primary time, when it has
    /// one and the source has the column.
    time: Option<String>,
}

impl Shape {
    fn of(conn: &Connection, source_id: i64, relation: &str) -> Result<Shape> {
        let schema = source_schema(source_id);
        let present = physical_columns(conn, &schema, relation)?;
        let time: Option<String> = conn
            .prepare(
                "SELECT c.text_column FROM ox.relation r \
                 JOIN ox.column_catalog c ON c.relation = r.name AND c.name = r.primary_time \
                 WHERE r.name = ?",
            )?
            .query_map(params![relation], |r| r.get(0))?
            .next()
            .transpose()?;
        Ok(Shape {
            table: format!("{}.{}", quote_ident(&schema), quote_ident(relation)),
            host: host_column(conn, relation)?.map(|h| quote_ident(&h)),
            time: time
                .filter(|t| present.contains(&t.to_lowercase()))
                .map(|t| quote_ident(&t)),
        })
    }

    fn host_text(&self) -> String {
        text_of(self.host.as_deref())
    }

    fn time_text(&self) -> String {
        text_of(self.time.as_deref())
    }
}

fn text_of(column: Option<&str>) -> String {
    column.map_or_else(
        || "CAST(NULL AS VARCHAR)".to_string(),
        |c| format!("CAST({c} AS VARCHAR)"),
    )
}

/// The rows of `shape`'s source whose host and time are one of `keys`,
/// grouped by hash, each group's ids ascending: position `i` holds
/// occurrence `i + 1`. Every row with a hash some key's row has is here,
/// since such rows share that row's host and time.
fn numbered(
    conn: &Connection,
    shape: &Shape,
    keys: &BTreeSet<Key>,
) -> Result<BTreeMap<String, Vec<i64>>> {
    let mut groups: BTreeMap<String, Vec<i64>> = BTreeMap::new();
    for (row, hash, _) in candidates(conn, shape, keys, false)? {
        groups.entry(hash).or_default().push(row);
    }
    for ids in groups.values_mut() {
        ids.sort_unstable();
        ids.dedup();
    }
    Ok(groups)
}

/// `(_ox_row, _ox_hash, stored _ox_occ)` of each row of `shape`'s source
/// whose host and time equal one of `keys`; the occurrence is read only
/// when `with_occ` (a table source), otherwise it is `None`. A key's part
/// the source has no column for does not narrow, nor does a time the
/// wanted row's source had no column for (`TimeKey::NoColumn`).
fn candidates(
    conn: &Connection,
    shape: &Shape,
    keys: &BTreeSet<Key>,
    with_occ: bool,
) -> Result<Vec<(i64, String, Option<i64>)>> {
    let keys: Vec<&Key> = keys.iter().collect();
    let occ = if with_occ { "_ox_occ" } else { "NULL" };
    let mut out = Vec::new();
    for chunk in keys.chunks(KEYS_PER_STATEMENT) {
        let mut values: Vec<SqlValue> = Vec::new();
        let mut any = Vec::new();
        for (host, time) in chunk {
            let mut all = Vec::new();
            let time = match time {
                TimeKey::Text(t) => Some(Some(t)),
                TimeKey::Null => Some(None),
                TimeKey::NoColumn => None,
            };
            for (column, value) in [(&shape.host, Some(host.as_ref())), (&shape.time, time)] {
                let (Some(column), Some(value)) = (column, value) else {
                    continue;
                };
                match value {
                    Some(v) => {
                        all.push(format!("CAST({column} AS VARCHAR) = ?"));
                        values.push(SqlValue::Text(v.clone()));
                    }
                    None => all.push(format!("{column} IS NULL")),
                }
            }
            if all.is_empty() {
                all.push("TRUE".to_string());
            }
            any.push(format!("({})", all.join(" AND ")));
        }
        let mut stmt = conn.prepare(&format!(
            "SELECT _ox_row, _ox_hash, {occ} FROM {} WHERE {}",
            shape.table,
            any.join(" OR ")
        ))?;
        let read = stmt.query_map(params_from_iter(values), |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })?;
        for row in read {
            out.push(row?);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actor::Actor;
    use crate::case::Case;
    use crate::load::{load_run, load_run_as_tables};
    use std::path::Path;

    const REL: &str = "evtxtriage_events";

    fn analyst() -> Actor {
        Actor::Analyst("tester".into())
    }

    /// A case at `<dir>/<name>.case.duckdb` with the two-host run loaded as
    /// source 1, into tables or as Parquet. (Only the tree comes from
    /// `oxl_fixtures`; the case is this crate's.)
    fn case_with(dir: &Path, name: &str, tables: bool) -> Case {
        let mut case =
            Case::create(&dir.join(format!("{name}.case.duckdb")), "T", &analyst()).unwrap();
        let run = oxl_fixtures::two_hosts(&dir.join(format!("run-{name}")));
        if tables {
            load_run_as_tables(&mut case, &run, &analyst()).unwrap();
        } else {
            load_run(&mut case, &run, &analyst()).unwrap();
        }
        case
    }

    /// `(_ox_row, _ox_hash)` of source 1's rows of `host`, by `_ox_row`.
    fn rows_of(case: &Case, host: &str) -> Vec<(i64, String)> {
        case.conn()
            .prepare(&format!(
                "SELECT _ox_row, _ox_hash FROM src_1.{REL} WHERE _triage_host = ? ORDER BY _ox_row"
            ))
            .unwrap()
            .query_map(params![host], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<std::result::Result<_, _>>()
            .unwrap()
    }

    /// Hash and occurrence of every row of `host`, in row order.
    fn numbered_rows(case: &Case, host: &str) -> Vec<(String, i64)> {
        let rows = rows_of(case, host);
        let ids: Vec<i64> = rows.iter().map(|(id, _)| *id).collect();
        let found = occurrences(case.conn(), 1, REL, &ids).unwrap();
        ids.iter()
            .map(|id| {
                let o = &found[id];
                (o.hash.clone(), o.occ)
            })
            .collect()
    }

    /// For a table source the stored `_ox_occ` is read; for the same run
    /// as Parquet, the numbers worked out are the same, row for row.
    #[test]
    fn occurrence_matches_stored_occ_for_table_source() {
        let d = oxl_fixtures::tempdir().unwrap();
        let tables = case_with(d.path(), "tables", true);
        let parquet = case_with(d.path(), "parquet", false);
        for host in ["WS01", "SRV01"] {
            let stored: Vec<(String, i64)> = tables
                .conn()
                .prepare(&format!(
                    "SELECT _ox_hash, _ox_occ FROM src_1.{REL} \
                     WHERE _triage_host = ? ORDER BY _ox_row"
                ))
                .unwrap()
                .query_map(params![host], |r| Ok((r.get(0)?, r.get(1)?)))
                .unwrap()
                .collect::<std::result::Result<_, _>>()
                .unwrap();
            assert_eq!(numbered_rows(&tables, host), stored, "{host}: table");
            assert_eq!(numbered_rows(&parquet, host), stored, "{host}: parquet");
        }
    }

    /// The fixture's two byte-identical 1102 rows share a hash and are
    /// occurrences 1 and 2 in row order; every other row is 1.
    #[test]
    fn two_identical_rows_get_occ_1_and_2() {
        let d = oxl_fixtures::tempdir().unwrap();
        let case = case_with(d.path(), "parquet", false);
        let numbered = numbered_rows(&case, "WS01");
        assert_eq!(numbered.len(), 8);
        let repeated: Vec<&(String, i64)> = numbered
            .iter()
            .filter(|(h, _)| numbered.iter().filter(|(g, _)| g == h).count() > 1)
            .collect();
        assert_eq!(repeated.len(), 2);
        assert_eq!(repeated[0].0, repeated[1].0);
        assert_eq!((repeated[0].1, repeated[1].1), (1, 2));
        assert!(numbered
            .iter()
            .filter(|n| !repeated.contains(n))
            .all(|(_, occ)| *occ == 1));
        // Asked about only the second, it is still the second.
        let second = rows_of(&case, "WS01")
            .into_iter()
            .filter(|(_, h)| *h == repeated[0].0)
            .map(|(id, _)| id)
            .max()
            .unwrap();
        assert_eq!(
            occurrences(case.conn(), 1, REL, &[second]).unwrap()[&second].occ,
            2
        );
        // And found again by hash and occurrence.
        let wanted = occurrences(case.conn(), 1, REL, &[second]).unwrap()[&second].clone();
        let matched = find_matches(case.conn(), 1, REL, std::slice::from_ref(&wanted)).unwrap();
        assert_eq!(matched[&(wanted.hash, 2)], second);
    }

    /// A wanted row whose source has no primary-time column says nothing
    /// of its time: it does not narrow another source's search to that
    /// source's rows whose time is NULL. A NULL time does.
    #[test]
    fn a_wanted_row_without_a_time_column_does_not_narrow_to_null_times() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE t (_ox_row BIGINT, _ox_hash VARCHAR, h VARCHAR, ts VARCHAR);
             INSERT INTO t VALUES (1, 'a', 'WS01', '2026-01-01'), (2, 'b', 'WS01', NULL),
                                  (3, 'c', 'SRV01', '2026-01-01');",
        )
        .unwrap();
        let shape = Shape {
            table: "t".into(),
            host: Some(quote_ident("h")),
            time: Some(quote_ident("ts")),
        };
        let rows = |time: TimeKey| {
            let keys = BTreeSet::from([(Some("WS01".to_string()), time)]);
            let mut ids: Vec<i64> = candidates(&conn, &shape, &keys, false)
                .unwrap()
                .into_iter()
                .map(|(id, _, _)| id)
                .collect();
            ids.sort_unstable();
            ids
        };
        assert_eq!(rows(TimeKey::NoColumn), [1, 2]);
        assert_eq!(rows(TimeKey::Null), [2]);
        assert_eq!(rows(TimeKey::Text("2026-01-01".into())), [1]);
    }
}
