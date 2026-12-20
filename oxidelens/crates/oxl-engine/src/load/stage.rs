//! From a staged relation to a case table, and from case tables to the views
//! an analyst queries.
//!
//! A load first exposes its input as a relation in a staging schema (for a
//! run, the suite's own rendered views). A run's relation is written as
//! Parquet files (`materialize_parquet`), whose view in `src_<id>` computes
//! `_ox_row` and `_ox_hash` and keeps no `_ox_occ` (`occurrence` numbers
//! repeats when they are needed). A loose file's is copied into a table in
//! `src_<id>` by `materialize`, adding the three columns such a row carries:
//!
//! - `_ox_row`: a case-wide unique id from `ox.row_seq`. Annotations hang off it.
//! - `_ox_hash`: a digest of the row's content (host, identity and every
//!   column's text, see `row_hash_sql`), deliberately blind to the run id and
//!   the output path,
//!   so that the same event read by a later run of the same host has the same
//!   hash. Supersession matches rows on it.
//! - `_ox_occ`: which occurrence of that hash the row is, so that two
//!   byte-identical rows stay two distinguishable rows.
//!
//! `rebuild_relations` then derives every view in `main` from the case
//! tables alone, so it can be rerun after any change to what is active.

use crate::catalog::{column_names, Names};
use crate::error::{EngineError, Result};
use duckdb::{params, params_from_iter, Connection};
use std::collections::{BTreeMap, BTreeSet};
use triage_core::output::duckdb::inventory::{EffectiveType, MetadataColumns};
use triage_core::output::duckdb::sql::{quote_ident, quote_literal};

/// The prefix of the columns the engine adds; a loaded relation may not
/// bring its own.
const RESERVED_PREFIX: &str = "_ox_";

/// One part of a row's content hash: a column's name and a SQL expression
/// for its text.
pub(crate) struct HashColumn {
    pub name: String,
    /// A SQL expression over the staged relation yielding the column's text,
    /// already quoted (typically `quote_ident` of the text column).
    pub text_expr: String,
}

/// The columns a row of `relation` is hashed over, for a dataset whose
/// metadata columns are `meta`, whose own columns are `columns` and whose
/// typed columns keep their text where `effective_types` says: host and
/// identity, then every column by name, each read as its text. The run id
/// and the output file are left out: they differ between two runs that read
/// the same event.
///
/// A column the relation already catalogues under another case of the
/// same name (`EventId`, this run's `eventid`) is one column, as DuckDB
/// and `check_typing` take it, so it is hashed, and sorted, under the
/// catalog's spelling: the same row then has the same hash in both runs,
/// and supersession matches it. Only an unambiguous respelling is mapped:
/// a name the catalog has exactly keeps its own spelling (a dataset whose
/// files spell a column two ways has both names catalogued, and each must
/// keep hashing as it did), and so does a name two or more catalogued
/// names match without regard to case. A column the catalog lacks, and
/// every column of a first load, is hashed under its own name as before.
///
/// The catalog never gains a second spelling of a name it has, so the list
/// is the same whether it is built at load or again later from the
/// source's recorded inventory (`parquet::create_source_view`).
pub(crate) fn hash_columns(
    conn: &Connection,
    relation: &str,
    meta: &MetadataColumns,
    columns: &[String],
    effective_types: &BTreeMap<String, EffectiveType>,
) -> Result<Vec<HashColumn>> {
    let catalogued = column_names(conn, relation)?;
    let mut by_fold: BTreeMap<String, Vec<&String>> = BTreeMap::new();
    for name in &catalogued {
        by_fold.entry(name.to_lowercase()).or_default().push(name);
    }
    let hashed_as = |name: &String| -> String {
        if catalogued.contains(name) {
            return name.clone();
        }
        match by_fold.get(&name.to_lowercase()).map(Vec::as_slice) {
            Some([only]) => (*only).clone(),
            _ => name.clone(),
        }
    };
    let mut data: Vec<(String, &String)> =
        columns.iter().map(|name| (hashed_as(name), name)).collect();
    data.sort();
    Ok([&meta.host, &meta.identity]
        .into_iter()
        .map(|name| (hashed_as(name), name))
        .chain(data)
        .map(|(hashed, name)| HashColumn {
            name: hashed,
            text_expr: quote_ident(effective_types.get(name).map_or(name, |t| &t.text_column)),
        })
        .collect())
}

/// The schema holding source `source_id`'s tables.
pub(crate) fn source_schema(source_id: i64) -> String {
    format!("src_{source_id}")
}

/// Copy `staged` (a schema-qualified, quoted relation) into
/// `src_<source_id>."<relation>"` with `_ox_row`, `_ox_hash` and `_ox_occ`
/// added. Returns the row count and the first and last `_ox_row`; both ids
/// are 0 when the table has no rows (the caller records them as NULL).
///
/// The copy gives every row occurrence 1, and a second statement numbers
/// the rows whose hash repeats. Numbering every row with one window over
/// the hash sorts the whole table by a value almost always unique: found
/// on a real run, a 3.75 M-row USN journal with no repeated row spent
/// 14 s of 30 in that window, against 1 s for finding and numbering the
/// repeats afterwards.
///
/// The ids are one block taken from `ox.row_seq` after the copy, given in
/// the order the rows were stored, which DuckDB keeps as the order read
/// (`preserve_insertion_order`). Taking them in the copy itself and sorting
/// by them, as the engine once did, put them in the order the threads
/// asked for them, not the order read, and the sort of every row ran a
/// seven-host EvtxTriage dataset (7.6 M rows, 7.3 GB) out of the case's
/// 8 GiB.
pub(crate) fn materialize(
    conn: &Connection,
    source_id: i64,
    relation: &str,
    staged: &str,
    hash_columns: &[HashColumn],
) -> Result<(u64, i64, i64)> {
    check_staged_columns(conn, relation, staged, &[])?;
    if hash_columns.is_empty() {
        return Err(EngineError::Invalid(format!(
            "{relation}: no columns to hash"
        )));
    }

    let target = format!(
        "{}.{}",
        quote_ident(&source_schema(source_id)),
        quote_ident(relation)
    );
    conn.execute_batch(&format!(
        "CREATE SCHEMA IF NOT EXISTS {schema};
         CREATE TABLE {target} AS
         SELECT *,
                CAST(NULL AS BIGINT) AS _ox_row,
                {hash} AS _ox_hash,
                CAST(1 AS BIGINT) AS _ox_occ
         FROM {staged};",
        schema = quote_ident(&source_schema(source_id)),
        hash = row_hash_sql(hash_columns),
    ))?;
    number_rows(conn, &target)?;
    conn.execute_batch(&format!(
        "UPDATE {target} AS ox_t SET _ox_occ = ox_d.occ
         FROM (
             SELECT _ox_row,
                    row_number() OVER (PARTITION BY _ox_hash ORDER BY _ox_row) AS occ
             FROM {target}
             WHERE _ox_hash IN (
                 SELECT _ox_hash FROM {target} GROUP BY _ox_hash HAVING count(*) > 1
             )
         ) AS ox_d
         WHERE ox_t._ox_row = ox_d._ox_row AND ox_d.occ > 1;"
    ))?;

    let (rows, first, last): (i64, Option<i64>, Option<i64>) = conn.query_row(
        &format!("SELECT count(*), min(_ox_row), max(_ox_row) FROM {target}"),
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    Ok((
        u64::try_from(rows).unwrap_or_default(),
        first.unwrap_or(0),
        last.unwrap_or(0),
    ))
}

/// Refuse `staged` (a relation about to be loaded as `relation`) when one of
/// its columns takes a name the engine adds: one starting `RESERVED_PREFIX`,
/// or one of `also` (compared without regard to case, as DuckDB resolves
/// names).
fn check_staged_columns(
    conn: &Connection,
    relation: &str,
    staged: &str,
    also: &[&str],
) -> Result<()> {
    let mut stmt = conn.prepare(&format!(
        "SELECT column_name FROM (DESCRIBE SELECT * FROM {staged})"
    ))?;
    let names = stmt.query_map([], |r| r.get::<_, String>(0))?;
    for name in names {
        let name = name?;
        let folded = name.to_lowercase();
        // DuckDB resolves identifiers case-insensitively, so `_OX_ROW` would
        // collide with the engine's `_ox_row` just as surely.
        if folded.starts_with(RESERVED_PREFIX) {
            return Err(EngineError::Invalid(format!(
                "{relation} has a column {name:?}; names starting {RESERVED_PREFIX} \
                 are reserved for the engine"
            )));
        }
        if also.contains(&folded.as_str()) {
            return Err(EngineError::Invalid(format!(
                "{relation} has a column {name:?}; that name is reserved for the engine, \
                 which numbers a source's rows by it"
            )));
        }
    }
    Ok(())
}

/// The column DuckDB adds to a Parquet read that numbers the file's rows;
/// a Parquet source's view numbers rows by it (`parquet::create_source_view`).
const FILE_ROW_NUMBER: &str = "file_row_number";

/// Write `staged` (a schema-qualified, quoted relation) as Parquet files of
/// source `source_id` under `data_dir`, and make `src_<source_id>."<relation>"`
/// the view over them (`parquet::create_source_view`, which reads the
/// source's `ox.inventory_dataset` record, so that is written first).
/// Returns what `materialize` does: the row count and the first and last
/// `_ox_row`, both 0 when there are no rows.
///
/// `by_host` is the relation's host column and the hosts to write: one
/// file per host (the rows whose host column holds it), or one for the whole
/// relation when it is `None`; a host with no rows gets none. A relation with no rows at all gets one
/// empty file, so that its view has its columns. Files are named
/// `src_<id>/<n>.parquet`, `n` counting the source's files from 0: a host's
/// name never reaches the file system. Each is written in the staged
/// relation's own row order (no sort, `preserve_insertion_order`), which is
/// the order the view numbers them in.
///
/// The ids are one block from `ox.row_seq`, taken after the files are
/// written, and given to the files in turn: nothing is stored per row.
/// The source's folder is sealed when its files are written
/// (`parquet::seal_source_folder`).
pub(crate) fn materialize_parquet(
    conn: &Connection,
    data_dir: &std::path::Path,
    source_id: i64,
    relation: &str,
    staged: &str,
    by_host: Option<(&str, &[String])>,
) -> Result<(u64, i64, i64)> {
    check_staged_columns(conn, relation, staged, &[FILE_ROW_NUMBER])?;
    let schema = source_schema(source_id);
    let folder = std::path::absolute(data_dir)?.join(&schema);
    std::fs::create_dir_all(&folder)?;
    // An earlier relation of the same load may have sealed it. Best effort,
    // as the seal is: where mode changes are refused nothing was sealed,
    // and a folder that stayed sealed fails the write below anyway.
    let _ = super::parquet::unseal_source_folder(&folder);
    let mut next: i64 = conn.query_row(
        "SELECT count(*) FROM ox.source_file WHERE source_id = ?",
        params![source_id],
        |r| r.get(0),
    )?;
    conn.execute_batch("SET preserve_insertion_order = true;")?;

    let selections: Vec<(Option<&String>, String)> = match by_host {
        Some((column, hosts)) => hosts
            .iter()
            .map(|host| {
                (
                    Some(host),
                    format!(
                        "SELECT * FROM {staged} WHERE {} = {}",
                        quote_ident(column),
                        quote_literal(host)
                    ),
                )
            })
            .collect(),
        None => vec![(None, format!("SELECT * FROM {staged}"))],
    };
    // (file, host, rows) of each file kept.
    let mut written: Vec<(String, Option<&String>, i64)> = Vec::new();
    for (host, select) in selections {
        let file = format!("{schema}/{next}.parquet");
        let path = folder.join(format!("{next}.parquet"));
        let rows = copy_parquet(conn, &select, &path)?;
        if rows == 0 {
            std::fs::remove_file(&path)?;
            continue;
        }
        written.push((file, host, rows));
        next += 1;
    }
    let total: i64 = written.iter().map(|(_, _, rows)| rows).sum();
    if total == 0 {
        // Its columns, for the view; no row, so no id: `first_row` is 0,
        // which numbers nothing.
        let file = format!("{schema}/{next}.parquet");
        copy_parquet(
            conn,
            &format!("SELECT * FROM {staged} LIMIT 0"),
            &folder.join(format!("{next}.parquet")),
        )?;
        conn.execute(
            "INSERT INTO ox.source_file (source_id, relation, host, file, first_row, rows) \
             VALUES (?, ?, NULL, ?, 0, 0)",
            params![source_id, relation, file],
        )?;
        super::parquet::create_source_view(conn, data_dir, source_id, relation)?;
        seal_best_effort(&folder);
        return Ok((0, 0, 0));
    }

    let (low, high): (i64, i64) = conn.query_row(
        "SELECT min(v), max(v) FROM (SELECT nextval('ox.row_seq') AS v FROM range(?))",
        params![total],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    if high - low + 1 != total {
        return Err(EngineError::Internal(format!(
            "{relation}: {total} rows got ids {low}..={high}; a load numbers its rows in one block"
        )));
    }
    let mut first_row = low;
    for (file, host, rows) in &written {
        conn.execute(
            "INSERT INTO ox.source_file (source_id, relation, host, file, first_row, rows) \
             VALUES (?, ?, ?, ?, ?, ?)",
            params![source_id, relation, host, file, first_row, rows],
        )?;
        first_row += rows;
    }
    super::parquet::create_source_view(conn, data_dir, source_id, relation)?;
    seal_best_effort(&folder);
    Ok((u64::try_from(total).unwrap_or_default(), low, high))
}

/// Seal `folder` (`parquet::seal_source_folder`) if the filesystem lets
/// it: one that refuses mode changes (exFAT, some CIFS mounts) must not fail
/// every load. The seal is what lets the locked `query` instance read the
/// files, and its probe refuses files that are not sealed, so a failed
/// seal costs `query` on this case, not safety; a later read-write open tries again.
fn seal_best_effort(folder: &std::path::Path) {
    let _ = super::parquet::seal_source_folder(folder);
}

/// Write `select`'s rows, in the order it gives them, to the Parquet file
/// `path`, and return how many there were.
fn copy_parquet(conn: &Connection, select: &str, path: &std::path::Path) -> Result<i64> {
    let rows = conn.execute(
        &format!(
            "COPY ({select}) TO {} \
             (FORMAT parquet, COMPRESSION zstd, ROW_GROUP_SIZE 122880)",
            quote_literal(&super::parquet::view_path(path))
        ),
        [],
    )?;
    Ok(i64::try_from(rows).unwrap_or(i64::MAX))
}

/// Give `target`'s rows (`_ox_row` NULL) a block of ids from `ox.row_seq`,
/// in the order they are stored. Inside a transaction a new table's
/// `rowid` starts at a large offset, so the ids count from its smallest.
/// One write at a time holds the case, so the block is contiguous; if it
/// were not, or the rowids were not, the load fails rather than number
/// rows out of order.
fn number_rows(conn: &Connection, target: &str) -> Result<()> {
    let (rows, low_rowid, high_rowid): (i64, Option<i64>, Option<i64>) = conn.query_row(
        &format!("SELECT count(*), min(rowid), max(rowid) FROM {target}"),
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    let (Some(low_rowid), Some(high_rowid)) = (low_rowid, high_rowid) else {
        return Ok(());
    };
    let (low, high): (i64, i64) = conn.query_row(
        "SELECT min(v), max(v) FROM (SELECT nextval('ox.row_seq') AS v FROM range(?))",
        params![rows],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    if high - low + 1 != rows || high_rowid - low_rowid + 1 != rows {
        return Err(EngineError::Internal(format!(
            "{target}: {rows} rows got ids {low}..={high} over rowids \
             {low_rowid}..={high_rowid}; a load numbers its rows in one block"
        )));
    }
    conn.execute(
        &format!("UPDATE {target} SET _ox_row = ? + (rowid - ?)"),
        params![low, low_rowid],
    )?;
    Ok(())
}

/// The SQL expression for a row's `_ox_hash`: the SHA-256 of the JSON array
/// `[[name, text], ...]` over `columns` in the order given, `text` being
/// `null` for a NULL cell.
///
/// DuckDB writes the JSON, so every quote, backslash and control character
/// in a cell is escaped and no cell can imitate the array's structure: text
/// cannot shift between columns, and NULL, the empty string and any text
/// (`"null"` and NUL included) all encode differently. Naming each column
/// means moving a value from one column to the next changes the hash. The
/// names are literals because a CREATE TABLE AS cannot bind parameters;
/// quote_literal escapes them.
pub(crate) fn row_hash_sql(columns: &[HashColumn]) -> String {
    let pairs: Vec<String> = columns
        .iter()
        .map(|c| {
            format!(
                "[{}, CAST({} AS VARCHAR)]",
                quote_literal(&c.name),
                c.text_expr
            )
        })
        .collect();
    format!("sha256(CAST(to_json([{}]) AS VARCHAR))", pairs.join(", "))
}

/// Recreate, for every relation in `ox.relation`, the view `main."<name>"`
/// over its active source tables and the all-text view `main."raw_<name>"`,
/// which shows every catalogued column's text under the column's own name,
/// then `_ox_row` and `_ox_hash` (not `_ox_occ`, which a Parquet source does
/// not have).
///
/// Each source's table is one arm of a `UNION ALL BY NAME`, filtered to the
/// hosts that are active for it in `ox.source_dataset`; a removed source
/// contributes no arm. A relation with no active arm gets no views.
pub(crate) fn rebuild_relations(conn: &Connection) -> Result<()> {
    let relations: Vec<String> = conn
        .prepare("SELECT name FROM ox.relation ORDER BY name")?
        .query_map([], |r| r.get(0))?
        .collect::<std::result::Result<_, _>>()?;

    for name in relations {
        let arms = active_arms(conn, &name)?;
        let view = format!("main.{}", quote_ident(&name));
        let raw_view = format!("main.{}", quote_ident(&format!("raw_{name}")));
        if arms.is_empty() {
            conn.execute_batch(&format!(
                "DROP VIEW IF EXISTS {raw_view}; DROP VIEW IF EXISTS {view};"
            ))?;
            continue;
        }
        let union: Vec<String> = arms.into_iter().map(|(_, sql)| sql).collect();
        conn.execute_batch(&format!(
            "CREATE OR REPLACE VIEW {view} AS\n{};",
            union.join("\nUNION ALL BY NAME\n")
        ))?;

        let columns: Vec<(String, String)> = conn
            .prepare(
                "SELECT name, text_column FROM ox.column_catalog \
                 WHERE relation = ? ORDER BY ordinal",
            )?
            .query_map(params![name], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<std::result::Result<_, _>>()?;
        if columns.is_empty() {
            // Nothing catalogued says which column holds which text.
            conn.execute_batch(&format!("DROP VIEW IF EXISTS {raw_view};"))?;
            continue;
        }
        // A catalogued column can be missing from every active arm (one only
        // a superseded or removed source had); the raw view still shows it,
        // as NULL.
        let present: Vec<String> = conn
            .prepare(&format!(
                "SELECT lower(column_name) FROM (DESCRIBE SELECT * FROM {view})"
            ))?
            .query_map([], |r| r.get(0))?
            .collect::<std::result::Result<_, _>>()?;
        let mut select: Vec<String> = columns
            .iter()
            .map(|(name, text)| {
                let source = if present.contains(&text.to_lowercase()) {
                    quote_ident(text)
                } else {
                    "CAST(NULL AS VARCHAR)".to_string()
                };
                format!("{source} AS {}", quote_ident(name))
            })
            .collect();
        select.extend(["_ox_row", "_ox_hash"].map(String::from));
        conn.execute_batch(&format!(
            "CREATE OR REPLACE VIEW {raw_view} AS SELECT {} FROM {view};",
            select.join(", ")
        ))?;
    }
    Ok(())
}

/// The column of `relation`'s tables that names each row's host, or `None`
/// when it has none (a loose file loaded without one). Every live source of
/// a relation names its metadata columns alike (a run that does not is
/// refused), so the relation's own record holds for every table.
pub(crate) fn host_column(conn: &Connection, relation: &str) -> Result<Option<String>> {
    Ok(conn.query_row(
        "SELECT host_column FROM ox.relation WHERE name = ?",
        params![relation],
        |r| r.get(0),
    )?)
}

/// The `(source id, SELECT)` arms of relation `name`: one per non-removed
/// source table with at least one active host, in source order.
fn active_arms(conn: &Connection, name: &str) -> Result<Vec<(i64, String)>> {
    let host_column = host_column(conn, name)?;
    let tables: Vec<(i64, String)> = conn
        .prepare(
            "SELECT st.source_id, st.table_schema FROM ox.source_table st \
             JOIN ox.source s ON s.id = st.source_id \
             WHERE st.relation = ? AND NOT s.removed ORDER BY st.source_id",
        )?
        .query_map(params![name], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<std::result::Result<_, _>>()?;

    let mut arms = Vec::new();
    for (source_id, schema) in tables {
        // A loose file loaded without a host has one row here with a NULL
        // host and no host column to filter on.
        let hosts: Vec<Option<String>> = conn
            .prepare(
                "SELECT host FROM ox.source_dataset \
                 WHERE source_id = ? AND relation = ? AND active ORDER BY host",
            )?
            .query_map(params![source_id, name], |r| r.get(0))?
            .collect::<std::result::Result<_, _>>()?;
        if hosts.is_empty() {
            continue;
        }
        let hosts: Vec<String> = hosts.into_iter().flatten().collect();
        let mut sql = format!(
            "SELECT * FROM {}.{}",
            quote_ident(&schema),
            quote_ident(name)
        );
        if let Some(host_column) = host_column.as_deref().filter(|_| !hosts.is_empty()) {
            // A view cannot bind parameters, so the host values are
            // literals, escaped by quote_literal.
            let list: Vec<String> = hosts.iter().map(|h| quote_literal(h)).collect();
            sql.push_str(&format!(
                " WHERE {} IN ({})",
                quote_ident(host_column),
                list.join(", ")
            ));
        }
        arms.push((source_id, sql));
    }
    Ok(arms)
}

/// The physical columns of every relation's view `main."<name>"`, lowercased
/// (DuckDB resolves identifiers case-insensitively), in one statement. A
/// relation with no view has no entry.
///
/// A view is the `UNION ALL BY NAME` of its arms, each a `SELECT *`, so its
/// columns are those of the tables `active_arms` picks, and this reads them
/// by the same rule: a non-removed source's table with at least one active
/// host. Describing each view says the same and costs a statement per view.
/// Only the relations `which` names are read.
pub(crate) fn view_columns(
    conn: &Connection,
    which: Names<'_>,
) -> Result<BTreeMap<String, BTreeSet<String>>> {
    let (filter, value) = which.filter("st.relation");
    let mut stmt = conn.prepare(&format!(
        "SELECT DISTINCT st.relation, lower(c.column_name)          FROM ox.source_table st          JOIN ox.source s ON s.id = st.source_id AND NOT s.removed          JOIN duckdb_columns() c            ON c.database_name = current_database()           AND c.schema_name = st.table_schema AND c.table_name = st.relation          WHERE {filter} AND EXISTS (SELECT 1 FROM ox.source_dataset sd                        WHERE sd.source_id = st.source_id AND sd.relation = st.relation                          AND sd.active)"
    ))?;
    let pairs = stmt.query_map(params_from_iter(value), |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    })?;
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for pair in pairs {
        let (relation, column) = pair?;
        out.entry(relation).or_default().insert(column);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The hash of one row with columns `a` and `b` whose text is given as
    /// SQL expressions.
    fn hash(conn: &Connection, a: &str, b: &str) -> String {
        let columns = [
            HashColumn {
                name: "a".into(),
                text_expr: "a".into(),
            },
            HashColumn {
                name: "b".into(),
                text_expr: "b".into(),
            },
        ];
        conn.query_row(
            &format!(
                "SELECT {} FROM (SELECT {a} AS a, {b} AS b)",
                row_hash_sql(&columns)
            ),
            [],
            |r| r.get(0),
        )
        .unwrap()
    }

    /// Repeats of a row are numbered 1, 2, 3 in the order the rows were
    /// read, however they interleave with other rows; every other row is 1.
    #[test]
    fn occurrences_count_repeats_in_row_order() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE SCHEMA ox; CREATE SEQUENCE ox.row_seq START 100;
             CREATE SCHEMA stage;
             CREATE TABLE stage.t AS SELECT * FROM (VALUES
               (1, 'a'), (2, 'b'), (3, 'a'), (4, 'a'), (5, 'c'), (6, 'b')) v(k, x);",
        )
        .unwrap();
        let columns = [HashColumn {
            name: "x".into(),
            text_expr: "x".into(),
        }];
        let (rows, first, last) = materialize(&conn, 7, "t", "stage.t", &columns).unwrap();
        assert_eq!((rows, first, last), (6, 100, 105));
        let got: Vec<(i64, i64, i64)> = conn
            .prepare("SELECT k, _ox_row, _ox_occ FROM src_7.t")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .collect::<std::result::Result<_, _>>()
            .unwrap();
        // Stored in row order, ids in the order read.
        assert_eq!(
            got,
            [
                (1, 100, 1),
                (2, 101, 1),
                (3, 102, 2),
                (4, 103, 3),
                (5, 104, 1),
                (6, 105, 2)
            ]
        );
        // The type every earlier load gave it, so sources stay one relation.
        let ty: String = conn
            .query_row(
                "SELECT data_type FROM duckdb_columns() \
                 WHERE schema_name = 'src_7' AND table_name = 't' AND column_name = '_ox_occ'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(ty, "BIGINT");
    }

    /// A load runs in one transaction on several threads. However the copy
    /// is split between threads, the ids are one contiguous block from the
    /// sequence and follow the order the rows were read, which is what the
    /// grid shows before any sort.
    #[test]
    fn ids_follow_read_order_in_a_transaction_on_many_threads() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "SET threads = 8; CREATE SCHEMA ox; CREATE SEQUENCE ox.row_seq START 1000;
             CREATE SCHEMA stage;
             CREATE TABLE stage.t AS SELECT range AS k, range % 97 AS x FROM range(300000);",
        )
        .unwrap();
        // Something else took ids first: the block starts after them.
        conn.execute_batch("SELECT nextval('ox.row_seq') FROM range(3);")
            .unwrap();
        let columns = [HashColumn {
            name: "x".into(),
            text_expr: "x".into(),
        }];
        let tx = conn.transaction().unwrap();
        let (rows, first, last) = materialize(&tx, 7, "t", "stage.t", &columns).unwrap();
        assert_eq!((rows, first, last), (300_000, 1003, 301_002));
        let misplaced: i64 = tx
            .query_row(
                "SELECT count(*) FROM src_7.t WHERE _ox_row <> 1003 + k",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(misplaced, 0, "ids follow the order read");
        tx.commit().unwrap();
        let next: i64 = conn
            .query_row("SELECT nextval('ox.row_seq')", [], |r| r.get(0))
            .unwrap();
        assert_eq!(next, 301_003, "the sequence is past the block");
    }

    #[test]
    fn null_empty_and_lookalike_text_hash_apart() {
        let conn = Connection::open_in_memory().unwrap();
        let values = [
            "CAST(NULL AS VARCHAR)",
            "''",
            "'null'",
            "chr(0)",
            "'\"'",
            "'\\'",
        ];
        let mut seen = std::collections::HashSet::new();
        for v in values {
            assert!(seen.insert(hash(&conn, v, "'1'")), "{v} collided");
        }
        // Text moved between columns across what would be a separator.
        assert_ne!(
            hash(&conn, "'x\", \"b\"'", "'y'"),
            hash(&conn, "'x'", "'\", \"b\"y'")
        );
        assert_ne!(hash(&conn, "'x'", "'y'"), hash(&conn, "'y'", "'x'"));
    }
}
