//! Sources stored as Parquet: `src_<id>."<relation>"` is a view, of the
//! same name a copied table would have, over the source's files in the case
//! data folder (`ox.source_file`).
//!
//! Each file is one arm of a `UNION ALL BY NAME`, in `first_row` order. An
//! arm numbers its rows from the file's `first_row` by DuckDB's
//! `file_row_number`, stable because a file is never rewritten, and
//! computes `_ox_hash` with the same `row_hash_sql` a table load stores, so
//! a row hashes alike whichever storage holds it.
//!
//! The case stores each file's path relative to the data folder, but a view
//! must name it absolutely. `ox.meta.data_dir` records the folder the views
//! were made for; a case opened from anywhere else has them made again
//! (`stale`, `rebuild_source_views`).

use super::stage::{hash_columns, rebuild_relations, row_hash_sql, source_schema};
use crate::catalog::{companion_fills, physical_columns};
use crate::error::{EngineError, Result};
use duckdb::{params, Connection};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use triage_core::output::duckdb::inventory::{EffectiveType, MetadataColumns};
use triage_core::output::duckdb::sql::{quote_ident, quote_literal};

/// The `ox.meta` key naming the data folder the source views read.
const DATA_DIR_KEY: &str = "data_dir";

/// Create (or replace) `src_<source_id>."<relation>"` as the view over the
/// source's Parquet files of `relation` under `data_dir`. Only the source's
/// own view: the relation's views in `main` are `rebuild_relations`'s.
///
/// `_ox_hash` is hashed over the columns `stage::hash_columns` gives for the
/// dataset as the source's run recorded it (`ox.inventory_dataset`), the
/// list a table load of the same rows hashes over.
pub(crate) fn create_source_view(
    conn: &Connection,
    data_dir: &Path,
    source_id: i64,
    relation: &str,
) -> Result<()> {
    let data_dir = std::path::absolute(data_dir)?;
    let hash = row_hash_sql(&source_hash_columns(conn, source_id, relation)?);
    let files: Vec<(String, i64)> = conn
        .prepare(
            "SELECT file, first_row FROM ox.source_file \
             WHERE source_id = ? AND relation = ? ORDER BY first_row",
        )?
        .query_map(params![source_id, relation], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<std::result::Result<_, _>>()?;
    let Some((first_file, _)) = files.first() else {
        return Err(EngineError::Internal(format!(
            "source {source_id} keeps {relation} as Parquet but lists no file of it"
        )));
    };
    // Every file of a source's relation was written from one staged
    // relation, so the first has the columns of all.
    let held = file_columns(conn, &data_dir.join(first_file))?;
    let companions: String = companion_columns(conn, relation, &held)?
        .iter()
        .map(|c| format!(", {c}"))
        .collect();
    let arms: Vec<String> = files
        .iter()
        .map(|(file, first_row)| {
            format!(
                "SELECT * EXCLUDE (file_row_number), \
                 {first_row} + file_row_number AS _ox_row, \
                 {hash} AS _ox_hash{companions} \
                 FROM read_parquet({}, file_row_number = true)",
                quote_literal(&view_path(&data_dir.join(file)))
            )
        })
        .collect();
    conn.execute_batch(&format!(
        "CREATE SCHEMA IF NOT EXISTS {schema};
         CREATE OR REPLACE VIEW {schema}.{view} AS\n{};",
        arms.join("\nUNION ALL BY NAME\n"),
        schema = quote_ident(&source_schema(source_id)),
        view = quote_ident(relation),
    ))?;
    Ok(())
}

/// Make every Parquet source's views again over `data_dir`, then the
/// relations' views, and record `data_dir` as the folder they read. A
/// removed source has no views to make: its schema is gone.
pub(crate) fn rebuild_source_views(conn: &Connection, data_dir: &Path) -> Result<()> {
    for (source_id, relation) in parquet_sources(conn)? {
        create_source_view(conn, data_dir, source_id, &relation)?;
    }
    rebuild_relations(conn)?;
    record_data_dir(conn, data_dir)
}

/// Record `data_dir` in `ox.meta` as the folder the source views read; a
/// load that made Parquet views calls it in its own transaction, so the
/// case never holds views for an unrecorded folder.
pub(crate) fn record_data_dir(conn: &Connection, data_dir: &Path) -> Result<()> {
    conn.execute(
        "INSERT INTO ox.meta (key, value) VALUES (?, ?) \
         ON CONFLICT (key) DO UPDATE SET value = excluded.value",
        params![DATA_DIR_KEY, recorded_form(data_dir)?],
    )?;
    Ok(())
}

/// Whether the source views must be made again before the case is read
/// from `data_dir`: it has a Parquet source, and the views were made for
/// another folder (or, recorded by no one, for none known). A case without
/// one needs nothing, so opening it writes nothing.
///
/// "Another folder" is another directory, not another spelling of the same
/// one: a case reached through `..`, a symbolic link, another drive-letter
/// case, an 8.3 name or a mapped drive for its UNC path is where its views
/// were made (`same_folder`).
pub(crate) fn views_stale(conn: &Connection, data_dir: &Path) -> Result<bool> {
    if parquet_sources(conn)?.is_empty() {
        return Ok(false);
    }
    Ok(match recorded_text(conn)? {
        Some(recorded) => !same_folder(&recorded, data_dir)?,
        None => true,
    })
}

/// The folder a view made now over the case data folder `data_dir` names:
/// the recorded one (`ox.meta.data_dir`) when it is the same directory, so
/// that every view of the case names its files in one spelling (the one
/// the locked `query` instance allows), else `data_dir` made absolute.
pub(crate) fn views_folder(conn: &Connection, data_dir: &Path) -> Result<PathBuf> {
    if let Some(recorded) = recorded_text(conn)? {
        if same_folder(&recorded, data_dir)? {
            return Ok(PathBuf::from(recorded));
        }
    }
    Ok(std::path::absolute(data_dir)?)
}

/// `ox.meta.data_dir`, if recorded.
fn recorded_text(conn: &Connection) -> Result<Option<String>> {
    Ok(conn
        .prepare("SELECT value FROM ox.meta WHERE key = ?")?
        .query_map(params![DATA_DIR_KEY], |r| r.get(0))?
        .next()
        .transpose()?)
}

/// Whether `recorded`, a data folder as `ox.meta.data_dir` holds it, is the
/// directory `data_dir`: the same text once made absolute, or, when both
/// exist, the same directory once each is resolved (`canonicalize`
/// follows links and `..` and, on Windows, settles drive-letter case, 8.3
/// names and mapped drives). A folder either cannot be resolved for is
/// compared by its text alone.
fn same_folder(recorded: &str, data_dir: &Path) -> Result<bool> {
    if recorded == recorded_form(data_dir)? {
        return Ok(true);
    }
    let resolved = std::fs::canonicalize(recorded);
    Ok(match (resolved, std::fs::canonicalize(data_dir)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    })
}

/// The `(source id, relation)` of every Parquet source table of a source
/// still in the case.
fn parquet_sources(conn: &Connection) -> Result<Vec<(i64, String)>> {
    Ok(conn
        .prepare(
            "SELECT st.source_id, st.relation FROM ox.source_table st \
             JOIN ox.source s ON s.id = st.source_id \
             WHERE st.storage = 'parquet' AND NOT s.removed \
             ORDER BY st.source_id, st.relation",
        )?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<std::result::Result<_, _>>()?)
}

/// `data_dir` as `ox.meta.data_dir` holds it: its absolute path.
fn recorded_form(data_dir: &Path) -> Result<String> {
    Ok(std::path::absolute(data_dir)?
        .to_string_lossy()
        .into_owned())
}

/// `path` as a view names it: forward slashes, which DuckDB reads on every
/// platform.
pub(crate) fn view_path(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

/// The hash columns of source `source_id`'s `relation`, from the dataset
/// its run recorded in `ox.inventory_dataset`.
fn source_hash_columns(
    conn: &Connection,
    source_id: i64,
    relation: &str,
) -> Result<Vec<super::stage::HashColumn>> {
    let recorded: Vec<(String, String, String)> = conn
        .prepare(
            "SELECT metadata_columns_json, columns_json, effective_types_json \
             FROM ox.inventory_dataset WHERE source_id = ? AND view = ?",
        )?
        .query_map(params![source_id, relation], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })?
        .collect::<std::result::Result<_, _>>()?;
    let [(meta, columns, types)] = recorded.as_slice() else {
        return Err(EngineError::Internal(format!(
            "source {source_id} records {} inventory datasets for {relation}; its Parquet \
             view hashes over exactly one",
            recorded.len()
        )));
    };
    let parse = |what: &str, e: serde_json::Error| {
        EngineError::Internal(format!(
            "source {source_id}'s recorded {what} of {relation} does not read: {e}"
        ))
    };
    let meta: MetadataColumns =
        serde_json::from_str(meta).map_err(|e| parse("metadata columns", e))?;
    let columns: Vec<String> = serde_json::from_str(columns).map_err(|e| parse("columns", e))?;
    let types: BTreeMap<String, EffectiveType> =
        serde_json::from_str(types).map_err(|e| parse("typing", e))?;
    hash_columns(conn, relation, &meta, &columns, &types)
}

/// The companion columns the catalog names for `relation` that a source's
/// files, holding the columns `held` (lowercased), lack and can be filled
/// from (their text column is held), each a `<fill> AS <typed>` the view
/// selects: the expression `catalog::sync_companions` stores in a table
/// source's column.
fn companion_columns(
    conn: &Connection,
    relation: &str,
    held: &BTreeSet<String>,
) -> Result<Vec<String>> {
    Ok(companion_fills(conn, relation)?
        .into_iter()
        .filter(|c| {
            !held.contains(&c.typed.to_lowercase()) && held.contains(&c.text.to_lowercase())
        })
        .map(|c| format!("{} AS {}", c.fill, quote_ident(&c.typed)))
        .collect())
}

/// The columns of the Parquet file at `path`, lowercased.
fn file_columns(conn: &Connection, path: &Path) -> Result<BTreeSet<String>> {
    Ok(conn
        .prepare(&format!(
            "SELECT lower(column_name) FROM (DESCRIBE SELECT * FROM read_parquet({}))",
            quote_literal(&view_path(path))
        ))?
        .query_map([], |r| r.get(0))?
        .collect::<std::result::Result<_, _>>()?)
}

/// Whether source `source_id` keeps `relation` as Parquet. Never in a
/// case before format 7, which has no `storage` to say so (only tests
/// write to one).
pub(crate) fn is_parquet(conn: &Connection, source_id: i64, relation: &str) -> Result<bool> {
    if !has_storage(conn)? {
        return Ok(false);
    }
    let n: i64 = conn.query_row(
        "SELECT count(*) FROM ox.source_table \
         WHERE source_id = ? AND relation = ? AND storage = 'parquet'",
        params![source_id, relation],
        |r| r.get(0),
    )?;
    Ok(n > 0)
}

/// Whether the case's `ox.source_table` has its `storage` column (format 7
/// and later).
pub(crate) fn has_storage(conn: &Connection) -> Result<bool> {
    let n: i64 = conn.query_row(
        "SELECT count(*) FROM duckdb_columns() WHERE database_name = current_database() \
         AND schema_name = 'ox' AND table_name = 'source_table' AND column_name = 'storage'",
        [],
        |r| r.get(0),
    )?;
    Ok(n > 0)
}

/// Make Parquet source `source_id`'s view of `relation` again when the
/// catalog names a companion its view lacks, or when `replaced`, a
/// companion the view has, was just retyped; true when it did. What a
/// table source gets from `ALTER TABLE ... ADD COLUMN`.
pub(crate) fn sync_companions(
    conn: &Connection,
    source_id: i64,
    relation: &str,
    replaced: Option<&str>,
) -> Result<bool> {
    let shown = physical_columns(conn, &source_schema(source_id), relation)?;
    // A companion whose text column the files lack is none the view can
    // show (`companion_columns`), so it is not missing.
    let missing = companion_fills(conn, relation)?.iter().any(|c| {
        !shown.contains(&c.typed.to_lowercase()) && shown.contains(&c.text.to_lowercase())
    });
    let retyped = replaced.is_some_and(|r| shown.contains(&r.to_lowercase()));
    if !(missing || retyped) {
        return Ok(false);
    }
    create_source_view(conn, &recorded_data_dir(conn)?, source_id, relation)?;
    Ok(true)
}

/// Delete source `source_id`'s folder of `data_dir`, its Parquet files; a
/// folder that is not there is already deleted.
pub(super) fn delete_source_files(data_dir: &Path, source_id: i64) -> std::io::Result<()> {
    delete_source_folder(&data_dir.join(source_schema(source_id)))
}

/// Delete the source folder `folder` (a `src_<id>` of a data folder),
/// sealed or not; one that is not there is already deleted.
pub(crate) fn delete_source_folder(folder: &Path) -> std::io::Result<()> {
    // Best effort: where mode changes are refused nothing was sealed, and a
    // folder that stayed sealed makes the removal itself fail.
    let _ = unseal_source_folder(folder);
    match std::fs::remove_dir_all(folder) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        done => done,
    }
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static REFUSE_MODE_CHANGES: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Make `seal_source_folder` and `unseal_source_folder` fail on this
/// thread while `refuse` holds, as on a filesystem that refuses mode
/// changes (exFAT, some CIFS mounts). Tests only.
#[cfg(any(test, feature = "test-support"))]
pub fn refuse_mode_changes_on_this_thread(refuse: bool) {
    REFUSE_MODE_CHANGES.with(|r| r.set(refuse));
}

/// Fails while a test has the filesystem refuse mode changes; always
/// passes in any other build.
fn mode_changes_allowed() -> std::io::Result<()> {
    #[cfg(any(test, feature = "test-support"))]
    if REFUSE_MODE_CHANGES.with(std::cell::Cell::get) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "mode changes refused (test)",
        ));
    }
    Ok(())
}

/// Seal the source folder `folder`: every file in it read-only, and on
/// Unix the folder itself too, since there a file is deleted or replaced
/// by writing its folder, whatever the file's own mode. A source's files
/// are never written again once its load wrote them, and the locked `query`
/// instance may read them only because nothing can write them
/// (`query::sql`, layer 3): DuckDB's access setting cannot let a file be
/// read but not written.
pub(crate) fn seal_source_folder(folder: &Path) -> std::io::Result<()> {
    mode_changes_allowed()?;
    for entry in std::fs::read_dir(folder)? {
        let path = entry?.path();
        let mut permissions = std::fs::metadata(&path)?.permissions();
        if !permissions.readonly() {
            permissions.set_readonly(true);
            std::fs::set_permissions(&path, permissions)?;
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut permissions = std::fs::metadata(folder)?.permissions();
        permissions.set_mode(permissions.mode() & !0o222);
        std::fs::set_permissions(folder, permissions)?;
    }
    Ok(())
}

/// Undo `seal_source_folder`, so that the engine can write into `folder`
/// or delete it: on Unix the folder is the owner's to write again; on
/// Windows each file loses its read-only attribute, which would otherwise
/// refuse its deletion.
pub(crate) fn unseal_source_folder(folder: &Path) -> std::io::Result<()> {
    mode_changes_allowed()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut permissions = std::fs::metadata(folder)?.permissions();
        permissions.set_mode(permissions.mode() | 0o700);
        std::fs::set_permissions(folder, permissions)?;
    }
    #[cfg(windows)]
    for entry in std::fs::read_dir(folder)? {
        let path = entry?.path();
        let mut permissions = std::fs::metadata(&path)?.permissions();
        if permissions.readonly() {
            // On Windows this clears the read-only attribute and nothing
            // else; the lint's concern (world-writable) is Unix's.
            #[allow(clippy::permissions_set_readonly_false)]
            permissions.set_readonly(false);
            std::fs::set_permissions(&path, permissions)?;
        }
    }
    Ok(())
}

/// The files every live Parquet source's views read, as the views name
/// them: under `data_dir` made absolute, with forward slashes.
pub(crate) fn source_file_paths(conn: &Connection, data_dir: &Path) -> Result<Vec<String>> {
    let data_dir = std::path::absolute(data_dir)?;
    let files: Vec<String> = conn
        .prepare(
            "SELECT f.file FROM ox.source_file f JOIN ox.source s ON s.id = f.source_id \
             WHERE NOT s.removed ORDER BY f.source_id, f.file",
        )?
        .query_map([], |r| r.get(0))?
        .collect::<std::result::Result<_, _>>()?;
    Ok(files
        .iter()
        .map(|file| view_path(&data_dir.join(file)))
        .collect())
}

/// The data folder `ox.meta` records as the one the views read.
pub(crate) fn recorded_data_dir(conn: &Connection) -> Result<std::path::PathBuf> {
    let recorded: Option<String> = conn
        .prepare("SELECT value FROM ox.meta WHERE key = ?")?
        .query_map(params![DATA_DIR_KEY], |r| r.get(0))?
        .next()
        .transpose()?;
    recorded.map(std::path::PathBuf::from).ok_or_else(|| {
        EngineError::Internal("the case has Parquet sources but records no data folder".into())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actor::Actor;
    use crate::case::Case;
    use crate::load::load_run_as_tables;

    const REL: &str = "evtxtriage_events";

    fn analyst() -> Actor {
        Actor::Analyst("tester".into())
    }

    /// A case at `<dir>/t.case.duckdb` with the two-host run loaded as
    /// source 1, its rows in tables. (Only the tree comes from
    /// `oxl_fixtures`; the case is this crate's.)
    fn table_case(dir: &Path) -> Case {
        let mut case = Case::create(&dir.join("t.case.duckdb"), "T", &analyst()).unwrap();
        load_run_as_tables(
            &mut case,
            &oxl_fixtures::two_hosts(&dir.join("run")),
            &analyst(),
        )
        .unwrap();
        case
    }

    fn host_col(case: &Case) -> String {
        crate::load::stage::host_column(case.conn(), REL)
            .unwrap()
            .unwrap()
    }

    /// Record source `id` as a Parquet source of `REL`, the way a load
    /// would: one file per `(host, limit, first_row)`, holding source 1's
    /// first `limit` rows of that host (all of them for `None`) in source
    /// 1's order, written under the data folder as `src_<id>/<n>.parquet`;
    /// its `ox.source`, `ox.source_table`, `ox.source_file`,
    /// `ox.source_dataset` rows, and source 1's inventory record of `REL`.
    fn add_parquet_source(case: &Case, id: i64, files: &[(&str, Option<i64>, i64)]) {
        let conn = case.conn();
        let host = quote_ident(&host_col(case));
        let folder = case.data_dir().join(format!("src_{id}"));
        std::fs::create_dir_all(&folder).unwrap();
        let mut total = 0;
        for (n, (h, limit, first_row)) in files.iter().enumerate() {
            let limit = limit.map(|l| format!(" LIMIT {l}")).unwrap_or_default();
            let path = folder.join(format!("{n}.parquet"));
            conn.execute_batch(&format!(
                "COPY (SELECT * EXCLUDE (_ox_row, _ox_hash, _ox_occ) FROM \
                   (SELECT * FROM src_1.{rel} WHERE {host} = {h} ORDER BY _ox_row{limit})) \
                 TO {path} (FORMAT parquet, COMPRESSION zstd)",
                rel = quote_ident(REL),
                h = quote_literal(h),
                path = quote_literal(&path.to_string_lossy()),
            ))
            .unwrap();
            let rows: i64 = conn
                .query_row(
                    &format!(
                        "SELECT count(*) FROM read_parquet({})",
                        quote_literal(&path.to_string_lossy())
                    ),
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            total += rows;
            conn.execute(
                "INSERT INTO ox.source_file (source_id, relation, host, file, first_row, rows) \
                 VALUES (?, ?, ?, ?, ?, ?)",
                params![id, REL, h, format!("src_{id}/{n}.parquet"), first_row, rows],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO ox.source_dataset (source_id, relation, host, rows, active) \
                 VALUES (?, ?, ?, ?, true)",
                params![id, REL, h, rows],
            )
            .unwrap();
        }
        conn.execute(
            "INSERT INTO ox.source \
             (id, kind, path, run_id, generation, loaded_at, loaded_by, removed) \
             SELECT ?, kind, path, run_id, 'parquet-' || id, loaded_at, loaded_by, false \
             FROM ox.source WHERE id = 1",
            params![id],
        )
        .unwrap();
        let first = files.iter().map(|f| f.2).min().unwrap();
        conn.execute(
            "INSERT INTO ox.source_table \
             (source_id, relation, table_schema, first_row, last_row, rows, storage) \
             VALUES (?, ?, ?, ?, NULL, ?, 'parquet')",
            params![id, REL, source_schema(id), first, total],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO ox.inventory_dataset \
             SELECT ?, view, raw_view, tool, dataset_id, source, evidence_path_column, \
                    metadata_columns_json, columns_json, effective_types_json \
             FROM ox.inventory_dataset WHERE source_id = 1 AND view = ?",
            params![id, REL],
        )
        .unwrap();
        conn.execute_batch(&format!(
            "CREATE SCHEMA {};",
            quote_ident(&source_schema(id))
        ))
        .unwrap();
    }

    fn strings(case: &Case, sql: &str) -> Vec<String> {
        case.conn()
            .prepare(sql)
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<std::result::Result<_, _>>()
            .unwrap_or_else(|e| panic!("{sql}: {e}"))
    }

    fn count(case: &Case, sql: &str) -> i64 {
        case.scalar_i64(sql)
            .unwrap_or_else(|e| panic!("{sql}: {e}"))
    }

    /// Each file's rows are numbered from its own `first_row`, in the order
    /// the file holds them, and the files follow one another in
    /// `first_row` order.
    #[test]
    fn view_numbers_rows_from_each_files_first_row() {
        let d = oxl_fixtures::tempdir().unwrap();
        let case = table_case(d.path());
        add_parquet_source(&case, 2, &[("WS01", Some(3), 100), ("SRV01", Some(2), 200)]);
        create_source_view(case.conn(), &case.data_dir(), 2, REL).unwrap();

        let host = quote_ident(&host_col(&case));
        let key = format!(
            "{host} || '|' || CAST(TimeCreated AS VARCHAR) || '|' || CAST(EventId AS VARCHAR)"
        );
        let got = strings(
            &case,
            &format!(
                "SELECT CAST(_ox_row AS VARCHAR) || '|' || {key} \
                 FROM src_2.{} ORDER BY _ox_row",
                quote_ident(REL)
            ),
        );
        let first = |h: &str, n: i64| {
            strings(
                &case,
                &format!(
                    "SELECT {key} FROM src_1.{} WHERE {host} = '{h}' ORDER BY _ox_row LIMIT {n}",
                    quote_ident(REL)
                ),
            )
        };
        let expected: Vec<String> = [100, 101, 102]
            .into_iter()
            .zip(first("WS01", 3))
            .chain([200, 201].into_iter().zip(first("SRV01", 2)))
            .map(|(row, k)| format!("{row}|{k}"))
            .collect();
        assert_eq!(got, expected);
    }

    /// The same rows, loaded once into a table and once as Parquet, have
    /// the same `_ox_hash`, row for row.
    #[test]
    fn view_hash_equals_table_hash_for_same_rows() {
        let d = oxl_fixtures::tempdir().unwrap();
        let case = table_case(d.path());
        add_parquet_source(&case, 2, &[("WS01", None, 1000), ("SRV01", None, 2000)]);
        create_source_view(case.conn(), &case.data_dir(), 2, REL).unwrap();

        let host = quote_ident(&host_col(&case));
        for (h, n) in [("WS01", 8), ("SRV01", 3)] {
            let hashes = |src: i64| {
                strings(
                    &case,
                    &format!(
                        "SELECT _ox_hash FROM src_{src}.{} WHERE {host} = '{h}' ORDER BY _ox_row",
                        quote_ident(REL)
                    ),
                )
            };
            let table = hashes(1);
            assert_eq!(table.len(), n, "{h}");
            assert!(table.iter().any(|x| x != &table[0]), "{h}: rows hash apart");
            assert_eq!(hashes(2), table, "{h}");
        }
    }

    /// A case moved with its data folder reads its Parquet rows from the
    /// new place once opened read-write; until then a read-only open says
    /// why it cannot. A case where it was made needs nothing.
    #[test]
    fn moved_case_rebuilds_views_on_open() {
        let d = oxl_fixtures::tempdir().unwrap();
        let case = table_case(d.path());
        add_parquet_source(&case, 2, &[("WS01", None, 1000), ("SRV01", None, 2000)]);
        rebuild_source_views(case.conn(), &case.data_dir()).unwrap();
        let relation = format!("SELECT count(*) FROM {}", quote_ident(REL));
        let source = format!("SELECT count(*) FROM src_2.{}", quote_ident(REL));
        let total = count(&case, &relation);
        assert_eq!(count(&case, &source), 11);
        let old_data = case.data_dir();
        drop(case);
        // Not moved: nothing to do, so a read-only open works.
        drop(Case::open_read_only(&d.path().join("t.case.duckdb")).unwrap());

        let moved = d.path().join("moved");
        std::fs::create_dir(&moved).unwrap();
        std::fs::copy(d.path().join("t.case.duckdb"), moved.join("t.case.duckdb")).unwrap();
        copy_tree(&old_data, &moved.join(old_data.file_name().unwrap()));
        // The old folder is gone, so a view still naming it fails.
        std::fs::rename(&old_data, d.path().join("gone")).unwrap();

        let Err(e) = Case::open_read_only(&moved.join("t.case.duckdb")) else {
            panic!("a moved case opened read-only before its views were re-pointed");
        };
        assert!(matches!(e, EngineError::Invalid(_)), "{e}");
        assert_eq!(
            e.to_string(),
            EngineError::Invalid(
                "this case was moved; open it once read-write to re-point its data folder".into()
            )
            .to_string()
        );

        let case = Case::open(&moved.join("t.case.duckdb")).unwrap();
        assert_eq!(count(&case, &relation), total);
        assert_eq!(count(&case, &source), 11);
        let recorded = case
            .scalar_text("SELECT value FROM ox.meta WHERE key = 'data_dir'")
            .unwrap()
            .unwrap();
        assert_eq!(
            recorded,
            std::path::absolute(case.data_dir())
                .unwrap()
                .to_string_lossy()
        );
        drop(case);
        let case = Case::open_read_only(&moved.join("t.case.duckdb")).unwrap();
        assert_eq!(count(&case, &source), 11);
    }

    fn copy_tree(from: &Path, to: &Path) {
        std::fs::create_dir_all(to).unwrap();
        for entry in std::fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            let target = to.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                copy_tree(&entry.path(), &target);
            } else {
                std::fs::copy(entry.path(), target).unwrap();
            }
        }
    }

    /// A companion whose text column a source's files lack is no change
    /// that source's view can show: syncing it again does nothing, and
    /// does not make the view again.
    #[test]
    fn sync_without_a_change_leaves_the_view_alone() {
        let d = oxl_fixtures::tempdir().unwrap();
        let mut case = Case::create(&d.path().join("t.case.duckdb"), "T", &analyst()).unwrap();
        crate::load::load_run(
            &mut case,
            &oxl_fixtures::two_hosts(&d.path().join("run")),
            &analyst(),
        )
        .unwrap();
        let conn = case.conn();
        // A companion of a column the source's files do not have.
        conn.execute(
            "INSERT INTO ox.column_catalog (relation, name, ordinal, text_column, \
             typed_column, sql_type, time_semantics, origin, role) \
             VALUES (?, 'Ghost', 999, 'Ghost', 'Ghost__typed', 'BIGINT', NULL, 'analyst', 'data')",
            params![REL],
        )
        .unwrap();
        // Making the view again would now fail: the recorded folder is gone.
        conn.execute(
            "UPDATE ox.meta SET value = ? WHERE key = ?",
            params![
                d.path().join("nowhere").to_string_lossy().into_owned(),
                DATA_DIR_KEY
            ],
        )
        .unwrap();
        assert!(!sync_companions(conn, 1, REL, None).unwrap());
    }
}
