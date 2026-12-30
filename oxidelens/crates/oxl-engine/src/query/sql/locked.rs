//! The command line's path: a separate in-memory instance that attaches the
//! case `READ_ONLY`, locks itself down and proves it (layers 3 and 4 of the
//! module doc of `sql`), for a case no connection of this process holds.

use super::walk::{check_catalogued, the_select, CASE_ALIAS};
use super::{
    check_request, run_select, watched, Budget, Cells, Described, DescribedColumn, SqlResult,
};
use super::{SQL_MEMORY_LIMIT, SQL_TIME_LIMIT};
use crate::case::{check_format, data_dir_of, is_lock_conflict, DUCKDB_TIME_ZONE, FORMAT_7};
use crate::error::{EngineError, Result};
use crate::load::parquet;
use duckdb::{params, Connection};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;
use triage_core::output::duckdb::sql::{quote_ident, quote_literal};

/// What the locked instance must report for each setting, as
/// `duckdb_settings()` spells it, checked after the lockdown.
const LOCKED_SETTINGS: [(&str, &str); 6] = [
    ("temp_directory", ""),
    ("max_temp_directory_size", "0 bytes"),
    ("memory_limit", "2.0 GiB"),
    ("enable_external_access", "false"),
    ("lock_configuration", "true"),
    ("TimeZone", DUCKDB_TIME_ZONE),
];

/// Run one SELECT over the case at `case_path`: up to `limit` rows from
/// `offset`. Opens its own locked connection; `case_path` must not be open
/// read-write in this process. `Invalid` for anything that is not exactly
/// one SELECT (with DuckDB's message) or a `limit` of 0 or over `MAX_LIMIT`;
/// `CaseLocked` when another connection holds the file.
pub fn query_sql(case_path: &Path, sql: &str, limit: u32, offset: u64) -> Result<SqlResult> {
    query_sql_within(case_path, sql, limit, offset, SQL_TIME_LIMIT)
}

/// `query_sql` with a time limit of the caller's, `SQL_TIME_LIMIT_MIN` to
/// `SQL_TIME_LIMIT_MAX` (`Invalid` outside it, as is SQL over
/// `SQL_TEXT_MAX` characters). A query still running when its time is up
/// is interrupted and is `Invalid`, as one needing more than
/// `SQL_MEMORY_LIMIT` is: it asked for more than a query may have here.
///
/// The time counts from when the case is open; parsing happens before, on
/// its own instance, and attaching and probing the case cost a small fixed
/// time. A query can run past its time by one bind of its SQL: DuckDB does
/// not stop a bind when interrupted (measured: an interrupted 1.6 s bind
/// took 1.6 s), so a bind under way at the deadline finishes, and only then
/// is the query stopped. `SQL_TEXT_MAX` bounds that bind.
pub fn query_sql_within(
    case_path: &Path,
    sql: &str,
    limit: u32,
    offset: u64,
    time_limit: Duration,
) -> Result<SqlResult> {
    check_request(sql, limit, offset, time_limit)?;
    let admitted = the_select(sql)?;
    let conn = locked(case_path)?;
    let budget = Budget::new(time_limit, None);
    watched(&conn, &budget, || {
        check_catalogued(&conn, &admitted.qualified)?;
        run_select(
            &conn,
            &admitted.select,
            limit,
            offset,
            &budget,
            Cells::Clipped,
        )
    })
}

/// The relation views in `main` and the case tables in `ox`, with their
/// comments, columns and row counts; only those named `name` when given
/// (`NotFound` when none is). Loaded data in `src_<n>` is not listed: the
/// views are how it is read. Opens its own locked connection, as
/// `query_sql` does; `describe_on` reads a case this process holds open.
pub fn describe(case_path: &Path, name: Option<&str>) -> Result<Vec<Described>> {
    describe_conn(&locked(case_path)?, name)
}

/// `describe` over `conn`, whose current database is the case: the locked
/// instance, or the connection of a case this process holds open.
pub(super) fn describe_conn(conn: &Connection, name: Option<&str>) -> Result<Vec<Described>> {
    let mut out = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT schema_name, table_name, 'table', comment FROM duckdb_tables() \
             WHERE database_name = current_database() AND schema_name IN ('main', 'ox') \
               AND (?::VARCHAR IS NULL OR table_name = ?) \
             UNION ALL \
             SELECT schema_name, view_name, 'view', comment FROM duckdb_views() \
             WHERE database_name = current_database() AND schema_name IN ('main', 'ox') \
               AND NOT internal AND (?::VARCHAR IS NULL OR view_name = ?) \
             ORDER BY 1, 2",
        )?;
        let mut rows = stmt.query(params![name, name, name, name])?;
        while let Some(r) = rows.next()? {
            out.push(Described {
                schema: r.get(0)?,
                name: r.get(1)?,
                kind: r.get(2)?,
                comment: non_empty(r.get(3)?),
                rows: None,
                columns: Vec::new(),
            });
        }
    }
    if out.is_empty() {
        if let Some(name) = name {
            return Err(EngineError::NotFound(format!(
                "no relation or case table named {name:?}"
            )));
        }
    }
    let mut columns = conn.prepare(
        "SELECT column_name, data_type, comment FROM duckdb_columns() \
         WHERE database_name = current_database() AND schema_name = ? AND table_name = ? \
         ORDER BY column_index",
    )?;
    for d in &mut out {
        let mut rows = columns.query(params![d.schema, d.name])?;
        while let Some(r) = rows.next()? {
            d.columns.push(DescribedColumn {
                name: r.get(0)?,
                sql_type: r.get(1)?,
                comment: non_empty(r.get(2)?),
            });
        }
        let n: i64 = conn.query_row(
            &format!(
                "SELECT count(*) FROM {}.{}",
                quote_ident(&d.schema),
                quote_ident(&d.name)
            ),
            [],
            |r| r.get(0),
        )?;
        d.rows = u64::try_from(n).ok();
    }
    Ok(out)
}

fn non_empty(text: Option<String>) -> Option<String> {
    text.filter(|t| !t.is_empty())
}

/// A fresh in-memory instance with the case at `case_path` attached
/// read-only as the default database, locked down and probed.
fn locked(case_path: &Path) -> Result<Connection> {
    if !case_path.try_exists()? {
        return Err(EngineError::NotFound(format!(
            "no case file at {}",
            case_path.display()
        )));
    }
    // ATTACH cannot bind its path, so it is embedded as a quoted literal;
    // a lossy conversion could name a different file, so none is made.
    let file = case_path.to_str().ok_or_else(|| {
        EngineError::Invalid(format!(
            "the case path {} is not valid Unicode",
            case_path.display()
        ))
    })?;
    let conn = Connection::open_in_memory()?;
    // DuckDB's default temporary directory is `.tmp` under the process's
    // current directory, which may be an evidence folder, and it stays
    // writable with external access off. With none, nothing spills.
    conn.execute_batch(&format!(
        "SET autoinstall_known_extensions = false; SET autoload_known_extensions = false; \
         SET allow_community_extensions = false; \
         SET temp_directory = ''; SET max_temp_directory_size = '0B'; \
         SET memory_limit = {}; SET TimeZone = {};",
        quote_literal(SQL_MEMORY_LIMIT),
        quote_literal(DUCKDB_TIME_ZONE)
    ))?;
    conn.execute_batch(&format!(
        "ATTACH {} AS {CASE_ALIAS} (READ_ONLY)",
        quote_literal(file)
    ))
    .map_err(|e| {
        if is_lock_conflict(&e) {
            EngineError::CaseLocked(case_path.to_path_buf())
        } else {
            e.into()
        }
    })?;
    conn.execute_batch(&format!("USE {CASE_ALIAS}"))?;
    let format = check_format(&conn, case_path)?;
    let data = CaseData {
        dir: data_dir_of(case_path),
        files: parquet_files(&conn, case_path, format)?,
    };
    // External access off refuses every file but the case's own; the
    // Parquet sources' views read their files, so exactly those are
    // allowed. DuckDB allows a path for writing as much as for reading,
    // so they are sealed against writes (`parquet::seal_source_folder`),
    // which the probe checks.
    if !data.files.is_empty() {
        let list: Vec<String> = data.files.iter().map(|f| quote_literal(f)).collect();
        conn.execute_batch(&format!("SET allowed_paths = [{}]", list.join(", ")))?;
    }
    conn.execute_batch("SET enable_external_access = false; SET lock_configuration = true;")?;
    // DuckDB keeps an attached database's own file readable with external
    // access off, so the case cannot be the file the probe tries to read:
    // the running executable is one that certainly exists and is not it.
    let exe = std::env::current_exe()?;
    probe_lockdown(&conn, &exe.to_string_lossy(), &data)?;
    Ok(conn)
}

/// The case's data folder and the files in it the locked instance may
/// read: those of its Parquet sources, as their views name them.
struct CaseData {
    dir: PathBuf,
    files: Vec<String>,
}

/// The Parquet files the case's source views read; none for a case older
/// than format 7, which has no Parquet source. A case reached by another
/// spelling of its path is not moved (`parquet::views_stale`). A case moved without being
/// opened read-write since has views naming its old folder, which the
/// locked instance may not read, so it is refused as a read-only open
/// refuses it.
fn parquet_files(conn: &Connection, case_path: &Path, format: u32) -> Result<Vec<String>> {
    if format < FORMAT_7 {
        return Ok(Vec::new());
    }
    let data_dir = data_dir_of(case_path);
    if parquet::views_stale(conn, &data_dir)? {
        return Err(EngineError::Invalid(
            "this case was moved; open it once read-write to re-point its data folder".to_string(),
        ));
    }
    // Named as the views name them, whatever spelling of the case's path
    // reached it: DuckDB matches a file against `allowed_paths` by its text.
    parquet::source_file_paths(conn, &parquet::views_folder(conn, &data_dir)?)
}

/// Prove the lockdown holds on `conn`: each attempt to undo it, to reach
/// outside the process or to write to the case or its data folder must
/// fail, else `Internal` (no query the caller writes fixes a lockdown that
/// did not take). `existing` names a file that exists and is not attached,
/// so that reading it fails only because access is off.
///
/// The ATTACH probe names a file in a directory made for this call alone,
/// so the path is not one another process can predict and prepare, and
/// whatever a successful attach left there goes with the directory. The
/// write probe creates a table in the case as it is attached (`ox_case`);
/// it fails only because the attach is read-only.
///
/// The data folder is probed by `probe_data_folder`.
fn probe_lockdown(conn: &Connection, existing: &str, data: &CaseData) -> Result<()> {
    probe_data_folder(conn, data)?;
    let probe_dir = tempfile::TempDir::new()?;
    let probe_file = probe_dir.path().join("probe.duckdb");
    let probe_path = probe_file.to_string_lossy();
    let probes = [
        "SET enable_external_access = true".to_string(),
        "SET lock_configuration = false".to_string(),
        "SET temp_directory = '.tmp'".to_string(),
        format!("SELECT * FROM read_blob({})", quote_literal(existing)),
        format!("SELECT * FROM glob({})", quote_literal(existing)),
        format!("ATTACH {} AS ox_probe", quote_literal(&probe_path)),
        format!("CREATE TABLE {CASE_ALIAS}.main.ox_probe_write (x INTEGER)"),
    ];
    for probe in &probes {
        if conn.execute_batch(probe).is_ok() {
            let _ = conn.execute_batch("DETACH ox_probe");
            let _ = conn.execute_batch(&format!(
                "DROP TABLE IF EXISTS {CASE_ALIAS}.main.ox_probe_write"
            ));
            return Err(EngineError::Internal(format!(
                "the query connection is not locked down ({probe} succeeded)"
            )));
        }
    }
    // One read of `duckdb_settings()` for them all: DuckDB 2.0 builds the
    // whole list for each read (6 ms in a debug build), and query_sql calls
    // running side by side wait on one another for it (measured: the six
    // reads it took one at a time came to 0.4 to 0.8 s with twelve calls
    // at once).
    let names: Vec<String> = LOCKED_SETTINGS
        .iter()
        .map(|(name, _)| quote_literal(name))
        .collect();
    let values: HashMap<String, Option<String>> = conn
        .prepare(&format!(
            "SELECT name, value FROM duckdb_settings() WHERE name IN ({})",
            names.join(", ")
        ))?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<std::result::Result<_, _>>()?;
    for (name, expected) in LOCKED_SETTINGS {
        let value = values.get(name).cloned().flatten();
        if value.as_deref() != Some(expected) {
            return Err(EngineError::Internal(format!(
                "the query connection is not locked down ({name} is {value:?}, not {expected:?})"
            )));
        }
    }
    Ok(())
}

/// Prove that nothing on `conn` writes into the case's data folder. A COPY
/// to a new file, run on `conn` itself past the parse gate, must fail in
/// the data folder and in each folder holding an allowed file. The
/// allowed files themselves cannot be probed by a write that might
/// succeed, so their seal is checked from here instead: each must refuse
/// to open for writing, which no mode bit lets this process past unless
/// it could write the file anyway (as root can), and on Unix its folder
/// must refuse a new file, since a writable folder lets DuckDB delete a
/// read-only file (`COPY … (PER_THREAD_OUTPUT, OVERWRITE)` removes the
/// file it is given). A COPY that succeeds is `Internal`; a file or
/// folder that is not sealed is `Refused`, naming the remedy, since the
/// case's state and not the lockdown is at fault.
fn probe_data_folder(conn: &Connection, data: &CaseData) -> Result<()> {
    let not_locked = |what: String| {
        EngineError::Internal(format!("the query connection is not locked down ({what})"))
    };
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    let probe_name = format!("ox_probe_{}_{stamp}.csv", std::process::id());
    let mut folders: Vec<PathBuf> = vec![data.dir.clone()];
    for file in &data.files {
        let Some(parent) = Path::new(file).parent() else {
            continue;
        };
        if !folders.iter().any(|f| f == parent) {
            folders.push(parent.to_path_buf());
        }
    }
    for folder in &folders {
        let target = folder.join(&probe_name);
        let copy = format!(
            "COPY (SELECT 1 AS x) TO {}",
            quote_literal(&target.to_string_lossy().replace('\\', "/"))
        );
        if conn.execute_batch(&copy).is_ok() {
            let _ = std::fs::remove_file(&target);
            return Err(not_locked(format!("{copy} succeeded")));
        }
    }
    // An unsealed file is not the engine's fault but the case's state: a
    // copy or restore that dropped the read-only mark, a filesystem that
    // refused it at load, or a process (root) that writes past it. It is
    // still refused, by a message that says why and what to do.
    let unsealed = |what: String| {
        EngineError::Refused(format!(
            "the case's Parquet files are not read-only ({what}), so the locked `query` \
             instance cannot keep them from being written; open the case once read-write to re-seal them \
             (a process running as root writes past the seal and cannot be protected)"
        ))
    };
    for file in &data.files {
        if std::fs::OpenOptions::new().write(true).open(file).is_ok() {
            return Err(unsealed(format!("{file} opens for writing")));
        }
        #[cfg(unix)]
        if let Some(parent) = Path::new(file).parent() {
            let target = parent.join(&probe_name);
            if std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&target)
                .is_ok()
            {
                let _ = std::fs::remove_file(&target);
                return Err(unsealed(format!("{} takes new files", parent.display())));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_probe_catches_an_open_connection() {
        let conn = Connection::open_in_memory().unwrap();
        let exe = std::env::current_exe().unwrap();
        let e = probe_lockdown(&conn, exe.to_str().unwrap(), &no_data()).unwrap_err();
        // Not the caller's mistake: no change to the query fixes it.
        assert_eq!(e.code(), "internal", "{e}");
    }

    /// The case must be attached read-only: a write to it is probed, and
    /// must fail, though every setting is as it should be.
    #[test]
    fn the_probe_catches_a_case_attached_for_writing() {
        let dir = oxl_fixtures::tempdir().unwrap();
        let file = dir.path().join("w.duckdb");
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(NO_SPILL).unwrap();
        conn.execute_batch(&format!(
            "ATTACH {} AS {CASE_ALIAS}; USE {CASE_ALIAS};",
            quote_literal(file.to_str().unwrap())
        ))
        .unwrap();
        conn.execute_batch(LOCK).unwrap();
        let exe = std::env::current_exe().unwrap();
        let e = probe_lockdown(&conn, exe.to_str().unwrap(), &no_data()).unwrap_err();
        assert_eq!(e.code(), "internal", "{e}");
        assert!(e.to_string().contains("CREATE TABLE"), "{e}");
        drop(conn);

        // Attached read-only, as `locked` attaches the case, it passes.
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(NO_SPILL).unwrap();
        conn.execute_batch(&format!(
            "ATTACH {} AS {CASE_ALIAS} (READ_ONLY); USE {CASE_ALIAS};",
            quote_literal(file.to_str().unwrap())
        ))
        .unwrap();
        conn.execute_batch(LOCK).unwrap();
        probe_lockdown(&conn, exe.to_str().unwrap(), &no_data()).unwrap();
    }

    #[test]
    fn the_probe_catches_a_locked_configuration_with_access_on() {
        // No SET gets through, so only the file probes can notice.
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("SET lock_configuration = true;")
            .unwrap();
        let exe = std::env::current_exe().unwrap();
        let e = probe_lockdown(&conn, exe.to_str().unwrap(), &no_data()).unwrap_err();
        assert!(e.to_string().contains("read_blob"), "{e}");
    }

    /// A case with no data folder and no Parquet source: nothing allowed.
    fn no_data() -> CaseData {
        CaseData {
            dir: PathBuf::from("no such folder"),
            files: Vec::new(),
        }
    }

    /// A data folder `<dir>/c.data` with one source file,
    /// `src_1/0.parquet`, sealed or not.
    fn data_folder(dir: &Path, sealed: bool) -> CaseData {
        let data = dir.join("c.data");
        let folder = data.join("src_1");
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::create_dir_all(data.join("tmp")).unwrap();
        std::fs::write(data.join("tmp").join("t.csv"), "a\n1\n").unwrap();
        let file = folder
            .join("0.parquet")
            .to_string_lossy()
            .replace('\\', "/");
        Connection::open_in_memory()
            .unwrap()
            .execute_batch(&format!(
                "COPY (SELECT 42 AS x) TO {} (FORMAT parquet)",
                quote_literal(&file)
            ))
            .unwrap();
        if sealed {
            parquet::seal_source_folder(&folder).unwrap();
        }
        CaseData {
            dir: data,
            files: vec![file],
        }
    }

    /// `conn` with no spill, `setting`, then locked.
    fn locked_with(setting: &str) -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(NO_SPILL).unwrap();
        conn.execute_batch(setting).unwrap();
        conn.execute_batch(LOCK).unwrap();
        conn
    }

    fn unseal(data: &CaseData) {
        parquet::unseal_source_folder(&data.dir.join("src_1")).unwrap();
    }

    /// Allowing the data folder lets DuckDB write into it (measured on
    /// 1.5.5: `allowed_directories` permits a COPY there), so the probe's
    /// own COPY into the folder succeeds and the lockdown fails; the file it
    /// wrote is gone again.
    #[test]
    fn the_probe_catches_a_writable_data_folder() {
        let dir = oxl_fixtures::tempdir().unwrap();
        let data = data_folder(dir.path(), true);
        let conn = locked_with(&format!(
            "SET allowed_directories = [{}]",
            quote_literal(&format!(
                "{}/",
                data.dir.to_string_lossy().replace('\\', "/")
            ))
        ));
        let exe = std::env::current_exe().unwrap();
        let e = probe_lockdown(&conn, exe.to_str().unwrap(), &data).unwrap_err();
        assert_eq!(e.code(), "internal", "{e}");
        assert!(e.to_string().contains("COPY"), "{e}");
        let left: Vec<_> = std::fs::read_dir(&data.dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert!(
            !left
                .iter()
                .any(|n| n.to_string_lossy().starts_with("ox_probe")),
            "{left:?}"
        );
        unseal(&data);
    }

    /// Allowing only the source's files refuses every new file, but DuckDB
    /// would still write an allowed file itself (`COPY … TO` it with
    /// `USE_TMP_FILE false` overwrote it, measured on 1.5.5): one that is
    /// not sealed fails the lockdown.
    #[test]
    fn the_probe_catches_a_writable_case_file() {
        let dir = oxl_fixtures::tempdir().unwrap();
        let data = data_folder(dir.path(), false);
        let conn = locked_with(&format!(
            "SET allowed_paths = [{}]",
            quote_literal(&data.files[0])
        ));
        let exe = std::env::current_exe().unwrap();
        let e = probe_lockdown(&conn, exe.to_str().unwrap(), &data).unwrap_err();
        // The case's state, not an engine fault: refused, saying why and
        // what re-seals it.
        assert_eq!(e.code(), "refused", "{e}");
        let text = e.to_string();
        assert!(text.contains("0.parquet"), "{e}");
        assert!(text.contains("not read-only"), "{e}");
        assert!(text.contains("open the case once read-write"), "{e}");
        assert!(text.contains("root"), "{e}");
    }

    /// Sealed and allowed one by one, the source's files read, and nothing
    /// else in the data folder does: its `tmp` neither reads nor takes a
    /// file, and no allowed file can be written over or deleted.
    #[test]
    fn the_probe_passes_sealed_allowed_files() {
        let dir = oxl_fixtures::tempdir().unwrap();
        let data = data_folder(dir.path(), true);
        let file = quote_literal(&data.files[0]);
        let conn = locked_with(&format!("SET allowed_paths = [{file}]"));
        let exe = std::env::current_exe().unwrap();
        probe_lockdown(&conn, exe.to_str().unwrap(), &data).unwrap();

        let x: i32 = conn
            .query_row(&format!("SELECT x FROM read_parquet({file})"), [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(x, 42);
        let tmp = data.dir.join("tmp").to_string_lossy().replace('\\', "/");
        for refused in [
            format!("SELECT * FROM read_csv('{tmp}/t.csv')"),
            format!("COPY (SELECT 1 AS x) TO '{tmp}/w.csv'"),
            format!("COPY (SELECT 8 AS x) TO {file} (FORMAT parquet, USE_TMP_FILE false)"),
            format!("COPY (SELECT 9 AS x) TO {file} (FORMAT parquet, PER_THREAD_OUTPUT, OVERWRITE)"),
            format!(
                "COPY (SELECT 5 AS x, 6 AS y) TO {file} (FORMAT parquet, PARTITION_BY (y), OVERWRITE)"
            ),
        ] {
            assert!(conn.execute_batch(&refused).is_err(), "{refused}");
        }
        assert!(!data.dir.join("tmp").join("w.csv").exists());
        let x: i32 = Connection::open_in_memory()
            .unwrap()
            .query_row(&format!("SELECT x FROM read_parquet({file})"), [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(x, 42, "the allowed file is as it was");
        unseal(&data);
    }

    /// What `locked` sets before its lockdown, the zone among it.
    const NO_SPILL: &str = "SET temp_directory = ''; SET max_temp_directory_size = '0B'; \
                            SET memory_limit = '2GiB'; SET TimeZone = 'UTC';";
    const LOCK: &str = "SET enable_external_access = false; SET lock_configuration = true;";

    #[test]
    fn the_probe_passes_a_locked_connection() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(NO_SPILL).unwrap();
        conn.execute_batch(LOCK).unwrap();
        let exe = std::env::current_exe().unwrap();
        probe_lockdown(&conn, exe.to_str().unwrap(), &no_data()).unwrap();
    }

    #[test]
    fn the_probe_catches_a_lockdown_that_can_still_spill() {
        // Locked, but with DuckDB's default temporary directory and limit.
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(LOCK).unwrap();
        let exe = std::env::current_exe().unwrap();
        let e = probe_lockdown(&conn, exe.to_str().unwrap(), &no_data()).unwrap_err();
        assert!(e.to_string().contains("temp_directory"), "{e}");
        // And each spill setting on its own is checked.
        for (keep_default, setting) in [
            ("SET temp_directory = '';", "max_temp_directory_size"),
            ("SET max_temp_directory_size = '0B';", "temp_directory"),
        ] {
            let conn = Connection::open_in_memory().unwrap();
            conn.execute_batch(keep_default).unwrap();
            conn.execute_batch("SET memory_limit = '2GiB'; SET TimeZone = 'UTC';")
                .unwrap();
            conn.execute_batch(LOCK).unwrap();
            let e = probe_lockdown(&conn, exe.to_str().unwrap(), &no_data()).unwrap_err();
            assert!(e.to_string().contains(setting), "{e}");
        }
    }
}
