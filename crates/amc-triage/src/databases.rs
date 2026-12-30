//! The Windows 11 26H1+ Amcache databases: the `Inventory*.db` SQLite files
//! beside `Amcache.hve` (`C:\Windows\AppCompat\Programs`) that replace its
//! `Root\Inventory*` keys. Read the way AmcacheParser 2026.10.0 reads them
//! (`Amcache/AmcacheDatabases.cs`): each row is the hive key of the same
//! name (`ItemKey`), its columns are the key's values rendered as registry
//! value data, and `LastModified` is the key's last write time. The typed
//! rows go through the hive builders in `records.rs` and land in the
//! `databases_*` datasets.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use chrono::{DateTime, Utc};
use notatin::cell_value::CellValue;
use regex::Regex;
use triage_core::attribution::sanitize_component;
use triage_core::error::TriageError;
use triage_core::output::router::OutputRouter;
use triage_core::timestamp::{dotnet_ticks_to_datetime, filetime_to_datetime};
use triage_sqlite::{Database, SqliteValue};

use crate::records;
use crate::values::{ts_string, ValueMap};

/// The databases read into the typed datasets with the hive's logic; every
/// other `*.db` beside them is an "other table" (`AmcacheNew.TypedDatabases`).
pub const TYPED_DATABASES: [&str; 7] = [
    "InventoryApplication",
    "InventoryApplicationFile",
    "InventoryApplicationShortcut",
    "InventoryDeviceContainer",
    "InventoryDevicePnp",
    "InventoryDriverBinary",
    "InventoryDriverPackage",
];

/// The 16-byte header every SQLite 3 database starts with.
const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";

/// One table as it is in its database: column names and raw cells.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct DbTable {
    /// The database's file name, e.g. `InventoryApplication.db`.
    pub database: String,
    pub name: String,
    pub columns: Vec<String>,
    pub rows: Vec<Vec<SqliteValue>>,
}

/// What one database holds (`ReadDatabase`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct DbRead {
    /// The first table that is not `Metadata_*`, newest row per `ItemKey`.
    pub data: Option<DbTable>,
    /// Any later non-`Metadata_*` tables, each newest row per `ItemKey`.
    pub extra_tables: Vec<DbTable>,
    /// `(database file name, Name, Value)` for each `Metadata_*` row; `Null`
    /// where the table has no such column.
    pub metadata: Vec<(String, SqliteValue, SqliteValue)>,
    /// Why the database could not be read (AmcacheParser's
    /// `DatabasesNotRead`). Then `data` is `None`, while the extra tables
    /// and metadata read before the failure are kept: upstream adds those to
    /// its shared `OtherTables` as it goes, so its exception loses only the
    /// data table.
    pub error: Option<String>,
}

/// Reads one database. A zero-length file holds nothing (empty, no error).
/// A file that is not a database, whose table list cannot be read, or one of
/// whose tables cannot be queried at all sets `error` (see [`DbRead`]). A
/// table that fails part way keeps the rows read before the failure (a
/// damaged database), with a warning.
pub fn read_database(path: &Path) -> DbRead {
    let mut read = DbRead::default();
    if let Err(e) = read_tables(path, &mut read) {
        read.data = None;
        read.error = Some(e);
    }
    read
}

fn read_tables(path: &Path, read: &mut DbRead) -> Result<(), String> {
    let file_name = file_name(path);
    let len = std::fs::metadata(path).map_err(|e| e.to_string())?.len();
    if len == 0 {
        return Ok(());
    }
    let db = Database::open(path).map_err(|e| e.to_string())?;
    let (_, names, err) = db.query_partial(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY rowid",
    );
    if let Some(e) = err {
        return Err(e.to_string());
    }

    for cells in names {
        let Some(SqliteValue::Text(name)) = cells.into_iter().next() else {
            continue;
        };
        let sql = format!("SELECT * FROM \"{}\"", name.replace('"', "\"\""));
        // Upstream's ExecuteReader throws when the statement cannot be
        // prepared, and the database's data table is lost.
        let (count, rows, err) = db.query_rows_partial(&sql).map_err(|e| e.to_string())?;
        let columns = table_columns(&db, &name, count)?;
        if let Some(e) = err {
            eprintln!(
                "Warning: {file_name}: reading {name} stopped after {} rows: {e}",
                rows.len()
            );
        }
        let table = DbTable {
            database: file_name.clone(),
            name,
            columns,
            rows,
        };
        if table
            .name
            .get(..9)
            .is_some_and(|p| p.eq_ignore_ascii_case("Metadata_"))
        {
            add_metadata(&mut read.metadata, &table);
        } else if read.data.is_none() {
            read.data = Some(newest_per_item_key(table));
        } else {
            read.extra_tables.push(newest_per_item_key(table));
        }
    }
    Ok(())
}

/// A table's column names in `SELECT *` order, from `pragma_table_xinfo`
/// (hidden virtual-table columns left out, generated ones kept, as `*` does)
/// rather than from the statement, whose names rusqlite cannot return when
/// they are not UTF-8. The pragma's text cells decode lossily, as upstream's
/// `GetName` does. Should the count ever differ from the statement's, the
/// names are padded with `""` or cut to `count`, so every row lines up.
fn table_columns(db: &Database, table: &str, count: usize) -> Result<Vec<String>, String> {
    let sql = format!(
        "SELECT name FROM pragma_table_xinfo('{}') WHERE hidden <> 1",
        table.replace('\'', "''")
    );
    let mut names: Vec<String> = db
        .query(&sql)
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(|row| match row.into_iter().next() {
            Some(SqliteValue::Text(s)) => s,
            _ => String::new(),
        })
        .collect();
    names.resize(count, String::new());
    Ok(names)
}

fn add_metadata(metadata: &mut Vec<(String, SqliteValue, SqliteValue)>, table: &DbTable) {
    let name = column_index(table, "Name");
    let value = column_index(table, "Value");
    let cell = |row: &[SqliteValue], i: Option<usize>| {
        i.and_then(|i| row.get(i))
            .cloned()
            .unwrap_or(SqliteValue::Null)
    };
    for row in &table.rows {
        metadata.push((table.database.clone(), cell(row, name), cell(row, value)));
    }
}

fn column_index(table: &DbTable, column: &str) -> Option<usize> {
    table.columns.iter().position(|c| c == column)
}

/// One row per `ItemKey`, the one with the greatest `LastModified` (a damaged
/// database can hold older copies of a row), in first-appearance order
/// (`Newest`). Unchanged unless both columns exist. A non-text `ItemKey` is
/// the key `""`; a non-integer `LastModified` counts as 0; a later copy wins
/// only when strictly newer.
pub fn newest_per_item_key(t: DbTable) -> DbTable {
    let (Some(key_i), Some(time_i)) = (
        column_index(&t, "ItemKey"),
        column_index(&t, "LastModified"),
    ) else {
        return t;
    };
    let as_long = |row: &[SqliteValue]| row.get(time_i).and_then(SqliteValue::as_i64).unwrap_or(0);
    let mut order: Vec<String> = Vec::new();
    let mut newest: HashMap<String, Vec<SqliteValue>> = HashMap::new();
    let DbTable {
        database,
        name,
        columns,
        rows,
    } = t;
    for row in rows {
        let key = row
            .get(key_i)
            .and_then(SqliteValue::as_text)
            .unwrap_or_default()
            .to_string();
        match newest.get_mut(&key) {
            None => {
                order.push(key.clone());
                newest.insert(key, row);
            }
            Some(seen) => {
                if as_long(&row) > as_long(seen) {
                    *seen = row;
                }
            }
        }
    }
    let rows = order
        .into_iter()
        .filter_map(|k| newest.remove(&k))
        .collect();
    DbTable {
        database,
        name,
        columns,
        rows,
    }
}

/// A cell as the registry value's data was (`AsRegistryData`): text as is,
/// integers in decimal, BLOBs as uppercase hex. `DriverTimeStamp` in
/// `InventoryDriverBinary` was an unsigned DWORD in the hive, so a negative
/// 32-bit value is read back as unsigned. A REAL uses Rust's shortest
/// round-trip form (Ruling R13; .NET writes `"R"`).
pub fn as_registry_data(database: &str, column: &str, v: &SqliteValue) -> String {
    match v {
        SqliteValue::Null => String::new(),
        SqliteValue::Text(s) => s.clone(),
        SqliteValue::Integer(l) => {
            if (i64::from(i32::MIN)..0).contains(l)
                && column == "DriverTimeStamp"
                && database.eq_ignore_ascii_case("InventoryDriverBinary")
            {
                // l is in i32::MIN..0, so the sum is in 2^31..2^32.
                (l + 0x1_0000_0000).to_string()
            } else {
                l.to_string()
            }
        }
        SqliteValue::Real(d) => format!("{d}"),
        SqliteValue::Blob(b) => b.iter().map(|x| format!("{x:02X}")).collect(),
    }
}

/// `LastModified` (a FILETIME) as the key's last write time
/// (`FromFileTime`): 0, negative or out of range is .NET's
/// `DateTimeOffset.MinValue`, 0001-01-01T00:00:00Z.
pub fn last_modified(v: &SqliteValue) -> DateTime<Utc> {
    let year_one = dotnet_ticks_to_datetime(0).unwrap_or(DateTime::<Utc>::MIN_UTC);
    match v {
        SqliteValue::Integer(l) if *l > 0 => {
            filetime_to_datetime(i128::from(*l)).unwrap_or(year_one)
        }
        _ => year_one,
    }
}

/// The key name an `ItemKey` cell gives (`row[keyIndex]?.ToString()`).
fn item_key_name(v: &SqliteValue) -> String {
    match v {
        SqliteValue::Null => String::new(),
        SqliteValue::Text(s) => s.clone(),
        SqliteValue::Integer(l) => l.to_string(),
        SqliteValue::Real(d) => format!("{d}"),
        // .NET's object.ToString() of a byte[].
        SqliteValue::Blob(_) => "System.Byte[]".to_string(),
    }
}

/// A row read as a hive key (`ToItems`).
struct Item {
    key_name: String,
    last_write: DateTime<Utc>,
    values: ValueMap,
}

fn to_items(table: &DbTable, database: &str) -> Vec<Item> {
    let key_i = column_index(table, "ItemKey");
    let time_i = column_index(table, "LastModified");
    table
        .rows
        .iter()
        .map(|row| {
            let cell = |i: Option<usize>| i.and_then(|i| row.get(i));
            let key_name = cell(key_i).map(item_key_name).unwrap_or_default();
            let last_write = last_modified(cell(time_i).unwrap_or(&SqliteValue::Null));
            let pairs = table
                .columns
                .iter()
                .zip(row)
                .enumerate()
                .filter(|(i, _)| Some(*i) != key_i && Some(*i) != time_i)
                .map(|(_, (name, v))| {
                    (
                        name.as_str(),
                        CellValue::String(as_registry_data(database, name, v)),
                    )
                })
                .collect();
            Item {
                key_name,
                last_write,
                values: ValueMap::from_pairs(pairs),
            }
        })
        .collect()
}

/// The directory a database or hive path sits in; `.` for a bare file name.
pub fn parent_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

/// Whether `path` names a database (`.db`, any case), as AmcacheParser's
/// dispatch tells a database from a hive.
pub fn is_db_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("db"))
}

/// Whether the file starts with the SQLite 3 header.
pub fn is_sqlite_file(path: &Path) -> bool {
    use std::io::Read;
    let Ok(mut f) = std::fs::File::open(path) else {
        return false;
    };
    let mut buf = [0u8; 16];
    matches!(f.read_exact(&mut buf), Ok(())) && &buf == SQLITE_MAGIC
}

/// `Inventory*.db`, ignoring case.
fn is_inventory_db(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    upper.len() >= "INVENTORY.DB".len() && upper.starts_with("INVENTORY") && upper.ends_with(".DB")
}

/// The regular files in `dir` as (name, path), sorted by ASCII-uppercased
/// name (`StringComparer.OrdinalIgnoreCase`). A symlink to a file counts
/// (`fs::metadata` follows it), as discovery's paths do. Unreadable: none.
fn dir_files(dir: &Path) -> Vec<(String, PathBuf)> {
    let mut files: Vec<(String, PathBuf)> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| std::fs::metadata(e.path()).is_ok_and(|m| m.is_file()))
        .filter_map(|e| Some((e.file_name().to_str()?.to_string(), e.path())))
        .collect();
    files.sort_by_key(|(name, _)| name.to_ascii_uppercase());
    files
}

/// Whether `dir` holds any `Inventory*.db` (ignoring case).
pub fn has_databases(dir: &Path) -> bool {
    dir_files(dir).iter().any(|(name, _)| is_inventory_db(name))
}

/// Whether a run given this `Inventory*.db` path reads the databases of its
/// directory (Ruling R14): only when no `Amcache.hve` sits beside it (the
/// hive's run reads them), and only for the first `Inventory*.db` there by
/// ASCII-uppercased name that is a SQLite file, so a directory scan reads
/// them once. A zero-length or damaged-header file is skipped by validation
/// and never parsed, so it cannot be the one that reads the rest.
///
/// Only a hive that passes validation (`is_regf_file`) takes the databases:
/// a zero-filled or truncated `Amcache.hve` (a failed locked-file copy) is
/// marked corrupt and never parsed, so giving way to it would leave every
/// database unread.
pub fn db_path_owns_directory(path: &Path) -> bool {
    let dir = parent_dir(path);
    if valid_sibling_hive(dir).is_some() {
        return false;
    }
    first_inventory_db(dir)
        .and_then(|first| Some(first.file_name()? == path.file_name()?))
        .unwrap_or(false)
}

/// The `Amcache.hve` (any case) in `dir` that passes validation, if any.
pub fn valid_sibling_hive(dir: &Path) -> Option<PathBuf> {
    dir_files(dir)
        .into_iter()
        .find(|(name, p)| name.eq_ignore_ascii_case("amcache.hve") && is_regf_file(p))
        .map(|(_, p)| p)
}

/// The first `Inventory*.db` in `dir` by ASCII-uppercased name that has a
/// SQLite header: the one whose run reads the directory's databases when
/// no valid hive is beside them.
pub fn first_inventory_db(dir: &Path) -> Option<PathBuf> {
    dir_files(dir)
        .into_iter()
        .find(|(name, p)| is_inventory_db(name) && is_sqlite_file(p))
        .map(|(_, p)| p)
}

/// Whether the file starts with the registry hive magic `regf` (so it is
/// non-empty): the rule `AmcacheTool::validate_legacy` applies to a hive.
pub fn is_regf_file(path: &Path) -> bool {
    use std::io::Read;
    let Ok(mut f) = std::fs::File::open(path) else {
        return false;
    };
    let mut buf = [0u8; 4];
    matches!(f.read_exact(&mut buf), Ok(())) && &buf == b"regf"
}

/// The path of the typed database `stem`: the exact name, else the first
/// case-insensitive match (Windows evidence keeps any case).
fn typed_path(files: &[(String, PathBuf)], stem: &str) -> Option<PathBuf> {
    let want = format!("{stem}.db");
    files
        .iter()
        .find(|(name, _)| *name == want)
        .or_else(|| {
            files
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case(&want))
        })
        .map(|(_, p)| p.clone())
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

type Metadata = Vec<(String, SqliteValue, SqliteValue)>;

/// Reads one database for `emit_databases`; a failure is a warning
/// (AmcacheParser counts it in `DatabasesNotRead`) and the database gives no
/// data table, but what was read before it is kept.
fn read_or_warn(path: &Path) -> DbRead {
    let read = read_database(path);
    if let Some(e) = &read.error {
        eprintln!("Warning: {} could not be read: {e}", path.display());
    }
    read
}

/// Emits the typed `databases_*` datasets from the `Inventory*.db` files in
/// `dir` (`AmcacheNew.FromDatabases`), in upstream's order: programs (which
/// build the ProgramId to Name map), files, shortcuts, device containers,
/// device PnPs, driver binaries, driver packages. A missing or unreadable
/// database contributes nothing.
///
/// Returns the row count, the other tables (each typed database's extra
/// tables, then each other `*.db`'s extra tables and data table, in
/// ASCII-uppercased name order) and every `Metadata_*` row.
pub fn emit_databases(
    dir: &Path,
    out: &mut OutputRouter,
) -> Result<(u64, Vec<DbTable>, Metadata), TriageError> {
    let files = dir_files(dir);
    let mut other: Vec<DbTable> = Vec::new();
    let mut metadata: Metadata = Vec::new();
    let mut typed = |stem: &str| -> Option<(DbTable, Vec<Item>)> {
        let read = read_or_warn(&typed_path(&files, stem)?);
        other.extend(read.extra_tables);
        metadata.extend(read.metadata);
        let data = read.data?;
        let items = to_items(&data, stem);
        Some((data, items))
    };

    let mut count = 0u64;
    // ProgramId to Name: the first program with an id (AddFiles), "" included.
    let mut programs: HashMap<String, String> = HashMap::new();
    if let Some((_, items)) = typed("InventoryApplication") {
        for it in items {
            let rec = records::build_program_record(&it.key_name, it.last_write, &it.values);
            programs
                .entry(rec.program_id.clone())
                .or_insert_with(|| rec.name.clone());
            out.write("databases_program_entries", &rec)?;
            count += 1;
        }
    }
    if let Some((table, items)) = typed("InventoryApplicationFile") {
        // A file is linked only when it has a ProgramId value (a column here).
        let has_program_id = column_index(&table, "ProgramId").is_some();
        for it in items {
            let pid = it.values.str("ProgramId");
            let program = if has_program_id {
                programs.get(&pid).map(String::as_str)
            } else {
                None
            };
            let rec =
                records::build_file_entry_record(&it.key_name, it.last_write, &it.values, program);
            let dataset = if program.is_some() {
                "databases_associated_file_entries"
            } else {
                "databases_unassociated_file_entries"
            };
            out.write(dataset, &rec)?;
            count += 1;
        }
    }
    if let Some((_, items)) = typed("InventoryApplicationShortcut") {
        for it in items {
            // AddShortcuts(byName: true): the path is the ShortcutPath column.
            let lnk_name = it.values.str("ShortcutPath");
            let rec =
                records::build_shortcut_record(&it.key_name, it.last_write, lnk_name, &it.values);
            out.write("databases_shortcuts", &rec)?;
            count += 1;
        }
    }
    if let Some((_, items)) = typed("InventoryDeviceContainer") {
        for it in items {
            let rec =
                records::build_device_container_record(it.key_name, it.last_write, &it.values);
            out.write("databases_device_containers", &rec)?;
            count += 1;
        }
    }
    if let Some((_, items)) = typed("InventoryDevicePnp") {
        for it in items {
            let rec = records::build_device_pnp_record(it.key_name, it.last_write, &it.values);
            out.write("databases_device_pnps", &rec)?;
            count += 1;
        }
    }
    if let Some((_, items)) = typed("InventoryDriverBinary") {
        for it in items {
            let rec = records::build_driver_binary_record(it.key_name, it.last_write, &it.values);
            out.write("databases_driver_binaries", &rec)?;
            count += 1;
        }
    }
    if let Some((_, items)) = typed("InventoryDriverPackage") {
        for it in items {
            let rec = records::build_driver_package_record(it.key_name, it.last_write, &it.values);
            out.write("databases_driver_packages", &rec)?;
            count += 1;
        }
    }

    for (name, path) in &files {
        let Some(stem) = name
            .len()
            .checked_sub(3)
            .and_then(|n| name.get(..n))
            .filter(|_| is_db_path(path))
        else {
            continue;
        };
        if TYPED_DATABASES.iter().any(|t| t.eq_ignore_ascii_case(stem)) {
            continue;
        }
        let read = read_or_warn(path);
        other.extend(read.extra_tables);
        other.extend(read.data);
        metadata.extend(read.metadata);
    }

    Ok((count, other, metadata))
}

/// The output name of an other table: its name without a trailing `_N`
/// (`Regex.Replace(name, @"_\d+$", "")`). As .NET's, `\d` is any Unicode
/// decimal digit and `$` also matches before a final `\n`.
pub fn other_table_basename(table: &str) -> String {
    static SUFFIX: OnceLock<Option<Regex>> = OnceLock::new();
    match SUFFIX.get_or_init(|| Regex::new(r"_\d+(\n?)\z").ok()) {
        Some(re) => re.replace_all(table, "$1").into_owned(),
        None => table.to_string(),
    }
}

/// A cell of an other table (`WriteDatabaseTables`): in the `LastModified`
/// column an INTEGER is a FILETIME rendered as a time, empty when it is not
/// one (.NET's `MinValue`); otherwise NULL is empty, a BLOB uppercase hex,
/// an INTEGER decimal, a REAL Rust's shortest round-trip form (Ruling R13)
/// and text as is.
pub fn render_table_cell(column: &str, v: &SqliteValue) -> String {
    render_cell(column == "LastModified", v)
}

fn render_cell(is_time: bool, v: &SqliteValue) -> String {
    match v {
        SqliteValue::Integer(_) if is_time => {
            let t = last_modified(v);
            if dotnet_ticks_to_datetime(0) == Some(t) {
                String::new()
            } else {
                ts_string(t)
            }
        }
        SqliteValue::Null => String::new(),
        SqliteValue::Text(s) => s.clone(),
        SqliteValue::Integer(l) => l.to_string(),
        SqliteValue::Real(d) => format!("{d}"),
        SqliteValue::Blob(b) => b.iter().map(|x| format!("{x:02X}")).collect(),
    }
}

/// The earliest and latest FILETIME a Metadata value is read as a time:
/// 1990-01-01 and 2100-01-01 (`IsPlausibleFileTime`).
const PLAUSIBLE_FILETIME: std::ops::RangeInclusive<i64> =
    0x01B4_1E2A_18D6_4000..=0x022F_7163_7764_0000;

/// A Metadata `Value`: a time when `name` is text containing `time` or
/// `sync` (ignoring ASCII case) and `value` is text that .NET's
/// `long.TryParse(NumberStyles.None)` reads (ASCII digits, trailing NULs
/// allowed) as a FILETIME from 1990 to 2100; otherwise as any cell.
pub fn render_metadata_value(name: &SqliteValue, value: &SqliteValue) -> String {
    if let (SqliteValue::Text(n), SqliteValue::Text(v)) = (name, value) {
        let lower = n.to_ascii_lowercase();
        if lower.contains("time") || lower.contains("sync") {
            let digits = v.trim_end_matches('\0');
            let parsed = Some(digits)
                .filter(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|d| d.parse::<i64>().ok())
                .filter(|ft| PLAUSIBLE_FILETIME.contains(ft));
            if let Some(ft) = parsed {
                return ts_string(last_modified(&SqliteValue::Integer(ft)));
            }
        }
    }
    render_cell(false, value)
}

const METADATA_COLUMNS: [&str; 3] = ["Database", "Name", "Value"];

/// The output basename of an other table. A name already given out in this
/// run is reused when the columns agree (Ruling R16: rows append), ignoring
/// case so two names cannot land on one file of a case-insensitive file
/// system; a table whose columns differ gets the next free `-2`, `-3`, ...
/// The router's open dynamic datasets are the record of names given out, so
/// the rule holds across every database folder of the run (final review I3),
/// not just one call.
fn assign_output_name(out: &OutputRouter, name: &str, columns: &[String]) -> String {
    let base = sanitize_component(&format!("AmcacheTriage_Databases_{name}"));
    let mut n = 1u64;
    loop {
        let candidate = if n == 1 {
            base.clone()
        } else {
            format!("{base}-{n}")
        };
        match out.dynamic_dataset_ignore_case(&candidate) {
            None => return candidate,
            Some((given, seen)) if seen == columns => return given.to_string(),
            Some(_) => n = n.saturating_add(1),
        }
    }
}

/// Writes AmcacheParser's other-table outputs (`WriteDatabaseTables`): the
/// Metadata rows of every database as `AmcacheTriage_Databases_Metadata`
/// (`Database, Name, Value`), then one CSV per other table under its
/// [`other_table_basename`], with the table's own columns. A table with no
/// rows writes no file. Returns the rows written.
pub fn emit_other_tables(
    out: &mut OutputRouter,
    tables: &[DbTable],
    metadata: &Metadata,
) -> Result<u64, TriageError> {
    let mut count = 0u64;
    if !metadata.is_empty() {
        let headers: Vec<String> = METADATA_COLUMNS.iter().map(|c| c.to_string()).collect();
        let basename = assign_output_name(out, "Metadata", &headers);
        for (database, name, value) in metadata {
            let row = [
                database.clone(),
                render_cell(false, name),
                render_metadata_value(name, value),
            ];
            out.write_dynamic_row(&basename, &headers, &row)?;
            count += 1;
        }
    }
    for table in tables {
        if table.rows.is_empty() || table.columns.is_empty() {
            continue;
        }
        let basename = assign_output_name(out, &other_table_basename(&table.name), &table.columns);
        // `IndexOf`: only the first column of that name is a time.
        let time_i = column_index(table, "LastModified");
        for row in &table.rows {
            let cells: Vec<String> = (0..table.columns.len())
                .map(|i| {
                    row.get(i)
                        .map(|v| render_cell(Some(i) == time_i, v))
                        .unwrap_or_default()
                })
                .collect();
            out.write_dynamic_row(&basename, &table.columns, &cells)?;
            count += 1;
        }
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;
    use triage_core::output::layout::OutputLayoutMode;
    use triage_core::output::router::{run_stamp, RouterOptions};

    #[test]
    fn as_registry_data_matches_amcacheparser() {
        use SqliteValue::*;
        assert_eq!(
            as_registry_data("InventoryDriverBinary", "DriverTimeStamp", &Integer(-1)),
            "4294967295"
        );
        assert_eq!(
            as_registry_data("inventorydriverbinary", "DriverTimeStamp", &Integer(-1)),
            "4294967295"
        );
        assert_eq!(
            as_registry_data("InventoryApplicationFile", "Size", &Integer(-1)),
            "-1"
        );
        assert_eq!(as_registry_data("x", "y", &Null), "");
        assert_eq!(as_registry_data("x", "y", &Blob(vec![0xAB, 0x01])), "AB01");
        assert_eq!(as_registry_data("x", "y", &Real(1.5)), "1.5");
        assert_eq!(as_registry_data("x", "y", &Integer(1033)), "1033");
        // Only the 32-bit negative range is read back as unsigned.
        assert_eq!(
            as_registry_data(
                "InventoryDriverBinary",
                "DriverTimeStamp",
                &Integer(i64::from(i32::MIN) - 1)
            ),
            "-2147483649"
        );
        assert_eq!(
            as_registry_data(
                "InventoryDriverBinary",
                "DriverTimeStamp",
                &Integer(i64::from(i32::MIN))
            ),
            "2147483648"
        );
    }

    fn table(rows: &[(&str, i64)]) -> DbTable {
        DbTable {
            database: "InventoryApplicationFile.db".into(),
            name: "InventoryApplicationFile_0".into(),
            columns: vec!["ItemKey".into(), "LastModified".into()],
            rows: rows
                .iter()
                .map(|(k, t)| vec![SqliteValue::Text((*k).into()), SqliteValue::Integer(*t)])
                .collect(),
        }
    }

    #[test]
    fn newest_copy_of_an_item_key_wins() {
        let got = newest_per_item_key(table(&[("k1", 5), ("k2", 1), ("k1", 9), ("k1", 7)]));
        assert_eq!(got, table(&[("k1", 9), ("k2", 1)]));
        // A tie keeps the first copy.
        let mut tie = table(&[("k1", 5), ("k1", 5)]);
        tie.rows[1].push(SqliteValue::Text("second".into()));
        assert_eq!(newest_per_item_key(tie).rows, table(&[("k1", 5)]).rows);
        // Without LastModified the table is unchanged, duplicates and all.
        let mut no_time = table(&[("k1", 5), ("k1", 9)]);
        no_time.columns[1] = "Other".into();
        assert_eq!(newest_per_item_key(no_time.clone()), no_time);
    }

    #[test]
    fn zero_or_out_of_range_last_modified_is_year_one() {
        let year_one = |v: i64| crate::values::ts_string(last_modified(&SqliteValue::Integer(v)));
        for v in [0, -1, i64::MAX] {
            assert_eq!(year_one(v), "0001-01-01T00:00:00.0000000Z", "{v}");
        }
        assert_eq!(
            crate::values::ts_string(last_modified(&SqliteValue::Text("1".into()))),
            "0001-01-01T00:00:00.0000000Z"
        );
        assert_eq!(year_one(134298448576863666), "2026-07-30T00:27:37.6863666Z");
    }

    fn sqlite_db(path: &Path) {
        let c = Connection::open(path).unwrap();
        c.execute_batch("CREATE TABLE t(ItemKey TEXT, LastModified INTEGER);")
            .unwrap();
    }

    /// A column name that is not UTF-8 (damaged schema text) is read lossily,
    /// as upstream's `GetName` decodes it; the table is still read.
    #[test]
    fn non_utf8_column_name_is_read_lossily() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("InventoryApplicationFile.db");
        {
            let c = Connection::open(&p).unwrap();
            c.execute_batch(
                "CREATE TABLE InventoryApplicationFile_0 (ItemKey TEXT, qzqz TEXT, LastModified INTEGER);
                 INSERT INTO InventoryApplicationFile_0 VALUES ('a.exe|1', 'v', 1);",
            )
            .unwrap();
        }
        let mut bytes = std::fs::read(&p).unwrap();
        let at = bytes.windows(4).position(|w| w == b"qzqz").unwrap();
        bytes[at..at + 4].copy_from_slice(&[0xFF, 0xFE, 0xFF, 0xFE]);
        std::fs::write(&p, &bytes).unwrap();

        let read = read_database(&p);
        assert_eq!(read.error, None);
        let data = read.data.expect("a data table");
        assert_eq!(data.columns.len(), 3);
        assert_eq!(data.columns[0], "ItemKey");
        assert!(data.columns[1].contains('\u{FFFD}'), "{:?}", data.columns);
        assert_eq!(data.rows.len(), 1);
        assert_eq!(data.rows[0][1], SqliteValue::Text("v".into()));
    }

    /// A symlinked database counts as a file: it is found, owns the folder
    /// and is read (`fs::metadata` follows the link).
    #[cfg(unix)]
    #[test]
    fn symlinked_databases_are_followed() {
        let real = tempfile::tempdir().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let target = real.path().join("stored.db");
        sqlite_db(&target);
        let link = dir.path().join("InventoryA.db");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(has_databases(dir.path()));
        assert!(db_path_owns_directory(&link));
        assert_eq!(first_inventory_db(dir.path()), Some(link));
    }

    /// A zero-filled `Amcache.hve` fails validation and is never parsed, so
    /// it does not take the databases; a valid one does.
    #[test]
    fn only_a_valid_hive_takes_the_databases() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("InventoryA.db");
        sqlite_db(&a);
        let hive = dir.path().join("Amcache.hve");
        for invalid in [&b""[..], &[0u8; 65536][..], &b"reg"[..]] {
            std::fs::write(&hive, invalid).unwrap();
            assert!(valid_sibling_hive(dir.path()).is_none());
            assert!(
                db_path_owns_directory(&a),
                "hive of {} bytes",
                invalid.len()
            );
        }
        std::fs::write(&hive, b"regf").unwrap();
        assert_eq!(valid_sibling_hive(dir.path()), Some(hive));
        assert!(!db_path_owns_directory(&a));
    }

    /// Writes `InventoryApplication.db` with `programs` (ItemKey, ProgramId,
    /// Name) and `InventoryApplicationFile.db` with `files` (ItemKey,
    /// optional ProgramId), runs `emit_databases`, and returns the
    /// (ApplicationName, KeyName) of every associated and unassociated row.
    /// (ApplicationName, KeyName) rows of one file-entry dataset.
    type NamedRows = Vec<(String, String)>;

    fn associate(
        programs: &[(&str, &str, &str)],
        files_have_program_id: bool,
        files: &[(&str, &str)],
    ) -> (NamedRows, NamedRows) {
        let dir = tempfile::tempdir().unwrap();
        let c = Connection::open(dir.path().join("InventoryApplication.db")).unwrap();
        c.execute_batch(
            "CREATE TABLE InventoryApplication_0 (ItemKey TEXT, ProgramId TEXT, Name TEXT, LastModified INTEGER);",
        )
        .unwrap();
        for (k, id, name) in programs {
            c.execute(
                "INSERT INTO InventoryApplication_0 VALUES (?1, ?2, ?3, 1)",
                [k, id, name],
            )
            .unwrap();
        }
        drop(c);
        let c = Connection::open(dir.path().join("InventoryApplicationFile.db")).unwrap();
        if files_have_program_id {
            c.execute_batch(
                "CREATE TABLE InventoryApplicationFile_0 (ItemKey TEXT, ProgramId TEXT, LastModified INTEGER);",
            )
            .unwrap();
            for (k, id) in files {
                c.execute(
                    "INSERT INTO InventoryApplicationFile_0 VALUES (?1, ?2, 1)",
                    [k, id],
                )
                .unwrap();
            }
        } else {
            c.execute_batch(
                "CREATE TABLE InventoryApplicationFile_0 (ItemKey TEXT, LastModified INTEGER);",
            )
            .unwrap();
            for (k, _) in files {
                c.execute("INSERT INTO InventoryApplicationFile_0 VALUES (?1, 1)", [k])
                    .unwrap();
            }
        }
        drop(c);
        let out_dir = dir.path().join("out");
        let mut out = router(&out_dir);
        emit_databases(dir.path(), &mut out).unwrap();
        out.finish().into_outcome().unwrap();
        // ApplicationName is column 0, KeyName column 24.
        let rows = |needle: &str| -> Vec<(String, String)> {
            let found = std::fs::read_dir(&out_dir)
                .unwrap()
                .flatten()
                .any(|e| e.path().to_string_lossy().contains(needle));
            if !found {
                return Vec::new();
            }
            csv_rows(&out_dir, needle)
                .iter()
                .map(|r| (r[0].to_string(), r[24].to_string()))
                .collect()
        };
        (
            rows("Databases_AssociatedFileEntries"),
            rows("Databases_UnassociatedFileEntries"),
        )
    }

    fn pairs(v: &[(&str, &str)]) -> Vec<(String, String)> {
        v.iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect()
    }

    /// Two programs with one ProgramId: the first wins (`AddFiles`).
    #[test]
    fn duplicate_program_id_links_to_the_first_program() {
        let (assoc, unassoc) = associate(
            &[("p1", "0000aaaa", "First"), ("p2", "0000aaaa", "Second")],
            true,
            &[("a.exe|1", "0000aaaa")],
        );
        assert_eq!(assoc, pairs(&[("First", "a.exe|1")]));
        assert!(unassoc.is_empty());
    }

    /// A files table without a ProgramId column links to nothing, even to a
    /// program whose id is empty (`hasLinkedProgram` is never set).
    #[test]
    fn files_without_a_program_id_column_link_to_nothing() {
        let (assoc, unassoc) = associate(&[("p1", "", "Empty")], false, &[("a.exe|1", "")]);
        assert!(assoc.is_empty());
        assert_eq!(unassoc, pairs(&[("Unassociated", "a.exe|1")]));
    }

    /// A file whose ProgramId is "" links to a program whose id is "" (the
    /// program map keeps empty ids, as upstream's does).
    #[test]
    fn empty_program_id_links_to_a_program_with_an_empty_id() {
        let (assoc, unassoc) = associate(
            &[("p1", "", "Empty"), ("p2", "0000aaaa", "App")],
            true,
            &[("a.exe|1", ""), ("b.exe|2", "0000ffff")],
        );
        assert_eq!(assoc, pairs(&[("Empty", "a.exe|1")]));
        assert_eq!(unassoc, pairs(&[("Unassociated", "b.exe|2")]));
    }

    #[test]
    fn databases_next_to_a_hive_are_read_once() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("InventoryA.db");
        let b = dir.path().join("InventoryB.db");
        sqlite_db(&a);
        sqlite_db(&b);
        assert!(has_databases(dir.path()));
        assert!(db_path_owns_directory(&a));
        assert!(!db_path_owns_directory(&b));

        // A first database that is empty (skipped by validation) does not
        // keep the rest unread.
        let empty = dir.path().join("Inventory0.db");
        std::fs::write(&empty, b"").unwrap();
        assert!(!db_path_owns_directory(&empty));
        assert!(db_path_owns_directory(&a));
        std::fs::remove_file(&empty).unwrap();

        // With the hive beside them, the hive's run reads them.
        std::fs::write(dir.path().join("amcache.HVE"), b"regf").unwrap();
        assert!(!db_path_owns_directory(&a));
        assert!(!db_path_owns_directory(&b));
        assert!(has_databases(dir.path()));

        let none = tempfile::tempdir().unwrap();
        std::fs::write(none.path().join("Other.db"), b"").unwrap();
        assert!(!has_databases(none.path()));
    }

    fn router(dir: &Path) -> OutputRouter {
        let mut r = OutputRouter::new(
            "AmcacheTriage",
            crate::DATASETS,
            RouterOptions {
                csv_root: Some(dir.to_path_buf()),
                json_root: None,
                csvf: None,
                jsonf: None,
                pretty: false,
                overwrite: false,
                run_stamp: Some(run_stamp()),
                layout_mode: OutputLayoutMode::Flat,
            },
        )
        .unwrap();
        r.set_identity(triage_core::attribution::Identity::System);
        r
    }

    fn csv_rows(dir: &Path, needle: &str) -> Vec<csv::StringRecord> {
        let path = std::fs::read_dir(dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .find(|p| p.to_string_lossy().contains(needle))
            .unwrap_or_else(|| panic!("no {needle} output"));
        csv::Reader::from_path(path)
            .unwrap()
            .records()
            .map(|r| r.unwrap())
            .collect()
    }

    #[test]
    fn other_table_names_drop_the_numeric_suffix() {
        assert_eq!(
            other_table_basename("InventoryMiscellaneousUser_0"),
            "InventoryMiscellaneousUser"
        );
        assert_eq!(other_table_basename("ExtraTable_3"), "ExtraTable");
        assert_eq!(other_table_basename("Foo_bar"), "Foo_bar");
        assert_eq!(other_table_basename("X_"), "X_");
        // Only the last suffix goes (`_\d+$` matches once, at the end).
        assert_eq!(other_table_basename("Foo_1_2"), "Foo_1");
        // .NET's `\d` is any Unicode decimal digit; `$` also matches before
        // a final newline.
        assert_eq!(other_table_basename("Foo_\u{0663}"), "Foo");
        assert_eq!(other_table_basename("Foo_1\n"), "Foo\n");
        assert_eq!(other_table_basename("Foo_\u{00B2}"), "Foo_\u{00B2}");
    }

    #[test]
    fn metadata_filetimes_render_as_times() {
        use SqliteValue::Text as T;
        assert_eq!(
            render_metadata_value(&T("lastFullSync".into()), &T("134298448576863666".into())),
            "2026-07-30T00:27:37.6863666Z"
        );
        assert_eq!(
            render_metadata_value(&T("OsVersion".into()), &T("10.0.26100".into())),
            "10.0.26100"
        );
        assert_eq!(
            render_metadata_value(&T("LastScanTime".into()), &T("12".into())),
            "12"
        );
        assert_eq!(
            render_metadata_value(&T("lastFullSync".into()), &T("+134298448576863666".into())),
            "+134298448576863666"
        );
        // Case-insensitive `time`/`sync`; an INTEGER value is not text, so
        // it is never a time; a non-text name is never a time name.
        assert_eq!(
            render_metadata_value(
                &T("PROGRAMIDLISTEVENTSENTTIME".into()),
                &T("134298448576863666".into())
            ),
            "2026-07-30T00:27:37.6863666Z"
        );
        assert_eq!(
            render_metadata_value(
                &T("lastFullSync".into()),
                &SqliteValue::Integer(134298448576863666)
            ),
            "134298448576863666"
        );
        assert_eq!(
            render_metadata_value(&SqliteValue::Null, &T("134298448576863666".into())),
            "134298448576863666"
        );
        // The 1990..=2100 window, both ends inclusive.
        let at = |v: i64| render_metadata_value(&T("sync".into()), &T(v.to_string()));
        assert_eq!(at(0x01B4_1E2A_18D6_4000), "1990-01-01T00:00:00.0000000Z");
        assert_eq!(
            at(0x01B4_1E2A_18D6_4000 - 1),
            (0x01B4_1E2A_18D6_4000_i64 - 1).to_string()
        );
        assert_eq!(at(0x022F_7163_7764_0000), "2100-01-01T00:00:00.0000000Z");
        assert_eq!(
            at(0x022F_7163_7764_0001),
            0x022F_7163_7764_0001_i64.to_string()
        );
        // Overflowing i64, blank, spaces: not parsed.
        for v in ["99999999999999999999", "", " 134298448576863666"] {
            assert_eq!(render_metadata_value(&T("sync".into()), &T(v.into())), v);
        }
        // .NET's number parser accepts trailing NULs.
        assert_eq!(
            render_metadata_value(&T("sync".into()), &T("134298448576863666\0\0".into())),
            "2026-07-30T00:27:37.6863666Z"
        );
        assert_eq!(
            render_metadata_value(&T("sync".into()), &T("\0".into())),
            "\0"
        );
        // Otherwise as any cell.
        assert_eq!(
            render_metadata_value(&T("x".into()), &SqliteValue::Blob(vec![0xAB, 1])),
            "AB01"
        );
    }

    #[test]
    fn last_modified_column_renders_as_time_and_zero_is_blank() {
        use SqliteValue::*;
        assert_eq!(render_table_cell("LastModified", &Integer(0)), "");
        assert_eq!(render_table_cell("LastModified", &Integer(-1)), "");
        assert_eq!(render_table_cell("LastModified", &Integer(i64::MAX)), "");
        assert_eq!(
            render_table_cell("LastModified", &Integer(134298448576863666)),
            "2026-07-30T00:27:37.6863666Z"
        );
        assert_eq!(render_table_cell("LastModified", &Text("5".into())), "5");
        assert_eq!(render_table_cell("LastModified", &Null), "");
        // Other columns: no time, no DriverTimeStamp rule.
        assert_eq!(
            render_table_cell("Other", &Integer(134298448576863666)),
            "134298448576863666"
        );
        assert_eq!(render_table_cell("DriverTimeStamp", &Integer(-1)), "-1");
        assert_eq!(render_table_cell("x", &Null), "");
        assert_eq!(render_table_cell("x", &Blob(vec![0xAB, 0x01])), "AB01");
        assert_eq!(render_table_cell("x", &Real(1.5)), "1.5");
        assert_eq!(render_table_cell("x", &Text("t".into())), "t");
    }

    /// The (headers, rows) of the one output CSV whose name contains `needle`.
    fn csv_file(dir: &Path, needle: &str) -> (Vec<String>, Vec<Vec<String>>) {
        let path = std::fs::read_dir(dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .find(|p| p.to_string_lossy().contains(needle))
            .unwrap_or_else(|| panic!("no {needle} output"));
        let mut r = csv::Reader::from_path(path).unwrap();
        let headers = r.headers().unwrap().iter().map(String::from).collect();
        let rows = r
            .records()
            .map(|rec| rec.unwrap().iter().map(String::from).collect())
            .collect();
        (headers, rows)
    }

    fn output_names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    /// Writes the other tables and Metadata of the databases in `dir` and
    /// returns the output folder.
    fn emit_all(dir: &Path) -> PathBuf {
        let out_dir = dir.join("out");
        let mut out = router(&out_dir);
        let (_, other, metadata) = emit_databases(dir, &mut out).unwrap();
        emit_other_tables(&mut out, &other, &metadata).unwrap();
        out.finish().into_outcome().unwrap();
        out_dir
    }

    /// Ruling R16: two other tables with the same stripped name append to
    /// one CSV when their columns agree; a table whose columns differ gets
    /// its own file (`-2`) instead of failing or overwriting.
    #[test]
    fn same_stripped_name_appends_and_differing_columns_get_their_own_file() {
        let dir = tempfile::tempdir().unwrap();
        let c = Connection::open(dir.path().join("OtherA.db")).unwrap();
        c.execute_batch(
            "CREATE TABLE Extra_1 (ItemKey TEXT, LastModified INTEGER);
             INSERT INTO Extra_1 VALUES ('a', 0);",
        )
        .unwrap();
        drop(c);
        let c = Connection::open(dir.path().join("OtherB.db")).unwrap();
        c.execute_batch(
            "CREATE TABLE EXTRA_2 (ItemKey TEXT, LastModified INTEGER);
             INSERT INTO EXTRA_2 VALUES ('b', 134298448576863666);
             CREATE TABLE Extra_3 (Different TEXT);
             INSERT INTO Extra_3 VALUES ('c');",
        )
        .unwrap();
        drop(c);
        let out = emit_all(dir.path());
        assert_eq!(
            output_names(&out),
            [
                "AmcacheTriage_Databases_Extra-2_system.csv",
                "AmcacheTriage_Databases_Extra_system.csv",
            ]
        );
        let (headers, rows) = csv_file(&out, "Databases_Extra_system");
        assert_eq!(headers, ["ItemKey", "LastModified"]);
        assert_eq!(
            rows,
            [
                vec!["a".to_string(), String::new()],
                vec!["b".to_string(), "2026-07-30T00:27:37.6863666Z".to_string()],
            ]
        );
        let (headers, rows) = csv_file(&out, "Databases_Extra-2");
        assert_eq!(headers, ["Different"]);
        assert_eq!(rows, [vec!["c".to_string()]]);
    }

    /// Final review I3: the output names live for the whole run, not one
    /// database folder. A second `Inventory*.db` folder in the same run (a
    /// `Windows.old` beside the live one) whose same-named table has other
    /// columns gets `-2`, instead of a schema conflict that failed the run
    /// and published nothing.
    #[test]
    fn a_second_folder_with_differing_columns_gets_its_own_file() {
        let dir = tempfile::tempdir().unwrap();
        let live = dir.path().join("live");
        let old = dir.path().join("old");
        for (folder, sql) in [
            (
                &live,
                "CREATE TABLE Extra_1 (ItemKey TEXT); INSERT INTO Extra_1 VALUES ('a');
                 CREATE TABLE Metadata_0 (Name TEXT, Value TEXT);
                 INSERT INTO Metadata_0 VALUES ('OsVersion', '10.0');",
            ),
            (
                &old,
                "CREATE TABLE Extra_1 (Different TEXT, Columns TEXT);
                 INSERT INTO Extra_1 VALUES ('b', 'c');
                 CREATE TABLE Metadata_0 (Name TEXT, Value TEXT);
                 INSERT INTO Metadata_0 VALUES ('OsVersion', '6.3');",
            ),
        ] {
            std::fs::create_dir(folder).unwrap();
            let c = Connection::open(folder.join("Other.db")).unwrap();
            c.execute_batch(sql).unwrap();
        }
        let out_dir = dir.path().join("out");
        let mut out = router(&out_dir);
        for folder in [&live, &old] {
            let (_, other, metadata) = emit_databases(folder, &mut out).unwrap();
            emit_other_tables(&mut out, &other, &metadata).unwrap();
        }
        out.finish().into_outcome().unwrap();
        assert_eq!(
            output_names(&out_dir),
            [
                "AmcacheTriage_Databases_Extra-2_system.csv",
                "AmcacheTriage_Databases_Extra_system.csv",
                "AmcacheTriage_Databases_Metadata_system.csv",
            ]
        );
        let (headers, rows) = csv_file(&out_dir, "Databases_Extra-2");
        assert_eq!(headers, ["Different", "Columns"]);
        assert_eq!(rows, [vec!["b", "c"]]);
        let (_, rows) = csv_file(&out_dir, "Databases_Metadata");
        assert_eq!(rows.len(), 2, "both folders' Metadata append to one file");
    }

    /// A table name from the evidence cannot leave the output folder.
    #[test]
    fn hostile_table_names_stay_in_the_output_folder() {
        let dir = tempfile::tempdir().unwrap();
        let c = Connection::open(dir.path().join("Other.db")).unwrap();
        c.execute_batch(
            "CREATE TABLE \"../../escape_1\" (A TEXT); INSERT INTO \"../../escape_1\" VALUES ('x');
             CREATE TABLE \"a\\b:c\" (A TEXT); INSERT INTO \"a\\b:c\" VALUES ('y');",
        )
        .unwrap();
        drop(c);
        let out = emit_all(dir.path());
        assert_eq!(
            output_names(&out),
            [
                "AmcacheTriage_Databases_.._.._escape_system.csv",
                "AmcacheTriage_Databases_a_b_c_system.csv",
            ]
        );
        assert!(!dir.path().join("escape").exists());
    }

    /// Only the first `LastModified` column is a time (`IndexOf`); a
    /// short row renders its missing cells empty.
    #[test]
    fn only_the_first_last_modified_column_is_a_time() {
        let table = DbTable {
            database: "x.db".into(),
            name: "T_0".into(),
            columns: vec!["LastModified".into(), "LastModified".into(), "C".into()],
            rows: vec![
                vec![
                    SqliteValue::Integer(0),
                    SqliteValue::Integer(0),
                    SqliteValue::Text("c".into()),
                ],
                vec![SqliteValue::Integer(0)],
            ],
        };
        let dir = tempfile::tempdir().unwrap();
        let out_dir = dir.path().join("out");
        let mut out = router(&out_dir);
        assert_eq!(
            emit_other_tables(&mut out, &[table], &Vec::new()).unwrap(),
            2
        );
        out.finish().into_outcome().unwrap();
        let (_, rows) = csv_file(&out_dir, "Databases_T_");
        assert_eq!(rows, [vec!["", "0", "c"], vec!["", "", ""]]);
    }

    /// Task 6 carry: a database whose read fails after its `Metadata_*`
    /// table keeps that metadata, as AmcacheParser does (it adds metadata to
    /// the shared list as it goes); its data table is lost, as upstream's.
    #[test]
    fn metadata_read_before_a_failure_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("InventoryApplication.db");
        {
            let c = Connection::open(&p).unwrap();
            c.execute_batch(
                "CREATE TABLE InventoryApplication_0 (ItemKey TEXT, ProgramId TEXT, Name TEXT, LastModified INTEGER);
                 INSERT INTO InventoryApplication_0 VALUES ('p1', '0000aaaa', 'App', 134298448576863666);
                 CREATE TABLE Metadata_0 (Name TEXT, Value TEXT);
                 INSERT INTO Metadata_0 VALUES ('lastFullSync', '134298448576863666');
                 CREATE TABLE Extra_1 (A TEXT);
                 INSERT INTO Extra_1 VALUES ('kept');
                 PRAGMA writable_schema = ON;
                 INSERT INTO sqlite_master VALUES ('table', 'Broken', 'Broken', 0,
                     'CREATE VIRTUAL TABLE Broken USING no_such_module(a)');
                 PRAGMA writable_schema = OFF;",
            )
            .unwrap();
        }
        let read = read_database(&p);
        assert!(read.error.is_some(), "the broken table fails the read");
        assert_eq!(read.data, None);
        assert_eq!(read.metadata.len(), 1);
        assert_eq!(read.extra_tables.len(), 1);

        let out = emit_all(dir.path());
        assert_eq!(
            output_names(&out),
            [
                "AmcacheTriage_Databases_Extra_system.csv",
                "AmcacheTriage_Databases_Metadata_system.csv",
            ]
        );
        let (headers, rows) = csv_file(&out, "Databases_Metadata");
        assert_eq!(headers, ["Database", "Name", "Value"]);
        assert_eq!(
            rows,
            [vec![
                "InventoryApplication.db",
                "lastFullSync",
                "2026-07-30T00:27:37.6863666Z"
            ]]
        );
    }

    #[test]
    fn damaged_database_keeps_earlier_rows_and_later_databases() {
        let dir = tempfile::tempdir().unwrap();
        let programs = dir.path().join("InventoryApplication.db");
        {
            let c = Connection::open(&programs).unwrap();
            c.execute_batch(
                "PRAGMA page_size = 4096;
                 CREATE TABLE InventoryApplication_0 (ItemKey TEXT, ProgramId TEXT, Name TEXT, LastModified INTEGER);",
            )
            .unwrap();
            let name = "n".repeat(200);
            let tx = c.unchecked_transaction().unwrap();
            for i in 0..2000 {
                tx.execute(
                    "INSERT INTO InventoryApplication_0 VALUES (?1, ?1, ?2, 134298448576863666)",
                    rusqlite::params![format!("{i:08x}"), name],
                )
                .unwrap();
            }
            tx.commit().unwrap();
        }
        let mut bytes = std::fs::read(&programs).unwrap();
        let last_page = bytes.len() - 4096;
        bytes[last_page] = 0xFF;
        std::fs::write(&programs, &bytes).unwrap();

        let files = dir.path().join("InventoryApplicationFile.db");
        {
            let c = Connection::open(&files).unwrap();
            c.execute_batch(
                "CREATE TABLE InventoryApplicationFile_0 (ItemKey TEXT PRIMARY KEY, ProgramId TEXT, LowerCaseLongPath TEXT, Name TEXT, LastModified INTEGER);
                 INSERT INTO InventoryApplicationFile_0 VALUES ('a.exe|1', '00000000', 'c:\\a.exe', 'a.exe', 134298448576863666);",
            )
            .unwrap();
        }

        let out_dir = dir.path().join("out");
        let mut out = router(&out_dir);
        let (count, _, _) = emit_databases(dir.path(), &mut out).unwrap();
        out.finish().into_outcome().unwrap();

        let program_rows = csv_rows(&out_dir, "Databases_ProgramEntries").len();
        assert!(
            program_rows > 0 && program_rows < 2000,
            "program rows {program_rows}"
        );
        let file_rows = csv_rows(&out_dir, "Databases_AssociatedFileEntries");
        assert_eq!(file_rows.len(), 1);
        assert_eq!(&file_rows[0][0], "n".repeat(200).as_str());
        assert_eq!(count, program_rows as u64 + 1);
    }
}
