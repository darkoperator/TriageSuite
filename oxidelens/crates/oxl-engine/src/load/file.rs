//! Loading one loose CSV, TSV or XLSX file.
//!
//! A file lands in the case the way a run's dataset does: a table in
//! `src_<id>` with the engine's row columns, rows in `ox.source_table` and
//! `ox.source_dataset`, a relation, catalogued columns and one `source_load`
//! history row. Every column is read as text, so the cell text is what the
//! file wrote; the types DuckDB detects are offered as `<col>__typed`
//! companions, never applied to the original.
//!
//! The dialect is stated, never sniffed (a one-row file gives a sniffer
//! nothing to go on): `,` or tab by extension, `"` quoting with `""` as the
//! escape, and a header row.
//!
//! A workbook's sheet is first written as such a CSV, beside the case
//! (`xlsx.rs`), and loaded as that CSV would be; the workbook is the source.

use super::conversion::{count_tables, keeps_counts};
use super::run::{canonical_path, discard, read_path, refuse_agent_load};
use super::stage::{materialize, rebuild_relations, source_schema, HashColumn};
use super::xlsx;
use super::{fold_name, LoadReport, LoadThreads, LoadedRelation};
use crate::actor::Actor;
use crate::case::Case;
use crate::catalog::{catalog_file, ColumnRole, FileColumn, SqlType, TimeSemantics};
use crate::error::{EngineError, Result};
use crate::time::now_iso;
use crate::trace::{is_trace_relation, TRACE_RELATIONS};
use duckdb::{params, Connection};
use std::path::Path;
use triage_core::output::duckdb::sql::{quote_ident, quote_literal, NameAllocator};

/// The column a host assigned at load time is stored in.
const HOST_COLUMN: &str = "_triage_host";

/// What an analyst may say about a file at load time. The app sends it as
/// JSON; a field it does not know is refused.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(default, deny_unknown_fields)]
pub struct FileOptions {
    /// The relation's name; derived from the file name when absent.
    pub name: Option<String>,
    /// The host the file's rows describe.
    pub host: Option<String>,
}

/// Characters in a relation name the file loader makes or takes. A name is
/// a key in many places that bound their own (a query slot names a dataset
/// tab after it, the settings key a layout and colour rules by it), and a
/// file name can be 255 characters before a sheet or a `_<n>` is added to
/// it; capping it here keeps every one of those within its limit.
pub const MAX_RELATION_NAME: usize = 128;

/// The relation name for a file called `file_name`: lower case, every
/// character outside `[a-z0-9_]` an underscore, a leading digit prefixed
/// with `_`, `file` when nothing is left, and `_2`, `_3`... until it is not
/// in `taken` (compared without regard to case, as the run loader compares
/// relation names: `fold_name`). It is at most `MAX_RELATION_NAME`
/// characters: a longer base is cut first, and cut further to leave room
/// for the `_<n>` that makes it unique.
pub fn relation_name_for_file(file_name: &str, taken: &[String]) -> String {
    let base = safe_base(file_name);
    let is_taken = |name: &str| taken.iter().any(|t| fold_name(t) == fold_name(name));
    let mut candidate = base.clone();
    let mut n = 2u64;
    while is_taken(&candidate) {
        let suffix = format!("_{n}");
        // `sanitise` leaves only ASCII, so a byte cut is a character cut.
        let keep = base.len().min(MAX_RELATION_NAME - suffix.len());
        candidate = format!("{}{suffix}", &base[..keep]);
        n += 1;
    }
    candidate
}

/// `file_name` made safe as `relation_name_for_file` makes it, before any
/// suffix, cut to `MAX_RELATION_NAME`.
fn safe_base(file_name: &str) -> String {
    let mut base = sanitise(file_name);
    if base.is_empty() {
        base.push_str("file");
    }
    if base.starts_with(|c: char| c.is_ascii_digit()) {
        base.insert(0, '_');
    }
    base.truncate(MAX_RELATION_NAME);
    base
}

fn sanitise(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            'a'..='z' | '0'..='9' | '_' => c,
            'A'..='Z' => c.to_ascii_lowercase(),
            _ => '_',
        })
        .collect()
}

/// Load the CSV, TSV or XLSX file at `path` into `case`.
///
/// `sheet` names the worksheet of a workbook to load; without it, its first
/// worksheet loads. A sheet asked of a CSV or TSV is `Invalid`.
///
/// Refused for an agent, before anything is read: loading a source is the
/// analyst's. Refused when the file's canonical path is already a live
/// source; `Invalid` for any extension but `.csv`, `.tsv` and `.xlsx`, a
/// file DuckDB's reader refuses (`unreadable`), or a workbook
/// `xlsx::convert` refuses. Any failure leaves the case exactly as it was.
pub fn load_file(
    case: &mut Case,
    path: &Path,
    opts: FileOptions,
    sheet: Option<String>,
    actor: &Actor,
) -> Result<LoadReport> {
    refuse_agent_load(actor)?;
    let supported = "only .csv, .tsv and .xlsx are supported";
    let (delim, workbook) = match extension(path).as_deref() {
        Some("csv") => (',', false),
        Some("tsv") => ('\t', false),
        // The CSV a sheet is written as.
        Some("xlsx") => (',', true),
        Some(other) => {
            return Err(EngineError::Invalid(format!(
                "cannot load a .{other} file: {supported}"
            )))
        }
        None => {
            return Err(EngineError::Invalid(format!(
                "{} has no extension: {supported}",
                path.display()
            )))
        }
    };
    if !workbook && sheet.is_some() {
        return Err(EngineError::Invalid(format!(
            "{} is not a workbook: only an .xlsx file has sheets",
            path.display()
        )));
    }
    if !path.is_file() {
        return Err(EngineError::NotFound(format!(
            "no file at {}",
            path.display()
        )));
    }
    let canonical = canonical_path(path)?;
    // Held until the load ends, whichever way: dropping it removes the CSV.
    let converted = if workbook {
        let dir = match case.path().parent() {
            Some(dir) if !dir.as_os_str().is_empty() => dir,
            _ => Path::new("."),
        };
        Some(xlsx::convert(
            &canonical,
            sheet.as_deref(),
            &canonical_path(dir)?,
        )?)
    } else {
        None
    };
    let read = Read {
        from: converted
            .as_ref()
            .map_or(canonical.as_path(), |c| c.csv.path()),
        delim,
        sheet: converted.as_ref().map(|c| c.sheet.as_str()),
    };

    let counts = keeps_counts(case);
    let conn = case.conn_mut();
    let mut source_id = None;
    let tx = conn.transaction()?;
    // Within the transaction, so a failure to bound rolls back nothing.
    let threads = LoadThreads::bound(&tx)?;
    let loaded = load_in(&tx, &canonical, &read, &opts, actor, &mut source_id).and_then(|report| {
        // A file feeds a relation of its own: its table is the one to count.
        if counts {
            let tables = report
                .relations
                .iter()
                .map(|r| (report.source_id, r.name.clone()))
                .collect();
            count_tables(&tx, &tables)?;
        }
        Ok(report)
    });
    match loaded {
        Ok(report) => {
            // Before the commit: a failure here rolls the load back.
            threads.restore(&tx)?;
            tx.commit()?;
            Ok(report)
        }
        Err(e) => {
            drop(tx);
            discard(conn, source_id);
            let _ = threads.restore(conn);
            Err(e)
        }
    }
}

/// Where a load reads its rows: the file itself, or the CSV a workbook's
/// sheet was written as.
struct Read<'a> {
    from: &'a Path,
    delim: char,
    /// The worksheet `from` holds, for a workbook.
    sheet: Option<&'a str>,
}

fn extension(path: &Path) -> Option<String> {
    path.extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
}

/// DuckDB's `read_csv` with the dialect stated outright. `path_sql` is the
/// SQL for the path: `?` in a query, so the path is a bound parameter, or a
/// quoted literal inside the CREATE TABLE AS, which cannot bind.
pub(super) fn read_csv(path_sql: &str, delim: char, tail: &str) -> String {
    format!(
        "read_csv({path_sql}, delim = {}, quote = '\"', escape = '\"', header = true{tail})",
        quote_literal(&delim.to_string())
    )
}

/// `(name, type)` of every column `read_csv` yields for `path`, which is
/// bound as a parameter.
pub(super) fn describe(
    conn: &Connection,
    path: &str,
    delim: char,
    tail: &str,
) -> Result<Vec<(String, String)>> {
    let source = read_csv("?", delim, tail);
    Ok(conn
        .prepare(&format!(
            "SELECT column_name, column_type FROM (DESCRIBE SELECT * FROM {source})"
        ))?
        .query_map(params![path], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<std::result::Result<_, _>>()?)
}

/// A failure reading the file at `path` (its canonical text), as the error
/// it is. DuckDB's reader refusing the file, `Invalid Input` in its words
/// (a dialect it cannot sniff, text that is not UTF-8, a row it cannot
/// parse), is the file's fault: `Invalid`, naming the file, with DuckDB's
/// reason and without its list of options to try, which are not this
/// loader's; of a long one, which can quote a whole line of the file, the
/// ends. Found by the step 1 check: a small CRLF file saved as UTF-16
/// (as Windows PowerShell 5.1's `>` writes text) or with every CR doubled
/// was reported as an engine failure. Any other error is unchanged.
pub(super) fn unreadable(path: &str, e: EngineError) -> EngineError {
    let EngineError::Db(db) = e else {
        return e;
    };
    let message = db.to_string();
    if !message.starts_with("Invalid Input Error: ") {
        return EngineError::Db(db);
    }
    let reason = [
        "\nThe search space used was",
        "\nPossible fixes",
        "\n\nLINE ",
    ]
    .iter()
    .filter_map(|marker| message.find(marker))
    .min()
    .map_or(message.as_str(), |end| &message[..end])
    .trim_end();
    let reason = ends_of(reason);
    EngineError::Invalid(format!(
        "{path} cannot be read as CSV: {reason}. A file loads when it is UTF-8 text \
         with a header row and lines ending in LF or CRLF"
    ))
}

/// `text`, or its first and last thousand characters.
fn ends_of(text: &str) -> String {
    const END: usize = 1000;
    let long = text.char_indices().nth(2 * END).is_some();
    let first = text.char_indices().nth(END).map(|(at, _)| at);
    let last = text.char_indices().nth_back(END - 1).map(|(at, _)| at);
    match (first, last) {
        (Some(first), Some(last)) if long => format!("{} … {}", &text[..first], &text[last..]),
        _ => text.to_string(),
    }
}

/// The engine's type for a type DuckDB detected, or `None` to stay text.
/// `HUGEINT` and `UHUGEINT` stay text: their values can pass what a
/// `BIGINT` or `UBIGINT` companion holds, and such a cell would read NULL
/// and be flagged failed though its text is a good number. (The pinned
/// DuckDB's sniffer never offers them; a later one might.)
fn sniffed_type(detected: &str) -> Option<SqlType> {
    match detected {
        t if t.starts_with("TIMESTAMP") => Some(SqlType::Timestamp),
        "BOOLEAN" => Some(SqlType::Boolean),
        "UBIGINT" => Some(SqlType::UBigInt),
        "BIGINT" | "INTEGER" | "SMALLINT" | "TINYINT" | "UINTEGER" | "USMALLINT" | "UTINYINT" => {
            Some(SqlType::BigInt)
        }
        _ => None,
    }
}

fn load_in(
    conn: &Connection,
    canonical: &Path,
    read_from: &Read<'_>,
    opts: &FileOptions,
    actor: &Actor,
    source_id: &mut Option<i64>,
) -> Result<LoadReport> {
    let path = canonical.display().to_string();
    let file_name = canonical
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    // A file is one source; a workbook is one per sheet (ox.source.sheet,
    // NULL for a CSV or TSV, which reads as '').
    let live: i64 = conn.query_row(
        "SELECT count(*) FROM ox.source WHERE kind = 'file' AND path = ? \
         AND NOT removed AND coalesce(sheet, '') = ?",
        params![path, read_from.sheet.unwrap_or("")],
        |r| r.get(0),
    )?;
    if live > 0 {
        return Err(EngineError::Refused(match read_from.sheet {
            Some(sheet) => format!("the sheet {sheet:?} of {path} is already in this case"),
            None => format!("{path} is already in this case"),
        }));
    }
    // A sheet's relation is named after the file and the sheet
    // (`fw_export_xlsx_log`), so a workbook's sheets never take each
    // other's names.
    // A long file name is cut so that the sheet's part stays in the name
    // (`MAX_RELATION_NAME`).
    let named_after = match read_from.sheet {
        Some(sheet) => {
            // `safe_base` puts a `_` before a leading digit, so that
            // character needs room too.
            let lead = usize::from(file_name.starts_with(|c: char| c.is_ascii_digit()));
            let room = MAX_RELATION_NAME
                .saturating_sub(sheet.chars().count() + 1 + lead)
                .max(1);
            let file: String = file_name.chars().take(room).collect();
            format!("{file}_{sheet}")
        }
        None => file_name.clone(),
    };
    let relation = choose_relation(conn, &named_after, opts.name.as_deref())?;

    // Names as DuckDB reports them (it already makes empty and repeated ones
    // distinct), then as the case will hold them.
    let delim = read_from.delim;
    let read = read_path(&read_from.from.display().to_string());
    let reported =
        describe(conn, &read, delim, ", all_varchar = true").map_err(|e| unreadable(&path, e))?;
    let detected = describe(conn, &read, delim, "").map_err(|e| unreadable(&path, e))?;
    if reported.len() != detected.len() {
        return Err(EngineError::Invalid(format!(
            "{path}: the header and the detected columns disagree"
        )));
    }
    let mut warnings = Vec::new();
    let mut allocator = NameAllocator::new(opts.host.iter().map(|_| HOST_COLUMN.to_string()));
    let names: Vec<String> = reported
        .iter()
        .enumerate()
        .map(|(i, (name, _))| {
            let wanted = if name.is_empty() {
                format!("column{i}")
            } else if name.to_lowercase().starts_with("_ox_") {
                format!("x{name}")
            } else {
                name.clone()
            };
            let given = allocator.allocate(&wanted);
            if given != *name {
                warnings.push(format!(
                    "column {name:?} renamed {given:?}: names starting _ox_ are reserved \
                     and every name must be unique"
                ));
            }
            given
        })
        .collect();

    let name_list: Vec<String> = names.iter().map(|n| quote_literal(n)).collect();
    let source = read_csv(
        &quote_literal(&read),
        delim,
        &format!(", all_varchar = true, names = [{}]", name_list.join(", ")),
    );
    let staged = match &opts.host {
        Some(host) => format!(
            "(SELECT *, {} AS {} FROM {source})",
            quote_literal(host),
            quote_ident(HOST_COLUMN)
        ),
        None => format!("(SELECT * FROM {source})"),
    };

    let id: i64 = conn.query_row("SELECT nextval('ox.source_seq')", [], |r| r.get(0))?;
    *source_id = Some(id);
    let loaded_at = now_iso();
    let loaded_by = actor.label();
    conn.execute(
        "INSERT INTO ox.source \
         (id, kind, path, run_id, generation, loaded_at, loaded_by, manifest_json, removed, \
          sheet) \
         VALUES (?, 'file', ?, NULL, NULL, ?, ?, NULL, false, ?)",
        params![id, path, loaded_at, loaded_by, read_from.sheet],
    )?;

    // Every column, by name; the host column is one of them.
    let mut hashed: Vec<String> = names.clone();
    if opts.host.is_some() {
        hashed.push(HOST_COLUMN.to_string());
    }
    hashed.sort();
    let hash_columns: Vec<HashColumn> = hashed
        .into_iter()
        .map(|name| HashColumn {
            text_expr: quote_ident(&name),
            name,
        })
        .collect();
    // A row past what the sniffer read can still be one the reader refuses.
    let (rows, first, last) = materialize(conn, id, &relation, &staged, &hash_columns)
        .map_err(|e| unreadable(&path, e))?;
    let (first, last) = if rows == 0 {
        (None, None)
    } else {
        (Some(first), Some(last))
    };
    let row_count = i64::try_from(rows).unwrap_or(i64::MAX);
    conn.execute(
        "INSERT INTO ox.source_table \
         (source_id, relation, table_schema, first_row, last_row, rows) \
         VALUES (?, ?, ?, ?, ?, ?)",
        params![id, relation, source_schema(id), first, last, row_count],
    )?;
    conn.execute(
        "INSERT INTO ox.source_dataset (source_id, relation, host, rows, active) \
         VALUES (?, ?, ?, ?, true)",
        params![id, relation, opts.host, row_count],
    )?;
    conn.execute(
        "INSERT INTO ox.relation \
         (name, kind, tool, primary_time, evidence_path_column, host_column) \
         VALUES (?, 'file', NULL, NULL, NULL, ?)",
        params![relation, opts.host.as_ref().map(|_| HOST_COLUMN)],
    )?;

    let mut columns: Vec<FileColumn> = Vec::new();
    for ((_, detected_type), name) in detected.iter().zip(&names) {
        let sniffed = match sniffed_type(detected_type) {
            Some(SqlType::Timestamp) => {
                let semantics = time_semantics(conn, id, &relation, name)?;
                // DuckDB detects a value ending in `Z` or an offset as a zoned
                // timestamp. Such a column is typed only when every value is
                // UTC (`Z` or a zero offset): the cast drops any other offset,
                // such as +02:00, so that column stays text, as written.
                let zoned = detected_type.contains("TIME ZONE") || detected_type == "TIMESTAMPTZ";
                if zoned && semantics != TimeSemantics::Utc {
                    None
                } else {
                    Some((SqlType::Timestamp, Some(semantics)))
                }
            }
            Some(t) => Some((t, None)),
            None => None,
        };
        columns.push(FileColumn {
            name: name.clone(),
            role: ColumnRole::Data,
            sniffed,
        });
    }
    if opts.host.is_some() {
        columns.push(FileColumn {
            name: HOST_COLUMN.to_string(),
            role: ColumnRole::Host,
            sniffed: None,
        });
    }
    // The relation is this file's alone, so the only table given companions
    // is its own, which `load_file` counts.
    catalog_file(conn, &relation, &columns)?;

    let mut after = serde_json::json!({
        "kind": "file",
        "path": path,
        "relations": [{
            "name": relation,
            "hosts": opts.host.iter().collect::<Vec<_>>(),
            "rows": rows,
        }],
    });
    if let Some(sheet) = read_from.sheet {
        after["sheet"] = sheet.into();
    }
    conn.execute(
        "INSERT INTO ox.history \
         (id, \"at\", \"by\", target_kind, target_id, action, before_json, after_json) \
         VALUES (nextval('ox.history_seq'), ?, ?, 'source', ?, 'source_load', NULL, ?)",
        params![loaded_at, loaded_by, id.to_string(), after.to_string()],
    )?;
    rebuild_relations(conn)?;

    Ok(LoadReport {
        source_id: id,
        relations: vec![LoadedRelation {
            name: relation,
            hosts: opts.host.iter().cloned().collect(),
            rows,
        }],
        superseded: Vec::new(),
        warnings,
        skipped: Vec::new(),
    })
}

/// `Utc` when every non-empty value of the timestamp column `column` ends in
/// `Z` or a zero offset (`+0000`, `+00:00`, `+00`), else `Unknown`: a bare
/// local time says nothing about its zone.
fn time_semantics(
    conn: &Connection,
    source_id: i64,
    relation: &str,
    column: &str,
) -> Result<TimeSemantics> {
    let not_z: i64 = conn.query_row(
        &format!(
            "SELECT count(*) FROM {}.{} WHERE {col} <> '' AND NOT (ends_with({col}, 'Z') \
             OR ends_with({col}, '+0000') OR ends_with({col}, '+00:00') \
             OR ends_with({col}, '+00'))",
            quote_ident(&source_schema(source_id)),
            quote_ident(relation),
            col = quote_ident(column)
        ),
        [],
        |r| r.get(0),
    )?;
    Ok(if not_z == 0 {
        TimeSemantics::Utc
    } else {
        TimeSemantics::Unknown
    })
}

/// The relation this file feeds: `requested` (made safe, and refused when
/// something has it), or a name derived from the file's that nothing has. The
/// names of a trace's relations count as had: a trace loaded later needs them.
fn choose_relation(conn: &Connection, file_name: &str, requested: Option<&str>) -> Result<String> {
    let mut existing: Vec<String> = conn
        .prepare("SELECT name FROM ox.relation")?
        .query_map([], |r| r.get(0))?
        .collect::<std::result::Result<_, _>>()?;
    existing.extend(TRACE_RELATIONS.map(String::from));
    // Each relation also owns the view `raw_<name>`.
    let mut taken: Vec<String> = existing
        .iter()
        .flat_map(|n| [n.clone(), format!("raw_{n}")])
        .collect();
    let clashes = |name: &str| {
        existing
            .iter()
            .any(|n| fold_name(n) == fold_name(&format!("raw_{name}")))
    };
    if let Some(requested) = requested {
        // A name the analyst typed is never cut: a shorter one is asked for.
        let made_safe = sanitise(requested).len()
            + usize::from(requested.starts_with(|c: char| c.is_ascii_digit()));
        if made_safe > MAX_RELATION_NAME {
            return Err(EngineError::Invalid(format!(
                "a relation name is at most {MAX_RELATION_NAME} characters; this one is {made_safe}"
            )));
        }
        let name = relation_name_for_file(requested, &[]);
        if is_trace_relation(name.strip_prefix("raw_").unwrap_or(&name)) {
            return Err(EngineError::Refused(format!(
                "the name {name} is kept for trace reports; choose another name"
            )));
        }
        if matches!(name.as_str(), "ox" | "main")
            || taken.iter().any(|t| fold_name(t) == fold_name(&name))
            || clashes(&name)
        {
            return Err(EngineError::Refused(format!(
                "the name {name} conflicts with a relation or a reserved name in the case"
            )));
        }
        return Ok(name);
    }
    loop {
        let name = relation_name_for_file(file_name, &taken);
        if !clashes(&name) {
            return Ok(name);
        }
        taken.push(name);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A name derived from a file's is never one of a trace's relations or
    /// of their `raw_` views.
    #[test]
    fn a_derived_name_leaves_a_trace_its_names() {
        let d = oxl_fixtures::tempdir().unwrap();
        let analyst = Actor::Analyst("tester".into());
        let case = Case::create(&d.path().join("t.case.duckdb"), "T", &analyst).unwrap();
        for name in TRACE_RELATIONS {
            for name in [name.to_string(), format!("raw_{name}")] {
                let chosen = choose_relation(case.conn(), &name.to_uppercase(), None).unwrap();
                assert_eq!(chosen, format!("{name}_2"));
            }
        }
    }
}
