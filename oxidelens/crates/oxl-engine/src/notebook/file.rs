//! Notebook files: the case set written out, and a file from anywhere read
//! in. The format is
//! `{"format": "oxidelens-notebook", "version": 1, "queries": [{"title",
//! "sql", "description"}]}`.
//!
//! An imported file is untrusted. Its size is checked before it is read in
//! full and before it is parsed (at most `MAX_NOTEBOOK_FILE_BYTES`); then
//! its format and version, and its count of queries (at most
//! `MAX_NOTEBOOK_QUERIES`): any of these refuses the whole file. Each query
//! is then held to what `notebook_add` holds a query to, and one that fails
//! is skipped with its index and the reason, the rest added. What is added
//! is text: nothing in the file is ever run, and a title is kept exactly as
//! written for the screen to render inert.
//!
//! An export is the case set in order, written whole or not at all as every
//! export is (`write_guarded`, with the caller's guard held across the last
//! check and the rename). The notebook holds at most as many queries as
//! an import takes, and the export is written compact when indenting would
//! pass the import's size cap, so what exports imports; a notebook whose
//! text passes the cap even compact is refused rather than written as a file
//! no import would take.

use super::{
    change, check_description, check_sql, check_title, full, insert, live, live_count,
    MAX_NOTEBOOK_QUERIES,
};
use crate::actor::Actor;
use crate::annot::record;
use crate::case::Case;
use crate::error::{EngineError, Result};
use crate::time::now_iso;
use crate::view::write_guarded;
use std::io::{Read, Write};
use std::path::Path;
use std::sync::atomic::AtomicBool;

/// The largest notebook file an import reads, checked before it is parsed:
/// 1 MiB. Every export is within it.
pub const MAX_NOTEBOOK_FILE_BYTES: usize = 1024 * 1024;

/// The `format` a notebook file names.
const FORMAT: &str = "oxidelens-notebook";
/// The `version` this build writes and reads.
const VERSION: u64 = 1;

/// What an import did.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct ImportReport {
    /// Queries added to the case's notebook.
    pub added: u32,
    /// Queries of the file left out, and why.
    pub skipped: Vec<ImportSkip>,
}

/// A query of an imported file that was not added.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct ImportSkip {
    /// Its place in the file's `queries`, from 0.
    pub index: u32,
    pub reason: String,
}

#[derive(serde::Serialize)]
struct FileOut<'a> {
    format: &'a str,
    version: u64,
    queries: Vec<QueryOut<'a>>,
}

#[derive(serde::Serialize)]
struct QueryOut<'a> {
    title: &'a str,
    sql: &'a str,
    description: &'a str,
}

/// The file's outside, read before any query in it.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct FileIn {
    format: String,
    version: u64,
    queries: Vec<serde_json::Value>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct QueryIn {
    title: String,
    sql: String,
    #[serde(default)]
    description: String,
}

/// Write the case's notebook (the queries not removed, in order; never the
/// starter set) to `path` as a notebook file; how many queries it holds.
///
/// Written as every export is written (`write_guarded`): `Refused` for a
/// path inside a loaded source or over the case file; `Invalid` for a
/// folder, a path that names no file, or anything already at
/// `<path>.partial`, which is left as it is; and on any failure what was
/// at `path` is left as it was. `Invalid` too for a notebook whose text is
/// over `MAX_NOTEBOOK_FILE_BYTES` even compact, which no import would read.
///
/// `guard` is taken once the file is written and held across the second
/// check of `path` and the rename over it, as `sql_export` holds its guard
/// (ruling R-5c). A caller in which the case's sources can change meanwhile
/// (the app) passes a guard that keeps them from changing, its write gate,
/// so a load that made `path` part of a source after the first check is
/// seen and the export is `Refused`. There is no form without a guard; a
/// caller whose sources cannot change (the CLI, which holds the case alone)
/// passes `|_| Ok(())` and says why. `guard`'s error ends the export as any
/// other does.
pub fn notebook_export<G>(
    case: &Case,
    path: &Path,
    guard: impl FnOnce(&Case) -> Result<G>,
) -> Result<u32> {
    let queries = if case.format() < super::FORMAT_4 {
        Vec::new()
    } else {
        live(case.conn())?
    };
    let file = FileOut {
        format: FORMAT,
        version: VERSION,
        queries: queries
            .iter()
            .map(|q| QueryOut {
                title: &q.title,
                sql: &q.sql,
                description: &q.description,
            })
            .collect(),
    };
    let encode =
        |e: serde_json::Error| EngineError::Internal(format!("the notebook does not encode: {e}"));
    let mut text = serde_json::to_string_pretty(&file).map_err(encode)?;
    if text.len() > MAX_NOTEBOOK_FILE_BYTES {
        text = serde_json::to_string(&file).map_err(encode)?;
    }
    if text.len() > MAX_NOTEBOOK_FILE_BYTES {
        return Err(EngineError::Invalid(format!(
            "the notebook's {} queries are {} bytes as a file, over the \
             {MAX_NOTEBOOK_FILE_BYTES} an import reads; remove or shorten some and export again",
            queries.len(),
            text.len()
        )));
    }
    // At most MAX_NOTEBOOK_QUERIES (`live`).
    let count = u32::try_from(queries.len()).unwrap_or(u32::MAX);
    let never = AtomicBool::new(false);
    write_guarded(
        case,
        path,
        &never,
        |mut out| {
            out.write_all(text.as_bytes())?;
            out.sync_all()?;
            Ok(u64::from(count))
        },
        guard,
    )?;
    Ok(count)
}

/// Add the queries of the notebook file at `path` to the case's notebook,
/// after its own, as `actor` (an agent's are marked `agent`). History
/// `notebook_import`, one row per query added.
///
/// The whole file is refused (`Invalid`, nothing added) when it is over
/// `MAX_NOTEBOOK_FILE_BYTES` (checked by its size before it is read, and by
/// what is read), is not UTF-8, is not a notebook file (not JSON, a field
/// that does not belong), names another format or version, or holds more
/// than `MAX_NOTEBOOK_QUERIES` queries. `NotFound` when nothing is at
/// `path`, `Invalid` when it is not a regular file, `Refused` for a case
/// opened read-only. Otherwise each query that `notebook_add` would refuse,
/// that has a field that does not belong, or that would take the notebook
/// past `MAX_NOTEBOOK_QUERIES`, is skipped with its index and why, and the
/// rest are added in one transaction. Nothing in the file is run.
pub fn notebook_import(case: &mut Case, actor: &Actor, path: &Path) -> Result<ImportReport> {
    let text = read_capped(path)?;
    let file: FileIn = serde_json::from_str(&text)
        .map_err(|e| EngineError::Invalid(format!("not a notebook file: {e}")))?;
    if file.format != FORMAT {
        return Err(EngineError::Invalid(format!(
            "a notebook file has format {FORMAT:?}, not {:?}",
            file.format.chars().take(40).collect::<String>()
        )));
    }
    if file.version != VERSION {
        return Err(EngineError::Invalid(format!(
            "a notebook file of version {}; this build reads version {VERSION}",
            file.version
        )));
    }
    if file.queries.len() > MAX_NOTEBOOK_QUERIES {
        return Err(EngineError::Invalid(format!(
            "a notebook file holds at most {MAX_NOTEBOOK_QUERIES} queries, not {}",
            file.queries.len()
        )));
    }
    super::check_writable(case)?;
    let at = now_iso();
    let tx = case.conn_mut().transaction()?;
    let mut room = MAX_NOTEBOOK_QUERIES.saturating_sub(live_count(&tx)?);
    let mut report = ImportReport {
        added: 0,
        skipped: Vec::new(),
    };
    for (index, value) in file.queries.into_iter().enumerate() {
        // At most MAX_NOTEBOOK_QUERIES, checked above.
        let index = u32::try_from(index).unwrap_or(u32::MAX);
        let checked = serde_json::from_value::<QueryIn>(value)
            .map_err(|e| format!("not a notebook query: {e}"))
            .and_then(|q| {
                check_title(&q.title)
                    .and_then(|()| check_sql(&q.sql))
                    .and_then(|()| check_description(&q.description))
                    .map(|()| q)
                    .map_err(|e| e.to_string())
            })
            .and_then(|q| {
                if room == 0 {
                    Err(full().to_string())
                } else {
                    Ok(q)
                }
            });
        match checked {
            Ok(q) => {
                let stored = insert(&tx, actor, &at, &q.title, &q.sql, &q.description)?;
                record(&tx, actor, &at, change(&stored, "notebook_import", None))?;
                room -= 1;
                report.added += 1;
            }
            Err(reason) => report.skipped.push(ImportSkip { index, reason }),
        }
    }
    tx.commit()?;
    Ok(report)
}

/// The text of the regular file at `path`, refused past
/// `MAX_NOTEBOOK_FILE_BYTES` by its size before it is opened and by what is
/// read (one byte past the cap at most), since a file can grow between the
/// two.
fn read_capped(path: &Path) -> Result<String> {
    let meta = std::fs::metadata(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            EngineError::NotFound(format!("no file at {}", path.display()))
        } else {
            EngineError::Io(e)
        }
    })?;
    let not_a_file = || {
        EngineError::Invalid(format!(
            "{} is not a file; a notebook is imported from a notebook file",
            path.display()
        ))
    };
    // Never a folder, and never a FIFO or a device, which could block or
    // never end.
    if !meta.is_file() {
        return Err(not_a_file());
    }
    let too_big = || {
        EngineError::Invalid(format!(
            "a notebook file is at most {MAX_NOTEBOOK_FILE_BYTES} bytes; {} is larger",
            path.display()
        ))
    };
    if meta.len() > MAX_NOTEBOOK_FILE_BYTES as u64 {
        return Err(too_big());
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    // A path can become a FIFO between the look above and the open, and
    // opening one for reading blocks until a writer appears.
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    // What was opened, not what the path named a moment ago.
    if !file.metadata()?.is_file() {
        return Err(not_a_file());
    }
    let mut bytes = Vec::new();
    file.take(MAX_NOTEBOOK_FILE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_NOTEBOOK_FILE_BYTES {
        return Err(too_big());
    }
    String::from_utf8(bytes).map_err(|_| {
        EngineError::Invalid(format!(
            "{} is not UTF-8 text, so it is not a notebook file",
            path.display()
        ))
    })
}
