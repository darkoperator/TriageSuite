//! Loading trace reports: the folders `TriageSuite trace` writes, each with
//! `trace.json` and four CSV files.
//!
//! The rows come from the CSV files. `trace.json` gives the version, the
//! traced host, how many rows each file must have, and every record a row
//! cites, of which a CSV row names only the first 20.
//!
//! A trace is checked whole before anything is written, then stored by the
//! run loader's own steps (`run::load_source`) from an inventory made here.
//! The suite's `render_sql` does not serve: it gives each file one host, and
//! a trace file holds several.

use super::file::{describe, read_csv, unreadable};
use super::parquet::views_folder;
use super::run::{canonical_path, load_source, read_path, Kind, Load, Storage, STAGE};
use super::trace_hosts::{case_hosts, HostNames};
use super::{keeps_counts, refuse_agent_load, LoadReport, LoadedRelation};
use crate::actor::Actor;
use crate::case::Case;
use crate::error::{EngineError, Result};
use crate::trace::TRACE_RELATIONS;
use duckdb::{params, Connection};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use triage_core::output::duckdb::inventory::{
    Dataset, DatasetFile, DatasetReader, EffectiveType, FileRole, Inventory, MetadataColumns,
    Status,
};
use triage_core::output::duckdb::sql::{quote_ident, quote_literal};
use triage_core::output::duckdb::types::{SqlType, TimeSemantics};

/// The file that makes a folder a trace.
pub(super) const TRACE_JSON: &str = "trace.json";

/// The largest `trace.json` a load reads, which it does into memory.
pub const MAX_TRACE_JSON_BYTES: u64 = 512 * 1024 * 1024;

/// The `schema_version` of `trace.json` this build reads.
const TRACE_SCHEMA: u64 = 1;

/// One CSV file of a trace.
struct CsvFile {
    name: &'static str,
    relation: &'static str,
    /// The columns this build needs, as the file's header line.
    header: &'static str,
}

/// The CSV files, in the order of `TRACE_RELATIONS`. `load_trace.rs` holds
/// the headers to the suite's `triage_trace::CSV_FILES`.
const CSV_FILES: [CsvFile; 4] = [
    CsvFile {
        name: "sessions.csv",
        relation: TRACE_RELATIONS[0],
        header:
            "id,host,time_utc,kind,summary,account,link,basis,routine,end_utc,end_certain,logon,\
boot,failed,reconnect,known_by,returned_to,windows_session,taken_up,disconnected,signed_out,remote,\
methods,by_time,from_ip,from_host,from_name,client_name,address_by_time,logon_type,auth,elevated,\
asked_by,linked_logon,outbound_account,sid,logon_guid,recovered,ambiguous_with,ambiguous_more,\
source_count,sources",
    },
    CsvFile {
        name: "actions.csv",
        relation: TRACE_RELATIONS[1],
        header:
            "id,host,time_utc,kind,summary,account,account_sid,link,basis,routine,session,logon,\
boot,from_ip,name,run_as,first_file,first_written,written,image,parent_image,client_image,\
command_line,pid,parent,parent_listed,origin,origin_listed,recovered,collector,source_count,sources",
    },
    CsvFile {
        name: "edges.csv",
        relation: TRACE_RELATIONS[2],
        header:
            "id,host,time_utc,kind,summary,account,link,basis,routine,last_utc,from,to,to_kind,\
state,methods,auth,connections,logons,reconnects,failures,session,logon,boot,candidates,\
candidates_more,clock_skew_secs,made_by,source_count,sources",
    },
    CsvFile {
        name: "gaps.csv",
        relation: TRACE_RELATIONS[3],
        header:
            "id,host,time_utc,kind,summary,account,link,basis,routine,count,items,source_count,\
sources",
    },
];

/// The relation of the cited records, which come from `trace.json`.
const SOURCES: &str = TRACE_RELATIONS[4];

/// The staging table of the cited records as text.
const SOURCES_TEXT: &str = "sources_text";

/// The columns of `SOURCES`. `row_table` is the relation of the citing row
/// and `row_id` its `id`.
const SOURCE_COLUMNS: [&str; 9] = [
    "trace",
    "row_table",
    "row_id",
    "host",
    "file",
    "channel",
    "event_id",
    "record_id",
    "time_utc",
];

/// The columns a CSV file's relation begins with; the rest follow in the
/// file's order. `trace` and `trace_lead` are the engine's.
const FIRST_COLUMNS: [&str; 10] = [
    "time_utc",
    "host",
    "summary",
    "account",
    "link",
    "basis",
    "routine",
    "trace",
    "trace_lead",
    "id",
];

/// The columns that hold whole numbers. The `*_utc` columns hold times, and
/// every other one is text.
const NUMBERS: [&str; 6] = [
    "count",
    "source_count",
    "pid",
    "logon_type",
    "event_id",
    "record_id",
];

const RUN_ID: &str = "_triage_run_id";
const HOST: &str = "_triage_host";
const IDENTITY: &str = "_triage_identity";
const OUTPUT_FILE: &str = "_triage_output_file";

/// How many of a trace's new hosts its warning names.
const MAX_NEW_NAMED: usize = 20;

/// The name and header line of each CSV file as this build expects them, for
/// the test that compares them with the suite's.
#[cfg(any(test, feature = "test-support"))]
pub fn trace_csv_columns() -> [(&'static str, &'static str); 4] {
    CSV_FILES.map(|file| (file.name, file.header))
}

/// What `load_traces` did with each trace it found, by folder name.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct TraceLoadReport {
    pub loaded: Vec<LoadedTrace>,
    /// The traces that were in the case before.
    pub already: Vec<String>,
    /// The traces that could not be loaded, of which nothing is in the case.
    pub failed: Vec<TraceFailure>,
}

/// A trace that was loaded.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct LoadedTrace {
    /// What the `trace` column of its rows holds: `folder`, or `folder (2)`
    /// and so on when another trace in the case has that name.
    pub trace: String,
    /// The name of its folder.
    pub folder: String,
    pub report: LoadReport,
}

/// A trace that could not be loaded.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct TraceFailure {
    /// The name of its folder.
    pub trace: String,
    /// What is wrong, with the file it is wrong in.
    pub reason: String,
}

/// Load the traces at `folder` into `case`: `folder` itself if it is a trace
/// (it has a `trace.json`), else the traces directly in it, else those in its
/// `trace` folder, where `TriageSuite trace` puts them. `NotFound`, naming
/// the three places, when there is none. Refused for an agent, before
/// anything is read.
///
/// Each trace is a source of its own, of kind `trace`, and a transaction of
/// its own: it loads whole or leaves nothing. One that fails is in the
/// report's `failed`, and the next is tried; so is one that TriageSuite did
/// not finish writing (`Found`), also when it is the only one. A trace is
/// known by its folder's name and the SHA-256 of its `trace.json`; one that
/// is in the case already is left alone; one under another folder name loads,
/// with a warning. Two traces of one name are told
/// apart by the `trace` column (`free_label`). A trace never supersedes
/// another source.
///
/// A row's host (`_triage_host`) is the case's spelling of the host it names
/// (`HostNames`), and the `host` column keeps the trace's own.
pub fn load_traces(case: &mut Case, folder: &Path, actor: &Actor) -> Result<TraceLoadReport> {
    refuse_agent_load(actor)?;
    let folder = canonical_path(folder)?;
    let mut report = TraceLoadReport {
        loaded: Vec::new(),
        already: Vec::new(),
        failed: Vec::new(),
    };
    for found in find_traces(&folder)? {
        let trace = folder_name(found.folder());
        let result = match &found {
            Found::Whole(root) => load_trace(case, root, actor)
                .map_err(|e| in_context(e, &format!("trace {trace} could not be loaded"))),
            Found::Unfinished(root) => Err(EngineError::Invalid(format!(
                "the trace in {} did not finish: it has its CSV files and no {TRACE_JSON}, or \
                 an empty one; run the trace again",
                root.display()
            ))),
        };
        match result {
            Ok(Some(loaded)) => report.loaded.push(loaded),
            Ok(None) => report.already.push(trace),
            Err(e) => report.failed.push(TraceFailure {
                trace,
                reason: e.to_string(),
            }),
        }
    }
    Ok(report)
}

/// `e` with `context` before the message of a database error, which names
/// neither a file nor a trace. It stays the kind of error it is; the others
/// say what they are about.
fn in_context(e: EngineError, context: &str) -> EngineError {
    match e {
        EngineError::Db(db) => {
            let message = Some(format!("{context}: {db}"));
            let code = match db {
                duckdb::Error::DuckDBFailure(code, _) => code,
                _ => duckdb::ffi::Error::new(1),
            };
            EngineError::Db(duckdb::Error::DuckDBFailure(code, message))
        }
        other => other,
    }
}

/// A folder `TriageSuite trace` wrote.
enum Found {
    Whole(PathBuf),
    /// One it was stopped in. It makes all five files, then writes them,
    /// `trace.json` last: that one is missing or empty here.
    ///
    /// All four CSV files must be there. A name like `sessions.csv` alone
    /// can be any export, and as the suite makes the four before it writes
    /// one, a stopped trace has them all.
    Unfinished(PathBuf),
}

impl Found {
    /// What `folder` is, if it is either.
    fn at(folder: PathBuf) -> Option<Found> {
        let json = std::fs::metadata(folder.join(TRACE_JSON));
        let json = json.ok().filter(std::fs::Metadata::is_file);
        if json.as_ref().is_some_and(|file| file.len() > 0) {
            return Some(Found::Whole(folder));
        }
        let has_all = CSV_FILES.iter().all(|f| folder.join(f.name).is_file());
        match json {
            _ if has_all => Some(Found::Unfinished(folder)),
            // Loading it says what is wrong with it.
            Some(_) => Some(Found::Whole(folder)),
            None => None,
        }
    }

    fn folder(&self) -> &Path {
        match self {
            Found::Whole(folder) | Found::Unfinished(folder) => folder,
        }
    }
}

/// The trace folders `folder` stands for, as `load_traces` says.
fn find_traces(folder: &Path) -> Result<Vec<Found>> {
    if let Some(found) = Found::at(folder.to_path_buf()) {
        return Ok(vec![found]);
    }
    let below = folder.join("trace");
    for place in [folder, &below] {
        let found = traces_in(place)?;
        if !found.is_empty() {
            return Ok(found);
        }
    }
    Err(EngineError::NotFound(format!(
        "no trace report: there is no {}, {} or {}",
        folder.join(TRACE_JSON).display(),
        folder.join("*").join(TRACE_JSON).display(),
        below.join("*").join(TRACE_JSON).display(),
    )))
}

/// The traces directly in `folder`, by name; none when it is no folder.
fn traces_in(folder: &Path) -> Result<Vec<Found>> {
    if !folder.is_dir() {
        return Ok(Vec::new());
    }
    let mut found = Vec::new();
    for entry in std::fs::read_dir(folder)? {
        found.extend(Found::at(entry?.path()));
    }
    found.sort_by(|a, b| a.folder().cmp(b.folder()));
    Ok(found)
}

fn folder_name(folder: &Path) -> String {
    folder.file_name().map_or_else(
        || folder.display().to_string(),
        |name| name.to_string_lossy().into_owned(),
    )
}

/// The warnings for a run's report that name the traces in `<out_root>/trace`
/// that are not in the case: those to load, and those that did not finish. A
/// folder that cannot be listed is a warning too: it is no reason to refuse
/// the run.
pub(super) fn traces_not_loaded(conn: &Connection, out_root: &Path) -> Result<Vec<String>> {
    let folder = out_root.join("trace");
    let found = match traces_in(&folder) {
        Ok(found) => found,
        Err(e) => {
            return Ok(vec![format!(
                "the traces in {} could not be listed: {e}",
                folder.display()
            )])
        }
    };
    let (mut to_load, mut unfinished) = (Vec::new(), Vec::new());
    for trace in found {
        let name = folder_name(trace.folder());
        let Found::Whole(root) = trace else {
            unfinished.push(name);
            continue;
        };
        let hashes = loaded_hashes(conn, &name)?;
        // Read only when the name leaves it open. One that cannot be read is
        // not known to be in the case.
        let is_loaded = !hashes.is_empty()
            && read_trace_json(&root).is_ok_and(|(_, hash)| hashes.contains(&hash));
        if !is_loaded {
            to_load.push(name);
        }
    }
    let warning = |names: Vec<String>, what: &str| {
        (!names.is_empty()).then(|| {
            format!(
                "not in this case: {} {} in {}; {what}",
                if names.len() == 1 { "trace" } else { "traces" },
                names.join(", "),
                folder.display()
            )
        })
    };
    Ok([
        warning(to_load, "use load trace"),
        warning(unfinished, "did not finish, run the trace again"),
    ]
    .into_iter()
    .flatten()
    .collect())
}

/// The SHA-256 of the `trace.json` of each live trace named `name`.
fn loaded_hashes(conn: &Connection, name: &str) -> Result<Vec<String>> {
    Ok(conn
        .prepare(
            "SELECT generation FROM ox.source WHERE kind = 'trace' AND NOT removed \
             AND run_id = ? AND generation IS NOT NULL",
        )?
        .query_map(params![name], |r| r.get(0))?
        .collect::<std::result::Result<_, _>>()?)
}

/// What the `trace` column holds for each live trace whose `trace.json` has
/// the SHA-256 `hash`, whatever its folder was called.
fn copies_of(conn: &Connection, hash: &str) -> Result<Vec<String>> {
    Ok(conn
        .prepare(
            "SELECT DISTINCT coalesce(h.after_json ->> 'trace', s.run_id) FROM ox.source s \
             LEFT JOIN ox.history h ON h.target_id = CAST(s.id AS VARCHAR) \
               AND h.target_kind = 'source' AND h.action = 'source_load' \
             WHERE s.kind = 'trace' AND NOT s.removed AND s.generation = ? ORDER BY 1",
        )?
        .query_map(params![hash], |r| r.get(0))?
        .collect::<std::result::Result<_, _>>()?)
}

/// Whether `load_traces` would find a trace in `folder`.
pub(super) fn holds_traces(folder: &Path) -> bool {
    find_traces(folder).is_ok()
}

/// The warning that names the hosts the case did not have, if there are any:
/// the first `MAX_NEW_NAMED`, and how many more.
fn new_hosts(hosts: &BTreeSet<&String>) -> Option<String> {
    if hosts.is_empty() {
        return None;
    }
    let named: Vec<&str> = hosts
        .iter()
        .take(MAX_NEW_NAMED)
        .map(|h| h.as_str())
        .collect();
    let more = match hosts.len() - named.len() {
        0 => String::new(),
        n => format!(" and {n} more"),
    };
    Some(format!("new to this case: {}{more}", named.join(", ")))
}

/// The bytes of `folder`'s `trace.json` and their SHA-256 in lowercase hex.
fn read_trace_json(folder: &Path) -> Result<(Vec<u8>, String)> {
    let path = folder.join(TRACE_JSON);
    let failed =
        |e: std::io::Error| EngineError::Invalid(format!("{} cannot be read: {e}", path.display()));
    let mut bytes = Vec::new();
    std::fs::File::open(&path)
        .and_then(|file| file.take(MAX_TRACE_JSON_BYTES + 1).read_to_end(&mut bytes))
        .map_err(failed)?;
    if bytes.len() as u64 > MAX_TRACE_JSON_BYTES {
        return Err(EngineError::Invalid(format!(
            "{} is larger than the {MAX_TRACE_JSON_BYTES} bytes a load reads",
            path.display()
        )));
    }
    let hash = format!("{:x}", Sha256::digest(&bytes));
    Ok((bytes, hash))
}

/// The part of `trace.json` that says whether the rest can be read.
#[derive(Deserialize)]
struct Version {
    schema_version: u64,
}

/// The part of `trace.json` a load reads.
#[derive(Deserialize)]
struct Document {
    lead: String,
    sessions: Vec<Row>,
    actions: Vec<Row>,
    edges: Vec<Row>,
    gaps: Vec<Row>,
}

#[derive(Deserialize)]
struct Row {
    id: String,
    sources: Vec<Source>,
}

/// A cited record, or a log or file as a whole, which has no record number.
#[derive(Deserialize)]
struct Source {
    host: String,
    file: String,
    channel: Option<String>,
    event_id: Option<u64>,
    record_id: Option<u64>,
    /// A trace of before TriageSuite wrote it has no such key.
    #[serde(default)]
    time_utc: Option<String>,
}

impl Document {
    fn parse(path: &Path, bytes: &[u8]) -> Result<Document> {
        let Version { schema_version } = parse_json(path, bytes)?;
        if schema_version != TRACE_SCHEMA {
            return Err(EngineError::Invalid(format!(
                "{} has schema_version {schema_version}; this OxideLens reads {TRACE_SCHEMA}",
                path.display()
            )));
        }
        let document: Document = parse_json(path, bytes)?;
        refuse_nul(path, "lead", &document.lead)?;
        Ok(document)
    }

    /// The rows of each CSV file, in the order of `CSV_FILES`.
    fn rows(&self) -> [&[Row]; 4] {
        [&self.sessions, &self.actions, &self.edges, &self.gaps]
    }
}

/// Refuse a `name` that no SQL text can hold, though JSON and CSV can.
fn refuse_nul(path: &Path, what: &str, name: &str) -> Result<()> {
    if name.contains('\0') {
        return Err(EngineError::Invalid(format!(
            "{} has a {what} with a NUL character: {name:?}",
            path.display()
        )));
    }
    Ok(())
}

fn parse_json<'a, T: Deserialize<'a>>(path: &Path, bytes: &'a [u8]) -> Result<T> {
    serde_json::from_slice(bytes).map_err(|e| {
        let what = if e.is_data() {
            "not a trace report"
        } else {
            "not valid JSON"
        };
        EngineError::Invalid(format!("{} is {what}: {e}", path.display()))
    })
}

/// Load the trace in `root`; `None` when it is in the case already.
fn load_trace(case: &mut Case, root: &Path, actor: &Actor) -> Result<Option<LoadedTrace>> {
    let (bytes, hash) = read_trace_json(root)?;
    let name = folder_name(root);
    if loaded_hashes(case.conn(), &name)?.contains(&hash) {
        return Ok(None);
    }
    let document = Document::parse(&root.join(TRACE_JSON), &bytes)?;
    drop(bytes);
    let same = copies_of(case.conn(), &hash)?;
    let (files, mut warnings) = TraceFiles::check(case.conn(), root, document)?;
    if !same.is_empty() {
        warnings.push(format!(
            "the same trace is in the case already, as {}: its rows count twice",
            same.join(", ")
        ));
    }
    let inventory = files.inventory(&name, &hash);
    let load = Load {
        kind: Kind::Trace(&files),
        inventory: &inventory,
        skipped: Vec::new(),
        root,
        actor,
        counts: keeps_counts(case),
        storage: Storage::Parquet.within(case),
        data_dir: views_folder(case.conn(), &case.data_dir())?,
    };
    let mut report = load_source(case, &load)?;
    report.warnings.extend(warnings);
    Ok(Some(LoadedTrace {
        trace: files.label,
        folder: name,
        report,
    }))
}

/// What the `trace` column of a new trace named `name` holds: `name`, or
/// `name (2)`, `name (3)` and so on when a live trace has it.
fn free_label(conn: &Connection, name: &str) -> Result<String> {
    // The history says what each one's rows were given; a trace without
    // findings has no row to say it.
    let taken: BTreeSet<String> = conn
        .prepare(
            "SELECT h.after_json ->> 'trace' FROM ox.history h \
             JOIN ox.source s ON CAST(s.id AS VARCHAR) = h.target_id \
             WHERE h.target_kind = 'source' AND h.action = 'source_load' \
               AND s.kind = 'trace' AND NOT s.removed \
               AND (h.after_json ->> 'trace') IS NOT NULL",
        )?
        .query_map([], |r| r.get(0))?
        .collect::<std::result::Result<_, _>>()?;
    let mut label = name.to_string();
    let mut n = 2u64;
    while taken.contains(&label) {
        label = format!("{name} ({n})");
        n += 1;
    }
    Ok(label)
}

/// One relation a trace feeds.
struct Table {
    relation: &'static str,
    /// The file its rows come from.
    path: PathBuf,
    /// Its own columns, in order.
    columns: Vec<String>,
    /// The rows it must have, by `trace.json`.
    rows: u64,
}

/// A trace that passed every check, ready to be staged.
pub(super) struct TraceFiles {
    label: String,
    lead: String,
    document: Document,
    /// In the order of `TRACE_RELATIONS`.
    tables: Vec<Table>,
    hosts: BTreeMap<String, String>,
}

impl TraceFiles {
    /// Check the trace in `root` against its `trace.json`, writing nothing.
    /// Returns it with what the analyst is to be told of its hosts and name.
    fn check(
        conn: &Connection,
        root: &Path,
        document: Document,
    ) -> Result<(TraceFiles, Vec<String>)> {
        for file in &CSV_FILES {
            let path = root.join(file.name);
            if !path.is_file() {
                return Err(EngineError::Invalid(format!(
                    "{} is missing",
                    path.display()
                )));
            }
        }
        // Each relation's hosts, with how many of its rows name each.
        let mut named: Vec<(&str, BTreeMap<String, u64>)> = Vec::new();
        let mut tables = Vec::new();
        for (file, rows) in CSV_FILES.iter().zip(document.rows()) {
            let (table, hosts) = check_csv(conn, root, file, rows)?;
            tables.push(table);
            named.push((file.relation, hosts));
        }
        let mut cited: BTreeMap<String, u64> = BTreeMap::new();
        for source in document
            .rows()
            .into_iter()
            .flatten()
            .flat_map(|r| &r.sources)
        {
            *cited.entry(source.host.clone()).or_default() += 1;
        }
        tables.push(Table {
            relation: SOURCES,
            path: root.join(TRACE_JSON),
            columns: SOURCE_COLUMNS.map(String::from).to_vec(),
            rows: cited.values().sum(),
        });
        named.push((SOURCES, cited));

        let known = case_hosts(conn)?;
        let mut warnings: Vec<String> = Vec::new();
        let mut used: BTreeSet<String> = BTreeSet::new();
        for ((relation, hosts), table) in named.iter().zip(&tables) {
            for host in hosts.keys() {
                refuse_nul(&table.path, "host", host)?;
            }
            if let Some(rows) = hosts.get("") {
                warnings.push(match rows {
                    1 => format!("{relation}: 1 row names no host"),
                    rows => format!("{relation}: {rows} rows name no host"),
                });
            }
            used.extend(hosts.keys().cloned());
            // A relation without rows is recorded for the lead.
            if hosts.is_empty() {
                used.insert(document.lead.clone());
            }
        }
        let hosts = HostNames::new(&used, &document.lead, &known).join(&used);
        let new: BTreeSet<&String> = hosts
            .values()
            .filter(|host| !host.is_empty() && !known.contains(*host))
            .collect();
        warnings.extend(new_hosts(&new));
        let folder = folder_name(root);
        let label = free_label(conn, &folder)?;
        if label != folder {
            warnings.push(format!(
                "another trace named {folder} is in the case; this one is {label}"
            ));
        }
        let files = TraceFiles {
            label,
            lead: document.lead.clone(),
            document,
            tables,
            hosts,
        };
        Ok((files, warnings))
    }

    /// The trace as a run's inventory would describe it, which is what the
    /// run loader stores a source from. The inventory gives a file one host
    /// where a trace's has several: it is the lead here, and the hosts the
    /// rows are stored under come from the rows (`staged_hosts`).
    fn inventory(&self, name: &str, hash: &str) -> Inventory {
        let root = self.tables[0].path.parent().unwrap_or(Path::new(""));
        let mut inventory = Inventory::empty(name, hash, "", root, Status::Ok);
        inventory.datasets = self
            .tables
            .iter()
            .map(|table| Dataset {
                view: table.relation.to_string(),
                raw_view: format!("raw_{}", table.relation),
                tool: "Trace".to_string(),
                dataset_id: table.relation.trim_start_matches("trace_").to_string(),
                source: "internal".to_string(),
                reader: DatasetReader::ReadCsv,
                metadata_columns: MetadataColumns {
                    run_id: RUN_ID.to_string(),
                    host: HOST.to_string(),
                    identity: IDENTITY.to_string(),
                    output_file: OUTPUT_FILE.to_string(),
                },
                evidence_path_column: None,
                columns: table.columns.clone(),
                effective_types: effective_types(table.relation),
                files: vec![DatasetFile {
                    path: PathBuf::from(table.path.file_name().unwrap_or_default()),
                    host: self.lead_host().to_string(),
                    identity: None,
                    role: FileRole::Primary,
                    included_in_view: true,
                    derived_into: None,
                    header: None,
                    warnings: Vec::new(),
                    run_id: None,
                }],
            })
            .collect();
        inventory
    }

    /// What the `trace` column holds.
    pub(super) fn label(&self) -> &str {
        &self.label
    }

    fn lead_host(&self) -> &str {
        self.hosts.get(&self.lead).unwrap_or(&self.lead)
    }

    /// Copy each table into the schema `STAGE`, typed as `inventory` says.
    /// Tables and not views, so that every later step reads the same rows.
    pub(super) fn stage(&self, conn: &Connection, inventory: &Inventory) -> Result<()> {
        for (table, dataset) in self.tables.iter().zip(&inventory.datasets) {
            let path = table.path.display().to_string();
            let is_csv = table.relation != SOURCES;
            let size = file_size(&table.path)?;
            // Only a CSV file is read by DuckDB, and can be refused by it.
            let failed = |e: EngineError| {
                if is_csv {
                    unreadable_csv(&path, size, e)
                } else {
                    in_context(e, &path)
                }
            };
            let rows = if is_csv {
                self.csv_rows(table, size)
            } else {
                self.stage_sources(conn).map_err(failed)?
            };
            conn.execute_batch(&format!(
                "CREATE TABLE {} AS SELECT {} AS {RUN_ID}, {} AS {HOST}, \
                        CAST(NULL AS VARCHAR) AS {IDENTITY}, {} AS {OUTPUT_FILE}, {} FROM {rows};",
                staged(table.relation),
                quote_literal(&inventory.run_id),
                self.host_sql(),
                quote_literal(&path),
                select_list(&dataset.columns, &dataset.effective_types),
            ))
            .map_err(|e| failed(e.into()))?;
        }
        Ok(())
    }

    /// Drop what `stage` made, before its schema goes. DuckDB refuses to
    /// commit when `DROP SCHEMA ... CASCADE` takes a table that the same
    /// transaction filled; dropped by name, it is forgotten.
    pub(super) fn unstage(&self, conn: &Connection) -> Result<()> {
        let relations = self.tables.iter().map(|t| t.relation);
        for table in relations.chain([SOURCES_TEXT]) {
            conn.execute_batch(&format!("DROP TABLE {};", staged(table)))?;
        }
        Ok(())
    }

    /// The rows of a CSV table as text, with the engine's two columns.
    fn csv_rows(&self, table: &Table, size: u64) -> String {
        let path = read_path(&table.path.display().to_string());
        format!(
            "(SELECT *, {} AS trace, {} AS trace_lead FROM {})",
            quote_literal(&self.label),
            quote_literal(&self.lead),
            csv_source(&quote_literal(&path), size)
        )
    }

    /// Write the cited records of `trace.json` to a table as text; its name.
    fn stage_sources(&self, conn: &Connection) -> Result<String> {
        let columns = SOURCE_COLUMNS.map(|c| format!("{c} VARCHAR")).join(", ");
        conn.execute_batch(&format!(
            "CREATE TABLE {} ({columns});",
            staged(SOURCES_TEXT)
        ))?;
        let mut rows = conn.appender_to_db(SOURCES_TEXT, STAGE)?;
        for (relation, citing) in TRACE_RELATIONS.iter().zip(self.document.rows()) {
            for row in citing {
                for s in &row.sources {
                    rows.append_row(params![
                        self.label,
                        relation,
                        row.id,
                        s.host,
                        s.file,
                        s.channel,
                        s.event_id.map(|n| n.to_string()),
                        s.record_id.map(|n| n.to_string()),
                        s.time_utc
                    ])?;
                }
            }
        }
        rows.flush()?;
        Ok(staged(SOURCES_TEXT))
    }

    /// The SQL of a row's host by the case's spelling. A `CASE` and not a
    /// join, which would not keep the rows' order.
    fn host_sql(&self) -> String {
        let arms: String = self
            .hosts
            .iter()
            .filter(|(own, joined)| own != joined)
            .map(|(own, joined)| {
                format!(
                    " WHEN {} THEN {}",
                    quote_literal(own),
                    quote_literal(joined)
                )
            })
            .collect();
        // A blank host is '' and not NULL: a load stores the rows of the
        // hosts it lists, and NULL would match none.
        let own = "coalesce(host, '')";
        if arms.is_empty() {
            own.to_string()
        } else {
            format!("CASE {own}{arms} ELSE {own} END")
        }
    }

    /// The hosts the staged `dataset` has rows for. The lead when it has
    /// none, so that the relation is in the case with no row.
    pub(super) fn staged_hosts(&self, conn: &Connection, dataset: &Dataset) -> Result<Vec<String>> {
        let hosts: Vec<String> = conn
            .prepare(&format!(
                "SELECT DISTINCT {HOST} FROM {} ORDER BY 1",
                staged(&dataset.view)
            ))?
            .query_map([], |r| r.get(0))?
            .collect::<std::result::Result<_, _>>()?;
        if hosts.is_empty() {
            return Ok(vec![self.lead_host().to_string()]);
        }
        Ok(hosts)
    }

    /// Refuse a load that stored another number of rows than the trace has:
    /// a row that no listed host matched, or a file changed since the check.
    pub(super) fn check_stored(&self, stored: &LoadedRelation) -> Result<()> {
        let table = self.tables.iter().find(|t| t.relation == stored.name);
        match table {
            Some(table) if table.rows == stored.rows => Ok(()),
            Some(table) => Err(EngineError::Invalid(format!(
                "{} has {} for {}, and {} were stored",
                table.path.display(),
                counted_rows(table.rows),
                table.relation,
                stored.rows
            ))),
            None => Err(EngineError::Internal(format!(
                "a trace has no relation {}",
                stored.name
            ))),
        }
    }
}

fn counted_rows(rows: u64) -> String {
    format!("{rows} row{}", if rows == 1 { "" } else { "s" })
}

/// `relation` in the staging schema, quoted.
fn staged(relation: &str) -> String {
    format!("{}.{}", quote_ident(STAGE), quote_ident(relation))
}

/// The CSV file `path_sql` names (a quoted literal or `?`), every cell as
/// text; `size` as `csv_options` takes it.
fn csv_source(path_sql: &str, size: u64) -> String {
    read_csv(path_sql, ',', &csv_options(size))
}

/// The longest line DuckDB's reader takes unless it is told otherwise, and
/// the buffer it reads into then.
const DEFAULT_LINE: u64 = 2_000_000;
const DEFAULT_BUFFER: u64 = 16 * DEFAULT_LINE;

/// The longest line of a trace's CSV file a load reads. The suite writes one
/// of over 2 MiB for a command line of quotes, and any number of `items`.
pub const MAX_TRACE_LINE_BYTES: u64 = 64 * 1024 * 1024;

/// The options for a CSV file of `size` bytes. Without `hive_partitioning =
/// false` a folder named `a=b` would add a column.
///
/// A line can be as long as its file, up to `MAX_TRACE_LINE_BYTES`. The
/// buffer is given too: DuckDB would make it 16 lines long, a gigabyte.
fn csv_options(size: u64) -> String {
    let line = size.clamp(DEFAULT_LINE, MAX_TRACE_LINE_BYTES);
    format!(
        ", all_varchar = true, hive_partitioning = false, ignore_errors = false, \
         max_line_size = {line}, buffer_size = {}",
        line.max(DEFAULT_BUFFER)
    )
}

/// The size of the CSV file at `path`.
fn file_size(path: &Path) -> Result<u64> {
    let file = std::fs::metadata(path);
    let failed =
        |e: std::io::Error| EngineError::Invalid(format!("{} cannot be read: {e}", path.display()));
    Ok(file.map_err(failed)?.len())
}

/// `unreadable`, for a CSV file of a trace of `size` bytes. That a line is
/// too long has its own words: DuckDB's tell of an option nobody can set.
fn unreadable_csv(path: &str, size: u64, e: EngineError) -> EngineError {
    let too_long = |e: &duckdb::Error| {
        size > MAX_TRACE_LINE_BYTES && e.to_string().contains("Maximum line size of ")
    };
    match &e {
        EngineError::Db(db) if too_long(db) => EngineError::Invalid(format!(
            "{path} has a line longer than the {MAX_TRACE_LINE_BYTES} bytes a load reads"
        )),
        _ => unreadable(path, e),
    }
}

/// Check `file` of the trace in `root`: it has the columns this build needs,
/// none with a name the engine gives, and the rows `listed` in `trace.json`,
/// by id and in order, each id once. Returns its table and how many rows name
/// each host.
fn check_csv(
    conn: &Connection,
    root: &Path,
    file: &CsvFile,
    listed: &[Row],
) -> Result<(Table, BTreeMap<String, u64>)> {
    let path = root.join(file.name);
    let shown = path.display().to_string();
    let read = read_path(&shown);
    let size = file_size(&path)?;
    let found: Vec<String> = describe(conn, &read, ',', &csv_options(size))
        .map_err(|e| unreadable_csv(&shown, size, e))?
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    let missing: Vec<&str> = file
        .header
        .split(',')
        .filter(|needed| !found.iter().any(|f| f == needed))
        .collect();
    if !missing.is_empty() {
        return Err(EngineError::Invalid(format!(
            "{shown} has no column {}",
            missing.join(", ")
        )));
    }
    if let Some(name) = found.iter().find(|name| is_engine_name(file, name)) {
        return Err(EngineError::Invalid(format!(
            "{shown} has a column {name:?}, a name OxideLens gives itself"
        )));
    }

    let read = read_rows(conn, &csv_source("?", size), &read, listed);
    let CsvRows {
        hosts,
        count,
        differs,
    } = read.map_err(|e| unreadable_csv(&shown, size, e))?;
    let rows = listed.len() as u64;
    if count != rows {
        return Err(EngineError::Invalid(format!(
            "{shown} has {}, and {TRACE_JSON} lists {rows}",
            counted_rows(count)
        )));
    }
    if let Some((at, id)) = differs {
        let expected = listed.get(at).map_or("", |row| &row.id);
        return Err(EngineError::Invalid(format!(
            "{shown}: row {} has the id {}, and {TRACE_JSON} lists {} there",
            at + 1,
            named_id(&id),
            named_id(expected)
        )));
    }
    let mut ids = HashSet::new();
    if let Some(twice) = listed.iter().find(|row| !ids.insert(row.id.as_str())) {
        return Err(EngineError::Invalid(format!(
            "{shown} has the id {} twice",
            named_id(&twice.id)
        )));
    }
    let mut columns: Vec<String> = FIRST_COLUMNS.map(String::from).to_vec();
    columns.extend(
        found
            .into_iter()
            .filter(|name| !FIRST_COLUMNS.contains(&name.as_str())),
    );
    let table = Table {
        relation: file.relation,
        path,
        columns,
        rows,
    };
    Ok((table, hosts))
}

/// What a pass over a CSV file found.
#[derive(Default)]
struct CsvRows {
    /// How many rows name each host; a blank cell is "".
    hosts: BTreeMap<String, u64>,
    count: u64,
    /// The first row, from 0, whose id is not the one listed there, and that
    /// id.
    differs: Option<(usize, String)>,
}

/// Compare the rows of `source`, the CSV file `path`, with those `listed`, in
/// one pass: DuckDB gives them in the file's order.
fn read_rows(conn: &Connection, source: &str, path: &str, listed: &[Row]) -> Result<CsvRows> {
    let mut found = CsvRows::default();
    let mut stmt = conn.prepare(&format!(
        "SELECT coalesce(id, ''), coalesce(host, '') FROM {source}"
    ))?;
    let mut rows = stmt.query(params![path])?;
    let mut expected = listed.iter();
    let mut at = 0;
    while let Some(row) = rows.next()? {
        let id: String = row.get(0)?;
        if expected.next().is_none_or(|row| row.id != id) && found.differs.is_none() {
            found.differs = Some((at, id));
        }
        *found.hosts.entry(row.get(1)?).or_default() += 1;
        found.count += 1;
        at += 1;
    }
    Ok(found)
}

/// The most characters of an id an error shows.
const MAX_SHOWN_ID: usize = 80;

/// `id`, which can be any text, for an error.
fn named_id(id: &str) -> String {
    if id.chars().nth(MAX_SHOWN_ID).is_none() {
        return format!("{id:?}");
    }
    let cut: String = id.chars().take(MAX_SHOWN_ID - 1).collect();
    format!("{:?}", cut + "…")
}

/// Whether `file`'s relation has a column `name` of the engine's own,
/// compared without regard to case, as DuckDB resolves names.
fn is_engine_name(file: &CsvFile, name: &str) -> bool {
    let name = name.to_lowercase();
    // `file_row_number` numbers the rows of a Parquet file.
    let own = [
        RUN_ID,
        HOST,
        IDENTITY,
        OUTPUT_FILE,
        "trace",
        "trace_lead",
        "file_row_number",
    ];
    own.contains(&name.as_str())
        || name.starts_with("_ox_")
        || effective_types(file.relation)
            .values()
            .any(|t| t.text_column == name)
}

/// The typed columns of `relation`, declared as the suite declares a
/// dataset's: the typed column keeps the name, and `<name>__text` the text.
/// A column this build does not know stays text.
fn effective_types(relation: &str) -> BTreeMap<String, EffectiveType> {
    let known: Vec<&str> = match CSV_FILES.iter().find(|f| f.relation == relation) {
        Some(file) => file.header.split(',').collect(),
        None => SOURCE_COLUMNS.to_vec(),
    };
    known
        .into_iter()
        .filter_map(|name| {
            let (sql_type, semantics) = if name.ends_with("_utc") {
                (SqlType::Timestamp, Some(TimeSemantics::Utc))
            } else if NUMBERS.contains(&name) {
                (SqlType::BigInt, None)
            } else {
                return None;
            };
            let typed = EffectiveType::new(sql_type, format!("{name}__text"), semantics);
            Some((name.to_string(), typed))
        })
        .collect()
}

/// `columns` of a table of texts, each typed one cast, then the texts of the
/// typed ones.
fn select_list(columns: &[String], types: &BTreeMap<String, EffectiveType>) -> String {
    let own = columns.iter().map(|name| {
        let quoted = quote_ident(name);
        types.get(name).map_or(quoted.clone(), |t| {
            format!("TRY_CAST({quoted} AS {}) AS {quoted}", t.sql_type)
        })
    });
    let texts = types
        .iter()
        .map(|(name, t)| format!("{} AS {}", quote_ident(name), quote_ident(&t.text_column)));
    own.chain(texts).collect::<Vec<_>>().join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_hosts_are_one_warning_that_names_at_most_20() {
        let all: Vec<String> = (1..=23).map(|n| format!("WS{n:02}")).collect();
        let warning = |n: usize| new_hosts(&all[..n].iter().collect());
        assert_eq!(warning(0), None);
        assert_eq!(warning(1).unwrap(), "new to this case: WS01");
        let twenty = format!("new to this case: {}", all[..20].join(", "));
        assert_eq!(warning(20).unwrap(), twenty);
        assert_eq!(warning(23).unwrap(), format!("{twenty} and 3 more"));
    }

    /// A load that stored another number of rows than it checked is undone,
    /// though every table before that one was written.
    #[test]
    fn a_row_that_was_not_stored_undoes_the_load() {
        let d = oxl_fixtures::tempdir().unwrap();
        let analyst = Actor::Analyst("tester".into());
        let mut case = Case::create(&d.path().join("t.case.duckdb"), "T", &analyst).unwrap();
        let root = oxl_fixtures::trace_folder(d.path(), spec());
        let (mut files, inventory) = checked(case.conn(), &root);
        // As if the last table had held one row more when it was checked.
        files.tables[4].rows += 1;
        let load = Load {
            kind: Kind::Trace(&files),
            inventory: &inventory,
            skipped: Vec::new(),
            root: &root,
            actor: &analyst,
            counts: true,
            storage: Storage::Parquet,
            data_dir: case.data_dir(),
        };
        let e = load_source(&mut case, &load).unwrap_err();
        assert!(e.to_string().contains("30 were stored"), "{e}");
        for left in [
            "SELECT count(*) FROM ox.source",
            "SELECT count(*) FROM ox.relation",
            "SELECT count(*) FROM duckdb_schemas() WHERE schema_name = 'ox_stage' \
             OR schema_name LIKE 'src%'",
        ] {
            assert_eq!(case.scalar_i64(left).unwrap(), 0, "{left}");
        }
        let kept = std::fs::read_dir(case.data_dir()).map_or(0, |entries| entries.count());
        assert_eq!(kept, 0);
        // The same trace loads when nothing is wrong.
        assert_eq!(load_traces(&mut case, &root, &analyst).unwrap().failed, []);
    }

    /// The trace of these tests, checked, with its inventory.
    fn checked(conn: &Connection, root: &Path) -> (TraceFiles, Inventory) {
        let (bytes, hash) = read_trace_json(root).unwrap();
        let document = Document::parse(root, &bytes).unwrap();
        let (files, _) = TraceFiles::check(conn, root, document).unwrap();
        let inventory = files.inventory("WS01-1", &hash);
        (files, inventory)
    }

    fn spec() -> oxl_fixtures::TraceSpec<'static> {
        oxl_fixtures::TraceSpec {
            name: "WS01-1",
            lead: "WS01",
            source_times: true,
        }
    }

    /// Only what DuckDB's CSV reader says of a file is the file's fault.
    #[test]
    fn a_database_error_is_not_blamed_on_a_csv() {
        let d = oxl_fixtures::tempdir().unwrap();
        let analyst = Actor::Analyst("tester".into());
        let mut case = Case::create(&d.path().join("t.case.duckdb"), "T", &analyst).unwrap();
        let root = oxl_fixtures::trace_folder(d.path(), spec());
        // Another error of the database, whichever: the schema is there.
        let conn = case.conn();
        conn.execute_batch("CREATE SCHEMA ox_stage;").unwrap();
        let report = load_traces(&mut case, &root, &analyst).unwrap();
        let reason = &report.failed[0].reason;
        assert!(reason.starts_with("engine: "), "{reason}");
        assert!(
            reason.contains("trace WS01-1 could not be loaded"),
            "{reason}"
        );
        assert!(!reason.contains("CSV"), "{reason}");

        // The table of the cited records is there: trace.json is named.
        // (The failed load dropped the schema.)
        case.conn()
            .execute_batch("CREATE SCHEMA ox_stage; CREATE TABLE ox_stage.sources_text (a INT);")
            .unwrap();
        let (files, inventory) = checked(case.conn(), &root);
        let e = files.stage(case.conn(), &inventory).unwrap_err();
        assert_eq!(e.code(), "engine");
        assert!(e.to_string().contains("trace.json"), "{e}");
        assert!(!e.to_string().contains("CSV"), "{e}");

        // The first CSV file's table is there by now.
        let e = files.stage(case.conn(), &inventory).unwrap_err();
        assert_eq!(e.code(), "engine");
        assert!(!e.to_string().contains("CSV"), "{e}");
    }

    /// A case of before the names were kept, with a loose file as `name`.
    fn case_with_loose(dir: &Path, name: &str) -> (Case, Actor) {
        let analyst = Actor::Analyst("tester".into());
        let mut case = Case::create(&dir.join("t.case.duckdb"), "T", &analyst).unwrap();
        let loose = dir.join("loose.csv");
        std::fs::write(
            &loose,
            "a,b,when\n1,x,2026-01-05T02:16:50Z\n2,y,2026-01-05T02:17:50Z\n",
        )
        .unwrap();
        crate::load_file(&mut case, &loose, Default::default(), None, &analyst).unwrap();
        // As that build named it.
        let conn = case.conn();
        for table in [
            "source_table",
            "source_dataset",
            "column_catalog",
            "conversion_count",
        ] {
            conn.execute_batch(&format!(
                "UPDATE ox.{table} SET relation = '{name}' WHERE relation = 'loose_csv';"
            ))
            .unwrap();
        }
        conn.execute_batch(&format!(
            "UPDATE ox.relation SET name = '{name}' WHERE name = 'loose_csv'; \
             DROP VIEW main.loose_csv; DROP VIEW main.raw_loose_csv; \
             ALTER TABLE src_1.loose_csv RENAME TO {name};"
        ))
        .unwrap();
        crate::load::stage::rebuild_relations(conn).unwrap();
        (case, analyst)
    }

    /// Its columns are its own, so the check of a trace's gaps cannot read it.
    #[test]
    fn a_loose_file_named_trace_gaps_is_no_trace_to_check() {
        let d = oxl_fixtures::tempdir().unwrap();
        let (case, _) = case_with_loose(d.path(), "trace_gaps");
        assert!(!crate::relation(&case, "trace_gaps").unwrap().is_trace());
        let go = std::sync::atomic::AtomicBool::new(false);
        let runs = crate::attention(&case, "UTC", &go).unwrap();
        let run = runs.iter().find(|r| r.check == "trace_gaps").unwrap();
        assert_eq!(
            run.state,
            crate::CheckState::NotRun {
                reason: "no trace is loaded".into()
            }
        );
    }

    /// A case of before the names were kept can have a loose file under one.
    #[test]
    fn a_loose_file_with_a_trace_s_name_is_left_as_it_was() {
        let d = oxl_fixtures::tempdir().unwrap();
        let (mut case, analyst) = case_with_loose(d.path(), "trace_sessions");

        // Its rows are the file's own, whatever the name says: they have a
        // bar, and no list calls one a trace's.
        crate::set_primary_time(&mut case, "trace_sessions", Some("when"), &analyst).unwrap();
        let go = std::sync::atomic::AtomicBool::new(false);
        let covered = crate::coverage(&case, "UTC", &go).unwrap();
        assert!(covered.rows[0].earliest_us.is_some(), "{covered:?}");
        assert_eq!(covered.axis_from_us, covered.rows[0].earliest_us);
        let row = case
            .scalar_i64("SELECT min(_ox_row) FROM trace_sessions")
            .unwrap();
        crate::mark_suspicious(&mut case, &[row], &analyst).unwrap();
        let marked = crate::MergedSource::Marked {
            marks: vec![crate::MarkState::Suspicious],
        };
        let listed = crate::merged_rows(&case, &marked, 10, 0).unwrap().items;
        assert_eq!((listed.len(), listed[0].derived), (1, false));
        let entry = crate::promote_rows(&mut case, &[row], &analyst, None).unwrap()[0]
            .entry_id
            .unwrap();
        let said = |case: &Case| {
            let held = crate::evidence(case, entry, 10, 0).unwrap().items;
            let shown = crate::row_view(case, row, "UTC").unwrap();
            (held[0].derived, shown.provenance.derived)
        };
        assert_eq!(said(&case), (false, false));

        let root = oxl_fixtures::trace_folder(d.path(), spec());
        let report = load_traces(&mut case, &root, &analyst).unwrap();
        let [failure] = report.failed.as_slice() else {
            panic!("{report:?}");
        };
        for said in ["trace_sessions", "file relation", "remove that source"] {
            assert!(failure.reason.contains(said), "{}", failure.reason);
        }
        for (sql, count) in [
            (
                "SELECT count(*) FROM trace_sessions WHERE b IN ('x', 'y')",
                2,
            ),
            ("SELECT count(*) FROM ox.source", 1),
            ("SELECT count(*) FROM ox.relation", 1),
            (
                "SELECT count(*) FROM duckdb_schemas() WHERE schema_name = 'ox_stage'",
                0,
            ),
        ] {
            assert_eq!(case.scalar_i64(sql).unwrap(), count, "{sql}");
        }
        // With the file removed, as the message says, the trace loads.
        crate::remove_source(&mut case, 1, true, &analyst).unwrap();
        assert_eq!(said(&case), (false, false));
        assert_eq!(load_traces(&mut case, &root, &analyst).unwrap().failed, []);
        // The relation is a trace's now; the removed file's row is not.
        assert_eq!(said(&case), (false, false));
    }
}
