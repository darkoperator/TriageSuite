//! The contract between the app and its window: the commands, what each
//! takes and answers, and the events, as TypeScript generated from the Rust
//! types with `ts-rs`.
//!
//! `generate` writes one `<Type>.ts` per type the contract reaches (ts-rs's
//! own output, `serde_json/JsonValue.ts` among them), `commands.ts`: the
//! command names (`COMMANDS`, `Command`), each command's arguments and
//! result (`CommandArgs`, `CommandResult`), and the events (`EVENTS`,
//! `EventPayload`), and `limits.ts`: the engine's `MAX_LIMIT`,
//! `MAX_ACTION_ROWS`, `MAX_HIGHLIGHTS` and `FIND_BREAKDOWN_CAP`,
//! and the names of the relations of traces
//! (`TRACE_RELATIONS`) and of event records (`EVENT_RELATION`). The files
//! are checked in under `app/src/contract/generated/`; `tests/contract.rs` fails when they differ
//! from what the Rust types generate, and checks through Tauri's own IPC
//! that every command takes exactly the arguments `signatures` gives it.
//!
//! **The JSON and the types agree.** Every type derives `TS` beside its
//! serde derives and ts-rs reads the serde attributes, so a rename, a
//! default or an untagged variant is the same on both sides. An `Option`
//! is `T | null`: the app always writes the key. A 64-bit integer (row ids,
//! counts, offsets) is `number`, not ts-rs's default `bigint`, because what
//! the window receives is JSON that `JSON.parse` reads into a `number`
//! (`config`); every such value the app sends is far below 2^53. The
//! suite's `SqlType` and `TimeSemantics` are typed by stand-ins whose
//! spellings a test holds to their `Serialize` (`oxl_engine::ts`).
//!
//! **Arguments** are named as Tauri takes them from `invoke`: the Rust
//! parameter in camelCase (`query_id` is `queryId`). Every read takes
//! `queryId` and `slot` first. An argument typed `Option` may be left out.

use crate::activity::ActivityRow;
use crate::bridge::BridgeStatus;
use crate::cmd::case::CaseSummary;
use crate::cmd::processing::OpenKind;
use crate::cmd::record::{CaseRecord, EntryChanges, RecordQuery, RecordSpec};
use crate::cmd::sql::SchemaListing;
use crate::error::CmdError;
use crate::events::{
    CaseChanged, FindProgress, JobFinished, JobStarted, ProcessingChanged, QuitRequested,
    ToolsProgress, AGENT_ACTIVITY, CASE_CHANGED, FIND_PROGRESS, JOB_FINISHED, JOB_STARTED,
    PROCESSING_CHANGED, PROCESSING_QUIT_REQUESTED, SETTINGS_DAMAGED, TOOLS_PROGRESS,
};
use crate::processing::locate::FoundBinary;
use crate::processing::queue::{ItemOptions, QueueView};
use crate::processing::suite::{BinaryCheck, ConfigReport};
use crate::processing::tools::{InstallReport, RulesOutcome, ToolsStatus};
use crate::settings::{DamagedSettings, Settings, SettingsReply};
use oxl_engine::{
    AppliedView, Candidate, CandidateKey, CellValue, CheckRun, Chip, ColourRule, ColumnMeta,
    Coverage, Entry, EntryQuery, EntryStatus, Evidence, ExportReport, FileOptions, FindRequest,
    FindResult, FindRowIds, GridCounts, GridPage, GridState, GroupView, Histogram, HistoryRow,
    HostCards, HostZone, ImportReport, IocType, IocTypeCount, Listing, LoadReport, LogonSummary,
    MarkKind, MatchPos, MatchingView, MergedListing, MergedSource, MergedView, Note, NotebookQuery,
    PageOptions, PromoteOutcome, Proposal, RecordKind, RecordStatus, RemovalPreview, RemoveReport,
    ReviewCounts, ReviewItem, ReviewKind, ReviewRef, RowOutcome, RowView, SavedView, Session,
    Sightings, SourceRecord, SqlCheck, SqlResult, Stack, StackOrder, TagInfo, TraceLoadReport,
    ValueCount, ValueOrder, ViewDoc, ViewKind, ViewListing, WindowTotal,
};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use ts_rs::{Config, ExportError, TypeVisitor, TS};

/// Every command the window may call, in the contract's order. The app's
/// handler answers exactly these (`crate::HANDLERS`).
pub const COMMANDS: &[&str] = &[
    "case_new",
    "case_open",
    "case_close",
    "case_summary",
    "load_run",
    "load_file",
    "load_trace",
    "source_removal_preview",
    "source_remove",
    "columns",
    "sessions",
    "host_zones",
    "zone_names",
    "ioc_guess",
    "tactics",
    "display_zone_set",
    "column_declare",
    "primary_time_set",
    "grid_page",
    "grid_counts",
    "grid_groups",
    "grid_histogram",
    "grid_values",
    "grid_empty_columns",
    "grid_matches",
    "grid_match_count",
    "grid_row_offset",
    "grid_row_ids",
    "grid_row_positions",
    "grid_export",
    "date_range_chip",
    "zone_to_utc",
    "default_colour_rules",
    "row_view",
    "cell_value",
    "around_totals",
    "source_records",
    "merged_page",
    "views_list",
    "views_matching",
    "view_save",
    "view_delete",
    "view_apply",
    "view_export",
    "view_import",
    "mark_set",
    "mark_clear",
    "tag_add",
    "tag_remove",
    "tags_list",
    "note_add",
    "note_delete",
    "notes_list",
    "entries_list",
    "entry_get",
    "entry_new",
    "entry_edit",
    "entry_status",
    "entry_delete",
    "rows_promote",
    "rows_attach",
    "evidence_detach",
    "evidence_list",
    "records_list",
    "record_get",
    "record_upsert",
    "record_delete",
    "record_merge",
    "record_status",
    "record_link",
    "record_unlink",
    "record_entries",
    "entry_candidates",
    "ioc_sightings",
    "ioc_type_counts",
    "logon_summary",
    "history_list",
    "export_timeline",
    "export_workbook",
    "export_report",
    "host_cards",
    "coverage",
    "attention",
    "find_run",
    "find_row_ids",
    "stack",
    "stack_sql",
    "stack_open_chips",
    "stack_export",
    "sql_run",
    "sql_check",
    "sql_export",
    "schema_describe",
    "notebook_list",
    "notebook_add",
    "notebook_edit",
    "notebook_move",
    "notebook_remove",
    "notebook_import",
    "notebook_export",
    "settings_get",
    "settings_update",
    "recent_clear",
    "recent_remove",
    "processing_check_binary",
    "processing_found_binary",
    "processing_check_config",
    "processing_open",
    "processing_create_config_from_example",
    "processing_state",
    "processing_add",
    "processing_set_options",
    "processing_set_output",
    "processing_run_queue",
    "processing_cancel",
    "processing_retry",
    "processing_remove",
    "processing_log_tail",
    "processing_quit_confirmed",
    "tools_status",
    "tools_install",
    "tools_update_rules",
    "query_cancel",
    "review_queue",
    "review_counts",
    "review_accept",
    "review_reject",
    "proposal_show",
    "batch_rows",
    "activity_list",
    "bridge_status",
];

/// Every event the app sends the window.
pub const EVENTS: &[&str] = &[
    CASE_CHANGED,
    JOB_STARTED,
    JOB_FINISHED,
    SETTINGS_DAMAGED,
    FIND_PROGRESS,
    AGENT_ACTIVITY,
    PROCESSING_CHANGED,
    PROCESSING_QUIT_REQUESTED,
    TOOLS_PROGRESS,
];

/// How the contract is generated: 64-bit integers as `number`.
pub fn config() -> Config {
    Config::new().with_large_int("number")
}

/// One argument of a command, as `invoke` takes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Arg {
    /// The name `invoke` takes it under (camelCase).
    pub name: &'static str,
    /// The Rust parameter is an `Option`: the argument may be left out.
    pub optional: bool,
    /// Its TypeScript type.
    pub ts: String,
}

/// One command: its name, arguments in order, and the TypeScript type of
/// what it answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    pub name: &'static str,
    pub args: Vec<Arg>,
    pub result: String,
}

/// A generated type the contract names: what `commands.ts` imports it as
/// and from, and how it is written with everything it needs.
struct Found {
    ident: String,
    /// Below the output folder, `.ts` included.
    path: PathBuf,
    export: fn(&Config) -> Result<(), ExportError>,
}

/// Collects the generated types a command's arguments and result reach.
struct Collector<'a> {
    cfg: &'a Config,
    found: BTreeMap<String, Found>,
}

impl TypeVisitor for Collector<'_> {
    fn visit<T: TS + 'static + ?Sized>(&mut self) {
        if let Some(path) = T::output_path() {
            let ident = T::ident(self.cfg);
            self.found.entry(ident.clone()).or_insert(Found {
                ident,
                path,
                export: T::export_all,
            });
        }
        T::visit_generics(self);
    }
}

impl Collector<'_> {
    /// The TypeScript name of `T`, collecting the generated types it names.
    fn ty<T: TS + 'static>(&mut self) -> String {
        self.visit::<T>();
        T::name(self.cfg)
    }

    fn arg<T: TS + 'static>(&mut self, name: &'static str) -> Arg {
        Arg {
            name,
            optional: T::IS_OPTION,
            ts: self.ty::<T>(),
        }
    }

    /// `queryId` and `slot`, which every read takes first.
    fn read_args(&mut self) -> Vec<Arg> {
        vec![self.arg::<String>("queryId"), self.arg::<String>("slot")]
    }
}

/// `Signature`s, built from the Rust types: `cmd!(c, name(arg: T, …) -> R)`
/// for a command, `read!(…)` for a read, which takes `queryId` and `slot`
/// before its own arguments.
macro_rules! cmd {
    ($c:ident, $name:ident ( $($arg:ident : $ty:ty),* $(,)? ) -> $ret:ty) => {
        Signature {
            name: stringify!($name),
            args: vec![$($c.arg::<$ty>(stringify!($arg))),*],
            result: $c.ty::<$ret>(),
        }
    };
}

macro_rules! read {
    ($c:ident, $name:ident ( $($arg:ident : $ty:ty),* $(,)? ) -> $ret:ty) => {{
        let mut args = $c.read_args();
        args.extend(vec![$($c.arg::<$ty>(stringify!($arg))),*]);
        Signature {
            name: stringify!($name),
            args,
            result: $c.ty::<$ret>(),
        }
    }};
}

/// Every command in `COMMANDS`' order, with what it takes and answers.
fn table(c: &mut Collector<'_>) -> Vec<Signature> {
    vec![
        cmd!(c, case_new(path: String, name: String) -> CaseSummary),
        cmd!(c, case_open(path: String) -> CaseSummary),
        cmd!(c, case_close() -> ()),
        read!(c, case_summary() -> CaseSummary),
        cmd!(c, load_run(path: String) -> LoadReport),
        cmd!(
            c,
            load_file(path: String, options: Option<FileOptions>) -> LoadReport
        ),
        cmd!(c, load_trace(path: String) -> TraceLoadReport),
        read!(c, source_removal_preview(id: i64) -> RemovalPreview),
        cmd!(
            c,
            source_remove(id: i64, confirmOrphans: bool) -> RemoveReport
        ),
        read!(c, columns(relation: String) -> Vec<ColumnMeta>),
        read!(c, sessions() -> Vec<Session>),
        read!(c, host_zones() -> Vec<HostZone>),
        cmd!(c, zone_names() -> Vec<String>),
        cmd!(c, ioc_guess(value: String) -> Option<IocType>),
        cmd!(c, tactics() -> Vec<String>),
        cmd!(c, display_zone_set(zone: String) -> ()),
        cmd!(
            c,
            column_declare(
                relation: String,
                column: String,
                sqlType: oxl_engine::ts::SqlTypeTs,
                semantics: Option<oxl_engine::ts::TimeSemanticsTs>,
            ) -> ()
        ),
        cmd!(
            c,
            primary_time_set(
                relation: String,
                column: Option<String>,
                sqlType: Option<oxl_engine::ts::SqlTypeTs>,
                semantics: Option<oxl_engine::ts::TimeSemanticsTs>,
            ) -> ()
        ),
        read!(
            c,
            grid_page(state: GridState, limit: u32, offset: u64, options: PageOptions) -> GridPage
        ),
        read!(c, grid_counts(state: GridState) -> GridCounts),
        read!(
            c,
            grid_groups(
                state: GridState,
                by: Vec<String>,
                parent: Vec<Option<String>>,
                limit: u32,
                offset: u64,
                zone: String,
            ) -> Listing<GroupView>
        ),
        read!(
            c,
            grid_histogram(
                state: GridState,
                column: Option<String>,
                maxBuckets: u32,
                zone: String,
            ) -> Histogram
        ),
        read!(
            c,
            grid_values(
                state: GridState,
                column: String,
                exceptChips: Vec<String>,
                contains: Option<String>,
                order: ValueOrder,
                limit: u32,
                offset: u64,
            ) -> Listing<ValueCount>
        ),
        read!(c, grid_empty_columns(state: GridState) -> Vec<String>),
        read!(
            c,
            grid_matches(
                state: GridState,
                from: Option<u64>,
                backward: bool,
                limit: u32,
            ) -> Listing<MatchPos>
        ),
        read!(c, grid_match_count(state: GridState) -> u64),
        read!(
            c,
            grid_row_offset(state: GridState, rowId: i64) -> Option<u64>
        ),
        read!(
            c,
            grid_row_ids(state: GridState, ranges: Vec<(u64, u64)>) -> Vec<i64>
        ),
        read!(
            c,
            grid_row_positions(state: GridState, ids: Vec<i64>) -> Vec<(i64, Option<u64>)>
        ),
        read!(
            c,
            grid_export(state: GridState, path: String, zoneTimes: Option<String>) -> ExportReport
        ),
        read!(
            c,
            date_range_chip(
                relation: String,
                column: String,
                from: Option<String>,
                to: Option<String>,
                zone: String,
            ) -> Chip
        ),
        read!(
            c,
            zone_to_utc(text: String, zone: String, end: bool) -> String
        ),
        read!(c, default_colour_rules(relation: String) -> Vec<ColourRule>),
        read!(c, row_view(rowId: i64, zone: String) -> RowView),
        read!(c, cell_value(rowId: i64, column: String) -> CellValue),
        read!(
            c,
            around_totals(rowId: i64, windows: Vec<u64>) -> Vec<WindowTotal>
        ),
        read!(
            c,
            source_records(rowId: i64, limit: u32, offset: u64) -> Listing<SourceRecord>
        ),
        read!(
            c,
            merged_page(
                source: MergedSource,
                limit: u32,
                offset: u64,
                zone: String,
            ) -> MergedListing<MergedView>
        ),
        read!(
            c,
            views_list(relation: Option<String>, limit: u32, offset: u64) -> ViewListing<SavedView>
        ),
        read!(
            c,
            views_matching(limit: u32, offset: u64) -> ViewListing<MatchingView>
        ),
        cmd!(
            c,
            view_save(name: String, kind: ViewKind, pattern: String, doc: ViewDoc) -> SavedView
        ),
        cmd!(c, view_delete(id: i64) -> ()),
        read!(c, view_apply(id: i64, relation: String) -> AppliedView),
        read!(c, view_export(id: i64, path: String) -> ()),
        cmd!(c, view_import(path: String) -> SavedView),
        cmd!(
            c,
            mark_set(rows: Vec<i64>, kind: Option<MarkKind>) -> Vec<RowOutcome>
        ),
        cmd!(c, mark_clear(rows: Vec<i64>) -> Vec<RowOutcome>),
        cmd!(c, tag_add(rows: Vec<i64>, tag: String) -> Vec<RowOutcome>),
        cmd!(
            c,
            tag_remove(rows: Vec<i64>, tag: String) -> Vec<RowOutcome>
        ),
        read!(c, tags_list(limit: u32, offset: u64) -> Listing<TagInfo>),
        cmd!(c, note_add(rowId: i64, text: String) -> Note),
        cmd!(c, note_delete(id: i64) -> ()),
        read!(
            c,
            notes_list(rowId: i64, limit: u32, offset: u64) -> Listing<Note>
        ),
        read!(
            c,
            entries_list(query: EntryQuery, limit: u32, offset: u64) -> Listing<Entry>
        ),
        read!(c, entry_get(id: i64) -> Entry),
        cmd!(c, entry_new(edit: EntryChanges) -> Entry),
        cmd!(c, entry_edit(id: i64, edit: EntryChanges) -> Entry),
        cmd!(c, entry_status(id: i64, status: EntryStatus) -> Entry),
        cmd!(c, entry_delete(id: i64) -> ()),
        cmd!(c, rows_promote(rows: Vec<i64>) -> Vec<PromoteOutcome>),
        cmd!(
            c,
            rows_attach(entryId: i64, rows: Vec<i64>) -> Vec<RowOutcome>
        ),
        cmd!(c, evidence_detach(entryId: i64, rowId: i64) -> ()),
        read!(
            c,
            evidence_list(entryId: i64, limit: u32, offset: u64) -> Listing<Evidence>
        ),
        read!(
            c,
            records_list(query: RecordQuery, limit: u32, offset: u64) -> Listing<CaseRecord>
        ),
        read!(c, record_get(kind: RecordKind, id: i64) -> CaseRecord),
        cmd!(c, record_upsert(spec: RecordSpec) -> CaseRecord),
        cmd!(c, record_delete(kind: RecordKind, id: i64) -> ()),
        cmd!(
            c,
            record_merge(kind: RecordKind, fromId: i64, intoId: i64) -> ()
        ),
        cmd!(
            c,
            record_status(kind: RecordKind, id: i64, status: RecordStatus) -> ()
        ),
        cmd!(
            c,
            record_link(entryId: i64, kind: RecordKind, recordId: i64) -> ()
        ),
        cmd!(
            c,
            record_unlink(entryId: i64, kind: RecordKind, recordId: i64) -> ()
        ),
        read!(
            c,
            record_entries(kind: RecordKind, id: i64, limit: u32, offset: u64) -> Listing<Entry>
        ),
        read!(
            c,
            entry_candidates(
                entryId: i64,
                limit: u32,
                after: Option<CandidateKey>,
            ) -> Listing<Candidate>
        ),
        read!(c, ioc_sightings(id: i64) -> Sightings),
        read!(c, ioc_type_counts() -> Vec<IocTypeCount>),
        read!(c, logon_summary(id: i64) -> LogonSummary),
        read!(
            c,
            history_list(
                targetKind: Option<String>,
                targetId: Option<String>,
                limit: u32,
                offset: u64,
            ) -> Listing<HistoryRow>
        ),
        read!(c, export_timeline(path: String) -> ExportReport),
        read!(c, export_workbook(path: String) -> ExportReport),
        read!(c, export_report(path: String) -> ExportReport),
        read!(c, host_cards(zone: String) -> HostCards),
        read!(c, coverage(zone: String) -> Coverage),
        read!(c, attention(zone: String) -> Vec<CheckRun>),
        read!(
            c,
            find_run(request: FindRequest, zone: String) -> FindResult
        ),
        read!(
            c,
            find_row_ids(request: FindRequest, cap: u32) -> FindRowIds
        ),
        read!(
            c,
            stack(
                state: GridState,
                by: Vec<String>,
                order: StackOrder,
                limit: u32,
                offset: u64,
                zone: String,
            ) -> Stack
        ),
        read!(
            c,
            stack_sql(state: GridState, by: Vec<String>, order: StackOrder) -> String
        ),
        read!(
            c,
            stack_open_chips(state: GridState, by: Vec<String>, key: String) -> Vec<Chip>
        ),
        read!(
            c,
            stack_export(
                state: GridState,
                by: Vec<String>,
                order: StackOrder,
                path: String,
            ) -> ExportReport
        ),
        read!(
            c,
            sql_run(
                sql: String,
                params: BTreeMap<String, String>,
                limit: u32,
                offset: u64,
                timeLimitSeconds: Option<u32>,
            ) -> SqlResult
        ),
        read!(c, sql_check(sql: String) -> SqlCheck),
        read!(
            c,
            sql_export(sql: String, params: BTreeMap<String, String>, path: String) -> ExportReport
        ),
        read!(c, schema_describe() -> SchemaListing),
        read!(c, notebook_list() -> Vec<NotebookQuery>),
        cmd!(
            c,
            notebook_add(title: String, sql: String, description: String) -> i64
        ),
        cmd!(
            c,
            notebook_edit(
                id: i64,
                title: Option<String>,
                sql: Option<String>,
                description: Option<String>,
            ) -> ()
        ),
        cmd!(c, notebook_move(id: i64, position: u32) -> ()),
        cmd!(c, notebook_remove(id: i64) -> ()),
        cmd!(c, notebook_import(path: String) -> ImportReport),
        read!(c, notebook_export(path: String) -> u32),
        cmd!(c, settings_get() -> SettingsReply),
        cmd!(c, settings_update(settings: Settings) -> SettingsReply),
        cmd!(c, recent_clear() -> SettingsReply),
        cmd!(c, recent_remove(path: String) -> SettingsReply),
        cmd!(c, processing_check_binary(path: String) -> BinaryCheck),
        cmd!(c, processing_found_binary() -> Option<FoundBinary>),
        cmd!(
            c,
            processing_check_config(
                binary: String,
                config: Option<String>,
                profile: Option<String>,
            ) -> ConfigReport
        ),
        cmd!(c, processing_open(kind: OpenKind, id: Option<u32>) -> ()),
        cmd!(c, processing_create_config_from_example(path: String) -> ()),
        cmd!(c, processing_state() -> QueueView),
        cmd!(c, processing_add(paths: Vec<String>) -> QueueView),
        cmd!(
            c,
            processing_set_options(id: u32, options: ItemOptions) -> QueueView
        ),
        cmd!(c, processing_set_output(parent: String) -> QueueView),
        cmd!(c, processing_run_queue() -> ()),
        cmd!(c, processing_cancel(id: u32) -> ()),
        cmd!(c, processing_retry(id: u32, failedOnly: bool) -> ()),
        cmd!(c, processing_remove(id: u32) -> ()),
        cmd!(c, processing_log_tail(id: u32) -> String),
        cmd!(c, processing_quit_confirmed() -> ()),
        cmd!(c, tools_status(binary: String) -> ToolsStatus),
        cmd!(
            c,
            tools_install(binary: String, from: Option<Vec<String>>) -> InstallReport
        ),
        cmd!(
            c,
            tools_update_rules(binary: String, from: Option<String>) -> RulesOutcome
        ),
        cmd!(c, query_cancel(queryIds: Vec<String>) -> ()),
        read!(
            c,
            review_queue(
                kind: Option<ReviewKind>,
                agent: Option<String>,
                limit: u32,
                offset: u64,
            ) -> Listing<ReviewItem>
        ),
        read!(c, review_counts() -> ReviewCounts),
        cmd!(
            c,
            review_accept(item: ReviewRef, editedAfter: Option<String>) -> ReviewItem
        ),
        cmd!(c, review_reject(item: ReviewRef) -> ReviewItem),
        read!(c, proposal_show(id: i64) -> Proposal),
        read!(
            c,
            batch_rows(id: i64, limit: u32, offset: u64) -> Listing<i64>
        ),
        cmd!(c, activity_list(limit: u32) -> Vec<ActivityRow>),
        cmd!(c, bridge_status() -> BridgeStatus),
    ]
}

/// Every command with what it takes and answers, in `COMMANDS`' order.
pub fn signatures(cfg: &Config) -> Vec<Signature> {
    let mut c = Collector {
        cfg,
        found: BTreeMap::new(),
    };
    table(&mut c)
}

/// Write the whole contract into `dir`: every type it reaches, and
/// `commands.ts`. `dir` should be empty: ts-rs merges a declaration into a
/// file this process already wrote.
pub fn generate(dir: &Path) -> Result<(), String> {
    let cfg = config().with_out_dir(dir);
    let mut c = Collector {
        cfg: &cfg,
        found: BTreeMap::new(),
    };
    let sigs = table(&mut c);
    let events = [
        (CASE_CHANGED, c.ty::<CaseChanged>()),
        (JOB_STARTED, c.ty::<JobStarted>()),
        (JOB_FINISHED, c.ty::<JobFinished>()),
        (SETTINGS_DAMAGED, c.ty::<DamagedSettings>()),
        (FIND_PROGRESS, c.ty::<FindProgress>()),
        (AGENT_ACTIVITY, c.ty::<ActivityRow>()),
        (PROCESSING_CHANGED, c.ty::<ProcessingChanged>()),
        (PROCESSING_QUIT_REQUESTED, c.ty::<QuitRequested>()),
        (TOOLS_PROGRESS, c.ty::<ToolsProgress>()),
    ];
    let error = c.ty::<CmdError>();
    for found in c.found.values() {
        (found.export)(&cfg).map_err(|e| format!("{}: {e}", found.ident))?;
    }
    let text = commands_ts(&sigs, &events, &error, &c.found);
    std::fs::write(dir.join("commands.ts"), text).map_err(|e| e.to_string())?;
    std::fs::write(dir.join("limits.ts"), limits_ts()).map_err(|e| e.to_string())
}

/// `limits.ts`: the engine's limits the window works within, from the
/// engine's own constants, so the front end never holds a copy that can
/// drift from what the engine refuses.
fn limits_ts() -> String {
    format!(
        "// Generated by oxl-app (src/contract.rs) from the engine's constants. Do not edit:\n\
         // `OXL_WRITE_CONTRACT=1 cargo test -p oxl-app --test contract` rewrites it.\n\
         \n\
         /** The most items one page of any listing holds (the engine's `MAX_LIMIT`). */\n\
         export const MAX_LIMIT = {};\n\
         \n\
         /** The most rows one action on rows takes; the engine refuses more, naming the count \
         (`MAX_ACTION_ROWS`). */\n\
         export const MAX_ACTION_ROWS = {};\n\
         \n\
         /** The most values one grid highlights (`GridState.highlight`); the engine refuses \
         more (`MAX_HIGHLIGHTS`). */\n\
         export const MAX_HIGHLIGHTS = {};\n\
         \n\
         /** The most rows a find counts in one relation before it answers a note in place of \
         its hits (`FIND_BREAKDOWN_CAP`). */\n\
         export const FIND_BREAKDOWN_CAP = {};\n\
         \n\
         /** The relations of traces, whose rows are read from event records and are none \
         themselves (`TRACE_RELATIONS`). */\n\
         export const TRACE_RELATIONS: readonly string[] = {:?};\n\
         \n\
         /** The relation of event records (`EVENT_RELATION`). */\n\
         export const EVENT_RELATION = {:?};\n",
        oxl_engine::MAX_LIMIT,
        oxl_engine::MAX_ACTION_ROWS,
        oxl_engine::MAX_HIGHLIGHTS,
        oxl_engine::FIND_BREAKDOWN_CAP,
        oxl_engine::TRACE_RELATIONS,
        oxl_engine::EVENT_RELATION
    )
}

/// `commands.ts`: the names, arguments, results and events.
fn commands_ts(
    sigs: &[Signature],
    events: &[(&str, String)],
    error: &str,
    found: &BTreeMap<String, Found>,
) -> String {
    let mut out = String::new();
    out.push_str(
        "// Generated by oxl-app (src/contract.rs) from the Rust types. Do not edit:\n\
         // `OXL_WRITE_CONTRACT=1 cargo test -p oxl-app --test contract` rewrites it.\n",
    );
    for f in found.values() {
        let path = f.path.with_extension("");
        let path = path
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/");
        let _ = writeln!(out, "import type {{ {} }} from \"./{path}\";", f.ident);
    }

    out.push_str("\n/** Every command the app answers, in the contract's order. */\n");
    out.push_str("export const COMMANDS = [\n");
    for s in sigs {
        let _ = writeln!(out, "  \"{}\",", s.name);
    }
    out.push_str("] as const;\n\nexport type Command = (typeof COMMANDS)[number];\n");

    out.push_str(
        "\n/**\n * What each command takes, as `invoke` takes it. Every read takes `queryId`\n \
         * (the window's id for the query, which `query_cancel` names) and `slot`\n \
         * (what it fills on screen: a newer query on the slot supersedes it).\n \
         * An argument marked `?` may be left out.\n */\n",
    );
    out.push_str("export type CommandArgs = {\n");
    for s in sigs {
        if s.args.is_empty() {
            let _ = writeln!(out, "  {}: Record<string, never>;", s.name);
            continue;
        }
        let args: Vec<String> = s
            .args
            .iter()
            .map(|a| format!("{}{}: {}", a.name, if a.optional { "?" } else { "" }, a.ts))
            .collect();
        let _ = writeln!(out, "  {}: {{ {} }};", s.name, args.join("; "));
    }
    out.push_str("};\n");

    let _ = write!(
        out,
        "\n/**\n * What each command answers. A command that fails rejects with a\n * `{error}`: \
         `code` is what to branch on (`no_case`, `busy`, `superseded`,\n * `interrupted`, \
         and the engine's `not_found`, `invalid`, `refused`...).\n */\n"
    );
    out.push_str("export type CommandResult = {\n");
    for s in sigs {
        let _ = writeln!(out, "  {}: {};", s.name, s.result);
    }
    out.push_str("};\n");

    out.push_str("\n/** Every event the app sends the window. */\nexport const EVENTS = [\n");
    for (name, _) in events {
        let _ = writeln!(out, "  \"{name}\",");
    }
    out.push_str("] as const;\n\nexport type AppEvent = (typeof EVENTS)[number];\n");
    out.push_str("\n/** What each event carries. */\nexport type EventPayload = {\n");
    for (name, ts) in events {
        let _ = writeln!(out, "  \"{name}\": {ts};");
    }
    out.push_str("};\n\n/** What a failed command rejects with. */\n");
    let _ = writeln!(out, "export type CommandError = {error};");
    out
}
