//! The Overview's data (ruling Q13): a card per host, and the coverage
//! table of every relation against every host.
//!
//! **The case's hosts** are those with active rows in a relation and those
//! a loaded run's `run_manifest.json` lists, a manifest's spelling folded
//! onto the data's when the two differ only in ASCII case. A loose file
//! loaded without a host adds none: its rows are the coverage table's
//! loose-file column.
//!
//! **A manifest is decoded once, as the checks decode it.** The tool
//! entries come from the block `09-tool_failed.sql` and `10-tool_empty.sql`
//! share (`notebook::manifest_tools`), so an entry for a host and tool
//! counts until a later run's manifest lists the same tool for the same
//! host (ruling R-5e), here as in Needs attention. A tool is `failed` by
//! the `tool_failed` check's own rule: it has an error, or it failed on
//! some input and wrote no record. An external tool (`hosts[].external_tools`)
//! failed when it was launched and exited non-zero or left an `error`; that
//! makes a host `Partial` only in a run the suite judged partial
//! (`final_exit_status` 5, ruling P17), since external tools do not change
//! the suite's exit code.
//!
//! **Coverage reads each relation once** (`query::in_order`, several at a
//! time), through the grid's own scope, so a cell's count is the count the
//! grid shows for that host. A cell is, in this order:
//!
//! - `rows` when the host has rows in the relation's view;
//! - `failed` when the latest manifest entry for the relation's tool on
//!   that host failed;
//! - `none` when that entry wrote nothing here, or the host has an active
//!   dataset of the relation with no rows: the tool ran and wrote nothing;
//! - `not_run` (shown `—`) otherwise: the host's runs did not run the tool.
//!
//! An IISTriage `--detections-only` run writes the detections and none of
//! the requests, so its entry answers for the detection relations alone: a
//! host with no other IISTriage entry is `not_run` in `iistriage_access` and
//! `iistriage_httperr`. It does not replace a full run's entry, which goes
//! on answering for the requests.
//!
//! The detection relations are answered by the host's last run whose rules
//! read a log (`load::detections::last_outcomes`), as the `web_detections`
//! check is: a host run with `--no-detect`, or without IIS logs, is
//! `not_run` there although IISTriage ran.
//!
//! A tool the manifests list that no relation of the case comes from (it
//! wrote nothing, or failed, or its dataset was not loaded) is a row of
//! `Coverage::tools`, so a failed tool is never left out for having no
//! data.
//!
//! **Only what the view has counts.** Superseded and removed sources leave
//! a relation's view, and with them the columns only they had: `typed`
//! counts the typed columns the view has, not every one the catalog lists,
//! and a primary time whose typed column the view lacks is no primary
//! time.
//!
//! **Times follow the display zone.** Every UTC time carries a `*_shown`
//! text on `zone`'s clock (`view::instant_shown`, as findings and entries
//! show theirs); a time whose column is not UTC (`?tz`) is shown as
//! written, and its `time_semantics` says so. A UTC time also carries its
//! microseconds since the epoch, so the front end places a span bar
//! without reading a date. A time that is not UTC has none (ruling R-7c):
//! it has no known instant, so it has no place on the shared axis and does
//! not stretch it; its row shows its text, `?tz`, and no bar.
//!
//! **A trace covers no log.** The relations of traces (`RelationInfo::is_trace`)
//! are listed with their rows and times like any other, but their rows are
//! read from event records and are none themselves: they have no span bar
//! and do not stretch the axis.
//!
//! **Reads are bounded, not paged (ruling R-7b).** `host_cards` returns at
//! most `MAX_LIMIT` cards; `coverage` at most `MAX_LIMIT` hosts, relations
//! and tools. Each says whether it was cut and how many there were. Each
//! is counted first and only the kept ones are built: the hosts by one
//! statement over the datasets and manifests, the relations by name
//! (`query::subjects_first`), the tools by one statement over the
//! manifests. The datasets, manifest entries, tool entries and host records
//! read beside them are those of the kept hosts (and the loose files), and
//! each relation's statement returns at most one row per kept host and one
//! for the rest.
//!
//! **Cancel reaches a running read.** Each relation's statement runs under
//! the SQL path's watchdog on its own worker connection
//! (`query::interruptible`), which interrupts it once `cancel` is set. A
//! test sees that from inside the statement: `coverage_tested` gives each
//! statement a function to call as DuckDB executes it, the test holds the
//! statement there, cancels, and hears that DuckDB's interrupt ended it.

use crate::case::Case;
use crate::catalog::{self, RelationInfo, RelationKind, TimeSemantics};
use crate::error::{EngineError, Result};
use crate::load::conversion_counts;
use crate::load::detections::{last_outcomes, Outcome, DETECTIONS, DETECTIONS_SUMMARY};
use crate::notebook::manifest_tools;
use crate::query::{
    as_count, check_zone, in_order, interruptible, is_interrupt, read_mark, scope_of,
    subjects_first, typed_primary_time, GridQuery, MarkState, Scope, Subject, ISO_FORMAT,
    MAX_LIMIT, ROW_ALIAS,
};
use crate::record::{has_records, host_fold_sql, host_key, marks_relation};
use crate::time::parse_utc_text;
use crate::view::instant_shown;
use duckdb::types::Value as SqlValue;
use duckdb::{params_from_iter, Connection};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use triage_core::output::duckdb::sql::quote_ident;

/// A host's marked rows in the relations' views, by mark.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct HostMarks {
    pub suspicious: u64,
    pub malicious: u64,
    pub malicious_flagged: u64,
    pub agent_malicious: u64,
}

/// How completely a host was collected, tagged with its `kind`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RunState {
    /// Its run's manifest lists it, and no tool of its failed.
    Complete,
    /// These tools failed on it, by name, sorted: each the latest entry
    /// for that tool and host in any loaded run's manifest (R-5e). An
    /// external tool (Hayabusa, Takajo) is named by its `--skip` key and
    /// counts only in a run whose `final_exit_status` is 5 (ruling P17).
    Partial { failed: Vec<String> },
    /// Its rows are loose files loaded for it; no run holds it.
    Loose,
    /// Only a trace names it: no run and no loose file holds it, so nothing
    /// says it was collected.
    Trace,
    /// Its run was loaded without a `run_manifest.json` that lists it, so
    /// whether a tool failed is not known.
    Unchecked,
}

/// One host's card.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct HostCard {
    pub host: String,
    /// From the latest loaded manifest that lists the host (`hosts[].os`).
    pub os: Option<String>,
    /// Its Hosts sheet record's role; `None` with no record or no role.
    pub role: Option<String>,
    /// From the same manifest entry as `os` (`hosts[].collection`).
    pub collection: Option<String>,
    /// When its run started (the manifest's `started_utc`), as UTC text
    /// with six fractional digits when it is in that form, else as written;
    /// `None` when its run has no manifest.
    pub collected_at: Option<String>,
    /// `collected_at` on the display zone's clock.
    pub collected_at_shown: Option<String>,
    /// The host's own zone, from its registry (`host_zones`): the IANA name,
    /// or the Windows name when CLDR maps none.
    pub host_zone: Option<String>,
    /// Relations with active rows of the host.
    pub datasets: u32,
    /// Its active rows, over every relation.
    pub rows: u64,
    /// Its run: the latest loaded run holding active rows of the host;
    /// when no run holds any, the latest run that lists it in its manifest
    /// or loaded a dataset of it with no rows. `None` for a loose host.
    pub run_id: Option<String>,
    pub run_state: RunState,
    pub marks: HostMarks,
}

/// One host's cell of the coverage table, tagged with its `kind`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HostCell {
    /// The host's rows in the relation's view; on a `ToolRow`, the records
    /// the manifest says the tool wrote, which the case holds no relation
    /// of.
    Rows { rows: u64 },
    /// The tool ran and wrote nothing.
    None,
    /// The tool failed.
    Failed,
    /// The host's runs did not run the tool; shown `—`.
    NotRun,
}

/// One relation's row of the coverage table.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct CoverageRow {
    pub relation: String,
    /// The tool that wrote it; `None` for a loose file.
    pub tool: Option<String>,
    pub kind: RelationKind,
    /// One per `Coverage::hosts`, in that order.
    pub cells: Vec<HostCell>,
    /// The loose-file column: rows with no host, a loose file's loaded
    /// without one.
    pub loose: HostCell,
    /// The earliest and latest primary time among its rows, as UTC text
    /// (`YYYY-MM-DDTHH:MM:SS.ffffffZ`; as written for a `?tz` column);
    /// `None` without a primary time or a row that has one.
    pub earliest: Option<String>,
    pub latest: Option<String>,
    /// `earliest` and `latest` on the display zone's clock, or as written
    /// when `time_semantics` is not `utc`.
    pub earliest_shown: Option<String>,
    pub latest_shown: Option<String>,
    /// `earliest` and `latest` as microseconds since the epoch, where the
    /// span bar sits on the axis; `None` when `time_semantics` is not `utc`
    /// (ruling R-7c): a time with no known offset has no bar. `None` too
    /// for a relation of traces, which covers no log.
    pub earliest_us: Option<i64>,
    pub latest_us: Option<i64>,
    /// How the primary time is zoned; anything but `utc` is shown `?tz`.
    /// `None` without a primary time.
    #[cfg_attr(feature = "ts", ts(as = "Option<crate::ts::TimeSemanticsTs>"))]
    pub time_semantics: Option<TimeSemantics>,
    /// The column the times are read from; `None` when the relation has
    /// no typed time ("no typed time · pick one to type it").
    pub primary_time: Option<String>,
    /// Typed columns its view has.
    pub typed: u32,
    /// Cells of those columns whose text did not convert
    /// (`ox.conversion_count`, active datasets only).
    pub conversion_failures: u64,
}

/// A tool the loaded manifests list that no relation of the case comes
/// from, and what each host's latest entry for it says.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct ToolRow {
    pub tool: String,
    /// One per `Coverage::hosts`, in that order.
    pub cells: Vec<HostCell>,
}

/// The host cards, at most `MAX_LIMIT` (ruling R-7b).
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct HostCards {
    /// The first hosts, sorted.
    pub cards: Vec<HostCard>,
    /// The case's hosts, all of them.
    pub total: u64,
    /// `cards` holds fewer than `total`.
    pub truncated: bool,
}

/// The coverage table, at most `MAX_LIMIT` hosts, relations and tools
/// (ruling R-7b).
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct Coverage {
    /// The first of the case's hosts, sorted: the cell columns, before the
    /// loose-file column.
    pub hosts: Vec<String>,
    /// The case's hosts, all of them.
    pub hosts_total: u64,
    /// `hosts` holds fewer than `hosts_total`.
    pub hosts_truncated: bool,
    /// The case's relations, all of them.
    pub relations_total: u64,
    /// `rows` holds fewer than `relations_total`.
    pub relations_truncated: bool,
    /// The manifest's tools without a relation, all of them.
    pub tools_total: u64,
    /// `tools` holds fewer than `tools_total`.
    pub tools_truncated: bool,
    /// The span bars' shared axis: the earliest `earliest` and the latest
    /// `latest` of any row with a UTC time, with their shown texts and
    /// microseconds; a `?tz` row counts for neither end (ruling R-7c), nor
    /// does a relation of traces.
    pub axis_from: Option<String>,
    pub axis_to: Option<String>,
    pub axis_from_shown: Option<String>,
    pub axis_to_shown: Option<String>,
    pub axis_from_us: Option<i64>,
    pub axis_to_us: Option<i64>,
    /// One per relation, by name: the first `MAX_LIMIT`.
    pub rows: Vec<CoverageRow>,
    /// The manifest's tools without a relation, by name: the first
    /// `MAX_LIMIT`.
    pub tools: Vec<ToolRow>,
}

/// How much one call returns: `MAX_LIMIT` outside tests.
fn limit() -> usize {
    usize::try_from(MAX_LIMIT).unwrap_or(usize::MAX)
}

/// A card for each of the case's first `MAX_LIMIT` hosts, sorted by host,
/// its times shown in `zone`. `Invalid` for a zone this build does not
/// know.
pub fn host_cards(case: &Case, zone: &str) -> Result<HostCards> {
    cards_within(case, zone, limit())
}

/// `host_cards` with at most `limit` cards in place of `MAX_LIMIT`: a test
/// cuts a small case. Built only with `test-support`.
#[cfg(feature = "test-support")]
pub fn host_cards_within(case: &Case, zone: &str, limit: usize) -> Result<HostCards> {
    cards_within(case, zone, limit)
}

fn cards_within(case: &Case, zone: &str, limit: usize) -> Result<HostCards> {
    check_zone(zone)?;
    let facts = Facts::read(case, limit)?;
    let (total, truncated) = (facts.hosts_total, facts.hosts_truncated);
    let marks = host_marks(case, &facts.hosts)?;
    let roles = roles(case, &facts.hosts)?;
    let zones = host_zones(case)?;
    let mut cards = Vec::new();
    for host in &facts.hosts {
        let mine: Vec<&Dataset> = facts
            .datasets
            .iter()
            .filter(|d| d.host.as_deref() == Some(host.as_str()))
            .collect();
        let with_rows: BTreeSet<&str> = mine
            .iter()
            .filter(|d| d.rows > 0)
            .map(|d| d.relation.as_str())
            .collect();
        let rows = mine.iter().map(|d| as_count(d.rows)).sum();
        let listed: Vec<&ManifestHost> = facts
            .manifest_hosts
            .iter()
            .filter(|m| m.host == *host)
            .collect();
        // The latest run with active rows of the host. With none, the
        // latest run that knows it at all: its manifest lists it, or it
        // loaded a dataset of it that has no rows.
        let run = mine
            .iter()
            .filter(|d| d.run && d.rows > 0)
            .max_by_key(|d| d.source_id)
            .map(|d| (d.source_id, d.run_id.clone()))
            .or_else(|| {
                let empty = mine
                    .iter()
                    .filter(|d| d.run)
                    .map(|d| (d.source_id, d.run_id.clone()));
                let listed = listed.iter().map(|m| (m.source_id, m.run_id.clone()));
                empty.chain(listed).max_by_key(|(source, _)| *source)
            });
        let entry = run
            .as_ref()
            .and_then(|(source, _)| listed.iter().find(|m| m.source_id == *source).copied());
        let latest = listed.iter().max_by_key(|m| m.source_id);
        let collected_at = entry
            .and_then(|m| m.started.as_deref())
            .map(|t| parse_utc_text(t).unwrap_or_else(|| t.to_string()));
        let failed: BTreeSet<&str> = facts
            .tools
            .iter()
            .filter(|t| t.host == *host && t.failed)
            .map(|t| t.tool.as_str())
            .chain(
                facts
                    .external_failed
                    .iter()
                    .filter(|(h, _)| h == host)
                    .map(|(_, tool)| tool.as_str()),
            )
            .collect();
        let run_state = if !failed.is_empty() {
            RunState::Partial {
                failed: failed.into_iter().map(str::to_string).collect(),
            }
        } else if run.is_none() {
            // A host with no active dataset has no trace either.
            if !mine.is_empty() && mine.iter().all(|d| d.trace) {
                RunState::Trace
            } else {
                RunState::Loose
            }
        } else if entry.is_some() {
            RunState::Complete
        } else {
            RunState::Unchecked
        };
        cards.push(HostCard {
            host: host.clone(),
            os: latest.and_then(|m| m.os.clone()),
            role: roles.get(&host_key(host)).cloned(),
            collection: latest.and_then(|m| m.collection.clone()),
            collected_at_shown: collected_at
                .as_deref()
                .map(|t| instant_shown(t, zone, true)),
            collected_at,
            host_zone: zones.get(host).cloned(),
            datasets: u32::try_from(with_rows.len()).unwrap_or(u32::MAX),
            rows,
            run_id: run.and_then(|(_, id)| id),
            run_state,
            marks: marks.get(host).copied().unwrap_or_default(),
        });
    }
    Ok(HostCards {
        cards,
        total,
        truncated,
    })
}

/// The coverage table of `case`, its times shown in `zone`: one statement
/// per relation, several at a time. `cancel` is read before each relation
/// is read and after each is done; once it is set the call stops with
/// `Invalid` "cancelled". `Invalid` for a zone this build does not know.
pub fn coverage(case: &Case, zone: &str, cancel: &AtomicBool) -> Result<Coverage> {
    coverage_within(case, zone, cancel, limit(), None)
}

/// What `coverage_tested`'s hook hears of one relation's statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanEvent {
    /// DuckDB is executing it: heard from inside the statement, on the
    /// thread of DuckDB's that works through it, once for each batch of
    /// rows. That thread goes no further until the hook returns, so a hook
    /// that waits holds the statement in the middle of its run.
    Running,
    /// It ended with DuckDB's own interrupt error: the watchdog stopped it
    /// while it ran, not a check of the flag before or after it. Heard on
    /// the worker's thread.
    Interrupted,
}

/// The test hook `coverage_within` and a held scan call with each
/// `ScanEvent`.
pub(crate) type ScanHook = dyn Fn(ScanEvent) + Send + Sync;

/// The scalar function a held scan calls on every batch of its rows
/// (`held`). Only the test-support readers (`coverage_tested`,
/// `find_row_ids_tested`) register it, so no other statement can name it.
pub(crate) const HELD_FN: &str = "ox_scan_held";

/// `coverage` with at most `limit` hosts, relations and tools in place of
/// `MAX_LIMIT`. With `hook`, each relation's statement is a held scan: it
/// is joined to a range no machine finishes, and calls `hook` with
/// `ScanEvent::Running` from inside DuckDB on every batch of rows, so it
/// runs until something stops it. A test's hook waits there, the test
/// cancels while the statement is held in the middle of its run, and the
/// hook hears `ScanEvent::Interrupted` when DuckDB's interrupt, not a check
/// of the flag, ended it. A held scan nothing interrupted fails
/// `held::LIMIT` after the hook first returned rather than run on. The
/// function the scans call stays registered on the case's database while
/// it is open; a later call's hook takes the place of this one. Built only
/// with `test-support`.
#[cfg(feature = "test-support")]
pub fn coverage_tested(
    case: &Case,
    zone: &str,
    cancel: &AtomicBool,
    limit: usize,
    hook: Option<std::sync::Arc<ScanHook>>,
) -> Result<Coverage> {
    if let Some(hook) = &hook {
        held::register(case.conn(), std::sync::Arc::clone(hook))?;
    }
    coverage_within(case, zone, cancel, limit, hook.as_deref())
}

/// Register `ox_scan_held(BIGINT) -> BOOLEAN` on `case`'s database, for a
/// test's own statement to call: every connection to the database (a clone
/// made before or after, and the one `query_sql_on` makes) can then name
/// it, and each call tells `hook` `ScanEvent::Running` from inside DuckDB
/// and answers NULL. A slow scalar: a test that selects it over a range no
/// machine finishes hears when its statement is executing, and the
/// statement runs until it is interrupted (failing `held::LIMIT` after the
/// hook first returned otherwise). A later registration's hook takes the
/// place of this one. Built only with `test-support`.
#[cfg(feature = "test-support")]
pub fn register_held_scan(
    case: &Case,
    hook: std::sync::Arc<dyn Fn(ScanEvent) + Send + Sync>,
) -> Result<()> {
    held::register(case.conn(), hook)
}

/// The function a held scan calls from inside its statement, so a test
/// hears that DuckDB is executing the statement and can hold it there.
#[cfg(feature = "test-support")]
pub(crate) mod held {
    use super::{ScanEvent, ScanHook, HELD_FN};
    use crate::error::Result;
    use duckdb::core::{DataChunkHandle, LogicalTypeId};
    use duckdb::vscalar::{ScalarFunctionSignature, VScalar};
    use duckdb::vtab::arrow::WritableVector;
    use duckdb::Connection;
    use std::sync::{Arc, OnceLock};
    use std::time::{Duration, Instant};

    /// How long a held scan may run on after its hook first returned. A
    /// cancelled scan is interrupted within moments; one that nothing
    /// interrupts would otherwise run for hours, so it fails instead and
    /// the test that waited for the interrupt ends red.
    pub(super) const LIMIT: Duration = Duration::from_secs(30);

    /// What every call of the function shares.
    #[derive(Clone)]
    struct State {
        hook: Arc<ScanHook>,
        /// When the hook first returned.
        resumed: Arc<OnceLock<Instant>>,
    }

    /// `ox_scan_held(BIGINT) -> BOOLEAN`: tells the hook the statement is
    /// running, and answers NULL for every row.
    struct Held;

    impl VScalar for Held {
        type State = State;

        fn invoke(
            state: &State,
            input: &mut DataChunkHandle,
            output: &mut dyn WritableVector,
        ) -> std::result::Result<(), Box<dyn std::error::Error>> {
            (state.hook)(ScanEvent::Running);
            if state.resumed.get_or_init(Instant::now).elapsed() > LIMIT {
                return Err(format!(
                    "{HELD_FN}: the scan was not interrupted within {} s of its hook's return",
                    LIMIT.as_secs()
                )
                .into());
            }
            let mut rows = output.flat_vector();
            for row in 0..input.len() {
                rows.set_null(row);
            }
            Ok(())
        }

        fn signatures() -> Vec<ScalarFunctionSignature> {
            vec![ScalarFunctionSignature::exact(
                vec![LogicalTypeId::Bigint.into()],
                LogicalTypeId::Boolean.into(),
            )]
        }

        /// It is called for what it does, not for its value: DuckDB must
        /// not fold or cache it.
        fn volatile() -> bool {
            true
        }
    }

    /// Register the function on `conn`'s database, every connection to
    /// which (a fan worker's too) can then call it; its calls go to `hook`.
    pub(crate) fn register(conn: &Connection, hook: Arc<ScanHook>) -> Result<()> {
        let state = State {
            hook,
            resumed: Arc::new(OnceLock::new()),
        };
        Ok(conn.register_scalar_function_with_state::<Held>(HELD_FN, &state)?)
    }
}

/// `coverage`; `hook`, the test hook of `coverage_tested`, is `None`
/// outside tests.
fn coverage_within(
    case: &Case,
    zone: &str,
    cancel: &AtomicBool,
    limit: usize,
    hook: Option<&ScanHook>,
) -> Result<Coverage> {
    check_zone(zone)?;
    let stopped = || cancel.load(Ordering::SeqCst);
    if stopped() {
        return Err(cancelled());
    }
    let facts = Facts::read(case, limit)?;
    let (hosts_total, hosts_truncated) = (facts.hosts_total, facts.hosts_truncated);
    let mut failures: BTreeMap<String, u64> = BTreeMap::new();
    for c in conversion_counts(case)? {
        *failures.entry(c.relation).or_default() += c.failures;
    }
    let (subjects, relations_total) = subjects_first(case, limit)?;
    let relations_truncated = relations_total > subjects.len() as u64;
    let (names, tools_total) = tool_names(case.conn(), limit)?;
    let tools_truncated = tools_total > names.len() as u64;
    let tools = tool_rows(&facts, names);
    let kept = hosts_truncated.then_some(facts.hosts.as_slice());
    let reads = subjects
        .iter()
        .map(|subject| scan_read(case, subject, kept, hook.is_some()))
        .collect::<Result<Vec<_>>>()?;
    let mut rows = Vec::new();
    let finished = in_order(
        case.conn(),
        &reads,
        |conn, read| {
            if stopped() {
                return Err(cancelled());
            }
            interruptible(conn, cancel, || {
                let scanned = scan(conn, read);
                if let (Some(hook), Err(EngineError::Db(e))) = (hook, &scanned) {
                    if is_interrupt(e) {
                        hook(ScanEvent::Interrupted);
                    }
                }
                scanned
            })
        },
        |read, scanned| {
            let subject = read.subject;
            rows.push(coverage_row(
                subject,
                &scanned,
                &facts,
                zone,
                failures.get(&subject.relation.name).copied().unwrap_or(0),
            ));
            !stopped()
        },
    )?;
    if !finished {
        return Err(cancelled());
    }
    let from = rows
        .iter()
        .filter_map(|r| Some((r.earliest_us?, r)))
        .min_by_key(|(us, _)| *us)
        .map(|(_, r)| r);
    let to = rows
        .iter()
        .filter_map(|r| Some((r.latest_us?, r)))
        .max_by_key(|(us, _)| *us)
        .map(|(_, r)| r);
    Ok(Coverage {
        hosts: facts.hosts.clone(),
        hosts_total,
        hosts_truncated,
        relations_total,
        relations_truncated,
        tools_total,
        tools_truncated,
        axis_from: from.and_then(|r| r.earliest.clone()),
        axis_to: to.and_then(|r| r.latest.clone()),
        axis_from_shown: from.and_then(|r| r.earliest_shown.clone()),
        axis_to_shown: to.and_then(|r| r.latest_shown.clone()),
        axis_from_us: from.and_then(|r| r.earliest_us),
        axis_to_us: to.and_then(|r| r.latest_us),
        rows,
        tools,
    })
}

/// What a stopped coverage call answers, as a stopped SQL call does.
fn cancelled() -> EngineError {
    EngineError::Invalid("cancelled".to_string())
}

/// One active dataset: a relation's rows of one host from one source.
struct Dataset {
    source_id: i64,
    /// Its source is a run, not a loose file or a trace.
    run: bool,
    /// Its source is a trace.
    trace: bool,
    run_id: Option<String>,
    relation: String,
    /// As the case's hosts spell it; `None` for a loose file without one.
    host: Option<String>,
    rows: i64,
}

/// One host entry of a loaded run's manifest.
struct ManifestHost {
    source_id: i64,
    run_id: Option<String>,
    started: Option<String>,
    host: String,
    os: Option<String>,
    collection: Option<String>,
}

/// One tool entry of a loaded manifest that still reports (R-5e).
struct ToolEntry {
    host: String,
    tool: String,
    failed: bool,
    records: Option<i64>,
    /// An IISTriage `--detections-only` run's: it says nothing of the
    /// requests (`Facts::ended`).
    detections_only: bool,
}

/// What both calls read about the case besides the relations' rows, for
/// the kept hosts.
struct Facts {
    /// The first hosts of the case, sorted.
    hosts: Vec<String>,
    /// The case's hosts, all of them.
    hosts_total: u64,
    hosts_truncated: bool,
    datasets: Vec<Dataset>,
    manifest_hosts: Vec<ManifestHost>,
    tools: Vec<ToolEntry>,
    /// How the detection rules ended on each kept host an IISTriage run says
    /// so of.
    detections: Vec<(String, Outcome)>,
    /// The external tools that failed on a kept host in a run the suite
    /// judged partial (ruling P17), as (host, tool key), sorted.
    external_failed: Vec<(String, String)>,
}

impl Facts {
    /// The first `limit` hosts, counted first, and the datasets, manifest
    /// host entries and tool entries of those hosts alone (the datasets of
    /// no host, the loose files', too).
    fn read(case: &Case, limit: usize) -> Result<Facts> {
        let conn = case.conn();
        let block = manifest_tools()?;
        let (hosts, hosts_total) = first_hosts(conn, block, limit)?;
        let mut datasets = active_datasets(conn, &hosts)?;
        let mut manifest_hosts = read_manifest_hosts(conn, block, &hosts)?;
        let mut tools = read_tools(conn, block, &hosts)?;
        let mut external = read_external(conn, block, &hosts)?;
        // Every reader matched the kept names ASCII case ignored; each
        // name is spelled as the host list spells it.
        for m in &mut manifest_hosts {
            m.host = spelled(&hosts, &m.host);
        }
        for t in &mut tools {
            t.host = spelled(&hosts, &t.host);
        }
        for e in &mut external {
            e.host = spelled(&hosts, &e.host);
        }
        let external_failed = external_failures(&external);
        let detections = last_outcomes(conn, None)?
            .into_iter()
            .map(|(host, outcome)| (spelled(&hosts, &host), outcome))
            .filter(|(host, _)| hosts.contains(host))
            .collect();
        for d in &mut datasets {
            if let Some(h) = &d.host {
                d.host = Some(spelled(&hosts, h));
            }
        }
        Ok(Facts {
            hosts_truncated: hosts_total > hosts.len() as u64,
            hosts,
            hosts_total,
            datasets,
            manifest_hosts,
            tools,
            detections,
            external_failed,
        })
    }

    /// The still-reporting entries for `tool` (ASCII case ignored) on
    /// `host`.
    fn entries<'a>(&'a self, host: &'a str, tool: &'a str) -> impl Iterator<Item = &'a ToolEntry> {
        self.tools
            .iter()
            .filter(move |t| t.host == host && t.tool.eq_ignore_ascii_case(tool))
    }

    /// How `relation`'s tool ended on `host`: whether it failed, `None` when
    /// nothing says it ran. A detection relation is answered by the last run
    /// whose rules read a log, as the `web_detections` check is; any other
    /// by the entries still reporting, less a detections-only run's, which
    /// wrote nothing else.
    fn ended(&self, relation: &RelationInfo, host: &str) -> Option<bool> {
        if [DETECTIONS, DETECTIONS_SUMMARY].contains(&relation.name.as_str()) {
            let (_, outcome) = self.detections.iter().find(|(h, _)| h == host)?;
            return match outcome {
                Outcome::NoLogs => None,
                Outcome::NoHits | Outcome::Hits => Some(false),
                Outcome::Failed => Some(true),
            };
        }
        self.entries(host, relation.tool.as_deref()?)
            .filter(|e| !e.detections_only)
            .map(|e| e.failed)
            .reduce(|a, b| a || b)
    }

    /// Whether `host` (`None`: no host) has an active dataset of `relation`.
    fn has_dataset(&self, relation: &str, host: Option<&str>) -> bool {
        self.datasets
            .iter()
            .any(|d| d.relation == relation && d.host.as_deref() == host)
    }
}

/// `name` as `hosts` spells it: itself when it is one of them, else the
/// first that differs from it only in ASCII case, else itself.
fn spelled(hosts: &[String], name: &str) -> String {
    if hosts.iter().any(|k| k == name) {
        return name.to_string();
    }
    hosts
        .iter()
        .find(|k| k.eq_ignore_ascii_case(name))
        .cloned()
        .unwrap_or_else(|| name.to_string())
}

/// `<column>` folded as a host name is (`host_fold_sql`) `IN (?, …)` over
/// `hosts`' keys, with its values:
/// `FALSE` for no host.
fn host_in(column: &str, hosts: &[String]) -> (String, Vec<SqlValue>) {
    if hosts.is_empty() {
        return ("FALSE".into(), Vec::new());
    }
    let slots = vec!["?"; hosts.len()].join(", ");
    (
        format!("{} IN ({slots})", host_fold_sql(column)),
        hosts.iter().map(|h| SqlValue::Text(host_key(h))).collect(),
    )
}

/// The first `limit` of the case's hosts, sorted, and how many it has, in
/// one statement: the hosts with active datasets, and those a loaded
/// manifest lists (decoded by the checks' block) that differ from every one
/// of them by more than ASCII case.
fn first_hosts(conn: &Connection, block: &str, limit: usize) -> Result<(Vec<String>, u64)> {
    let sql = format!(
        // A newline before the comma: the block ends on a comment line.
        "{block}\n, \
         ox_data AS (SELECT DISTINCT d.host FROM ox.source_dataset d \
                     JOIN ox.source s ON s.id = d.source_id \
                     WHERE d.active AND NOT s.removed AND d.host IS NOT NULL), \
         ox_listed AS (SELECT DISTINCT host_doc ->> 'host' AS host FROM h), \
         ox_named AS (SELECT host FROM ox_data \
                      UNION SELECT l.host FROM ox_listed l \
                      WHERE l.host IS NOT NULL AND NOT EXISTS \
                            (SELECT 1 FROM ox_data x WHERE {data} = {listed})) \
         SELECT host AS ox_v FROM ox_named",
        data = host_fold_sql("x.host"),
        listed = host_fold_sql("l.host"),
    );
    first_counted(conn, &sql, limit)
}

/// The first `limit` values of `sql`'s one column `ox_v`, sorted, and how
/// many it has, in one statement: the count is a window over every row,
/// taken before the `LIMIT`, so only the kept rows are read back.
fn first_counted(conn: &Connection, sql: &str, limit: usize) -> Result<(Vec<String>, u64)> {
    // One row at least, which carries the count when `limit` is 0.
    let cap = i64::try_from(limit.max(1)).unwrap_or(i64::MAX);
    let mut stmt = conn.prepare(&format!(
        "SELECT ox_v, count(*) OVER () FROM ({sql}\n) WHERE ox_v IS NOT NULL \
         ORDER BY ox_v LIMIT ?"
    ))?;
    let rows = stmt.query_map([cap], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
    let mut values = Vec::new();
    let mut total = 0;
    for row in rows {
        let (value, all) = row?;
        total = all;
        if values.len() < limit {
            values.push(value);
        }
    }
    Ok((values, as_count(total)))
}

/// The active datasets of `hosts` (ASCII case ignored) and of no host.
fn active_datasets(conn: &Connection, hosts: &[String]) -> Result<Vec<Dataset>> {
    let (kept, params) = host_in("d.host", hosts);
    let mut stmt = conn.prepare(&format!(
        "SELECT d.source_id, s.kind = 'run', s.kind = 'trace', s.run_id, d.relation, d.host, d.rows \
         FROM ox.source_dataset d JOIN ox.source s ON s.id = d.source_id \
         WHERE d.active AND NOT s.removed AND (d.host IS NULL OR {kept}) \
         ORDER BY d.source_id, d.relation, d.host"
    ))?;
    let rows = stmt.query_map(params_from_iter(&params), |r| {
        Ok(Dataset {
            source_id: r.get(0)?,
            run: r.get(1)?,
            trace: r.get(2)?,
            run_id: r.get(3)?,
            relation: r.get(4)?,
            host: r.get(5)?,
            rows: r.get(6)?,
        })
    })?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

/// The host entries of `hosts` (ASCII case ignored) in every loaded manifest,
/// decoded by the checks' block.
fn read_manifest_hosts(
    conn: &Connection,
    block: &str,
    hosts: &[String],
) -> Result<Vec<ManifestHost>> {
    let (kept, params) = host_in("h.host_doc ->> 'host'", hosts);
    let sql = format!(
        "{block}\nSELECT h.source_id, h.run_id, m.doc ->> 'started_utc', h.host_doc ->> 'host', \
                h.host_doc ->> 'os', h.host_doc ->> 'collection' \
         FROM h JOIN m ON m.source_id = h.source_id \
         WHERE (h.host_doc ->> 'host') IS NOT NULL AND {kept} ORDER BY h.source_id"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params_from_iter(&params), |r| {
        Ok(ManifestHost {
            source_id: r.get(0)?,
            run_id: r.get(1)?,
            started: r.get(2)?,
            host: r.get(3)?,
            os: r.get(4)?,
            collection: r.get(5)?,
        })
    })?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

/// The tool entries of `hosts` (ASCII case ignored) that still report, decoded
/// by the checks' block, with `tool_failed`'s rule for a failure.
fn read_tools(conn: &Connection, block: &str, hosts: &[String]) -> Result<Vec<ToolEntry>> {
    let (kept, params) = host_in("host", hosts);
    let sql = format!(
        "{block}\nSELECT host, tool, \
                coalesce(error IS NOT NULL OR (failed > 0 AND records = 0), false), records, \
                detections_only \
         FROM tools WHERE host IS NOT NULL AND tool IS NOT NULL AND {kept} \
         ORDER BY host, tool, source_id"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params_from_iter(&params), |r| {
        Ok(ToolEntry {
            host: r.get(0)?,
            tool: r.get(1)?,
            failed: r.get(2)?,
            records: r.get(3)?,
            detections_only: r.get(4)?,
        })
    })?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

/// One invocation of an external tool (Hayabusa, Takajo) on one host, from
/// a loaded manifest's `hosts[].external_tools`.
struct ExternalEntry {
    source_id: i64,
    /// The manifest's `final_exit_status`; `None` when it has none.
    status: Option<i64>,
    host: String,
    /// The suite's `--skip` key: the invocation's name before its first
    /// `-` (`hayabusa-csv` is `hayabusa`), lowercased.
    tool: String,
    /// It was launched, and exited with something other than 0 or left an
    /// `error`. A tool that was never launched (not found, or skipped for
    /// want of Hayabusa's output) did not fail.
    failed: bool,
}

/// The suite's exit status for a run in which some artifacts failed.
const PARTIAL_EXIT: i64 = 5;

/// The external tool entries of `hosts` (ASCII case ignored) in every
/// loaded manifest, by source.
fn read_external(conn: &Connection, block: &str, hosts: &[String]) -> Result<Vec<ExternalEntry>> {
    let (kept, params) = host_in("e.host", hosts);
    let sql = format!(
        // A newline before the comma: the block ends on a comment line.
        "{block}\n, \
         ox_e AS (SELECT h.source_id, \
                         TRY_CAST(m.doc ->> 'final_exit_status' AS BIGINT) AS status, \
                         h.host_doc ->> 'host' AS host, \
                         unnest(CAST(json_extract(h.host_doc, '$.external_tools') AS JSON[])) \
                           AS tool_doc \
                  FROM h JOIN m ON m.source_id = h.source_id) \
         SELECT e.source_id, e.status, e.host, e.tool_doc ->> 'tool', \
                coalesce(TRY_CAST(e.tool_doc ->> 'invoked' AS BOOLEAN), false) \
                  AND (coalesce(TRY_CAST(e.tool_doc ->> 'exit_code' AS BIGINT), -1) <> 0 \
                       OR (e.tool_doc ->> 'error') IS NOT NULL) \
         FROM ox_e e \
         WHERE e.host IS NOT NULL AND (e.tool_doc ->> 'tool') IS NOT NULL AND {kept} \
         ORDER BY e.source_id"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params_from_iter(&params), |r| {
        let tool: String = r.get(3)?;
        Ok(ExternalEntry {
            source_id: r.get(0)?,
            status: r.get(1)?,
            host: r.get(2)?,
            tool: tool
                .split('-')
                .next()
                .unwrap_or_default()
                .to_ascii_lowercase(),
            failed: r.get(4)?,
        })
    })?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

/// The (host, tool) pairs whose latest entry failed in a run the suite
/// judged partial (ruling P17). As with the in-process tools (R-5e), a
/// later run that lists the tool for the host replaces the earlier one's
/// entries whatever its outcome; one failed invocation of that run (Hayabusa
/// runs up to three) is the tool failing. External tools do not change the
/// suite's exit code, so their failures are read only for a run whose
/// `final_exit_status` is 5.
fn external_failures(entries: &[ExternalEntry]) -> Vec<(String, String)> {
    let mut latest: BTreeMap<(String, String), i64> = BTreeMap::new();
    for e in entries {
        let key = (host_key(&e.host), e.tool.clone());
        let at = latest.entry(key).or_insert(e.source_id);
        *at = (*at).max(e.source_id);
    }
    let failed: BTreeSet<(String, String)> = entries
        .iter()
        .filter(|e| e.failed && e.status == Some(PARTIAL_EXIT))
        .filter(|e| latest.get(&(host_key(&e.host), e.tool.clone())) == Some(&e.source_id))
        .map(|e| (e.host.clone(), e.tool.clone()))
        .collect();
    failed.into_iter().collect()
}

/// A relation's rows of one host (`None`: no host) and their span.
struct Scanned {
    /// `None` too for the group of hosts a cut left out (`kept` false).
    host: Option<String>,
    /// False for that group, which counts toward the span alone.
    kept: bool,
    rows: i64,
    earliest: Option<String>,
    latest: Option<String>,
    earliest_us: Option<i64>,
    latest_us: Option<i64>,
}

/// The typed physical column of `subject`'s primary time, when its view has
/// it.
fn present_time(subject: &Subject) -> Option<&str> {
    typed_primary_time(&subject.relation.primary_time, &subject.all)
        .filter(|t| subject.present.contains(&t.to_lowercase()))
}

/// One statement a worker runs, built on the caller's thread (the case's
/// own connection is not shared with the workers), with what it binds.
struct Read<'a> {
    subject: &'a Subject,
    sql: String,
    params: Vec<SqlValue>,
}

/// The statement reading `subject`'s rows by host, with the span of its
/// primary time, over the grid's own scope of the relation. With `kept`,
/// the rows of any other host are one group, `ox_kept` false, whose host
/// is not read back: they count toward the span alone. `held` makes it a
/// held scan (`coverage_tested`): each row is joined to a range no machine
/// finishes, and every batch of the result calls `HELD_FN`.
fn scan_read<'a>(
    case: &Case,
    subject: &'a Subject,
    kept: Option<&[String]>,
    held: bool,
) -> Result<Read<'a>> {
    let scope = whole(case, subject)?;
    let mut params = scope.params;
    let host = match &subject.relation.host_column {
        Some(h) => format!("CAST({ROW_ALIAS}.{} AS VARCHAR)", quote_ident(h)),
        None => "CAST(NULL AS VARCHAR)".into(),
    };
    let time = match present_time(subject) {
        Some(t) => format!("{ROW_ALIAS}.{}", quote_ident(t)),
        None => "CAST(NULL AS TIMESTAMP)".into(),
    };
    let kept_sql = match kept {
        Some(hosts) if !hosts.is_empty() => {
            params.extend(hosts.iter().map(|h| SqlValue::Text(h.clone())));
            format!(
                "(ox_h IS NULL OR ox_h IN ({}))",
                vec!["?"; hosts.len()].join(", ")
            )
        }
        Some(_) => "(ox_h IS NULL)".to_string(),
        None => "TRUE".to_string(),
    };
    let (from, where_sql) = if held {
        (
            format!(
                "{} CROSS JOIN range(100000000000) AS ox_held(n)",
                scope.from_sql
            ),
            format!("({}) AND {HELD_FN}(ox_held.n) IS NULL", scope.where_sql),
        )
    } else {
        (scope.from_sql, scope.where_sql)
    };
    let sql = format!(
        "SELECT CASE WHEN ox_kept THEN ox_h END, count(*), \
                strftime(min(ox_t), '{ISO_FORMAT}'), strftime(max(ox_t), '{ISO_FORMAT}'), \
                epoch_us(min(ox_t)), epoch_us(max(ox_t)), ox_kept \
         FROM (SELECT ox_h, ox_t, {kept_sql} AS ox_kept \
               FROM (SELECT {host} AS ox_h, {time} AS ox_t FROM {from} WHERE {where_sql})) \
         GROUP BY 1, ox_kept ORDER BY 1 NULLS LAST",
    );
    Ok(Read {
        subject,
        sql,
        params,
    })
}

/// The grid's scope of all of `subject`'s rows, nothing narrowing them.
fn whole(case: &Case, subject: &Subject) -> Result<Scope> {
    let q = GridQuery {
        relation: subject.relation.name.clone(),
        ..GridQuery::default()
    };
    scope_of(case, subject, &q)
}

/// Run a `scan_read` statement on `conn`.
fn scan(conn: &Connection, read: &Read<'_>) -> Result<Vec<Scanned>> {
    let mut stmt = conn.prepare(&read.sql)?;
    let rows = stmt.query_map(params_from_iter(&read.params), |r| {
        Ok(Scanned {
            host: r.get(0)?,
            rows: r.get(1)?,
            earliest: r.get(2)?,
            latest: r.get(3)?,
            earliest_us: r.get(4)?,
            latest_us: r.get(5)?,
            kept: r.get(6)?,
        })
    })?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

/// `subject`'s row of the table, from its scan.
fn coverage_row(
    subject: &Subject,
    scanned: &[Scanned],
    facts: &Facts,
    zone: &str,
    conversion_failures: u64,
) -> CoverageRow {
    let relation = &subject.relation;
    let known: Vec<String> = facts.hosts.clone();
    let mut counts: BTreeMap<Option<String>, u64> = BTreeMap::new();
    for s in scanned.iter().filter(|s| s.kept) {
        let host = s.host.as_deref().map(|h| spelled(&known, h));
        *counts.entry(host).or_default() += as_count(s.rows);
    }
    let cells = facts
        .hosts
        .iter()
        .map(|host| {
            let n = counts.get(&Some(host.clone())).copied().unwrap_or(0);
            if n > 0 {
                return HostCell::Rows { rows: n };
            }
            match facts.ended(relation, host) {
                Some(true) => HostCell::Failed,
                Some(false) => HostCell::None,
                None if facts.has_dataset(&relation.name, Some(host)) => HostCell::None,
                None => HostCell::NotRun,
            }
        })
        .collect();
    let loose = match counts.get(&None).copied().unwrap_or(0) {
        0 if facts.has_dataset(&relation.name, None) => HostCell::None,
        0 => HostCell::NotRun,
        n => HostCell::Rows { rows: n },
    };

    let primary_time = present_time(subject).and(relation.primary_time.clone());
    let time_semantics = primary_time.as_ref().and_then(|name| {
        subject
            .all
            .iter()
            .find(|c| c.name == *name)
            .and_then(|c| c.time_semantics)
    });
    let converts = time_semantics == Some(TimeSemantics::Utc);
    let on_axis = converts && !relation.is_trace();
    let first = scanned
        .iter()
        .filter_map(|s| Some((s.earliest_us?, s)))
        .min_by_key(|(us, _)| *us)
        .map(|(_, s)| s);
    let last = scanned
        .iter()
        .filter_map(|s| Some((s.latest_us?, s)))
        .max_by_key(|(us, _)| *us)
        .map(|(_, s)| s);
    let earliest = first.and_then(|s| s.earliest.clone());
    let latest = last.and_then(|s| s.latest.clone());
    let shown = |t: &Option<String>| t.as_deref().map(|t| instant_shown(t, zone, converts));
    let typed = subject
        .all
        .iter()
        .filter_map(|c| c.typed_column.as_deref())
        .filter(|t| subject.present.contains(&t.to_lowercase()))
        .count();
    CoverageRow {
        relation: relation.name.clone(),
        tool: relation.tool.clone(),
        kind: relation.kind,
        cells,
        loose,
        earliest_shown: shown(&earliest),
        latest_shown: shown(&latest),
        earliest,
        latest,
        earliest_us: first.and_then(|s| s.earliest_us).filter(|_| on_axis),
        latest_us: last.and_then(|s| s.latest_us).filter(|_| on_axis),
        time_semantics,
        primary_time,
        typed: u32::try_from(typed).unwrap_or(u32::MAX),
        conversion_failures,
    }
}

/// The first `limit` of the tools the loaded manifests list (on any host)
/// that no relation of the case comes from, by name, ASCII case ignored (the
/// least spelling shown), and how many there are: one statement, by the
/// checks' block.
fn tool_names(conn: &Connection, limit: usize) -> Result<(Vec<String>, u64)> {
    let block = manifest_tools()?;
    let sql = format!(
        "{block}\nSELECT min(tool) AS ox_v FROM tools \
         WHERE host IS NOT NULL AND tool IS NOT NULL \
           AND {entry} NOT IN (SELECT {relation} FROM ox.relation WHERE tool IS NOT NULL) \
         GROUP BY {entry}",
        entry = host_fold_sql("tool"),
        relation = host_fold_sql("tool"),
    );
    first_counted(conn, &sql, limit)
}

/// A row for each of `names`, each kept host's cell from its entries.
fn tool_rows(facts: &Facts, names: Vec<String>) -> Vec<ToolRow> {
    names
        .into_iter()
        .map(|tool| ToolRow {
            cells: facts
                .hosts
                .iter()
                .map(|host| {
                    let entries: Vec<&ToolEntry> = facts.entries(host, &tool).collect();
                    let records: i64 = entries.iter().filter_map(|e| e.records).sum();
                    if entries.is_empty() {
                        HostCell::NotRun
                    } else if entries.iter().any(|e| e.failed) {
                        HostCell::Failed
                    } else if records > 0 {
                        HostCell::Rows {
                            rows: as_count(records),
                        }
                    } else {
                        HostCell::None
                    }
                })
                .collect(),
            tool,
        })
        .collect()
}

#[cfg(feature = "test-support")]
thread_local! {
    /// How many relations' views the last `host_marks` on this thread
    /// read. Per thread, so tests running at once do not see each other's.
    static MARKED_RELATIONS_READ: std::cell::Cell<Option<usize>> =
        const { std::cell::Cell::new(None) };
}

/// How many relations' views the last host card read on this thread
/// (`host_cards`, `host_cards_within`) read for its mark counts: the
/// relations holding a marked row, never every relation. `None` before
/// the first. Built only with `test-support`.
#[cfg(feature = "test-support")]
pub fn host_marks_relations_read() -> Option<usize> {
    MARKED_RELATIONS_READ.with(std::cell::Cell::get)
}

/// Each of the `kept` hosts' marked rows in the views of the relations with
/// a host column, keyed by the host as the rows spell it, in one aggregate
/// statement (final review I7).
///
/// Bounded by the marks, not by the case: the marks relation is the small
/// side, and the relations read are only those holding a marked row, found
/// from the marked row ids through the row-id range each source table took
/// (`ox.source_table`), so a relation without a mark is never described or
/// scanned. Each of those views is read once, only its marked rows joined
/// and only the kept hosts' counted; what comes back is at most one row per
/// kept host and mark.
fn host_marks(case: &Case, kept: &[String]) -> Result<BTreeMap<String, HostMarks>> {
    let mut out: BTreeMap<String, HostMarks> = BTreeMap::new();
    #[cfg(feature = "test-support")]
    MARKED_RELATIONS_READ.with(|n| n.set(Some(0)));
    if kept.is_empty() {
        return Ok(out);
    }
    let conn = case.conn();
    let marks = marks_relation(case);
    // The relations a marked row is in, that have a host column and a view
    // (a relation whose every source was removed or superseded away has
    // none). A removed source's range no longer holds rows.
    let relations: Vec<(String, String)> = conn
        .prepare(&format!(
            "SELECT DISTINCT r.name, r.host_column \
             FROM (SELECT DISTINCT row_id FROM {marks}) AS ox_m \
             JOIN ox.source_table st ON ox_m.row_id BETWEEN st.first_row AND st.last_row \
             JOIN ox.source s ON s.id = st.source_id AND NOT s.removed \
             JOIN ox.relation r ON r.name = st.relation \
             WHERE r.host_column IS NOT NULL \
               AND EXISTS (SELECT 1 FROM duckdb_views() AS dv \
                           WHERE dv.schema_name = 'main' AND dv.view_name = r.name) \
             ORDER BY r.name"
        ))?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<std::result::Result<_, _>>()?;
    #[cfg(feature = "test-support")]
    MARKED_RELATIONS_READ.with(|n| n.set(Some(relations.len())));
    if relations.is_empty() {
        return Ok(out);
    }
    let arms: Vec<String> = relations
        .iter()
        .map(|(relation, host)| {
            let host = format!("ox_v.{}", quote_ident(host));
            format!(
                "SELECT CAST({host} AS VARCHAR) AS ox_h, ox_mk.mark AS ox_mark \
                 FROM main.{} AS ox_v JOIN ox_mk ON ox_mk.row_id = ox_v._ox_row \
                 WHERE {host} IS NOT NULL AND CAST({host} AS VARCHAR) IN (SELECT h FROM ox_kept)",
                quote_ident(relation)
            )
        })
        .collect();
    let sql = format!(
        "WITH ox_kept(h) AS (VALUES {}), \
              ox_mk AS (SELECT row_id, max(mark) AS mark FROM {marks} GROUP BY row_id) \
         SELECT ox_h, ox_mark, count(*) FROM ({}) GROUP BY 1, 2",
        vec!["(?)"; kept.len()].join(", "),
        arms.join(" UNION ALL ")
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params_from_iter(kept), |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, Option<String>>(1)?,
            r.get::<_, i64>(2)?,
        ))
    })?;
    for row in rows {
        let (host, mark, n) = row?;
        let Some(mark) = read_mark(mark)? else {
            continue;
        };
        let counts = out.entry(host).or_default();
        let slot = match mark {
            MarkState::Suspicious => &mut counts.suspicious,
            MarkState::Malicious => &mut counts.malicious,
            MarkState::MaliciousFlagged => &mut counts.malicious_flagged,
            MarkState::AgentMalicious => &mut counts.agent_malicious,
        };
        *slot += as_count(n);
    }
    Ok(out)
}

/// Each live host record's role, by its lowercased name (the lowest id's,
/// should two share a name), the empty role left out. None on a case
/// without the record tables.
fn roles(case: &Case, hosts: &[String]) -> Result<BTreeMap<String, String>> {
    if !has_records(case) {
        return Ok(BTreeMap::new());
    }
    let (kept, params) = host_in("name", hosts);
    let mut stmt = case.conn().prepare(&format!(
        "SELECT {}, role FROM ox.host \
         WHERE NOT deleted AND role <> '' AND {kept} ORDER BY id DESC",
        host_fold_sql("name")
    ))?;
    let rows = stmt.query_map(params_from_iter(&params), |r| Ok((r.get(0)?, r.get(1)?)))?;
    // Read highest id first, so the lowest id's role is the one kept.
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

/// Each host's own zone: its first registry zone, by IANA name when CLDR
/// maps one.
fn host_zones(case: &Case) -> Result<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    for z in catalog::host_zones(case)? {
        out.entry(z.host)
            .or_insert(z.iana.unwrap_or(z.windows_name));
    }
    Ok(out)
}
