//! Needs attention: the Overview's checks (rulings Q2, Q3).
//!
//! **One check is one starter query.** Each check is a starter file with a
//! `-- check: <id>` line (`notebook/starter/`). `attention` runs that file
//! through the app's SQL path, `query_sql_on`, so engine-authored SQL meets
//! the same gate, time limit and cancel as the analyst's. It then turns each
//! result row into a `Finding` with the check's own function in
//! `checks.rs`. That function reads the columns the file's `-- columns:`
//! line names, and a test holds the two to each other.
//!
//! **Absence is never shown as nothing.** Every check comes back, in the
//! starter set's order, as `ran` (with its findings, possibly none) or
//! `not_run` with the reason. A check is not run when:
//!
//! - a relation of its `-- needs:` line is missing: "the case has no
//!   evtxtriage_events". The web detections' relation is the exception: the
//!   suite writes it only when a rule matched, so without it the check has
//!   run, and found nothing, when the manifest of some host's last detection
//!   run says the rules ran, and none says that one matched;
//! - the web detections found nothing and every host's last IISTriage run
//!   failed: "the last IISTriage run of WEB01 failed";
//! - a column it reads is missing or not typed as it must be:
//!   "evtxtriage_events has no EventRecordId";
//! - the manifest checks find no loaded run with a `run_manifest.json`;
//! - the inventory check finds no loaded run at all;
//! - the check of traces' gaps finds no trace: "no trace is loaded";
//! - the conversion check is on a case below format 4, which keeps no
//!   counts;
//! - `cancel` was set before it finished ("cancelled");
//! - its query was refused by the SQL gate or ran past its time limit (the
//!   SQL path's message, ruling R-6b).
//!
//! Any other failure of a check's SQL (a binder or conversion error, a
//! fault of the case) is the engine's: `attention` fails with `Internal`
//! naming the check, never a check quietly not run. The checks read their
//! cells whole (`query_sql_engine`), so a filter value or a note's
//! `detail_json` is exact, not cut at the grid's cell cap.
//!
//! A manifest check that ran lists in `unchecked` each loaded run it could
//! not cover, having no `run_manifest.json` (ruling R-6a). The web detections
//! list there each host whose last IISTriage run failed: what it shows of
//! that host, if anything, is an earlier run's.
//!
//! **Times follow the display zone.** Every time a finding's text shows is
//! on `zone`'s clock (`triage_core::timestamp::zone`, through
//! `view::instant_shown`); a range it opens keeps its UTC bounds beside the
//! shown ones.

mod checks;

use crate::case::{Case, FORMAT_4};
use crate::catalog::{self, ColumnInfo, TimeSemantics};
use crate::error::{EngineError, Result};
use crate::load::detections::{last_outcomes, Outcome};
use crate::notebook::{starter, NotebookQuery};
use crate::query::{check_zone, query_sql_engine, SqlStop, SQL_TIME_LIMIT};
use crate::view::Chip;
use checks::{Also, Check, Ctx, Kind};
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};

/// How a finding is shown: ■ `red`, ▲ `amber`, ● `info`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Red,
    Amber,
    Info,
}

/// One thing a check found.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct Finding {
    /// The check's id, as its starter file's `-- check:` line names it.
    pub check: String,
    pub severity: Severity,
    /// The host it is about; `None` for a finding about the case as a
    /// whole (a relation's column, a run's inventory, a folded count) or
    /// about rows that name none (a trace's gaps).
    pub host: Option<String>,
    /// What was found, one line, its times on the display zone's clock.
    /// It quotes the case's own text (channel names, file paths, a tool's
    /// error), so it is untrusted display text.
    pub text: String,
    /// What opening the finding shows.
    pub open: FindingOpen,
}

/// What opening a finding shows, tagged with its `kind`.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FindingOpen {
    /// A grid of `relation`, scoped to `host` when there is one, with
    /// `chips` applied as they are (the grid's own chip documents),
    /// grouped by `group_by`.
    Dataset {
        relation: String,
        host: Option<String>,
        chips: Vec<Chip>,
        group_by: Vec<String>,
        /// The range a date-range chip of `chips` covers, its first and
        /// last instant included, as UTC text (`YYYY-MM-DDTHH:MM:SS.ffffffZ`).
        date_range: Option<(String, String)>,
        /// `date_range` on the display zone's clock.
        date_range_shown: Option<(String, String)>,
    },
    /// The tool log dialog: `tool`'s entry for `host` in the manifest of
    /// source `source_id`, with its error, reason samples and counts.
    ToolLog {
        source_id: i64,
        host: String,
        tool: String,
        /// The manifest's `error`; `None` when it gives none.
        error: Option<String>,
        /// The manifest's `reason_samples`: the first `MAX_REASON_SAMPLES`,
        /// each cut to `MAX_CHIP_LABEL` characters (a sample that is not a
        /// string is its JSON text).
        reason_samples: Vec<String>,
        /// The manifest's `records` and `failed`; 0 when it gives no whole
        /// number for one.
        records: u64,
        failed: u64,
    },
    /// The inventory note dialog: `detail_json` as text, the entry exactly
    /// as source `source_id`'s `datasets.json` held it.
    Inventory { source_id: i64, detail_json: String },
    /// The zone declaration dialog of `relation`'s `column`.
    DeclareZone { relation: String, column: String },
    /// A grid of `relation` with the conversion-failure filter on `column`.
    ConversionFailures { relation: String, column: String },
}

/// Whether a check ran, tagged with its `kind`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CheckState {
    /// It ran; its findings are all it found (none is a result).
    Ran,
    /// It did not run, and `reason` says why ("the case has no
    /// evtxtriage_events"; shown as "not run: …").
    NotRun { reason: String },
}

/// One check, run or not.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct CheckRun {
    /// Its id (`log_cleared`, …).
    pub check: String,
    /// Its starter file's title.
    pub title: String,
    pub state: CheckState,
    pub findings: Vec<Finding>,
    /// Some rows the check returned are not a finding each: folded into one
    /// line that counts them (over 20 log-clearing events, the record gaps
    /// past the 20 largest, a host's low and informational web detections),
    /// or past the page the check reads.
    pub truncated: bool,
    /// What a check that ran could not cover, one line each (ruling R-6a):
    /// for the manifest checks, each loaded run with no `run_manifest.json`,
    /// whose tools are unknown; for the web detections, each host whose last
    /// IISTriage run failed. Empty for every other check. A check that
    /// could cover nothing is `not_run` instead.
    pub unchecked: Vec<String>,
}

/// The reason a check stopped by `cancel` gives.
const CANCELLED: &str = "cancelled";

/// Run every Needs-attention check over `case`, in the starter set's order,
/// with times shown in `zone`. Each check either ran, with its findings, or
/// says why it did not (the module doc lists the reasons).
///
/// `cancel` is read before each check and stops the one running: the checks
/// that finished keep their findings, and the rest come back `not_run`,
/// "cancelled". `Invalid` for a zone this build does not know, before
/// anything runs; a fault of the case or the engine (a check's SQL that no
/// longer matches its function) is an error, never a check quietly empty.
pub fn attention(case: &Case, zone: &str, cancel: &AtomicBool) -> Result<Vec<CheckRun>> {
    run(case, zone, cancel, &mut |_| {}, starter())
}

/// `attention`, calling `pause` with each check's id once it is done, before
/// the cancel flag is read for the next: a test cancels there, between two
/// checks. Built only with `test-support`.
#[cfg(feature = "test-support")]
pub fn attention_paused(
    case: &Case,
    zone: &str,
    cancel: &AtomicBool,
    pause: &mut dyn FnMut(&str),
) -> Result<Vec<CheckRun>> {
    run(case, zone, cancel, pause, starter())
}

/// `attention` over `queries` in place of the starter set: a test gives a
/// check SQL that is refused, or that fails, and sees what each becomes.
/// Built only with `test-support`.
#[cfg(feature = "test-support")]
pub fn attention_over(
    case: &Case,
    zone: &str,
    cancel: &AtomicBool,
    queries: Vec<NotebookQuery>,
) -> Result<Vec<CheckRun>> {
    run(case, zone, cancel, &mut |_| {}, queries)
}

fn run(
    case: &Case,
    zone: &str,
    cancel: &AtomicBool,
    pause: &mut dyn FnMut(&str),
    queries: Vec<NotebookQuery>,
) -> Result<Vec<CheckRun>> {
    check_zone(zone)?;
    let present: BTreeSet<String> = catalog::relations(case)?
        .into_iter()
        .map(|r| r.name)
        .collect();
    let converts = converts(case, &present)?;
    let mut unchecked: Option<Vec<String>> = None;
    let mut out = Vec::new();
    for query in queries {
        let Some(id) = query.check.as_deref() else {
            continue;
        };
        let check = checks::find(id).ok_or_else(|| {
            EngineError::Internal(format!(
                "the starter file {} is check {id}, which the engine has no function for",
                query.key
            ))
        })?;
        let mut done = CheckRun {
            check: id.to_string(),
            title: query.title.clone(),
            state: CheckState::Ran,
            findings: Vec::new(),
            truncated: false,
            unchecked: Vec::new(),
        };
        let mut web = None;
        let unmet = if cancel.load(Ordering::SeqCst) {
            Some(CANCELLED.to_string())
        } else {
            if check.also == Also::Detections {
                web = Some(WebRuns::read(case)?);
            }
            // No run in the case wrote a detection, and none says it did.
            let nothing_found = web
                .as_ref()
                .filter(|runs| !runs.hits && !query.needs.iter().any(|n| present.contains(n)));
            if let Some(runs) = nothing_found.filter(|runs| runs.clean) {
                // Ran, with nothing to query and nothing found.
                done.unchecked = runs.unchecked();
                out.push(done);
                pause(id);
                continue;
            }
            match nothing_found.and_then(|runs| runs.all_failed().or_else(|| runs.nothing_read())) {
                Some(reason) => Some(reason),
                None => unmet(case, &query.needs, check, &present)?,
            }
        };
        match unmet {
            Some(reason) => done.state = CheckState::NotRun { reason },
            None => match query_sql_engine(case, &query.sql, check.limit, SQL_TIME_LIMIT, cancel) {
                Ok(Ok(result)) => {
                    let ctx = Ctx {
                        check: id,
                        zone,
                        converts,
                    };
                    let mapped = checks::map(check, &ctx, &result)?;
                    done.findings = mapped.findings;
                    done.truncated = mapped.truncated;
                    if check.also == Also::Manifest {
                        // Read once, shared by both manifest checks.
                        if unchecked.is_none() {
                            unchecked = Some(without_manifest(case)?);
                        }
                        done.unchecked = unchecked.clone().unwrap_or_default();
                    }
                    if let Some(runs) = &web {
                        match runs.all_failed() {
                            // An empty relation no run now stands behind.
                            Some(reason) if done.findings.is_empty() => {
                                done.state = CheckState::NotRun { reason };
                            }
                            _ => done.unchecked = runs.unchecked(),
                        }
                    }
                }
                Ok(Err(SqlStop::Cancelled)) => {
                    done.state = CheckState::NotRun {
                        reason: CANCELLED.to_string(),
                    };
                }
                // Refused by the gate, or past its time limit (ruling
                // R-6b): the SQL path's own words, which name what to do.
                Ok(Err(SqlStop::Refused(reason) | SqlStop::TimeUp(reason))) => {
                    done.state = CheckState::NotRun { reason };
                }
                // Any other failure of SQL the engine wrote is the
                // engine's fault, never a check that could not run.
                Err(e) => return Err(EngineError::Internal(format!("check {id} failed: {e}"))),
            },
        }
        out.push(done);
        pause(id);
    }
    Ok(out)
}

/// Why `check` cannot run on `case`, or `None` when it can: a relation of
/// `needs` the case lacks, a column it reads that a relation lacks or holds
/// untyped, or what else it reads (`Also`) the case does not have.
fn unmet(
    case: &Case,
    needs: &[String],
    check: &Check,
    present: &BTreeSet<String>,
) -> Result<Option<String>> {
    if check.also == Also::Trace && !has_trace(case)? {
        return Ok(Some("no trace is loaded".into()));
    }
    let missing: Vec<&str> = needs
        .iter()
        .filter(|n| !present.contains(*n))
        .map(String::as_str)
        .collect();
    if !missing.is_empty() {
        return Ok(Some(format!("the case has no {}", missing.join(", "))));
    }
    for relation in needs {
        let all = view_columns(case, relation)?;
        let mut absent = Vec::new();
        let mut untyped = Vec::new();
        for need in check.reads.iter().filter(|n| n.relation == relation) {
            let found = all
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case(need.column));
            match found {
                None => absent.push(need.column),
                Some((_, sql_type)) if !need.kind.holds(sql_type) => {
                    untyped.push(format!("{} as {}", need.column, need.kind.shown()));
                }
                Some(_) => {}
            }
        }
        if !absent.is_empty() {
            return Ok(Some(format!("{relation} has no {}", absent.join(", "))));
        }
        if !untyped.is_empty() {
            return Ok(Some(format!(
                "{relation} does not type {}",
                untyped.join(", ")
            )));
        }
    }
    Ok(match check.also {
        Also::Nothing | Also::Detections | Also::Trace => None,
        Also::Manifest => match runs(case)? {
            (0, _) => Some("the case has no loaded run, so no run_manifest.json to read".into()),
            (_, 0) => Some("no loaded run has a run_manifest.json".into()),
            _ => None,
        },
        Also::Run => (runs(case)?.0 == 0).then(|| {
            "the case has no loaded run, so no run inventory (datasets.json) to read".into()
        }),
        Also::ConversionCounts => (case.format() < FORMAT_4).then(|| {
            format!(
                "the case is format {}, which keeps no conversion counts; open it to upgrade \
                 it to format {FORMAT_4}",
                case.format()
            )
        }),
    })
}

/// The column of `all` named `name`, as DuckDB matches a name: without
/// regard to ASCII case.
fn column<'a>(all: &'a [ColumnInfo], name: &str) -> Option<&'a ColumnInfo> {
    all.iter().find(|c| c.name.eq_ignore_ascii_case(name))
}

/// The columns of `relation`'s view as the check's SQL binds them, with
/// their DuckDB types, in order. The view, not the catalog: the view is
/// what the query reads, and holds only the columns of its active sources
/// (a later run whose rows lack a column supersedes the run that had it).
fn view_columns(case: &Case, relation: &str) -> Result<Vec<(String, String)>> {
    let mut stmt = case.conn().prepare(
        "SELECT column_name, data_type FROM information_schema.columns \
         WHERE table_schema = 'main' AND table_name = ? ORDER BY ordinal_position",
    )?;
    let rows = stmt.query_map([relation], |r| Ok((r.get(0)?, r.get(1)?)))?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

impl Kind {
    /// Whether a view column of DuckDB type `sql_type` is as this kind
    /// asks: an untyped column's view type is `VARCHAR`.
    fn holds(&self, sql_type: &str) -> bool {
        match self {
            Kind::Any => true,
            Kind::Timestamp => sql_type == "TIMESTAMP",
            Kind::Integer => matches!(
                sql_type,
                "BIGINT"
                    | "UBIGINT"
                    | "INTEGER"
                    | "UINTEGER"
                    | "SMALLINT"
                    | "USMALLINT"
                    | "TINYINT"
                    | "UTINYINT"
                    | "HUGEINT"
                    | "UHUGEINT"
            ),
        }
    }

    fn shown(&self) -> &'static str {
        match self {
            Kind::Any => "text",
            Kind::Timestamp => "a timestamp",
            Kind::Integer => "an integer",
        }
    }
}

/// Whether a trace is loaded and not removed. Its relation does not tell: it
/// stays in the catalog when the last trace is removed, and in a case of
/// before the name was kept it can be a loose file's.
fn has_trace(case: &Case) -> Result<bool> {
    Ok(case.conn().query_row(
        "SELECT count(*) > 0 FROM ox.source_dataset d JOIN ox.source s ON s.id = d.source_id \
         WHERE d.relation = ? AND s.kind = 'trace' AND NOT s.removed",
        [checks::TRACE_GAPS],
        |r| r.get(0),
    )?)
}

/// The runs loaded and not removed, and how many of them hold a manifest
/// the manifest checks can read.
fn runs(case: &Case) -> Result<(i64, i64)> {
    Ok(case.conn().query_row(
        "SELECT count(*), \
                count(*) FILTER (WHERE manifest_json IS NOT NULL AND json_valid(manifest_json)) \
         FROM ox.source WHERE kind = 'run' AND NOT removed",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?)
}

/// What the loaded manifests say of the detection rules, over each host's
/// last run of them (`last_outcomes`).
struct WebRuns {
    /// On some host they read a log and matched nothing.
    clean: bool,
    /// On some host they matched, so the case should hold the rows.
    hits: bool,
    /// On some host they were on and no run read a log.
    unread: bool,
    /// The hosts whose last run failed.
    failed: Vec<String>,
}

impl WebRuns {
    fn read(case: &Case) -> Result<WebRuns> {
        let last = last_outcomes(case.conn(), None)?;
        let any = |outcome| last.iter().any(|(_, o)| *o == outcome);
        Ok(WebRuns {
            clean: any(Outcome::NoHits),
            hits: any(Outcome::Hits),
            unread: any(Outcome::NoLogs),
            failed: last
                .iter()
                .filter(|(_, o)| *o == Outcome::Failed)
                .map(|(host, _)| host.clone())
                .collect(),
        })
    }

    /// Why a check that found nothing checked nothing: every host's last
    /// run failed. `None` when some host's did not.
    fn all_failed(&self) -> Option<String> {
        if self.failed.is_empty() || self.clean || self.hits {
            return None;
        }
        let listed = self.failed.len().min(UNCHECKED_LISTED);
        let rest = match self.failed.len() - listed {
            0 => String::new(),
            n => format!(" and {n} more"),
        };
        Some(format!(
            "the last IISTriage run of {}{rest} failed",
            self.failed[..listed].join(", ")
        ))
    }

    /// Why a check that found nothing checked nothing: the rules were on,
    /// and no host had a log for them.
    fn nothing_read(&self) -> Option<String> {
        (self.unread && !self.clean && !self.hits).then(|| "no IIS log was read".to_string())
    }

    /// The failed hosts as `unchecked` lines, at most `UNCHECKED_LISTED` of
    /// them, then one line that counts the rest.
    fn unchecked(&self) -> Vec<String> {
        let mut lines: Vec<String> = self
            .failed
            .iter()
            .take(UNCHECKED_LISTED)
            .map(|host| {
                format!(
                    "the last IISTriage run of {host} failed, so its web detections may be \
                     missing or old"
                )
            })
            .collect();
        match self.failed.len() - lines.len() {
            0 => {}
            1 => lines.push("and the last IISTriage run of 1 more host failed".into()),
            n => lines.push(format!(
                "and the last IISTriage run of {n} more hosts failed"
            )),
        }
        lines
    }
}

/// The runs an `unchecked` list names one by one; past them, one line
/// counts the rest (the fold Q3 uses for findings).
const UNCHECKED_LISTED: usize = 20;

/// Each loaded run without a readable `run_manifest.json`, as a line:
/// "run <run id> (<hosts>) has no run_manifest.json", its hosts those its
/// datasets were loaded for, in load order. At most `UNCHECKED_LISTED`
/// are read, then one line counts the rest.
fn without_manifest(case: &Case) -> Result<Vec<String>> {
    let mut stmt = case.conn().prepare(
        "SELECT s.id, s.run_id, \
                (SELECT string_agg(DISTINCT d.host, ', ' ORDER BY d.host) \
                 FROM ox.source_dataset d WHERE d.source_id = s.id), \
                count(*) OVER () \
         FROM ox.source s \
         WHERE s.kind = 'run' AND NOT s.removed \
           AND NOT coalesce(s.manifest_json IS NOT NULL AND json_valid(s.manifest_json), false) \
         ORDER BY s.id LIMIT ?",
    )?;
    let cap = i64::try_from(UNCHECKED_LISTED).unwrap_or(i64::MAX);
    let rows = stmt.query_map([cap], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, Option<String>>(1)?,
            r.get::<_, Option<String>>(2)?,
            r.get::<_, i64>(3)?,
        ))
    })?;
    let mut lines = Vec::new();
    let mut total = 0;
    for row in rows {
        let (id, run_id, hosts, all) = row?;
        total = all;
        let run = run_id.map_or_else(|| format!("source {id}"), |r| format!("run {r}"));
        let hosts = hosts.map_or_else(String::new, |h| format!(" ({h})"));
        lines.push(format!("{run}{hosts} has no run_manifest.json"));
    }
    let rest = u64::try_from(total)
        .unwrap_or(0)
        .saturating_sub(lines.len() as u64);
    if rest > 0 {
        lines.push(format!(
            "and {rest} more {} no run_manifest.json",
            if rest == 1 { "run has" } else { "runs have" }
        ));
    }
    Ok(lines)
}

/// Whether the event log's times are UTC, and so shown on the display
/// zone's clock; as written otherwise. True when the case has no event log,
/// whose checks then do not run.
fn converts(case: &Case, present: &BTreeSet<String>) -> Result<bool> {
    if !present.contains(checks::EVTX) {
        return Ok(true);
    }
    let all = catalog::columns(case, checks::EVTX)?;
    Ok(column(&all, checks::TIME).is_none_or(|c| c.time_semantics == Some(TimeSemantics::Utc)))
}
