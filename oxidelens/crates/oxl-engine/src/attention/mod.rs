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
//!   evtxtriage_events";
//! - a column it reads is missing or not typed as it must be:
//!   "evtxtriage_events has no EventRecordId";
//! - the manifest checks find no loaded run with a `run_manifest.json`;
//! - the inventory check finds no loaded run at all;
//! - the conversion check is on a case below format 4, which keeps no
//!   counts;
//! - `cancel` was set before it finished ("cancelled");
//! - its query was refused or ran past its time limit (the SQL path's
//!   message).
//!
//! **Times follow the display zone.** Every time a finding's text shows is
//! on `zone`'s clock (`triage_core::timestamp::zone`, through
//! `view::instant_shown`); a range it opens keeps its UTC bounds beside the
//! shown ones.

mod checks;

use crate::case::{Case, FORMAT_4};
use crate::catalog::{self, ColumnInfo, SqlType, TimeSemantics};
use crate::error::{EngineError, Result};
use crate::notebook::starter;
use crate::query::{check_zone, query_sql_on, SQL_TIME_LIMIT};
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
    /// whole (a relation's column, a run's inventory, a folded count).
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
    /// past the 20 largest), or past the page the check reads.
    pub truncated: bool,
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
    run(case, zone, cancel, &mut |_| {})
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
    run(case, zone, cancel, pause)
}

fn run(
    case: &Case,
    zone: &str,
    cancel: &AtomicBool,
    pause: &mut dyn FnMut(&str),
) -> Result<Vec<CheckRun>> {
    check_zone(zone)?;
    let present: BTreeSet<String> = catalog::relations(case)?
        .into_iter()
        .map(|r| r.name)
        .collect();
    let converts = converts(case, &present)?;
    let mut out = Vec::new();
    for query in starter() {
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
        };
        let stopped = || cancel.load(Ordering::SeqCst);
        let unmet = if stopped() {
            Some(CANCELLED.to_string())
        } else {
            unmet(case, &query.needs, check, &present)?
        };
        match unmet {
            Some(reason) => done.state = CheckState::NotRun { reason },
            None => match query_sql_on(case, &query.sql, check.limit, 0, SQL_TIME_LIMIT, cancel) {
                Ok(result) => {
                    let ctx = Ctx {
                        check: id,
                        zone,
                        converts,
                    };
                    let mapped = checks::map(check, &ctx, &result)?;
                    done.findings = mapped.findings;
                    done.truncated = mapped.truncated;
                }
                Err(_) if stopped() => {
                    done.state = CheckState::NotRun {
                        reason: CANCELLED.to_string(),
                    };
                }
                // Refused by the gate, or past its time limit: the SQL
                // path's own words, which name what to do.
                Err(EngineError::Invalid(reason)) => done.state = CheckState::NotRun { reason },
                Err(other) => return Err(other),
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
    let missing: Vec<&str> = needs
        .iter()
        .filter(|n| !present.contains(*n))
        .map(String::as_str)
        .collect();
    if !missing.is_empty() {
        return Ok(Some(format!("the case has no {}", missing.join(", "))));
    }
    for relation in needs {
        let all = catalog::columns(case, relation)?;
        let mut absent = Vec::new();
        let mut untyped = Vec::new();
        for need in check.reads.iter().filter(|n| n.relation == relation) {
            match column(&all, need.column) {
                None => absent.push(need.column),
                Some(c) if !need.kind.holds(c) => {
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
        Also::Nothing => None,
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

impl Kind {
    /// Whether column `c` is typed as this kind asks.
    fn holds(&self, c: &ColumnInfo) -> bool {
        let typed = c.typed_column.is_some();
        match self {
            Kind::Any => true,
            Kind::Timestamp => typed && c.sql_type == Some(SqlType::Timestamp),
            Kind::Integer => {
                typed && matches!(c.sql_type, Some(SqlType::BigInt | SqlType::UBigInt))
            }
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
