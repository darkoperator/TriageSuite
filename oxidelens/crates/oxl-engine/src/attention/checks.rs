//! Each Needs-attention check's function: what it reads before it runs, and
//! how its starter query's rows become findings.
//!
//! A function reads its rows by the names in its `columns`, which are the
//! file's `-- columns:` line, in order: a unit test below holds each table
//! entry to its file, and `map` refuses (`Internal`) a result whose columns
//! are not those, so a file and its function cannot drift apart quietly.

use super::{Finding, FindingOpen, Severity};
use crate::error::{EngineError, Result};
use crate::filter::{FilterNode, Leaf, Op};
use crate::load::detections::{DETECTIONS, DETECTIONS_SUMMARY};
use crate::query::{SqlResult, ENGINE_CELL_MAX, MAX_LIMIT};
use crate::view::{instant_range_chip, instant_shown, Chip, ChipOrigin, MAX_CHIP_LABEL};
use serde_json::Value;
use std::collections::BTreeMap;

/// The relation the event-log checks read.
pub(super) const EVTX: &str = "evtxtriage_events";
/// Its time column, which every event-log check reads and ranges over.
pub(super) const TIME: &str = "TimeCreated";

/// The check of what traces could not see, and the relation it reads.
pub(super) const TRACE_GAPS: &str = "trace_gaps";

/// The findings a check lists one by one before it folds the rest into a
/// count (Q3: log clearing, record gaps).
const FOLD: usize = 20;
/// The rows such a check reads: one past `FOLD`, to know there are more;
/// how many in all its `total` column says.
const FOLD_PAGE: u32 = 21;
/// The longest stretch of the case's own text (an error, a warning) that a
/// finding's line quotes.
const QUOTE_MAX: usize = 300;

/// What a check reads besides its query's relations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Also {
    Nothing,
    /// A loaded run with a readable `run_manifest.json`.
    Manifest,
    /// A loaded run, whose inventory it reads.
    Run,
    /// A case of format 4 or later, which keeps conversion counts.
    ConversionCounts,
    /// The manifests, when its relation is missing: the suite writes the
    /// detections only when a rule matched, so they tell a run whose rules
    /// matched nothing from a case no rule was run on.
    Detections,
    /// A loaded trace, whose gaps it reads.
    Trace,
}

/// How a column a check reads must be typed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Any,
    Timestamp,
    Integer,
}

/// A column a check reads, which its relation must have.
pub(super) struct Reads {
    pub(super) relation: &'static str,
    pub(super) column: &'static str,
    pub(super) kind: Kind,
}

const fn evtx(column: &'static str, kind: Kind) -> Reads {
    Reads {
        relation: EVTX,
        column,
        kind,
    }
}

const fn summary(column: &'static str, kind: Kind) -> Reads {
    Reads {
        relation: DETECTIONS_SUMMARY,
        column,
        kind,
    }
}

/// One check: its id, its result columns, what it reads, and its function.
pub(super) struct Check {
    pub(super) id: &'static str,
    /// The result columns its query returns, in order, as its file's
    /// `-- columns:` line names them.
    pub(super) columns: &'static [&'static str],
    /// The columns it reads, by relation.
    pub(super) reads: &'static [Reads],
    pub(super) also: Also,
    /// The rows it reads.
    pub(super) limit: u32,
    map: fn(&Ctx<'_>, &[Row<'_>]) -> Result<Vec<Finding>>,
    /// Folds its rows past `FOLD`: reads `FOLD_PAGE` and a `total` column.
    folds: bool,
}

/// What a check's function needs besides its rows.
pub(super) struct Ctx<'a> {
    pub(super) check: &'a str,
    /// The display zone.
    pub(super) zone: &'a str,
    /// The event log's times are UTC, so shown on the zone's clock.
    pub(super) converts: bool,
}

/// What a check's rows became.
pub(super) struct Mapped {
    pub(super) findings: Vec<Finding>,
    pub(super) truncated: bool,
}

/// The event-log columns every one of its checks reads.
const HOST: Reads = evtx("_triage_host", Kind::Any);
const CHANNEL: Reads = evtx("Channel", Kind::Any);
const TIMED: Reads = evtx(TIME, Kind::Timestamp);

/// Every check, by id.
static CHECKS: [Check; 12] = [
    Check {
        id: "log_cleared",
        columns: &[
            "host",
            "time",
            "channel",
            "event_id",
            "cleared_log",
            "total",
        ],
        // `PayloadData1` is read when the relation has it, and is not
        // required: the query reads it from the row as JSON.
        reads: &[HOST, CHANNEL, TIMED, evtx("EventId", Kind::Integer)],
        also: Also::Nothing,
        limit: FOLD_PAGE,
        map: log_cleared,
        folds: true,
    },
    Check {
        id: "channel_window",
        columns: &[
            "host",
            "channel",
            "events",
            "first_event",
            "last_event",
            "span_seconds",
            "longest_channel",
            "longest_seconds",
        ],
        reads: &[HOST, CHANNEL, TIMED],
        also: Also::Nothing,
        limit: MAX_LIMIT,
        map: channel_window,
        folds: false,
    },
    Check {
        id: "blackout_gap",
        columns: &[
            "host",
            "kind",
            "channels",
            "gap_start",
            "gap_end",
            "gap_seconds",
            "inside_channels",
            "open_from",
            "open_to",
        ],
        reads: &[HOST, CHANNEL, TIMED],
        also: Also::Nothing,
        limit: MAX_LIMIT,
        map: blackout_gap,
        folds: false,
    },
    Check {
        id: "record_gap",
        columns: &[
            "host",
            "source_file",
            "after_record",
            "next_record",
            "missing",
            "after_time",
            "next_time",
            "total",
        ],
        reads: &[
            HOST,
            TIMED,
            evtx("SourceFile", Kind::Any),
            evtx("EventRecordId", Kind::Integer),
        ],
        also: Also::Nothing,
        limit: FOLD_PAGE,
        map: record_gap,
        folds: true,
    },
    Check {
        id: "conversion_failures",
        columns: &["relation", "column", "failures"],
        reads: &[],
        also: Also::ConversionCounts,
        limit: MAX_LIMIT,
        map: conversion_failures,
        folds: false,
    },
    Check {
        id: "tool_failed",
        columns: TOOL_COLUMNS,
        reads: &[],
        also: Also::Manifest,
        limit: MAX_LIMIT,
        map: tool_failed,
        folds: false,
    },
    Check {
        id: "tool_damaged",
        columns: &[
            "source_id",
            "run_id",
            "host",
            "tool",
            "error",
            "records",
            "parsed",
            "failed",
            "damaged",
            "reason_samples",
        ],
        reads: &[],
        also: Also::Manifest,
        limit: MAX_LIMIT,
        map: tool_damaged,
        folds: false,
    },
    Check {
        id: "tool_empty",
        columns: TOOL_COLUMNS,
        reads: &[],
        also: Also::Manifest,
        limit: MAX_LIMIT,
        map: tool_empty,
        folds: false,
    },
    Check {
        id: "undeclared_zone",
        columns: &["relation", "column"],
        reads: &[],
        also: Also::Nothing,
        limit: MAX_LIMIT,
        map: undeclared_zone,
        folds: false,
    },
    Check {
        id: "inventory_notes",
        columns: &[
            "source_id",
            "run_id",
            "kind",
            "view",
            "dataset_id",
            "detail_json",
        ],
        reads: &[],
        also: Also::Run,
        limit: MAX_LIMIT,
        map: inventory_notes,
        folds: false,
    },
    Check {
        id: TRACE_GAPS,
        columns: &["trace", "host", "severity", "gaps", "kinds", "first_kinds"],
        // A trace loads only with every column of its own.
        reads: &[],
        also: Also::Trace,
        limit: MAX_LIMIT,
        map: trace_gaps,
        folds: false,
    },
    Check {
        id: "web_detections",
        columns: &[
            "host",
            "rule_id",
            "rule_title",
            "level",
            "hits",
            "first_seen",
            "last_seen",
        ],
        reads: &[
            summary("_triage_host", Kind::Any),
            summary("RuleId", Kind::Any),
            summary("RuleTitle", Kind::Any),
            summary("Level", Kind::Any),
            summary("Hits", Kind::Integer),
            summary("FirstSeen", Kind::Timestamp),
            summary("LastSeen", Kind::Timestamp),
        ],
        also: Also::Detections,
        limit: MAX_LIMIT,
        map: web_detections,
        folds: false,
    },
];

/// The result columns `tool_failed` and `tool_empty` return.
const TOOL_COLUMNS: &[&str] = &[
    "source_id",
    "run_id",
    "host",
    "tool",
    "error",
    "records",
    "parsed",
    "failed",
    "reason_samples",
];

/// The check `id`, if the engine has one.
pub(super) fn find(id: &str) -> Option<&'static Check> {
    CHECKS.iter().find(|c| c.id == id)
}

/// `result`'s rows as `check`'s findings. `Internal` when its columns are
/// not the check's, or a cell its function needs is missing or malformed.
pub(super) fn map(check: &Check, ctx: &Ctx<'_>, result: &SqlResult) -> Result<Mapped> {
    if result
        .columns
        .iter()
        .map(String::as_str)
        .ne(check.columns.iter().copied())
    {
        return Err(EngineError::Internal(format!(
            "check {} returned the columns {:?}, not the {:?} its function reads",
            check.id, result.columns, check.columns
        )));
    }
    let rows: Vec<Row<'_>> = result
        .rows
        .iter()
        .map(|cells| Row {
            check: check.id,
            names: check.columns,
            cells,
        })
        .collect();
    let listed = if check.folds {
        rows.len().min(FOLD)
    } else {
        rows.len()
    };
    let findings = (check.map)(ctx, &rows[..listed])?;
    let total = match rows.first() {
        Some(first) if check.folds => first.count("total")?,
        _ => 0,
    };
    let listed = u64::try_from(listed).unwrap_or(u64::MAX);
    if total <= listed {
        return Ok(Mapped {
            // Fewer findings than rows: the check's function folded some.
            truncated: result.truncated || findings.len() < rows.len(),
            findings,
        });
    }
    Ok(Mapped {
        findings: fold(ctx, findings, total - listed, total),
        truncated: true,
    })
}

/// A folding check's `listed` findings when `rest` more rows of `total`
/// have none: over 20 log-clearing events, one line gives the count
/// instead of them all; past the 20 largest record gaps, one line counts
/// the rest.
fn fold(ctx: &Ctx<'_>, mut listed: Vec<Finding>, rest: u64, total: u64) -> Vec<Finding> {
    if ctx.check == "log_cleared" {
        return vec![finding(
            ctx,
            Severity::Red,
            None,
            format!(
                "{total} events cleared an event log or stopped the event log service \
                 (Security 1102, System 104 or 1100)"
            ),
            dataset(None, vec![clearing_chip()], Vec::new(), None),
        )];
    }
    listed.push(finding(
        ctx,
        Severity::Amber,
        None,
        format!(
            "{rest} more record-number {}, none larger than these",
            plural(rest, "gap", "gaps")
        ),
        dataset(None, Vec::new(), vec!["SourceFile".to_string()], None),
    ));
    listed
}

/// One result row, its cells read by column name.
struct Row<'a> {
    check: &'a str,
    names: &'a [&'a str],
    cells: &'a [Option<String>],
}

impl Row<'_> {
    /// The cell of column `name`; `None` when it is NULL.
    fn get(&self, name: &str) -> Option<&str> {
        let at = self.names.iter().position(|n| *n == name)?;
        self.cells.get(at)?.as_deref()
    }

    /// The cell of column `name`, which must not be NULL.
    fn text(&self, name: &str) -> Result<&str> {
        self.get(name).ok_or_else(|| self.bad(name, "is NULL"))
    }

    /// The cell of column `name` as a count: a whole number, 0 or more.
    fn count(&self, name: &str) -> Result<u64> {
        self.text(name)?
            .parse()
            .map_err(|_| self.bad(name, "is not a count"))
    }

    /// The cell of column `name` as a whole number.
    fn int(&self, name: &str) -> Result<i64> {
        self.text(name)?
            .parse()
            .map_err(|_| self.bad(name, "is not a whole number"))
    }

    fn bad(&self, name: &str, what: &str) -> EngineError {
        EngineError::Internal(format!(
            "check {}: a row's {name} {what}, which its query never returns",
            self.check
        ))
    }
}

/// A finding of check `ctx.check`.
fn finding(
    ctx: &Ctx<'_>,
    severity: Severity,
    host: Option<&str>,
    text: String,
    open: FindingOpen,
) -> Finding {
    Finding {
        check: ctx.check.to_string(),
        severity,
        host: host.map(str::to_string),
        text,
        open,
    }
}

/// The first and last instant a date-range chip covers, as UTC text and
/// as shown.
struct Span {
    utc: (String, String),
    shown: (String, String),
}

/// The event log opened scoped to `host`, with `chips`, grouped by `by`;
/// `range` is what the date-range chip among `chips` covers.
fn dataset(
    host: Option<&str>,
    chips: Vec<Chip>,
    by: Vec<String>,
    range: Option<Span>,
) -> FindingOpen {
    let (date_range, date_range_shown) = match range {
        Some(Span { utc, shown }) => (Some(utc), Some(shown)),
        None => (None, None),
    };
    FindingOpen::Dataset {
        relation: EVTX.to_string(),
        host: host.map(str::to_string),
        chips,
        group_by: by,
        date_range,
        date_range_shown,
    }
}

/// The equality chip `column = value`, with id `id`: the filter holds the
/// whole value, the label at most `MAX_CHIP_LABEL` characters of it, as
/// the grid takes a label.
fn equals(id: &str, column: &str, value: &str) -> Chip {
    Chip {
        id: id.to_string(),
        label: cut(&format!("{column} = {value}"), MAX_CHIP_LABEL),
        enabled: true,
        origin: ChipOrigin::Cell,
        filter: eq(column, value),
    }
}

fn eq(column: &str, value: &str) -> FilterNode {
    FilterNode::Leaf(Leaf {
        column: column.to_string(),
        op: Op::Eq,
        value: Value::String(value.to_string()),
        case_sensitive: false,
    })
}

/// Every log-clearing event `log_cleared` reads, as one chip.
fn clearing_chip() -> Chip {
    let event = |channel: &str, ids: &[&str]| {
        let id = if let [one] = ids {
            eq("EventId", one)
        } else {
            FilterNode::Leaf(Leaf {
                column: "EventId".to_string(),
                op: Op::In,
                value: Value::Array(ids.iter().map(|i| Value::String(i.to_string())).collect()),
                case_sensitive: false,
            })
        };
        FilterNode::And(vec![eq("Channel", channel), id])
    };
    Chip {
        id: "attention-cleared".to_string(),
        label: "Security 1102, System 104 or 1100".to_string(),
        enabled: true,
        origin: ChipOrigin::Advanced,
        filter: FilterNode::Or(vec![
            event("Security", &["1102"]),
            event("System", &["104", "1100"]),
        ]),
    }
}

/// The date-range chip from `from` to `to` (R1 text) on the event log's
/// time, with those instants and their shown text.
fn range(ctx: &Ctx<'_>, from: &str, to: &str) -> (Chip, Span) {
    let chip = instant_range_chip(TIME, from, to, ctx.zone, ctx.converts, "attention-range");
    let span = Span {
        utc: (from.to_string(), to.to_string()),
        shown: (shown(ctx, from), shown(ctx, to)),
    };
    (chip, span)
}

/// A time of the event log as the analyst reads it.
fn shown(ctx: &Ctx<'_>, r1: &str) -> String {
    instant_shown(r1, ctx.zone, ctx.converts)
}

/// `seconds` as a length of time: hours (and minutes) under three days,
/// days (and hours) from there.
fn length(seconds: i64) -> String {
    let seconds = seconds.max(0);
    let (days, hours, minutes) = (
        seconds / 86_400,
        seconds % 86_400 / 3_600,
        seconds % 3_600 / 60,
    );
    if seconds < 3 * 86_400 {
        let hours = seconds / 3_600;
        return match (hours, minutes) {
            (0, m) => format!("{m} min"),
            (h, 0) => format!("{h} h"),
            (h, m) => format!("{h} h {m} min"),
        };
    }
    match hours {
        0 => format!("{days} days"),
        h => format!("{days} days {h} h"),
    }
}

fn plural<'a>(n: u64, one: &'a str, many: &'a str) -> &'a str {
    if n == 1 {
        one
    } else {
        many
    }
}

/// The longest cleared-log name a finding shows, an ellipsis marking a cut.
const CLEARED_LOG_MAX: usize = 80;

/// `text` cut to `QUOTE_MAX` characters, an ellipsis marking a cut.
fn quote(text: &str) -> String {
    cut(text, QUOTE_MAX)
}

/// `text` cut to `max` characters (at least 1), an ellipsis marking a cut.
fn cut(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    let mut cut: String = text.chars().take(max.saturating_sub(1)).collect();
    cut.push('…');
    cut
}

/// `log_cleared` (red): one finding per event, opening the host's event log
/// on its channel and event id. Columns: host, time, channel, event_id,
/// cleared_log, total (`map` folds past 20).
///
/// System 104 is logged in System whatever log was cleared, so its channel
/// is never named as the cleared log: the finding names `cleared_log` when
/// the row carries it, and otherwise says an event log was cleared.
/// Security 1102 is the Security log's own clearing.
fn log_cleared(ctx: &Ctx<'_>, rows: &[Row<'_>]) -> Result<Vec<Finding>> {
    rows.iter()
        .map(|r| {
            let host = r.text("host")?;
            let channel = r.text("channel")?;
            let event_id = r.text("event_id")?;
            let at = r
                .get("time")
                .map_or_else(|| "an unknown time".to_string(), |t| shown(ctx, t));
            let text = match event_id {
                "1100" => format!("{channel} event logging stopped on {host} at {at} (event 1100)"),
                "104" => match r
                    .get("cleared_log")
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                {
                    Some(log) => format!(
                        "{} log cleared on {host} at {at} ({channel} event 104)",
                        cut(log, CLEARED_LOG_MAX)
                    ),
                    None => {
                        format!("An event log was cleared on {host} at {at} ({channel} event 104)")
                    }
                },
                _ => format!("{channel} log cleared on {host} at {at} (event {event_id})"),
            };
            Ok(finding(
                ctx,
                Severity::Red,
                Some(host),
                text,
                dataset(
                    Some(host),
                    vec![
                        equals("attention-channel", "Channel", channel),
                        equals("attention-event", "EventId", event_id),
                    ],
                    Vec::new(),
                    None,
                ),
            ))
        })
        .collect()
}

/// `channel_window` (amber): a log whose span is under a quarter of the
/// host's longest, opening the host's event log grouped by channel.
/// Columns: host, channel, events, first_event, last_event, span_seconds,
/// longest_channel, longest_seconds.
fn channel_window(ctx: &Ctx<'_>, rows: &[Row<'_>]) -> Result<Vec<Finding>> {
    rows.iter()
        .map(|r| {
            let host = r.text("host")?;
            let channel = r.text("channel")?;
            let longest = r.text("longest_channel")?;
            Ok(finding(
                ctx,
                Severity::Amber,
                Some(host),
                format!(
                    "{channel} on {host} spans only {} ({} to {}), under a quarter of \
                     {longest}'s {}",
                    length(r.int("span_seconds")?),
                    shown(ctx, r.text("first_event")?),
                    shown(ctx, r.text("last_event")?),
                    length(r.int("longest_seconds")?),
                ),
                dataset(Some(host), Vec::new(), vec!["Channel".to_string()], None),
            ))
        })
        .collect()
}

/// `blackout_gap`: an aligned gap (info), "likely powered off", or one
/// channel silent while another logs (amber); each opens the host's event
/// log over the gap an hour wider at each end. Columns: host, kind,
/// channels, gap_start, gap_end, gap_seconds, inside_channels, open_from,
/// open_to.
fn blackout_gap(ctx: &Ctx<'_>, rows: &[Row<'_>]) -> Result<Vec<Finding>> {
    rows.iter()
        .map(|r| {
            let host = r.text("host")?;
            let channels = r.text("channels")?;
            let length = length(r.int("gap_seconds")?);
            let start = shown(ctx, r.text("gap_start")?);
            let end = shown(ctx, r.text("gap_end")?);
            let (chip, span) = range(ctx, r.text("open_from")?, r.text("open_to")?);
            let open = dataset(Some(host), vec![chip], Vec::new(), Some(span));
            let (severity, text) = match r.text("kind")? {
                "aligned" => (
                    Severity::Info,
                    format!(
                        "{host} likely powered off: no event in {channels} for {length}, \
                         {start} to {end}"
                    ),
                ),
                _ => (
                    Severity::Amber,
                    format!(
                        "{channels} on {host} is silent for {length}, {start} to {end}, while \
                         {} logged events",
                        r.text("inside_channels")?
                    ),
                ),
            };
            Ok(finding(ctx, severity, Some(host), text, open))
        })
        .collect()
}

/// `record_gap` (amber): a jump in a log file's record numbers, opening the
/// host's rows of that file around the gap. Columns: host, source_file,
/// after_record, next_record, missing, after_time, next_time, total (`map`
/// folds past the 20 largest).
fn record_gap(ctx: &Ctx<'_>, rows: &[Row<'_>]) -> Result<Vec<Finding>> {
    rows.iter()
        .map(|r| {
            let host = r.text("host")?;
            let file = r.text("source_file")?;
            let missing = r.count("missing")?;
            let mut chips = vec![equals("attention-file", "SourceFile", file)];
            let mut text = format!(
                "{} on {host}: {missing} {} missing after record {} (the next is {})",
                quote(file),
                plural(missing, "record", "records"),
                r.text("after_record")?,
                r.text("next_record")?,
            );
            let mut span = None;
            if let (Some(from), Some(to)) = (r.get("after_time"), r.get("next_time")) {
                let (chip, both) = range(ctx, from, to);
                text.push_str(&format!(", between {} and {}", both.shown.0, both.shown.1));
                chips.push(chip);
                span = Some(both);
            }
            Ok(finding(
                ctx,
                Severity::Amber,
                Some(host),
                text,
                dataset(Some(host), chips, Vec::new(), span),
            ))
        })
        .collect()
}

/// `conversion_failures` (amber): one per relation and column, opening the
/// failed values. Columns: relation, column, failures.
fn conversion_failures(ctx: &Ctx<'_>, rows: &[Row<'_>]) -> Result<Vec<Finding>> {
    rows.iter()
        .map(|r| {
            let relation = r.text("relation")?;
            let column = r.text("column")?;
            let failures = r.count("failures")?;
            Ok(finding(
                ctx,
                Severity::Amber,
                None,
                format!(
                    "{relation}.{column}: {failures} {} failed to convert",
                    plural(failures, "value", "values")
                ),
                FindingOpen::ConversionFailures {
                    relation: relation.to_string(),
                    column: column.to_string(),
                },
            ))
        })
        .collect()
}

/// A manifest check's row: its host and tool (a name the manifest left out
/// shown as such), and the tool log it opens.
fn tool_row<'a>(r: &'a Row<'_>) -> Result<(&'a str, &'a str, FindingOpen)> {
    let host = r.get("host").unwrap_or("(unnamed host)");
    let tool = r.get("tool").unwrap_or("(unnamed tool)");
    let open = FindingOpen::ToolLog {
        source_id: r.int("source_id")?,
        host: host.to_string(),
        tool: tool.to_string(),
        error: r.get("error").map(str::to_string),
        reason_samples: reason_samples(r.get("reason_samples")),
        records: r.get("records").and_then(|v| v.parse().ok()).unwrap_or(0),
        failed: r.get("failed").and_then(|v| v.parse().ok()).unwrap_or(0),
    };
    Ok((host, tool, open))
}

/// The most reason samples a tool log carries.
const MAX_REASON_SAMPLES: usize = 20;

/// A manifest's `reason_samples` (JSON text, as the check's query returns
/// it) as display lines: the first `MAX_REASON_SAMPLES` entries of its
/// array, each cut to `MAX_CHIP_LABEL` characters. The text came from a
/// manifest the load already bounded; anything but an array is no samples.
fn reason_samples(json: Option<&str>) -> Vec<String> {
    let Some(Value::Array(items)) = json.and_then(|j| serde_json::from_str(j).ok()) else {
        return Vec::new();
    };
    items
        .into_iter()
        .take(MAX_REASON_SAMPLES)
        .map(|v| match v {
            Value::String(s) => cut(&s, MAX_CHIP_LABEL),
            other => cut(&other.to_string(), MAX_CHIP_LABEL),
        })
        .collect()
}

/// `tool_failed` (amber): "failed", with the manifest's error or the count
/// of inputs that failed. Columns: source_id, run_id, host, tool, error,
/// records, parsed, failed, reason_samples.
fn tool_failed(ctx: &Ctx<'_>, rows: &[Row<'_>]) -> Result<Vec<Finding>> {
    rows.iter()
        .map(|r| {
            let (host, tool, open) = tool_row(r)?;
            let why = match r.get("error") {
                Some(error) => quote(error),
                None => {
                    let failed = r.count("failed")?;
                    format!(
                        "{failed} {} failed and it wrote no record",
                        plural(failed, "input", "inputs")
                    )
                }
            };
            Ok(finding(
                ctx,
                Severity::Amber,
                Some(host),
                format!("{tool} failed on {host}: {why}"),
                open,
            ))
        })
        .collect()
}

/// `tool_damaged` (amber): files a tool read only in part, with the first of
/// them and what it lost. Columns: as `tool_failed`'s, and damaged.
fn tool_damaged(ctx: &Ctx<'_>, rows: &[Row<'_>]) -> Result<Vec<Finding>> {
    rows.iter()
        .map(|r| {
            let (host, tool, open) = tool_row(r)?;
            let damaged = r.count("damaged")?;
            let mut text = format!(
                "{tool} on {host}: {damaged} damaged {}, read only in part",
                plural(damaged, "file", "files")
            );
            if let Some(first) = reason_samples(r.get("reason_samples")).first() {
                text += &format!(
                    "; {}{}",
                    if damaged == 1 { "" } else { "the first: " },
                    quote(first)
                );
            }
            Ok(finding(ctx, Severity::Amber, Some(host), text, open))
        })
        .collect()
}

/// `tool_empty` (info): "none", a tool that ran and wrote nothing. Columns:
/// as `tool_failed`'s.
fn tool_empty(ctx: &Ctx<'_>, rows: &[Row<'_>]) -> Result<Vec<Finding>> {
    rows.iter()
        .map(|r| {
            let (host, tool, open) = tool_row(r)?;
            Ok(finding(
                ctx,
                Severity::Info,
                Some(host),
                format!("{tool} on {host}: none; it ran and wrote no record"),
                open,
            ))
        })
        .collect()
}

/// `undeclared_zone` (info): a loose file's time column with no declared
/// zone, opening its zone declaration. Columns: relation, column.
fn undeclared_zone(ctx: &Ctx<'_>, rows: &[Row<'_>]) -> Result<Vec<Finding>> {
    rows.iter()
        .map(|r| {
            let relation = r.text("relation")?;
            let column = r.text("column")?;
            Ok(finding(
                ctx,
                Severity::Info,
                None,
                format!(
                    "{relation}.{column}: no zone declared, so its times are shown as written \
                     and kept off the timeline"
                ),
                FindingOpen::DeclareZone {
                    relation: relation.to_string(),
                    column: column.to_string(),
                },
            ))
        })
        .collect()
}

/// `inventory_notes` (amber): a run's warning or dropped type override,
/// opening the entry as the run held it. Columns: source_id, run_id, kind,
/// view, dataset_id, detail_json.
fn inventory_notes(ctx: &Ctx<'_>, rows: &[Row<'_>]) -> Result<Vec<Finding>> {
    rows.iter()
        .map(|r| {
            let source_id = r.int("source_id")?;
            let detail_json = r.text("detail_json")?;
            let run = r
                .get("run_id")
                .map_or_else(|| format!("source {source_id}"), |id| format!("run {id}"));
            // Text the generator wrote: read for its fields, and shown as it
            // is when it has none of them. Bounded before it is parsed; the
            // SQL path already refuses a longer cell.
            if detail_json.chars().nth(ENGINE_CELL_MAX).is_some() {
                return Err(r.bad("detail_json", "is over ENGINE_CELL_MAX characters"));
            }
            let detail: Value = serde_json::from_str(detail_json).unwrap_or(Value::Null);
            let field = |name: &str| detail.get(name).and_then(Value::as_str);
            let text = match (r.text("kind")?, &detail) {
                ("warning", Value::String(message)) => {
                    format!("The {run} warned: {}", quote(message))
                }
                ("dropped_override", _) => match (field("view"), field("column")) {
                    (Some(view), Some(column)) => format!(
                        "The {run} dropped the type override of {view}.{column} as {}",
                        field("declared_type").unwrap_or("(no type)")
                    ),
                    _ => format!("The {run} dropped a type override: {}", quote(detail_json)),
                },
                (kind, _) => format!("The {run} noted a {kind}: {}", quote(detail_json)),
            };
            Ok(finding(
                ctx,
                Severity::Amber,
                None,
                text,
                FindingOpen::Inventory {
                    source_id,
                    detail_json: detail_json.to_string(),
                },
            ))
        })
        .collect()
}

/// The longest gap kind a finding shows, an ellipsis marking a cut.
const GAP_KIND_MAX: usize = 80;

/// `trace_gaps`: what a trace could not see of a host, one line however many
/// gaps there are, opening the host's gaps of that trace. Its severity is the
/// query's, which lists the kinds that are info, and so are the words for a
/// kind; one it does not know comes by its own name. Columns: trace, host (empty
/// for the gaps that name none), severity, gaps, kinds, first_kinds.
fn trace_gaps(ctx: &Ctx<'_>, rows: &[Row<'_>]) -> Result<Vec<Finding>> {
    rows.iter()
        .map(|r| {
            let trace = r.text("trace")?;
            let host = Some(r.text("host")?).filter(|h| !h.is_empty());
            let severity = match r.text("severity")? {
                "info" => Severity::Info,
                _ => Severity::Amber,
            };
            let gaps = r.count("gaps")?;
            let first: Vec<String> = serde_json::from_str(r.text("first_kinds")?)
                .map_err(|_| r.bad("first_kinds", "is not a list of texts"))?;
            let shown: Vec<String> = first
                .iter()
                .map(|kind| match kind.trim() {
                    "" => "no kind given".to_string(),
                    _ => cut(kind, GAP_KIND_MAX),
                })
                .collect();
            let listed = u64::try_from(first.len()).unwrap_or(u64::MAX);
            let rest = match r.count("kinds")?.saturating_sub(listed) {
                0 => String::new(),
                n => format!(" and {n} more"),
            };
            // Two traces can have names that differ only in case.
            let mut chips = vec![Chip {
                filter: FilterNode::Leaf(Leaf {
                    column: "trace".to_string(),
                    op: Op::Eq,
                    value: Value::String(trace.to_string()),
                    case_sensitive: true,
                }),
                ..equals("attention-trace", "trace", trace)
            }];
            let about = match host {
                Some(host) => format!(", {host}: {gaps} {}", plural(gaps, "gap", "gaps")),
                None => {
                    chips.push(no_host_chip());
                    format!(
                        ": {gaps} {} no host",
                        plural(gaps, "gap that names", "gaps that name")
                    )
                }
            };
            Ok(finding(
                ctx,
                severity,
                host,
                format!("Trace {}{about}: {}{rest}", quote(trace), shown.join(", ")),
                FindingOpen::Dataset {
                    relation: TRACE_GAPS.to_string(),
                    host: host.map(str::to_string),
                    chips,
                    group_by: Vec::new(),
                    date_range: None,
                    date_range_shown: None,
                },
            ))
        })
        .collect()
}

/// The rows that name no host, which a grid's host scope would show as a
/// blank name.
fn no_host_chip() -> Chip {
    let column = "_triage_host";
    Chip {
        id: "attention-no-host".to_string(),
        label: format!("{column} is empty"),
        enabled: true,
        origin: ChipOrigin::Advanced,
        filter: FilterNode::Leaf(Leaf {
            column: column.to_string(),
            op: Op::IsEmpty,
            value: Value::Null,
            case_sensitive: false,
        }),
    }
}

/// `web_detections`: a rule that matched a host's web logs, red for a
/// critical or high one and amber for a medium one, opening the host's rows
/// of that rule; then per host one line (info) that counts its low and
/// informational rules, opening all its detections. A level the suite does
/// not write is amber, never folded away. Columns: host, rule_id,
/// rule_title, level, hits, first_seen, last_seen.
fn web_detections(ctx: &Ctx<'_>, rows: &[Row<'_>]) -> Result<Vec<Finding>> {
    let opens = |host: &str, chips: Vec<Chip>| FindingOpen::Dataset {
        relation: DETECTIONS.to_string(),
        host: Some(host.to_string()),
        chips,
        group_by: Vec::new(),
        date_range: None,
        date_range_shown: None,
    };
    let mut findings = Vec::new();
    // Each host's low and informational rules and their rows.
    let mut minor: BTreeMap<&str, (u64, u64)> = BTreeMap::new();
    for r in rows {
        let host = r.text("host")?;
        let level = r.text("level")?;
        let hits = r.count("hits")?;
        let severity = match level {
            "critical" | "high" => Severity::Red,
            "low" | "informational" => {
                let (rules, total) = minor.entry(host).or_default();
                *rules += 1;
                *total = total.saturating_add(hits);
                continue;
            }
            _ => Severity::Amber,
        };
        let rule_id = r.text("rule_id")?;
        let mut text = format!(
            "{} ({}) on {host}: {hits} {}",
            quote(r.text("rule_title")?),
            quote(level),
            plural(hits, "hit", "hits")
        );
        // IISTriage's times are UTC whatever the event log's are.
        let at = |name: &str| r.get(name).map(|t| instant_shown(t, ctx.zone, true));
        if let (Some(first), Some(last)) = (at("first_seen"), at("last_seen")) {
            text.push_str(&format!(", {first}"));
            if last != first {
                text.push_str(&format!(" to {last}"));
            }
        }
        findings.push(finding(
            ctx,
            severity,
            Some(host),
            text,
            opens(host, vec![equals("attention-rule", "RuleId", rule_id)]),
        ));
    }
    findings.extend(minor.into_iter().map(|(host, (rules, total))| {
        finding(
            ctx,
            Severity::Info,
            Some(host),
            format!(
                "{host}: {rules} low/informational {} hit, {total} {}",
                plural(rules, "rule", "rules"),
                plural(total, "row", "rows")
            ),
            opens(host, Vec::new()),
        )
    }));
    Ok(findings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::notebook::{starter, starter_header};

    /// A tool log carries at most 20 samples, each cut to the chip-label
    /// cap; a sample that is not a string is its JSON text; anything but an
    /// array (or no samples) is none.
    #[test]
    fn reason_samples_are_bounded() {
        let many: Vec<String> = (0..25).map(|i| format!("s{i}")).collect();
        let got = reason_samples(Some(&serde_json::to_string(&many).unwrap()));
        assert_eq!(got.len(), MAX_REASON_SAMPLES);
        assert_eq!((got[0].as_str(), got[19].as_str()), ("s0", "s19"));

        let long = "x".repeat(MAX_CHIP_LABEL + 50);
        let got = reason_samples(Some(&serde_json::to_string(&[&long]).unwrap()));
        assert_eq!(got[0].chars().count(), MAX_CHIP_LABEL);
        assert!(got[0].ends_with('…'));

        assert_eq!(reason_samples(Some(r#"[3, {"a":1}]"#)), ["3", r#"{"a":1}"#]);
        for none in [
            None,
            Some("null"),
            Some("{}"),
            Some("not json"),
            Some("\"x\""),
        ] {
            assert!(reason_samples(none).is_empty(), "{none:?}");
        }
    }

    /// Each check's columns are its starter file's `-- columns:` line, and
    /// every check file has its function.
    #[test]
    fn each_function_reads_the_columns_its_file_names() {
        let files: Vec<_> = starter()
            .into_iter()
            .filter_map(|q| Some((q.check.clone()?, q)))
            .collect();
        assert_eq!(
            files.iter().map(|(id, _)| id.as_str()).collect::<Vec<_>>(),
            CHECKS.iter().map(|c| c.id).collect::<Vec<_>>()
        );
        for (id, q) in &files {
            let check = find(id).unwrap();
            assert_eq!(starter_header(&q.sql).columns, check.columns, "{id}");
            // The relations it reads columns of are relations it needs.
            for reads in check.reads {
                assert!(q.needs.iter().any(|n| n == reads.relation), "{id}");
            }
            // A folding check reads one row past the fold and its total.
            assert_eq!(check.folds, check.limit == FOLD_PAGE, "{id}");
            assert_eq!(check.folds, check.columns.contains(&"total"), "{id}");
        }
    }

    fn ctx(check: &str) -> Ctx<'_> {
        Ctx {
            check,
            zone: "UTC",
            converts: true,
        }
    }

    fn result(check: &Check, rows: Vec<Vec<Option<String>>>, truncated: bool) -> SqlResult {
        SqlResult {
            columns: check.columns.iter().map(|c| c.to_string()).collect(),
            types: vec!["VARCHAR".into(); check.columns.len()],
            time_semantics: vec![None; check.columns.len()],
            rows,
            truncated,
            cells_clipped: false,
            row_id_column: None,
        }
    }

    fn cells(values: &[&str]) -> Vec<Option<String>> {
        values.iter().map(|v| Some(v.to_string())).collect()
    }

    #[test]
    fn over_twenty_clearings_fold_into_one_count() {
        let check = find("log_cleared").unwrap();
        let row = |total: &str| {
            let mut row = cells(&["WS01", "2026-01-03T02:33:20.000000Z", "Security", "1102"]);
            row.push(None);
            row.extend(cells(&[total]));
            row
        };
        // Twenty are each a finding.
        let twenty = map(
            check,
            &ctx(check.id),
            &result(check, vec![row("20"); 20], false),
        )
        .unwrap();
        assert_eq!(twenty.findings.len(), 20);
        assert!(!twenty.truncated);
        // The 21 read of 25 become one line with the count.
        let many = map(
            check,
            &ctx(check.id),
            &result(check, vec![row("25"); 21], true),
        )
        .unwrap();
        assert!(many.truncated);
        assert_eq!(many.findings.len(), 1);
        let f = &many.findings[0];
        assert_eq!(f.severity, Severity::Red);
        assert_eq!(f.host, None);
        assert!(f.text.starts_with("25 events cleared"), "{}", f.text);
        let FindingOpen::Dataset { chips, .. } = &f.open else {
            panic!("{:?}", f.open);
        };
        assert_eq!(chips, &[clearing_chip()]);
    }

    /// System 104 is logged in System whichever log was cleared: the
    /// finding names the cleared log from the row's `cleared_log` (the map's
    /// "The Application log file was cleared"), never the System channel
    /// that logged it, and with none says an event log was cleared. Security
    /// 1102 is the Security log's own clearing and names it.
    #[test]
    fn a_104_names_the_cleared_log_and_never_the_channel_that_logged_it() {
        let check = find("log_cleared").unwrap();
        let row = |channel: &str, id: &str, cleared: Option<&str>| {
            let mut row = cells(&["WS01", "2026-01-03T02:33:20.000000Z", channel, id]);
            row.push(cleared.map(str::to_string));
            row.extend(cells(&["3"]));
            row
        };
        let rows = vec![
            row("System", "104", Some("Application")),
            row("System", "104", None),
            row("Security", "1102", None),
        ];
        let out = map(check, &ctx(check.id), &result(check, rows, false)).unwrap();
        let texts: Vec<&str> = out.findings.iter().map(|f| f.text.as_str()).collect();
        assert_eq!(
            texts,
            [
                "Application log cleared on WS01 at 2026-01-03 02:33:20 (System event 104)",
                "An event log was cleared on WS01 at 2026-01-03 02:33:20 (System event 104)",
                "Security log cleared on WS01 at 2026-01-03 02:33:20 (event 1102)",
            ]
        );
        assert!(
            texts[..2].iter().all(|t| !t.contains("System log")),
            "{texts:?}"
        );
    }

    #[test]
    fn record_gaps_past_the_largest_twenty_are_one_line() {
        let check = find("record_gap").unwrap();
        let row = |missing: usize| {
            cells(&[
                "WS01",
                r"C:\Logs\Security.evtx",
                "4",
                "8",
                &missing.to_string(),
                "2026-01-03T02:00:00.000000Z",
                "2026-01-03T02:33:20.000000Z",
                "27",
            ])
        };
        let rows: Vec<_> = (0..21).map(|i| row(100 - i)).collect();
        let out = map(check, &ctx(check.id), &result(check, rows, true)).unwrap();
        assert!(out.truncated);
        assert_eq!(out.findings.len(), 21);
        assert!(out.findings[19].text.contains("81 records missing"));
        let last = &out.findings[20];
        assert_eq!(last.host, None);
        assert_eq!(
            last.text,
            "7 more record-number gaps, none larger than these"
        );
    }

    #[test]
    fn a_result_that_is_not_the_checks_is_internal() {
        let check = find("undeclared_zone").unwrap();
        let mut wrong = result(check, vec![cells(&["notes_csv", "When"])], false);
        wrong.columns.reverse();
        assert!(matches!(
            map(check, &ctx(check.id), &wrong),
            Err(EngineError::Internal(_))
        ));
        // A NULL where the query never writes one is internal too.
        let null = result(check, vec![vec![None, Some("When".into())]], false);
        assert!(matches!(
            map(check, &ctx(check.id), &null),
            Err(EngineError::Internal(_))
        ));
    }

    #[test]
    fn lengths_read_in_hours_then_days() {
        assert_eq!(length(93_600), "26 h");
        assert_eq!(length(108_000), "30 h");
        assert_eq!(length(86_400 + 90), "24 h 1 min");
        assert_eq!(length(59), "0 min");
        assert_eq!(length(345_600), "4 days");
        assert_eq!(length(8_208_000), "95 days");
        assert_eq!(length(34 * 86_400 + 23 * 3_600), "34 days 23 h");
        // Total over its whole type: no panic, nothing negative.
        for s in [i64::MIN, -1, 0, i64::MAX] {
            assert!(!length(s).starts_with('-'));
        }
    }
}
