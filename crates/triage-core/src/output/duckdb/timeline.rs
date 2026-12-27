//! `timeline.sql`: one generated view, `triage_timeline`, with one row per
//! timestamped event across the run's main artifact datasets -- the question
//! "what happened between T1 and T2" as one query instead of a hand-written
//! `UNION` per artifact.
//!
//! A pure function of the inventory, like `render_coverage`, and always
//! loadable: a leg is emitted only when its dataset has an included file and
//! every column the leg reads, because DuckDB binds views eagerly and a leg
//! naming a missing column would fail the whole `.read`. With no legs at all
//! the view is a typed empty `SELECT`.
//!
//! Every leg casts its timestamp with `TRY_CAST(.. AS TIMESTAMP)`, which is a
//! no-op on a declared TIMESTAMP column and parses the ISO-8601 text the
//! untyped datasets (browser, registry, shellbags) carry. Rows before
//! 1980-01-02 are dropped: 1601, 1970 and the 1980-01-01 DOS epoch are the
//! placeholders these tools write for "no value", and they would otherwise
//! sort to the front of every timeline.

use super::inventory::{Dataset, Inventory};
use super::sql::{quote_ident, quote_literal};

pub const TIMELINE_VIEW: &str = "triage_timeline";

/// The earliest instant a timeline row may carry. See the module comment.
const CUTOFF: &str = "1980-01-02 00:00:00";

/// The longest `summary` a row carries, so one wide payload cannot dominate a
/// result set.
const SUMMARY_MAX: usize = 500;

/// One dataset's contribution to the timeline.
struct Leg {
    tool: &'static str,
    /// Compared case insensitively: RETriage names its datasets after the
    /// plugin and hive (`BamDam_SYSTEM`).
    dataset_id: &'static str,
    /// The short label a row carries in `source`.
    source: &'static str,
    ts: &'static str,
    /// Becomes `NULL` when the dataset has no such column; it never skips the
    /// leg.
    user: Option<&'static str>,
    summary: &'static [&'static str],
    /// Legs sharing a group are alternatives, preferred in table order: only
    /// the first one emitted counts.
    group: Option<&'static str>,
    /// Rows whose `column` holds one of these values are not events. The
    /// column is required, like a summary column.
    exclude: Option<(&'static str, &'static [&'static str])>,
}

// Deliberately absent, so nobody adds them back by accident:
// - SRUM: its rows are hourly buckets, not instants.
// - AppCompatCache LastModifiedTimeUTC: a file mtime, not an event.
// - MFT $STANDARD_INFORMATION times: user-settable; $FN creation and the USN
//   journal cover the same ground.
const LEGS: &[Leg] = &[
    Leg {
        tool: "EvtxTriage",
        dataset_id: "events",
        source: "EVTX",
        ts: "TimeCreated",
        user: Some("UserName"),
        summary: &[
            "Channel",
            "EventId",
            "MapDescription",
            "ExecutableInfo",
            "PayloadData1",
            "PayloadData2",
        ],
        group: None,
        exclude: None,
    },
    Leg {
        tool: "PETriage",
        dataset_id: "timeline",
        source: "Prefetch",
        ts: "RunTime",
        user: None,
        summary: &["ExecutableName"],
        group: None,
        exclude: None,
    },
    Leg {
        tool: "PcaTriage",
        dataset_id: "general_db",
        source: "PCA",
        ts: "RunTime",
        user: None,
        summary: &["Path", "RunStatus"],
        group: None,
        exclude: None,
    },
    Leg {
        tool: "PcaTriage",
        dataset_id: "app_launch",
        source: "PCA launch",
        ts: "LastRun",
        user: None,
        summary: &["Path"],
        group: None,
        exclude: None,
    },
    Leg {
        tool: "MFTriage",
        dataset_id: "mft",
        source: "MFT created ($FN)",
        ts: "Created0x30",
        user: None,
        summary: &["ParentPath", "FileName"],
        group: None,
        exclude: None,
    },
    Leg {
        tool: "MFTriage",
        dataset_id: "usn",
        source: "USN",
        ts: "UpdateTimestamp",
        user: None,
        summary: &["ParentPath", "Name", "UpdateReasons"],
        group: None,
        exclude: None,
    },
    Leg {
        tool: "RBTriage",
        dataset_id: "main",
        source: "RecycleBin",
        ts: "DeletedOn",
        user: Some("TriageUser"),
        summary: &["FileName"],
        group: None,
        exclude: None,
    },
    Leg {
        tool: "LETriage",
        dataset_id: "main",
        source: "LNK",
        ts: "SourceModified",
        user: Some("TriageUser"),
        summary: &["LocalPath", "TargetIDAbsolutePath", "Arguments"],
        group: None,
        exclude: None,
    },
    Leg {
        tool: "JLETriage",
        dataset_id: "auto",
        source: "JumpList",
        ts: "LastModified",
        user: Some("TriageUser"),
        summary: &["Path"],
        group: None,
        exclude: None,
    },
    Leg {
        tool: "SBETriage",
        dataset_id: "shellbags",
        source: "ShellBag",
        ts: "LastInteracted",
        user: Some("TriageUser"),
        summary: &["AbsolutePath"],
        group: None,
        exclude: None,
    },
    Leg {
        tool: "BrowserTriage",
        dataset_id: "timeline",
        source: "Browser",
        ts: "Timestamp",
        user: Some("TriageUser"),
        summary: &["Timestamp Type", "Artifact", "Value"],
        group: None,
        // A cookie's expiry is a deadline, not an event.
        exclude: Some(("Timestamp Type", &["Cookie Expires"])),
    },
    Leg {
        tool: "RETriage",
        dataset_id: "BamDam_SYSTEM",
        source: "BAM",
        ts: "ExecutionTime",
        user: None,
        summary: &["Program"],
        group: None,
        exclude: None,
    },
    Leg {
        tool: "RETriage",
        dataset_id: "UserAssist_NTUSER.DAT",
        source: "UserAssist",
        ts: "LastExecuted",
        user: None,
        summary: &["ProgramName"],
        group: None,
        exclude: None,
    },
    Leg {
        tool: "RETriage",
        dataset_id: "TaskCache_SOFTWARE",
        source: "Task created",
        ts: "CreatedOn",
        user: None,
        summary: &["Path", "Command", "Arguments"],
        group: None,
        exclude: None,
    },
    Leg {
        tool: "RETriage",
        dataset_id: "Services_SYSTEM",
        source: "Service key",
        ts: "NameKeyLastWrite",
        user: None,
        summary: &["Name", "ImagePath"],
        group: None,
        exclude: None,
    },
    Leg {
        tool: "WxTTriage",
        dataset_id: "activity",
        source: "Activity",
        ts: "StartTime",
        user: Some("TriageUser"),
        summary: &["Executable", "DisplayText"],
        group: None,
        exclude: None,
    },
    // JSON before CSV, the order `stacks.rs` prefers: the same timeline,
    // published twice.
    Leg {
        tool: "ext_hayabusa-json",
        dataset_id: "timeline",
        source: "Sigma",
        ts: "Timestamp",
        user: None,
        summary: &["Level", "RuleTitle", "Channel", "EventID"],
        group: Some("hayabusa"),
        exclude: None,
    },
    Leg {
        tool: "ext_hayabusa-csv",
        dataset_id: "timeline",
        source: "Sigma",
        ts: "Timestamp",
        user: None,
        summary: &["Level", "RuleTitle", "Channel", "EventID"],
        group: Some("hayabusa"),
        exclude: None,
    },
];

/// Typed so an empty run still yields a loadable view with the documented schema.
const EMPTY: &str = "SELECT NULL::TIMESTAMP AS ts, NULL::VARCHAR AS source, \
NULL::VARCHAR AS view_name, NULL::VARCHAR AS ts_column, NULL::VARCHAR AS host, \
NULL::VARCHAR AS user_name, NULL::VARCHAR AS summary, NULL::VARCHAR AS output_file \
WHERE false;\n";

pub fn render_timeline(inv: &Inventory) -> String {
    let mut groups_done: Vec<&str> = Vec::new();
    let mut legs = Vec::new();
    for leg in LEGS {
        if leg.group.is_some_and(|g| groups_done.contains(&g)) {
            continue;
        }
        let Some(sql) = inv
            .datasets
            .iter()
            .filter(|d| d.tool == leg.tool && d.dataset_id.eq_ignore_ascii_case(leg.dataset_id))
            .filter(|d| d.files.iter().any(|f| f.included_in_view))
            .find_map(|d| render_leg(leg, d))
        else {
            continue;
        };
        if let Some(g) = leg.group {
            groups_done.push(g);
        }
        legs.push(sql);
    }

    let mut out = String::new();
    out.push_str("-- Generated by TriageSuite. Read after views.sql.\n");
    out.push_str(&format!(
        "-- {TIMELINE_VIEW}: one row per timestamped event across the main artifact datasets. Generation {}.\n",
        comment_safe(&inv.generation)
    ));
    out.push_str(&format!("-- run_id: {}\n", comment_safe(&inv.run_id)));
    out.push_str(&format!("CREATE OR REPLACE VIEW {TIMELINE_VIEW} AS\n"));
    if legs.is_empty() {
        out.push_str(EMPTY);
    } else {
        out.push_str(&legs.join("\nUNION ALL\n"));
        out.push_str(";\n");
    }
    out
}

/// The leg's SELECT over `dataset`, or `None` when the dataset lacks the
/// timestamp column or any summary column.
fn render_leg(leg: &Leg, dataset: &Dataset) -> Option<String> {
    let ts = column(dataset, leg.ts)?;
    let summary = leg
        .summary
        .iter()
        .map(|c| column(dataset, c).map(|c| format!("{}::VARCHAR", quote_ident(c))))
        .collect::<Option<Vec<_>>>()?;
    let user = leg
        .user
        .and_then(|u| column(dataset, u))
        .map_or_else(|| "NULL".to_string(), quote_ident);
    let exclude = match leg.exclude {
        None => String::new(),
        Some((name, values)) => format!(
            " AND coalesce({}::VARCHAR, '') NOT IN ({})",
            quote_ident(column(dataset, name)?),
            values
                .iter()
                .map(|v| quote_literal(v))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    };
    let ts_expr = format!("TRY_CAST({} AS TIMESTAMP)", quote_ident(ts));
    Some(format!(
        "SELECT {ts_expr} AS ts, {source} AS source, {view} AS view_name, {ts_name} AS ts_column, \
         {host}::VARCHAR AS host, {user}::VARCHAR AS user_name, \
         left(concat_ws(' | ', {summary}), {SUMMARY_MAX}) AS summary, \
         {output_file}::VARCHAR AS output_file \
         FROM {from} WHERE {ts_expr} >= TIMESTAMP '{CUTOFF}'{exclude}",
        source = quote_literal(leg.source),
        view = quote_literal(&dataset.view),
        ts_name = quote_literal(ts),
        host = quote_ident(&dataset.metadata_columns.host),
        summary = summary.join(", "),
        output_file = quote_ident(&dataset.metadata_columns.output_file),
        from = quote_ident(&dataset.view),
    ))
}

/// The dataset's own spelling of `name`, compared case insensitively because
/// DuckDB resolves identifiers that way.
fn column<'a>(dataset: &'a Dataset, name: &str) -> Option<&'a str> {
    dataset
        .columns
        .iter()
        .find(|c| c.eq_ignore_ascii_case(name))
        .map(String::as_str)
}

/// Same rule as `render::comment_safe`: runtime values interpolated after `--`
/// must not contain a newline that would end the comment.
fn comment_safe(value: &str) -> String {
    value
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}
