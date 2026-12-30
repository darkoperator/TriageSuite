//! `stacks.sql` as a pure function of the inventory.
//!
//! Takajo reproduces a handful of frequency stacks over Hayabusa's detection
//! timeline -- processes, services, logons -- one CSV per host. Those are
//! queries, not evidence, and a query is cheaper to ship as SQL than as an
//! ingestion layer that has to be kept in step with Takajo's output as it
//! changes. So this renders them, spanning hosts, from the timeline dataset
//! the run already published.
//!
//! Three rules shape the file.
//!
//! **Nothing is emitted without a Hayabusa timeline.** DuckDB binds a view
//! eagerly -- `CREATE VIEW v AS SELECT * FROM missing` fails at creation, not
//! at first query -- so a `stacks.sql` naming a view that does not exist
//! fails the whole `.read`. A run without Hayabusa is the common case, and it
//! gets no file at all rather than an empty or broken one.
//!
//! **The base view is typed here rather than in `ExternalOutputs`.** An
//! external dataset carries no declared column types: `ExternalOutputs` has
//! no field for them, and giving it one would change a struct three call
//! sites construct in order to type three columns of one tool's output. The
//! same three columns cost one `TRY_CAST` each in this layer. If external
//! datasets ever need types generally, that is its own change and this
//! comment is the note that it was considered, not overlooked.
//!
//! **`Details` is normalized once.** Hayabusa's JSONL gives it as a
//! `MAP(VARCHAR, JSON)`; its CSV packs the same thing into a
//! `Key: value ¦ Key: value` string. The base view turns whichever it got
//! into one `MAP(VARCHAR, VARCHAR)`, so every stack below it is the same SQL
//! either way and the source difference lives in exactly one expression.

use crate::output::duckdb::inventory::{Dataset, DatasetReader, Inventory};
use crate::output::duckdb::sql::{quote_ident, quote_literal};
use std::fmt::Write as _;

/// The tool names Hayabusa's two timeline publications are inventoried
/// under, most preferred first.
///
/// These are the orchestrator's own plan-arm names (`hayabusa-csv`,
/// `hayabusa-json`), prefixed with `ext_` by the builder. Naming them here
/// couples this renderer to those strings on purpose: the alternative is
/// sniffing a dataset's columns and guessing it is a Hayabusa timeline,
/// which would claim any CSV that happens to have a `RuleTitle`.
///
/// JSON first. Its `Details` needs no unpacking, and its values keep the
/// separators (`¦`, `: `) that the CSV packing is ambiguous about.
pub const TIMELINE_TOOLS: &[(&str, DatasetReader)] = &[
    ("ext_hayabusa-json", DatasetReader::ReadJsonAuto),
    ("ext_hayabusa-csv", DatasetReader::ReadCsv),
];

/// The `dataset_id` Hayabusa's timeline lands under, from the output file's
/// stem (`timeline.jsonl`, `timeline.csv`).
const TIMELINE_DATASET_ID: &str = "timeline";

/// Columns the stacks read. A timeline missing any of them is not one this
/// renderer understands, and it emits nothing rather than a file that fails
/// to load -- the same eager-binding rule that governs a missing view also
/// governs a missing column.
const REQUIRED_COLUMNS: &[&str] = &[
    "Timestamp",
    "RuleTitle",
    "Level",
    "Computer",
    "Channel",
    "EventID",
    "RecordID",
    "Details",
];

/// Hayabusa's severity words, most severe first.
///
/// Takajo orders a `Levels` column by severity, not by count -- measured
/// against its `StackProcesses.csv`, where `crit (4) | low (4) | info (4)`
/// is not any count ordering. `list_position` returns NULL for a word not
/// listed, which sorts last, so a future Hayabusa level appears rather than
/// erroring.
pub const LEVEL_RANK: &[&str] = &["crit", "high", "med", "low", "info"];

/// Render `stacks.sql`, or `None` when this run has no Hayabusa timeline to
/// build it over.
pub fn render_stacks(inv: &Inventory) -> Option<String> {
    let source = timeline_dataset(inv)?;
    let mut out = String::new();
    render_header(&mut out, inv, source);
    render_base(&mut out, source);
    render_processes(&mut out);
    render_services(&mut out);
    render_logons(&mut out);
    Some(out)
}

/// The dataset the stacks read, or `None`.
///
/// A dataset whose files were all excluded gets no view from `render_sql` --
/// only a comment -- so requiring one included file here is what keeps this
/// file from naming a view that was never created.
fn timeline_dataset(inv: &Inventory) -> Option<&Dataset> {
    TIMELINE_TOOLS.iter().find_map(|(tool, reader)| {
        inv.datasets.iter().find(|d| {
            d.tool == *tool
                && d.dataset_id == TIMELINE_DATASET_ID
                && d.reader == *reader
                && d.files.iter().any(|f| f.included_in_view)
                && REQUIRED_COLUMNS.iter().all(|c| has_column(d, c))
        })
    })
}

/// Column presence, compared case insensitively because DuckDB resolves
/// identifiers that way: a timeline spelling it `details` has the column
/// this renderer needs.
fn has_column(dataset: &Dataset, column: &str) -> bool {
    dataset
        .columns
        .iter()
        .any(|c| c.eq_ignore_ascii_case(column))
}

/// Make `value` safe to place after `--` on a single line, exactly as
/// `render::comment_safe` does for `views.sql` and for the same reason: the
/// values interpolated here are runtime data, and a newline in one would end
/// the comment and leave the rest as live SQL.
fn comment_safe(value: &str) -> String {
    value
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

fn render_header(out: &mut String, inv: &Inventory, source: &Dataset) {
    let _ = writeln!(out, "-- TriageSuite DuckDB stacks");
    let _ = writeln!(out, "-- generation: {}", comment_safe(&inv.generation));
    let _ = writeln!(out, "-- run_id:     {}", comment_safe(&inv.run_id));
    let _ = writeln!(out, "-- source:     {}", comment_safe(&source.view));
    let _ = writeln!(
        out,
        "-- Frequency stacks over Hayabusa's detection timeline, reproducing"
    );
    let _ = writeln!(
        out,
        "-- Takajo's StackProcesses / StackServices / Stack*Logons as queries."
    );
    let _ = writeln!(
        out,
        "-- Takajo runs per host; these span hosts, so GROUP BY host recovers"
    );
    let _ = writeln!(out, "-- its per-host file.");
    let _ = writeln!(out, "--");
    let _ = writeln!(out, "-- Requires duckdb/views.sql to have been read first.");
    let _ = writeln!(
        out,
        "-- Generated from duckdb/datasets.json. Do not edit; regenerate with"
    );
    let _ = writeln!(out, "--   TriageSuite duckdb regenerate --out <root>");
    let _ = writeln!(out);
}

/// The `Details` accessor, as a `MAP(VARCHAR, VARCHAR)` expression over the
/// source view's own column.
///
/// The JSON arm's double cast is load-bearing, not redundant.
/// `read_json_auto` types an object column as a `MAP` only once it has seen
/// more distinct keys than its `map_inference_threshold` (200 by default),
/// and as a `STRUCT` below that -- so the *same* Hayabusa timeline is a MAP
/// on a busy host and a STRUCT on a quiet one, and `union_by_name` across
/// the two fails outright. Casting through `JSON` to
/// `MAP(VARCHAR, JSON)` makes both shapes one shape. Setting the threshold
/// on the scan instead is not an option: at 0 it maps the *top-level*
/// record too, and the timeline loses every column it has.
///
/// `->> '$'` then converts each value out of `JSON`, unquoting a string and
/// stringifying anything else. The CSV arm splits the packed form and is
/// *deliberately* the fallback: a value containing the pair separator or
/// `": "` synthesizes a phantom key, which the JSON timeline cannot do.
///
/// The CSV arm looks up each key's first occurrence rather than zipping keys
/// to values, because `map_from_entries` errors outright on a duplicate key
/// -- and a phantom key colliding with a real one would otherwise take the
/// whole view down at query time instead of producing one odd row.
fn details_expression(reader: DatasetReader) -> String {
    let details = quote_ident("Details");
    match reader {
        DatasetReader::ReadJsonAuto => format!(
            "map_from_entries(list_transform(\n             \
             map_entries(CAST(CAST({details} AS JSON) AS MAP(VARCHAR, JSON))),\n             \
             lambda e: struct_pack(key := e.key, value := e.value ->> '$')))"
        ),
        DatasetReader::ReadCsv => {
            let parts = format!("str_split({details}, ' ¦ ')");
            let key_of = "regexp_extract(s, '^([^:]*): ?(.*)$', 1)";
            format!(
                "map_from_entries(list_transform(\n             \
                 list_distinct(list_transform({parts}, lambda s: {key_of})),\n             \
                 lambda k: struct_pack(key := k, value := regexp_extract(\n               \
                 list_filter({parts}, lambda s: {key_of} = k)[1],\n               \
                 '^([^:]*): ?(.*)$', 2))))"
            )
        }
    }
}

/// The typed base view.
///
/// A fixed projection, not a `SELECT *`: the stacks need eight named columns
/// and the run's host, and passing the rest through would make this view's
/// schema vary with whichever Hayabusa profile produced the timeline.
///
/// Every cast is a `TRY_CAST` even where the source is already typed. The
/// JSON reader types `Timestamp` and `EventID` natively from a sample, and
/// the CSV one hands back VARCHAR for everything; `TRY_CAST` is correct for
/// both, and yields NULL rather than failing the scan where a value does not
/// convert. The original text sits beside each one as `<col>__text`, the same
/// contract `views.sql` uses: a NULL typed value with non-NULL text is a
/// conversion failure, and both NULL means the cell was blank.
fn render_base(out: &mut String, source: &Dataset) {
    let host = quote_ident(&source.metadata_columns.host);
    let output_file = quote_ident(&source.metadata_columns.output_file);
    let run_id = quote_ident(&source.metadata_columns.run_id);
    let _ = writeln!(out, "-- The typed timeline every stack below reads.");
    let _ = writeln!(out, "CREATE OR REPLACE VIEW stack_hayabusa_events AS");
    let _ = writeln!(out, "  SELECT {host} AS host,");
    let _ = writeln!(out, "         {run_id} AS run_id,");
    let _ = writeln!(out, "         {output_file} AS output_file,");
    let _ = writeln!(
        out,
        "         TRY_CAST(\"Timestamp\" AS TIMESTAMP) AS ts,\n         \
         CAST(\"Timestamp\" AS VARCHAR) AS ts__text,"
    );
    let _ = writeln!(
        out,
        "         TRY_CAST(\"EventID\" AS BIGINT) AS event_id,\n         \
         CAST(\"EventID\" AS VARCHAR) AS event_id__text,"
    );
    let _ = writeln!(
        out,
        "         TRY_CAST(\"RecordID\" AS UBIGINT) AS record_id,\n         \
         CAST(\"RecordID\" AS VARCHAR) AS record_id__text,"
    );
    let _ = writeln!(out, "         \"Level\" AS level,");
    let _ = writeln!(out, "         \"RuleTitle\" AS rule_title,");
    let _ = writeln!(out, "         \"Computer\" AS computer,");
    let _ = writeln!(out, "         \"Channel\" AS channel,");
    let _ = writeln!(
        out,
        "         {} AS details",
        details_expression(source.reader)
    );
    let _ = writeln!(out, "  FROM {};", quote_ident(&source.view));
    let _ = writeln!(out);
}

/// `string_agg` of `<value> (<n>)` pairs, ordered the way Takajo orders them.
///
/// Levels go by severity and alerts alphabetically -- both measured against
/// Takajo 2.16.1's own CSVs, not assumed. Ordering by count, which is the
/// obvious guess, reproduces neither.
fn level_agg() -> String {
    let ranks = LEVEL_RANK
        .iter()
        .map(|l| quote_literal(l))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "string_agg(level || ' (' || n || ')', ' | '\n                      \
         ORDER BY list_position([{ranks}], level), level) AS levels"
    )
}

fn alert_agg() -> &'static str {
    "string_agg(rule_title || ' (' || n || ')', ' | ' ORDER BY rule_title) AS alerts"
}

/// One frequency stack: a count per group, with the `Levels` and `Alerts`
/// roll-ups Takajo puts beside it.
///
/// The roll-ups are separate CTEs rather than one nested aggregate because
/// each counts a *different* thing -- occurrences per level, per alert -- and
/// both are counted within the group, which is two aggregation steps whatever
/// shape it is written in.
fn render_stack(out: &mut String, name: &str, event_ids: &[i64], keys: &[(&str, &str)]) {
    let group: Vec<&str> = keys.iter().map(|(alias, _)| *alias).collect();
    let group_list = group.join(", ");
    let projections: Vec<String> = keys
        .iter()
        .map(|(alias, expr)| format!("{expr} AS {alias}"))
        .collect();
    let ids = event_ids
        .iter()
        .map(|id| id.to_string())
        .collect::<Vec<_>>()
        .join(", ");

    let _ = writeln!(out, "CREATE OR REPLACE VIEW {name} AS");
    let _ = writeln!(out, "  WITH e AS (");
    let _ = writeln!(
        out,
        "    SELECT host, {}, level, rule_title",
        projections.join(", ")
    );
    let _ = writeln!(
        out,
        "    FROM stack_hayabusa_events WHERE event_id IN ({ids})"
    );
    let _ = writeln!(out, "  ),");
    let _ = writeln!(out, "  lv AS (");
    let _ = writeln!(out, "    SELECT host, {group_list},");
    let _ = writeln!(out, "           {}", level_agg());
    let _ = writeln!(
        out,
        "    FROM (SELECT host, {group_list}, level, count(*) AS n FROM e GROUP BY ALL)"
    );
    let _ = writeln!(out, "    GROUP BY ALL");
    let _ = writeln!(out, "  ),");
    let _ = writeln!(out, "  al AS (");
    let _ = writeln!(out, "    SELECT host, {group_list},");
    let _ = writeln!(out, "           {}", alert_agg());
    let _ = writeln!(
        out,
        "    FROM (SELECT host, {group_list}, rule_title, count(*) AS n FROM e GROUP BY ALL)"
    );
    let _ = writeln!(out, "    GROUP BY ALL");
    let _ = writeln!(out, "  )");
    let _ = writeln!(
        out,
        "  SELECT c.host, c.count, {}, lv.levels, al.alerts",
        group
            .iter()
            .map(|g| format!("c.{g}"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    let _ = writeln!(
        out,
        "  FROM (SELECT host, {group_list}, count(*) AS count FROM e GROUP BY ALL) c"
    );
    let _ = writeln!(out, "  JOIN lv USING (host, {group_list})");
    let _ = writeln!(out, "  JOIN al USING (host, {group_list})");
    let _ = writeln!(
        out,
        "  ORDER BY c.host, c.count DESC, {};",
        group
            .iter()
            .map(|g| format!("c.{g}"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    let _ = writeln!(out);
}

/// `element_at(details, 'K')[1]`: a DuckDB map lookup yields a list, empty
/// for an absent key, so the subscript is what turns "no such key" into NULL
/// instead of an error.
fn detail(key: &str) -> String {
    format!("element_at(details, {})[1]", quote_literal(key))
}

fn render_processes(out: &mut String) {
    let _ = writeln!(
        out,
        "-- Takajo's StackProcesses.csv. Sysmon 1 and Security 4688 both name\n\
         -- the image in Details.Proc, so the two stack together as Takajo\n\
         -- stacks them."
    );
    render_stack(
        out,
        "stack_processes",
        &[1, 4688],
        &[("process", &detail("Proc"))],
    );
}

fn render_services(out: &mut String) {
    let _ = writeln!(
        out,
        "-- Takajo's StackServices.csv. System 7045 and Security 4697 are kept\n\
         -- apart by channel and event id, as Takajo keeps them, because the\n\
         -- same service installed twice through two paths is two facts."
    );
    render_stack(
        out,
        "stack_services",
        &[7045, 4697],
        &[
            ("channel", "channel"),
            ("event_id", "event_id"),
            ("service_name", &detail("Svc")),
            ("path", &detail("Path")),
        ],
    );
}

/// Both logon views, and both on purpose.
///
/// Takajo ships a `-NoFiltering` variant of its logon stacks precisely
/// because the filter is a judgement call: on the reference capture the
/// unfiltered 4624 stack has two rows to the filtered one's one, the extra
/// being a `SYSTEM` / `Type: 0` logon. Collapsing them to a single view would
/// bury that decision inside a generated file, which is the thing this whole
/// design exists to avoid.
fn render_logons(out: &mut String) {
    let _ = writeln!(
        out,
        "-- Takajo's StackSuccessfulLogons.csv (4624) and StackFailedLogons.csv\n\
         -- (4625), before its filtering. TgtComp is the event's own Computer:\n\
         -- Hayabusa does not put the target computer in Details.\n\
         --\n\
         -- count is DISTINCT RecordID, not rows: one logon matches several\n\
         -- Sigma rules at once, so counting timeline rows counts alerts and\n\
         -- overstates the logon. Takajo counts events here, and on the\n\
         -- reference capture this is the difference between 4 and 2.\n\
         -- The process and service stacks above deliberately do NOT do this:\n\
         -- Takajo counts alerts there, and they reproduce it exactly."
    );
    let _ = writeln!(out, "CREATE OR REPLACE VIEW stack_logons_unfiltered AS");
    let _ = writeln!(out, "  SELECT host, count(DISTINCT record_id) AS count,");
    let _ = writeln!(out, "         {} AS target_user,", detail("TgtUser"));
    let _ = writeln!(out, "         computer AS target_computer,");
    let _ = writeln!(out, "         {} AS logon_type,", detail("Type"));
    let _ = writeln!(out, "         {} AS source_ip,", detail("SrcIP"));
    let _ = writeln!(out, "         {} AS source_computer,", detail("SrcComp"));
    let _ = writeln!(out, "         event_id");
    let _ = writeln!(
        out,
        "  FROM stack_hayabusa_events WHERE event_id IN (4624, 4625)"
    );
    let _ = writeln!(out, "  GROUP BY ALL");
    let _ = writeln!(out, "  ORDER BY host, count DESC, target_user;");
    let _ = writeln!(out);

    let _ = writeln!(
        out,
        "-- Takajo's filtered logon stacks: machine accounts and the two\n\
         -- service principals dropped. Kept beside the unfiltered view rather\n\
         -- than replacing it, because which one is right depends on the case."
    );
    let _ = writeln!(out, "CREATE OR REPLACE VIEW stack_logons AS");
    let _ = writeln!(out, "  SELECT * FROM stack_logons_unfiltered");
    let _ = writeln!(out, "  WHERE target_user IS NOT NULL");
    let _ = writeln!(out, "    AND upper(target_user) <> 'SYSTEM'");
    let _ = writeln!(out, "    AND upper(target_user) <> 'ANONYMOUS LOGON'");
    let _ = writeln!(out, "    AND target_user NOT LIKE '%$';");
    let _ = writeln!(out);
}
