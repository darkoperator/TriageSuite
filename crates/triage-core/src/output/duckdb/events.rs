//! `events.sql`: one generated view, `triage_events`, which is EvtxTriage's
//! event dataset plus an `event_data MAP(VARCHAR, VARCHAR)` column built from
//! each event's `Payload` JSON.
//!
//! EvtxECmd breaks an event's fields out into `PayloadData1..6` only for the
//! channels its maps cover. Everything else -- NTLM/Operational,
//! SMBServer/*, vendor channels such as SentinelOne -- keeps its fields only
//! inside `Payload`, as `{"EventData":{"Data":[{"@Name":..,"#text":..}]}}`.
//! The map turns each of those fields into one lookup, `event_data['ClientIP']`,
//! instead of a regex an analyst has to write per field.
//!
//! A pure function of the inventory, like `render_coverage`, and absent rather
//! than empty when the run has no event dataset: DuckDB binds views eagerly,
//! so a file naming a view this generation never created fails the `.read`.
//!
//! The expression is total over the column: a NULL, empty or truncated
//! `Payload` yields an empty map rather than an error (`json_extract` raises
//! on invalid JSON, so `json_valid` guards it), and a field name repeated
//! within one event keeps its first value (`map_from_entries` raises on a
//! duplicate key). A repeated name is usually a per-item list -- Ntfs
//! Operational 146 carries up to 64 values per name -- so the map is a lookup
//! for single-valued fields, and `Payload` stays the source of truth for the
//! rest.

use super::inventory::{Dataset, Inventory};
use super::sql::{quote_ident, NameAllocator};

pub const EVENTS_VIEW: &str = "triage_events";

/// The tool and dataset this view extends. Naming them couples this renderer
/// to EvtxTriage's output on purpose, as `stacks.rs` couples to Hayabusa's:
/// any other dataset that happens to have a `Payload` column is not claimed.
const SOURCE_TOOL: &str = "EvtxTriage";
const SOURCE_DATASET_ID: &str = "events";
const PAYLOAD_COLUMN: &str = "Payload";
const MAP_COLUMN: &str = "event_data";

/// Render `events.sql`, or `None` when this run has no event dataset with a
/// `Payload` column in any included file.
pub fn render_events(inv: &Inventory) -> Option<String> {
    let dataset = inv.datasets.iter().find(|d| {
        d.tool == SOURCE_TOOL
            && d.dataset_id == SOURCE_DATASET_ID
            && d.files.iter().any(|f| f.included_in_view)
    })?;
    let payload = dataset
        .columns
        .iter()
        .find(|c| c.eq_ignore_ascii_case(PAYLOAD_COLUMN))?;
    let map_column = map_column_name(dataset);

    let mut out = String::new();
    out.push_str("-- TriageSuite DuckDB events\n");
    out.push_str(&format!(
        "-- generation: {}\n",
        comment_safe(&inv.generation)
    ));
    out.push_str(&format!("-- run_id:     {}\n", comment_safe(&inv.run_id)));
    out.push_str(&format!("-- source:     {}\n", comment_safe(&dataset.view)));
    out.push_str(&format!("-- map column: {}\n", comment_safe(&map_column)));
    out.push_str("-- Read after views.sql.\n");
    out.push_str(&format!(
        "CREATE OR REPLACE VIEW {EVENTS_VIEW} AS\nSELECT *, {} AS {}\nFROM {};\n",
        event_data_expr(&quote_ident(payload)),
        quote_ident(&map_column),
        quote_ident(&dataset.view),
    ));
    Some(out)
}

/// `event_data`, unless the dataset already has a column by that name (or a
/// metadata column does), in which case the next free `event_data_N`.
fn map_column_name(dataset: &Dataset) -> String {
    let m = &dataset.metadata_columns;
    let taken = dataset.columns.iter().cloned().chain([
        m.run_id.clone(),
        m.host.clone(),
        m.identity.clone(),
        m.output_file.clone(),
    ]);
    NameAllocator::new(taken).allocate(MAP_COLUMN)
}

/// The map over one `Payload` column.
///
/// `$.EventData.Data` as an ARRAY gives one entry per item; as an OBJECT or a
/// string (a classic event's joined strings), one entry; anything else (no
/// `EventData.Data`, `UserData` only, NULL, empty, invalid JSON) an empty map.
/// An item's key is its `@Name`, or `_<1-based index>` when it has none; its
/// value is `#text` for an object item, or the item itself for a scalar. The
/// first occurrence of a repeated key wins.
fn event_data_expr(payload: &str) -> String {
    format!(
        "(WITH items AS (\n\
         \x20  SELECT CASE\n\
         \x20           WHEN {p} IS NULL OR NOT json_valid({p}) THEN []::JSON[]\n\
         \x20           WHEN json_type({p}, '$.EventData.Data') = 'ARRAY' THEN CAST(json_extract({p}, '$.EventData.Data') AS JSON[])\n\
         \x20           WHEN json_type({p}, '$.EventData.Data') IN ('OBJECT', 'VARCHAR') THEN [json_extract({p}, '$.EventData.Data')]\n\
         \x20           ELSE []::JSON[]\n\
         \x20         END AS l),\n\
         \x20entries AS (\n\
         \x20  SELECT list_transform(l, lambda d, i: {{\n\
         \x20           'key': coalesce(json_extract_string(d, '$.\"@Name\"'), '_' || i::VARCHAR),\n\
         \x20           'value': CASE WHEN json_type(d) = 'OBJECT' THEN json_extract_string(d, '$.\"#text\"')\n\
         \x20                         ELSE json_extract_string(d, '$') END}}) AS e\n\
         \x20  FROM items)\n\
         \x20SELECT map_from_entries(list_filter(e, lambda x, i: list_position(list_transform(e, lambda y: y.key), x.key) = i))::MAP(VARCHAR, VARCHAR)\n\
         \x20FROM entries)",
        p = payload
    )
}

/// Same rule as `render::comment_safe`: runtime values interpolated after `--`
/// must not contain a newline that would end the comment.
fn comment_safe(value: &str) -> String {
    value
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}
