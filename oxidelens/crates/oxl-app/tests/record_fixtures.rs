//! Records the JSON the front end's tests use as the app's answers:
//! `app/src/test/fixtures/*.json`, each a command's result over a seeded
//! case, exactly as the command serialises it (pretty-printed).
//!
//! Run it on purpose, then commit what it wrote:
//!
//! ```text
//! cargo test -p oxl-app --test record_fixtures -- --ignored
//! ```
//!
//! Re-running it reproduces the files byte for byte. What would vary from
//! run to run is pinned or replaced:
//!
//! - every time the engine writes (`loaded_at`, `created_at`...) is pinned
//!   through `OXIDELENS_NOW` to `NOW`;
//! - every change is recorded under the analyst `ANALYST`;
//! - the case's random id is replaced by `CASE_ID`, and a stack chip's
//!   random id by a fixed one;
//! - a path below the temporary folder the case is built in becomes
//!   `/fixture/…` with `/` separators (the case is `/fixture/case.duckdb`,
//!   the runs `/fixture/run-…`).
//!
//! The data is the synthetic two-host run and host-zones run of
//! `oxl-fixtures`. `overview_relations.json` holds that case's relations
//! whole (their catalog entry, columns, rows, which cells failed to convert,
//! and each row's summary and primary time as the engine's merged list gives
//! them), which the mock serves beside its own, so the recorded Overview's
//! links open tabs it can fill. Beside the answers it writes
//! `hostile_record_values.json`, `oxl_fixtures::hostile_record_values()`,
//! which the mock's `HOSTILE_RECORD` is checked against.
//!
//! `entry_candidates.json` is recorded apart, in cases of its own
//! (`record_entry_candidates`): the runs it reads are WS01's events again,
//! which would supersede the two-host run's.

mod common;

use common::{grid, state};
use oxl_app::cmd::{self, case, grid as g, load, record as r, row, views, At};
use oxl_engine::{
    Candidate, CandidateKey, MarkState, MergedRow, MergedSource, PageOptions, ValueOrder, ViewDoc,
    ViewKind,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// The clock every engine write sees.
const NOW: &str = "2026-01-10T12:00:00.000000Z";
/// Who every change is recorded under.
const ANALYST: &str = "analyst01";
/// What the case's random id is replaced by.
const CASE_ID: &str = "0123456789abcdef0123456789abcdef";
/// What the temporary folder the case is built in is replaced by.
const ROOT: &str = "/fixture";

const EVENTS: &str = "evtxtriage_events";
const NY: &str = "America/New_York";

fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../app/src/test/fixtures")
}

fn at(slot: &str) -> At<'_> {
    At::new("record", slot)
}

/// Replaces what varies between runs in recorded JSON.
struct Scrub {
    /// The forms the temporary folder's path takes in the engine's answers.
    roots: Vec<String>,
    case_id: String,
}

impl Scrub {
    fn value(&self, value: Value) -> Value {
        match value {
            Value::String(s) => Value::String(self.text(s)),
            Value::Array(items) => Value::Array(items.into_iter().map(|v| self.value(v)).collect()),
            Value::Object(map) => {
                Value::Object(map.into_iter().map(|(k, v)| (k, self.value(v))).collect())
            }
            other => other,
        }
    }

    fn text(&self, s: String) -> String {
        if s == self.case_id {
            return CASE_ID.to_string();
        }
        for root in &self.roots {
            if let Some(rest) = s.strip_prefix(root.as_str()) {
                return format!("{ROOT}{}", rest.replace('\\', "/"));
            }
        }
        // A path inside a message (a refusal naming its file): up to the
        // next space, which none of the recorder's file names hold.
        for root in &self.roots {
            if let Some(at) = s.find(root.as_str()) {
                let rest = &s[at + root.len()..];
                let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
                let path = rest[..end].replace('\\', "/");
                return format!("{}{ROOT}{path}{}", &s[..at], &rest[end..]);
            }
        }
        s
    }
}

fn write(scrub: &Scrub, name: &str, answer: &impl serde::Serialize) {
    let value = scrub.value(serde_json::to_value(answer).unwrap());
    let mut text = serde_json::to_string_pretty(&value).unwrap();
    text.push('\n');
    let dir = fixtures_dir();
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(format!("{name}.json")), text).unwrap();
}

/// The forms `dir`'s path can take once the engine has made it canonical.
fn root_forms(dir: &Path) -> Vec<String> {
    let mut forms = vec![dir.display().to_string()];
    if let Ok(canonical) = std::fs::canonicalize(dir) {
        let text = canonical.display().to_string();
        if let Some(plain) = text.strip_prefix(r"\\?\") {
            forms.push(plain.to_string());
        }
        forms.push(text);
    }
    // Longest first, so that a form is never cut by a shorter one inside it.
    forms.sort_by_key(|f| std::cmp::Reverse(f.len()));
    forms.dedup();
    forms
}

#[test]
#[ignore = "writes app/src/test/fixtures; run on purpose and commit the result"]
fn record_fixtures() {
    // This binary runs this one test, so nothing else reads the variable.
    std::env::set_var("OXIDELENS_NOW", NOW);

    let tmp = oxl_fixtures::tempdir().unwrap();
    // The canonical form, so that the case's own paths and the engine's
    // canonical source paths start the same way.
    let dir = std::fs::canonicalize(tmp.path()).unwrap();
    let dir = PathBuf::from(
        dir.display()
            .to_string()
            .strip_prefix(r"\\?\")
            .map(str::to_string)
            .unwrap_or_else(|| dir.display().to_string()),
    );

    let (_events, state) = state();
    state
        .settings
        .update(|s| s.analyst = Some(ANALYST.to_string()))
        .unwrap();
    case::case_new(&state, &dir.join("case.duckdb"), "WS01 triage").unwrap();
    load::load_run(&state, &oxl_fixtures::two_hosts(&dir)).unwrap();
    load::load_run(&state, &oxl_fixtures::host_zones_run(&dir)).unwrap();

    // Seed: a mark, a saved view and a preset.
    let first = g::grid_page(&state, at("seed"), &grid(EVENTS), 5, 0, &utc_page())
        .unwrap()
        .row_ids;
    let rclone = first[4];
    state
        .write(&["marks"], |c| {
            oxl_engine::mark_suspicious(
                c,
                &[rclone],
                &oxl_engine::Actor::Analyst(ANALYST.to_string()),
            )
        })
        .unwrap();
    let logons: ViewDoc = serde_json::from_value(json!({
        "chips": [{ "id": "c1", "label": "EventId = 4624", "enabled": true, "origin": "cell",
                    "filter": { "column": "EventId", "op": "eq", "value": "4624" } }],
        "group_by": ["Channel"],
        "sort": [{ "column": "TimeCreated", "descending": true }],
    }))
    .unwrap();
    views::view_save(&state, "Logons", ViewKind::View, "evtxtriage_*", &logons).unwrap();
    let sysmon: ViewDoc = serde_json::from_value(json!({
        "chips": [{ "id": "c1", "label": "Channel = Sysmon", "enabled": true, "origin": "values",
                    "filter": { "column": "Channel", "op": "eq", "value": "Sysmon" } }],
    }))
    .unwrap();
    views::view_save(&state, "Sysmon only", ViewKind::Preset, "*", &sysmon).unwrap();

    let summary = case::case_summary(&state, at("summary")).unwrap();
    let scrub = Scrub {
        roots: root_forms(&dir),
        case_id: summary.case_id.clone(),
    };
    write(&scrub, "case_summary", &summary);

    // A cell-scope colour rule, so the page carries a matched rule.
    let ruled = |zone: &str| -> PageOptions {
        serde_json::from_value(json!({
            "zone": zone,
            "rules": [{ "id": "sysmon", "name": "Sysmon", "enabled": true,
                        "filter": { "column": "Channel", "op": "eq", "value": "Sysmon" },
                        "colour": "blue", "scope": "cell" }],
        }))
        .unwrap()
    };
    let page = |zone: &str| g::grid_page(&state, at("t1:page"), &grid(EVENTS), 50, 0, &ruled(zone));
    write(&scrub, "grid_page_events", &page("UTC").unwrap());
    write(&scrub, "grid_page_events_ny", &page(NY).unwrap());

    write(
        &scrub,
        "grid_counts_events",
        &g::grid_counts(&state, at("t1:count"), &grid(EVENTS)).unwrap(),
    );
    write(
        &scrub,
        "grid_groups_channel",
        &g::grid_groups(
            &state,
            at("t1:groups"),
            &grid(EVENTS),
            &["Channel".to_string()],
            &[],
            50,
            0,
            "UTC",
        )
        .unwrap(),
    );
    let histogram = |zone: &str| {
        g::grid_histogram(&state, at("t1:hist"), &grid(EVENTS), None, 60, zone).unwrap()
    };
    write(&scrub, "grid_histogram_events", &histogram("UTC"));
    write(&scrub, "grid_histogram_events_ny", &histogram(NY));
    write(
        &scrub,
        "grid_values_channel",
        &g::grid_values(
            &state,
            at("t1:values"),
            &grid(EVENTS),
            "Channel",
            &[],
            None,
            ValueOrder::Commonest,
            50,
            0,
        )
        .unwrap(),
    );
    write(
        &scrub,
        "row_view_first",
        &row::row_view(&state, at("detail"), first[0], "UTC").unwrap(),
    );
    write(
        &scrub,
        "views_list",
        &views::views_list(&state, at("views"), None, 50, 0).unwrap(),
    );
    write(
        &scrub,
        "sessions",
        &case::sessions(&state, at("sessions")).unwrap(),
    );
    write(
        &scrub,
        "host_zones",
        &case::host_zones(&state, at("zones")).unwrap(),
    );

    // The Overview.
    write(
        &scrub,
        "host_cards",
        &cmd::overview::host_cards(&state, at("overview:cards"), "UTC").unwrap(),
    );
    write(
        &scrub,
        "coverage",
        &cmd::overview::coverage(&state, at("overview:coverage"), "UTC").unwrap(),
    );
    write(
        &scrub,
        "attention",
        &cmd::overview::attention(&state, at("overview:attention"), "UTC").unwrap(),
    );
    // Find everywhere: the address both hosts' events name.
    let find: oxl_engine::FindRequest = serde_json::from_value(json!({
        "value": "203.0.113.7", "mode": "contains", "hosts": [], "from": null, "to": null,
    }))
    .unwrap();
    write(
        &scrub,
        "find_run_ip",
        &cmd::find::find_run(&state, at("find:t1"), &find, "UTC").unwrap(),
    );
    write(
        &scrub,
        "find_row_ids_ip",
        &cmd::find::find_row_ids(&state, at("find:ids"), &find, 10_000).unwrap(),
    );
    // The address found exactly (the Find tab's default) over a time range,
    // its bounds as `zone_to_utc` converts the UTC range recorded below
    // ("2026-01-05 02:15:00" to "02:16:00"): the answer, the rows it names
    // and its merged list, which the mock replays for that request rather
    // than working out a range itself (ruling R-12d).
    let ranged: oxl_engine::FindRequest = serde_json::from_value(json!({
        "value": "203.0.113.7", "mode": "exact", "hosts": [],
        "from": g::zone_to_utc(&state, at("utc"), "2026-01-05 02:15:00", "UTC", false).unwrap(),
        "to": g::zone_to_utc(&state, at("utc"), "2026-01-05 02:16:00", "UTC", true).unwrap(),
    }))
    .unwrap();
    let ranged_source = MergedSource::Find(ranged.clone());
    write(
        &scrub,
        "find_ranged",
        &json!({
            "request": ranged,
            "result": cmd::find::find_run(&state, at("find:t2"), &ranged, "UTC").unwrap(),
            "row_ids": cmd::find::find_row_ids(&state, at("find:ids"), &ranged, 10_000).unwrap(),
            "merged": row::merged_page(&state, at("merged"), &ranged_source, 1000, 0, "UTC").unwrap(),
        }),
    );

    // The engine's wall-time conversions (ruling R-13a), the table the mock's
    // `zone_to_utc` answers from: a start and an end on the mock's UTC and on
    // Madrid's clock, and the hour Madrid's clocks went back, refused.
    let conversions: Vec<Value> = [
        ("2026-01-05 02:15:00", "UTC", false),
        ("2026-01-05 02:16:00", "UTC", true),
        ("2026-01-05 03:14:00", "Europe/Madrid", false),
        ("2026-01-05 03:14:00", "Europe/Madrid", true),
        ("2025-10-26 02:30:00", "Europe/Madrid", false),
    ]
    .into_iter()
    .map(|(text, zone, end)| {
        let answer = g::zone_to_utc(&state, at("utc"), text, zone, end);
        json!({
            "text": text, "zone": zone, "end": end,
            "utc": answer.as_ref().ok(),
            "error": answer.as_ref().err().map(|e| json!({ "code": e.code, "message": e.message })),
        })
    })
    .collect();
    write(&scrub, "zone_to_utc", &conversions);

    // Stack: the events by Channel, as SQL, and the chips of its rarest.
    let by = vec!["Channel".to_string()];
    let order = oxl_engine::StackOrder::Rarest;
    let stack =
        cmd::stack::stack(&state, at("stack"), &grid(EVENTS), &by, order, 50, 0, "UTC").unwrap();
    write(&scrub, "stack_channel", &stack);
    let stack_sql =
        cmd::stack::stack_sql(&state, at("stack:sql"), &grid(EVENTS), &by, order).unwrap();
    write(&scrub, "stack_sql_channel", &stack_sql);
    // A chip's id is random; pinned so the file is the same every run.
    let mut chips = cmd::stack::stack_open_chips(
        &state,
        at("stack:open"),
        &grid(EVENTS),
        &by,
        &stack.rows[0].key,
    )
    .unwrap();
    for (i, chip) in chips.iter_mut().enumerate() {
        chip.id = format!("st-0123456789abcdef-{i}");
    }
    write(&scrub, "stack_open_chips_channel", &chips);
    record_stack_answers(&state, &scrub, &first);

    // SQL: a query with a placeholder, its check, a refusal, the schema.
    let sql = "SELECT Channel, count(*) AS n FROM evtxtriage_events \
               WHERE _triage_host = '[host]' GROUP BY Channel ORDER BY Channel";
    let params = std::collections::BTreeMap::from([("host".to_string(), "WS01".to_string())]);
    write(
        &scrub,
        "sql_run_channels",
        &cmd::sql::sql_run(&state, at("sql"), sql, &params, 100, 0, None).unwrap(),
    );
    // Both kinds of time a query returns (ruling R-F1): a TIMESTAMP, which
    // holds no zone, and the same instant as a TIMESTAMP WITH TIME ZONE.
    write(
        &scrub,
        "sql_run_times",
        &cmd::sql::sql_run(
            &state,
            at("sql"),
            "SELECT TimeCreated AS created, CAST(TimeCreated AS TIMESTAMPTZ) AS created_utc \
             FROM evtxtriage_events ORDER BY TimeCreated, _ox_row LIMIT 2",
            &BTreeMap::new(),
            100,
            0,
            None,
        )
        .unwrap(),
    );
    write(
        &scrub,
        "sql_check_ok",
        &cmd::sql::sql_check(&state, at("sql:check"), sql).unwrap(),
    );
    write(
        &scrub,
        "sql_check_refused",
        &cmd::sql::sql_check(&state, at("sql:check"), "DELETE FROM ox.entry").unwrap(),
    );
    write(
        &scrub,
        "schema_describe",
        &cmd::sql::schema_describe(&state, at("sql:schema")).unwrap(),
    );

    // The SQL tab's texts as the engine checks them: the table the mock's
    // `sql_check` answers from (its verdict and the placeholders it names),
    // and where its notebook queries take their `params`, so the mock holds
    // no placeholder rule of its own.
    let checked = [
        sql,
        "SELECT * FROM evtxtriage_events WHERE _triage_host = '[host]' \
         AND EventId = [event_id] OR _triage_host = '[host]'",
        "SELECT count(*) FROM evtxtriage_events WHERE _triage_host = '[host]'",
        "SELECT * FROM evtxtriage_events WHERE _triage_host = '[host]'",
        "SELECT '[port]', [port]",
        "-- [ignored]\nSELECT \"[nope]\" FROM evtxtriage_events WHERE _triage_host = '[host]'",
    ];
    let checks: Vec<Value> = checked
        .iter()
        .map(|text| {
            let check = cmd::sql::sql_check(&state, at("sql:check"), text).unwrap();
            json!({ "sql": text, "check": check })
        })
        .collect();
    write(&scrub, "sql_check_answers", &checks);
    // A text one character over the cap, with a placeholder in it: the
    // engine refuses it unscanned and names no placeholder. Recorded with
    // the cap and the length it was checked at (the text itself is not
    // kept), so the mock answers any over-long text as the engine did.
    let max = oxl_engine::SQL_TEXT_MAX;
    let head = "SELECT [host] ";
    let long = format!("{head}{}", " ".repeat(max + 1 - head.len()));
    let too_long = cmd::sql::sql_check(&state, at("sql:check"), &long).unwrap();
    assert!(!too_long.ok && too_long.params.is_empty(), "{too_long:?}");
    write(
        &scrub,
        "sql_check_too_long",
        &json!({ "max": max, "chars": long.chars().count(), "check": too_long }),
    );

    // Review Focus 1 through `sql_run`, as the SQL tab runs it: every form
    // that tries to leave the read-only path is refused in the engine's
    // words, and a placeholder value that tries to end its literal is bound
    // inert (the query runs and finds nothing). Beside them, a relation the
    // case does not have. The mock answers these texts with these answers.
    let no_params = BTreeMap::new();
    let inert = BTreeMap::from([(
        "host".to_string(),
        "x'); DROP TABLE ox.entry; --".to_string(),
    )]);
    // A starter query over a relation the case does not have: the engine
    // names it from the query's `-- needs:` line.
    let journal = oxl_engine::starter()
        .into_iter()
        .find(|q| q.title == "Deletion evidence from the journal")
        .unwrap();
    let journal_params = BTreeMap::from([
        ("from".to_string(), "2026-01-01 00:00:00".to_string()),
        ("to".to_string(), "2026-01-31 00:00:00".to_string()),
    ]);
    let hostile: Vec<(&str, &str, &BTreeMap<String, String>)> = vec![
        ("copy", "COPY ox.entry TO 'C:/x.csv'", &no_params),
        ("attach", "ATTACH 'C:/x.duckdb' AS x", &no_params),
        ("install", "INSTALL httpfs", &no_params),
        ("load", "LOAD httpfs", &no_params),
        ("set", "SET threads = 1", &no_params),
        ("pragma", "PRAGMA database_list", &no_params),
        ("call", "CALL pragma_version()", &no_params),
        ("two_statements", "SELECT 1; SELECT 2", &no_params),
        ("read_csv", "SELECT * FROM read_csv('C:/x.csv')", &no_params),
        ("replacement_scan", "SELECT * FROM 'C:\\x.csv'", &no_params),
        ("quoted_file", "SELECT * FROM \"x.parquet\"", &no_params),
        ("nextval", "SELECT nextval('s')", &no_params),
        (
            "current_setting",
            "SELECT current_setting('secret_directory')",
            &no_params,
        ),
        ("getenv", "SELECT getenv('PATH')", &no_params),
        (
            "placeholder_value",
            "SELECT * FROM evtxtriage_events WHERE _triage_host = '[host]'",
            &inert,
        ),
        (
            "missing_relation",
            "SELECT * FROM not_loaded_yet",
            &no_params,
        ),
        ("missing_needs", &journal.sql, &journal_params),
    ];
    let entries_before = cmd::sql::sql_run(
        &state,
        at("sql"),
        "SELECT count(*) FROM ox.entry",
        &no_params,
        10,
        0,
        None,
    )
    .unwrap();
    let runs: Vec<Value> = hostile
        .into_iter()
        .map(|(name, text, params)| {
            let answer = cmd::sql::sql_run(&state, at("sql"), text, params, 100, 0, None);
            // Each form is refused, but for the value bound inert.
            assert_eq!(answer.is_ok(), name == "placeholder_value", "{name}: {answer:?}");
            json!({
                // As name-value pairs: one shape for every entry, with or without values.
                "name": name, "sql": text, "params": params.iter().collect::<Vec<_>>(),
                "result": answer.as_ref().ok(),
                "error": answer.as_ref().err().map(|e| json!({ "code": e.code, "message": e.message })),
            })
        })
        .collect();
    let entries_after = cmd::sql::sql_run(
        &state,
        at("sql"),
        "SELECT count(*) FROM ox.entry",
        &no_params,
        10,
        0,
        None,
    )
    .unwrap();
    assert_eq!(entries_before.rows, entries_after.rows);
    write(&scrub, "sql_run_refusals", &runs);

    // The notebook: the starter set, an analyst's query and an agent's.
    cmd::notebook::notebook_add(
        &state,
        "Logons by host",
        "SELECT _triage_host, count(*) AS n FROM evtxtriage_events \
         WHERE EventId = [event_id] GROUP BY 1",
        "Logon events per host.",
    )
    .unwrap();
    state
        .write(&["notebook"], |c| {
            oxl_engine::notebook_add(
                c,
                &oxl_engine::Actor::Agent("triage-bot".to_string()),
                "Sysmon network connections",
                "SELECT * FROM evtxtriage_events WHERE Channel = 'Sysmon' AND EventId = 3",
                "",
            )
        })
        .unwrap();
    write(
        &scrub,
        "notebook_list",
        &cmd::notebook::notebook_list(&state, at("notebook")).unwrap(),
    );

    // Not an answer: the values the mock's `HOSTILE_RECORD` must be, so the
    // front end's copy is the engine fixtures' list.
    write(
        &scrub,
        "hostile_record_values",
        &oxl_fixtures::hostile_record_values(),
    );

    // The relations the Overview's answers name, whole, so the mock serves the
    // tabs their links open from the same case (`dev:mock`). Recorded last:
    // to read every row as a merged list shows it, every row is marked, which
    // nothing recorded above may see.
    let relations: Vec<(oxl_engine::RelationInfo, oxl_engine::GridPage)> =
        case::case_summary(&state, at("summary"))
            .unwrap()
            .relations
            .into_iter()
            .map(|info| {
                let page = g::grid_page(&state, at("rel"), &grid(&info.name), 1000, 0, &utc_page())
                    .unwrap();
                assert!(!page.truncated, "{} has more than one page", info.name);
                (info, page)
            })
            .collect();
    let every_row: Vec<i64> = relations
        .iter()
        .flat_map(|(_, page)| page.row_ids.iter().copied())
        .collect();
    state
        .write(&["marks"], |c| {
            oxl_engine::mark_suspicious(
                c,
                &every_row,
                &oxl_engine::Actor::Analyst(ANALYST.to_string()),
            )
        })
        .unwrap();
    let marked = MergedSource::Marked {
        marks: vec![MarkState::Suspicious],
    };
    let merged = row::merged_page(&state, at("merged"), &marked, 1000, 0, "UTC").unwrap();
    assert!(!merged.truncated, "the case has more than one merged page");
    let merged: BTreeMap<i64, MergedRow> = merged
        .items
        .into_iter()
        .map(|view| (view.row.row_id, view.row))
        .collect();
    let relations: Vec<Value> = relations
        .into_iter()
        .map(|(info, page)| {
            let rows: Vec<Vec<Option<String>>> = page
                .cells
                .iter()
                .map(|row| row.iter().map(|c| c.text.clone()).collect())
                .collect();
            // The cells whose text did not convert, as [row, column] indices:
            // the engine's own judgement, which the mock's conversion-failure
            // filter answers from.
            let failed: Vec<[usize; 2]> = page
                .cells
                .iter()
                .enumerate()
                .flat_map(|(r, row)| {
                    row.iter()
                        .enumerate()
                        .filter(|(_, c)| c.failed)
                        .map(move |(c, _)| [r, c])
                })
                .collect();
            // Per row, what the engine's merged list (`query/around.rs`) says
            // of it: its summary, and its primary time as UTC microseconds
            // (null when it has none), so the mock repeats the engine's
            // answer and makes neither itself.
            let listed: Vec<&MergedRow> = page
                .row_ids
                .iter()
                .map(|id| {
                    merged
                        .get(id)
                        .unwrap_or_else(|| panic!("row {id} of {} is not listed", info.name))
                })
                .collect();
            let summary: Vec<&str> = listed.iter().map(|row| row.summary.as_str()).collect();
            let time_us: Vec<Option<i64>> = listed
                .iter()
                .map(|row| row.time.as_deref().map(epoch_us))
                .collect();
            json!({
                "info": info, "columns": page.columns, "rows": rows, "failed": failed,
                "summary": summary, "time_us": time_us,
            })
        })
        .collect();
    write(&scrub, "overview_relations", &relations);

    record_gaps_stack(&state, &scrub, &dir);
    record_many_stack(&state, &scrub, &dir);
    // Last, so no answer above sees the queries it adds.
    record_notebook_imports(&state, &scrub, &dir);

    cmd::case::case_close(&state).unwrap();

    record_entry_candidates(&state, &scrub, &dir);

    record_review_queue(&state, &scrub, &dir, &relations);
}

/// A row of the recorded relations (`overview_relations.json`): its
/// relation, and its place among that relation's rows, which is how the
/// mock names it.
#[derive(serde::Serialize)]
struct RecordedRow {
    relation: String,
    index: usize,
}

/// `review_queue.json`: the review queue of `oxl_fixtures::agent_case` and
/// every answer the Review tab asks of it, which the mock replays and holds
/// no rule for (ruling R2-2):
///
/// - `queue`, `counts`: the queue whole, oldest first, and its counts;
/// - `proposals`: each proposal of the queue, open, as `proposal_show`
///   answers it;
/// - `batches`: each batch's rows (`batch_rows`), as the recorded relations'
///   rows the mock has: the agent's case loads the same two-host run, so
///   each is the row with the same cells;
/// - `accepted` and `rejected`: each item decided in a case of its own
///   where every item, in the queue's order, is accepted (or rejected): the
///   item as the decision answers it, the proposal and the batch's rows as
///   they read after it, and the engine's refusal of accepting and of
///   rejecting it again.
/// - `edited`: Accept and edit, in a case of its own where every item, in
///   the queue's order, is accepted with the analyst's values `values`
///   (JSON text): for each item the engine's refusal (anything but an
///   edit's proposal takes no values), or its decision as `accepted` holds
///   one, the refusals of deciding it again with the same values.
/// - `stale`: proposal 1 after the analyst retitled its target, E-1, in a
///   case of its own: the engine's refusal of accepting it, and the item as
///   the queue then lists it, stale, with its `stale_reason`.
fn record_review_queue(
    state: &oxl_app::state::AppState,
    scrub: &Scrub,
    dir: &Path,
    relations: &[Value],
) {
    use oxl_app::cmd::review as rv;
    use oxl_engine::{ReviewItem, ReviewKind, ReviewRef};

    // The agent's case, made by the engine, then opened in the app.
    let open = |name: &str| {
        let at_dir = dir.join(name);
        drop(oxl_fixtures::agent_case(&at_dir));
        case::case_open(state, &at_dir.join("t.case.duckdb")).unwrap();
    };
    let error = |e: oxl_app::CmdError| json!({ "code": e.code, "message": e.message });
    // The mock's name for each of a batch's rows: the recorded row with the
    // same cells in the same relation, once the path of the agent's case's
    // run (`<dir>/<name>/run`) reads as the recorded case's (`<dir>`).
    let rows_of = |id: i64, name: &str| -> Vec<RecordedRow> {
        let run = dir.join(name).join("run").display().to_string();
        let here = dir.display().to_string();
        let listed = rv::batch_rows(state, at("batch"), id, 1000, 0).unwrap();
        assert!(!listed.truncated);
        // Each row's relation, from the merged list of the batch's rows.
        let merged = row::merged_page(
            state,
            at("merged"),
            &MergedSource::Batch { id },
            1000,
            0,
            "UTC",
        )
        .unwrap();
        listed
            .items
            .iter()
            .map(|row_id| {
                let relation = merged
                    .items
                    .iter()
                    .find(|v| v.row.row_id == *row_id)
                    .map(|v| v.row.relation.clone())
                    .unwrap_or_else(|| panic!("row {row_id} is not in batch {id}'s merged list"));
                let page =
                    g::grid_page(state, at("rel"), &grid(&relation), 1000, 0, &utc_page()).unwrap();
                let at_row = page.row_ids.iter().position(|r| r == row_id).unwrap();
                let cells: Vec<Option<String>> = page.cells[at_row]
                    .iter()
                    .map(|c| c.text.as_ref().map(|t| t.replace(&run, &here)))
                    .collect();
                let recorded = relations
                    .iter()
                    .find(|r| r["info"]["name"] == relation.as_str())
                    .unwrap_or_else(|| panic!("{relation} is not recorded"));
                let same: Vec<usize> = recorded["rows"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .enumerate()
                    .filter(|(_, r)| **r == json!(cells))
                    .map(|(i, _)| i)
                    .collect();
                assert_eq!(same.len(), 1, "row {row_id} of {relation}: {cells:?}");
                RecordedRow {
                    relation,
                    index: same[0],
                }
            })
            .collect()
    };

    open("agent");
    let queue = rv::review_queue(state, at("review"), None, None, 1000, 0).unwrap();
    assert!(!queue.truncated);
    let items: Vec<ReviewItem> = queue.items.clone();
    // What the review tests pin of `agent_case`: five items, one of each kind
    // but two proposals.
    let kinds: Vec<ReviewKind> = items.iter().map(|i| i.item.kind).collect();
    assert_eq!(
        kinds,
        [
            ReviewKind::Entry,
            ReviewKind::Record,
            ReviewKind::Batch,
            ReviewKind::Proposal,
            ReviewKind::Proposal,
        ]
    );
    let counts = rv::review_counts(state, at("review:counts")).unwrap();
    let id_of = |i: &ReviewItem| i.item.id.parse::<i64>().unwrap();
    let proposals: Vec<_> = items
        .iter()
        .filter(|i| i.item.kind == ReviewKind::Proposal)
        .map(|i| rv::proposal_show(state, at("proposal"), id_of(i)).unwrap())
        .collect();
    let batches: Vec<Value> = items
        .iter()
        .filter(|i| i.item.kind == ReviewKind::Batch)
        .map(|i| json!({ "id": id_of(i), "rows": rows_of(id_of(i), "agent") }))
        .collect();
    cmd::case::case_close(state).unwrap();

    let decided = |name: &str, accept: bool| -> Vec<Value> {
        open(name);
        let out = items
            .iter()
            .map(|i| {
                let answer = if accept {
                    rv::review_accept(state, &i.item, None)
                } else {
                    rv::review_reject(state, &i.item)
                }
                .unwrap();
                let proposal = (i.item.kind == ReviewKind::Proposal)
                    .then(|| rv::proposal_show(state, at("proposal"), id_of(i)).unwrap());
                let rows = (i.item.kind == ReviewKind::Batch).then(|| rows_of(id_of(i), name));
                json!({ "item": i.item, "answer": answer, "proposal": proposal, "batch_rows": rows })
            })
            .collect::<Vec<_>>();
        // Deciding again, once every item is decided.
        let out = out
            .into_iter()
            .zip(&items)
            .map(|(mut v, i)| {
                let accept = rv::review_accept(state, &i.item, None).unwrap_err();
                let reject = rv::review_reject(state, &i.item).unwrap_err();
                v["again"] = json!({ "accept": error(accept), "reject": error(reject) });
                v
            })
            .collect();
        cmd::case::case_close(state).unwrap();
        out
    };
    let accepted = decided("agent-accepted", true);
    let rejected = decided("agent-rejected", false);

    // Accept and edit, every item in the queue's order, in a case of its own.
    let values = json!({ "title": EDITED_PROPOSAL_TITLE }).to_string();
    open("agent-edited");
    let edited: Vec<Value> = items
        .iter()
        .map(|i| match rv::review_accept(state, &i.item, Some(&values)) {
            Err(e) => json!({ "item": i.item, "refusal": error(e), "decision": null }),
            Ok(answer) => {
                let proposal = (i.item.kind == ReviewKind::Proposal)
                    .then(|| rv::proposal_show(state, at("proposal"), id_of(i)).unwrap());
                let accept = rv::review_accept(state, &i.item, Some(&values)).unwrap_err();
                let reject = rv::review_reject(state, &i.item).unwrap_err();
                json!({
                    "item": i.item,
                    "refusal": null,
                    "decision": {
                        "item": i.item, "answer": answer, "proposal": proposal, "batch_rows": null,
                        "again": { "accept": error(accept), "reject": error(reject) },
                    },
                })
            }
        })
        .collect();
    let took: Vec<&Value> = edited
        .iter()
        .filter(|e| e["decision"].is_object())
        .collect();
    assert_eq!(took.len(), 1, "only the entry_edit proposal takes values");
    cmd::case::case_close(state).unwrap();

    // A proposal already stale when the queue is read: the analyst retitles
    // E-1, and accepting proposal 1 (the agent's title for it) finds it.
    open("agent-stale");
    let retitle = r::EntryChanges {
        title: Some(STALE_ENTRY_TITLE.to_string()),
        description: None,
        time: None,
        tactic: None,
        technique_ids: None,
    };
    r::entry_edit(state, 1, &retitle).unwrap();
    let first = ReviewRef {
        kind: ReviewKind::Proposal,
        id: "1".to_string(),
    };
    let refusal = rv::review_accept(state, &first, None).unwrap_err();
    let now = rv::review_queue(state, at("review"), None, None, 1000, 0).unwrap();
    let stale_item = now
        .items
        .into_iter()
        .find(|i| i.item == first)
        .expect("proposal 1 is still in the queue");
    assert_eq!(stale_item.state, "stale");
    assert!(stale_item.stale_reason.is_some(), "{stale_item:?}");
    cmd::case::case_close(state).unwrap();

    write(
        scrub,
        "review_queue",
        &json!({
            "queue": queue, "counts": counts, "proposals": proposals, "batches": batches,
            "accepted": accepted, "rejected": rejected,
            "edited": { "values": values, "items": edited },
            "stale": { "refusal": error(refusal), "item": stale_item },
        }),
    );
}

/// The analyst's own title for E-1 when it accepts proposal 1 with edited
/// values (`review_queue.json`'s `edited`).
const EDITED_PROPOSAL_TITLE: &str = "RDP logon on WS01 from 203.0.113.7 (svc_backup)";

/// The title the analyst gives E-1 before accepting proposal 1, which makes
/// it stale (`review_queue.json`'s `stale`).
const STALE_ENTRY_TITLE: &str = "RDP logon on WS01, checked by the analyst";

/// The entries whose candidates the mock replays (`entry_candidates`),
/// each in a case of its own with no record in it (so every `existing_id`
/// is null): what its evidence rows hold in the columns candidates are read
/// from, and each page the front end's tests and the `dev:mock` window ask
/// for, with the `limit` and `after` it was asked with. The mock answers
/// from these and holds no rule for what a row offers, in what order, or
/// where a page ends.
///
/// - `mixed`: every row of `candidate_pages_run`. Accounts and IOCs of six
///   types, some named again in another spelling, beside values no record
///   takes. In pages of 100 (the window's), 5 and 7.
/// - `many`: 120 rows that each name one account, more than the window's
///   page: its page of 100 and the one *Show more* reads after it.
fn record_entry_candidates(state: &oxl_app::state::AppState, scrub: &Scrub, dir: &Path) {
    let rows_of = |relation: &str| -> Vec<i64> {
        let page = g::grid_page(state, at("rows"), &grid(relation), 1000, 0, &utc_page()).unwrap();
        assert!(!page.truncated, "{relation} has more than one page");
        page.row_ids
    };

    case::case_new(state, &dir.join("candidates-mixed.duckdb"), "Candidates").unwrap();
    load::load_run(state, &oxl_fixtures::candidate_pages_run(dir)).unwrap();
    let rows: Vec<i64> = [
        "evtxtriage_events",
        "browsertriage_history",
        "browsertriage_downloads",
        "amcachetriage_unassociated_file_entries",
    ]
    .into_iter()
    .flat_map(rows_of)
    .collect();
    let columns = [
        "UserName",
        "PayloadData1",
        "RemoteHost",
        "SourceFile",
        "URL",
        "Download URL",
        "Hash (SHA-256)",
        "SHA1",
    ];
    let (mixed, offered) = recorded_candidates(state, "mixed", &rows, &columns, &[100, 5, 7]);
    cmd::case::case_close(state).unwrap();
    // What the recording is there to show. The address in parentheses after
    // a line break is offered, and so is each record once, however many
    // rows name it; an address, a URL and hashes that do not validate, a
    // host name and the account `-` are not.
    let values: Vec<&str> = offered.iter().map(|c| c.value.as_str()).collect();
    assert!(values.contains(&"203.0.113.44"), "{values:?}");
    for refused in [
        "999.999.999.999",
        "198.51.100.07",
        "198.51.100.1",
        "http://?x",
        "ftp://acme.local:65536/x",
        "Mail.Acme.local",
        "-",
    ] {
        assert!(!values.contains(&refused), "{refused}: {values:?}");
    }
    assert_eq!(offered.len(), 14, "{values:?}");
    assert!(offered.iter().all(|c| c.existing_id.is_none()));

    case::case_new(state, &dir.join("candidates-many.duckdb"), "Candidates").unwrap();
    let names: Vec<String> = (0..120).map(|i| format!("user{i:03}")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    load::load_run(state, &oxl_fixtures::ws01_user_names_run(dir, &names)).unwrap();
    let rows = rows_of("evtxtriage_events");
    let (many, offered) = recorded_candidates(state, "many", &rows, &["UserName"], &[100]);
    cmd::case::case_close(state).unwrap();
    assert_eq!(offered.len(), 120);

    write(scrub, "entry_candidates", &json!([mixed, many]));
}

/// An entry of the open case with `rows` as its evidence (M on the first,
/// the rest attached), recorded as `name`: each evidence row's relation
/// and its cells of `columns` that are not null, and for each of `sizes`
/// every page of that many candidates, read as the window reads them: the
/// first, then the page `after` the last candidate of the page before,
/// until one is not `truncated`. `after` is written as the window sends it
/// (`Candidates.tsx`'s `keyOf`): that candidate's kind, type, value and
/// domain as they came, not the folded key. Beside it, every candidate of
/// the entry in order, which the pages of each size must add up to.
fn recorded_candidates(
    state: &oxl_app::state::AppState,
    name: &str,
    rows: &[i64],
    columns: &[&str],
    sizes: &[u32],
) -> (Value, Vec<Candidate>) {
    let entry = r::rows_promote(state, &rows[..1]).unwrap()[0]
        .entry_id
        .unwrap();
    let attached = r::rows_attach(state, entry, &rows[1..]).unwrap();
    assert!(attached.iter().all(|o| o.done), "{attached:?}");
    let evidence = r::evidence_list(state, at("evidence"), entry, 1000, 0).unwrap();
    assert!(!evidence.truncated && evidence.items.len() == rows.len());
    let evidence: Vec<Value> = evidence
        .items
        .iter()
        .map(|e| {
            let view = row::row_view(state, at("row"), e.row_id, "UTC").unwrap();
            let cells: Vec<(&str, &str)> = columns
                .iter()
                .filter_map(|column| {
                    view.detail
                        .fields
                        .iter()
                        .find(|(name, _)| name == column)
                        .and_then(|(_, cell)| cell.text.as_deref())
                        .map(|text| (*column, text))
                })
                .collect();
            json!({ "relation": e.relation, "cells": cells })
        })
        .collect();

    let whole = r::entry_candidates(state, at("candidates"), entry, 1000, None).unwrap();
    assert!(!whole.truncated, "{name} has more than 1000 candidates");
    let mut pages: Vec<Value> = Vec::new();
    for &limit in sizes {
        let mut after: Option<Value> = None;
        let mut read: Vec<Candidate> = Vec::new();
        loop {
            let key: Option<CandidateKey> = after
                .clone()
                .map(|key| serde_json::from_value(key).unwrap());
            let page = r::entry_candidates(state, at("candidates"), entry, limit, key).unwrap();
            let next = page.items.last().map(|c| {
                json!({ "kind": c.kind, "ioc_type": c.ioc_type, "value": c.value, "domain": c.domain })
            });
            read.extend(page.items.iter().cloned());
            let more = page.truncated;
            pages.push(json!({ "limit": limit, "after": after, "page": page }));
            if !more {
                break;
            }
            after = next;
        }
        assert_eq!(read, whole.items, "{name}: its pages of {limit}");
    }
    (
        json!({ "name": name, "evidence": evidence, "pages": pages }),
        whole.items,
    )
}

/// The notebook pane's imports, as the engine answers them
/// (`notebook_import_answers`), each by its file's name: what it answered
/// (the report, or its refusal) and the case queries it added, so the mock
/// replays the engine's checks and holds none of them. Review Focus 5's
/// hostile file:
///
/// - `notebook.json`: a query with a placeholder, one whose title is markup
///   with a bidi override, one whose SQL writes (kept as text, never run),
///   and three the engine skips (no title, a control character, a field
///   named in markup);
/// - `too_large.json`, one byte over `MAX_NOTEBOOK_FILE_BYTES`, refused by
///   its size before it is parsed;
/// - `unknown_format.json` and `unknown_version.json`;
/// - `too_many.json`: one query over `MAX_NOTEBOOK_QUERIES`.
fn record_notebook_imports(state: &oxl_app::state::AppState, scrub: &Scrub, dir: &Path) {
    let file = |format: &str, version: u64, queries: Vec<Value>| -> String {
        serde_json::to_string(&json!({ "format": format, "version": version, "queries": queries }))
            .unwrap()
    };
    let query = |title: &str, sql: &str| json!({ "title": title, "sql": sql, "description": "" });
    let mixed = file(
        "oxidelens-notebook",
        1,
        vec![
            query(
                "Failed logons on a host",
                "SELECT * FROM evtxtriage_events WHERE EventId = 4625 AND _triage_host = '[host]'",
            ),
            query("<img src=x onerror=alert(1)>\u{202E}gpj.exe", "SELECT 1"),
            query("Clear the timeline", "DELETE FROM ox.entry"),
            query("", "SELECT 2"),
            query("bell\u{7}title", "SELECT 3"),
            json!({ "title": "extra", "sql": "SELECT 4", "<img src=x onerror=alert(2)>": 1 }),
        ],
    );
    let max = oxl_engine::MAX_NOTEBOOK_FILE_BYTES;
    let padded = file("oxidelens-notebook", 1, vec![]);
    let too_large = format!("{padded}{}", " ".repeat(max + 1 - padded.len()));
    let files: Vec<(&str, String)> = vec![
        ("notebook.json", mixed),
        ("too_large.json", too_large),
        ("unknown_format.json", file("something-else", 1, vec![])),
        (
            "unknown_version.json",
            file("oxidelens-notebook", 2, vec![]),
        ),
        (
            "too_many.json",
            file(
                "oxidelens-notebook",
                1,
                (0..=oxl_engine::MAX_NOTEBOOK_QUERIES)
                    .map(|i| query(&format!("q{i}"), "SELECT 1"))
                    .collect(),
            ),
        ),
    ];
    let case_queries = || -> Vec<oxl_engine::NotebookQuery> {
        cmd::notebook::notebook_list(state, at("notebook"))
            .unwrap()
            .into_iter()
            .filter(|q| q.id.is_some())
            .collect()
    };
    // An entry the query that writes would delete, seeded here so its survival
    // proves the import ran nothing (an empty `ox.entry` would prove nothing).
    let seeded = cmd::record::entry_new(
        state,
        &oxl_app::cmd::record::EntryChanges {
            title: Some("Kept by the import".to_string()),
            ..oxl_app::cmd::record::EntryChanges::default()
        },
    )
    .unwrap()
    .id;
    let entry_ids = || -> Vec<Option<String>> {
        cmd::sql::sql_run(
            state,
            at("sql"),
            "SELECT CAST(id AS VARCHAR) FROM ox.entry WHERE NOT deleted ORDER BY id",
            &BTreeMap::new(),
            10,
            0,
            None,
        )
        .unwrap()
        .rows
        .into_iter()
        .map(|row| row.into_iter().next().flatten())
        .collect()
    };
    let entries_before = entry_ids();
    assert!(
        entries_before.contains(&Some(seeded.to_string())),
        "{entries_before:?}"
    );
    let answers: Vec<Value> = files
        .into_iter()
        .map(|(name, text)| {
            let path = dir.join(name);
            std::fs::write(&path, text).unwrap();
            let before = case_queries();
            let answer = cmd::notebook::notebook_import(state, &path);
            let added: Vec<oxl_engine::NotebookQuery> = case_queries()
                .into_iter()
                .filter(|q| !before.iter().any(|b| b.id == q.id))
                .collect();
            json!({
                "file": name,
                "report": answer.as_ref().ok(),
                "error": answer.as_ref().err().map(|e| json!({ "code": e.code, "message": e.message })),
                "added": added,
            })
        })
        .collect();
    // The query that writes was kept as text: nothing ran it, and the seeded
    // entry is still there.
    let entries_after = entry_ids();
    assert!(
        entries_after.contains(&Some(seeded.to_string())),
        "{entries_after:?}"
    );
    assert_eq!(entries_before, entries_after);
    write(scrub, "notebook_import_answers", &answers);
}

/// The stacks the mock answers by request (`stack_answers`): each the
/// engine's first page (every combination), its `stack_sql`, each key's
/// `stack_open_chips` and the `count_view` of the state it is over, so the
/// mock replays the engine for the requests the Stack tab's tests and the
/// `dev:mock` page make and holds no stack rule of its own:
///
/// - the events by Channel, rarest first, unfiltered;
/// - over the chip a grid's *Filter in* makes on the first row's Channel
///   cell (`cellChip`: `eq`, case-sensitive), by EventId in both orders,
///   then by EventId with Channel, Computer and UserName added one by one,
///   up to the four a stack takes.
///
/// `first` is the first page's row ids, in the grid's order.
fn record_stack_answers(state: &oxl_app::state::AppState, scrub: &Scrub, first: &[i64]) {
    use oxl_engine::StackOrder::{Commonest, Rarest};
    let page = g::grid_page(state, at("answers"), &grid(EVENTS), 1, 0, &utc_page()).unwrap();
    assert_eq!(page.row_ids.first(), first.first());
    let channel_at = page
        .columns
        .iter()
        .position(|c| c.name == "Channel")
        .unwrap();
    let channel = page.cells[0][channel_at].text.clone().unwrap();
    let filtered: oxl_engine::GridState = serde_json::from_value(json!({
        "relation": EVENTS,
        "chips": [{ "id": "c1", "label": format!("Channel equals \"{channel}\""), "enabled": true,
                    "origin": "cell",
                    "filter": { "column": "Channel", "op": "eq", "value": channel, "case_sensitive": true } }],
    }))
    .unwrap();
    let by = |cols: &[&str]| -> Vec<String> { cols.iter().map(|c| c.to_string()).collect() };
    let asks: Vec<(oxl_engine::GridState, Vec<String>, oxl_engine::StackOrder)> = vec![
        (grid(EVENTS), by(&["Channel"]), Rarest),
        (filtered.clone(), by(&["EventId"]), Rarest),
        (filtered.clone(), by(&["EventId"]), Commonest),
        (filtered.clone(), by(&["EventId", "Channel"]), Rarest),
        (
            filtered.clone(),
            by(&["EventId", "Channel", "Computer"]),
            Rarest,
        ),
        (
            filtered,
            by(&["EventId", "Channel", "Computer", "UserName"]),
            Rarest,
        ),
    ];
    let answers: Vec<Value> = asks
        .into_iter()
        .enumerate()
        .map(|(n, (grid_state, by, order))| {
            let stack =
                cmd::stack::stack(state, at("stack"), &grid_state, &by, order, 1000, 0, "UTC")
                    .unwrap();
            assert!(!stack.truncated, "{by:?} has more than one page");
            let counts = g::grid_counts(state, at("count"), &grid_state).unwrap();
            // The stack counts the rows the state selects, as the status bar does.
            assert_eq!(stack.rows_counted, counts.rows, "{by:?}");
            let sql =
                cmd::stack::stack_sql(state, at("stack:sql"), &grid_state, &by, order).unwrap();
            let opens: Vec<Value> = stack
                .rows
                .iter()
                .enumerate()
                .map(|(r, combination)| {
                    let mut chips = cmd::stack::stack_open_chips(
                        state,
                        at("stack:open"),
                        &grid_state,
                        &by,
                        &combination.key,
                    )
                    .unwrap();
                    for (i, chip) in chips.iter_mut().enumerate() {
                        chip.id = format!("st-0123456789abcdef-{n}-{r}-{i}");
                    }
                    json!({ "key": combination.key, "chips": chips })
                })
                .collect();
            json!({
                "state": grid_state, "by": by, "order": order, "stack": stack, "sql": sql,
                "opens": opens, "counts": counts,
            })
        })
        .collect();
    write(scrub, "stack_answers", &answers);
}

/// More combinations than a page holds: a loaded file of 1,005 distinct
/// values, its stack read a page at a time as the Stack tab reads it
/// (`stack_many`: each page with the offset and limit it was asked with).
fn record_many_stack(state: &oxl_app::state::AppState, scrub: &Scrub, dir: &Path) {
    let file = dir.join("many.csv");
    let mut csv = String::from("id,Value\n");
    for i in 0..1005 {
        csv.push_str(&format!("{i},v{i:04}\n"));
    }
    std::fs::write(&file, csv).unwrap();
    load::load_file(state, &file, oxl_engine::FileOptions::default()).unwrap();
    let by = vec!["Value".to_string()];
    let pages: Vec<Value> = [0u64, 1000]
        .into_iter()
        .map(|offset| {
            let stack = cmd::stack::stack(
                state,
                at("stack"),
                &grid("many_csv"),
                &by,
                oxl_engine::StackOrder::Rarest,
                1000,
                offset,
                "UTC",
            )
            .unwrap();
            json!({ "offset": offset, "limit": 1000, "stack": stack })
        })
        .collect();
    write(scrub, "stack_many", &pages);
}

/// Stack, Review Focus 4: a loaded file whose `Gap` column holds NULL, the
/// empty string, the texts "(null)" and "(empty)", and a value with a
/// quote, its values' rows marked Suspicious, Malicious and Agent:
/// malicious; the stack of it, and each combination's `stack_open_chips`
/// by key (`stack_gaps`, `stack_open_chips_gaps`). Recorded last: the file
/// adds a relation, and its marks, that no answer above may see.
///
/// A CSV file reads an empty field as NULL, so the empty string is written
/// into the loaded table by hand with the case closed (the case's own
/// table, never a source file), as `oxl-engine`'s stack tests do.
fn record_gaps_stack(state: &oxl_app::state::AppState, scrub: &Scrub, dir: &Path) {
    let file = dir.join("gaps.csv");
    std::fs::write(
        &file,
        "id,Gap\n1,x\n2,x\n3,x\n4,\n5,\n6,(null)\n7,\n8,(empty)\n9,it's\n",
    )
    .unwrap();
    load::load_file(state, &file, oxl_engine::FileOptions::default()).unwrap();
    let path = dir.join("case.duckdb");
    cmd::case::case_close(state).unwrap();
    {
        let conn = duckdb::Connection::open(&path).unwrap();
        let (schema, table): (String, String) = conn
            .query_row(
                "SELECT schema_name, table_name FROM duckdb_columns() \
                 WHERE schema_name LIKE 'src_%' AND column_name = 'Gap'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        let blanked = conn
            .execute(
                &format!("UPDATE \"{schema}\".\"{table}\" SET \"Gap\" = '' WHERE id IN ('1', '2')"),
                [],
            )
            .unwrap();
        assert_eq!(blanked, 2);
    }
    case::case_open(state, &path).unwrap();

    const GAPS: &str = "gaps_csv";
    let page = g::grid_page(state, at("gaps"), &grid(GAPS), 50, 0, &utc_page()).unwrap();
    let id_at = page.columns.iter().position(|c| c.name == "id").unwrap();
    let row = |id: &str| -> i64 {
        let at = page
            .cells
            .iter()
            .position(|cells| cells[id_at].text.as_deref() == Some(id))
            .unwrap_or_else(|| panic!("no row with id {id}"));
        page.row_ids[at]
    };
    let analyst = oxl_engine::Actor::Analyst(ANALYST.to_string());
    let agent = oxl_engine::Actor::Agent("triage-bot".to_string());
    // "x": Suspicious. NULL: one row Malicious, one Suspicious. "(null)":
    // Agent: malicious. The rest unmarked.
    state
        .write(&["marks"], |c| {
            oxl_engine::mark_suspicious(c, &[row("3"), row("5")], &analyst)
        })
        .unwrap();
    state
        .write(&["entries", "marks"], |c| {
            oxl_engine::promote_rows(c, &[row("4")], &analyst, None)
        })
        .unwrap();
    state
        .write(&["entries", "marks"], |c| {
            oxl_engine::promote_rows(c, &[row("6")], &agent, None)
        })
        .unwrap();

    let by = vec!["Gap".to_string()];
    let order = oxl_engine::StackOrder::Commonest;
    let stack =
        cmd::stack::stack(state, at("stack"), &grid(GAPS), &by, order, 50, 0, "UTC").unwrap();
    let opens: Vec<Value> = stack
        .rows
        .iter()
        .enumerate()
        .map(|(r, combination)| {
            let mut chips = cmd::stack::stack_open_chips(
                state,
                at("stack:open"),
                &grid(GAPS),
                &by,
                &combination.key,
            )
            .unwrap();
            // A chip's id is random; pinned so the file is the same every run.
            for (i, chip) in chips.iter_mut().enumerate() {
                chip.id = format!("st-0123456789abcdef-{r}-{i}");
            }
            json!({ "key": combination.key, "chips": chips })
        })
        .collect();
    write(scrub, "stack_gaps", &stack);
    write(scrub, "stack_open_chips_gaps", &opens);
}

fn utc_page() -> PageOptions {
    serde_json::from_value(json!({})).unwrap()
}

/// A merged row's time (`MergedRow::time`, UTC text of the engine's own
/// writing) as microseconds since 1970-01-01T00:00:00Z. A time whose zone is
/// unknown is rendered as written, which is how the engine compares it too.
fn epoch_us(time: &str) -> i64 {
    chrono::DateTime::parse_from_rfc3339(time)
        .unwrap_or_else(|e| panic!("the engine wrote the time {time:?}: {e}"))
        .timestamp_micros()
}
