//! The whole app, end to end: an analyst's first session with a case, as
//! the window drives it, step by step through the same commands.
//!
//! New case in a scratch folder → load a run → open `evtxtriage_events` →
//! filter row `Security` on `Channel` → Values tab: exclude `4624` from
//! `EventId` → group by `Channel`, then `EventId` → brush the histogram →
//! switch the display zone to `America/New_York` and check a time → save a
//! view → close and reopen the case → apply the view → export CSV → open a
//! run session.
//!
//! `walk` runs the steps and checks what holds for any data (a narrowing
//! never adds rows, groups add up to the rows, a brush selects exactly its
//! buckets, the zone is kept with the case, an applied view shows what was
//! saved, an export writes what the grid counts).
//!
//! Then the case record (`record_walk`): S on three rows → M on the first →
//! the account and the IOC its row names, taken from the candidates → the
//! account's logons → the IOC's sightings → mark the entry reviewed → the
//! four sheets → export the timeline, workbook and report. It checks that S
//! marks every row, M moves one mark from Suspicious to Malicious in the left
//! pane's counts and links the row's host, every record counts the entries
//! it is linked to, each logon count's filter opens its rows, and each export
//! is a job. `supersede_walk` takes evidence through a later run of the same
//! host and removes the first run.
//!
//! `the_walkthrough_on_two_hosts` runs all three and states every number:
//! `walk` on the two-host fixture, `record_walk` on a case with WS01's
//! logons (`two_hosts_logons`, ruling R-P2), and `supersede_walk` back on the
//! first case, whose rows `rerun_ws01_events` repeats byte for byte (the
//! logons fixture's extra column gives its rows other hashes).
//!
//! Then the Overview, Find, Stack and SQL (`focus_walk`): the Overview's
//! cards, coverage and Needs-attention findings, the first log-clearing
//! finding opened → F on an address, contains then /24, every hit marked →
//! K on a column, rarest first, its rarest value opened, the stack saved to
//! the notebook → "Timeline around an anchor" with `[time]` and `[minutes]`,
//! its result exported → a notebook file exported from another case
//! imported. `the_overview_find_stack_and_sql_walkthrough` runs it on
//! `attention_run` and `hayabusa_stacks_run` in one case, states every
//! number, and opens the same runs in a format 3 case, upgraded to 5.
//!
//! Then the agent (`the_agent_walkthrough_over_the_bridge`): the app opens
//! the analyst's case and serves the bridge, the built `oxidelens` binary
//! runs an agent's script over it as `agent:claude`, the analyst decides
//! the five review items it made, the final state is pinned, and the same
//! script run direct on a copy gives the same answers and items.
//! `real_case_bridge_timings` (ignored) times the agent's commands over the
//! bridge and direct on a copy of a real case:
//!
//! ```text
//! OXL_BRIDGE_CASE=<copy of a case> [OXL_BRIDGE_EXE=<an oxidelens binary>] \
//!   cargo test -p oxl-app --test walkthrough -- --ignored --nocapture real_case_bridge_timings
//! ```
//!
//! `walk`, `record_walk` and `focus_walk` run on a copy of a real case, which also times
//! the case record there, and the grid's costs are measured there, in two
//! ignored tests that take the case from the environment and print what
//! they saw:
//!
//! ```text
//! OXL_WALKTHROUGH_CASE=<copy of a case> \
//!   cargo test -p oxl-app --test walkthrough -- --ignored --nocapture real_case_walkthrough
//! OXL_PERF_CASE=<copy of a case> [OXL_PERF_VALUES_RELATION=r OXL_PERF_VALUES_COLUMN=c]
//!   [OXL_PERF_GROUP=c] [OXL_PERF_FILTER_COLUMN=c OXL_PERF_FILTER_TEXT=t] \
//!   [OXL_PERF_LOAD_RUN=<a run output root to load into the case first>] \
//!   cargo test -p oxl-app --test walkthrough -- --ignored --nocapture real_case_performance
//! ```
//!
//! Both open the case through the app, which upgrades a format 1 or 2 case
//! in place, and the walkthrough writes to it (the display zone, a saved
//! view, marks, entries, records and IOCs): give them a copy, never the
//! analyst's case. Its exports (the grid's CSV and the case record's) go
//! into a temporary folder of the run's own, removed when the test ends;
//! nothing is written beside the case.

mod common;

use common::{grid, oxidelens_exe, state, unwrapped, Recorder};
use oxl_app::cmd::record::{self as r, CaseRecord, NameQuery, RecordQuery, RecordSpec};
use oxl_app::cmd::review as rv;
use oxl_app::cmd::{self, case, grid as g, load, row, views, At};
use oxl_app::events::{EventSink, FIND_PROGRESS, JOB_FINISHED, JOB_STARTED};
use oxl_app::settings::SettingsStore;
use oxl_app::state::AppState;
use oxl_app::CmdError;
use oxl_engine::{
    AccountSpec, Bucket, Candidate, CheckState, Chip, ChipOrigin, ColumnRole, Entry, EntryQuery,
    EntryStatus, EvidenceStanding, FindMode, FindRequest, FindResult, FindingOpen, GridState,
    HostCell, IocQuery, IocSpec, IocType, MarkState, NotebookSet, PageOptions, Privilege,
    RecordKind, ReviewKind, ReviewRef, RunState, Severity, Sightings, StackOrder, TimeSemantics,
    ValueOrder, ViewDoc, ViewKind, MAX_ACTION_ROWS,
};
use serde_json::json;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// What the walk does, by name: the relation, columns and values the
/// analyst picks.
struct Plan<'a> {
    relation: &'a str,
    filter_column: &'a str,
    filter_text: &'a str,
    values_column: &'a str,
    exclude: &'a str,
    group_by: [&'a str; 2],
    zone: &'a str,
    view_name: &'a str,
    view_pattern: &'a str,
}

const PLAN: Plan<'static> = Plan {
    relation: "evtxtriage_events",
    filter_column: "Channel",
    filter_text: "Security",
    values_column: "EventId",
    exclude: "4624",
    group_by: ["Channel", "EventId"],
    zone: "America/New_York",
    view_name: "Security without 4624",
    view_pattern: "evtxtriage_*",
};

/// The bucket cap the window asks for on a wide strip.
const MAX_BUCKETS: u32 = 240;
/// The rows the window asks for at a time (`app/src/grid/blocks.ts`).
const BLOCK_ROWS: u32 = 200;
/// The groups the window asks for at a time (`app/src/grid/groupTree.ts`).
const GROUP_PAGE: u32 = 200;
/// The values the Values tab asks for (`app/src/grid/ValuesTab.tsx`).
const VALUES_LIMIT: u32 = 300;

/// One group: its key and count.
type Group = (Option<String>, u64);

/// One tab a session opens: its relation, the hosts it is scoped to, and
/// the rows it shows.
type SessionTab = (String, Vec<String>, u64);

/// What each step saw, and how long it took.
#[derive(Default)]
struct Seen {
    steps: Vec<(&'static str, Duration, String)>,
    total: u64,
    filtered: u64,
    /// The excluded value's count under the filter-row chip, as the Values
    /// tab listed it.
    excluded_value: u64,
    excluded: u64,
    level1: Vec<Group>,
    level2: Vec<Group>,
    buckets: Vec<Bucket>,
    untimed: u64,
    brushed: u64,
    /// The first row's primary time: UTC, then in the zone, then in the
    /// detail pane in the zone.
    time_utc: Option<String>,
    time_zone: Option<String>,
    time_detail: Option<String>,
    reopened_zone: String,
    applied: u64,
    exported: u64,
    /// The first session: its name, each relation with its hosts and the
    /// rows its tab shows, and how many of its files feed nothing.
    session: Option<(String, Vec<SessionTab>, u32)>,
}

impl Seen {
    fn step<T>(&mut self, name: &'static str, f: impl FnOnce() -> T) -> T {
        let start = Instant::now();
        let out = f();
        self.steps.push((name, start.elapsed(), String::new()));
        out
    }

    /// Say what the last step saw.
    fn saw(&mut self, what: String) {
        self.steps.last_mut().expect("a step ran").2 = what;
    }

    fn print(&self, title: &str) {
        println!("\n{title}");
        println!("| step | ms | saw |");
        println!("|---|---:|---|");
        for (name, took, what) in &self.steps {
            println!("| {name} | {:.0} | {what} |", took.as_secs_f64() * 1000.0);
        }
    }
}

fn at(slot: &str) -> At<'_> {
    At::new("walk", slot)
}

fn zone(zone: &str) -> PageOptions {
    serde_json::from_value(json!({ "zone": zone })).unwrap()
}

fn chip(id: &str, label: &str, origin: &str, filter: serde_json::Value) -> Chip {
    serde_json::from_value(json!({
        "id": id, "label": label, "enabled": true, "origin": origin, "filter": filter,
    }))
    .unwrap()
}

fn counts(state: &AppState, grid: &GridState) -> u64 {
    g::grid_counts(state, at("tab:walk:counts"), grid)
        .unwrap()
        .rows
}

fn groups(state: &AppState, grid: &GridState, by: &[&str], parent: &[Group]) -> (Vec<Group>, bool) {
    let by: Vec<String> = by.iter().map(|s| s.to_string()).collect();
    let parent: Vec<Option<String>> = parent.iter().map(|(k, _)| k.clone()).collect();
    let listing = g::grid_groups(
        state,
        at("tab:walk:groups"),
        grid,
        &by,
        &parent,
        GROUP_PAGE,
        0,
        "UTC",
    )
    .unwrap();
    let items = listing
        .items
        .iter()
        .map(|g| (g.key.clone(), g.count))
        .collect();
    (items, listing.truncated)
}

/// The walk from opening the relation on, over the case open in `state` at
/// `case`, exporting to `export`. Checks what holds for any data; the
/// caller checks the numbers.
fn walk(state: &Arc<AppState>, case_path: &Path, export: &Path, plan: &Plan<'_>) -> Seen {
    let mut seen = Seen::default();
    let mut st = grid(plan.relation);

    // Open the relation: its columns, the status bar's counts, the first block.
    let (total, first) = seen.step("open the relation", || {
        let cols = case::columns(state, at("cols"), plan.relation).unwrap();
        assert!(cols.iter().any(|c| c.name == plan.filter_column));
        assert!(cols.iter().any(|c| c.name == plan.values_column));
        let c = g::grid_counts(state, at("tab:walk:counts"), &st).unwrap();
        let page = g::grid_page(
            state,
            at("tab:walk:page:0"),
            &st,
            BLOCK_ROWS,
            0,
            &zone("UTC"),
        )
        .unwrap();
        (c.total, page.row_ids.len() as u64)
    });
    assert_eq!(first, total.min(u64::from(BLOCK_ROWS)));
    seen.total = total;
    seen.saw(format!("{total} rows; first block {first}"));

    // The filter row: a case-insensitive `contains`, as `filterRowChip` makes it.
    let filter_row = chip(
        "fr-walk",
        &format!("{} contains \"{}\"", plan.filter_column, plan.filter_text),
        "filter_row",
        json!({ "column": plan.filter_column, "op": "contains", "value": plan.filter_text,
                "case_sensitive": false }),
    );
    st.chips.push(filter_row);
    let (filtered, page) = seen.step("filter row", || {
        let n = counts(state, &st);
        let page = g::grid_page(
            state,
            at("tab:walk:page:0"),
            &st,
            BLOCK_ROWS,
            0,
            &zone("UTC"),
        )
        .unwrap();
        (n, page)
    });
    assert!(filtered <= total);
    let fc = page
        .columns
        .iter()
        .position(|c| c.name == plan.filter_column)
        .unwrap();
    let needle = plan.filter_text.to_lowercase();
    assert!(page.cells.iter().all(|r| r[fc]
        .text
        .as_deref()
        .is_some_and(|t| t.to_lowercase().contains(&needle))));
    seen.filtered = filtered;
    seen.saw(format!("{filtered} of {total} rows"));

    // The Values tab: the column's values under the other chips, then exclude one.
    let values_id = "vl-walk".to_string();
    let excluded_value = seen.step("values tab: exclude", || {
        let listed = g::grid_values(
            state,
            at("tab:walk:values"),
            &st,
            plan.values_column,
            std::slice::from_ref(&values_id),
            Some(plan.exclude),
            ValueOrder::Commonest,
            VALUES_LIMIT,
            0,
        )
        .unwrap();
        listed
            .items
            .iter()
            .find(|v| v.value.as_deref() == Some(plan.exclude))
            .map_or(0, |v| v.count)
    });
    st.chips.push(chip(
        &values_id,
        &format!("{} is not \"{}\"", plan.values_column, plan.exclude),
        "values",
        json!({ "column": plan.values_column, "op": "not_in", "value": [plan.exclude],
                "case_sensitive": true }),
    ));
    let excluded = counts(state, &st);
    assert_eq!(
        excluded,
        filtered - excluded_value,
        "the exclusion removed exactly its rows"
    );
    seen.excluded_value = excluded_value;
    seen.excluded = excluded;
    seen.saw(format!(
        "{} listed {excluded_value} times; {excluded} rows left",
        plan.exclude
    ));

    // Group by the first column, then open the largest group by the second.
    let ((level1, more1), (level2, more2)) = seen.step("group by two columns", || {
        let l1 = groups(state, &st, &plan.group_by[..1], &[]);
        let parent = l1.0.first().cloned().into_iter().collect::<Vec<_>>();
        let l2 = if parent.is_empty() {
            (Vec::new(), false)
        } else {
            groups(state, &st, &plan.group_by, &parent)
        };
        (l1, l2)
    });
    if !more1 {
        assert_eq!(level1.iter().map(|g| g.1).sum::<u64>(), excluded);
    }
    if !more2 {
        if let Some((_, parent)) = level1.first() {
            assert_eq!(level2.iter().map(|g| g.1).sum::<u64>(), *parent);
        }
    }
    if plan.group_by[1] == plan.values_column {
        assert!(level2.iter().all(|g| g.0.as_deref() != Some(plan.exclude)));
    }
    seen.saw(format!(
        "{} groups{}; the first holds {} groups{}",
        level1.len(),
        if more1 { "+" } else { "" },
        level2.len(),
        if more2 { "+" } else { "" },
    ));
    seen.level1 = level1;
    seen.level2 = level2;

    // The histogram, then a brush over the first half of its buckets.
    let h = seen.step("histogram", || {
        g::grid_histogram(state, at("tab:walk:hist"), &st, None, MAX_BUCKETS, "UTC").unwrap()
    });
    assert_eq!(
        h.buckets.iter().map(|b| b.count).sum::<u64>() + h.untimed,
        excluded,
        "every row is in a bucket or untimed"
    );
    seen.saw(format!(
        "{} buckets of {} s over {} slots; {} untimed",
        h.buckets.len(),
        h.bucket_seconds,
        h.slots,
        h.untimed
    ));
    let take = h.buckets.len().div_ceil(2);
    let brushed_buckets = &h.buckets[..take];
    let brush = seen.step("brush the histogram", || {
        let (first, last) = (&brushed_buckets[0], &brushed_buckets[take - 1]);
        let mut made = g::date_range_chip(
            state,
            at("tab:walk:hist-brush"),
            plan.relation,
            &h.column,
            Some(&first.label),
            Some(&last.end_label),
            "UTC",
        )
        .unwrap();
        // As the strip does: the chip is the engine's, its origin the histogram's.
        made.origin = ChipOrigin::Histogram;
        made
    });
    st.chips.push(brush);
    let brushed = counts(state, &st);
    assert_eq!(
        brushed,
        brushed_buckets.iter().map(|b| b.count).sum::<u64>(),
        "the brush selects exactly its buckets"
    );
    seen.brushed = brushed;
    seen.saw(format!("{take} buckets brushed: {brushed} rows"));
    seen.buckets = h.buckets.clone();
    seen.untimed = h.untimed;

    // The display zone: a write kept with the case; times shown in it.
    seen.step("display zone", || {
        case::display_zone_set(state, plan.zone).unwrap();
    });
    let summary = case::case_summary(state, at("summary")).unwrap();
    assert_eq!(summary.display_zone, plan.zone);
    let utc_page = g::grid_page(
        state,
        at("tab:walk:page:0"),
        &st,
        BLOCK_ROWS,
        0,
        &zone("UTC"),
    )
    .unwrap();
    let zone_page = g::grid_page(
        state,
        at("tab:walk:page:0"),
        &st,
        BLOCK_ROWS,
        0,
        &zone(plan.zone),
    )
    .unwrap();
    assert_eq!(
        utc_page.row_ids, zone_page.row_ids,
        "a zone never reorders rows"
    );
    assert_eq!(zone_page.zone, plan.zone);
    let time_col = utc_page
        .columns
        .iter()
        .position(|c| c.name == h.column)
        .unwrap();
    if let Some(&first_id) = zone_page.row_ids.first() {
        let utc_cell = &utc_page.cells[0][time_col];
        let zone_cell = &zone_page.cells[0][time_col];
        let detail = row::row_view(state, at("detail"), first_id, plan.zone).unwrap();
        let field = detail
            .fields
            .iter()
            .find(|f| f.meta.name == h.column)
            .unwrap();
        if field.meta.time_semantics == Some(TimeSemantics::Utc) && utc_cell.display.is_some() {
            assert_ne!(
                utc_cell.display, zone_cell.display,
                "the zone moved the time"
            );
            let shown = field.display.as_deref().unwrap();
            assert!(
                shown.starts_with(zone_cell.display.as_deref().unwrap()),
                "the detail pane shows the grid's time: {shown}"
            );
            assert!(
                shown.ends_with(" -05:00") || shown.ends_with(" -04:00"),
                "the detail pane names the offset: {shown}"
            );
        }
        seen.time_utc = utc_cell.display.clone();
        seen.time_zone = zone_cell.display.clone();
        seen.time_detail = field.display.clone();
    }
    seen.saw(format!(
        "{} → {} (detail {})",
        seen.time_utc.as_deref().unwrap_or("-"),
        seen.time_zone.as_deref().unwrap_or("-"),
        seen.time_detail.as_deref().unwrap_or("-"),
    ));

    // Save what the tab shows as a view, as `Grid.tsx`'s saveView does.
    let rules = g::default_colour_rules(state, at("rules"), plan.relation).unwrap();
    let doc: ViewDoc = serde_json::from_value(json!({
        "chips": st.chips, "search": st.search, "hosts": st.hosts,
        "group_by": plan.group_by, "sort": st.sort, "layout": null, "colour_rules": rules,
    }))
    .unwrap();
    let saved = seen.step("save a view", || {
        views::view_save(
            state,
            plan.view_name,
            ViewKind::View,
            plan.view_pattern,
            &doc,
        )
        .unwrap()
    });
    assert_eq!(saved.doc, doc);
    seen.saw(format!("view {} saved", saved.id));

    // Close the case and open it again: the zone and the view are kept with it.
    let (reopened, closed_in) = seen.step("close and reopen", || {
        let start = Instant::now();
        case::case_close(state).unwrap();
        let closed_in = start.elapsed();
        assert_eq!(
            case::case_summary(state, at("summary")).unwrap_err().code,
            "no_case"
        );
        (case::case_open(state, case_path).unwrap(), closed_in)
    });
    assert_eq!(
        reopened.display_zone, plan.zone,
        "the zone is kept with the case"
    );
    assert_eq!(reopened.format, 7);
    seen.reopened_zone = reopened.display_zone.clone();
    let offered = views::views_matching(state, at("views"), 50, 0).unwrap();
    let entry = offered
        .items
        .iter()
        .find(|m| m.view.id == saved.id)
        .expect("the saved view is offered after a reopen");
    assert!(entry.relations.iter().any(|r| r == plan.relation));
    seen.saw(format!(
        "zone {}; view offered; the close took {} ms",
        reopened.display_zone,
        ms(closed_in)
    ));

    // Apply the view to the relation: everything it saved, nothing missing.
    let applied = seen.step("apply the view", || {
        views::view_apply(state, at("views:apply"), saved.id, plan.relation).unwrap()
    });
    assert!(applied.warnings.is_empty(), "{:?}", applied.warnings);
    assert_eq!(applied.state.chips, st.chips);
    assert_eq!(applied.group_by, plan.group_by);
    let applied_rows = counts(state, &applied.state);
    assert_eq!(
        applied_rows, brushed,
        "the applied view shows what was saved"
    );
    seen.applied = applied_rows;
    seen.saw(format!(
        "{} chips, grouped by {}; {applied_rows} rows",
        applied.state.chips.len(),
        applied.group_by.join(" > ")
    ));

    // Export what the grid shows, as a job, to a file that is not there yet.
    assert!(!export.exists(), "{} is already there", export.display());
    let report = seen.step("export CSV", || {
        g::grid_export(state, at("tab:walk:export"), &applied.state, export, None).unwrap()
    });
    assert_eq!(
        report.rows, applied_rows,
        "the export writes what the grid counts"
    );
    assert!(export.is_file());
    seen.exported = report.rows;
    seen.saw(format!(
        "{} rows, {} bytes",
        report.rows,
        std::fs::metadata(export).unwrap().len()
    ));

    // Open the first run session that has a tab with rows: one tab per
    // relation it feeds, scoped to its hosts. A run's sessions are the
    // window's way in, so a case that offers none, or none with a tab that
    // shows rows, fails.
    let session = seen.step("open a session", || {
        let sessions = case::sessions(state, at("sessions")).unwrap();
        assert!(!sessions.is_empty(), "the case offers no session");
        sessions
            .iter()
            .map(|s| {
                let mut tabs: Vec<SessionTab> = Vec::new();
                for r in &s.relations {
                    match tabs.iter_mut().find(|t| t.0 == r.relation) {
                        Some(t) if !t.1.contains(&r.host) => t.1.push(r.host.clone()),
                        Some(_) => {}
                        None => tabs.push((r.relation.clone(), vec![r.host.clone()], 0)),
                    }
                }
                for tab in &mut tabs {
                    let mut scoped = grid(&tab.0);
                    scoped.hosts = tab.1.clone();
                    tab.2 = counts(state, &scoped);
                    assert!(tab.2 <= counts(state, &grid(&tab.0)));
                }
                (s.name.clone(), tabs, s.unmatched)
            })
            .find(|(_, tabs, _)| tabs.iter().any(|t| t.2 > 0))
            .unwrap_or_else(|| {
                panic!(
                    "none of the case's {} sessions has a tab with rows",
                    sessions.len()
                )
            })
    });
    seen.saw(format!(
        "{}: {} tabs ({} rows); {} files unmatched",
        session.0,
        session.1.len(),
        session.1.iter().map(|t| t.2).sum::<u64>(),
        session.2
    ));
    seen.session = Some(session);
    seen
}

// ---- the case record ----

/// What the case-record walk does, by name: the relation, and the text of
/// the rows the analyst marks.
struct RecordPlan<'a> {
    relation: &'a str,
    /// The walk marks the first `SUSPICIOUS` rows whose text holds this
    /// Suspicious, then presses M on the first of them.
    rows_text: &'a str,
}

const RECORD_PLAN: RecordPlan<'static> = RecordPlan {
    relation: "evtxtriage_events",
    rows_text: "Target: ",
};

/// The rows the walk marks Suspicious.
const SUSPICIOUS: u64 = 3;
/// The records one sheet read lists (the engine's `MAX_LIMIT`, as
/// `records/RecordSheet.tsx` and `TimelineSheet.tsx` ask).
const SHEET_LIMIT: u32 = 1000;

/// Marked rows as the left pane counts them: suspicious, malicious, agent:
/// malicious.
type Marks = [u64; 3];

/// The case's marks, and those of `relation` (the left pane's counts, from
/// the summary the window reads after `case-changed`).
fn marks(state: &AppState, relation: &str) -> (Marks, Marks) {
    let m = case::case_summary(state, at("summary"))
        .unwrap()
        .mark_counts;
    let of = m
        .by_relation
        .iter()
        .find(|r| r.relation == relation)
        .map_or([0; 3], |r| [r.suspicious, r.malicious, r.agent_malicious]);
    ([m.suspicious, m.malicious, m.agent_malicious], of)
}

/// The grid over `relation` narrowed to the rows whose text holds `text`
/// (the search box in filter mode), on `hosts` (all when empty).
fn text_grid(relation: &str, text: &str, hosts: &[&str]) -> GridState {
    serde_json::from_value(json!({
        "relation": relation,
        "search": { "text": text, "regex": false, "case_sensitive": false, "mode": "filter" },
        "hosts": hosts,
    }))
    .unwrap()
}

/// The ids of the first `n` rows `grid` shows, as the grid resolves a
/// selection before it acts on it (S10).
fn first_ids(state: &AppState, grid: &GridState, n: u64) -> Vec<i64> {
    if n == 0 {
        return Vec::new();
    }
    g::grid_row_ids(state, at("tab:walk:ids"), grid, &[(0, n - 1)]).unwrap()
}

/// The one row of `relation` whose text holds `text` on `host`.
fn one_row(state: &AppState, relation: &str, text: &str, host: &str) -> i64 {
    let st = text_grid(relation, text, &[host]);
    assert_eq!(counts(state, &st), 1, "{text} on {host}");
    first_ids(state, &st, 1)[0]
}

fn record_id(record: &CaseRecord) -> i64 {
    match record {
        CaseRecord::Host(h) => h.id,
        CaseRecord::Account(a) => a.id,
        CaseRecord::Ioc(i) => i.id,
    }
}

/// What the candidates panel stores for a candidate the case lacks
/// (`records/Candidates.tsx`, `specOf`): its values as the engine read them.
fn candidate_spec(c: &Candidate) -> RecordSpec {
    match c.kind {
        RecordKind::Account => RecordSpec::Account(AccountSpec {
            id: None,
            name: c.value.clone(),
            domain: c.domain.clone(),
            sid: c.sid.clone(),
            description: String::new(),
            privilege: Privilege::Unknown,
            note: String::new(),
        }),
        _ => ioc(c.ioc_type.unwrap_or(IocType::Other), &c.value),
    }
}

fn ioc(ioc_type: IocType, value: &str) -> RecordSpec {
    RecordSpec::Ioc(IocSpec {
        id: None,
        ioc_type,
        value: value.to_string(),
        tool: None,
        attack_ids: Vec::new(),
        note: String::new(),
    })
}

/// A candidate offered, clicked: the record the case has, or a new one, then
/// linked to the entry, as the candidates panel does. The record's id.
fn take_candidate(state: &AppState, entry_id: i64, c: &Candidate) -> i64 {
    let id = match c.existing_id {
        Some(id) => id,
        None => record_id(&r::record_upsert(state, &candidate_spec(c)).unwrap()),
    };
    r::record_link(state, entry_id, c.kind, id).unwrap();
    id
}

/// An account's logons as `(outcome, logon type, host, count)`, sorted.
type Logon = (String, u32, Option<String>, u64);

/// Each entry's evidence as `(row id, standing)`, by row id.
fn standings(state: &AppState, entry_id: i64) -> Vec<(i64, EvidenceStanding)> {
    let mut rows: Vec<_> = r::evidence_list(state, at("timeline:evidence"), entry_id, 1000, 0)
        .unwrap()
        .items
        .into_iter()
        .map(|e| (e.row_id, e.standing))
        .collect();
    rows.sort();
    rows
}

/// What the record walk saw.
#[derive(Default)]
struct RecordSeen {
    seen: Seen,
    /// The rows marked Suspicious; M took the first.
    marked: Vec<i64>,
    /// The left pane's counts before S, after S and after M: the case's,
    /// then the relation's.
    before: (Marks, Marks),
    after_s: (Marks, Marks),
    after_m: (Marks, Marks),
    /// The entry M made, as the Timeline lists it right after M.
    entry: Option<Entry>,
    /// The account candidate taken (`DOMAIN\name`) and its logons, and the
    /// rows the logon summary could not read.
    account: Option<(String, Vec<Logon>, u64)>,
    /// The IOC candidate taken (`type value`) and its sightings.
    ioc: Option<(String, Sightings)>,
    /// The entry's status after *Mark reviewed*, or the refusal's code.
    reviewed: Option<Result<EntryStatus, String>>,
    /// Each export's file name, rows and bytes.
    exports: Vec<(&'static str, u64, u64)>,
    /// What the Timeline, Hosts, Accounts and IOCs sheets list.
    sheets: [usize; 4],
    /// The entry's hosts, accounts and IOCs as the record lists them:
    /// each record's name (an account `DOMAIN\name`, an IOC its value) and
    /// how many entries it is linked to.
    records: Vec<(String, u64)>,
}

/// The case-record walk over the case open in `state`, writing its exports
/// into `out`: S on rows, M on one, the account and the IOC its row names
/// taken from the candidates, the account's logons, the IOC's sightings,
/// *Mark reviewed*, the three exports, and the four sheets. Checks what
/// holds for any data; the caller checks the numbers.
fn record_walk(
    state: &Arc<AppState>,
    events: &Recorder,
    out: &Path,
    plan: &RecordPlan<'_>,
) -> RecordSeen {
    let mut rs = RecordSeen {
        before: marks(state, plan.relation),
        ..RecordSeen::default()
    };
    let seen = &mut rs.seen;

    // S on the first rows that hold the text: resolved to ids first, no
    // dialog, every row taken.
    let st = text_grid(plan.relation, plan.rows_text, &[]);
    let marked = seen.step("S on rows", || {
        let held = counts(state, &st);
        assert!(
            held >= SUSPICIOUS,
            "the walk needs {SUSPICIOUS} rows of {} holding {:?}; the case has {held}",
            plan.relation,
            plan.rows_text
        );
        let n = SUSPICIOUS;
        let ids = first_ids(state, &st, n);
        let outcomes = r::mark_set(state, &ids, None).unwrap();
        assert!(outcomes.iter().all(|o| o.done), "{outcomes:?}");
        ids
    });
    rs.after_s = marks(state, plan.relation);
    seen.saw(format!(
        "{} rows; suspicious {} → {}",
        marked.len(),
        rs.before.0[0],
        rs.after_s.0[0]
    ));

    // M on the first: an entry with the row as evidence, no dialog; the
    // row's mark moves from Suspicious to Malicious.
    let row = marked[0];
    let promoted = seen.step("M on one", || r::rows_promote(state, &[row]).unwrap());
    assert_eq!(promoted.len(), 1);
    assert!(promoted[0].created, "{promoted:?}");
    let entry_id = promoted[0].entry_id.expect("M made an entry");
    rs.after_m = marks(state, plan.relation);
    for (after_s, after_m) in [(rs.after_s.0, rs.after_m.0), (rs.after_s.1, rs.after_m.1)] {
        assert_eq!(
            [after_m[0] + 1, after_m[1]],
            [after_s[0], after_s[1] + 1],
            "the row's mark moved from Suspicious to Malicious"
        );
    }
    let entry = r::entry_get(state, at("timeline:entry"), entry_id).unwrap();
    assert_eq!((entry.status, entry.evidence_rows), (EntryStatus::Draft, 1));
    let evidence = r::evidence_list(state, at("timeline:evidence"), entry_id, 1000, 0)
        .unwrap()
        .items;
    assert_eq!(evidence.len(), 1);
    assert_eq!(
        (evidence[0].row_id, evidence[0].standing),
        (row, EvidenceStanding::Unchanged)
    );
    // S7: the entry links the row's host.
    assert_eq!(
        entry.hosts,
        evidence[0].host.clone().into_iter().collect::<Vec<_>>()
    );
    seen.saw(format!(
        "E-{entry_id} at {} ({}); hosts {:?}",
        entry.time.as_deref().unwrap_or("needs a time"),
        entry.time_source.as_deref().unwrap_or("-"),
        entry.hosts
    ));

    // The candidates the entry editor offers after M: the row's account,
    // then an IOC it names (an address first), each clicked.
    let found = seen.step("candidates", || {
        r::entry_candidates(state, at("editor:candidates"), entry_id, 100, None)
            .unwrap()
            .items
    });
    seen.saw(format!("{} candidates", found.len()));
    let account = found
        .iter()
        .find(|c| c.kind == RecordKind::Account && c.domain.is_some())
        .or_else(|| found.iter().find(|c| c.kind == RecordKind::Account));
    {
        let c =
            account.unwrap_or_else(|| panic!("the M row offers no account candidate: {found:?}"));
        let id = take_candidate(state, entry_id, c);
        let logons = seen.step("account logons", || {
            r::logon_summary(state, at("sheet:accounts:logons"), id).unwrap()
        });
        let mut rows: Vec<Logon> = logons
            .rows
            .iter()
            .map(|l| {
                let outcome = serde_json::to_value(l.outcome).unwrap();
                (
                    outcome.as_str().unwrap().to_string(),
                    l.logon_type,
                    l.host.clone(),
                    l.count,
                )
            })
            .collect();
        rows.sort();
        // Each count's filter opens exactly its rows.
        for l in &logons.rows {
            let mut opened = grid(logons.source.as_deref().unwrap());
            opened.chips.push(chip(
                "lg",
                "logons",
                "values",
                serde_json::to_value(&l.filter).unwrap(),
            ));
            assert_eq!(counts(state, &opened), l.count, "{l:?}");
        }
        let name = match &c.domain {
            Some(d) => format!("{d}\\{}", c.value),
            None => c.value.clone(),
        };
        seen.saw(format!(
            "{name}: {} counts, {} unparsed",
            rows.len(),
            logons.unparsed
        ));
        rs.account = Some((name, rows, logons.unparsed));
    }
    let address = found
        .iter()
        .find(|c| c.ioc_type == Some(IocType::Ip))
        .or_else(|| found.iter().find(|c| c.kind == RecordKind::Ioc));
    {
        let c = address.unwrap_or_else(|| panic!("the M row offers no IOC candidate: {found:?}"));
        let id = take_candidate(state, entry_id, c);
        let sightings = seen.step("IOC sightings", || {
            r::ioc_sightings(state, at("sightings"), id).unwrap()
        });
        assert_eq!(
            sightings.relations.iter().map(|(_, n)| n).sum::<u64>(),
            sightings.hits,
            "the relations' hits add up"
        );
        let ioc_type = serde_json::to_value(c.ioc_type).unwrap();
        let name = format!("{} {}", ioc_type.as_str().unwrap(), c.value);
        seen.saw(format!(
            "{name}: {} hits in {} relations on {} hosts",
            sightings.hits,
            sightings.relations.len(),
            sightings.hosts.len()
        ));
        rs.ioc = Some((name, sightings));
    }

    // Mark reviewed: refused while the entry needs a time (S8).
    let reviewed = seen.step("mark reviewed", || {
        r::entry_status(state, entry_id, EntryStatus::Reviewed)
    });
    let reviewed = reviewed.map(|e| e.status).map_err(|e| e.code);
    if entry.needs_time {
        assert_eq!(reviewed, Err("refused".to_string()));
    } else {
        assert_eq!(reviewed, Ok(EntryStatus::Reviewed));
    }
    seen.saw(format!("{reviewed:?}"));
    rs.reviewed = Some(reviewed);

    // The four sheets, as their tabs read them.
    let sheets = seen.step("the four sheets", || {
        let timeline = r::entries_list(
            state,
            at("sheet:timeline"),
            &EntryQuery::default(),
            SHEET_LIMIT,
            0,
        )
        .unwrap();
        let kinds = [
            RecordQuery::Host(NameQuery::default()),
            RecordQuery::Account(NameQuery::default()),
            RecordQuery::Ioc(IocQuery::default()),
        ];
        let records: Vec<_> = kinds
            .iter()
            .map(|q| r::records_list(state, at("sheet:records"), q, SHEET_LIMIT, 0).unwrap())
            .collect();
        (timeline, records)
    });
    let (timeline, records) = sheets;
    assert!(timeline.items.iter().any(|e| e.id == entry_id));
    rs.sheets = [
        timeline.items.len(),
        records[0].items.len(),
        records[1].items.len(),
        records[2].items.len(),
    ];
    seen.saw(format!("{:?}", rs.sheets));
    // The records the entry links, each counting it among its entries.
    let linked = r::entry_get(state, at("timeline:entry"), entry_id).unwrap();
    for list in &records {
        for record in &list.items {
            let (name, entries) = match record {
                CaseRecord::Host(h) => (h.name.clone(), h.entries),
                CaseRecord::Account(a) => match &a.domain {
                    Some(d) => (format!("{d}\\{}", a.name), a.entries),
                    None => (a.name.clone(), a.entries),
                },
                CaseRecord::Ioc(i) => (i.value.clone(), i.entries),
            };
            let link = r::record_entries(
                state,
                at("sheet:records:entries"),
                kind_of(record),
                record_id(record),
                SHEET_LIMIT,
                0,
            )
            .unwrap();
            assert_eq!(link.items.len() as u64, entries, "{name}");
            if link.items.iter().any(|e| e.id == entry_id) {
                rs.records.push((name, entries));
            }
        }
    }
    assert_eq!(
        rs.records.len(),
        linked.hosts.len() + usize::from(rs.account.is_some()) + usize::from(rs.ioc.is_some()),
        "the entry is linked to its host, the account and the IOC"
    );
    rs.entry = Some(linked);

    // The three exports, each a job writing a new file.
    events.clear();
    type Export = fn(&AppState, At<'_>, &Path) -> Result<oxl_engine::ExportReport, CmdError>;
    let exports: [(&'static str, &'static str, Export); 3] = [
        (
            "export timeline CSV",
            "walk-timeline.csv",
            r::export_timeline,
        ),
        ("export workbook", "walk-record.xlsx", r::export_workbook),
        ("export report", "walk-record.md", r::export_report),
    ];
    for (step, name, export) in exports {
        let path = out.join(name);
        assert!(!path.exists(), "{} is already there", path.display());
        let report = seen.step(step, || export(state, at("case:export"), &path).unwrap());
        assert_eq!(report.path, path);
        let bytes = std::fs::metadata(&path).unwrap().len();
        seen.saw(format!("{} rows, {bytes} bytes", report.rows));
        rs.exports.push((name, report.rows, bytes));
    }
    // A timeline row per entry the Timeline lists.
    if !timeline.truncated {
        assert_eq!(rs.exports[0].1, timeline.items.len() as u64);
    }
    let jobs: Vec<String> = events
        .names()
        .into_iter()
        .filter(|n| n == JOB_STARTED || n == JOB_FINISHED)
        .collect();
    assert_eq!(jobs, [JOB_STARTED, JOB_FINISHED].repeat(3));
    rs.marked = marked;
    rs
}

fn kind_of(record: &CaseRecord) -> RecordKind {
    match record {
        CaseRecord::Host(_) => RecordKind::Host,
        CaseRecord::Account(_) => RecordKind::Account,
        CaseRecord::Ioc(_) => RecordKind::Ioc,
    }
}

/// What the supersession walk saw.
struct SupersedeSeen {
    seen: Seen,
    entry_id: i64,
    /// The failed logon M took, and the `rclone.exe` row A attached.
    failed: i64,
    rclone: i64,
    /// The failed logon's identical row in the later run.
    moved_to: i64,
    /// The later run's supersession of WS01's events: moved, left behind.
    superseded: (u64, u64),
    /// The entry's evidence after the later run, and after the first run
    /// was removed.
    after_load: Vec<(i64, EvidenceStanding)>,
    after_remove: Vec<(i64, EvidenceStanding)>,
    /// The entry's evidence count after the removal: every snapshot kept.
    evidence_rows: u64,
    /// The refusal without confirmation, and what the removal orphaned:
    /// marks, tags, notes, evidence.
    refusal: String,
    orphaned: [u64; 4],
    /// The left pane's counts after the load and after the removal.
    marks_after_load: (Marks, Marks),
    marks_after_remove: (Marks, Marks),
    /// The relations and sources (`id`, removed) after the removal.
    relations: Vec<(String, u64)>,
    sources: Vec<(i64, bool)>,
}

/// Evidence through a newer run, over the case at `case_path` open in
/// `state` with `two_hosts` loaded as source 1: M on WS01's failed logon,
/// A of its `rclone.exe` process creation to the same entry, then `rerun`
/// (a later run of WS01's events, identical but for the `rclone.exe` row)
/// loaded through the app; then the first run removed, refused until
/// confirmed, as `oxl source remove [--confirm-orphans]` does (the window
/// has no command for it).
fn supersede_walk(state: &Arc<AppState>, case_path: &Path, rerun: &Path) -> SupersedeSeen {
    const EVENTS: &str = "evtxtriage_events";
    let mut seen = Seen::default();
    let failed = one_row(state, EVENTS, "Administrator", "WS01");
    let rclone = one_row(state, EVENTS, "rclone.exe", "WS01");
    let entry_id = seen.step("M, then A", || {
        let entry = r::rows_promote(state, &[failed]).unwrap()[0]
            .entry_id
            .unwrap();
        let attached = r::rows_attach(state, entry, &[rclone]).unwrap();
        assert!(attached[0].done, "{attached:?}");
        entry
    });
    assert_eq!(
        standings(state, entry_id),
        [
            (failed, EvidenceStanding::Unchanged),
            (rclone, EvidenceStanding::Unchanged)
        ]
    );
    seen.saw(format!("E-{entry_id} holds rows {failed} and {rclone}"));

    let report = seen.step("load the later run", || {
        load::load_run(state, rerun).unwrap()
    });
    let ws01 = report
        .superseded
        .iter()
        .find(|s| s.relation == EVENTS && s.host == "WS01")
        .expect("the later run superseded WS01's events");
    let superseded = (ws01.moved, ws01.left_behind);
    let moved_to = one_row(state, EVENTS, "Administrator", "WS01");
    assert_ne!(moved_to, failed, "the failed logon is the later run's row");
    // The re-check, on the entry's next read.
    let after_load = standings(state, entry_id);
    let marks_after_load = marks(state, EVENTS);
    seen.saw(format!(
        "moved {}, left behind {}",
        superseded.0, superseded.1
    ));

    assert_eq!(report.source_id, 2);
    let first = 1;
    let (refusal, orphaned) = seen.step("remove the first run", || {
        case::case_close(state).unwrap();
        let actor = state.actor();
        let mut c = oxl_engine::Case::open(case_path).unwrap();
        let refusal = match oxl_engine::remove_source(&mut c, first, false, &actor) {
            Err(oxl_engine::EngineError::Refused(m)) => m,
            other => panic!("removal without confirmation: {other:?}"),
        };
        assert!(!oxl_engine::sources(&c).unwrap()[0].removed);
        let removed = oxl_engine::remove_source(&mut c, first, true, &actor).unwrap();
        drop(c);
        case::case_open(state, case_path).unwrap();
        (
            refusal,
            [
                removed.orphaned_marks,
                removed.orphaned_tags,
                removed.orphaned_notes,
                removed.orphaned_evidence,
            ],
        )
    });
    let after_remove = standings(state, entry_id);
    let evidence_rows = r::entry_get(state, at("timeline:entry"), entry_id)
        .unwrap()
        .evidence_rows;
    let summary = case::case_summary(state, at("summary")).unwrap();
    seen.saw(format!("refused, then confirmed: {orphaned:?} orphaned"));
    SupersedeSeen {
        seen,
        entry_id,
        failed,
        rclone,
        moved_to,
        superseded,
        after_load,
        after_remove,
        evidence_rows,
        refusal,
        orphaned,
        marks_after_load,
        marks_after_remove: marks(state, EVENTS),
        relations: summary
            .relations
            .iter()
            .map(|r| (r.name.clone(), r.rows))
            .collect(),
        sources: summary.sources.iter().map(|s| (s.id, s.removed)).collect(),
    }
}

#[test]
fn the_walkthrough_on_two_hosts() {
    let (events, state) = state();
    let scratch = oxl_fixtures::tempdir().unwrap();
    let run = oxl_fixtures::two_hosts(scratch.path());
    let case_path = scratch.path().join("walk.case.duckdb");

    let summary = case::case_new(&state, &case_path, "WS01 triage").unwrap();
    assert_eq!((summary.format, summary.display_zone.as_str()), (7, "UTC"));
    let report = load::load_run(&state, &run).unwrap();
    assert_eq!(report.relations.len(), 3);
    events.clear();

    let seen = walk(&state, &case_path, &scratch.path().join("walk.csv"), &PLAN);
    seen.print("two_hosts");

    // 11 events; 8 on the Security channel, 3 of them 4624 (WS01 1, SRV01 2).
    assert_eq!((seen.total, seen.filtered), (11, 8));
    assert_eq!((seen.excluded_value, seen.excluded), (3, 5));
    let key = |k: &str| Some(k.to_string());
    assert_eq!(seen.level1, [(key("Security"), 5)]);
    let mut level2 = seen.level2.clone();
    level2.sort();
    assert_eq!(
        level2,
        [
            (key("1102"), 2),
            (key("4625"), 1),
            (key("4688"), 1),
            (key("5140"), 1)
        ]
    );
    // Four timed rows in 10-second buckets (02:13:50, 02:22:00, 02:33:20) and
    // `not-a-time`; the brush takes the first two buckets: the failed logon
    // and the share access.
    let starts: Vec<(&str, u64)> = seen
        .buckets
        .iter()
        .map(|b| (b.label.as_str(), b.count))
        .collect();
    assert_eq!(
        starts,
        [
            ("2026-01-05 02:13:50", 1),
            ("2026-01-05 02:22:00", 1),
            ("2026-01-05 02:33:20", 2)
        ]
    );
    assert_eq!((seen.untimed, seen.brushed), (1, 2));
    // The failed logon at 02:13:58.2040000Z, in New York.
    assert_eq!(
        seen.time_utc.as_deref(),
        Some("2026-01-05 02:13:58.2040000")
    );
    assert_eq!(
        seen.time_zone.as_deref(),
        Some("2026-01-04 21:13:58.2040000")
    );
    assert_eq!(
        seen.time_detail.as_deref(),
        Some("2026-01-04 21:13:58.2040000 -05:00")
    );
    assert_eq!(seen.reopened_zone, "America/New_York");
    assert_eq!((seen.applied, seen.exported), (2, 2));
    let csv = std::fs::read_to_string(scratch.path().join("walk.csv")).unwrap();
    assert_eq!(csv.lines().count(), 3, "{csv}");
    assert!(csv.contains("4625") && csv.contains("5140"), "{csv}");
    // The export is a job; nothing else announced one.
    let jobs: Vec<String> = events
        .names()
        .into_iter()
        .filter(|n| n == JOB_STARTED || n == JOB_FINISHED)
        .collect();
    assert_eq!(jobs, [JOB_STARTED, JOB_FINISHED]);
    // The run's session: each host's Execution_Analysis (in its own
    // Processed-* folder) merged, so each tab is scoped to both hosts' rows;
    // one file is elsewhere.
    let (name, tabs, unmatched) = seen.session.expect("the run has a session");
    assert_eq!(name, "Execution_Analysis");
    let tabs: Vec<(&str, Vec<&str>, u64)> = tabs
        .iter()
        .map(|(r, h, n)| (r.as_str(), h.iter().map(String::as_str).collect(), *n))
        .collect();
    assert_eq!(
        tabs,
        [
            ("evtxtriage_events", vec!["SRV01", "WS01"], 11),
            ("petriage_timeline", vec!["SRV01", "WS01"], 5)
        ]
    );
    assert_eq!(unmatched, 1);

    // The case record, on a case of its own with WS01's Security logons
    // (`two_hosts_logons`, ruling R-P2): their extra column gives every
    // events row another hash, so a later run of `two_hosts` matches none
    // of them, and supersession is walked on the first case below.
    let logons_dir = scratch.path().join("logons");
    let logons_run = oxl_fixtures::two_hosts_logons(&logons_dir);
    case::case_new(
        &state,
        &logons_dir.join("record.case.duckdb"),
        "WS01 record",
    )
    .unwrap();
    load::load_run(&state, &logons_run).unwrap();
    let rs = record_walk(&state, &events, &logons_dir, &RECORD_PLAN);
    rs.seen.print("two_hosts_logons: the case record");
    check_record_walk(&state, &rs);

    // Supersession and removal, on the first case.
    case::case_open(&state, &case_path).unwrap();
    let rerun = oxl_fixtures::rerun_ws01_events(&scratch.path().join("rerun"));
    let sup = supersede_walk(&state, &case_path, &rerun);
    sup.seen.print("two_hosts: evidence through a later run");
    check_supersede_walk(&sup);
}

/// The record walk's numbers on `two_hosts_logons`.
fn check_record_walk(state: &AppState, rs: &RecordSeen) {
    // The three `Target: ` rows are WS01's logons at 02:40, 02:41 and 02:42;
    // M takes the first, jdoe's type-10 logon from 203.0.113.7.
    assert_eq!(rs.marked.len(), 3);
    let first = row::row_view(state, at("detail"), rs.marked[0], "UTC").unwrap();
    let field = |name: &str| {
        first
            .fields
            .iter()
            .find(|f| f.meta.name == name)
            .and_then(|f| f.text.clone())
    };
    assert_eq!(field("PayloadData1").as_deref(), Some(r"Target: ACME\jdoe"));
    assert_eq!(field("PayloadData2").as_deref(), Some("LogonType 10"));
    // The left pane: no marks, then three Suspicious, then one of them
    // Malicious, all in `evtxtriage_events`.
    assert_eq!(rs.before, ([0, 0, 0], [0, 0, 0]));
    assert_eq!(rs.after_s, ([3, 0, 0], [3, 0, 0]));
    assert_eq!(rs.after_m, ([2, 1, 0], [2, 1, 0]));
    // The entry M made: timed by the row, linked to its host, then to the
    // account and the IOC the candidates offered; reviewed.
    let entry = rs.entry.as_ref().unwrap();
    assert_eq!(entry.title, "Security · 4624 · Successful logon · jdoe");
    assert_eq!(
        (entry.time.as_deref(), entry.time_source.as_deref()),
        (Some("2026-01-05T02:40:00.000000Z"), Some("row"))
    );
    assert_eq!(
        (entry.status, entry.evidence_rows),
        (EntryStatus::Reviewed, 1)
    );
    assert_eq!(entry.mark, Some(MarkState::Malicious));
    let links: Vec<(RecordKind, &str)> = entry
        .links
        .iter()
        .map(|l| (l.kind, l.label.as_str()))
        .collect();
    assert_eq!(
        links,
        [
            (RecordKind::Host, "WS01"),
            (RecordKind::Account, r"ACME\jdoe"),
            (RecordKind::Ioc, "ip 203.0.113.7")
        ]
    );
    // jdoe's logons on WS01: one success of type 10 and one failure of type
    // 3. Five Security 4624/4625 rows do not read as S6 says: the four of
    // `two_hosts` with no `Target: ` and the one whose target is `-`.
    let (name, logons, unparsed) = rs.account.clone().expect("an account candidate");
    let ws01 = Some("WS01".to_string());
    assert_eq!(name, r"ACME\jdoe");
    assert_eq!(
        logons,
        [
            ("failure".to_string(), 3, ws01.clone(), 1),
            ("success".to_string(), 10, ws01, 1)
        ]
    );
    assert_eq!(unparsed, 5);
    // 203.0.113.7 is WS01's remote address on four events rows: the failed
    // Administrator logon, svc_backup's logon and network connection, and
    // jdoe's logon.
    let (name, sightings) = rs.ioc.clone().expect("an IOC candidate");
    assert_eq!(name, "ip 203.0.113.7");
    assert_eq!(
        (sightings.hits, sightings.relations, sightings.hosts),
        (
            4,
            vec![("evtxtriage_events".to_string(), 4)],
            vec!["WS01".to_string()]
        )
    );
    assert_eq!(
        (sightings.first.as_deref(), sightings.last.as_deref()),
        (
            Some("2026-01-05T02:13:58.204000Z"),
            Some("2026-01-05T02:40:00.000000Z")
        )
    );
    assert_eq!(rs.reviewed, Some(Ok(EntryStatus::Reviewed)));
    // One entry, one host, one account and one IOC, each linked to it.
    assert_eq!(rs.sheets, [1, 1, 1, 1]);
    let records: Vec<(&str, u64)> = rs.records.iter().map(|(n, e)| (n.as_str(), *e)).collect();
    assert_eq!(
        records,
        [("WS01", 1), (r"ACME\jdoe", 1), ("203.0.113.7", 1)]
    );
    // The timeline's one entry; the workbook's and the report's four rows,
    // an entry, a host, an account and an IOC.
    let exports: Vec<(&str, u64)> = rs.exports.iter().map(|(n, rows, _)| (*n, *rows)).collect();
    assert_eq!(
        exports,
        [
            ("walk-timeline.csv", 1),
            ("walk-record.xlsx", 4),
            ("walk-record.md", 4)
        ]
    );
}

/// The supersession walk's numbers on `two_hosts` and `rerun_ws01_events`.
fn check_supersede_walk(sup: &SupersedeSeen) {
    use EvidenceStanding::{SourceRemoved, Superseded, Unchanged};
    // The failed logon is byte for byte in the later run, so its evidence
    // moved there; the edited `rclone.exe` row has no twin, so its evidence
    // stayed, "from a superseded run". The later run's rows are numbered
    // after the first's.
    // The first case's first entry.
    assert_eq!(sup.entry_id, 1);
    assert_eq!(sup.superseded, (1, 1));
    assert!(sup.rclone < sup.moved_to);
    assert_eq!(
        sup.after_load,
        [(sup.rclone, Superseded), (sup.moved_to, Unchanged)]
    );
    assert!(!sup.after_load.iter().any(|(row, _)| *row == sup.failed));
    // The left pane counts the moved row, Malicious where it now is; the
    // superseded row is out of the view.
    assert_eq!(sup.marks_after_load, ([0, 1, 0], [0, 1, 0]));
    // Removing the first run is refused until confirmed, naming what it
    // would orphan: the one evidence row still on it.
    assert_eq!(
        sup.refusal,
        "source 1 has annotations on its rows: 0 marks, 0 tags, 0 notes, 1 evidence row; \
         removing it may orphan them (they are kept, evidence with its snapshot). Confirm to \
         remove it anyway"
    );
    assert_eq!(sup.orphaned, [0, 0, 0, 1]);
    // Confirmed: the row left behind is "source removed", kept with its
    // snapshot; the moved one is unchanged; the marks stay.
    assert_eq!(
        sup.after_remove,
        [(sup.rclone, SourceRemoved), (sup.moved_to, Unchanged)]
    );
    assert_eq!(sup.evidence_rows, 2);
    assert_eq!(sup.marks_after_remove, ([0, 1, 0], [0, 1, 0]));
    // Only the later run's WS01 events are left; SRV01's rows, the prefetch
    // timeline and the Hayabusa timeline went with the first run.
    assert_eq!(sup.relations, [("evtxtriage_events".to_string(), 8)]);
    assert_eq!(sup.sources, [(1, true), (2, false)]);
}

// ---- the Overview, Find, Stack and SQL ----

/// What the step 4 walk does, by name: the value F is pressed on, the
/// column K is pressed on, and the anchor the timeline query is run around.
struct FocusPlan {
    /// F on a cell holding this IPv4 address: contains, then its /24.
    find: String,
    /// K on this column of this relation, over the whole dataset.
    stack_relation: String,
    stack_column: String,
    /// `[time]` and `[minutes]` of "Timeline around an anchor".
    anchor: String,
    minutes: String,
}

/// The starter query the walk runs (`14-timeline_around.sql`).
const AROUND_TITLE: &str = "Timeline around an anchor";
/// The relations its legs read, in its order.
const AROUND_LEGS: [&str; 4] = [
    "evtxtriage_events",
    "petriage_timeline",
    "rbtriage_main",
    "mftriage_usn",
];
/// The rows the SQL tab asks for at a time (its smallest limit).
const SQL_LIMIT: u32 = 100;
/// The stack rows the Stack tab asks for at a time (`stack/lifecycle.ts`).
const STACK_PAGE: u32 = 1000;

/// One Needs-attention finding as the Overview lists it: its check,
/// severity, host and text.
type Listed = (String, Severity, Option<String>, String);

/// One find hit: relation, column, host, rows.
type Hit = (String, String, Option<String>, u64);

/// One stack row: its values, rows, hosts, and marks (suspicious,
/// malicious, agent: malicious).
type Stacked = (Vec<Option<String>>, u64, u64, [u64; 3]);

/// One host card: its host, run state, datasets, rows and marks
/// (suspicious, malicious, agent: malicious).
type Card = (String, RunState, u32, u64, [u64; 3]);

/// What the step 4 walk saw.
#[derive(Default)]
struct FocusSeen {
    seen: Seen,
    /// The host cards' hosts with their run state, and the coverage's hosts.
    cards: Vec<Card>,
    coverage_hosts: Vec<String>,
    /// Each coverage row: its relation, its cell per host, its loose-file
    /// cell; then each tool row: its tool and its cell per host.
    coverage: Vec<(String, Vec<HostCell>, HostCell)>,
    tools: Vec<(String, Vec<HostCell>)>,
    /// Each check by id: ran (with its findings' count) or the reason not.
    checks: Vec<(String, Result<usize, String>)>,
    findings: Vec<Listed>,
    /// The first log-clearing finding opened: its rows.
    opened_1102: Option<u64>,
    /// F, contains then /24: each hit, the relations searched and the hosts
    /// not seen.
    contains: Vec<Hit>,
    subnet: Vec<Hit>,
    searched: usize,
    no_hit: usize,
    /// For contains and /24: where the find was when its first progress
    /// event with a hit was held (searched, total), before its answer.
    streamed: [Option<(u32, u32)>; 2],
    hosts_not_seen: Vec<String>,
    /// Mark all of the /24's hits: the rows named, or the refusal; then the
    /// left pane's counts before and after.
    mark_all: Option<Result<usize, String>>,
    marks_before: Marks,
    marks_after: Marks,
    /// K: the stack, rarest first, as (values, count, hosts, marks), and the
    /// hosts and combinations it counts.
    stack: Vec<Stacked>,
    stack_distinct: u64,
    stack_hosts: u64,
    stack_rows: u64,
    /// The first combination opened: its rows.
    stack_opened: u64,
    /// The saved stack's notebook title, and the case set after it.
    saved_title: String,
    /// The timeline query: the legs kept, its params, and its rows.
    around_legs: Vec<String>,
    around_params: Vec<String>,
    around: Vec<Vec<Option<String>>>,
    around_truncated: bool,
    /// The export of that result: rows, and its lines' fields.
    exported: u64,
    exported_fields: Vec<Vec<String>>,
    /// The other case's query, as that case's notebook held it.
    other_sql: String,
    /// The notebook import: added, skipped; then the case set's titles.
    imported: (u32, usize),
    case_set: Vec<(String, String)>,
}

fn find_request(value: &str, mode: FindMode) -> FindRequest {
    FindRequest {
        value: value.to_string(),
        mode,
        hosts: Vec::new(),
        from: None,
        to: None,
        relations: Vec::new(),
        break_down: Vec::new(),
    }
}

/// Where the hold on a find's progress is.
#[derive(Debug, Clone, PartialEq)]
enum Hold {
    Idle,
    /// A `find-progress` with a hit was emitted and is held there: its
    /// payload.
    Reached(serde_json::Value),
    Released,
}

/// The events the walks read (`recorder`), with a hold point: while
/// `armed`, the first `find-progress` that carries a hit stops the find
/// inside its progress callback, before the find can answer, until the
/// test releases it. A hit seen there was streamed while the find's work
/// was still pending, whatever the clock says.
struct Held {
    recorder: Recorder,
    armed: AtomicBool,
    hold: Mutex<Hold>,
    changed: Condvar,
}

impl EventSink for Held {
    fn emit(&self, event: &str, payload: serde_json::Value) {
        let hit =
            event == FIND_PROGRESS && payload["hits"].as_array().is_some_and(|h| !h.is_empty());
        self.recorder.emit(event, payload.clone());
        if hit && self.armed.swap(false, Ordering::SeqCst) {
            let mut hold = self.hold.lock().unwrap();
            *hold = Hold::Reached(payload);
            self.changed.notify_all();
            while *hold != Hold::Released {
                hold = self.changed.wait(hold).unwrap();
            }
        }
    }
}

/// A new app state whose events go to a `Held`.
fn held_state() -> (Arc<Held>, Arc<AppState>) {
    let held = Arc::new(Held {
        recorder: Recorder::default(),
        armed: AtomicBool::new(false),
        hold: Mutex::new(Hold::Idle),
        changed: Condvar::new(),
    });
    let state = AppState::new(SettingsStore::in_memory(), held.clone());
    (held, Arc::new(state))
}

/// What one streamed find gave: its answer; when its first hit was
/// streamed (the first `find-progress` with a hit, held before the find
/// answered) and where the find was then (searched, total); and how long
/// the whole find took. `first` is `None` when no hit was streamed before
/// the find completed: never the completion time in its place.
struct Streamed {
    result: FindResult,
    first: Option<(Duration, u32, u32)>,
    all: Duration,
}

/// `find_run` as the Find tab runs it, on a thread of its own, its first
/// hit-bearing progress event held (`Held`) until it is timed.
fn find_streamed(state: &Arc<AppState>, events: &Held, request: &FindRequest) -> Streamed {
    events.recorder.clear();
    *events.hold.lock().unwrap() = Hold::Idle;
    events.armed.store(true, Ordering::SeqCst);
    let start = Instant::now();
    let worker = {
        let state = state.clone();
        let request = request.clone();
        std::thread::spawn(move || {
            cmd::find::find_run(&state, At::new(FIND_QUERY, "find:walk"), &request, "UTC").unwrap()
        })
    };
    let mut first = None;
    {
        let mut hold = events.hold.lock().unwrap();
        loop {
            if let Hold::Reached(payload) = &*hold {
                let took = start.elapsed();
                // Held inside the find's callback: the find has not
                // answered, and its read is still running on its reader, so
                // the hit was sent while the find's work was pending, not
                // replayed after it.
                assert!(!worker.is_finished(), "a held find answered");
                assert!(
                    state.queries.running().iter().any(|q| q == FIND_QUERY),
                    "a hit was sent after the find's read had ended"
                );
                let at = |k: &str| u32::try_from(payload[k].as_u64().unwrap()).unwrap();
                first = Some((took, at("searched"), at("total")));
                *hold = Hold::Released;
                events.changed.notify_all();
                break;
            }
            if worker.is_finished() {
                break;
            }
            hold = events
                .changed
                .wait_timeout(hold, Duration::from_millis(5))
                .unwrap()
                .0;
        }
    }
    events.armed.store(false, Ordering::SeqCst);
    let result = worker.join().unwrap();
    let all = start.elapsed();
    Streamed { result, first, all }
}

/// The query id a streamed find runs under.
const FIND_QUERY: &str = "walk-find";

/// A streamed find's first line as the tables print it.
fn first_line(first: Option<(Duration, u32, u32)>) -> String {
    match first {
        Some((took, searched, total)) => {
            format!("{} ms ({searched} of {total} searched)", ms(took))
        }
        None => "no streamed hit before completion".to_string(),
    }
}

fn hits(result: &FindResult) -> Vec<Hit> {
    result
        .hits
        .iter()
        .map(|h| {
            (
                h.relation.clone(),
                h.column.clone(),
                h.host.clone(),
                h.count,
            )
        })
        .collect()
}

/// Each hit's chips open exactly its rows (the first `n`, so a real case's
/// thousands of lines stay quick).
fn hits_open_their_rows(state: &AppState, result: &FindResult, n: usize) {
    for hit in result.hits.iter().take(n) {
        let mut opened = grid(&hit.relation);
        opened.chips = hit.open.clone();
        assert_eq!(counts(state, &opened), hit.count, "{hit:?}");
    }
}

/// `sql` with the legs of "Timeline around an anchor" whose relation
/// `present` lacks dropped, as its own text tells the analyst to ("Add or
/// drop legs as the case needs"), and the legs kept. `None` when it keeps
/// none.
fn around_sql(sql: &str, present: &[String]) -> Option<(String, Vec<String>)> {
    let open = "SELECT e.ts, e.src, e.what, e.who FROM (\n";
    let close = "\n) e, anchor p";
    let (head, rest) = sql.split_once(open).expect("the starter's outer SELECT");
    let (legs, tail) = rest.split_once(close).expect("the starter's legs");
    let mut kept = Vec::new();
    let mut text = Vec::new();
    for leg in legs.split("UNION ALL") {
        let relation = AROUND_LEGS
            .iter()
            .find(|r| leg.trim_end().ends_with(&format!("FROM {r}")))
            .unwrap_or_else(|| panic!("a leg that reads no relation the walk knows: {leg}"));
        if present.iter().any(|p| p == relation) {
            kept.push(relation.to_string());
            text.push(leg.trim().to_string());
        }
    }
    if kept.is_empty() {
        return None;
    }
    let legs = text.join("\n  UNION ALL ");
    Some((format!("{head}{open}  {legs}{close}{tail}"), kept))
}

/// A SQL result's UTC time text (`YYYY-MM-DDTHH:MM:SS.ffffffZ`) as DuckDB
/// writes the same TIMESTAMP as text: a space for the `T`, no `Z`, the
/// fraction without its trailing zeros, and none when it is all zeros.
fn duckdb_time_text(utc: &str) -> String {
    let plain = utc.strip_suffix('Z').unwrap_or(utc).replacen('T', " ", 1);
    match plain.split_once('.') {
        Some((whole, fraction)) => {
            let fraction = fraction.trim_end_matches('0');
            if fraction.is_empty() {
                whole.to_string()
            } else {
                format!("{whole}.{fraction}")
            }
        }
        None => plain,
    }
}

/// The records of a CSV text as the exports write it: comma-separated,
/// a field quoted when it holds a comma, a quote or a line break, a quote
/// inside doubled; lines end in `\n` or `\r\n`.
fn csv_records(text: &str) -> Vec<Vec<String>> {
    let mut records = Vec::new();
    let mut record = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match (quoted, c) {
            (true, '"') if chars.peek() == Some(&'"') => {
                chars.next();
                field.push('"');
            }
            (true, '"') => quoted = false,
            (true, c) => field.push(c),
            (false, '"') => quoted = true,
            (false, ',') => record.push(std::mem::take(&mut field)),
            (false, '\r') => {}
            (false, '\n') => {
                record.push(std::mem::take(&mut field));
                records.push(std::mem::take(&mut record));
            }
            (false, c) => field.push(c),
        }
    }
    if !field.is_empty() || !record.is_empty() {
        record.push(field);
        records.push(record);
    }
    records
}

/// The step 4 walk over the case at `case_path` open in `state`, writing
/// into `out`: the Overview's three reads and its first log-clearing
/// finding opened; F on a value, then its /24, every hit marked; K on a
/// column, rarest first, its first value opened and the stack saved to the
/// notebook; "Timeline around an anchor" run and exported; and a notebook
/// file exported from another case imported. Checks what holds for any
/// data; the caller checks the numbers.
fn focus_walk(
    state: &Arc<AppState>,
    events: &Held,
    case_path: &Path,
    out: &Path,
    plan: &FocusPlan,
) -> FocusSeen {
    let mut fs = FocusSeen::default();
    let summary = case::case_summary(state, at("summary")).unwrap();
    let present: Vec<String> = summary.relations.iter().map(|r| r.name.clone()).collect();
    let seen = &mut fs.seen;

    // The Overview: the cards, the coverage table and the checks, each a
    // read of its own, as the tab asks for them.
    let cards = seen.step("overview: host cards", || {
        cmd::overview::host_cards(state, at("overview:cards"), "UTC").unwrap()
    });
    assert_eq!(cards.cards.len() as u64, cards.total.min(1000));
    seen.saw(format!("{} cards of {}", cards.cards.len(), cards.total));
    fs.cards = cards
        .cards
        .iter()
        .map(|c| {
            (
                c.host.clone(),
                c.run_state.clone(),
                c.datasets,
                c.rows,
                [
                    c.marks.suspicious,
                    c.marks.malicious,
                    c.marks.agent_malicious,
                ],
            )
        })
        .collect();
    let coverage = seen.step("overview: coverage", || {
        cmd::overview::coverage(state, at("overview:coverage"), "UTC").unwrap()
    });
    // Every row has a cell per host shown.
    assert!(coverage
        .rows
        .iter()
        .all(|r| r.cells.len() == coverage.hosts.len()));
    seen.saw(format!(
        "{} relations × {} hosts, {} tools",
        coverage.rows.len(),
        coverage.hosts.len(),
        coverage.tools.len()
    ));
    fs.coverage_hosts = coverage.hosts.clone();
    fs.coverage = coverage
        .rows
        .iter()
        .map(|r| (r.relation.clone(), r.cells.clone(), r.loose.clone()))
        .collect();
    fs.tools = coverage
        .tools
        .iter()
        .map(|t| (t.tool.clone(), t.cells.clone()))
        .collect();
    let checks = seen.step("overview: needs attention", || {
        cmd::overview::attention(state, at("overview:attention"), "UTC").unwrap()
    });
    // Every check comes back, in the starter set's order, ran or saying why
    // not: absence is never shown as nothing.
    let starter_checks: Vec<String> = cmd::notebook::notebook_list(state, at("notebook"))
        .unwrap()
        .into_iter()
        .filter_map(|q| q.check)
        .collect();
    assert_eq!(
        checks.iter().map(|c| c.check.clone()).collect::<Vec<_>>(),
        starter_checks
    );
    for c in &checks {
        match &c.state {
            CheckState::Ran => {
                fs.checks.push((c.check.clone(), Ok(c.findings.len())));
            }
            CheckState::NotRun { reason } => {
                assert!(!reason.is_empty() && c.findings.is_empty(), "{c:?}");
                fs.checks.push((c.check.clone(), Err(reason.clone())));
            }
        }
        for f in &c.findings {
            assert_eq!(f.check, c.check);
            fs.findings
                .push((f.check.clone(), f.severity, f.host.clone(), f.text.clone()));
        }
    }
    seen.saw(format!(
        "{} checks ({} not run), {} findings",
        checks.len(),
        fs.checks.iter().filter(|c| c.1.is_err()).count(),
        fs.findings.len()
    ));

    // Open the first log-clearing finding: a grid of its relation scoped
    // to its host with its chips, as the Overview's link opens it.
    let cleared = checks
        .iter()
        .filter(|c| c.check == "log_cleared")
        .flat_map(|c| &c.findings)
        .find_map(|f| match &f.open {
            FindingOpen::Dataset {
                relation,
                host,
                chips,
                ..
            } => Some((relation.clone(), host.clone(), chips.clone())),
            _ => None,
        });
    if let Some((relation, host, chips)) = cleared {
        let rows = seen.step("open the log-clearing finding", || {
            let mut opened = grid(&relation);
            opened.hosts = host.into_iter().collect();
            opened.chips = chips;
            counts(state, &opened)
        });
        assert!(rows >= 1, "a log-clearing finding opens its event");
        seen.saw(format!("{rows} rows of {relation}"));
        fs.opened_1102 = Some(rows);
    }

    // F on the value: contains, every relation, streamed; then its /24.
    let streamed = find_streamed(state, events, &find_request(&plan.find, FindMode::Contains));
    let found = streamed.result;
    seen.steps
        .push(("F: contains", streamed.all, String::new()));
    assert!(!found.cancelled);
    assert_eq!(found.searched.len() as u32, found.total);
    assert_eq!(
        events.recorder.named(FIND_PROGRESS).len() as u32,
        found.total,
        "one find-progress per relation searched"
    );
    hits_open_their_rows(state, &found, 20);
    seen.saw(format!(
        "{} hits in {} lines; first line {}; {} of {} relations without a hit",
        found.hits.iter().map(|h| h.count).sum::<u64>(),
        found.hits.len(),
        first_line(streamed.first),
        found.no_hit.len(),
        found.searched.len()
    ));
    fs.streamed[0] = streamed.first.map(|(_, s, t)| (s, t));
    fs.contains = hits(&found);
    fs.searched = found.searched.len();
    fs.no_hit = found.no_hit.len();
    fs.hosts_not_seen = found.hosts_not_seen.clone();
    let subnet_request = find_request(&plan.find, FindMode::Subnet24);
    let streamed = find_streamed(state, events, &subnet_request);
    let subnet = streamed.result;
    seen.steps.push(("F: /24", streamed.all, String::new()));
    fs.streamed[1] = streamed.first.map(|(_, s, t)| (s, t));
    assert!(!subnet.cancelled);
    hits_open_their_rows(state, &subnet, 20);
    let subnet_rows = subnet.hits.iter().map(|h| h.count).sum::<u64>();
    seen.saw(format!(
        "{subnet_rows} hits in {} lines; first line {}",
        subnet.hits.len(),
        first_line(streamed.first)
    ));
    fs.subnet = hits(&subnet);

    // Mark all of the /24's hits Suspicious: the engine names the rows
    // (refusing past the cap, with the count), then one write, no dialog.
    fs.marks_before = marks(state, &plan.stack_relation).0;
    let named = seen.step("mark all hits", || {
        cmd::find::find_row_ids(
            state,
            at("find:ids"),
            &subnet_request,
            MAX_ACTION_ROWS as u32,
        )
    });
    fs.mark_all = Some(match named {
        Ok(found) => {
            let ids = found.ids;
            // A row is named once, though it may hit in two columns.
            assert!(ids.len() as u64 <= subnet_rows);
            let outcomes = r::mark_set(state, &ids, None).unwrap();
            assert!(outcomes.iter().all(|o| o.done), "{outcomes:?}");
            Ok(ids.len())
        }
        Err(e) => {
            assert_eq!(e.code, "invalid", "{e:?}");
            assert!(subnet_rows > MAX_ACTION_ROWS as u64);
            Err(e.message)
        }
    });
    fs.marks_after = marks(state, &plan.stack_relation).0;
    seen.saw(format!(
        "{:?}; marks {:?} → {:?}",
        fs.mark_all, fs.marks_before, fs.marks_after
    ));

    // K on the column, rarest first, over the whole dataset; then its
    // first combination opened.
    let by = vec![plan.stack_column.clone()];
    let whole = grid(&plan.stack_relation);
    let stack = seen.step("K: stack, rarest first", || {
        cmd::stack::stack(
            state,
            at("stack"),
            &whole,
            &by,
            StackOrder::Rarest,
            STACK_PAGE,
            0,
            "UTC",
        )
        .unwrap()
    });
    assert!(stack.rows.windows(2).all(|w| w[0].count <= w[1].count));
    assert!(stack.rows.iter().all(|r| r.hosts <= stack.hosts_total));
    assert!(stack
        .rows
        .iter()
        .all(|r| r.suspicious == r.marks.suspicious + r.marks.malicious + r.marks.agent_malicious));
    if !stack.truncated {
        assert_eq!(
            stack.rows.iter().map(|r| r.count).sum::<u64>(),
            stack.rows_counted
        );
    }
    seen.saw(format!(
        "{} of {} combinations over {} rows, {} hosts",
        stack.rows.len(),
        stack.distinct,
        stack.rows_counted,
        stack.hosts_total
    ));
    let rarest = stack.rows.first().expect("the stack has a combination");
    let opened = seen.step("open the rarest value", || {
        let chips = cmd::stack::stack_open_chips(state, at("stack:open"), &whole, &by, &rarest.key)
            .unwrap();
        let mut opened = grid(&plan.stack_relation);
        opened.chips = chips;
        counts(state, &opened)
    });
    assert_eq!(opened, rarest.count, "a value opens exactly its rows");
    seen.saw(format!("{:?}: {opened} rows", rarest.values));
    fs.stack_opened = opened;
    fs.stack = stack
        .rows
        .iter()
        .map(|r| {
            (
                r.values.clone(),
                r.count,
                r.hosts,
                [
                    r.marks.suspicious,
                    r.marks.malicious,
                    r.marks.agent_malicious,
                ],
            )
        })
        .collect();
    fs.stack_distinct = stack.distinct;
    fs.stack_hosts = stack.hosts_total;
    fs.stack_rows = stack.rows_counted;

    // Save the stack: its SQL, kept in the case's notebook under the tab's
    // title, as the Stack tab's *Save stack* does.
    let title = format!("Stack: {}.{}", plan.stack_relation, by.join(", "));
    let (sql, id) = seen.step("save the stack", || {
        let sql =
            cmd::stack::stack_sql(state, at("stack:sql"), &whole, &by, StackOrder::Rarest).unwrap();
        let check = cmd::sql::sql_check(state, at("sql:check"), &sql).unwrap();
        assert!(check.ok && check.params.is_empty(), "{check:?}");
        let id = cmd::notebook::notebook_add(state, &title, &sql, "").unwrap();
        (sql, id)
    });
    let listed = cmd::notebook::notebook_list(state, at("notebook")).unwrap();
    let saved = listed
        .iter()
        .find(|q| q.id == Some(id))
        .expect("the saved stack is in the notebook");
    assert_eq!(
        (
            saved.set,
            saved.title.as_str(),
            saved.sql.as_str(),
            saved.agent
        ),
        (NotebookSet::Case, title.as_str(), sql.as_str(), false)
    );
    // The stack as SQL answers what the stack counted.
    let run = cmd::sql::sql_run(
        state,
        at("sql"),
        &sql,
        &BTreeMap::new(),
        STACK_PAGE,
        0,
        None,
    )
    .unwrap();
    let count = run.columns.iter().position(|c| c == "count").unwrap();
    assert_eq!(
        run.rows
            .iter()
            .map(|r| r[count].as_deref().unwrap().parse::<u64>().unwrap())
            .collect::<Vec<_>>(),
        stack.rows.iter().map(|r| r.count).collect::<Vec<_>>()
    );
    seen.saw(format!("case query {id}, {title:?}"));
    fs.saved_title = title;

    // "Timeline around an anchor" from the starter set, its legs trimmed to
    // the case's relations, with [time] and [minutes] filled.
    let starter = listed
        .iter()
        .find(|q| q.set == NotebookSet::Starter && q.title == AROUND_TITLE)
        .expect("the starter set has the timeline query");
    assert_eq!(starter.params, ["time", "minutes"]);
    if let Some((sql, legs)) = around_sql(&starter.sql, &present) {
        let check = cmd::sql::sql_check(state, at("sql:check"), &sql).unwrap();
        assert!(check.ok, "{check:?}");
        let params = BTreeMap::from([
            ("time".to_string(), plan.anchor.clone()),
            ("minutes".to_string(), plan.minutes.clone()),
        ]);
        let result = seen.step("timeline around an anchor", || {
            cmd::sql::sql_run(state, at("sql"), &sql, &params, SQL_LIMIT, 0, None).unwrap()
        });
        assert_eq!(result.columns, ["ts", "src", "what", "who"]);
        // In time order.
        let ts: Vec<&str> = result.rows.iter().filter_map(|r| r[0].as_deref()).collect();
        assert!(ts.windows(2).all(|w| w[0] <= w[1]), "{ts:?}");
        seen.saw(format!(
            "{} legs; {} rows{}",
            legs.len(),
            result.rows.len(),
            if result.truncated { "+" } else { "" }
        ));
        fs.around_legs = legs;
        fs.around_params = check.params;
        fs.around_truncated = result.truncated;

        // Export the result: every row, as a job, to a new file.
        let path = out.join("walk-around.csv");
        assert!(!path.exists());
        events.recorder.clear();
        let report = seen.step("export the result", || {
            cmd::sql::sql_export(state, at("sql:export"), &sql, &params, &path).unwrap()
        });
        if !result.truncated {
            assert_eq!(report.rows, result.rows.len() as u64);
        }
        let jobs: Vec<String> = events
            .recorder
            .names()
            .into_iter()
            .filter(|n| n == JOB_STARTED || n == JOB_FINISHED)
            .collect();
        assert_eq!(jobs, [JOB_STARTED, JOB_FINISHED]);
        let text = std::fs::read_to_string(&path).unwrap();
        let lines = csv_records(&text);
        assert_eq!(
            lines.len() as u64,
            report.rows + 1,
            "a header and a line per row"
        );
        assert_eq!(
            lines[0], result.columns,
            "the header is the result's columns"
        );
        // The rows the tab shows are the export's rows, field for field (a
        // NULL as an empty field). The export writes each value as DuckDB's
        // text of it (`sql_export`), so a timestamp the result renders as
        // UTC text is compared in DuckDB's form. The query orders by time
        // alone, so rows of one time may come in either order: a whole
        // result is compared as a multiset, a page by each of its rows
        // being exported.
        let shown: Vec<Vec<String>> = result
            .rows
            .iter()
            .map(|cells| {
                cells
                    .iter()
                    .zip(&result.types)
                    .map(|(c, t)| match c {
                        Some(v) if t.starts_with("TIMESTAMP") => duckdb_time_text(v),
                        Some(v) => v.clone(),
                        None => String::new(),
                    })
                    .collect()
            })
            .collect();
        let mut written = lines[1..].to_vec();
        if result.truncated {
            assert!(
                shown.iter().all(|r| written.contains(r)),
                "every row shown is exported"
            );
        } else {
            let mut shown = shown;
            shown.sort();
            written.sort();
            assert_eq!(written, shown, "the export is the result");
        }
        fs.exported_fields = lines[1..].to_vec();
        seen.saw(format!(
            "{} rows, {} bytes",
            report.rows,
            std::fs::metadata(&path).unwrap().len()
        ));
        fs.exported = report.rows;
        fs.around = result.rows;
    }

    // A notebook file exported from another case, imported into this one.
    let other_dir = out.join("other");
    std::fs::create_dir_all(&other_dir).unwrap();
    let file = other_dir.join("other.notebook.json");
    case::case_new(state, &other_dir.join("other.case.duckdb"), "SRV01 triage").unwrap();
    let other_id = cmd::notebook::notebook_add(
        state,
        "Logons per host",
        "SELECT _triage_host, count(*) AS n FROM evtxtriage_events \
         WHERE EventId = [event_id] GROUP BY 1 ORDER BY 1",
        "Logons per host, for an event id.",
    )
    .unwrap();
    fs.other_sql = cmd::notebook::notebook_list(state, at("notebook"))
        .unwrap()
        .into_iter()
        .find(|q| q.id == Some(other_id))
        .expect("the other case lists its query")
        .sql;
    assert_eq!(
        cmd::notebook::notebook_export(state, at("notebook:export"), &file).unwrap(),
        1
    );
    case::case_open(state, case_path).unwrap();
    let report = seen.step("import a notebook file", || {
        cmd::notebook::notebook_import(state, &file).unwrap()
    });
    seen.saw(format!(
        "{} added, {} skipped",
        report.added,
        report.skipped.len()
    ));
    fs.imported = (report.added, report.skipped.len());
    fs.case_set = cmd::notebook::notebook_list(state, at("notebook"))
        .unwrap()
        .into_iter()
        .filter(|q| q.set == NotebookSet::Case)
        .map(|q| (q.title, q.sql))
        .collect();
    fs
}

/// A copy of `from` in `dir` that is format 3, as step 3 made one: made at
/// format 3 and both runs loaded into it there (step 3 kept no conversion
/// counts). Returns its path.
fn step3_case(dir: &Path, runs: &[PathBuf]) -> PathBuf {
    let path = dir.join("step3.case.duckdb");
    let actor = oxl_engine::Actor::Analyst("analyst01".to_string());
    let mut case = oxl_engine::Case::create_at_format_3(&path, "WS01 triage", &actor).unwrap();
    for run in runs {
        oxl_engine::load_run(&mut case, run, &actor).unwrap();
    }
    assert_eq!(case.format(), 3);
    path
}

#[test]
fn the_overview_find_stack_and_sql_walkthrough() {
    let (events, state) = held_state();
    let scratch = oxl_fixtures::tempdir().unwrap();
    let attention = oxl_fixtures::attention_run(scratch.path());
    let hayabusa = oxl_fixtures::hayabusa_stacks_run(scratch.path());
    let case_path = scratch.path().join("focus.case.duckdb");
    case::case_new(&state, &case_path, "WS01 triage").unwrap();
    load::load_run(&state, &attention).unwrap();
    load::load_run(&state, &hayabusa).unwrap();
    let out = scratch.path().join("out");
    std::fs::create_dir_all(&out).unwrap();

    let plan = FocusPlan {
        find: "203.0.113.7".to_string(),
        stack_relation: HAYABUSA.to_string(),
        stack_column: "RuleTitle".to_string(),
        anchor: "2026-01-03 02:33:20".to_string(),
        minutes: "60".to_string(),
    };
    let fs = focus_walk(&state, &events, &case_path, &out, &plan);
    fs.seen.print("attention_run + hayabusa_stacks_run");
    check_focus_walk(&fs);

    // Where a /24 does find more: 198.51.100.20 is SRV01's source address in
    // three Hayabusa rows (two network logons and a failed one); its /24 adds
    // WS01's DNS answer 198.51.100.9.
    let find = |mode| {
        let request = find_request("198.51.100.20", mode);
        hits(&cmd::find::find_run(&state, at("find:more"), &request, "UTC").unwrap())
    };
    let line = |host: &str, n: u64| {
        (
            HAYABUSA.to_string(),
            "Details".to_string(),
            Some(host.to_string()),
            n,
        )
    };
    assert_eq!(find(FindMode::Contains), [line("SRV01", 3)]);
    assert_eq!(
        find(FindMode::Subnet24),
        [line("SRV01", 3), line("WS01", 1)]
    );

    // The same two runs in a step 3 case, opened through the app: upgraded
    // 3 → 4 → 5 → 6 in place, with the conversion counts format 3 did not
    // keep.
    let v3_dir = scratch.path().join("v3");
    std::fs::create_dir_all(&v3_dir).unwrap();
    let v3_runs = [
        oxl_fixtures::attention_run(&v3_dir),
        oxl_fixtures::hayabusa_stacks_run(&v3_dir),
    ];
    let v3 = step3_case(&v3_dir, &v3_runs);
    let start = Instant::now();
    let upgraded = case::case_open(&state, &v3).unwrap();
    println!("\nformat 3 → 7 on open: {} ms", ms(start.elapsed()));
    assert_eq!(upgraded.format, 7);
    assert_eq!(upgraded.relations.len(), 3);
    assert_eq!(upgraded.sources.len(), 2);
    let checks = cmd::overview::attention(&state, at("overview:attention"), "UTC").unwrap();
    let failures: Vec<&str> = checks
        .iter()
        .filter(|c| c.check == "conversion_failures")
        .flat_map(|c| c.findings.iter().map(|f| f.text.as_str()))
        .collect();
    assert_eq!(failures.len(), 1, "{failures:?}");
    assert!(failures[0].contains("Created0x10"), "{failures:?}");
}

/// The relation Hayabusa's timeline loads as.
const HAYABUSA: &str = "ext_hayabusa_csv_timeline";

/// The step 4 walk's numbers on `attention_run` with `hayabusa_stacks_run`,
/// each from the two fixtures' rows as their doc comments list them.
fn check_focus_walk(fs: &FocusSeen) {
    let some = |s: &str| Some(s.to_string());
    // Both hosts carded. WS01's PETriage failed (`exit 5`); SRV01's newest
    // rows are Hayabusa's, from a run with no manifest, so whether a tool
    // failed there is not known.
    // SRV01: 10 events and 5 Hayabusa rows, 2 datasets. WS01: 48 events,
    // 4 MFT entries and 12 Hayabusa rows, 3 datasets. No mark yet.
    assert_eq!(
        fs.cards,
        [
            ("SRV01".to_string(), RunState::Unchecked, 2, 15, [0, 0, 0]),
            (
                "WS01".to_string(),
                RunState::Partial {
                    failed: vec!["PETriage".to_string()]
                },
                3,
                64,
                [0, 0, 0]
            )
        ]
    );
    assert_eq!(fs.coverage_hosts, ["SRV01", "WS01"]);
    // Coverage, per host (SRV01, WS01): the events 10 and 48, Hayabusa 5
    // and 12, the MFT only on WS01 (4; SRV01's manifest ran no MFTriage),
    // and no loose file anywhere. The manifest's tools that wrote no
    // relation: PETriage failed on WS01 and SrumETriage ran there and
    // wrote nothing; SRV01's manifest ran neither.
    use HostCell::{Failed, NotRun};
    let rows = |n: u64| HostCell::Rows { rows: n };
    assert_eq!(
        fs.coverage,
        [
            (
                "evtxtriage_events".to_string(),
                vec![rows(10), rows(48)],
                NotRun
            ),
            (HAYABUSA.to_string(), vec![rows(5), rows(12)], NotRun),
            ("mftriage_mft".to_string(), vec![NotRun, rows(4)], NotRun),
        ]
    );
    assert_eq!(
        fs.tools,
        [
            ("PETriage".to_string(), vec![NotRun, Failed]),
            ("SrumETriage".to_string(), vec![NotRun, HostCell::None]),
        ]
    );
    // Every Q3 check ran, and two did not: a trace's gaps (no trace) and the
    // web detections (no web server log). Of those that ran, `undeclared_zone` (no loose file) and
    // `tool_damaged` found nothing. Ten findings, as `attention_run`'s doc comment gives them.
    let ran = |id: &str, n: usize| (id.to_string(), Ok(n));
    assert_eq!(
        fs.checks,
        [
            ran("log_cleared", 1),
            ran("channel_window", 1),
            ran("blackout_gap", 2),
            ran("record_gap", 1),
            ran("conversion_failures", 1),
            ran("tool_failed", 1),
            ran("tool_damaged", 0),
            ran("tool_empty", 1),
            ran("undeclared_zone", 0),
            ran("inventory_notes", 2),
            (
                "trace_gaps".to_string(),
                Err("no trace is loaded".to_string())
            ),
            (
                "web_detections".to_string(),
                Err("the case has no iistriage_detections_summary".to_string())
            ),
        ]
    );
    use Severity::{Amber, Info, Red};
    let listed: Vec<(&str, Severity, Option<&str>, &str)> = fs
        .findings
        .iter()
        .map(|(c, s, h, t)| (c.as_str(), *s, h.as_deref(), t.as_str()))
        .collect();
    let ws01 = Some("WS01");
    assert_eq!(
        listed,
        [
            (
                "log_cleared",
                Red,
                ws01,
                "Security log cleared on WS01 at 2026-01-03 02:33:20 (event 1102)"
            ),
            (
                "channel_window",
                Amber,
                ws01,
                "Security on WS01 spans only 4 days (2026-01-01 00:00:00 to 2026-01-05 00:00:00), \
                 under a quarter of Application's 95 days"
            ),
            (
                "blackout_gap",
                Info,
                ws01,
                "WS01 likely powered off: no event in Microsoft-Windows-Sysmon/Operational, \
                 Security, System for 26 h, 2026-01-02 00:00:00 to 2026-01-03 02:00:00"
            ),
            (
                "blackout_gap",
                Amber,
                ws01,
                "Security on WS01 is silent for 30 h, 2026-01-03 06:00:00 to 2026-01-04 \
                 12:00:00, while Microsoft-Windows-Sysmon/Operational, System logged events"
            ),
            (
                "record_gap",
                Amber,
                ws01,
                r"C:\Windows\System32\winevt\Logs\Security.evtx on WS01: 3 records missing after record 4 (the next is 8), between 2026-01-03 02:00:00 and 2026-01-03 02:33:20"
            ),
            (
                "conversion_failures",
                Amber,
                None,
                "mftriage_mft.Created0x10: 3 values failed to convert"
            ),
            (
                "tool_failed",
                Amber,
                ws01,
                "PETriage failed on WS01: exit 5"
            ),
            (
                "tool_empty",
                Info,
                ws01,
                "SrumETriage on WS01: none; it ran and wrote no record"
            ),
            (
                "inventory_notes",
                Amber,
                None,
                "The run 20260120000000-nnnn dropped the type override of \
                 mftriage_mft.ObjectIdBirthVolume as TIMESTAMP"
            ),
            (
                "inventory_notes",
                Amber,
                None,
                "The run 20260120000000-nnnn warned: EvtxTriage / events: 1 file was skipped: \
                 no header"
            ),
        ]
    );
    // The 1102 finding opens WS01's one log-clearing event.
    assert_eq!(fs.opened_1102, Some(1));
    // 203.0.113.7 is in two Hayabusa rows of WS01, both in `Details` (the
    // failed Administrator logon and svc_backup's RDP logon); the events
    // and the MFT name no address. Its /24 finds the same two, not more: no
    // other 203.0.113.x is in either fixture (the caller shows a /24 that
    // finds more on 198.51.100.20). SRV01 is searched and not seen.
    let hayabusa =
        |host: &str, n: u64| (HAYABUSA.to_string(), "Details".to_string(), some(host), n);
    assert_eq!(fs.contains, [hayabusa("WS01", 2)]);
    assert_eq!(fs.subnet, [hayabusa("WS01", 2)]);
    assert_eq!((fs.searched, fs.no_hit), (3, 2));
    // Each find's first hit was streamed: its progress event was held
    // inside the find's callback, and the find had not answered, so the
    // line was drawn while the find's work was still pending. Where it
    // stood then depends on which relation finished first.
    for streamed in fs.streamed {
        let (searched, total) = streamed.expect("a hit streamed before the find answered");
        assert!((1..=3).contains(&searched) && total == 3, "{streamed:?}");
    }
    assert_eq!(fs.hosts_not_seen, ["SRV01"]);
    // Mark all: both rows Suspicious, none Malicious.
    assert_eq!(fs.mark_all, Some(Ok(2)));
    assert_eq!((fs.marks_before, fs.marks_after), ([0, 0, 0], [2, 0, 0]));
    // K on RuleTitle: Hayabusa's 17 rows in 10 titles over 2 hosts, rarest
    // first, ties by title; the two marked rows show on their titles.
    let row = |title: &str, n: u64, hosts: u64, s: u64| (vec![some(title)], n, hosts, [s, 0, 0]);
    assert_eq!(
        fs.stack,
        [
            row("DNS Query", 1, 1, 0),
            row("Logon (RDP)", 1, 1, 1),
            row("Logon (System)", 1, 1, 0),
            row("Rclone Execution", 1, 1, 0),
            row("Reg Run Key Set", 1, 1, 0),
            row("Sched Task Created", 1, 1, 0),
            row("Logon Failure (Wrong Password)", 2, 2, 1),
            row("Service Installed", 2, 2, 0),
            row("Logon (Network)", 3, 2, 0),
            row("Proc Exec", 4, 2, 0),
        ]
    );
    assert_eq!(
        (fs.stack_distinct, fs.stack_hosts, fs.stack_rows),
        (10, 2, 17)
    );
    // The rarest, WS01's DNS query, opens its one row.
    assert_eq!(fs.stack_opened, 1);
    assert_eq!(fs.saved_title, "Stack: ext_hayabusa_csv_timeline.RuleTitle");
    // The timeline query keeps its events leg (the case has no Prefetch,
    // Recycle Bin or journal). An hour either side of the 1102 at
    // 2026-01-03T02:33:20Z: the 02:00 event of each of WS01's four
    // channels, then the 1102 itself.
    assert_eq!(fs.around_legs, ["evtxtriage_events"]);
    assert_eq!(fs.around_params, ["time", "minutes"]);
    assert!(!fs.around_truncated);
    let around: Vec<(&str, &str, &str)> = fs
        .around
        .iter()
        .map(|r| {
            (
                r[0].as_deref().unwrap(),
                r[2].as_deref().unwrap(),
                r[3].as_deref().unwrap(),
            )
        })
        .collect();
    // The timeline query's times are TIMESTAMPs, which hold no zone: shown
    // as typed, without `Z` (ruling R-F1).
    let two = "2026-01-03T02:00:00.000000";
    assert_eq!(
        around,
        [
            (two, "Security 4624 Successful logon", r"ACME\svc_backup"),
            (
                two,
                "Microsoft-Windows-Sysmon/Operational 1 Process creation",
                ""
            ),
            (two, "Application 1000 Application event", ""),
            (two, "System 7036 Service state changed", ""),
            (
                "2026-01-03T02:33:20.000000",
                "Security 1102 Audit log cleared",
                ""
            ),
        ]
    );
    assert_eq!(fs.exported, 5);
    // The export holds the same five rows, its times in DuckDB's text; rows
    // of one time in either order, so both are compared sorted.
    let mut fields: Vec<Vec<String>> = fs
        .around
        .iter()
        .map(|r| {
            r.iter()
                .enumerate()
                .map(|(i, c)| match c {
                    Some(v) if i == 0 => duckdb_time_text(v),
                    Some(v) => v.clone(),
                    None => String::new(),
                })
                .collect()
        })
        .collect();
    fields.sort();
    let mut exported = fs.exported_fields.clone();
    exported.sort();
    assert_eq!(fs.exported_fields[4][0], "2026-01-03 02:33:20");
    assert_eq!(
        exported, fields,
        "the export is the result, field for field"
    );
    // The other case's one query added; the case's set is the saved stack,
    // then it.
    assert_eq!(fs.imported, (1, 0));
    let titles: Vec<&str> = fs.case_set.iter().map(|(t, _)| t.as_str()).collect();
    assert_eq!(
        titles,
        [
            "Stack: ext_hayabusa_csv_timeline.RuleTitle",
            "Logons per host"
        ]
    );
    // The imported query's SQL is the other case's, unchanged.
    assert_eq!(fs.case_set[1].1, fs.other_sql);
    assert_eq!(
        fs.other_sql,
        "SELECT _triage_host, count(*) AS n FROM evtxtriage_events \
         WHERE EventId = [event_id] GROUP BY 1 ORDER BY 1"
    );
}

/// The case an ignored test runs on, from `var`. An ignored test runs only
/// when asked for, so a missing variable is a mistake in how it was run, and
/// fails it: a green run always means the case was walked.
fn case_from_env(var: &str) -> std::path::PathBuf {
    match std::env::var_os(var) {
        Some(p) if !p.is_empty() => p.into(),
        _ => panic!("{var} is not set: name a copy of a case to run this test on"),
    }
}

/// The walkthrough on a copy of a real case, opened through the app (which
/// upgrades a format 1 or 2 case in place). It exports into a temporary
/// folder of its own.
#[test]
#[ignore = "needs a copy of a real case in OXL_WALKTHROUGH_CASE"]
fn real_case_walkthrough() {
    let case_path = case_from_env("OXL_WALKTHROUGH_CASE");
    let (held, state) = held_state();
    let events = &held.recorder;
    // The format it starts at, read without upgrading it.
    let from = oxl_engine::Case::open_read_only(&case_path)
        .unwrap()
        .format();
    let start = Instant::now();
    let summary = case::case_open(&state, &case_path).unwrap();
    println!(
        "opened in {:.0} ms: format {from} → {}, {} relations, {} sources",
        start.elapsed().as_secs_f64() * 1000.0,
        summary.format,
        summary.relations.len(),
        summary.sources.len()
    );
    // Every export goes into a folder of this run's own, removed with
    // everything in it when the test ends: nothing beside the case is
    // touched.
    let scratch = oxl_fixtures::tempdir().unwrap();
    let out = scratch.path();
    let seen = walk(
        &state,
        &case_path,
        &out.join("walkthrough-export.csv"),
        &PLAN,
    );
    seen.print("real case");

    // Every session the case offers, with the rows each of its tabs shows.
    println!("\n| source | session | tab: relation [hosts] rows | unmatched |");
    println!("|---:|---|---|---:|");
    for s in case::sessions(&state, at("sessions")).unwrap() {
        let mut tabs: Vec<SessionTab> = Vec::new();
        for r in &s.relations {
            match tabs.iter_mut().find(|t| t.0 == r.relation) {
                Some(t) => t.1.push(r.host.clone()),
                None => tabs.push((r.relation.clone(), vec![r.host.clone()], 0)),
            }
        }
        let shown: Vec<String> = tabs
            .iter_mut()
            .map(|t| {
                let mut scoped = grid(&t.0);
                scoped.hosts = t.1.clone();
                t.2 = counts(&state, &scoped);
                format!("{} [{}] {}", t.0, t.1.join(", "), t.2)
            })
            .collect();
        println!(
            "| {} | {} | {} | {} |",
            s.source_id,
            s.name,
            shown.join("; "),
            s.unmatched
        );
    }

    // The case record, walked as on the fixture.
    let rs = record_walk(&state, events, out, &RECORD_PLAN);
    rs.seen.print("real case: the case record");
    let entry = rs.entry.as_ref().unwrap();
    println!(
        "\nmarks (case; {rel}) before {:?}, after S {:?}, after M {:?}",
        rs.before,
        rs.after_s,
        rs.after_m,
        rel = RECORD_PLAN.relation
    );
    println!(
        "entry E-{}: {:?} at {:?} ({:?}), {:?}, hosts {:?}, links {:?}",
        entry.id,
        entry.title,
        entry.time,
        entry.time_source,
        entry.status,
        entry.hosts,
        entry.links.iter().map(|l| &l.label).collect::<Vec<_>>()
    );
    println!("account: {:?}", rs.account);
    println!("ioc: {:?}", rs.ioc);
    println!("reviewed: {:?}; sheets {:?}", rs.reviewed, rs.sheets);
    println!("exports: {:?}", rs.exports);
    record_costs(&state, out);

    // The Overview, Find, Stack and SQL, walked as on the fixture.
    let plan = real_focus_plan(&state);
    let fs = focus_walk(&state, &held, &case_path, out, &plan);
    fs.seen
        .print("real case: the Overview, Find, Stack and SQL");
    println!("cards {:?}", fs.cards);
    println!("checks {:?}", fs.checks);
    for f in &fs.findings {
        println!("finding {f:?}");
    }
    println!("log-clearing finding opened: {:?} rows", fs.opened_1102);
    println!(
        "find {:?}: contains {} lines, /24 {} lines; {} searched, {} without a hit; hosts not seen {:?}",
        plan.find,
        fs.contains.len(),
        fs.subnet.len(),
        fs.searched,
        fs.no_hit,
        fs.hosts_not_seen
    );
    println!(
        "mark all {:?}; marks {:?} → {:?}",
        fs.mark_all, fs.marks_before, fs.marks_after
    );
    println!(
        "stack: {} values, {} hosts, {} rows; rarest {:?}; opened {}",
        fs.stack_distinct,
        fs.stack_hosts,
        fs.stack_rows,
        fs.stack.first(),
        fs.stack_opened
    );
    println!(
        "around {:?} ±{} min: legs {:?}, {} rows{}, exported {}",
        plan.anchor,
        plan.minutes,
        fs.around_legs,
        fs.around.len(),
        if fs.around_truncated { "+" } else { "" },
        fs.exported
    );
    println!(
        "imported {:?}; case set {:?}",
        fs.imported,
        fs.case_set.iter().map(|q| &q.0).collect::<Vec<_>>()
    );
    focus_costs(&state, &held, &plan);
    catalog_against_views(&state);
    reopen_profile(&state, &case_path);
}

/// Each relation whose catalogued columns are not the columns its view has
/// (the Task 7 observation: after a supersession the catalog may list a
/// column the active view lacks), and hosts or tools whose names differ
/// only in case (the R-5e exact-name match). Printed, not asserted.
fn catalog_against_views(state: &AppState) {
    let schema = cmd::sql::schema_describe(state, at("sql:schema")).unwrap();
    println!(
        "
catalog against views"
    );
    let mut differ = 0;
    // Every relation of the case: its view found in the schema listing and
    // its catalogued columns read; either failing fails the diagnostic, so
    // no relation is left out of the count.
    assert!(!schema.truncated, "the schema listing was cut");
    let relations = case::case_summary(state, at("summary")).unwrap().relations;
    for info in &relations {
        let rel = schema
            .items
            .iter()
            .find(|r| r.schema == "main" && r.name == info.name)
            .unwrap_or_else(|| panic!("{}: no view in the schema listing", info.name));
        let catalogued = case::columns(state, at("cols"), &rel.name)
            .unwrap_or_else(|e| panic!("{}: its catalogued columns: {e:?}", rel.name));
        let viewed: Vec<&str> = rel.columns.iter().map(|c| c.name.as_str()).collect();
        let missing: Vec<&str> = catalogued
            .iter()
            .map(|c| c.name.as_str())
            .filter(|n| !viewed.contains(n))
            .collect();
        let named = |n: &str| {
            catalogued.iter().any(|c| {
                let base = n
                    .strip_suffix("__typed")
                    .or_else(|| n.strip_suffix("__text"));
                c.name == n || base == Some(c.name.as_str())
            })
        };
        let extra: Vec<&str> = viewed
            .iter()
            .copied()
            .filter(|n| !n.starts_with("_ox_") && !named(n))
            .collect();
        if !missing.is_empty() || !extra.is_empty() {
            differ += 1;
            println!(
                "{}: catalogued, not in the view {missing:?}; in the view, not catalogued {extra:?}",
                rel.name
            );
        }
    }
    println!("{differ} of {} relations differ", relations.len());
    let fold = |names: Vec<String>| {
        let mut seen: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for n in names {
            let v = seen.entry(n.to_ascii_lowercase()).or_default();
            if !v.contains(&n) {
                v.push(n);
            }
        }
        seen.into_values()
            .filter(|v| v.len() > 1)
            .collect::<Vec<_>>()
    };
    let summary = case::case_summary(state, at("summary")).unwrap();
    let coverage = cmd::overview::coverage(state, at("overview:coverage"), "UTC").unwrap();
    println!(
        "hosts differing only in case: {:?}; tools: {:?}",
        fold(summary.hosts.clone()),
        fold(coverage.tools.iter().map(|t| t.tool.clone()).collect())
    );
}

/// The first answer of `sql` on the case open in `state`, as text.
fn first_text(state: &AppState, sql: &str) -> Option<String> {
    cmd::sql::sql_run(state, at("sql"), sql, &BTreeMap::new(), 1, 0, None)
        .unwrap()
        .rows
        .into_iter()
        .next()
        .and_then(|r| r.into_iter().next().flatten())
}

/// The step 4 walk's plan on a real case: F on the address its events name
/// most often as a remote host (or `OXL_WALK_FIND`), K on
/// `evtxtriage_events.EventId`, and the timeline an hour either side of its
/// last successful logon (or `OXL_WALK_ANCHOR`).
fn real_focus_plan(state: &AppState) -> FocusPlan {
    let env = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
    let find = env("OXL_WALK_FIND").unwrap_or_else(|| {
        first_text(
            state,
            "SELECT RemoteHost FROM evtxtriage_events \
             WHERE regexp_full_match(RemoteHost, '[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+') \
             AND RemoteHost NOT IN ('127.0.0.1', '0.0.0.0') \
             GROUP BY 1 ORDER BY count(*) DESC, 1 LIMIT 1",
        )
        .expect("the events name a remote address")
    });
    let anchor = env("OXL_WALK_ANCHOR").unwrap_or_else(|| {
        first_text(
            state,
            "SELECT strftime(max(TimeCreated), '%Y-%m-%d %H:%M:%S') \
             FROM evtxtriage_events WHERE EventId = 4624",
        )
        .expect("the events have a successful logon")
    });
    FocusPlan {
        find,
        stack_relation: "evtxtriage_events".to_string(),
        stack_column: "EventId".to_string(),
        anchor,
        minutes: "60".to_string(),
    }
}

/// The step 4 costs on the real case open in `state`: the Overview's three
/// reads, find of the plan's address across every relation (first line and
/// all) and its /24, the stack over `evtxtriage_events.EventId`, and each
/// starter query. A read is warm (one call, then 5 timed); a find runs 3
/// times, each timed.
fn focus_costs(state: &Arc<AppState>, events: &Held, plan: &FocusPlan) {
    println!(
        "\nstep 4 costs (find {:?}, anchor {:?})",
        plan.find, plan.anchor
    );
    println!("| what | min ms | median ms | max ms | target | note |");
    println!("|---|---:|---:|---:|---|---|");
    let (cards, t) =
        timed(|| cmd::overview::host_cards(state, at("overview:cards"), "UTC").unwrap());
    row(
        "Overview: host cards",
        t,
        "",
        &format!("{} cards", cards.cards.len()),
    );
    let (coverage, t) =
        timed(|| cmd::overview::coverage(state, at("overview:coverage"), "UTC").unwrap());
    row(
        "Overview: coverage",
        t,
        "",
        &format!(
            "{} relations × {} hosts, {} tools",
            coverage.rows.len(),
            coverage.hosts.len(),
            coverage.tools.len()
        ),
    );
    let (checks, t) =
        timed(|| cmd::overview::attention(state, at("overview:attention"), "UTC").unwrap());
    row(
        "Overview: needs attention",
        t,
        "",
        &format!(
            "{} checks, {} not run, {} findings",
            checks.len(),
            checks
                .iter()
                .filter(|c| matches!(c.state, CheckState::NotRun { .. }))
                .count(),
            checks.iter().map(|c| c.findings.len()).sum::<usize>()
        ),
    );

    let total_rows: u64 = case::case_summary(state, at("summary"))
        .unwrap()
        .relations
        .iter()
        .map(|r| r.rows)
        .sum();
    for (label, mode) in [
        ("find, contains", FindMode::Contains),
        ("find, /24", FindMode::Subnet24),
    ] {
        let request = find_request(&plan.find, mode);
        let mut firsts = Vec::new();
        let mut alls = Vec::new();
        let mut last = None;
        let mut unstreamed = 0;
        for _ in 0..3 {
            let streamed = find_streamed(state, events, &request);
            match streamed.first {
                Some((took, _, _)) => firsts.push(took),
                None => unstreamed += 1,
            }
            alls.push(streamed.all);
            last = Some(streamed.result);
        }
        firsts.sort();
        alls.sort();
        let result = last.unwrap();
        if firsts.is_empty() {
            println!("| {label}: first line | - | - | - |  | no streamed hit before completion |");
        } else {
            let note = if unstreamed > 0 {
                format!("{unstreamed} of 3 runs: no streamed hit before completion")
            } else {
                "held at the first hit-bearing progress event".to_string()
            };
            row(
                &format!("{label}: first line"),
                [
                    firsts[0],
                    firsts[firsts.len() / 2],
                    firsts[firsts.len() - 1],
                ],
                "",
                &note,
            );
        }
        row(
            &format!("{label}: all relations"),
            [alls[0], alls[1], alls[2]],
            "< 10 s over 20M rows",
            &format!(
                "{} hits in {} lines; {} relations searched ({} rows), {} without a hit",
                result.hits.iter().map(|h| h.count).sum::<u64>(),
                result.hits.len(),
                result.searched.len(),
                total_rows,
                result.no_hit.len()
            ),
        );
    }

    let by = vec!["EventId".to_string()];
    let (stack, t) = timed(|| {
        cmd::stack::stack(
            state,
            at("stack"),
            &grid("evtxtriage_events"),
            &by,
            StackOrder::Rarest,
            STACK_PAGE,
            0,
            "UTC",
        )
        .unwrap()
    });
    row(
        "stack evtxtriage_events.EventId, rarest first",
        t,
        "",
        &format!(
            "{} of {} values over {} rows, {} hosts",
            stack.rows.len(),
            stack.distinct,
            stack.rows_counted,
            stack.hosts_total
        ),
    );

    // Each starter query, its placeholders filled, at the SQL tab's 1,000
    // row page; a query whose relations the case lacks says so and is run
    // anyway, so the reason is the engine's.
    let present: Vec<String> = case::case_summary(state, at("summary"))
        .unwrap()
        .relations
        .into_iter()
        .map(|r| r.name)
        .collect();
    let day = &plan.anchor[..10];
    let params = BTreeMap::from([
        ("time".to_string(), plan.anchor.clone()),
        ("minutes".to_string(), plan.minutes.clone()),
        ("name".to_string(), "cmd.exe".to_string()),
        ("from".to_string(), format!("{day} 00:00:00")),
        ("to".to_string(), format!("{day} 23:59:59")),
    ]);
    for q in cmd::notebook::notebook_list(state, at("notebook"))
        .unwrap()
        .into_iter()
        .filter(|q| q.set == NotebookSet::Starter)
    {
        let missing: Vec<&String> = q.needs.iter().filter(|n| !present.contains(n)).collect();
        let (answer, t) =
            timed(|| cmd::sql::sql_run(state, at("sql"), &q.sql, &params, 1000, 0, None));
        let note = match answer {
            Ok(r) => format!(
                "{} rows{}",
                r.rows.len(),
                if r.truncated { "+" } else { "" }
            ),
            Err(e) => format!("{}: {}", e.code, e.message),
        };
        let note = if missing.is_empty() {
            note
        } else {
            format!("lacks {missing:?}; {note}")
        };
        row(&format!("starter: {}", q.title), t, "", &note);
    }
}

/// Close and reopen, taken apart: the app's close and open, then the
/// engine's open, each read the summary makes, and the writer's own close,
/// each timed on its own. Once after a write (the display zone set again)
/// and once with nothing written since the open.
fn reopen_profile(state: &Arc<AppState>, case_path: &Path) {
    println!("\nclose and reopen, taken apart");
    println!("| when | step | ms |");
    println!("|---|---|---:|");
    for when in ["after a write", "nothing written"] {
        if when == "after a write" {
            let zone = case::case_summary(state, at("summary"))
                .unwrap()
                .display_zone;
            case::display_zone_set(state, &zone).unwrap();
        }
        let step = |name: &str, took: Duration| println!("| {when} | {name} | {} |", ms(took));
        let (_, t) = once(|| case::case_close(state).unwrap());
        step("app: case_close", t[0]);
        let (_, t) = once(|| case::case_open(state, case_path).unwrap());
        step("app: case_open (engine open, summary, readers)", t[0]);
        case::case_close(state).unwrap();
        let (c, t) = once(|| oxl_engine::Case::open(case_path).unwrap());
        step("engine: Case::open", t[0]);
        let (_, t) = once(|| c.info().unwrap());
        step("  summary: info", t[0]);
        let (_, t) = once(|| c.case_id().unwrap());
        step("  summary: case_id", t[0]);
        let (_, t) = once(|| oxl_engine::relations(&c).unwrap());
        step("  summary: relations", t[0]);
        let (_, t) = once(|| oxl_engine::display_zone(&c).unwrap());
        step("  summary: display_zone", t[0]);
        let (_, t) = once(|| oxl_engine::sources(&c).unwrap());
        step("  summary: sources", t[0]);
        let (_, t) = once(|| oxl_engine::mark_counts(&c).unwrap());
        step("  summary: mark_counts", t[0]);
        let (_, t) = once(|| drop(c));
        step("engine: close (drop)", t[0]);
        case::case_open(state, case_path).unwrap();
    }
}

/// The rows at index `from` and the `n - 1` after it in what `grid` shows.
fn ids_at(state: &AppState, grid: &GridState, from: u64, n: u64) -> Vec<i64> {
    g::grid_row_ids(state, at("tab:walk:ids"), grid, &[(from, from + n - 1)]).unwrap()
}

/// One write, timed once (it changes the case, so it is not repeated).
fn once<T>(f: impl FnOnce() -> T) -> (T, [Duration; 3]) {
    let start = Instant::now();
    let out = f();
    let took = start.elapsed();
    (out, [took; 3])
}

/// The case record's costs on the real case open in `state`, writing into
/// `out`: M on 1,000 rows, a re-check of 100 evidence rows, the four sheet
/// lists, *Sweep all* over 20 IOCs, and the three exports. A write or an
/// export runs once (min = median = max); a read is warm.
fn record_costs(state: &Arc<AppState>, out: &Path) {
    let summary = case::case_summary(state, at("summary")).unwrap();
    let largest = summary
        .relations
        .iter()
        .max_by_key(|r| r.rows)
        .expect("a relation");
    assert!(largest.rows >= 2_200, "the largest relation is too small");
    let all = grid(&largest.name);
    println!(
        "\ncase record costs; rows from {} ({} rows)",
        largest.name, largest.rows
    );
    println!("| what | min ms | median ms | max ms | target | note |");
    println!("|---|---:|---:|---:|---|---|");

    // M on 1,000 rows, from row 1,000 on (clear of the walk's own rows).
    let rows = ids_at(state, &all, 1_000, 1_000);
    let (promoted, t) = once(|| r::rows_promote(state, &rows).unwrap());
    let created = promoted.iter().filter(|p| p.created).count();
    assert_eq!(
        created, 1_000,
        "M made an entry for every row: {promoted:?}"
    );
    row("M on 1,000 rows", t, "", &format!("{created} entries made"));

    // A re-check of 100 evidence rows: an entry holding 100, listed.
    let entry = r::entry_new(
        state,
        &r::EntryChanges {
            title: Some("100 rows".into()),
            ..r::EntryChanges::default()
        },
    )
    .unwrap();
    let hundred = ids_at(state, &all, 2_100, 100);
    let (attached, t) = once(|| r::rows_attach(state, entry.id, &hundred).unwrap());
    let done = attached.iter().filter(|a| a.done).count();
    assert_eq!(done, 100, "every row attached: {attached:?}");
    row(
        "A of 100 rows to one entry",
        t,
        "",
        &format!("{done} attached"),
    );
    let (evidence, t) = timed(|| {
        r::evidence_list(state, at("timeline:evidence"), entry.id, 1000, 0)
            .unwrap()
            .items
    });
    let unchanged = evidence
        .iter()
        .filter(|e| e.standing == EvidenceStanding::Unchanged)
        .count();
    assert_eq!((evidence.len(), unchanged), (100, 100));
    row(
        "re-check of 100 evidence rows (evidence_list)",
        t,
        "",
        &format!("{} rows, {unchanged} unchanged", evidence.len()),
    );

    // 20 IOCs: the values the promoted rows offer (each row's entry's
    // candidates), then documentation addresses to make up the number.
    let mut values: Vec<(IocType, String)> = Vec::new();
    for entry_id in promoted.iter().take(200).filter_map(|p| p.entry_id) {
        let offered = r::entry_candidates(state, at("candidates"), entry_id, 100, None).unwrap();
        for c in offered.items {
            let value = (c.ioc_type.unwrap_or(IocType::Other), c.value.clone());
            // Sightings search a value of at most Find's 1,000 characters.
            if c.kind == RecordKind::Ioc
                && c.existing_id.is_none()
                && c.value.chars().count() <= 1_000
                && !values.contains(&value)
            {
                values.push(value);
            }
        }
        if values.len() >= 20 {
            break;
        }
    }
    values.truncate(20);
    let from_rows = values.len();
    for n in 0..(20 - from_rows) {
        values.push((IocType::Ip, format!("203.0.113.{}", 100 + n)));
    }
    let iocs: Vec<i64> = values
        .iter()
        .map(
            |(ioc_type, value)| match r::record_upsert(state, &ioc(*ioc_type, value)) {
                Ok(record) => record_id(&record),
                Err(e) => panic!("IOC {ioc_type:?} {value:?} not created: {e:?}"),
            },
        )
        .collect();
    assert_eq!(iocs.len(), 20);

    // The four sheet lists, as their tabs read them.
    let (timeline, t) = timed(|| {
        r::entries_list(
            state,
            at("sheet:timeline"),
            &EntryQuery::default(),
            SHEET_LIMIT,
            0,
        )
        .unwrap()
    });
    let undated = timeline.items.iter().filter(|e| e.needs_time).count();
    row(
        "Timeline sheet list",
        t,
        "",
        &format!(
            "{} entries{} ({undated} undated)",
            timeline.items.len(),
            if timeline.truncated { "+" } else { "" }
        ),
    );
    let sheets = [
        ("Hosts", RecordQuery::Host(NameQuery::default())),
        ("Accounts", RecordQuery::Account(NameQuery::default())),
        ("IOCs", RecordQuery::Ioc(IocQuery::default())),
    ];
    for (name, query) in &sheets {
        let (list, t) =
            timed(|| r::records_list(state, at("sheet:records"), query, SHEET_LIMIT, 0).unwrap());
        row(
            &format!("{name} sheet list"),
            t,
            "",
            &format!("{} records", list.items.len()),
        );
    }

    // Sweep all: each IOC's sightings in turn on the one slot.
    let start = Instant::now();
    let mut each = Vec::new();
    let mut hits = 0;
    for id in &iocs {
        let one = Instant::now();
        hits += r::ioc_sightings(state, at("sightings"), *id)
            .unwrap_or_else(|e| panic!("I-{id}'s sightings: {e:?}"))
            .hits;
        each.push(one.elapsed());
    }
    assert_eq!(each.len(), 20, "every IOC was searched");
    let total = start.elapsed();
    each.sort();
    row(
        &format!("Sweep all over {} IOCs (total)", iocs.len()),
        [total; 3],
        "",
        &format!("{from_rows} values from rows; {hits} hits"),
    );
    if !each.is_empty() {
        row(
            "  one IOC's sightings",
            [each[0], each[each.len() / 2], each[each.len() - 1]],
            "",
            "",
        );
    }

    // The three exports, each once, to a new file.
    type Export = fn(&AppState, At<'_>, &Path) -> Result<oxl_engine::ExportReport, CmdError>;
    let exports: [(&str, &str, Export); 3] = [
        (
            "export timeline CSV",
            "costs-timeline.csv",
            r::export_timeline,
        ),
        ("export workbook", "costs-record.xlsx", r::export_workbook),
        ("export report", "costs-record.md", r::export_report),
    ];
    for (what, name, export) in exports {
        let path = out.join(name);
        assert!(!path.exists(), "{} is already there", path.display());
        let (report, t) = once(|| export(state, at("case:export"), &path).unwrap());
        let bytes = std::fs::metadata(&path).unwrap().len();
        row(what, t, "", &format!("{} rows, {bytes} bytes", report.rows));
    }
}

/// Warm timings: one call first, then `RUNS` calls; min, median and max.
const RUNS: usize = 5;

fn timed<T>(mut f: impl FnMut() -> T) -> (T, [Duration; 3]) {
    let mut out = f();
    let mut took = Vec::with_capacity(RUNS);
    for _ in 0..RUNS {
        let start = Instant::now();
        out = f();
        took.push(start.elapsed());
    }
    took.sort();
    (out, [took[0], took[RUNS / 2], took[RUNS - 1]])
}

fn ms(d: Duration) -> String {
    format!("{:.0}", d.as_secs_f64() * 1000.0)
}

fn row(what: &str, t: [Duration; 3], target: &str, note: &str) {
    println!(
        "| {what} | {} | {} | {} | {target} | {note} |",
        ms(t[0]),
        ms(t[1]),
        ms(t[2])
    );
}

/// The grid's costs on a copy of a real case, warm.
#[test]
#[ignore = "needs a copy of a real case in OXL_PERF_CASE"]
fn real_case_performance() {
    let case_path = case_from_env("OXL_PERF_CASE");
    let env = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
    let (_events, state) = state();
    let start = Instant::now();
    let mut summary = case::case_open(&state, &case_path).unwrap();
    let opened = start.elapsed();
    // A run to load first, through the app, to grow the case.
    if let Some(run) = env("OXL_PERF_LOAD_RUN") {
        let start = Instant::now();
        let report = load::load_run(&state, Path::new(&run)).unwrap();
        println!(
            "\nloaded a run of {} relations in {} ms",
            report.relations.len(),
            ms(start.elapsed())
        );
        summary = case::case_summary(&state, at("summary")).unwrap();
    }
    let rows: u64 = summary.relations.iter().map(|r| r.rows).sum();
    println!(
        "\n{} relations, {rows} rows; opened (format {} after) in {} ms",
        summary.relations.len(),
        summary.format,
        ms(opened)
    );
    let largest = summary
        .relations
        .iter()
        .max_by_key(|r| r.rows)
        .expect("a relation");
    let rel = largest.name.as_str();
    let all = grid(rel);
    let utc = zone("UTC");
    println!("largest relation: {rel} ({} rows)", largest.rows);
    println!("| what | min ms | median ms | max ms | target | note |");
    println!("|---|---:|---:|---:|---|---|");

    let (page, t) =
        timed(|| g::grid_page(&state, at("perf:page"), &all, BLOCK_ROWS, 0, &utc).unwrap());
    row(
        "first page, largest relation",
        t,
        "< 300 ms",
        &format!(
            "{} rows x {} columns",
            page.row_ids.len(),
            page.columns.len()
        ),
    );

    // A filter-row edit: the window asks for the first block, the counts and
    // the histogram at once, and the change is done when all three answer.
    let host_col = largest.host_column.clone().unwrap_or_default();
    let filter_column = env("OXL_PERF_FILTER_COLUMN").unwrap_or(host_col.clone());
    let filter_text = env("OXL_PERF_FILTER_TEXT").unwrap_or_else(|| {
        largest
            .hosts
            .first()
            .map(|h| h.chars().take(3).collect())
            .unwrap_or_default()
    });
    let mut filtered = grid(rel);
    filtered.chips.push(chip(
        "fr-perf",
        "perf",
        "filter_row",
        json!({ "column": filter_column, "op": "contains", "value": filter_text,
                "case_sensitive": false }),
    ));
    let (n, t) = timed(|| {
        let threads: Vec<_> = (0..3)
            .map(|i| {
                let state = state.clone();
                let st = filtered.clone();
                std::thread::spawn(move || match i {
                    0 => {
                        g::grid_page(&state, at("perf:f:page"), &st, BLOCK_ROWS, 0, &zone("UTC"))
                            .unwrap();
                        0
                    }
                    1 => {
                        g::grid_counts(&state, at("perf:f:counts"), &st)
                            .unwrap()
                            .rows
                    }
                    _ => {
                        g::grid_histogram(&state, at("perf:f:hist"), &st, None, MAX_BUCKETS, "UTC")
                            .unwrap();
                        0
                    }
                })
            })
            .collect();
        threads.into_iter().map(|t| t.join().unwrap()).sum::<u64>()
    });
    row(
        "filter-row change (page + counts + histogram at once)",
        t,
        "< 1.5 s",
        &format!("contains on the chosen column: {n} rows"),
    );
    let (_, t) = timed(|| g::grid_counts(&state, at("perf:counts"), &filtered).unwrap());
    row("  of which counts alone", t, "", "");

    let group = env("OXL_PERF_GROUP").unwrap_or(host_col);
    let ((items, more), t) = timed(|| groups(&state, &all, &[group.as_str()], &[]));
    row(
        "group headers, largest relation",
        t,
        "< 2 s",
        &format!("{} groups{}", items.len(), if more { "+" } else { "" }),
    );

    let (h, t) = timed(|| {
        g::grid_histogram(&state, at("perf:hist"), &all, None, MAX_BUCKETS, "UTC").unwrap()
    });
    row(
        "histogram, largest relation",
        t,
        "",
        &format!("{} buckets of {} s", h.buckets.len(), h.bucket_seconds),
    );
    let (_, t) = timed(|| {
        g::grid_histogram(&state, at("perf:hist"), &all, None, MAX_BUCKETS, PLAN.zone).unwrap()
    });
    row("histogram, largest relation, in a zone", t, "", "");

    if let (Some(vr), Some(vc)) = (
        env("OXL_PERF_VALUES_RELATION"),
        env("OXL_PERF_VALUES_COLUMN"),
    ) {
        let (listed, t) = timed(|| {
            g::grid_values(
                &state,
                at("perf:values"),
                &grid(&vr),
                &vc,
                &[],
                None,
                ValueOrder::Commonest,
                VALUES_LIMIT,
                0,
            )
            .unwrap()
        });
        row(
            "value counts, high-cardinality column",
            t,
            "",
            &format!("{} listed, more: {}", listed.items.len(), listed.truncated),
        );
    }

    // The scroll cost: a full-width block of the widest relation, and of the
    // widest relation of at least `BIG` rows, at the top and in the middle.
    const BIG: u64 = 100_000;
    let widths: Vec<(usize, usize, &oxl_engine::RelationInfo)> = summary
        .relations
        .iter()
        .map(|r| {
            let cols = case::columns(&state, at("cols"), &r.name).unwrap();
            let data = cols.iter().filter(|c| c.role == ColumnRole::Data).count();
            (cols.len(), data, r)
        })
        .collect();
    let widest = widths.iter().max_by_key(|(n, _, r)| (*n, r.rows));
    let widest_big = widths
        .iter()
        .filter(|(_, _, r)| r.rows >= BIG)
        .max_by_key(|(n, _, r)| (*n, r.rows));
    for (label, found) in [("widest", widest), ("widest of 100k+ rows", widest_big)] {
        let Some((n, data, r)) = found else { continue };
        println!(
            "{label} relation: {} ({n} columns, {data} data; {} rows)",
            r.name, r.rows
        );
        let wide = grid(&r.name);
        for offset in [0, r.rows / 2] {
            let (p, t) = timed(|| {
                g::grid_page(&state, at("perf:wide"), &wide, BLOCK_ROWS, offset, &utc).unwrap()
            });
            row(
                &format!("full-width block, {label} relation, offset {offset}"),
                t,
                "",
                &format!("{} cells", p.row_ids.len() * p.columns.len()),
            );
        }
    }
    let (_, t) = timed(|| {
        g::grid_page(
            &state,
            at("perf:deep"),
            &all,
            BLOCK_ROWS,
            largest.rows / 2,
            &utc,
        )
        .unwrap()
    });
    row(
        "block in the middle of the largest relation",
        t,
        "",
        &format!("offset {}", largest.rows / 2),
    );
}

// ---- the agent over the bridge (step 5) ----

/// The agent the walk's script runs as.
const AGENT: &str = "agent:claude";
/// The address the agent hunts.
const ADDRESS: &str = "203.0.113.7";
/// E-1's title in the analyst's own words, accepted in place of the agent's
/// proposed title (Accept and edit).
const ANALYST_TITLE: &str = "RDP logon on WS01 from 203.0.113.7 (jdoe's session)";

/// A discovery directory of the walk's own. The app is given it; each
/// `oxidelens` process finds it through the environment it is started with
/// (`LOCALAPPDATA` on Windows, `OXIDELENS_BRIDGE_DIR` on Unix), so this test
/// binary's own environment is never changed.
struct BridgeDir {
    root: tempfile::TempDir,
}

impl BridgeDir {
    fn new() -> BridgeDir {
        let root = tempfile::Builder::new()
            .prefix("oxl-walk-bridge")
            .tempdir()
            .unwrap();
        BridgeDir { root }
    }

    /// The directory the discovery file is written in.
    fn dir(&self) -> PathBuf {
        self.root.path().join("OxideLens")
    }

    /// An app state that serves the bridge from this directory, and its
    /// events.
    fn app(&self) -> (Arc<Recorder>, Arc<AppState>) {
        let recorder = Arc::new(Recorder::default());
        let state = AppState::new(SettingsStore::in_memory(), recorder.clone());
        state.serve_bridge(oxl_app::bridge::BridgeConfig::new(self.dir()));
        (recorder, Arc::new(state))
    }

    /// `<exe> --json --case <case> <args>`, run as a process that looks for
    /// the bridge here, with none of the CLI's own variables from the shell.
    fn run(&self, exe: &Path, case: &Path, args: &[&str]) -> Ran {
        let mut cmd = std::process::Command::new(exe);
        for var in [
            "OXIDELENS_CASE",
            "OXIDELENS_ACTOR",
            "OXIDELENS_BRIDGE_TIMEOUT",
            "OXIDELENS_BRIDGE_DIR",
        ] {
            cmd.env_remove(var);
        }
        if cfg!(windows) {
            cmd.env("LOCALAPPDATA", self.root.path());
        } else {
            cmd.env("OXIDELENS_BRIDGE_DIR", self.dir());
        }
        cmd.arg("--json").arg("--case").arg(case).args(args);
        let start = Instant::now();
        let out = cmd.output().unwrap();
        let took = start.elapsed();
        let text = String::from_utf8(out.stdout).unwrap();
        Ran {
            code: out.status.code().unwrap(),
            out: serde_json::from_str(&text).unwrap_or_else(|e| {
                panic!("{args:?}: stdout is not one JSON document ({e}): {text}")
            }),
            err: String::from_utf8(out.stderr).unwrap(),
            took,
        }
    }
}

/// What one `oxidelens` process printed, and how long it ran.
#[derive(Debug, Clone)]
struct Ran {
    code: i32,
    out: serde_json::Value,
    err: String,
    took: Duration,
}

/// The command line `args` as one string, for a report.
fn line(args: &[String]) -> String {
    args.join(" ")
}

/// The agent's script: what an agent does with the CLI, each command as
/// `agent:claude`, and what came back. Every id it uses it read from an
/// earlier answer, as an agent would: the 4624 row it promotes is a `find`
/// hit, the rows it marks are a `rows` page, and the IOC it links is the
/// one `ioc add` made.
///
/// 1. `overview`;
/// 2. `find 203.0.113.7 --rows`: three hits on WS01, a 4625, a 4624 and a
///    Sysmon connection;
/// 3. `rows` of WS01's Sysmon rows, the three it marks. Not the find's
///    other hits: once the 4624 is promoted its mark is the entry's
///    (`Agent: malicious`), and `find` has only two more;
/// 4. `entry promote` of the 4624 hit, with a reason;
/// 5. `ioc add` of the address, with a reason;
/// 6. `mark set` of the three Sysmon rows, with a reason;
/// 7. `entry edit E-1 --title …`: the analyst's reviewed entry, so a
///    proposal;
/// 8. `link add` of the IOC to E-1: the analyst's entry, so a proposal.
fn agent_script(run: impl Fn(&[&str]) -> Ran) -> Vec<(Vec<String>, Ran)> {
    let mut done: Vec<(Vec<String>, Ran)> = Vec::new();
    let mut call = |args: Vec<String>| -> serde_json::Value {
        let mut full = vec!["--as".to_string(), AGENT.to_string()];
        full.extend(args.iter().cloned());
        let refs: Vec<&str> = full.iter().map(String::as_str).collect();
        let ran = run(&refs);
        assert_eq!(ran.code, 0, "{args:?}: {} {}", ran.out, ran.err);
        let data = unwrapped(&ran.out)["data"].clone();
        done.push((args, ran));
        data
    };
    let s = |v: &[&str]| v.iter().map(|a| a.to_string()).collect::<Vec<_>>();

    call(s(&["overview"]));
    let found = call(s(&["find", ADDRESS, "--rows"]));
    let ids = |data: &serde_json::Value| -> Vec<i64> {
        data["row_ids"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_i64().unwrap())
            .collect()
    };
    let summaries: Vec<String> = found["untrusted"]["wrapped"]["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["summary"].as_str().unwrap().to_string())
        .collect();
    let at = summaries
        .iter()
        .position(|s| s.contains(" 4624 "))
        .unwrap_or_else(|| panic!("a 4624 hit: {summaries:?}"));
    let logon = ids(&found)[at];
    // WS01's Sysmon rows: svc_backup's process and its connection out.
    let sysmon = call(s(&[
        "rows",
        "evtxtriage_events",
        "--host",
        "WS01",
        "--filter",
        r#"{"column":"Channel","op":"eq","value":"Sysmon"}"#,
    ]));
    let others = ids(&sysmon);
    assert_eq!(others.len(), 3, "three Sysmon rows to mark: {sysmon}");
    assert!(!others.contains(&logon));
    let others = others
        .iter()
        .map(i64::to_string)
        .collect::<Vec<_>>()
        .join(",");

    call(vec![
        "entry".into(),
        "promote".into(),
        "--rows".into(),
        logon.to_string(),
        "--reason".into(),
        oxl_fixtures::AGENT_ENTRY_REASON.into(),
    ]);
    let ioc = call(s(&[
        "ioc",
        "add",
        "--type",
        "ip",
        "--value",
        ADDRESS,
        "--reason",
        oxl_fixtures::AGENT_IOC_REASON,
    ]));
    let ioc_id = ioc["id"].as_i64().expect("the IOC's id").to_string();
    call(vec![
        "mark".into(),
        "set".into(),
        "--rows".into(),
        others,
        "--reason".into(),
        oxl_fixtures::AGENT_BATCH_REASON.into(),
    ]);
    call(s(&[
        "entry",
        "edit",
        "E-1",
        "--title",
        oxl_fixtures::PROPOSED_ENTRY_TITLE,
        "--reason",
        oxl_fixtures::AGENT_EDIT_REASON,
    ]));
    call(vec![
        "link".into(),
        "add".into(),
        "--entry".into(),
        "E-1".into(),
        "--kind".into(),
        "ioc".into(),
        "--id".into(),
        ioc_id,
        "--reason".into(),
        oxl_fixtures::AGENT_LINK_REASON.into(),
    ]);
    done
}

/// The keys whose values the engine mints from the clock when it stores
/// something: two copies of a case store theirs at different moments.
const MINTED: &[&str] = &[
    "at",
    "at_shown",
    "created_at",
    "created_at_shown",
    "modified_at",
    "modified_at_shown",
    "decided_at",
    "decided_at_shown",
];

/// `v` with every minted time replaced by `<minted>` (each must be present
/// where its key is) and the app's analyst label by `<analyst>`: the OS user
/// the test runs as.
fn scrubbed(v: &serde_json::Value, analyst: &str) -> serde_json::Value {
    use serde_json::Value;
    match v {
        Value::String(s) if s == analyst => json!("<analyst>"),
        Value::Array(items) => Value::Array(items.iter().map(|i| scrubbed(i, analyst)).collect()),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| {
                    let v = match v {
                        Value::String(s) if MINTED.contains(&k.as_str()) => {
                            assert!(!s.is_empty(), "{k} is empty");
                            json!("<minted>")
                        }
                        other => scrubbed(other, analyst),
                    };
                    (k.clone(), v)
                })
                .collect(),
        ),
        other => other.clone(),
    }
}

/// The review queue, oldest first, as the Review tab lists it.
fn queue(state: &AppState) -> Vec<oxl_engine::ReviewItem> {
    rv::review_queue(state, at("review"), None, None, 100, 0)
        .unwrap()
        .items
}

fn review_item(kind: ReviewKind, id: &str) -> ReviewRef {
    ReviewRef {
        kind,
        id: id.to_string(),
    }
}

/// What the case holds of the agent's work and the analyst's decisions, as
/// JSON with minted times and the analyst's label scrubbed: the queue and its
/// counts, the Timeline, the records, the proposals, the batches and the
/// left pane's marks.
fn agent_state(state: &AppState) -> serde_json::Value {
    let analyst = state.actor().label();
    let counts = rv::review_counts(state, at("review:counts")).unwrap();
    let entries = r::entries_list(
        state,
        at("sheet:timeline"),
        &EntryQuery::default(),
        SHEET_LIMIT,
        0,
    )
    .unwrap()
    .items;
    let records: Vec<CaseRecord> = [
        RecordQuery::Host(NameQuery::default()),
        RecordQuery::Account(NameQuery::default()),
        RecordQuery::Ioc(IocQuery::default()),
    ]
    .iter()
    .flat_map(|q| {
        r::records_list(state, at("sheet:records"), q, SHEET_LIMIT, 0)
            .unwrap()
            .items
    })
    .collect();
    let (proposals, batches) = state
        .read("walk", "agent", |c| {
            Ok((
                oxl_engine::proposal_list(c, None, None, 100, 0)?.items,
                oxl_engine::batch_list(c, None, 100, 0)?.items,
            ))
        })
        .unwrap();
    let batch_rows: Vec<Vec<i64>> = batches
        .iter()
        .map(|b| {
            rv::batch_rows(state, at("review:batch"), b.id, 100, 0)
                .unwrap()
                .items
        })
        .collect();
    let (case_marks, _) = marks(state, "evtxtriage_events");
    scrubbed(
        &json!({
            "counts": counts,
            "queue": queue(state),
            "entries": entries,
            "records": records,
            "proposals": proposals,
            "batches": batches,
            "batch_rows": batch_rows,
            "marks": case_marks,
        }),
        &analyst,
    )
}

/// The agent's work and the analyst's decisions, end to end through the
/// app (Task 15; Review Focus 5), each numbered step timed:
///
/// 1. the app opens the analyst's case (`analyst_case`) and serves the
///    bridge for it;
/// 2. the built `oxidelens` executable, as `agent:claude`, runs the agent's
///    script (`agent_script`) and is forwarded: the app's activity log has
///    each command, and the window hears `case-changed` for each write,
///    `review` among its kinds;
/// 3. `review_counts` is 5: an entry, a record, a batch and two proposals;
/// 4. the analyst accepts the entry, rejects the batch, accepts the title
///    proposal with the analyst's own wording and accepts the link
///    proposal;
/// 5. the final state is the pinned JSON;
/// 6. the same script run direct, on a copy of the case taken before step
///    1, with the app's case closed, gives the same answers and the same
///    review items.
#[test]
fn the_agent_walkthrough_over_the_bridge() {
    let exe = oxidelens_exe();
    let scratch = oxl_fixtures::tempdir().unwrap();
    drop(oxl_fixtures::analyst_case(scratch.path()));
    let case_path = scratch.path().join("t.case.duckdb");
    // The same case for step 6, run direct with the app closed.
    let copy = scratch.path().join("direct.case.duckdb");
    oxl_fixtures::copy_case(&case_path, &copy);
    let bridge = BridgeDir::new();
    let (events, state) = bridge.app();
    let analyst = state.actor().label();
    let mut seen = Seen::default();

    // 1. The app opens the case, and serves the bridge for it.
    seen.step("1. the app opens the case", || {
        case::case_open(&state, &case_path).unwrap();
    });
    let found = oxl_cli::bridge::read_discovery(&bridge.dir())
        .unwrap()
        .expect("the app's discovery file");
    assert_eq!(found.case, std::fs::canonicalize(&case_path).unwrap());
    assert!(oxl_app::bridge::bridge_status(&state).serving);
    assert_eq!(
        rv::review_counts(&state, at("review:counts"))
            .unwrap()
            .total,
        0
    );
    seen.saw(format!("bridge on 127.0.0.1:{}", found.port));
    events.clear();

    // 2. The agent's script, the CLI as agent:claude over the bridge.
    let over = seen.step("2. the agent's script over the bridge", || {
        agent_script(|args| bridge.run(exe, &case_path, args))
    });
    println!("\n| command, over the bridge | ms | exit |");
    println!("|---|---:|---:|");
    for (args, ran) in &over {
        assert_eq!(ran.err, "", "{args:?}: no note, no fallback");
        println!("| {} | {} | {} |", line(args), ms(ran.took), ran.code);
    }
    // Each was forwarded: the app logged it, as the agent's.
    let logged: Vec<(String, String, u8, bool)> = oxl_app::activity::activity_list(&state, 500)
        .into_iter()
        .map(|a| (a.command, a.actor, a.exit, a.wrote))
        .collect();
    let expected: Vec<(String, String, u8, bool)> = [
        ("overview", false),
        ("find", false),
        ("rows", false),
        ("entry promote", true),
        ("ioc add", true),
        ("mark set", true),
        ("entry edit", true),
        ("link add", true),
    ]
    .into_iter()
    .map(|(c, wrote)| (c.to_string(), AGENT.to_string(), 0, wrote))
    .collect();
    assert_eq!(logged, expected);
    let status = oxl_app::bridge::bridge_status(&state);
    assert_eq!(status.last_agent.as_deref(), Some("claude"));
    // Each write told the window what it touched; the Review tab refreshes
    // on `review` (ruling R9-1).
    let kinds: Vec<Vec<String>> = events
        .named("case-changed")
        .into_iter()
        .map(|p| serde_json::from_value(p["kinds"].clone()).unwrap())
        .collect();
    let kinds: Vec<Vec<&str>> = kinds
        .iter()
        .map(|k| k.iter().map(String::as_str).collect())
        .collect();
    assert_eq!(
        kinds,
        [
            vec!["entries", "marks", "records", "review"],
            vec!["records", "entries", "review"],
            vec!["marks", "review"],
            vec!["entries", "review"],
            vec!["entries", "records", "review"],
        ]
    );
    seen.saw(format!(
        "{} commands, {} ms in all; {} writes announced",
        over.len(),
        over.iter().map(|(_, r)| r.took.as_millis()).sum::<u128>(),
        kinds.len()
    ));

    // 3. The Review tab's counts.
    let counts = seen.step("3. review_counts", || {
        rv::review_counts(&state, at("review:counts")).unwrap()
    });
    assert_eq!(
        (
            counts.entries,
            counts.records,
            counts.batches,
            counts.proposals,
            counts.total
        ),
        (1, 1, 1, 2, 5)
    );
    let waiting = queue(&state);
    let listed: Vec<(ReviewKind, &str)> = waiting
        .iter()
        .map(|i| (i.item.kind, i.item.id.as_str()))
        .collect();
    assert_eq!(
        listed,
        [
            (ReviewKind::Entry, "E-2"),
            (ReviewKind::Record, "I-1"),
            (ReviewKind::Batch, "1"),
            (ReviewKind::Proposal, "1"),
            (ReviewKind::Proposal, "2"),
        ]
    );
    seen.saw(format!("{} waiting: 1, 1, 1, 2", counts.total));

    // 4. The analyst decides, as A, R and E do in the Review tab.
    events.clear();
    let decided = [
        seen.step("4. accept the entry", || {
            rv::review_accept(&state, &review_item(ReviewKind::Entry, "E-2"), None).unwrap()
        }),
        seen.step("4. reject the batch", || {
            rv::review_reject(&state, &review_item(ReviewKind::Batch, "1")).unwrap()
        }),
        seen.step("4. accept and edit the title proposal", || {
            let edited = json!({ "title": ANALYST_TITLE }).to_string();
            rv::review_accept(
                &state,
                &review_item(ReviewKind::Proposal, "1"),
                Some(&edited),
            )
            .unwrap()
        }),
        seen.step("4. accept the link proposal", || {
            rv::review_accept(&state, &review_item(ReviewKind::Proposal, "2"), None).unwrap()
        }),
    ];
    let states: Vec<&str> = decided.iter().map(|d| d.state.as_str()).collect();
    assert_eq!(states, ["reviewed", "rejected", "accepted", "accepted"]);
    assert_eq!(
        events.named("case-changed").len(),
        4,
        "each decision is announced"
    );

    // 5. The final state: the IOC still waits; E-1 carries the analyst's
    // title and the agent's link; E-2 is reviewed, its row Malicious, still
    // the agent's; the batch's marks are gone.
    let final_state = seen.step("5. the final state", || agent_state(&state));
    assert_eq!(final_state, pinned_final_state());
    seen.saw("matches the pinned JSON".to_string());

    // 6. The same script, direct, on the copy with the app's case closed.
    case::case_close(&state).unwrap();
    assert_eq!(
        oxl_cli::bridge::read_discovery(&bridge.dir()).unwrap(),
        None
    );
    let direct = seen.step("6. the agent's script direct", || {
        agent_script(|args| bridge.run(exe, &copy, args))
    });
    assert_eq!(direct.len(), over.len());
    println!("\n| command, direct | ms | exit |");
    println!("|---|---:|---:|");
    for ((args, a), (_, b)) in over.iter().zip(&direct) {
        assert_eq!(b.err, "", "{args:?}");
        println!("| {} | {} | {} |", line(args), ms(b.took), b.code);
        assert_eq!(
            (a.code, scrubbed(&unwrapped(&a.out), &analyst)),
            (b.code, scrubbed(&unwrapped(&b.out), &analyst)),
            "{args:?}: the same answer either way"
        );
    }
    // Nothing went over the bridge.
    assert_eq!(
        oxl_app::activity::activity_list(&state, 500).len(),
        expected.len()
    );
    let direct_queue = oxl_engine::review_queue(
        &oxl_engine::Case::open_read_only(&copy).unwrap(),
        None,
        None,
        100,
        0,
    )
    .unwrap()
    .items;
    assert_eq!(
        scrubbed(&json!(direct_queue), &analyst),
        scrubbed(&json!(waiting), &analyst),
        "the same review items"
    );
    seen.saw(format!(
        "{} commands, {} ms in all; same answers, same 5 items",
        direct.len(),
        direct.iter().map(|(_, r)| r.took.as_millis()).sum::<u128>()
    ));
    seen.print("the agent over the bridge");
}

/// The final state of `the_agent_walkthrough_over_the_bridge`, as
/// `agent_state` reads it.
fn pinned_final_state() -> serde_json::Value {
    let minted = "<minted>";
    json!({
        "counts": { "entries": 0, "records": 1, "batches": 0, "proposals": 0, "total": 1 },
        "queue": [{
            "item": { "kind": "record", "id": "I-1" },
            "agent": AGENT,
            "at": minted, "at_shown": minted,
            "title": ADDRESS,
            "reason": oxl_fixtures::AGENT_IOC_REASON,
            "state": "unreviewed",
            "links_on_accept": [{
                "kind": "ioc", "record_id": 1, "entry_id": 1, "text": "IOC 203.0.113.7 ↔ E-1",
            }],
            "links_more": 0,
        }],
        "entries": [
            {
                "id": 1,
                "time": "2026-01-05T02:14:07.911000Z",
                "time_source": "typed",
                "needs_time": false,
                "title": ANALYST_TITLE,
                "description": "",
                "tactic": null,
                "technique_ids": [],
                "status": "reviewed",
                "created_by": "analyst:tester",
                "created_at": minted,
                "modified_by": "<analyst>",
                "modified_at": minted,
                "reviewed_by": "analyst:tester",
                "agent_added": false,
                "agent_reason": null,
                "evidence_rows": 0,
                "hosts": [],
                "time_shown": "2026-01-05 02:14:07.911000",
                "time_us": 1_767_579_247_911_000_i64,
                "links": [{ "kind": "ioc", "id": 1, "label": "ip 203.0.113.7" }],
                "mark": null,
            },
            {
                "id": 2,
                "time": "2026-01-05T02:14:07.911000Z",
                "time_source": "row",
                "needs_time": false,
                "title": "Security · 4624 · Successful logon · svc_backup",
                "description": "",
                "tactic": null,
                "technique_ids": [],
                "status": "reviewed",
                "created_by": AGENT,
                "created_at": minted,
                "modified_by": "<analyst>",
                "modified_at": minted,
                "reviewed_by": "<analyst>",
                "agent_added": true,
                "agent_reason": oxl_fixtures::AGENT_ENTRY_REASON,
                "evidence_rows": 1,
                "hosts": ["WS01"],
                "time_shown": "2026-01-05 02:14:07.911000",
                "time_us": 1_767_579_247_911_000_i64,
                "links": [{ "kind": "host", "id": 1, "label": "WS01" }],
                "mark": "malicious",
            },
        ],
        "records": [
            {
                "kind": "host",
                "id": 1,
                "name": "WS01",
                "role": "",
                "note": "",
                "status": "reviewed",
                "created_by": "analyst:tester",
                "created_at": minted,
                "modified_by": "analyst:tester",
                "modified_at": minted,
                "agent_added": false,
                "agent_reason": null,
                "deleted": false,
                "entries": 1,
                "first_seen": "2026-01-05T02:14:07.911000Z",
                "last_seen": "2026-01-05T02:14:07.911000Z",
                "first_seen_shown": "2026-01-05 02:14:07.911000",
                "last_seen_shown": "2026-01-05 02:14:07.911000",
            },
            {
                "kind": "ioc",
                "id": 1,
                "ioc_type": "ip",
                "value": ADDRESS,
                "tool": null,
                "attack_ids": [],
                "note": "",
                "status": "unreviewed",
                "created_by": AGENT,
                "created_at": minted,
                "modified_by": AGENT,
                "modified_at": minted,
                "agent_added": true,
                "agent_reason": oxl_fixtures::AGENT_IOC_REASON,
                "deleted": false,
                "entries": 1,
                "first_seen": "2026-01-05T02:14:07.911000Z",
                "last_seen": "2026-01-05T02:14:07.911000Z",
                "first_seen_shown": "2026-01-05 02:14:07.911000",
                "last_seen_shown": "2026-01-05 02:14:07.911000",
                "hosts_seen": [],
            },
        ],
        "proposals": [
            {
                "id": 1,
                "kind": "entry_edit",
                "target_kind": "entry",
                "target_id": "1",
                "before": { "title": oxl_fixtures::ANALYST_ENTRY_TITLE },
                "after": { "title": oxl_fixtures::PROPOSED_ENTRY_TITLE },
                "reason": oxl_fixtures::AGENT_EDIT_REASON,
                "created_by": AGENT,
                "created_at": minted,
                "created_at_shown": minted,
                "state": "accepted",
                "decided_by": "<analyst>",
                "decided_at": minted,
            },
            {
                "id": 2,
                "kind": "link_add",
                "target_kind": "entry",
                "target_id": "1",
                "before": { "kind": "ioc", "record_id": 1, "linked": false },
                "after": { "kind": "ioc", "record_id": 1, "linked": true },
                "reason": oxl_fixtures::AGENT_LINK_REASON,
                "created_by": AGENT,
                "created_at": minted,
                "created_at_shown": minted,
                "state": "accepted",
                "decided_by": "<analyst>",
                "decided_at": minted,
            },
        ],
        "batches": [{
            "id": 1,
            "kind": "mark",
            "created_by": AGENT,
            "created_at": minted,
            "created_at_shown": minted,
            "reason": oxl_fixtures::AGENT_BATCH_REASON,
            "rows": 3,
            "live_rows": 0,
            "state": "rejected",
        }],
        "batch_rows": [[]],
        "marks": [0, 1, 0],
    })
}

/// The rows `mark set` takes at once in the bridge timings: one agent
/// call's most (`AGENT_ROWS_PER_CALL`).
const TIMED_MARKS: usize = 1_000;

/// The agent's commands timed over the bridge and then direct, on a copy of
/// a real case: `overview`, `find <OXL_BRIDGE_FIND>`, `stack <relation> --by
/// <column>` and `mark set` of 1,000 rows (each run's marks cleared again
/// before the next). Each is a process of `OXL_BRIDGE_EXE` (default: the
/// `oxidelens` this test builds), one warm-up call then `RUNS` calls;
/// printed, not asserted.
///
/// Over the bridge, the case is held by an app state in this process that
/// serves the bridge exactly as the window's does, with no window: the same
/// `AppState`, listener, worker and write gate. It opens the case first,
/// which upgrades an older format in place (the analyst's write the agent's
/// own open would refuse). Direct runs follow, with the app's case closed.
///
/// ```text
/// OXL_BRIDGE_CASE=<copy of a case> [OXL_BRIDGE_EXE=<an oxidelens binary>]
///   [OXL_BRIDGE_FIND=<an address in the case>] [OXL_BRIDGE_STACK=evtxtriage_events.EventId] \
///   cargo test -p oxl-app --test walkthrough -- --ignored --nocapture real_case_bridge_timings
/// ```
///
/// It writes marks and batches to the case: give it a copy.
#[test]
#[ignore = "needs a copy of a real case in OXL_BRIDGE_CASE"]
fn real_case_bridge_timings() {
    let case_path = case_from_env("OXL_BRIDGE_CASE");
    let env = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
    let exe = env("OXL_BRIDGE_EXE").map_or_else(|| oxidelens_exe().to_path_buf(), PathBuf::from);
    let find = env("OXL_BRIDGE_FIND").unwrap_or_else(|| ADDRESS.to_string());
    let stack = env("OXL_BRIDGE_STACK").unwrap_or_else(|| "evtxtriage_events.EventId".to_string());
    let (relation, column) = stack
        .split_once('.')
        .expect("OXL_BRIDGE_STACK is <relation>.<column>");
    let bridge = BridgeDir::new();
    let (_events, state) = bridge.app();
    let from = oxl_engine::Case::open_read_only(&case_path)
        .unwrap()
        .format();
    let start = Instant::now();
    let summary = case::case_open(&state, &case_path).unwrap();
    println!(
        "\nclient {}\nopened by the app in {} ms: format {from} → {}",
        exe.display(),
        ms(start.elapsed()),
        summary.format
    );
    let rows = state
        .read("walk", "timing:rows", |c| {
            let st = grid(relation);
            let opts: PageOptions = serde_json::from_value(json!({})).unwrap();
            Ok(oxl_engine::page_view(c, &st, TIMED_MARKS as u32, 0, &opts)?.row_ids)
        })
        .unwrap();
    assert_eq!(rows.len(), TIMED_MARKS, "{relation} has {TIMED_MARKS} rows");
    let ids = rows
        .iter()
        .map(i64::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let ids_file = bridge.root.path().join("rows.txt");
    std::fs::write(&ids_file, &ids).unwrap();
    let ids_arg = format!("@{}", ids_file.display());

    let reads: Vec<(String, Vec<String>)> = vec![
        ("overview".into(), vec!["overview".into()]),
        (format!("find {find}"), vec!["find".into(), find.clone()]),
        (
            format!("stack {relation} --by {column}"),
            vec![
                "stack".into(),
                relation.into(),
                "--by".into(),
                column.into(),
            ],
        ),
    ];
    let run = |case: &Path, args: &[String]| {
        let mut full = vec!["--as", AGENT];
        full.extend(args.iter().map(String::as_str));
        let ran = bridge.run(&exe, case, &full);
        assert_eq!(ran.code, 0, "{args:?}: {} {}", ran.out, ran.err);
        ran
    };
    let set = vec![
        "mark".to_string(),
        "set".into(),
        "--rows".into(),
        ids_arg.clone(),
        "--reason".into(),
        "timing".into(),
    ];
    let clear = vec![
        "mark".to_string(),
        "clear".into(),
        "--rows".into(),
        ids_arg.clone(),
    ];
    let timings = |case: &Path, way: &str| {
        for (what, args) in &reads {
            let (ran, t) = timed(|| run(case, args));
            assert_eq!(ran.err, "", "{what} {way}");
            row(&format!("{what}, {way}"), t, "", "");
        }
        // Each call sets 1,000 marks: the last run's are cleared first, untimed.
        run(case, &set);
        let mut took = Vec::with_capacity(RUNS);
        for _ in 0..RUNS {
            run(case, &clear);
            let ran = run(case, &set);
            let done = unwrapped(&ran.out)["data"]["done"].as_u64();
            assert_eq!(done, Some(TIMED_MARKS as u64), "{}", ran.out);
            took.push(ran.took);
        }
        run(case, &clear);
        took.sort();
        row(
            &format!("mark set of {TIMED_MARKS} rows, {way}"),
            [took[0], took[RUNS / 2], took[RUNS - 1]],
            "",
            "",
        );
    };
    println!("| what | min ms | median ms | max ms | target | note |");
    println!("|---|---:|---:|---:|---|---|");
    timings(&case_path, "over the bridge");
    let forwarded = oxl_app::activity::activity_list(&state, 500).len();
    case::case_close(&state).unwrap();
    timings(&case_path, "direct");
    assert_eq!(
        oxl_app::activity::activity_list(&state, 500).len(),
        forwarded,
        "the direct runs went direct"
    );
    println!("{forwarded} requests went over the bridge");
}
