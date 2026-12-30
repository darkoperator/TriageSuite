//! The review commands over the open case (rulings S6–S8): the queue, its
//! counts, a proposal, a batch's rows and the merged lists of an entry's and
//! a batch's rows are reads under the window's query id and slot; accepting
//! and rejecting are writes under the app's analyst, after which the window
//! hears `case-changed` with what a decision can touch, the same kinds the
//! CLI's `review accept` and `review reject` tell it over the bridge.
//!
//! The case is `oxl_fixtures::agent_case`: five items, oldest first, an
//! entry `E-2`, an IOC `I-1`, mark batch 1 and proposals 1 and 2.

mod common;

use common::{state, Recorder};
use oxl_app::cmd::{case, record, review as rv, row, At};
use oxl_app::state::AppState;
use oxl_engine::{MergedSource, ProposalKind, ProposalState, ReviewKind, ReviewRef};
use serde_json::json;
use std::sync::Arc;

/// What a decision tells the window it touched.
const DECIDED: [&str; 4] = ["entries", "marks", "records", "review"];

struct Open {
    events: Arc<Recorder>,
    state: Arc<AppState>,
    _dir: oxl_fixtures::TempDir,
}

/// `agent_case`, made by the engine, then opened in a new app state.
fn open() -> Open {
    open_with(|_| {})
}

/// `agent_case` with `more` done to it by the engine, then opened in a new
/// app state.
fn open_with(more: impl FnOnce(&mut oxl_engine::Case)) -> Open {
    let dir = oxl_fixtures::tempdir().unwrap();
    let path = dir.path().join("t.case.duckdb");
    let mut made = oxl_fixtures::agent_case(dir.path());
    more(&mut made);
    drop(made);
    let (events, state) = state();
    case::case_open(&state, &path).unwrap();
    events.clear();
    Open {
        _dir: dir,
        events,
        state,
    }
}

/// The counts as `(entries, records, batches, proposals, total)`, checked
/// against the queue's own items of each kind.
fn counts(o: &Open) -> (u64, u64, u64, u64, u64) {
    let c = rv::review_counts(&o.state, at("review:counts")).unwrap();
    let page = rv::review_queue(&o.state, at("review"), None, None, 1000, 0).unwrap();
    let of = |kind: ReviewKind| page.items.iter().filter(|i| i.item.kind == kind).count() as u64;
    let listed = (
        of(ReviewKind::Entry),
        of(ReviewKind::Record),
        of(ReviewKind::Batch),
        of(ReviewKind::Proposal),
        page.items.len() as u64,
    );
    let counted = (c.entries, c.records, c.batches, c.proposals, c.total);
    assert_eq!(counted, listed, "the counts are the queue's");
    counted
}

fn at(slot: &str) -> At<'_> {
    At::new("q", slot)
}

fn item(kind: ReviewKind, id: &str) -> ReviewRef {
    ReviewRef {
        kind,
        id: id.to_string(),
    }
}

/// The `case-changed` kinds the window heard, in order.
fn changed(events: &Recorder) -> Vec<Vec<String>> {
    events
        .named("case-changed")
        .into_iter()
        .map(|p| serde_json::from_value(p["kinds"].clone()).unwrap())
        .collect()
}

#[test]
fn the_queue_lists_the_agents_items_oldest_first_with_their_counts() {
    let o = open();
    let page = rv::review_queue(&o.state, at("review"), None, None, 100, 0).unwrap();
    assert!(!page.truncated);
    let listed: Vec<(ReviewKind, &str)> = page
        .items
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
    assert!(page.items.iter().all(|i| i.agent == "agent:claude"));
    assert_eq!(
        page.items[0].reason.as_deref(),
        Some(oxl_fixtures::AGENT_ENTRY_REASON)
    );

    let counts = rv::review_counts(&o.state, at("review:counts")).unwrap();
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

    // Filtered by kind and by agent, by name or by label, and paged.
    let proposals = rv::review_queue(
        &o.state,
        at("review"),
        Some(ReviewKind::Proposal),
        None,
        100,
        0,
    )
    .unwrap();
    assert_eq!(proposals.items.len(), 2);
    for agent in ["claude", "agent:claude"] {
        let mine = rv::review_queue(&o.state, at("review"), None, Some(agent), 100, 0).unwrap();
        assert_eq!(mine.items.len(), 5, "{agent}");
    }
    let other = rv::review_queue(&o.state, at("review"), None, Some("other"), 100, 0).unwrap();
    assert!(other.items.is_empty());
    let page = rv::review_queue(&o.state, at("review"), None, None, 2, 2).unwrap();
    assert!(page.truncated);
    assert_eq!(page.items[0].item, item(ReviewKind::Batch, "1"));

    // The engine's refusals, as the window's codes.
    let bad = rv::review_queue(&o.state, at("review"), None, Some("not a name!"), 100, 0);
    assert_eq!(bad.unwrap_err().code, "invalid");
    let none = rv::review_queue(&o.state, at("review"), None, None, 0, 0);
    assert_eq!(none.unwrap_err().code, "invalid");
    // Reads only: the window heard nothing.
    assert!(o.events.named("case-changed").is_empty());
}

#[test]
fn a_proposal_a_batchs_rows_and_their_merged_lists_are_reads() {
    let o = open();
    let edit = rv::proposal_show(&o.state, at("review:proposal"), 1).unwrap();
    assert_eq!(edit.kind, ProposalKind::EntryEdit);
    assert_eq!(edit.state, ProposalState::Open);
    assert_eq!(edit.target_id, "1");
    assert_eq!(
        edit.after,
        json!({ "title": oxl_fixtures::PROPOSED_ENTRY_TITLE })
    );
    let missing = rv::proposal_show(&o.state, at("review:proposal"), 99);
    assert_eq!(missing.unwrap_err().code, "not_found");

    let rows = rv::batch_rows(&o.state, at("review:batch"), 1, 100, 0).unwrap();
    assert_eq!(rows.items.len(), 3);
    assert!(!rows.truncated);
    let first = rv::batch_rows(&o.state, at("review:batch"), 1, 2, 0).unwrap();
    assert_eq!(first.items, rows.items[..2]);
    assert!(first.truncated);
    let missing = rv::batch_rows(&o.state, at("review:batch"), 99, 10, 0);
    assert_eq!(missing.unwrap_err().code, "not_found");

    // *Open rows* on a batch and on an entry: the merged list across
    // relations, as `merged_page` reads any other source.
    let batch = MergedSource::Batch { id: 1 };
    let merged = row::merged_page(&o.state, at("merged"), &batch, 100, 0, "UTC").unwrap();
    let mut ids: Vec<i64> = merged.items.iter().map(|v| v.row.row_id).collect();
    ids.sort_unstable();
    assert_eq!(ids, rows.items);
    let entry = MergedSource::Entry { id: 2 };
    let merged = row::merged_page(&o.state, at("merged"), &entry, 100, 0, "UTC").unwrap();
    assert_eq!(merged.items.len(), 1);
    assert!(o.events.named("case-changed").is_empty());
}

#[test]
fn a_decision_is_a_write_that_tells_the_window_what_it_can_touch() {
    let o = open();
    let accepted = rv::review_accept(&o.state, &item(ReviewKind::Entry, "E-2"), None).unwrap();
    assert_eq!(accepted.state, "reviewed");
    let rejected = rv::review_reject(&o.state, &item(ReviewKind::Batch, "1")).unwrap();
    assert_eq!(rejected.state, "rejected");
    // The batch's marks are cleared with it.
    let rows = rv::batch_rows(&o.state, at("review:batch"), 1, 100, 0).unwrap();
    assert!(rows.items.is_empty());
    assert_eq!(
        changed(&o.events),
        vec![DECIDED.map(String::from).to_vec(); 2]
    );

    let counts = rv::review_counts(&o.state, at("review:counts")).unwrap();
    assert_eq!((counts.batches, counts.entries, counts.total), (0, 0, 3));

    // Deciding again is the engine's refusal, and the window hears nothing.
    o.events.clear();
    let again = rv::review_accept(&o.state, &item(ReviewKind::Entry, "E-2"), None);
    assert_eq!(again.unwrap_err().code, "invalid");
    let again = rv::review_reject(&o.state, &item(ReviewKind::Batch, "1"));
    assert_eq!(again.unwrap_err().code, "invalid");
    assert!(changed(&o.events).is_empty());
}

/// Each count is its own kind's: with one more agent IOC and two more mark
/// batches, then the entry rejected and a proposal accepted, every count
/// differs from every other.
#[test]
fn each_count_counts_its_own_kind() {
    let o = open_with(|c| {
        let agent = oxl_engine::Actor::Agent("claude".into());
        oxl_engine::upsert_ioc(
            c,
            &oxl_engine::IocSpec {
                id: None,
                ioc_type: oxl_engine::IocType::Ip,
                value: "198.51.100.9".to_string(),
                tool: None,
                attack_ids: Vec::new(),
                note: String::new(),
            },
            &agent,
            None,
        )
        .and_then(oxl_engine::Outcome::applied)
        .unwrap();
        // SRV01's first two event rows, as the grid pages them (the
        // engine's read, filtered by host): one agent mark call on each.
        let srv01: oxl_engine::GridState = serde_json::from_value(json!({
            "relation": "evtxtriage_events",
            "hosts": ["SRV01"],
        }))
        .unwrap();
        let options: oxl_engine::PageOptions = serde_json::from_value(json!({})).unwrap();
        let rows = oxl_engine::page_view(c, &srv01, 2, 0, &options)
            .unwrap()
            .row_ids;
        assert_eq!(rows.len(), 2, "SRV01 has two rows to mark");
        for row in rows {
            let marked = oxl_engine::mark_set_with_reason(c, &[row], None, &agent).unwrap();
            assert!(marked.iter().all(|m| m.done), "{marked:?}");
        }
    });
    assert_eq!(counts(&o), (1, 2, 3, 2, 8));
    rv::review_reject(&o.state, &item(ReviewKind::Entry, "E-2")).unwrap();
    rv::review_accept(&o.state, &item(ReviewKind::Proposal, "1"), None).unwrap();
    assert_eq!(counts(&o), (0, 2, 3, 1, 6));
    rv::review_accept(&o.state, &item(ReviewKind::Batch, "1"), None).unwrap();
    rv::review_reject(&o.state, &item(ReviewKind::Record, "I-1")).unwrap();
    rv::review_reject(&o.state, &item(ReviewKind::Proposal, "2")).unwrap();
    assert_eq!(counts(&o), (0, 1, 2, 0, 3));
}

/// The analyst's edited values are bounded before they are parsed, at the
/// CLI's own `--edited` limit: exactly the limit is taken, one byte more is
/// `invalid`, and nothing is written or announced.
#[test]
fn edited_values_are_bounded_before_they_are_parsed() {
    let max = oxl_cli::MAX_EDITED_BYTES;
    let padded = |len: usize| {
        let mut text = r#"{"title":"Edited title"}"#.to_string();
        text.push_str(&" ".repeat(len - text.len()));
        text
    };
    let proposal = item(ReviewKind::Proposal, "1");

    let o = open();
    let over = rv::review_accept(&o.state, &proposal, Some(&padded(max + 1))).unwrap_err();
    assert_eq!(over.code, "invalid");
    assert!(over.message.contains(&max.to_string()), "{}", over.message);
    assert!(changed(&o.events).is_empty());
    let shown = rv::proposal_show(&o.state, at("review:proposal"), 1).unwrap();
    assert_eq!(shown.state, ProposalState::Open);
    let entry = record::entry_get(&o.state, at("entry"), 1).unwrap();
    assert_eq!(entry.title, oxl_fixtures::ANALYST_ENTRY_TITLE);

    let bad = rv::review_accept(&o.state, &proposal, Some("{"));
    assert_eq!(bad.unwrap_err().code, "invalid");
    assert!(changed(&o.events).is_empty());

    let done = rv::review_accept(&o.state, &proposal, Some(&padded(max))).unwrap();
    assert_eq!(done.state, "accepted");
    let entry = record::entry_get(&o.state, at("entry"), 1).unwrap();
    assert_eq!(entry.title, "Edited title");
    assert_eq!(changed(&o.events), vec![DECIDED.map(String::from).to_vec()]);
}

#[test]
fn accept_and_edit_applies_the_analysts_values() {
    let o = open();
    let edited = json!({ "title": "RDP logon on WS01, checked" }).to_string();
    let done =
        rv::review_accept(&o.state, &item(ReviewKind::Proposal, "1"), Some(&edited)).unwrap();
    assert_eq!(done.state, "accepted");
    let entry = record::entry_get(&o.state, at("entry"), 1).unwrap();
    assert_eq!(entry.title, "RDP logon on WS01, checked");
    let shown = rv::proposal_show(&o.state, at("review:proposal"), 1).unwrap();
    assert_eq!(shown.state, ProposalState::Accepted);
    // The stored proposal keeps the agent's words.
    assert_eq!(
        shown.after,
        json!({ "title": oxl_fixtures::PROPOSED_ENTRY_TITLE })
    );

    // Edited values are for a proposal only.
    let wrong = rv::review_accept(&o.state, &item(ReviewKind::Record, "I-1"), Some(&edited));
    assert_eq!(wrong.unwrap_err().code, "invalid");
}

/// A stale proposal's accept is refused, and the refusal keeps the
/// proposal's new `stale` state and its history: that is a write, so the
/// window hears `case-changed` with what a decision touches, and the queue
/// shows the proposal stale.
#[test]
fn a_stale_accept_is_refused_and_announced_as_the_write_it_kept() {
    let o = open();
    let edit = record::EntryChanges {
        title: Some("The analyst's own title".to_string()),
        description: None,
        time: None,
        tactic: None,
        technique_ids: None,
    };
    record::entry_edit(&o.state, 1, &edit).unwrap();
    o.events.clear();
    let refused = rv::review_accept(&o.state, &item(ReviewKind::Proposal, "1"), None).unwrap_err();
    assert_eq!(refused.code, "refused");
    assert!(
        refused
            .message
            .contains("E-1 changed since this was proposed"),
        "{}",
        refused.message
    );
    assert_eq!(changed(&o.events), vec![DECIDED.map(String::from).to_vec()]);
    let shown = rv::proposal_show(&o.state, at("review:proposal"), 1).unwrap();
    assert_eq!(shown.state, ProposalState::Stale);

    // Refused again, now with nothing written: the window hears nothing.
    o.events.clear();
    let again = rv::review_accept(&o.state, &item(ReviewKind::Proposal, "1"), None);
    assert_eq!(again.unwrap_err().code, "refused");
    assert!(changed(&o.events).is_empty());
}

/// The window's decision and the CLI's over the bridge tell the window the
/// same kinds (ruling S4): the CLI's own table (`kinds.rs`), not a copy.
#[test]
fn a_decision_names_the_kinds_the_cli_names() {
    for command in ["review accept", "review reject"] {
        assert_eq!(oxl_cli::write_kinds(command), Some(rv::DECIDE), "{command}");
    }
}

#[test]
fn with_no_case_open_every_review_command_answers_no_case() {
    let (_events, state) = state();
    let e = item(ReviewKind::Entry, "E-1");
    let codes = [
        rv::review_queue(&state, at("r"), None, None, 10, 0).map(|_| ()),
        rv::review_counts(&state, at("r")).map(|_| ()),
        rv::proposal_show(&state, at("r"), 1).map(|_| ()),
        rv::batch_rows(&state, at("r"), 1, 10, 0).map(|_| ()),
        rv::review_accept(&state, &e, None).map(|_| ()),
        rv::review_reject(&state, &e).map(|_| ()),
    ];
    for code in codes {
        assert_eq!(code.unwrap_err().code, "no_case");
    }
}
