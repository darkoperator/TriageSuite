//! Agent mark batches (ruling S7): every agent `mark set` call is one batch
//! the analyst accepts, keeping the marks, or rejects, clearing those the
//! agent still holds. Only an analyst decides (rule 5).

mod common;

use common::{agent, analyst, loaded, n};
use oxl_engine::{
    batch_accept, batch_list, batch_reject, batch_rows, clear_suspicious, mark_set_with_reason,
    mark_suspicious, AgentBatch, BatchState, Case, EngineError, MAX_NOTE,
};

const REASON: &str = "4624 type 10 from 203.0.113.7";

/// The `k`th WS01 event row, by row id.
fn row(case: &Case, k: u32) -> i64 {
    n(
        case,
        &format!(
            "select _ox_row from evtxtriage_events where _triage_host = 'WS01' \
             order by _ox_row limit 1 offset {k}"
        ),
    )
}

/// The two-host case with three WS01 rows the agent has marked in one call,
/// with `REASON`; the rows, and the batch that call made.
fn agent_marked() -> (oxl_fixtures::TempDir, Case, [i64; 3], AgentBatch) {
    let (d, mut case) = loaded();
    let rows = [row(&case, 0), row(&case, 1), row(&case, 2)];
    let out = mark_set_with_reason(&mut case, &rows, Some(REASON), &agent()).unwrap();
    assert!(out.iter().all(|o| o.done), "{out:?}");
    let batch = only_batch(&case);
    (d, case, rows, batch)
}

fn only_batch(case: &Case) -> AgentBatch {
    let listed = batch_list(case, None, 100, 0).unwrap();
    assert_eq!(listed.items.len(), 1, "{listed:?}");
    listed.items.into_iter().next().unwrap()
}

fn batch(case: &Case, id: i64) -> AgentBatch {
    batch_list(case, None, 1000, 0)
        .unwrap()
        .items
        .into_iter()
        .find(|b| b.id == id)
        .unwrap_or_else(|| panic!("no batch {id}"))
}

fn text(case: &Case, sql: &str) -> Option<String> {
    case.scalar_text(sql)
        .unwrap_or_else(|e| panic!("{sql}: {e}"))
}

/// The `batch_id` in the `side` JSON (`before_json` or `after_json`) of
/// the latest history row of `action` on `row`'s mark.
fn history_batch(case: &Case, action: &str, row: i64, side: &str) -> Option<String> {
    text(
        case,
        &format!(
            "select json_extract_string({side}, '$.batch_id') from ox.history \
             where target_kind = 'row_mark' and action = '{action}' and target_id = '{row}' \
             order by id desc limit 1"
        ),
    )
}

fn marked_by(case: &Case, row: i64) -> Option<String> {
    text(
        case,
        &format!("select any_value(marked_by) from ox.row_mark where row_id = {row}"),
    )
}

#[test]
fn an_agent_mark_call_is_one_batch() {
    let (_d, mut case, rows, b) = agent_marked();
    assert_eq!(b.kind, "mark");
    assert_eq!(b.created_by, "agent:claude");
    assert_eq!(b.reason.as_deref(), Some(REASON));
    assert_eq!((b.rows, b.live_rows), (3, 3));
    assert_eq!(b.state, BatchState::Open);
    assert!(!b.created_at_shown.is_empty());

    // The three marks carry its id, and it lists them.
    let carried = n(
        &case,
        &format!("select count(*) from ox.row_mark where batch_id = {}", b.id),
    );
    assert_eq!(carried, 3);
    let listed = batch_rows(&case, b.id, 100, 0).unwrap();
    let mut want = rows.to_vec();
    want.sort_unstable();
    assert_eq!(listed.items, want);
    assert!(!listed.truncated);

    // The batch's creation is in history, as the agent's.
    let created = n(
        &case,
        &format!(
            "select count(*) from ox.history where target_kind = 'agent_batch' \
             and target_id = '{}' and action = 'batch_create' and \"by\" = 'agent:claude'",
            b.id
        ),
    );
    assert_eq!(created, 1);

    // An analyst's mark call makes no batch, and its mark has none.
    let other = row(&case, 3);
    assert!(mark_suspicious(&mut case, &[other], &analyst()).unwrap()[0].done);
    assert_eq!(only_batch(&case).id, b.id);
    let unbatched = n(
        &case,
        &format!("select count(*) from ox.row_mark where row_id = {other} and batch_id is null"),
    );
    assert_eq!(unbatched, 1);
}

/// Ruling R4-2: an agent call that marks nothing (here, every row it names
/// is already marked) writes no batch, because there is nothing to review.
#[test]
fn a_call_that_marks_nothing_writes_no_batch_as_there_is_nothing_to_review() {
    let (_d, mut case, rows, b) = agent_marked();
    let history = n(&case, "select count(*) from ox.history");
    let again = mark_set_with_reason(&mut case, &rows, Some(REASON), &agent()).unwrap();
    assert!(again.iter().all(|o| !o.done), "{again:?}");
    assert_eq!(only_batch(&case).id, b.id);
    assert_eq!(n(&case, "select count(*) from ox.history"), history);
}

#[test]
fn accepting_keeps_the_marks_and_the_label() {
    let (_d, mut case, rows, b) = agent_marked();
    let accepted = batch_accept(&mut case, b.id, &analyst()).unwrap();
    assert_eq!(accepted.state, BatchState::Accepted);
    assert_eq!((accepted.rows, accepted.live_rows), (3, 3));
    for r in rows {
        assert_eq!(marked_by(&case, r).as_deref(), Some("agent:claude"), "{r}");
    }
    let decided = text(
        &case,
        &format!(
            "select decided_by || ' ' || state from ox.agent_batch where id = {}",
            b.id
        ),
    );
    assert_eq!(decided.as_deref(), Some("analyst:tester accepted"));
    let history = n(
        &case,
        &format!(
            "select count(*) from ox.history where target_kind = 'agent_batch' \
             and target_id = '{}' and action = 'batch_accept' and \"by\" = 'analyst:tester'",
            b.id
        ),
    );
    assert_eq!(history, 1);
    assert_eq!(
        batch_list(&case, Some(BatchState::Open), 100, 0)
            .unwrap()
            .items
            .len(),
        0
    );
    assert_eq!(
        batch_list(&case, Some(BatchState::Accepted), 100, 0)
            .unwrap()
            .items
            .len(),
        1
    );
}

#[test]
fn rejecting_clears_only_the_batch_marks_the_agent_still_holds() {
    let (_d, mut case, rows, b) = agent_marked();
    // The analyst takes one over with S: it is theirs now, of no batch.
    assert!(mark_suspicious(&mut case, &rows[..1], &analyst()).unwrap()[0].done);
    assert_eq!(batch(&case, b.id).live_rows, 2);
    // The take-over's history keeps the batch the agent's mark was in; the
    // analyst's mark has none.
    let id = b.id.to_string();
    assert_eq!(
        history_batch(&case, "mark_take_over", rows[0], "before_json").as_deref(),
        Some(id.as_str())
    );
    assert_eq!(
        history_batch(&case, "mark_take_over", rows[0], "after_json"),
        None
    );
    assert_eq!(
        history_batch(&case, "mark_set", rows[0], "after_json").as_deref(),
        Some(id.as_str())
    );

    let rejected = batch_reject(&mut case, b.id, &analyst()).unwrap();
    assert_eq!(rejected.state, BatchState::Rejected);
    assert_eq!((rejected.rows, rejected.live_rows), (3, 0));
    assert_eq!(marked_by(&case, rows[0]).as_deref(), Some("analyst:tester"));
    assert_eq!(marked_by(&case, rows[1]), None);
    assert_eq!(marked_by(&case, rows[2]), None);

    // One transaction: every history row of the reject has one `at`.
    let at = text(
        &case,
        "select \"at\" from ox.history where action = 'batch_reject'",
    )
    .unwrap();
    let of_reject = |filter: &str| {
        n(
            &case,
            &format!(
                "select count(*) from ox.history where \"at\" = '{at}' \
                 and \"by\" = 'analyst:tester' and {filter}"
            ),
        )
    };
    assert_eq!(of_reject("true"), 3);
    assert_eq!(
        of_reject("target_kind = 'row_mark' and action = 'mark_clear'"),
        2
    );
    assert_eq!(
        of_reject(&format!(
            "target_kind = 'agent_batch' and target_id = '{}'",
            b.id
        )),
        1
    );
    let cleared = n(
        &case,
        &format!(
            "select count(*) from ox.history where \"at\" = '{at}' and action = 'mark_clear' \
             and target_id in ('{}', '{}')",
            rows[1], rows[2]
        ),
    );
    assert_eq!(cleared, 2);
}

#[test]
fn an_agent_cannot_decide_a_batch() {
    let (_d, mut case, _rows, b) = agent_marked();
    let before = n(&case, "select count(*) from ox.history");
    for (what, result) in [
        ("accept", batch_accept(&mut case, b.id, &agent())),
        ("reject", batch_reject(&mut case, b.id, &agent())),
    ] {
        let e = result.unwrap_err();
        assert_eq!(e.code(), "refused", "{what}: {e}");
        assert!(e.to_string().contains("rule 5"), "{what}: {e}");
    }
    assert_eq!(n(&case, "select count(*) from ox.history"), before);
    let now = batch(&case, b.id);
    assert_eq!((now.state, now.live_rows), (BatchState::Open, 3));
}

#[test]
fn live_rows_follows_the_agents_own_clears() {
    let (_d, mut case, rows, b) = agent_marked();
    assert!(clear_suspicious(&mut case, &rows[..1], &agent()).unwrap()[0].done);
    let now = batch(&case, b.id);
    assert_eq!((now.rows, now.live_rows), (3, 2));
    assert_eq!(now.state, BatchState::Open);
    assert_eq!(batch_rows(&case, b.id, 100, 0).unwrap().items.len(), 2);
    // The clear's history records the mark as it was, in its batch.
    assert_eq!(
        history_batch(&case, "mark_clear", rows[0], "before_json"),
        Some(b.id.to_string())
    );
}

#[test]
fn a_decided_batch_is_not_decided_again() {
    let (_d, mut case) = loaded();
    // Three one-row calls, then the batch of three: batch 4.
    for k in 0..3 {
        let r = row(&case, k);
        mark_set_with_reason(&mut case, &[r], None, &agent()).unwrap();
    }
    let rows = [row(&case, 3), row(&case, 4), row(&case, 5)];
    mark_set_with_reason(&mut case, &rows, Some(REASON), &agent()).unwrap();
    assert_eq!(batch(&case, 4).rows, 3);

    batch_accept(&mut case, 4, &analyst()).unwrap();
    let before = n(&case, "select count(*) from ox.history");
    for result in [
        batch_accept(&mut case, 4, &analyst()),
        batch_reject(&mut case, 4, &analyst()),
    ] {
        let e = result.unwrap_err();
        assert_eq!(e.code(), "invalid", "{e}");
        assert!(e.to_string().contains("batch 4 is already accepted"), "{e}");
    }
    batch_reject(&mut case, 1, &analyst()).unwrap();
    let e = batch_accept(&mut case, 1, &analyst()).unwrap_err();
    assert!(e.to_string().contains("batch 1 is already rejected"), "{e}");
    assert_eq!(n(&case, "select count(*) from ox.history"), before + 2);

    let e = batch_accept(&mut case, 99, &analyst()).unwrap_err();
    assert_eq!(e.code(), "not_found", "{e}");
}

#[test]
fn a_reason_is_one_to_max_note_characters_without_control_characters() {
    let (_d, mut case) = loaded();
    let r = row(&case, 0);
    let long = "x".repeat(MAX_NOTE + 1);
    for bad in ["", long.as_str(), "a\u{1b}b", "a\rb", "a\0b"] {
        let e = mark_set_with_reason(&mut case, &[r], Some(bad), &agent()).unwrap_err();
        assert!(matches!(e, EngineError::Invalid(_)), "{bad:?}: {e}");
    }
    assert_eq!(n(&case, "select count(*) from ox.row_mark"), 0);
    assert_eq!(batch_list(&case, None, 100, 0).unwrap().items.len(), 0);

    let fine = format!("line one\n\tline two {}", "y".repeat(MAX_NOTE - 19));
    assert_eq!(fine.chars().count(), MAX_NOTE);
    mark_set_with_reason(&mut case, &[r], Some(&fine), &agent()).unwrap();
    assert_eq!(only_batch(&case).reason.as_deref(), Some(fine.as_str()));
}
