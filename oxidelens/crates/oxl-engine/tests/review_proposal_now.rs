//! Review fix F2 (second pass): a delete or merge proposal goes stale on an
//! analyst's edit even when every write carries the same time.
//! `OXIDELENS_NOW` pins the clock, but the variable is process-wide, so
//! these checks have a binary of their own.

mod common;

use common::{agent, analyst, loaded};
use oxl_engine::{
    delete_entry, delete_record, edit_entry, entry, ioc_record, merge_records, new_entry,
    proposal_accept, proposal_reject, proposal_show, upsert_ioc, Case, EntryEdit, IocSpec, IocType,
    Outcome, Proposal, ProposalState, RecordKind,
};

const PINNED: &str = "2026-02-03T04:05:06.123456Z";

fn titled(title: &str) -> EntryEdit {
    EntryEdit {
        title: Some(title.to_string()),
        ..EntryEdit::default()
    }
}

fn ioc(case: &mut Case, id: Option<i64>, value: &str, note: &str, analyst_owns: bool) -> i64 {
    let spec = IocSpec {
        id,
        ioc_type: IocType::Ip,
        value: value.to_string(),
        tool: None,
        attack_ids: Vec::new(),
        note: note.to_string(),
    };
    let actor = if analyst_owns { analyst() } else { agent() };
    upsert_ioc(case, &spec, &actor, None)
        .and_then(Outcome::applied)
        .unwrap()
        .id
}

fn proposed<T: std::fmt::Debug>(outcome: oxl_engine::Result<Outcome<T>>) -> Proposal {
    match outcome.unwrap() {
        Outcome::Proposed(p) => p,
        Outcome::Applied(t) => panic!("applied, not proposed: {t:?}"),
    }
}

/// Accept is refused naming `item`, the proposal is stale, and reject
/// still works.
fn assert_stale(case: &mut Case, p: &Proposal, item: &str) {
    let err = proposal_accept(case, p.id, None, &analyst()).unwrap_err();
    assert_eq!(err.code(), "refused", "{err}");
    let why = err.to_string();
    assert!(
        why.contains(&format!("{item} changed since this was proposed")),
        "{why}"
    );
    assert_eq!(
        proposal_show(case, p.id).unwrap().state,
        ProposalState::Stale
    );
    let rejected = proposal_reject(case, p.id, &analyst()).unwrap();
    assert_eq!(rejected.state, ProposalState::Rejected);
}

#[test]
fn with_the_clock_pinned_an_edit_still_makes_a_delete_or_merge_stale() {
    std::env::set_var("OXIDELENS_NOW", PINNED);
    let (_d, mut case) = loaded();

    // An entry delete, then the analyst's edit, all at one instant.
    let e1 = new_entry(&mut case, &titled("RDP logon on WS01"), &analyst(), None)
        .unwrap()
        .id;
    let p = proposed(delete_entry(&mut case, e1, &agent(), None));
    edit_entry(&mut case, e1, &titled("Revised"), &analyst(), None)
        .and_then(Outcome::applied)
        .unwrap();
    let e = entry(&case, e1).unwrap();
    assert_eq!(e.modified_at, PINNED, "the edit kept the same time");
    assert_stale(&mut case, &p, &format!("E-{e1}"));
    assert_eq!(entry(&case, e1).unwrap().title, "Revised");

    // A record delete, then an edit of its note.
    let theirs = ioc(&mut case, None, "198.51.100.5", "proxy", true);
    let p = proposed(delete_record(
        &mut case,
        RecordKind::Ioc,
        theirs,
        &agent(),
        None,
    ));
    ioc(&mut case, Some(theirs), "198.51.100.5", "revised", true);
    assert_stale(&mut case, &p, &format!("I-{theirs}"));
    assert!(!ioc_record(&case, theirs).unwrap().deleted);

    // A merge, then an edit of the record merged into.
    let mine = ioc(&mut case, None, "203.0.113.7", "agent's", false);
    let p = proposed(merge_records(
        &mut case,
        RecordKind::Ioc,
        mine,
        theirs,
        &agent(),
        None,
    ));
    ioc(
        &mut case,
        Some(theirs),
        "198.51.100.5",
        "revised again",
        true,
    );
    assert_stale(&mut case, &p, &format!("I-{theirs}"));
    assert!(!ioc_record(&case, mine).unwrap().deleted);

    // A merge, then an edit of the record merged away.
    let p = proposed(merge_records(
        &mut case,
        RecordKind::Ioc,
        mine,
        theirs,
        &agent(),
        None,
    ));
    ioc(&mut case, Some(mine), "203.0.113.7", "the analyst's", true);
    assert_stale(&mut case, &p, &format!("I-{mine}"));
    assert!(!ioc_record(&case, mine).unwrap().deleted);
    assert_eq!(ioc_record(&case, mine).unwrap().modified_at, PINNED);
}
