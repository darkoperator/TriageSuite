//! Proposals (ruling S6): an agent's change to an item it may not change
//! (an analyst's entry, a reviewed record) is stored for the analyst to
//! accept or reject, shown before → after, instead of refused. Accept
//! re-checks the target first (Review Focus 3); only an analyst decides
//! (rule 5); only the proposing agent withdraws.

mod common;

use common::{agent, analyst, loaded, n};
use oxl_engine::{
    attach_rows, delete_entry, delete_record, detach_row, edit_entry, entry, evidence, ioc_record,
    link, merge_records, new_entry, proposal_accept, proposal_list, proposal_reject, proposal_show,
    proposal_withdraw, remove_source, set_entry_status, set_record_status, unlink, upsert_ioc,
    Actor, Case, EntryEdit, EntryStatus, IocSpec, IocType, Outcome, Proposal, ProposalKind,
    ProposalState, RecordKind, RecordStatus,
};
use serde_json::json;

const REASON: &str = "the logon came from 203.0.113.7, not from inside";
const OLD_TITLE: &str = "RDP logon on WS01";
const NEW_TITLE: &str = "RDP logon on WS01 from 203.0.113.7";

/// The setup every test here starts from, on the two-host run (ruling
/// R-P1: `agent_case` is completed in Task 6).
struct Setup {
    _dir: tempfile::TempDir,
    case: Case,
    /// `E-1`, the analyst's, reviewed, titled `OLD_TITLE`.
    e1: i64,
    /// A WS01 row, evidence on nothing.
    row: i64,
    /// The agent's own unreviewed IOC `203.0.113.7`.
    agent_ioc: i64,
    /// The analyst's IOC `198.51.100.5` (reviewed from the start).
    analyst_ioc: i64,
}

fn setup() -> Setup {
    let (dir, mut case) = loaded();
    let e1 = new_entry(
        &mut case,
        &EntryEdit {
            title: Some(OLD_TITLE.to_string()),
            time: Some(Some("2024-03-01T10:00:00Z".to_string())),
            ..EntryEdit::default()
        },
        &analyst(),
    )
    .unwrap()
    .id;
    assert_eq!(e1, 1, "the first entry is E-1");
    set_entry_status(&mut case, e1, EntryStatus::Reviewed, &analyst()).unwrap();
    let row = n(
        &case,
        "select _ox_row from evtxtriage_events where _triage_host = 'WS01' \
         order by _ox_row limit 1",
    );
    let agent_ioc = add_ioc(&mut case, "203.0.113.7", &agent());
    let analyst_ioc = add_ioc(&mut case, "198.51.100.5", &analyst());
    Setup {
        _dir: dir,
        case,
        e1,
        row,
        agent_ioc,
        analyst_ioc,
    }
}

fn add_ioc(case: &mut Case, value: &str, actor: &Actor) -> i64 {
    let spec = IocSpec {
        id: None,
        ioc_type: IocType::Ip,
        value: value.to_string(),
        tool: None,
        attack_ids: Vec::new(),
        note: "seen in the proxy log".to_string(),
    };
    upsert_ioc(case, &spec, actor, None)
        .and_then(Outcome::applied)
        .unwrap()
        .id
}

fn titled(title: &str) -> EntryEdit {
    EntryEdit {
        title: Some(title.to_string()),
        ..EntryEdit::default()
    }
}

/// The proposal `outcome` carries; a panic for a change that was applied.
fn proposed<T: std::fmt::Debug>(outcome: oxl_engine::Result<Outcome<T>>) -> Proposal {
    match outcome.unwrap() {
        Outcome::Proposed(p) => p,
        Outcome::Applied(t) => panic!("applied, not proposed: {t:?}"),
    }
}

fn code<T>(result: oxl_engine::Result<T>) -> (&'static str, String) {
    match result {
        Ok(_) => ("ok", String::new()),
        Err(e) => (e.code(), e.to_string()),
    }
}

/// Every proposal of the case, oldest first.
fn all_proposals(case: &Case) -> Vec<Proposal> {
    proposal_list(case, None, None, 1000, 0).unwrap().items
}

/// History rows of `target_kind` `target_id`.
fn history_count(case: &Case, target_kind: &str, target_id: &str) -> i64 {
    n(
        case,
        &format!(
            "select count(*) from ox.history where target_kind = '{target_kind}' \
             and target_id = '{target_id}'"
        ),
    )
}

#[test]
fn an_agent_edit_of_an_analyst_entry_is_a_proposal() {
    let mut s = setup();
    let entry_history = history_count(&s.case, "entry", &s.e1.to_string());
    let p = proposed(edit_entry(
        &mut s.case,
        s.e1,
        &titled(NEW_TITLE),
        &agent(),
        Some(REASON),
    ));
    check_fresh(&s.case, &p, ProposalKind::EntryEdit, "entry", s.e1);
    assert_eq!(p.before, json!({"title": OLD_TITLE}));
    assert_eq!(p.after, json!({"title": NEW_TITLE}));

    // E-1 is unchanged, and nothing was written to it.
    assert_eq!(entry(&s.case, s.e1).unwrap().title, OLD_TITLE);
    assert_eq!(
        history_count(&s.case, "entry", &s.e1.to_string()),
        entry_history
    );
    // One `proposal_create` row, as the agent's.
    let created = n(
        &s.case,
        &format!(
            "select count(*) from ox.history where target_kind = 'proposal' \
             and target_id = '{}' and action = 'proposal_create' and \"by\" = 'agent:claude'",
            p.id
        ),
    );
    assert_eq!(created, 1);
    assert_eq!(
        n(
            &s.case,
            "select count(*) from ox.history where target_kind = 'proposal'"
        ),
        1
    );
    assert_eq!(proposal_show(&s.case, p.id).unwrap(), p);
}

/// What every new proposal holds besides its kind, target and change, and
/// that `proposal_show` reads it back as returned.
fn check_fresh(case: &Case, p: &Proposal, kind: ProposalKind, target_kind: &str, target: i64) {
    assert_eq!(p.kind, kind);
    assert_eq!(p.target_kind, target_kind);
    assert_eq!(p.target_id, target.to_string());
    assert_eq!(p.reason.as_deref(), Some(REASON));
    assert_eq!(p.created_by, "agent:claude");
    assert!(!p.created_at_shown.is_empty());
    assert_eq!(p.state, ProposalState::Open);
    assert_eq!(
        (p.decided_by.as_deref(), p.decided_at.as_deref()),
        (None, None)
    );
    assert_eq!(&proposal_show(case, p.id).unwrap(), p);
}

#[test]
fn an_evidence_attach_is_a_proposal() {
    let mut s = setup();
    let p = proposed(attach_rows(
        &mut s.case,
        s.e1,
        &[s.row],
        &agent(),
        Some(REASON),
    ));
    check_fresh(&s.case, &p, ProposalKind::EvidenceAttach, "entry", s.e1);
    assert_eq!(p.before, json!({"evidence": []}));
    assert_eq!(p.after, json!({"evidence": [s.row]}));
    assert!(evidence(&s.case, s.e1, 10, 0).unwrap().items.is_empty());
}

#[test]
fn an_evidence_detach_is_a_proposal() {
    let mut s = setup();
    attach_rows(&mut s.case, s.e1, &[s.row], &analyst(), None)
        .and_then(Outcome::applied)
        .unwrap();
    let p = proposed(detach_row(&mut s.case, s.e1, s.row, &agent(), Some(REASON)));
    check_fresh(&s.case, &p, ProposalKind::EvidenceDetach, "entry", s.e1);
    assert_eq!(p.before, json!({"evidence": [s.row]}));
    assert_eq!(p.after, json!({"evidence": []}));
    let still: Vec<i64> = evidence(&s.case, s.e1, 10, 0)
        .unwrap()
        .items
        .iter()
        .map(|e| e.row_id)
        .collect();
    assert_eq!(still, vec![s.row]);
}

#[test]
fn a_link_add_is_a_proposal() {
    let mut s = setup();
    let p = proposed(link(
        &mut s.case,
        s.e1,
        RecordKind::Ioc,
        s.agent_ioc,
        &agent(),
        Some(REASON),
    ));
    check_fresh(&s.case, &p, ProposalKind::LinkAdd, "entry", s.e1);
    assert_eq!(
        p.before,
        json!({"kind": "ioc", "record_id": s.agent_ioc, "linked": false})
    );
    assert_eq!(
        p.after,
        json!({"kind": "ioc", "record_id": s.agent_ioc, "linked": true})
    );
    assert!(entry(&s.case, s.e1).unwrap().links.is_empty());
}

#[test]
fn a_link_remove_is_a_proposal() {
    let mut s = setup();
    link(
        &mut s.case,
        s.e1,
        RecordKind::Ioc,
        s.analyst_ioc,
        &analyst(),
        None,
    )
    .and_then(Outcome::applied)
    .unwrap();
    let p = proposed(unlink(
        &mut s.case,
        s.e1,
        RecordKind::Ioc,
        s.analyst_ioc,
        &agent(),
        Some(REASON),
    ));
    check_fresh(&s.case, &p, ProposalKind::LinkRemove, "entry", s.e1);
    assert_eq!(
        p.before,
        json!({"kind": "ioc", "record_id": s.analyst_ioc, "linked": true})
    );
    assert_eq!(
        p.after,
        json!({"kind": "ioc", "record_id": s.analyst_ioc, "linked": false})
    );
    assert_eq!(entry(&s.case, s.e1).unwrap().links.len(), 1);
}

#[test]
fn an_entry_delete_is_a_proposal() {
    let mut s = setup();
    let p = proposed(delete_entry(&mut s.case, s.e1, &agent(), Some(REASON)));
    check_fresh(&s.case, &p, ProposalKind::EntryDelete, "entry", s.e1);
    // The entry's version, its latest history row, rides in `before`.
    let version = last_write(&s.case, "entry", s.e1);
    assert_eq!(p.before, json!({"deleted": false, "version": version}));
    assert_eq!(p.after, json!({"deleted": true}));
    assert_eq!(entry(&s.case, s.e1).unwrap().title, OLD_TITLE);
}

#[test]
fn a_record_edit_is_a_proposal() {
    let mut s = setup();
    let spec = IocSpec {
        id: Some(s.analyst_ioc),
        ioc_type: IocType::Ip,
        value: "198.51.100.5".to_string(),
        tool: None,
        attack_ids: Vec::new(),
        note: "beacons every 60 s".to_string(),
    };
    let p = proposed(upsert_ioc(&mut s.case, &spec, &agent(), Some(REASON)));
    check_fresh(&s.case, &p, ProposalKind::RecordEdit, "ioc", s.analyst_ioc);
    // Only the changed field, before and after.
    assert_eq!(p.before, json!({"note": "seen in the proxy log"}));
    assert_eq!(p.after, json!({"note": "beacons every 60 s"}));
    assert_eq!(
        ioc_record(&s.case, s.analyst_ioc).unwrap().note,
        "seen in the proxy log"
    );
}

#[test]
fn a_record_delete_is_a_proposal() {
    let mut s = setup();
    let p = proposed(delete_record(
        &mut s.case,
        RecordKind::Ioc,
        s.analyst_ioc,
        &agent(),
        Some(REASON),
    ));
    check_fresh(
        &s.case,
        &p,
        ProposalKind::RecordDelete,
        "ioc",
        s.analyst_ioc,
    );
    let version = last_write(&s.case, "ioc", s.analyst_ioc);
    assert_eq!(p.before, json!({"deleted": false, "version": version}));
    assert_eq!(p.after, json!({"deleted": true}));
    assert!(!ioc_record(&s.case, s.analyst_ioc).unwrap().deleted);
}

#[test]
fn a_record_merge_is_a_proposal() {
    let mut s = setup();
    // The agent's own IOC into the analyst's: the merge changes the
    // analyst's record, so it is proposed.
    let p = proposed(merge_records(
        &mut s.case,
        RecordKind::Ioc,
        s.agent_ioc,
        s.analyst_ioc,
        &agent(),
        Some(REASON),
    ));
    check_fresh(&s.case, &p, ProposalKind::RecordMerge, "ioc", s.agent_ioc);
    let version = |id| last_write(&s.case, "ioc", id);
    assert_eq!(
        p.before,
        json!({
            "merged_into": null,
            "version": version(s.agent_ioc),
            "into_version": version(s.analyst_ioc),
        })
    );
    assert_eq!(p.after, json!({"merged_into": s.analyst_ioc}));
    assert!(!ioc_record(&s.case, s.agent_ioc).unwrap().deleted);
}

#[test]
fn an_agent_still_changes_its_own_unreviewed_items_directly() {
    let mut s = setup();
    let mine = new_entry(&mut s.case, &titled("Agent's own"), &agent())
        .unwrap()
        .id;
    let out = edit_entry(
        &mut s.case,
        mine,
        &titled("Renamed"),
        &agent(),
        Some(REASON),
    )
    .unwrap();
    match out {
        Outcome::Applied(e) => assert_eq!(e.title, "Renamed"),
        Outcome::Proposed(p) => panic!("proposed: {p:?}"),
    }
    assert_eq!(entry(&s.case, mine).unwrap().title, "Renamed");
    // Its own unreviewed IOC too.
    let p = delete_record(&mut s.case, RecordKind::Ioc, s.agent_ioc, &agent(), None).unwrap();
    assert!(matches!(p, Outcome::Applied(())), "{p:?}");
    assert!(all_proposals(&s.case).is_empty());
    assert_eq!(
        n(&s.case, "select count(*) from ox.proposal"),
        0,
        "no proposal row"
    );
}

/// The title proposal on E-1.
fn title_proposal(s: &mut Setup) -> Proposal {
    proposed(edit_entry(
        &mut s.case,
        s.e1,
        &titled(NEW_TITLE),
        &agent(),
        Some(REASON),
    ))
}

/// The `at` and `by` of the latest history row of `target_kind`
/// `target_id`, with its action.
fn last_history(case: &Case, target_kind: &str, target_id: i64) -> (String, String, String) {
    let q = |col: &str| {
        case.scalar_text(&format!(
            "select {col} from ox.history where target_kind = '{target_kind}' \
             and target_id = '{target_id}' order by id desc limit 1"
        ))
        .unwrap()
        .unwrap()
    };
    (q("\"at\""), q("\"by\""), q("action"))
}

#[test]
fn accepting_applies_as_the_analyst() {
    let mut s = setup();
    let p = title_proposal(&mut s);
    let accepted = proposal_accept(&mut s.case, p.id, None, &analyst()).unwrap();
    assert_eq!(accepted.state, ProposalState::Accepted);
    assert_eq!(accepted.decided_by.as_deref(), Some("analyst:tester"));
    assert!(accepted.decided_at.is_some());
    // The agent's words stay as proposed.
    assert_eq!(
        (accepted.before.clone(), accepted.after.clone()),
        (p.before, p.after)
    );
    assert_eq!(proposal_show(&s.case, p.id).unwrap(), accepted);

    let e = entry(&s.case, s.e1).unwrap();
    assert_eq!(e.title, NEW_TITLE);
    assert_eq!(e.modified_by, "analyst:tester");
    let (change_at, by, action) = last_history(&s.case, "entry", s.e1);
    assert_eq!(
        (by.as_str(), action.as_str()),
        ("analyst:tester", "entry_edit")
    );
    // One transaction: the change and the proposal's accept share one `at`.
    let (accept_at, accept_by, accept_action) = last_history(&s.case, "proposal", p.id);
    assert_eq!(
        (accept_by.as_str(), accept_action.as_str()),
        ("analyst:tester", "proposal_accept")
    );
    assert_eq!(change_at, accept_at);
    assert_eq!(accepted.decided_at.as_deref(), Some(accept_at.as_str()));

    // Decided once: a second accept or a reject is `invalid`.
    let (c, why) = code(proposal_accept(&mut s.case, p.id, None, &analyst()));
    assert_eq!(c, "invalid", "{why}");
    assert!(why.contains("already accepted"), "{why}");
    assert_eq!(
        code(proposal_reject(&mut s.case, p.id, &analyst())).0,
        "invalid"
    );
}

#[test]
fn accept_and_edit_applies_the_edited_values() {
    let mut s = setup();
    let p = title_proposal(&mut s);
    let edited = json!({"title": "Analyst's wording"});
    let accepted = proposal_accept(&mut s.case, p.id, Some(edited.clone()), &analyst()).unwrap();
    assert_eq!(accepted.state, ProposalState::Accepted);
    // The stored proposal keeps the agent's words.
    assert_eq!(accepted.after, json!({"title": NEW_TITLE}));
    assert_eq!(entry(&s.case, s.e1).unwrap().title, "Analyst's wording");

    // The accept's history row holds what was applied, and the entry's
    // edit row the edited title.
    let applied = s
        .case
        .scalar_text(&format!(
            "select json_extract(after_json, '$.applied') from ox.history \
             where target_kind = 'proposal' and target_id = '{}' \
             and action = 'proposal_accept'",
            p.id
        ))
        .unwrap()
        .unwrap();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&applied).unwrap(),
        edited
    );
    let title = s
        .case
        .scalar_text(&format!(
            "select json_extract_string(after_json, '$.title') from ox.history \
             where target_kind = 'entry' and target_id = '{}' and action = 'entry_edit' \
             order by id desc limit 1",
            s.e1
        ))
        .unwrap();
    assert_eq!(title.as_deref(), Some("Analyst's wording"));
}

#[test]
fn an_edited_accept_is_checked_as_the_analysts_own_edit() {
    let mut s = setup();
    let p = title_proposal(&mut s);
    for (edited, want) in [
        (json!({"title": ""}), "invalid"),
        (json!({"colour": "red"}), "invalid"),
        (json!({"title": 7}), "invalid"),
        (json!("a title"), "invalid"),
        (json!({}), "invalid"),
    ] {
        let (c, why) = code(proposal_accept(
            &mut s.case,
            p.id,
            Some(edited.clone()),
            &analyst(),
        ));
        assert_eq!(c, want, "{edited}: {why}");
    }
    // Nothing applied, and the proposal is still open.
    assert_eq!(entry(&s.case, s.e1).unwrap().title, OLD_TITLE);
    assert_eq!(
        proposal_show(&s.case, p.id).unwrap().state,
        ProposalState::Open
    );
    // A kind with nothing to edit takes no edited values.
    let d = proposed(delete_entry(&mut s.case, s.e1, &agent(), None));
    let (c, why) = code(proposal_accept(
        &mut s.case,
        d.id,
        Some(json!({"deleted": true})),
        &analyst(),
    ));
    assert_eq!(c, "invalid", "{why}");
}

/// Accept is refused naming `item`, the proposal is stale, nothing is
/// applied (the target's history is as it was), and reject still works.
fn assert_stale(case: &mut Case, p: &Proposal, item: &str, target: (&str, &str)) {
    let before = history_count(case, target.0, target.1);
    let (c, why) = code(proposal_accept(case, p.id, None, &analyst()));
    assert_eq!(c, "refused", "{why}");
    assert!(
        why.contains(&format!("{item} changed since this was proposed")),
        "{why}"
    );
    assert_eq!(history_count(case, target.0, target.1), before, "applied");
    assert_eq!(
        proposal_show(case, p.id).unwrap().state,
        ProposalState::Stale
    );
    // Listed as stale; accept stays refused.
    let stale = proposal_list(case, Some(ProposalState::Stale), None, 10, 0).unwrap();
    assert_eq!(stale.items.iter().map(|p| p.id).collect::<Vec<_>>(), [p.id]);
    assert_eq!(
        code(proposal_accept(case, p.id, None, &analyst())).0,
        "refused"
    );
    let rejected = proposal_reject(case, p.id, &analyst()).unwrap();
    assert_eq!(rejected.state, ProposalState::Rejected);
    assert_eq!(rejected.decided_by.as_deref(), Some("analyst:tester"));
    assert_eq!(history_count(case, target.0, target.1), before, "applied");
}

#[test]
fn a_changed_target_makes_the_proposal_stale() {
    // The analyst edits E-1's title after the proposal.
    let mut s = setup();
    let p = title_proposal(&mut s);
    edit_entry(
        &mut s.case,
        s.e1,
        &titled("Analyst's later title"),
        &analyst(),
        None,
    )
    .and_then(Outcome::applied)
    .unwrap();
    assert_stale(&mut s.case, &p, "E-1", ("entry", "1"));
    assert_eq!(entry(&s.case, s.e1).unwrap().title, "Analyst's later title");

    // E-1 is deleted.
    let mut s = setup();
    let p = title_proposal(&mut s);
    delete_entry(&mut s.case, s.e1, &analyst(), None)
        .and_then(Outcome::applied)
        .unwrap();
    assert_stale(&mut s.case, &p, "E-1", ("entry", "1"));

    // The IOC of a link_add is merged away.
    let mut s = setup();
    let p = proposed(link(
        &mut s.case,
        s.e1,
        RecordKind::Ioc,
        s.agent_ioc,
        &agent(),
        None,
    ));
    merge_records(
        &mut s.case,
        RecordKind::Ioc,
        s.agent_ioc,
        s.analyst_ioc,
        &analyst(),
        None,
    )
    .and_then(Outcome::applied)
    .unwrap();
    assert_stale(
        &mut s.case,
        &p,
        &format!("I-{}", s.agent_ioc),
        ("entry", "1"),
    );
    assert!(entry(&s.case, s.e1).unwrap().links.is_empty());

    // An evidence_detach whose row is already detached.
    let mut s = setup();
    attach_rows(&mut s.case, s.e1, &[s.row], &analyst(), None)
        .and_then(Outcome::applied)
        .unwrap();
    let p = proposed(detach_row(&mut s.case, s.e1, s.row, &agent(), None));
    detach_row(&mut s.case, s.e1, s.row, &analyst(), None)
        .and_then(Outcome::applied)
        .unwrap();
    let attached = format!("{}:{}", s.e1, s.row);
    assert_stale(&mut s.case, &p, "E-1", ("evidence", &attached));
}

#[test]
fn only_the_proposer_withdraws() {
    let mut s = setup();
    let p = title_proposal(&mut s);
    let other = Actor::Agent("other".into());
    let (c, why) = code(proposal_withdraw(&mut s.case, p.id, &other));
    assert_eq!(c, "refused", "{why}");
    assert!(why.contains("agent:claude"), "{why}");
    let (c, why) = code(proposal_withdraw(&mut s.case, p.id, &analyst()));
    assert_eq!(c, "refused", "{why}");
    assert!(why.contains("reject"), "{why}");
    assert_eq!(
        proposal_show(&s.case, p.id).unwrap().state,
        ProposalState::Open
    );

    let withdrawn = proposal_withdraw(&mut s.case, p.id, &agent()).unwrap();
    assert_eq!(withdrawn.state, ProposalState::Withdrawn);
    assert_eq!(withdrawn.decided_by.as_deref(), Some("agent:claude"));
    assert_eq!(entry(&s.case, s.e1).unwrap().title, OLD_TITLE);
    let (_, by, action) = last_history(&s.case, "proposal", p.id);
    assert_eq!(
        (by.as_str(), action.as_str()),
        ("agent:claude", "proposal_withdraw")
    );
    // Withdrawn is decided: no second withdraw, no accept.
    assert_eq!(
        code(proposal_withdraw(&mut s.case, p.id, &agent())).0,
        "invalid"
    );
    assert_eq!(
        code(proposal_accept(&mut s.case, p.id, None, &analyst())).0,
        "invalid"
    );
}

#[test]
fn an_agent_cannot_decide_a_proposal() {
    let mut s = setup();
    let p = title_proposal(&mut s);
    for (what, result) in [
        (
            "accept",
            code(proposal_accept(&mut s.case, p.id, None, &agent())),
        ),
        ("reject", code(proposal_reject(&mut s.case, p.id, &agent()))),
    ] {
        assert_eq!(result.0, "refused", "{what}: {}", result.1);
        assert!(result.1.contains("rule 5"), "{what}: {}", result.1);
    }
    assert_eq!(
        proposal_show(&s.case, p.id).unwrap().state,
        ProposalState::Open
    );
    assert_eq!(entry(&s.case, s.e1).unwrap().title, OLD_TITLE);
}

#[test]
fn status_changes_are_still_refused() {
    let mut s = setup();
    let (c, why) = code(set_entry_status(
        &mut s.case,
        s.e1,
        EntryStatus::Draft,
        &agent(),
    ));
    assert_eq!(c, "refused", "{why}");
    let (c, why) = code(set_record_status(
        &mut s.case,
        RecordKind::Ioc,
        s.analyst_ioc,
        RecordStatus::Unreviewed,
        &agent(),
    ));
    assert_eq!(c, "refused", "{why}");
    assert!(all_proposals(&s.case).is_empty());
}

#[test]
fn a_reason_is_checked_and_a_proposal_lists_by_state_and_target() {
    let mut s = setup();
    let (c, why) = code(edit_entry(
        &mut s.case,
        s.e1,
        &titled(NEW_TITLE),
        &agent(),
        Some("bell\u{7}"),
    ));
    assert_eq!(c, "invalid", "{why}");
    assert!(all_proposals(&s.case).is_empty());

    let title = title_proposal(&mut s);
    let gone = proposed(delete_record(
        &mut s.case,
        RecordKind::Ioc,
        s.analyst_ioc,
        &agent(),
        None,
    ));
    assert_eq!(gone.reason, None);
    let ids = |l: oxl_engine::Listing<Proposal>| l.items.iter().map(|p| p.id).collect::<Vec<_>>();
    assert_eq!(
        ids(proposal_list(&s.case, None, None, 10, 0).unwrap()),
        [title.id, gone.id]
    );
    let on_e1 = proposal_list(&s.case, None, Some(("entry", "1")), 10, 0).unwrap();
    assert_eq!(ids(on_e1), [title.id]);
    let page = proposal_list(&s.case, Some(ProposalState::Open), None, 1, 0).unwrap();
    assert!(page.truncated);
    assert_eq!(ids(page), [title.id]);
    assert_eq!(
        code(proposal_list(&s.case, None, Some(("table", "1")), 10, 0)).0,
        "invalid"
    );
    assert_eq!(code(proposal_show(&s.case, 999)).0, "not_found");
}

/// Accept runs the writer the agent's command ran, as the analyst, for
/// every kind: each change is applied exactly as the analyst's own.
#[test]
fn accepting_applies_every_kind() {
    let accept = |case: &mut Case, p: Proposal| {
        let done = proposal_accept(case, p.id, None, &analyst()).unwrap();
        assert_eq!(done.state, ProposalState::Accepted, "{:?}", p.kind);
    };

    let mut s = setup();
    let p = proposed(attach_rows(&mut s.case, s.e1, &[s.row], &agent(), None));
    accept(&mut s.case, p);
    let rows: Vec<i64> = evidence(&s.case, s.e1, 10, 0)
        .unwrap()
        .items
        .iter()
        .map(|e| e.row_id)
        .collect();
    assert_eq!(rows, [s.row]);
    let attached_by = s
        .case
        .scalar_text("select any_value(attached_by) from ox.evidence")
        .unwrap();
    assert_eq!(attached_by.as_deref(), Some("analyst:tester"));

    let p = proposed(detach_row(&mut s.case, s.e1, s.row, &agent(), None));
    accept(&mut s.case, p);
    assert!(evidence(&s.case, s.e1, 10, 0).unwrap().items.is_empty());

    let p = proposed(link(
        &mut s.case,
        s.e1,
        RecordKind::Ioc,
        s.agent_ioc,
        &agent(),
        None,
    ));
    accept(&mut s.case, p);
    // The IOCs E-1 links (attaching the WS01 row linked host WS01, S7).
    let linked = |case: &Case| {
        entry(case, s.e1)
            .unwrap()
            .links
            .iter()
            .filter(|l| l.kind == RecordKind::Ioc)
            .map(|l| l.id)
            .collect::<Vec<_>>()
    };
    assert_eq!(linked(&s.case), [s.agent_ioc]);

    let p = proposed(unlink(
        &mut s.case,
        s.e1,
        RecordKind::Ioc,
        s.agent_ioc,
        &agent(),
        None,
    ));
    accept(&mut s.case, p);
    assert!(linked(&s.case).is_empty());

    let spec = IocSpec {
        id: Some(s.analyst_ioc),
        ioc_type: IocType::Ip,
        value: "198.51.100.5".to_string(),
        tool: Some("Cobalt Strike".to_string()),
        attack_ids: Vec::new(),
        note: "seen in the proxy log".to_string(),
    };
    let p = proposed(upsert_ioc(&mut s.case, &spec, &agent(), None));
    assert_eq!(p.after, json!({"tool": "Cobalt Strike"}));
    accept(&mut s.case, p);
    let ioc = ioc_record(&s.case, s.analyst_ioc).unwrap();
    assert_eq!(ioc.tool.as_deref(), Some("Cobalt Strike"));
    assert_eq!(ioc.note, "seen in the proxy log");
    assert_eq!(ioc.modified_by, "analyst:tester");

    // An edited record accept sets the analyst's values.
    let spec = IocSpec {
        note: "the agent's note".to_string(),
        ..spec
    };
    let p = proposed(upsert_ioc(&mut s.case, &spec, &agent(), None));
    let edited = json!({"note": "the analyst's note"});
    proposal_accept(&mut s.case, p.id, Some(edited), &analyst()).unwrap();
    assert_eq!(
        ioc_record(&s.case, s.analyst_ioc).unwrap().note,
        "the analyst's note"
    );
    let title = title_proposal(&mut s).id;
    let (c, why) = code(proposal_accept(
        &mut s.case,
        title,
        Some(json!({"note": "not an entry field"})),
        &analyst(),
    ));
    assert_eq!(c, "invalid", "{why}");

    let p = proposed(merge_records(
        &mut s.case,
        RecordKind::Ioc,
        s.agent_ioc,
        s.analyst_ioc,
        &agent(),
        None,
    ));
    accept(&mut s.case, p);
    assert!(ioc_record(&s.case, s.agent_ioc).unwrap().deleted);

    let p = proposed(delete_record(
        &mut s.case,
        RecordKind::Ioc,
        s.analyst_ioc,
        &agent(),
        None,
    ));
    accept(&mut s.case, p);
    assert!(ioc_record(&s.case, s.analyst_ioc).unwrap().deleted);

    let p = proposed(delete_entry(&mut s.case, s.e1, &agent(), None));
    accept(&mut s.case, p);
    assert_eq!(code(entry(&s.case, s.e1)).0, "not_found");
}

/// Review fix F1: a row that left the case after an `evidence_attach`
/// proposal (its source removed) makes the proposal stale; the accept
/// attaches nothing and is never recorded as accepted.
#[test]
fn an_attach_whose_row_left_the_case_is_stale() {
    let mut s = setup();
    let p = proposed(attach_rows(&mut s.case, s.e1, &[s.row], &agent(), None));
    remove_source(&mut s.case, 1, true, &analyst()).unwrap();
    assert_stale(&mut s.case, &p, &format!("row {}", s.row), ("entry", "1"));
    assert!(evidence(&s.case, s.e1, 10, 0).unwrap().items.is_empty());
    assert_eq!(n(&s.case, "select count(*) from ox.evidence"), 0);
}

/// Review fix F2: a delete or a merge carries its targets' versions, so an
/// analyst's edit between the proposal and the accept makes it stale and
/// the revised item is never deleted or merged away.
#[test]
fn an_edited_target_makes_a_delete_or_merge_proposal_stale() {
    let note = |case: &mut Case, id: i64, text: &str| {
        let mut spec = ioc_record_spec(case, id);
        spec.note = text.to_string();
        upsert_ioc(case, &spec, &analyst(), None)
            .and_then(Outcome::applied)
            .unwrap();
    };

    // An entry delete, then the analyst retitles E-1.
    let mut s = setup();
    let p = proposed(delete_entry(&mut s.case, s.e1, &agent(), None));
    edit_entry(&mut s.case, s.e1, &titled("Revised"), &analyst(), None)
        .and_then(Outcome::applied)
        .unwrap();
    assert_stale(&mut s.case, &p, "E-1", ("entry", "1"));
    assert_eq!(entry(&s.case, s.e1).unwrap().title, "Revised");

    // A record delete, then the analyst edits the record's note.
    let mut s = setup();
    let id = s.analyst_ioc;
    let p = proposed(delete_record(
        &mut s.case,
        RecordKind::Ioc,
        id,
        &agent(),
        None,
    ));
    note(&mut s.case, id, "revised");
    let target = id.to_string();
    assert_stale(&mut s.case, &p, &format!("I-{id}"), ("ioc", &target));
    assert!(!ioc_record(&s.case, id).unwrap().deleted);

    // A merge, then the analyst edits the record merged into.
    let mut s = setup();
    let (from, into) = (s.agent_ioc, s.analyst_ioc);
    let p = proposed(merge_records(
        &mut s.case,
        RecordKind::Ioc,
        from,
        into,
        &agent(),
        None,
    ));
    note(&mut s.case, into, "revised");
    let target = from.to_string();
    assert_stale(&mut s.case, &p, &format!("I-{into}"), ("ioc", &target));
    assert!(!ioc_record(&s.case, from).unwrap().deleted);

    // A merge, then the analyst edits the record merged away.
    let mut s = setup();
    let (from, into) = (s.agent_ioc, s.analyst_ioc);
    let p = proposed(merge_records(
        &mut s.case,
        RecordKind::Ioc,
        from,
        into,
        &agent(),
        None,
    ));
    note(&mut s.case, from, "revised");
    let target = from.to_string();
    assert_stale(&mut s.case, &p, &format!("I-{from}"), ("ioc", &target));
    assert!(!ioc_record(&s.case, from).unwrap().deleted);
}

/// IOC `id`'s fields, as a spec that changes nothing.
fn ioc_record_spec(case: &Case, id: i64) -> IocSpec {
    let r = ioc_record(case, id).unwrap();
    IocSpec {
        id: Some(id),
        ioc_type: r.ioc_type,
        value: r.value,
        tool: r.tool,
        attack_ids: r.attack_ids,
        note: r.note,
    }
}

/// The id of the latest history row of `target_kind` `id` itself.
fn last_write(case: &Case, target_kind: &str, id: i64) -> i64 {
    n(
        case,
        &format!(
            "select max(id) from ox.history where target_kind = '{target_kind}' \
             and target_id = '{id}'"
        ),
    )
}

/// Review fix F2 (second pass): the version is the target's latest history
/// row, so a write that leaves the entry's own fields alone (a link added,
/// evidence attached) also makes a delete proposal stale.
#[test]
fn a_link_or_evidence_added_makes_a_delete_proposal_stale() {
    let mut s = setup();
    let p = proposed(delete_entry(&mut s.case, s.e1, &agent(), None));
    link(
        &mut s.case,
        s.e1,
        RecordKind::Ioc,
        s.analyst_ioc,
        &analyst(),
        None,
    )
    .and_then(Outcome::applied)
    .unwrap();
    assert_stale(&mut s.case, &p, "E-1", ("entry", "1"));
    assert_eq!(entry(&s.case, s.e1).unwrap().links.len(), 1);

    let mut s = setup();
    let p = proposed(delete_entry(&mut s.case, s.e1, &agent(), None));
    attach_rows(&mut s.case, s.e1, &[s.row], &analyst(), None)
        .and_then(Outcome::applied)
        .unwrap();
    assert_stale(&mut s.case, &p, "E-1", ("entry", "1"));
    assert_eq!(entry(&s.case, s.e1).unwrap().evidence_rows, 1);

    // A record linked to an entry since its delete was proposed.
    let mut s = setup();
    let id = s.analyst_ioc;
    let p = proposed(delete_record(
        &mut s.case,
        RecordKind::Ioc,
        id,
        &agent(),
        None,
    ));
    link(&mut s.case, s.e1, RecordKind::Ioc, id, &analyst(), None)
        .and_then(Outcome::applied)
        .unwrap();
    let target = id.to_string();
    assert_stale(&mut s.case, &p, &format!("I-{id}"), ("ioc", &target));
    assert!(!ioc_record(&s.case, id).unwrap().deleted);
}
