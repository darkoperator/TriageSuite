//! The review queue (ruling S8): one list of everything an agent added or
//! proposed that waits for the analyst, oldest first, and the analyst's
//! accept or reject of each item, through the writers that already decide
//! entries, records, batches and proposals. Only an analyst decides
//! (rule 5). Every count here comes from `oxl_fixtures::agent_case`.

mod common;

use common::{agent, analyst, n};
use oxl_engine::{
    entries, entry, history, merged_rows, new_entry, review_accept, review_counts, review_queue,
    review_reject, upsert_host, Case, EntryEdit, EntryQuery, EntryStatus, HostSpec, MarkState,
    MergedSource, ReviewCounts, ReviewItem, ReviewKind, ReviewRef,
};
use oxl_fixtures::{
    AGENT_BATCH_REASON, AGENT_EDIT_REASON, AGENT_ENTRY_REASON, AGENT_IOC_REASON, AGENT_LINK_REASON,
};

fn fixture() -> (oxl_fixtures::TempDir, Case) {
    let d = oxl_fixtures::tempdir().unwrap();
    let case = oxl_fixtures::agent_case(d.path());
    (d, case)
}

fn queue(case: &Case) -> Vec<ReviewItem> {
    let listed = review_queue(case, None, None, 1000, 0).unwrap();
    assert!(!listed.truncated);
    listed.items
}

fn item(kind: ReviewKind, id: &str) -> ReviewRef {
    ReviewRef {
        kind,
        id: id.to_string(),
    }
}

fn code<T>(result: oxl_engine::Result<T>) -> (&'static str, String) {
    match result {
        Ok(_) => ("ok", String::new()),
        Err(e) => (e.code(), e.to_string()),
    }
}

/// The agent's entry, `E-2`, and its one evidence row.
fn agent_entry_row(case: &Case) -> i64 {
    n(case, "select row_id from ox.evidence where entry_id = 2")
}

#[test]
fn the_queue_lists_every_kind_oldest_first() {
    let (_d, case) = fixture();
    let items = queue(&case);
    let refs: Vec<(ReviewKind, &str)> = items
        .iter()
        .map(|i| (i.item.kind, i.item.id.as_str()))
        .collect();
    assert_eq!(
        refs,
        [
            (ReviewKind::Entry, "E-2"),
            (ReviewKind::Record, "I-1"),
            (ReviewKind::Batch, "1"),
            (ReviewKind::Proposal, "1"),
            (ReviewKind::Proposal, "2"),
        ]
    );
    let promoted = entry(&case, 2).unwrap().title;
    let titles: Vec<&str> = items.iter().map(|i| i.title.as_str()).collect();
    assert_eq!(
        titles,
        [
            promoted.as_str(),
            "203.0.113.7",
            "Marked 3 rows Suspicious",
            "entry_edit on E-1",
            "link_add on E-1",
        ]
    );
    let reasons: Vec<Option<&str>> = items.iter().map(|i| i.reason.as_deref()).collect();
    assert_eq!(
        reasons,
        [
            Some(AGENT_ENTRY_REASON),
            Some(AGENT_IOC_REASON),
            Some(AGENT_BATCH_REASON),
            Some(AGENT_EDIT_REASON),
            Some(AGENT_LINK_REASON),
        ]
    );
    let states: Vec<&str> = items.iter().map(|i| i.state.as_str()).collect();
    assert_eq!(states, ["unreviewed", "unreviewed", "open", "open", "open"]);
    for i in &items {
        assert_eq!(i.agent, "agent:claude", "{i:?}");
        assert!(!i.at_shown.is_empty(), "{i:?}");
    }
    // Oldest first, by when each was made.
    let ats: Vec<&str> = items.iter().map(|i| i.at.as_str()).collect();
    let mut sorted = ats.clone();
    sorted.sort_unstable();
    assert_eq!(ats, sorted);

    assert_eq!(
        review_counts(&case).unwrap(),
        ReviewCounts {
            entries: 1,
            records: 1,
            batches: 1,
            proposals: 2,
            total: 5,
        }
    );

    // Paged as every listing is.
    let first = review_queue(&case, None, None, 2, 0).unwrap();
    assert_eq!(first.items.len(), 2);
    assert!(first.truncated);
    let last = review_queue(&case, None, None, 2, 4).unwrap();
    assert_eq!(last.items, items[4..]);
    assert!(!last.truncated);
    assert_eq!(code(review_queue(&case, None, None, 0, 0)).0, "invalid");
}

#[test]
fn filters_narrow_the_queue() {
    let (_d, case) = fixture();
    let proposals = review_queue(&case, Some(ReviewKind::Proposal), None, 100, 0).unwrap();
    assert_eq!(proposals.items.len(), 2);
    assert!(proposals
        .items
        .iter()
        .all(|i| i.item.kind == ReviewKind::Proposal));
    for kind in [ReviewKind::Entry, ReviewKind::Record, ReviewKind::Batch] {
        let one = review_queue(&case, Some(kind), None, 100, 0).unwrap();
        assert_eq!(one.items.len(), 1, "{kind:?}");
        assert_eq!(one.items[0].item.kind, kind);
    }
    let other = review_queue(&case, None, Some("other"), 100, 0).unwrap();
    assert_eq!(other.items.len(), 0);
    // The agent by its name or its label.
    for agent in ["claude", "agent:claude"] {
        let all = review_queue(&case, None, Some(agent), 100, 0).unwrap();
        assert_eq!(all.items.len(), 5, "{agent}");
    }
    let both = review_queue(&case, Some(ReviewKind::Batch), Some("claude"), 100, 0).unwrap();
    assert_eq!(both.items.len(), 1);
}

#[test]
fn accepting_an_entry_reviews_it_and_keeps_the_label() {
    let (_d, mut case) = fixture();
    let rows = |case: &Case| {
        merged_rows(case, &MergedSource::Entry { id: 2 }, 100, 0)
            .unwrap()
            .items
    };
    let before = rows(&case);
    assert_eq!(before.len(), 1);
    assert_eq!(before[0].mark, Some(MarkState::AgentMalicious));

    let decided =
        review_accept(&mut case, &item(ReviewKind::Entry, "E-2"), None, &analyst()).unwrap();
    assert_eq!(decided.item, item(ReviewKind::Entry, "E-2"));
    assert_eq!(decided.state, "reviewed");
    assert_eq!(decided.reason.as_deref(), Some(AGENT_ENTRY_REASON));

    let e2 = entry(&case, 2).unwrap();
    assert_eq!(e2.status, EntryStatus::Reviewed);
    assert_eq!(e2.reviewed_by.as_deref(), Some("analyst:tester"));
    assert!(e2.agent_added, "review keeps the label (rule 1)");
    assert_eq!(e2.agent_reason.as_deref(), Some(AGENT_ENTRY_REASON));
    // The analyst's acceptance makes the entry's marks the analyst's verdict.
    assert_eq!(e2.mark, Some(MarkState::Malicious));
    let after = rows(&case);
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].mark, Some(MarkState::Malicious));

    let left = queue(&case);
    assert_eq!(left.len(), 4);
    assert!(left.iter().all(|i| i.item.kind != ReviewKind::Entry));
    assert_eq!(review_counts(&case).unwrap().entries, 0);

    // Decided once: a second accept or a reject is not a queue item's.
    let again = code(review_accept(
        &mut case,
        &item(ReviewKind::Entry, "E-2"),
        None,
        &analyst(),
    ));
    assert_eq!(again.0, "invalid", "{}", again.1);
    assert!(again.1.contains("already reviewed"), "{}", again.1);
}

#[test]
fn rejecting_an_entry_tombstones_it() {
    let (_d, mut case) = fixture();
    let row = agent_entry_row(&case);
    let marked = |case: &Case| {
        n(
            case,
            &format!("select count(*) from ox.row_state where row_id = {row}"),
        )
    };
    assert_eq!(marked(&case), 1);

    let decided = review_reject(&mut case, &item(ReviewKind::Entry, "E-2"), &analyst()).unwrap();
    assert_eq!(decided.state, "deleted");

    let listed = entries(&case, &EntryQuery::default(), 100, 0).unwrap();
    assert!(listed.items.iter().all(|e| e.id != 2), "{listed:?}");
    let kept = history(&case, Some("entry"), Some("2"), 100, 0)
        .unwrap()
        .items;
    let actions: Vec<&str> = kept.iter().map(|h| h.action.as_str()).collect();
    assert_eq!(actions, ["entry_delete", "entry_create"]);
    assert_eq!(kept[0].by, "analyst:tester");
    // A deleted entry marks no row: the row loses Agent: malicious.
    assert_eq!(marked(&case), 0);
    assert_eq!(queue(&case).len(), 4);
}

#[test]
fn an_undated_agent_entry_cannot_be_accepted() {
    let (_d, mut case) = fixture();
    let undated = new_entry(
        &mut case,
        &EntryEdit {
            title: Some("Staging share on SRV01".to_string()),
            ..EntryEdit::default()
        },
        &agent(),
        None,
    )
    .unwrap();
    assert!(undated.needs_time);
    let id = format!("E-{}", undated.id);
    let waiting = queue(&case);
    assert_eq!(waiting.len(), 6);
    assert_eq!(waiting[5].item, item(ReviewKind::Entry, &id));
    assert_eq!(waiting[5].reason, None);

    let refused = code(review_accept(
        &mut case,
        &item(ReviewKind::Entry, &id),
        None,
        &analyst(),
    ));
    assert_eq!(refused.0, "refused", "{}", refused.1);
    assert!(
        refused.1.contains("needs a time before it can be reviewed"),
        "{}",
        refused.1
    );
    assert_eq!(queue(&case).len(), 6, "the item stays");
}

#[test]
fn links_on_accept_name_what_accepting_links() {
    let (_d, case) = fixture();
    let items = queue(&case);
    let link_add = &items[4];
    assert_eq!(link_add.title, "link_add on E-1");
    let shown: Vec<&str> = link_add
        .links_on_accept
        .iter()
        .map(|l| l.text.as_str())
        .collect();
    assert_eq!(shown, ["IOC 203.0.113.7 ↔ E-1"]);
    assert_eq!(link_add.links_on_accept[0].entry_id, 1);
    assert_eq!(link_add.links_on_accept[0].record_id, 1);
    // The agent's entry links the host its evidence is from.
    let on_entry: Vec<&str> = items[0]
        .links_on_accept
        .iter()
        .map(|l| l.text.as_str())
        .collect();
    assert_eq!(on_entry, ["Host WS01 ↔ E-2"]);
    // An edit, a batch and a record linked to nothing link nothing.
    for i in [&items[1], &items[2], &items[3]] {
        assert!(i.links_on_accept.is_empty(), "{i:?}");
    }
}

#[test]
fn open_rows_lists_the_evidence_and_the_batch() {
    let (_d, case) = fixture();
    let evidence = merged_rows(&case, &MergedSource::Entry { id: 2 }, 100, 0).unwrap();
    assert_eq!(evidence.items.len(), 1);
    assert_eq!(evidence.items[0].row_id, agent_entry_row(&case));
    assert_eq!(evidence.items[0].host.as_deref(), Some("WS01"));

    let batch = merged_rows(&case, &MergedSource::Batch { id: 1 }, 100, 0).unwrap();
    assert_eq!(batch.items.len(), 3);
    assert!(batch
        .items
        .iter()
        .all(|r| r.mark == Some(MarkState::Suspicious)));
    let want: Vec<i64> = oxl_engine::batch_rows(&case, 1, 100, 0).unwrap().items;
    let mut got: Vec<i64> = batch.items.iter().map(|r| r.row_id).collect();
    got.sort_unstable();
    assert_eq!(got, want);

    // As JSON, the way the app sends one.
    let source: MergedSource =
        serde_json::from_value(serde_json::json!({"batch": {"id": 1}})).unwrap();
    assert_eq!(merged_rows(&case, &source, 100, 0).unwrap().items.len(), 3);

    for missing in [
        MergedSource::Entry { id: 99 },
        MergedSource::Batch { id: 99 },
    ] {
        assert_eq!(code(merged_rows(&case, &missing, 100, 0)).0, "not_found");
    }
}

#[test]
fn an_agent_cannot_use_review_accept_or_reject() {
    let (_d, mut case) = fixture();
    let before = queue(&case);
    let history_rows = n(&case, "select count(*) from ox.history");
    for waiting in &before {
        let accepted = code(review_accept(&mut case, &waiting.item, None, &agent()));
        assert_eq!(accepted.0, "refused", "{:?}: {}", waiting.item, accepted.1);
        assert!(accepted.1.contains("rule 5"), "{}", accepted.1);
        let rejected = code(review_reject(&mut case, &waiting.item, &agent()));
        assert_eq!(rejected.0, "refused", "{:?}: {}", waiting.item, rejected.1);
    }
    assert_eq!(queue(&case), before);
    assert_eq!(n(&case, "select count(*) from ox.history"), history_rows);
}

#[test]
fn each_kind_is_decided_by_its_own_writer() {
    let (_d, mut case) = fixture();
    // The record: accepted, reviewed and still the agent's.
    let record = review_accept(
        &mut case,
        &item(ReviewKind::Record, "I-1"),
        None,
        &analyst(),
    )
    .unwrap();
    assert_eq!(record.state, "reviewed");
    let ioc = oxl_engine::ioc_record(&case, 1).unwrap();
    assert!(ioc.agent_added);
    assert_eq!(ioc.agent_reason.as_deref(), Some(AGENT_IOC_REASON));
    // The batch: rejected, its marks cleared.
    let batch = review_reject(&mut case, &item(ReviewKind::Batch, "1"), &analyst()).unwrap();
    assert_eq!(batch.state, "rejected");
    assert_eq!(
        n(&case, "select count(*) from ox.row_mark where batch_id = 1"),
        0
    );
    // The proposals: the edit accepted with the analyst's own words, the
    // link rejected.
    let edited = review_accept(
        &mut case,
        &item(ReviewKind::Proposal, "1"),
        Some(serde_json::json!({"title": "RDP logon on WS01 from outside"})),
        &analyst(),
    )
    .unwrap();
    assert_eq!(edited.state, "accepted");
    assert_eq!(
        entry(&case, 1).unwrap().title,
        "RDP logon on WS01 from outside"
    );
    let link = review_reject(&mut case, &item(ReviewKind::Proposal, "2"), &analyst()).unwrap();
    assert_eq!(link.state, "rejected");
    assert!(entry(&case, 1).unwrap().links.is_empty());
    assert_eq!(queue(&case).len(), 1, "only the entry waits");

    // Accept and edit for an entry, a record or a batch is the window's
    // editor after accepting, not values passed here.
    let edited_entry = code(review_accept(
        &mut case,
        &item(ReviewKind::Entry, "E-2"),
        Some(serde_json::json!({"title": "x"})),
        &analyst(),
    ));
    assert_eq!(edited_entry.0, "invalid", "{}", edited_entry.1);
    assert_eq!(queue(&case).len(), 1);
}

#[test]
fn only_waiting_items_are_decided() {
    let (_d, mut case) = fixture();
    // The analyst's own entry and records never wait.
    let analysts = upsert_host(
        &mut case,
        &HostSpec {
            id: None,
            name: "SRV01".to_string(),
            role: String::new(),
            note: String::new(),
        },
        &analyst(),
        None,
    )
    .and_then(oxl_engine::Outcome::applied)
    .unwrap()
    .id;
    for (r, want) in [
        (item(ReviewKind::Entry, "E-1"), "invalid"),
        (
            item(ReviewKind::Record, &format!("H-{analysts}")),
            "invalid",
        ),
        (item(ReviewKind::Entry, "E-99"), "not_found"),
        (item(ReviewKind::Batch, "99"), "not_found"),
        (item(ReviewKind::Proposal, "99"), "not_found"),
        (item(ReviewKind::Entry, "2"), "invalid"),
        (item(ReviewKind::Record, "X-1"), "invalid"),
        (item(ReviewKind::Batch, "B-1"), "invalid"),
        (item(ReviewKind::Proposal, ""), "invalid"),
    ] {
        let got = code(review_accept(&mut case, &r, None, &analyst()));
        assert_eq!(got.0, want, "{r:?}: {}", got.1);
        let got = code(review_reject(&mut case, &r, &analyst()));
        assert_eq!(got.0, want, "{r:?}: {}", got.1);
    }
    assert_eq!(queue(&case).len(), 5);
}

#[test]
fn a_reason_is_kept_only_as_an_agents_words() {
    let (_d, mut case) = fixture();
    // The analyst's reason is checked, then kept nowhere (ruling S9).
    let analysts = new_entry(
        &mut case,
        &EntryEdit {
            title: Some("Analyst note".to_string()),
            ..EntryEdit::default()
        },
        &analyst(),
        Some("my own reason"),
    )
    .unwrap();
    assert_eq!(analysts.agent_reason, None);
    let stored = n(
        &case,
        &format!(
            "select count(*) from ox.entry where id = {} and agent_reason is null",
            analysts.id
        ),
    );
    assert_eq!(stored, 1);
    let bad = code(new_entry(
        &mut case,
        &EntryEdit {
            title: Some("x".to_string()),
            ..EntryEdit::default()
        },
        &agent(),
        Some("bell \u{7}"),
    ));
    assert_eq!(bad.0, "invalid", "{}", bad.1);
    let host = upsert_host(
        &mut case,
        &HostSpec {
            id: None,
            name: "SRV01".to_string(),
            role: String::new(),
            note: String::new(),
        },
        &analyst(),
        Some("the file server"),
    )
    .and_then(oxl_engine::Outcome::applied)
    .unwrap();
    assert_eq!(host.agent_reason, None);
    // The agent's is stored with what it made, and its creation's history
    // carries it.
    let e2 = entry(&case, 2).unwrap();
    assert_eq!(e2.agent_reason.as_deref(), Some(AGENT_ENTRY_REASON));
    let created = history(&case, Some("entry"), Some("2"), 100, 0)
        .unwrap()
        .items;
    let reason = created[0]
        .after
        .as_ref()
        .and_then(|a| a.get("agent_reason"))
        .and_then(|r| r.as_str());
    assert_eq!(reason, Some(AGENT_ENTRY_REASON));
    let ioc = history(&case, Some("ioc"), Some("1"), 100, 0)
        .unwrap()
        .items;
    let reason = ioc[0]
        .after
        .as_ref()
        .and_then(|a| a.get("agent_reason"))
        .and_then(|r| r.as_str());
    assert_eq!(reason, Some(AGENT_IOC_REASON));
}

/// A new IOC of `actor`'s, `198.51.100.<k>`.
fn ioc_of(case: &mut Case, k: u32, actor: &oxl_engine::Actor) -> i64 {
    let spec = oxl_engine::IocSpec {
        id: None,
        ioc_type: oxl_engine::IocType::Ip,
        value: format!("198.51.100.{k}"),
        tool: None,
        attack_ids: Vec::new(),
        note: String::new(),
    };
    oxl_engine::upsert_ioc(case, &spec, actor, None)
        .and_then(oxl_engine::Outcome::applied)
        .unwrap()
        .id
}

#[test]
fn link_previews_are_capped_and_the_rest_counted() {
    use oxl_engine::{link, RecordKind, MAX_LINK_PREVIEWS};
    let (_d, mut case) = fixture();
    let cap = MAX_LINK_PREVIEWS;
    // E-2 links H-1 already; give it `cap` IOCs more, so it has one link
    // past the cap.
    for k in 1..=cap {
        let ioc = ioc_of(&mut case, k, &agent());
        link(&mut case, 2, RecordKind::Ioc, ioc, &agent(), None)
            .and_then(oxl_engine::Outcome::applied)
            .unwrap();
    }
    // I-1 linked to `cap + 1` dated agent entries.
    for k in 0..=cap {
        let e = new_entry(
            &mut case,
            &EntryEdit {
                title: Some(format!("Linked {k}")),
                time: Some(Some("2026-01-05T02:20:00Z".to_string())),
                ..EntryEdit::default()
            },
            &agent(),
            None,
        )
        .unwrap()
        .id;
        link(&mut case, e, RecordKind::Ioc, 1, &agent(), None)
            .and_then(oxl_engine::Outcome::applied)
            .unwrap();
    }
    let items = queue(&case);
    let e2 = items
        .iter()
        .find(|i| i.item == item(ReviewKind::Entry, "E-2"))
        .unwrap();
    assert_eq!(e2.links_on_accept.len(), cap as usize);
    assert_eq!(e2.links_more, 1);
    assert_eq!(e2.links_on_accept[0].text, "Host WS01 ↔ E-2");
    let i1 = items
        .iter()
        .find(|i| i.item == item(ReviewKind::Record, "I-1"))
        .unwrap();
    assert_eq!(i1.links_on_accept.len(), cap as usize);
    assert_eq!(i1.links_more, 1);
    // Under the cap nothing more is counted.
    assert_eq!(fixture_links_more(), [0, 0, 0, 0, 0]);
}

fn fixture_links_more() -> Vec<u64> {
    let (_d, case) = fixture();
    queue(&case).iter().map(|i| i.links_more).collect()
}

#[test]
fn a_link_that_cannot_be_accepted_previews_nothing() {
    let (_d, mut case) = fixture();
    // The analyst takes the IOC as reviewed and then deletes it: the open
    // link_add proposal now names a tombstone and previews nothing.
    review_accept(
        &mut case,
        &item(ReviewKind::Record, "I-1"),
        None,
        &analyst(),
    )
    .unwrap();
    oxl_engine::delete_record(&mut case, oxl_engine::RecordKind::Ioc, 1, &analyst(), None)
        .and_then(oxl_engine::Outcome::applied)
        .unwrap();
    let link_add = |case: &Case| {
        queue(case)
            .into_iter()
            .find(|i| i.item == item(ReviewKind::Proposal, "2"))
            .unwrap()
    };
    let open = link_add(&case);
    assert_eq!(open.state, "open");
    assert!(open.links_on_accept.is_empty(), "{open:?}");

    // Accepting finds it stale; a stale proposal stays, previewing nothing.
    let refused = code(review_accept(
        &mut case,
        &item(ReviewKind::Proposal, "2"),
        None,
        &analyst(),
    ));
    assert_eq!(refused.0, "refused", "{}", refused.1);
    let stale = link_add(&case);
    assert_eq!(stale.state, "stale");
    assert!(stale.links_on_accept.is_empty(), "{stale:?}");
    assert_eq!(stale.links_more, 0);
}

#[test]
fn a_stale_link_add_to_a_live_record_previews_nothing() {
    let (_d, mut case) = fixture();
    // The analyst makes the proposed link themselves: the agent's link_add
    // goes stale on accept, while I-1 stays live.
    oxl_engine::link(
        &mut case,
        1,
        oxl_engine::RecordKind::Ioc,
        1,
        &analyst(),
        None,
    )
    .and_then(oxl_engine::Outcome::applied)
    .unwrap();
    let refused = code(review_accept(
        &mut case,
        &item(ReviewKind::Proposal, "2"),
        None,
        &analyst(),
    ));
    assert_eq!(refused.0, "refused", "{}", refused.1);
    assert!(oxl_engine::ioc_record(&case, 1).is_ok_and(|i| !i.deleted));
    let stale = queue(&case)
        .into_iter()
        .find(|i| i.item == item(ReviewKind::Proposal, "2"))
        .unwrap();
    assert_eq!(stale.state, "stale");
    assert!(stale.links_on_accept.is_empty(), "{stale:?}");
}

/// The reason on `kind`'s queue item `id`, and on its newest history row's
/// `after`.
fn reasons_of(case: &Case, kind: ReviewKind, id: &str, target: (&str, &str)) -> (String, String) {
    let listed = queue(case);
    let on_item = listed
        .iter()
        .find(|i| i.item == item(kind, id))
        .unwrap_or_else(|| panic!("{id} is not in the queue"))
        .reason
        .clone()
        .unwrap_or_default();
    let rows = history(case, Some(target.0), Some(target.1), 100, 0)
        .unwrap()
        .items;
    let in_history = rows[0]
        .after
        .as_ref()
        .and_then(|a| a.get("agent_reason"))
        .and_then(|r| r.as_str())
        .unwrap_or_default()
        .to_string();
    (on_item, in_history)
}

/// An agent's direct edit of its own unreviewed entry or record, with
/// `--reason`, replaces the reason its review item shows, and the edit's
/// history row carries it: the analyst reviews the changed content under
/// the agent's newest explanation. For an entry, an account, a host and an
/// IOC.
#[test]
fn an_agents_edit_of_its_own_item_keeps_its_new_reason() {
    use oxl_engine::{
        edit_entry, upsert_account, upsert_ioc, AccountSpec, IocSpec, IocType, Outcome, Privilege,
    };
    const EDITED: &str = "re-read the logon: it came from the jump host";
    let (_d, mut case) = fixture();

    // The entry E-2 the agent made.
    let edit = EntryEdit {
        title: Some("Logon from the jump host".to_string()),
        ..EntryEdit::default()
    };
    edit_entry(&mut case, 2, &edit, &agent(), Some(EDITED))
        .and_then(Outcome::applied)
        .unwrap();
    assert_eq!(
        reasons_of(&case, ReviewKind::Entry, "E-2", ("entry", "2")),
        (EDITED.to_string(), EDITED.to_string())
    );

    // The IOC I-1 the agent made.
    let ioc = |value: &str| IocSpec {
        id: Some(1),
        ioc_type: IocType::Ip,
        value: value.to_string(),
        tool: None,
        attack_ids: Vec::new(),
        note: String::new(),
    };
    upsert_ioc(&mut case, &ioc("203.0.113.8"), &agent(), Some(EDITED))
        .and_then(Outcome::applied)
        .unwrap();
    assert_eq!(
        reasons_of(&case, ReviewKind::Record, "I-1", ("ioc", "1")),
        (EDITED.to_string(), EDITED.to_string())
    );

    // A host and an account the agent makes, then edits.
    let host = |id: Option<i64>, role: &str| HostSpec {
        id,
        name: "WS02".to_string(),
        role: role.to_string(),
        note: String::new(),
    };
    let h = upsert_host(
        &mut case,
        &host(None, ""),
        &agent(),
        Some("seen in the logons"),
    )
    .and_then(Outcome::applied)
    .unwrap()
    .id;
    upsert_host(
        &mut case,
        &host(Some(h), "Workstation"),
        &agent(),
        Some(EDITED),
    )
    .and_then(Outcome::applied)
    .unwrap();
    assert_eq!(
        reasons_of(
            &case,
            ReviewKind::Record,
            &format!("H-{h}"),
            ("host", &h.to_string())
        ),
        (EDITED.to_string(), EDITED.to_string())
    );
    let account = |id: Option<i64>, description: &str| AccountSpec {
        id,
        name: "svc_backup".to_string(),
        domain: Some("ACME".to_string()),
        sid: None,
        description: description.to_string(),
        privilege: Privilege::default(),
        note: String::new(),
    };
    let a = upsert_account(
        &mut case,
        &account(None, ""),
        &agent(),
        Some("seen in the logons"),
    )
    .and_then(Outcome::applied)
    .unwrap()
    .id;
    upsert_account(
        &mut case,
        &account(Some(a), "Backup service"),
        &agent(),
        Some(EDITED),
    )
    .and_then(Outcome::applied)
    .unwrap();
    assert_eq!(
        reasons_of(
            &case,
            ReviewKind::Record,
            &format!("A-{a}"),
            ("account", &a.to_string())
        ),
        (EDITED.to_string(), EDITED.to_string())
    );
}

/// A proposal already stale when the queue is read carries the engine's
/// specific reason, read again from the case: which item of its target
/// changed. No other item has one.
#[test]
fn a_stale_proposal_says_which_item_changed() {
    use oxl_engine::{edit_entry, Outcome};
    let (_d, mut case) = fixture();
    assert!(queue(&case).iter().all(|i| i.stale_reason.is_none()));
    // The analyst retitles E-1 after the agent proposed its own title; the
    // accept finds it, and the proposal is stale.
    let edit = EntryEdit {
        title: Some("The analyst's own title".to_string()),
        ..EntryEdit::default()
    };
    edit_entry(&mut case, 1, &edit, &analyst(), None)
        .and_then(Outcome::applied)
        .unwrap();
    let refused = code(review_accept(
        &mut case,
        &item(ReviewKind::Proposal, "1"),
        None,
        &analyst(),
    ));
    assert_eq!(refused.0, "refused", "{}", refused.1);
    let listed = queue(&case);
    let reasons: Vec<(&str, &str, Option<&str>)> = listed
        .iter()
        .map(|i| {
            (
                i.item.id.as_str(),
                i.state.as_str(),
                i.stale_reason.as_deref(),
            )
        })
        .collect();
    assert_eq!(
        reasons,
        [
            ("E-2", "unreviewed", None),
            ("I-1", "unreviewed", None),
            ("1", "open", None),
            ("1", "stale", Some("E-1 changed since this was proposed")),
            ("2", "open", None),
        ]
    );
}
