//! Malicious and Agent: malicious, derived from the timeline (ruling S2):
//! every reader of a row's mark reads the one view, `ox.row_state`; S and U
//! keep off a row that is evidence; the counts carry every state and each
//! relation's share; the worklist lists every marked row across relations.
//! A stored `malicious` mark (format 6) reads `malicious_flagged` unless the
//! row is evidence on an analyst's live entry. X stores it (`mark_malicious`),
//! S downgrades only one's own, and U (`clear_mark`) clears either stored
//! mark, each as the spec's "Mark actions" table decides; the reader tests
//! store it by SQL.

mod common;

use common::{agent, analyst, loaded, n};
use oxl_engine::Outcome;
use oxl_engine::{
    clear_mark, clear_suspicious, count, delete_entry, detach_row, groups, histogram, history,
    load_run, mark_counts, mark_malicious, mark_suspicious, marks, merged_rows, page, page_view,
    parse_filter, promote_rows, relations, row_detail, set_entry_status, values, Actor, Case,
    EntryStatus, GridQuery, GridState, MarkState, MergedSource, PageOptions, RowOutcome,
    ValueOrder,
};
use std::collections::BTreeMap;

const EVENTS: &str = "evtxtriage_events";
const PREFETCH: &str = "petriage_timeline";

const FAILED_LOGON_WS01: &str =
    "select _ox_row from evtxtriage_events where MapDescription = 'Failed logon'";
const SHARE_SRV01: &str =
    "select _ox_row from evtxtriage_events where MapDescription = 'Network share accessed'";
const RCLONE_WS01: &str = "select _ox_row from evtxtriage_events \
                           where PayloadData1 = 'rclone.exe' and _triage_host = 'WS01'";

fn q(relation: &str) -> GridQuery {
    GridQuery {
        relation: relation.into(),
        ..Default::default()
    }
}

fn with_mark(relation: &str, op: &str, value: &str) -> GridQuery {
    GridQuery {
        filter: Some(
            parse_filter(&format!(
                r#"{{"column": "_mark", "op": "{op}", "value": "{value}"}}"#
            ))
            .unwrap(),
        ),
        ..q(relation)
    }
}

fn promote(case: &mut Case, row: i64, actor: &Actor) -> i64 {
    let out = promote_rows(case, &[row], actor, None).unwrap();
    assert!(out[0].created, "{out:?}");
    out[0].entry_id.unwrap()
}

/// The three rows of one relation, one in each state: an analyst's M gives
/// `malicious`, an agent's M `agent_malicious`, an analyst's S
/// `suspicious`. Each row also carried a mark the derived one must hide or
/// replace: the malicious row was the agent's suspicious row first.
struct Three {
    malicious: i64,
    agent: i64,
    suspicious: i64,
}

fn three(case: &mut Case) -> Three {
    let rows = Three {
        malicious: n(case, FAILED_LOGON_WS01),
        agent: n(case, SHARE_SRV01),
        suspicious: n(case, RCLONE_WS01),
    };
    assert!(mark_suspicious(case, &[rows.malicious], &agent()).unwrap()[0].done);
    promote(case, rows.malicious, &analyst());
    promote(case, rows.agent, &agent());
    assert!(mark_suspicious(case, &[rows.suspicious], &analyst()).unwrap()[0].done);
    rows
}

impl Three {
    fn expected(&self) -> [(i64, MarkState); 3] {
        [
            (self.malicious, MarkState::Malicious),
            (self.agent, MarkState::AgentMalicious),
            (self.suspicious, MarkState::Suspicious),
        ]
    }
}

/// The marked rows of a page, by row id.
fn marked(row_ids: &[i64], marks: &[Option<MarkState>]) -> BTreeMap<i64, MarkState> {
    row_ids
        .iter()
        .zip(marks)
        .filter_map(|(id, m)| Some((*id, (*m)?)))
        .collect()
}

#[test]
fn every_mark_reader_uses_row_state() {
    let (_d, mut case) = loaded();
    let rows = three(&mut case);
    let expected: BTreeMap<i64, MarkState> = rows.expected().into_iter().collect();
    let total = count(&case, &q(EVENTS)).unwrap();

    // The page and the grid's page.
    let p = page(&case, &q(EVENTS), 1000, 0).unwrap();
    assert_eq!(marked(&p.row_ids, &p.marks), expected);
    let state = GridState {
        relation: EVENTS.into(),
        chips: Vec::new(),
        search: Default::default(),
        hosts: Vec::new(),
        sort: Vec::new(),
        columns: None,
        highlight: Vec::new(),
    };
    let opts = PageOptions {
        zone: "UTC".into(),
        rules: Vec::new(),
    };
    let gp = page_view(&case, &state, 1000, 0, &opts).unwrap();
    assert_eq!(marked(&gp.row_ids, &gp.marks), expected);

    // The filter, one state at a time, and its complement.
    for (row, mark) in rows.expected() {
        let spelled = serde_json::to_value(mark).unwrap();
        let spelled = spelled.as_str().unwrap();
        let only = with_mark(EVENTS, "eq", spelled);
        assert_eq!(count(&case, &only).unwrap(), 1, "{spelled}");
        assert_eq!(
            page(&case, &only, 10, 0).unwrap().row_ids,
            [row],
            "{spelled}"
        );
        assert_eq!(
            count(&case, &with_mark(EVENTS, "ne", spelled)).unwrap(),
            total - 1
        );
    }
    assert_eq!(
        count(&case, &with_mark(EVENTS, "eq", "none")).unwrap(),
        total - 3
    );

    // Grouped by the mark: one group per state, each counted as marked.
    let by = ["_mark".to_string()];
    let grouped: BTreeMap<Option<String>, (u64, u64)> = groups(&case, &q(EVENTS), &by, &[], 50, 0)
        .unwrap()
        .items
        .into_iter()
        .map(|g| (g.key, (g.count, g.suspicious)))
        .collect();
    let some = |s: &str| Some(s.to_string());
    assert_eq!(
        grouped,
        BTreeMap::from([
            (some("agent_malicious"), (1, 1)),
            (some("malicious"), (1, 1)),
            (some("suspicious"), (1, 1)),
            (None, (total - 3, 0)),
        ])
    );

    // The Values tab on the mark.
    let listed: BTreeMap<Option<String>, u64> =
        values(&case, &state, "_mark", &[], None, ValueOrder::Value, 50, 0)
            .unwrap()
            .items
            .into_iter()
            .map(|v| (v.value, v.count))
            .collect();
    assert_eq!(
        listed,
        BTreeMap::from([
            (some("agent_malicious"), 1),
            (some("malicious"), 1),
            (some("suspicious"), 1),
            (None, total - 3),
        ])
    );

    // The histogram's marked count: all three rows are timed.
    let h = histogram(&case, &q(EVENTS), None, 60, "UTC").unwrap();
    assert_eq!(h.buckets.iter().map(|b| b.suspicious).sum::<u64>(), 3);

    // The merged list around WS01's two marked rows, and SRV01's one.
    for (host, at) in [
        ("WS01", "2026-01-05T02:15:00Z"),
        ("SRV01", "2026-01-05T02:30:00Z"),
    ] {
        let source = MergedSource::Around {
            host: host.into(),
            at: at.into(),
            window_seconds: 3600,
        };
        let listed = merged_rows(&case, &source, 1000, 0).unwrap().items;
        let got: BTreeMap<i64, MarkState> = listed
            .iter()
            .filter(|r| r.relation == EVENTS)
            .filter_map(|r| Some((r.row_id, r.mark?)))
            .collect();
        let want: BTreeMap<i64, MarkState> = expected
            .iter()
            .filter(|(id, _)| listed.iter().any(|r| r.row_id == **id))
            .map(|(id, m)| (*id, *m))
            .collect();
        assert!(!want.is_empty(), "{host}: none of the marked rows listed");
        assert_eq!(got, want, "{host}");
    }

    // The row detail and the marks listing, with who each mark is from.
    for (row, mark) in rows.expected() {
        let detail = row_detail(&case, row).unwrap();
        assert_eq!(detail.mark, Some(mark), "row {row}");
    }
    assert_eq!(
        row_detail(&case, rows.agent).unwrap().marked_by.as_deref(),
        Some("agent:claude")
    );
    let listed: BTreeMap<i64, (MarkState, String)> = marks(&case, None, 50, 0)
        .unwrap()
        .items
        .into_iter()
        .map(|m| (m.row_id, (m.mark, m.marked_by)))
        .collect();
    assert_eq!(
        listed,
        BTreeMap::from([
            (
                rows.malicious,
                (MarkState::Malicious, "analyst:tester".to_string())
            ),
            (
                rows.agent,
                (MarkState::AgentMalicious, "agent:claude".to_string())
            ),
            (
                rows.suspicious,
                (MarkState::Suspicious, "analyst:tester".to_string())
            ),
        ])
    );
}

#[test]
fn s_and_u_are_refused_on_a_malicious_row() {
    let (_d, mut case) = loaded();
    let row = n(&case, FAILED_LOGON_WS01);
    let entry = promote(&mut case, row, &analyst());
    for actor in [analyst(), agent()] {
        for (what, out) in [
            ("S", mark_suspicious(&mut case, &[row], &actor).unwrap()),
            ("U", clear_suspicious(&mut case, &[row], &actor).unwrap()),
        ] {
            assert!(!out[0].done, "{what} by {actor:?}: {out:?}");
            let reason = out[0].reason.as_deref().unwrap();
            assert!(
                reason.contains(&format!("E-{entry}")) && reason.contains("detach it there"),
                "{what} by {actor:?}: {reason}"
            );
        }
    }
    assert_eq!(
        n(
            &case,
            &format!("select count(*) from ox.row_mark where row_id = {row}")
        ),
        0
    );
    assert_eq!(
        page(&case, &with_mark(EVENTS, "eq", "malicious"), 10, 0)
            .unwrap()
            .row_ids,
        [row]
    );
}

#[test]
fn an_analysts_s_takes_over_an_agents_mark() {
    let (_d, mut case) = loaded();
    let row = n(&case, RCLONE_WS01);
    assert!(mark_suspicious(&mut case, &[row], &agent()).unwrap()[0].done);
    assert_eq!(
        row_detail(&case, row).unwrap().marked_by.as_deref(),
        Some("agent:claude")
    );
    assert!(mark_suspicious(&mut case, &[row], &analyst()).unwrap()[0].done);
    let detail = row_detail(&case, row).unwrap();
    assert_eq!(detail.mark, Some(MarkState::Suspicious));
    assert_eq!(detail.marked_by.as_deref(), Some("analyst:tester"));
    // Now the analyst's: the agent may no longer clear it.
    let refused = &clear_suspicious(&mut case, &[row], &agent()).unwrap()[0];
    assert!(!refused.done);
    assert!(
        refused
            .reason
            .as_deref()
            .unwrap()
            .contains("analyst:tester"),
        "{refused:?}"
    );
}

#[test]
fn an_agent_may_not_clear_an_analysts_mark() {
    let (_d, mut case) = loaded();
    let row = n(&case, RCLONE_WS01);
    assert!(mark_suspicious(&mut case, &[row], &analyst()).unwrap()[0].done);
    let refused = &clear_suspicious(&mut case, &[row], &agent()).unwrap()[0];
    assert!(!refused.done);
    let reason = refused.reason.as_deref().unwrap();
    assert!(
        reason.contains("analyst:tester") && reason.contains("only an analyst"),
        "{reason}"
    );
    // Nor the analyst's derived mark, whose owner is the entry.
    let held = n(&case, FAILED_LOGON_WS01);
    let entry = promote(&mut case, held, &analyst());
    let refused = &clear_suspicious(&mut case, &[held], &agent()).unwrap()[0];
    assert!(!refused.done);
    assert!(
        refused
            .reason
            .as_deref()
            .unwrap()
            .contains(&format!("E-{entry}")),
        "{refused:?}"
    );
}

#[test]
fn agent_entry_rows_are_agent_malicious_until_reviewed() {
    let (_d, mut case) = loaded();
    let row = n(&case, FAILED_LOGON_WS01);
    let entry = promote(&mut case, row, &agent());
    let only = with_mark(EVENTS, "eq", "agent_malicious");
    let state_of = |case: &Case| {
        let p = page(case, &q(EVENTS), 1000, 0).unwrap();
        marked(&p.row_ids, &p.marks)
    };
    assert_eq!(
        state_of(&case),
        BTreeMap::from([(row, MarkState::AgentMalicious)])
    );
    assert_eq!(page(&case, &only, 10, 0).unwrap().row_ids, [row]);
    let counts = mark_counts(&case).unwrap();
    assert_eq!(
        (counts.suspicious, counts.malicious, counts.agent_malicious),
        (0, 0, 1)
    );
    // An agent may not mark it over: the row is already marked.
    assert!(!mark_suspicious(&mut case, &[row], &agent()).unwrap()[0].done);

    set_entry_status(&mut case, entry, EntryStatus::Reviewed, &analyst()).unwrap();
    assert_eq!(
        state_of(&case),
        BTreeMap::from([(row, MarkState::Malicious)])
    );
    assert_eq!(count(&case, &only).unwrap(), 0);
    let counts = mark_counts(&case).unwrap();
    assert_eq!(
        (counts.suspicious, counts.malicious, counts.agent_malicious),
        (0, 1, 0)
    );
}

#[test]
fn counts_by_relation_match_the_filter() {
    let (_d, mut case) = loaded();
    three(&mut case);
    // A second relation, with marks of its own.
    let prefetch = n(
        &case,
        &format!("select min(_ox_row) from {PREFETCH} where _triage_host = 'WS01'"),
    );
    let prefetch_2 = n(
        &case,
        &format!("select max(_ox_row) from {PREFETCH} where _triage_host = 'WS01'"),
    );
    assert_ne!(prefetch, prefetch_2);
    promote(&mut case, prefetch, &analyst());
    assert!(mark_suspicious(&mut case, &[prefetch_2], &agent()).unwrap()[0].done);

    let counts = mark_counts(&case).unwrap();
    let mut seen = 0;
    for relation in relations(&case).unwrap() {
        let name = &relation.name;
        let of = counts.by_relation.iter().find(|r| &r.relation == name);
        let by_filter = |mark: &str| count(&case, &with_mark(name, "eq", mark)).unwrap();
        let (s, m, a) = (
            by_filter("suspicious"),
            by_filter("malicious"),
            by_filter("agent_malicious"),
        );
        match of {
            Some(r) => {
                seen += 1;
                assert_eq!(
                    (r.suspicious, r.malicious, r.agent_malicious),
                    (s, m, a),
                    "{name}"
                );
                assert!(s + m + a > 0, "{name} is listed with no marks");
            }
            None => assert_eq!((s, m, a), (0, 0, 0), "{name}"),
        }
    }
    assert_eq!(seen, counts.by_relation.len(), "a relation listed twice");
    assert_eq!(
        counts
            .by_relation
            .iter()
            .map(|r| (
                r.relation.as_str(),
                r.suspicious,
                r.malicious,
                r.agent_malicious
            ))
            .collect::<Vec<_>>(),
        [(EVENTS, 1, 1, 1), (PREFETCH, 1, 1, 0)]
    );
    assert_eq!(
        (counts.suspicious, counts.malicious, counts.agent_malicious),
        (2, 2, 1)
    );
}

#[test]
fn the_worklist_lists_every_marked_row_across_relations_in_time_order() {
    let (_d, mut case) = loaded();
    let rows = three(&mut case);
    let prefetch = n(
        &case,
        &format!("select min(_ox_row) from {PREFETCH} where _triage_host = 'WS01'"),
    );
    assert!(mark_suspicious(&mut case, &[prefetch], &analyst()).unwrap()[0].done);

    let listed = |marks: Vec<MarkState>| {
        merged_rows(&case, &MergedSource::Marked { marks }, 1000, 0)
            .unwrap()
            .items
    };
    let all = listed(vec![
        MarkState::Suspicious,
        MarkState::Malicious,
        MarkState::AgentMalicious,
    ]);
    let ids: Vec<i64> = all.iter().map(|r| r.row_id).collect();
    let mut want = vec![rows.malicious, rows.agent, rows.suspicious, prefetch];
    want.sort_unstable();
    let mut got = ids.clone();
    got.sort_unstable();
    assert_eq!(got, want);
    assert!(all.iter().any(|r| r.relation == PREFETCH));
    // Time ascending, untimed last.
    let times: Vec<Option<&str>> = all.iter().map(|r| r.time.as_deref()).collect();
    let mut sorted = times.clone();
    sorted.sort_by(|a, b| match (a, b) {
        (Some(a), Some(b)) => a.cmp(b),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => std::cmp::Ordering::Equal,
    });
    assert_eq!(times, sorted);
    for r in &all {
        assert!(r.mark.is_some(), "{r:?}");
    }

    let suspicious: Vec<i64> = listed(vec![MarkState::Suspicious])
        .iter()
        .map(|r| r.row_id)
        .collect();
    let mut want = vec![rows.suspicious, prefetch];
    want.sort_unstable();
    let mut got = suspicious;
    got.sort_unstable();
    assert_eq!(got, want);
    assert_eq!(
        listed(vec![MarkState::AgentMalicious])
            .iter()
            .map(|r| r.row_id)
            .collect::<Vec<_>>(),
        [rows.agent]
    );
    assert!(listed(Vec::new()).is_empty());

    // As the app sends it.
    let source: MergedSource =
        serde_json::from_str(r#"{"marked": {"marks": ["malicious"]}}"#).unwrap();
    assert_eq!(
        merged_rows(&case, &source, 10, 0)
            .unwrap()
            .items
            .iter()
            .map(|r| r.row_id)
            .collect::<Vec<_>>(),
        [rows.malicious]
    );
}

/// A case opened read-only below format 3 has no `ox.row_state`: every
/// reader falls back to the suspicious marks it holds.
#[test]
fn a_case_below_format_3_reads_its_suspicious_marks() {
    let d = oxl_fixtures::tempdir().unwrap();
    let path = d.path().join("v2.case.duckdb");
    let mut case = Case::create_at_format_2(&path, "IR-1", &analyst()).unwrap();
    load_run(
        &mut case,
        &oxl_fixtures::two_hosts(&d.path().join("a")),
        &analyst(),
    )
    .unwrap();
    let row = n(&case, RCLONE_WS01);
    assert!(mark_suspicious(&mut case, &[row], &analyst()).unwrap()[0].done);
    drop(case);

    let case = Case::open_read_only(&path).unwrap();
    assert_eq!(case.format(), 2);
    let p = page(&case, &q(EVENTS), 1000, 0).unwrap();
    assert_eq!(
        marked(&p.row_ids, &p.marks),
        BTreeMap::from([(row, MarkState::Suspicious)])
    );
    assert_eq!(
        page(&case, &with_mark(EVENTS, "eq", "suspicious"), 10, 0)
            .unwrap()
            .row_ids,
        [row]
    );
    assert_eq!(
        count(&case, &with_mark(EVENTS, "eq", "malicious")).unwrap(),
        0
    );
    let counts = mark_counts(&case).unwrap();
    assert_eq!(
        (counts.suspicious, counts.malicious, counts.agent_malicious),
        (1, 0, 0)
    );
    assert_eq!(counts.by_relation.len(), 1);
    assert_eq!(
        row_detail(&case, row).unwrap().mark,
        Some(MarkState::Suspicious)
    );
    assert_eq!(marks(&case, None, 10, 0).unwrap().items.len(), 1);
    let worklist = MergedSource::Marked {
        marks: vec![MarkState::Suspicious, MarkState::Malicious],
    };
    assert_eq!(
        merged_rows(&case, &worklist, 10, 0)
            .unwrap()
            .items
            .iter()
            .map(|r| r.row_id)
            .collect::<Vec<_>>(),
        [row]
    );
}

/// An analyst's S on an Agent: malicious row is allowed and stored under the
/// derived mark; once the agent's evidence is detached the row shows the
/// analyst's Suspicious mark. An agent's S on that row is refused.
#[test]
fn an_analysts_s_on_an_agent_malicious_row_is_kept_under_it() {
    let (_d, mut case) = loaded();
    let row = n(&case, SHARE_SRV01);
    let entry = promote(&mut case, row, &agent());
    assert_eq!(
        row_detail(&case, row).unwrap().mark,
        Some(MarkState::AgentMalicious)
    );

    let refused = &mark_suspicious(&mut case, &[row], &agent()).unwrap()[0];
    assert!(!refused.done, "{refused:?}");
    assert!(
        refused
            .reason
            .as_deref()
            .unwrap()
            .contains(&format!("E-{entry}")),
        "{refused:?}"
    );

    let done = &mark_suspicious(&mut case, &[row], &analyst()).unwrap()[0];
    assert!(done.done, "{done:?}");
    assert_eq!(
        n(
            &case,
            &format!(
                "select count(*) from ox.row_mark where row_id = {row} \
                 and mark = 'suspicious' and marked_by = 'analyst:tester'"
            )
        ),
        1
    );
    // Still Agent: malicious while the agent's entry holds it.
    let detail = row_detail(&case, row).unwrap();
    assert_eq!(detail.mark, Some(MarkState::AgentMalicious));
    assert_eq!(detail.marked_by.as_deref(), Some("agent:claude"));

    detach_row(&mut case, entry, row, &agent(), None)
        .and_then(Outcome::applied)
        .unwrap();
    let detail = row_detail(&case, row).unwrap();
    assert_eq!(detail.mark, Some(MarkState::Suspicious));
    assert_eq!(detail.marked_by.as_deref(), Some("analyst:tester"));
    assert_eq!(
        page(&case, &with_mark(EVENTS, "eq", "suspicious"), 10, 0)
            .unwrap()
            .row_ids,
        [row]
    );
}

/// Store a `malicious` mark on each of `rows`, set by the test's analyst, by
/// SQL on the closed case file, and open the case again: the reader tests
/// keep off the write path they would otherwise depend on.
fn flagged(case: Case, rows: &[i64]) -> Case {
    let path = case.path().to_path_buf();
    drop(case);
    {
        let conn = duckdb::Connection::open(&path).unwrap();
        for row in rows {
            conn.execute(
                "INSERT INTO ox.row_mark (row_id, mark, marked_by, marked_at) \
                 VALUES (?, 'malicious', 'analyst:tester', '2026-01-01T00:00:00.000000Z')",
                [row],
            )
            .unwrap();
        }
    }
    Case::open(&path).unwrap()
}

#[test]
fn a_stored_malicious_row_is_malicious_flagged() {
    let (_d, case) = loaded();
    let row = n(&case, RCLONE_WS01);
    let case = flagged(case, &[row]);
    let detail = row_detail(&case, row).unwrap();
    assert_eq!(detail.mark, Some(MarkState::MaliciousFlagged));
    assert_eq!(detail.marked_by.as_deref(), Some("analyst:tester"));
    let p = page(&case, &q(EVENTS), 1000, 0).unwrap();
    assert_eq!(
        marked(&p.row_ids, &p.marks),
        BTreeMap::from([(row, MarkState::MaliciousFlagged)])
    );
    assert_eq!(
        serde_json::to_value(MarkState::MaliciousFlagged).unwrap(),
        "malicious_flagged"
    );
}

#[test]
fn evidence_on_an_analyst_entry_hides_the_stored_flag() {
    let (_d, mut case) = loaded();
    let row = n(&case, RCLONE_WS01);
    let entry = promote(&mut case, row, &analyst());
    let mut case = flagged(case, &[row]);
    assert_eq!(
        row_detail(&case, row).unwrap().mark,
        Some(MarkState::Malicious)
    );

    delete_entry(&mut case, entry, &analyst(), None)
        .and_then(Outcome::applied)
        .unwrap();
    assert_eq!(
        row_detail(&case, row).unwrap().mark,
        Some(MarkState::MaliciousFlagged)
    );
}

#[test]
fn an_analysts_flag_outranks_an_agents_entry() {
    let (_d, mut case) = loaded();
    let row = n(&case, SHARE_SRV01);
    promote(&mut case, row, &agent());
    assert_eq!(
        row_detail(&case, row).unwrap().mark,
        Some(MarkState::AgentMalicious)
    );
    let case = flagged(case, &[row]);
    let detail = row_detail(&case, row).unwrap();
    assert_eq!(detail.mark, Some(MarkState::MaliciousFlagged));
    assert_eq!(detail.marked_by.as_deref(), Some("analyst:tester"));
}

#[test]
fn mark_filter_accepts_malicious_flagged() {
    let (_d, mut case) = loaded();
    let on_timeline = n(&case, FAILED_LOGON_WS01);
    promote(&mut case, on_timeline, &analyst());
    let row = n(&case, RCLONE_WS01);
    let case = flagged(case, &[row]);
    let only = GridQuery {
        filter: Some(
            parse_filter(r#"{"column": "_mark", "op": "in", "value": ["malicious_flagged"]}"#)
                .unwrap(),
        ),
        ..q(EVENTS)
    };
    assert_eq!(page(&case, &only, 10, 0).unwrap().row_ids, [row]);
    assert_eq!(
        page(&case, &with_mark(EVENTS, "eq", "malicious"), 10, 0)
            .unwrap()
            .row_ids,
        [on_timeline]
    );
}

#[test]
fn counts_split_flagged_from_on_timeline() {
    let (_d, mut case) = loaded();
    let on_timeline = n(&case, FAILED_LOGON_WS01);
    promote(&mut case, on_timeline, &analyst());
    let row = n(&case, RCLONE_WS01);
    let case = flagged(case, &[row]);
    let counts = mark_counts(&case).unwrap();
    assert_eq!(
        (
            counts.suspicious,
            counts.malicious,
            counts.malicious_flagged,
            counts.agent_malicious
        ),
        (0, 1, 1, 0)
    );
    assert_eq!(
        counts
            .by_relation
            .iter()
            .map(|r| (r.relation.as_str(), r.malicious, r.malicious_flagged))
            .collect::<Vec<_>>(),
        [(EVENTS, 1, 1)]
    );
}

/// Another analyst than the test's own.
fn other_analyst() -> Actor {
    Actor::Analyst("other".into())
}

/// The mark `ox.row_mark` stores for `row`, and who set it; `None` for none.
fn stored(case: &Case, row: i64) -> Option<(String, String)> {
    let path = format!("select count(*) from ox.row_mark where row_id = {row}");
    match n(case, &path) {
        0 => None,
        1 => {
            let text = |column: &str| {
                case.scalar_text(&format!(
                    "select {column} from ox.row_mark where row_id = {row}"
                ))
                .unwrap()
                .unwrap()
            };
            Some((text("mark"), text("marked_by")))
        }
        many => panic!("row {row} carries {many} marks"),
    }
}

fn pair(mark: &str, by: &str) -> Option<(String, String)> {
    Some((mark.to_string(), by.to_string()))
}

fn state(case: &Case, row: i64) -> Option<MarkState> {
    row_detail(case, row).unwrap().mark
}

/// The `ox.history` rows about `row`'s mark, oldest first, as
/// `(action, before's mark, after's mark)`.
fn mark_history(case: &Case, row: i64) -> Vec<(String, Option<String>, Option<String>)> {
    let mark_of = |json: &Option<serde_json::Value>| {
        json.as_ref()
            .map(|j| j["mark"].as_str().unwrap().to_string())
    };
    let mut rows: Vec<_> = history(case, Some("row_mark"), Some(&row.to_string()), 1000, 0)
        .unwrap()
        .items
        .into_iter()
        .map(|h| (h.id, h.action, mark_of(&h.before), mark_of(&h.after)))
        .collect();
    rows.sort_by_key(|(id, ..)| *id);
    rows.into_iter().map(|(_, a, b, c)| (a, b, c)).collect()
}

fn row_mark_history(case: &Case) -> i64 {
    n(
        case,
        "select count(*) from ox.history where target_kind = 'row_mark'",
    )
}

fn changed(out: &RowOutcome) {
    assert!(out.done && out.reason.is_none(), "{out:?}");
}

#[test]
fn x_on_unmarked_stores_malicious() {
    let (_d, mut case) = loaded();
    let row = n(&case, RCLONE_WS01);
    changed(&mark_malicious(&mut case, &[row], &analyst()).unwrap()[0]);
    assert_eq!(stored(&case, row), pair("malicious", "analyst:tester"));
    assert_eq!(state(&case, row), Some(MarkState::MaliciousFlagged));
    // The marks listing gives when it was set.
    let listed = marks(&case, None, 10, 0).unwrap().items;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].mark, MarkState::MaliciousFlagged);
    assert!(!listed[0].marked_at.is_empty(), "{listed:?}");
}

#[test]
fn x_on_suspicious_replaces_it() {
    let (_d, mut case) = loaded();
    let mine = n(&case, RCLONE_WS01);
    let agents = n(&case, FAILED_LOGON_WS01);
    let others = n(&case, SHARE_SRV01);
    assert!(mark_suspicious(&mut case, &[mine], &analyst()).unwrap()[0].done);
    assert!(mark_suspicious(&mut case, &[agents], &agent()).unwrap()[0].done);
    assert!(mark_suspicious(&mut case, &[others], &other_analyst()).unwrap()[0].done);
    for out in mark_malicious(&mut case, &[mine, agents, others], &analyst()).unwrap() {
        changed(&out);
        assert_eq!(
            stored(&case, out.row_id),
            pair("malicious", "analyst:tester")
        );
        assert_eq!(state(&case, out.row_id), Some(MarkState::MaliciousFlagged));
    }
    // A take-over leaves the agent's batch.
    assert_eq!(
        n(
            &case,
            &format!(
                "select count(*) from ox.row_mark where row_id = {agents} and batch_id is null"
            )
        ),
        1
    );
}

#[test]
fn x_on_flagged_is_unchanged_already_marked() {
    let (_d, mut case) = loaded();
    let row = n(&case, RCLONE_WS01);
    changed(&mark_malicious(&mut case, &[row], &other_analyst()).unwrap()[0]);
    let before = row_mark_history(&case);
    // Another analyst's X: done, unchanged, naming who flagged it.
    let out = &mark_malicious(&mut case, &[row], &analyst()).unwrap()[0];
    assert!(out.done, "{out:?}");
    let reason = out.reason.as_deref().unwrap();
    assert!(
        reason.contains("already marked") && reason.contains("analyst:other"),
        "{reason}"
    );
    // The flagger's own X again: a quiet no-op.
    let own = &mark_malicious(&mut case, &[row], &other_analyst()).unwrap()[0];
    assert_eq!((own.done, own.reason.as_deref()), (true, None), "{own:?}");
    assert_eq!(stored(&case, row), pair("malicious", "analyst:other"));
    assert_eq!(row_mark_history(&case), before);
}

#[test]
fn my_own_mark_asked_again_is_a_quiet_no_op() {
    let (_d, mut case) = loaded();
    let suspicious = n(&case, FAILED_LOGON_WS01);
    let flagged = n(&case, RCLONE_WS01);
    changed(&mark_suspicious(&mut case, &[suspicious], &analyst()).unwrap()[0]);
    changed(&mark_malicious(&mut case, &[flagged], &analyst()).unwrap()[0]);
    let before = row_mark_history(&case);
    // S over my own Suspicious mark and X over my own flag: done, no reason, nothing written.
    for out in [
        &mark_suspicious(&mut case, &[suspicious], &analyst()).unwrap()[0],
        &mark_malicious(&mut case, &[flagged], &analyst()).unwrap()[0],
    ] {
        assert_eq!((out.done, out.reason.as_deref()), (true, None), "{out:?}");
    }
    assert_eq!(
        stored(&case, suspicious),
        pair("suspicious", "analyst:tester")
    );
    assert_eq!(stored(&case, flagged), pair("malicious", "analyst:tester"));
    assert_eq!(row_mark_history(&case), before);
    // Another analyst's Suspicious mark under my S still names them.
    let out = &mark_suspicious(&mut case, &[suspicious], &other_analyst()).unwrap()[0];
    assert!(out.done, "{out:?}");
    assert!(
        out.reason.as_deref().unwrap().contains("analyst:tester"),
        "{out:?}"
    );
}

#[test]
fn x_on_evidence_stores_the_flag_under_it() {
    let (_d, mut case) = loaded();
    let row = n(&case, RCLONE_WS01);
    let entry = promote(&mut case, row, &analyst());
    changed(&mark_malicious(&mut case, &[row], &analyst()).unwrap()[0]);
    assert_eq!(stored(&case, row), pair("malicious", "analyst:tester"));
    assert_eq!(state(&case, row), Some(MarkState::Malicious));
    delete_entry(&mut case, entry, &analyst(), None)
        .and_then(Outcome::applied)
        .unwrap();
    assert_eq!(state(&case, row), Some(MarkState::MaliciousFlagged));
}

#[test]
fn x_on_agent_malicious_shows_flagged() {
    let (_d, mut case) = loaded();
    let row = n(&case, SHARE_SRV01);
    promote(&mut case, row, &agent());
    assert_eq!(state(&case, row), Some(MarkState::AgentMalicious));
    changed(&mark_malicious(&mut case, &[row], &analyst()).unwrap()[0]);
    let detail = row_detail(&case, row).unwrap();
    assert_eq!(detail.mark, Some(MarkState::MaliciousFlagged));
    assert_eq!(detail.marked_by.as_deref(), Some("analyst:tester"));
    // The agent's S finds it marked by the analyst, as the view shows it.
    let refused = &mark_suspicious(&mut case, &[row], &agent()).unwrap()[0];
    assert!(!refused.done, "{refused:?}");
    assert!(
        refused
            .reason
            .as_deref()
            .unwrap()
            .contains("analyst:tester"),
        "{refused:?}"
    );
}

#[test]
fn an_agent_may_not_store_malicious() {
    let (_d, mut case) = loaded();
    let unmarked = n(&case, RCLONE_WS01);
    let own = n(&case, FAILED_LOGON_WS01);
    assert!(mark_suspicious(&mut case, &[own], &agent()).unwrap()[0].done);
    let before = row_mark_history(&case);
    let batches = n(&case, "select count(*) from ox.agent_batch");
    let out = mark_malicious(&mut case, &[unmarked, own], &agent()).unwrap();
    assert_eq!(out.len(), 2);
    for out in &out {
        assert!(!out.done, "{out:?}");
        let reason = out.reason.as_deref().unwrap();
        assert!(
            reason.contains("agent") && reason.contains("Malicious"),
            "{reason}"
        );
    }
    assert_eq!(stored(&case, unmarked), None);
    assert_eq!(stored(&case, own), pair("suspicious", "agent:claude"));
    assert_eq!(row_mark_history(&case), before);
    assert_eq!(n(&case, "select count(*) from ox.agent_batch"), batches);
}

#[test]
fn s_downgrades_my_own_flag() {
    let (_d, mut case) = loaded();
    let row = n(&case, RCLONE_WS01);
    changed(&mark_malicious(&mut case, &[row], &analyst()).unwrap()[0]);
    changed(&mark_suspicious(&mut case, &[row], &analyst()).unwrap()[0]);
    assert_eq!(stored(&case, row), pair("suspicious", "analyst:tester"));
    assert_eq!(state(&case, row), Some(MarkState::Suspicious));
}

#[test]
fn s_leaves_another_analysts_flag_and_names_them() {
    let (_d, mut case) = loaded();
    let row = n(&case, RCLONE_WS01);
    changed(&mark_malicious(&mut case, &[row], &other_analyst()).unwrap()[0]);
    let before = row_mark_history(&case);
    // As S on another analyst's Suspicious mark: done, unchanged, and why.
    let out = &mark_suspicious(&mut case, &[row], &analyst()).unwrap()[0];
    assert!(out.done, "{out:?}");
    assert!(
        out.reason.as_deref().unwrap().contains("analyst:other"),
        "{out:?}"
    );
    assert_eq!(stored(&case, row), pair("malicious", "analyst:other"));
    assert_eq!(state(&case, row), Some(MarkState::MaliciousFlagged));
    assert_eq!(row_mark_history(&case), before);
    // An agent's S is refused, as on any marked row.
    assert!(!mark_suspicious(&mut case, &[row], &agent()).unwrap()[0].done);
}

#[test]
fn s_on_evidence_is_refused_naming_the_entry() {
    let (_d, mut case) = loaded();
    let row = n(&case, RCLONE_WS01);
    let entry = promote(&mut case, row, &analyst());
    changed(&mark_malicious(&mut case, &[row], &analyst()).unwrap()[0]);
    for actor in [analyst(), agent()] {
        let out = &mark_suspicious(&mut case, &[row], &actor).unwrap()[0];
        assert!(!out.done, "{out:?}");
        let reason = out.reason.as_deref().unwrap();
        assert!(
            reason.contains(&format!("E-{entry}")) && reason.contains("detach it there"),
            "{reason}"
        );
    }
    assert_eq!(stored(&case, row), pair("malicious", "analyst:tester"));
}

#[test]
fn u_clears_either_stored_mark() {
    let (_d, mut case) = loaded();
    let suspicious = n(&case, RCLONE_WS01);
    let malicious = n(&case, FAILED_LOGON_WS01);
    let over_agent = n(&case, SHARE_SRV01);
    assert!(mark_suspicious(&mut case, &[suspicious], &analyst()).unwrap()[0].done);
    changed(&mark_malicious(&mut case, &[malicious], &other_analyst()).unwrap()[0]);
    promote(&mut case, over_agent, &agent());
    changed(&mark_malicious(&mut case, &[over_agent], &analyst()).unwrap()[0]);
    // An agent may not clear an analyst's flag.
    let refused = &clear_mark(&mut case, &[malicious], &agent()).unwrap()[0];
    assert!(!refused.done, "{refused:?}");
    for out in clear_mark(&mut case, &[suspicious, malicious, over_agent], &analyst()).unwrap() {
        changed(&out);
        assert_eq!(stored(&case, out.row_id), None);
    }
    assert_eq!(state(&case, suspicious), None);
    assert_eq!(state(&case, malicious), None);
    // The agent's entry still holds it.
    assert_eq!(state(&case, over_agent), Some(MarkState::AgentMalicious));
    // clear_suspicious is clear_mark.
    changed(&mark_malicious(&mut case, &[malicious], &analyst()).unwrap()[0]);
    changed(&clear_suspicious(&mut case, &[malicious], &analyst()).unwrap()[0]);
    assert_eq!(stored(&case, malicious), None);
}

#[test]
fn u_on_evidence_removes_the_flag_under_it_and_says_so() {
    let (_d, mut case) = loaded();
    let row = n(&case, RCLONE_WS01);
    let entry = promote(&mut case, row, &analyst());
    changed(&mark_malicious(&mut case, &[row], &analyst()).unwrap()[0]);
    let out = &clear_mark(&mut case, &[row], &analyst()).unwrap()[0];
    assert!(out.done, "{out:?}");
    assert!(
        out.reason
            .as_deref()
            .unwrap()
            .contains(&format!("E-{entry}")),
        "{out:?}"
    );
    assert_eq!(stored(&case, row), None);
    assert_eq!(state(&case, row), Some(MarkState::Malicious));
    // With nothing stored under it, U is refused as before.
    let refused = &clear_mark(&mut case, &[row], &analyst()).unwrap()[0];
    assert!(!refused.done, "{refused:?}");
    assert!(
        refused
            .reason
            .as_deref()
            .unwrap()
            .contains(&format!("E-{entry}")),
        "{refused:?}"
    );
}

#[test]
fn attaching_keeps_a_stored_malicious_and_drops_a_suspicious() {
    let (_d, mut case) = loaded();
    let flagged_row = n(&case, RCLONE_WS01);
    let suspicious = n(&case, FAILED_LOGON_WS01);
    changed(&mark_malicious(&mut case, &[flagged_row], &analyst()).unwrap()[0]);
    assert!(mark_suspicious(&mut case, &[suspicious], &analyst()).unwrap()[0].done);
    let entry = promote(&mut case, flagged_row, &analyst());
    let other = promote(&mut case, suspicious, &analyst());
    assert_eq!(
        stored(&case, flagged_row),
        pair("malicious", "analyst:tester")
    );
    assert_eq!(stored(&case, suspicious), None);
    assert_eq!(state(&case, flagged_row), Some(MarkState::Malicious));
    // The attach recorded clearing the suspicious mark only.
    assert_eq!(
        mark_history(&case, flagged_row),
        [("mark_set".to_string(), None, Some("malicious".to_string()))]
    );
    assert_eq!(
        mark_history(&case, suspicious).last().unwrap().0,
        "mark_clear"
    );
    for e in [entry, other] {
        delete_entry(&mut case, e, &analyst(), None)
            .and_then(Outcome::applied)
            .unwrap();
    }
    assert_eq!(state(&case, flagged_row), Some(MarkState::MaliciousFlagged));
    assert_eq!(state(&case, suspicious), None);
}

#[test]
fn a_stored_malicious_follows_its_row_on_rebind() {
    // The fixture `supersede.rs` uses for a Suspicious mark following its row.
    const SVCH0ST_WS01: &str = "SELECT _ox_row FROM petriage_timeline \
                                WHERE ExecutableName = 'SVCH0ST.EXE' AND _triage_host = 'WS01'";
    let (d, mut case) = loaded();
    let old_row = n(&case, SVCH0ST_WS01);
    changed(&mark_malicious(&mut case, &[old_row], &analyst()).unwrap()[0]);
    let report = load_run(
        &mut case,
        &oxl_fixtures::rerun_ws01_prefetch(&d.path().join("b")),
        &analyst(),
    )
    .unwrap();
    assert_eq!(
        (report.superseded[0].moved, report.superseded[0].left_behind),
        (1, 0)
    );
    let new_row = n(&case, SVCH0ST_WS01);
    assert_ne!(new_row, old_row);
    assert_eq!(stored(&case, old_row), None);
    assert_eq!(stored(&case, new_row), pair("malicious", "analyst:tester"));
    assert_eq!(state(&case, new_row), Some(MarkState::MaliciousFlagged));
    assert_eq!(state(&case, old_row), None);
    // It clears where it went.
    changed(&clear_mark(&mut case, &[new_row], &analyst()).unwrap()[0]);
    assert_eq!(n(&case, "select count(*) from ox.row_mark"), 0);
}

/// A row's mark history, as `mark_history` gives it.
type MarkHistory = Vec<(String, Option<String>, Option<String>)>;

/// The history entries each of `rows` gained since `before` (as
/// `mark_history` gave them then, row for row).
fn gained(case: &Case, rows: &[i64], before: &[MarkHistory]) -> Vec<MarkHistory> {
    rows.iter()
        .zip(before)
        .map(|(&row, was)| {
            let now = mark_history(case, row);
            assert_eq!(
                &now[..was.len()],
                &was[..],
                "row {row}'s history was rewritten"
            );
            now[was.len()..].to_vec()
        })
        .collect()
}

#[test]
fn a_mixed_batch_gets_one_outcome_per_row_and_writes_only_the_done_ones() {
    let (d, mut case) = loaded();
    let out_of_view = n(
        &case,
        "SELECT _ox_row FROM petriage_timeline \
         WHERE ExecutableName = 'SVCH0ST.EXE' AND _triage_host = 'WS01'",
    );
    load_run(
        &mut case,
        &oxl_fixtures::rerun_ws01_prefetch(&d.path().join("b")),
        &analyst(),
    )
    .unwrap();
    let evidence = n(&case, FAILED_LOGON_WS01);
    let flagged_row = n(&case, RCLONE_WS01);
    let suspicious = n(
        &case,
        &format!("select _ox_row from {PREFETCH} where _triage_host = 'SRV01'"),
    );
    let agent_held = n(&case, SHARE_SRV01);
    let entry = promote(&mut case, evidence, &analyst());
    changed(&mark_malicious(&mut case, &[flagged_row], &other_analyst()).unwrap()[0]);
    assert!(mark_suspicious(&mut case, &[suspicious], &analyst()).unwrap()[0].done);
    promote(&mut case, agent_held, &agent());
    let rows = [evidence, flagged_row, suspicious, agent_held, out_of_view];
    let s = |t: &str| Some(t.to_string());

    // X: each written row gains its one history entry; the unchanged and
    // refused rows gain none.
    let before = rows.map(|r| mark_history(&case, r));
    let out = mark_malicious(&mut case, &rows, &analyst()).unwrap();
    assert_eq!(
        out.iter().map(|o| o.row_id).collect::<Vec<_>>(),
        rows,
        "one outcome per row, in order"
    );
    changed(&out[0]);
    assert!(out[1].done && out[1].reason.as_deref().unwrap().contains("already marked"));
    changed(&out[2]);
    changed(&out[3]);
    assert!(!out[4].done && out[4].reason.is_some(), "{:?}", out[4]);
    assert_eq!(
        gained(&case, &rows, &before),
        [
            vec![("mark_set".to_string(), None, s("malicious"))],
            vec![],
            vec![("mark_change".to_string(), s("suspicious"), s("malicious"))],
            vec![("mark_set".to_string(), None, s("malicious"))],
            vec![],
        ]
    );
    assert_eq!(
        rows.map(|r| state(&case, r)),
        [
            Some(MarkState::Malicious),
            Some(MarkState::MaliciousFlagged),
            Some(MarkState::MaliciousFlagged),
            Some(MarkState::MaliciousFlagged),
            None,
        ]
    );
    assert_eq!(stored(&case, out_of_view), None);

    // U over the same rows: every stored mark goes, the evidence stays, and
    // the row out of the view, with nothing stored, gains no history.
    let before = rows.map(|r| mark_history(&case, r));
    let out = clear_mark(&mut case, &rows, &analyst()).unwrap();
    assert_eq!(out.iter().map(|o| o.row_id).collect::<Vec<_>>(), rows);
    assert!(out[0].done, "{:?}", out[0]);
    assert!(
        out[0]
            .reason
            .as_deref()
            .unwrap()
            .contains(&format!("E-{entry}")),
        "{:?}",
        out[0]
    );
    changed(&out[1]);
    changed(&out[2]);
    changed(&out[3]);
    assert!(!out[4].done, "{:?}", out[4]);
    let cleared = || vec![("mark_clear".to_string(), s("malicious"), None)];
    assert_eq!(
        gained(&case, &rows, &before),
        [cleared(), cleared(), cleared(), cleared(), vec![]]
    );
    assert_eq!(n(&case, "select count(*) from ox.row_mark"), 0);
    assert_eq!(
        rows.map(|r| state(&case, r)),
        [
            Some(MarkState::Malicious),
            None,
            None,
            Some(MarkState::AgentMalicious),
            None,
        ]
    );
}

/// U clears what is stored: an active row with nothing stored, unmarked or
/// held only by an agent's entry, is done with no reason and no write, for
/// an analyst and an agent alike. Evidence on an analyst's entry with
/// nothing under it, a row out of the view and an unknown row stay refused.
#[test]
fn u_with_nothing_stored_is_done_unless_evidence_or_out_of_view() {
    let (d, mut case) = loaded();
    let out_of_view = n(
        &case,
        "SELECT _ox_row FROM petriage_timeline \
         WHERE ExecutableName = 'SVCH0ST.EXE' AND _triage_host = 'WS01'",
    );
    load_run(
        &mut case,
        &oxl_fixtures::rerun_ws01_prefetch(&d.path().join("b")),
        &analyst(),
    )
    .unwrap();
    let unmarked = n(&case, RCLONE_WS01);
    let agent_held = n(&case, SHARE_SRV01);
    let evidence = n(&case, FAILED_LOGON_WS01);
    let agent_entry = promote(&mut case, agent_held, &agent());
    let entry = promote(&mut case, evidence, &analyst());
    let unknown = 999_999_999;
    let history_before = row_mark_history(&case);
    for actor in [analyst(), agent()] {
        let out = clear_mark(
            &mut case,
            &[unmarked, agent_held, evidence, out_of_view, unknown],
            &actor,
        )
        .unwrap();
        changed(&out[0]);
        changed(&out[1]);
        assert!(!out[2].done, "{actor:?}: {:?}", out[2]);
        let reason = out[2].reason.as_deref().unwrap();
        assert!(
            reason.contains(&format!("E-{entry}")) && reason.contains("detach it there"),
            "{actor:?}: {reason}"
        );
        assert!(
            !out[3].done
                && out[3].reason.as_deref() == Some(&*format!("row {out_of_view} is not marked")),
            "{actor:?}: {:?}",
            out[3]
        );
        assert!(
            !out[4].done
                && out[4].reason.as_deref() == Some(&*format!("no row {unknown} in the case")),
            "{actor:?}: {:?}",
            out[4]
        );
    }
    assert_eq!(row_mark_history(&case), history_before);
    assert_eq!(n(&case, "select count(*) from ox.row_mark"), 0);
    assert_eq!(state(&case, unmarked), None);
    assert_eq!(state(&case, agent_held), Some(MarkState::AgentMalicious));
    assert_eq!(
        row_detail(&case, agent_held).unwrap().marked_by.as_deref(),
        Some("agent:claude"),
        "still held by entry E-{agent_entry}"
    );
}

/// X on a row that is evidence on an analyst's entry with a Suspicious mark
/// stored under it replaces that mark with Malicious, so a later detach
/// leaves the row Malicious (flagged). An agent's M keeps an analyst's
/// Suspicious mark, and the analyst's review makes the entry the analyst's.
#[test]
fn x_on_evidence_over_a_stored_suspicious_becomes_malicious() {
    let (_d, mut case) = loaded();
    let row = n(&case, RCLONE_WS01);
    assert!(mark_suspicious(&mut case, &[row], &analyst()).unwrap()[0].done);
    let entry = promote(&mut case, row, &agent());
    set_entry_status(&mut case, entry, EntryStatus::Reviewed, &analyst()).unwrap();
    assert_eq!(stored(&case, row), pair("suspicious", "analyst:tester"));
    assert_eq!(state(&case, row), Some(MarkState::Malicious));

    changed(&mark_malicious(&mut case, &[row], &analyst()).unwrap()[0]);
    assert_eq!(stored(&case, row), pair("malicious", "analyst:tester"));
    assert_eq!(state(&case, row), Some(MarkState::Malicious));
    let s = |t: &str| Some(t.to_string());
    assert_eq!(
        mark_history(&case, row).last().unwrap(),
        &("mark_change".to_string(), s("suspicious"), s("malicious"))
    );

    delete_entry(&mut case, entry, &analyst(), None)
        .and_then(Outcome::applied)
        .unwrap();
    assert_eq!(state(&case, row), Some(MarkState::MaliciousFlagged));
}

#[test]
fn history_records_setting_and_clearing_malicious() {
    let (_d, mut case) = loaded();
    let row = n(&case, RCLONE_WS01);
    changed(&mark_malicious(&mut case, &[row], &analyst()).unwrap()[0]);
    changed(&mark_suspicious(&mut case, &[row], &analyst()).unwrap()[0]);
    changed(&mark_malicious(&mut case, &[row], &analyst()).unwrap()[0]);
    changed(&clear_mark(&mut case, &[row], &analyst()).unwrap()[0]);
    let s = |t: &str| Some(t.to_string());
    assert_eq!(
        mark_history(&case, row),
        [
            ("mark_set".to_string(), None, s("malicious")),
            ("mark_change".to_string(), s("malicious"), s("suspicious")),
            ("mark_change".to_string(), s("suspicious"), s("malicious")),
            ("mark_clear".to_string(), s("malicious"), None),
        ]
    );
    let by: Vec<String> = history(&case, Some("row_mark"), None, 10, 0)
        .unwrap()
        .items
        .into_iter()
        .map(|h| h.by)
        .collect();
    assert!(by.iter().all(|b| b == "analyst:tester"), "{by:?}");
}

#[test]
fn row_detail_shows_a_flag_under_evidence() {
    let (_d, mut case) = loaded();
    let row = n(&case, RCLONE_WS01);
    changed(&mark_malicious(&mut case, &[row], &analyst()).unwrap()[0]);
    // Before it is evidence the flag is the derived state too.
    let flagged = row_detail(&case, row).unwrap();
    assert_eq!(flagged.mark, Some(MarkState::MaliciousFlagged));
    assert_eq!(flagged.stored_mark, Some(oxl_engine::MarkKind::Malicious));
    assert_eq!(flagged.stored_by.as_deref(), Some("analyst:tester"));
    // On a live entry the derived mark is Malicious, the stored flag stays.
    promote(&mut case, row, &analyst());
    let detail = row_detail(&case, row).unwrap();
    assert_eq!(detail.mark, Some(MarkState::Malicious));
    assert_eq!(detail.stored_mark, Some(oxl_engine::MarkKind::Malicious));
    assert_eq!(detail.stored_by.as_deref(), Some("analyst:tester"));
    // An unmarked row stores nothing.
    let other = n(&case, SHARE_SRV01);
    let none = row_detail(&case, other).unwrap();
    assert_eq!((none.stored_mark, none.stored_by), (None, None));
    // A stored Suspicious mark reads back as that kind.
    assert!(mark_suspicious(&mut case, &[other], &analyst()).unwrap()[0].done);
    let sus = row_detail(&case, other).unwrap();
    assert_eq!(sus.stored_mark, Some(oxl_engine::MarkKind::Suspicious));
    assert_eq!(sus.stored_by.as_deref(), Some("analyst:tester"));
}
