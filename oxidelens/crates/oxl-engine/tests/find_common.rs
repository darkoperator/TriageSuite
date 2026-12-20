//! A term found in more rows of a relation than the breakdown cap is
//! answered with a quick note (`FindResult.common`) instead of a hit per
//! column and host; a request can scope the find to named relations and
//! ask for some of them to be broken down whatever their count.

mod common;

use common::analyst;
use oxl_engine::{
    find, find_with_cap, load_run, page, Case, FindCommon, FindHit, FindMode, FindRequest,
    FindResult, GridState, FIND_BREAKDOWN_CAP,
};

const ZONE: &str = "UTC";
/// 12 rows with `alpha`, all on WS01; 2 WS02 rows without.
const MANY: &str = "common_many";
/// 2 rows with `alpha`, on WS03.
const FEW: &str = "common_few";

fn request() -> FindRequest {
    FindRequest {
        value: "alpha".into(),
        mode: FindMode::Contains,
        hosts: Vec::new(),
        from: None,
        to: None,
        relations: Vec::new(),
        break_down: Vec::new(),
    }
}

fn s(names: &[&str]) -> Vec<String> {
    names.iter().map(|n| n.to_string()).collect()
}

fn loaded() -> (tempfile::TempDir, Case) {
    let d = tempfile::tempdir().unwrap();
    let root = oxl_fixtures::common_term_run(d.path());
    let mut case = oxl_fixtures::new_case(d.path());
    load_run(&mut case, &root, &analyst()).unwrap();
    (d, case)
}

fn capped(case: &Case, req: &FindRequest, cap: u64) -> FindResult {
    find_with_cap(case, req, ZONE, cap, &mut |_| true).unwrap()
}

fn hits_in<'a>(r: &'a FindResult, relation: &str) -> Vec<&'a FindHit> {
    r.hits.iter().filter(|h| h.relation == relation).collect()
}

/// Every hit, as `relation.column@host×count first last`, comparable.
fn shown(hits: &[&FindHit]) -> Vec<String> {
    hits.iter()
        .map(|h| {
            format!(
                "{}.{}@{}x{} {:?} {:?} {}",
                h.relation,
                h.column,
                h.host.as_deref().unwrap_or("-"),
                h.count,
                h.first,
                h.last,
                serde_json::to_string(&h.open).unwrap()
            )
        })
        .collect()
}

#[test]
fn the_cap_is_a_million_rows() {
    assert_eq!(FIND_BREAKDOWN_CAP, 1_000_000);
}

#[test]
fn over_the_cap_is_a_note_not_hits() {
    let (_d, case) = loaded();
    let full = find(&case, &request(), ZONE, &mut |_| true).unwrap();
    assert!(full.common.is_empty());
    let r = capped(&case, &request(), 10);
    assert_eq!(r.common.len(), 1, "{:?}", r.common);
    let note: &FindCommon = &r.common[0];
    assert_eq!(note.relation, MANY);
    assert_eq!(note.rows_at_least, 10);
    assert!(hits_in(&r, MANY).is_empty());
    assert!(!r.no_hit.contains(&MANY.to_string()));
    assert!(r.searched.contains(&MANY.to_string()));
    assert_eq!(shown(&hits_in(&r, FEW)), shown(&hits_in(&full, FEW)));
    assert!(!hits_in(&full, FEW).is_empty());
}

#[test]
fn at_the_cap_is_broken_down() {
    let (_d, case) = loaded();
    let full = find(&case, &request(), ZONE, &mut |_| true).unwrap();
    let r = capped(&case, &request(), 12);
    assert!(r.common.is_empty());
    let all = |r: &FindResult| shown(&r.hits.iter().collect::<Vec<_>>());
    assert_eq!(all(&r), all(&full));
    assert_eq!(hits_in(&r, MANY).iter().map(|h| h.count).sum::<u64>(), 12);
    // One over the cap is common.
    assert_eq!(capped(&case, &request(), 11).common.len(), 1);
}

#[test]
fn break_down_ignores_the_cap() {
    let (_d, case) = loaded();
    let full = find(&case, &request(), ZONE, &mut |_| true).unwrap();
    let req = FindRequest {
        break_down: s(&[MANY]),
        ..request()
    };
    let r = capped(&case, &req, 10);
    assert!(r.common.is_empty());
    let all = |r: &FindResult| shown(&r.hits.iter().collect::<Vec<_>>());
    assert_eq!(all(&r), all(&full));
    assert_eq!(r.no_hit, full.no_hit);
    assert_eq!(r.hosts_not_seen, full.hosts_not_seen);
}

#[test]
fn relations_scopes_the_search() {
    let (_d, case) = loaded();
    let req = FindRequest {
        relations: s(&[FEW]),
        ..request()
    };
    let r = find(&case, &req, ZONE, &mut |_| true).unwrap();
    assert_eq!(r.searched, s(&[FEW]));
    assert_eq!(r.total, 1);
    assert!(r.hits.iter().all(|h| h.relation == FEW));
    assert!(!r.hits.is_empty());
}

#[test]
fn unknown_relation_names_are_invalid() {
    let (_d, case) = loaded();
    for req in [
        FindRequest {
            relations: s(&[FEW, "no_such_relation"]),
            ..request()
        },
        FindRequest {
            break_down: s(&["no_such_relation"]),
            ..request()
        },
    ] {
        let e = find(&case, &req, ZONE, &mut |_| true).unwrap_err();
        assert_eq!(e.code(), "invalid");
        assert!(e.to_string().contains("no relation named"), "{e}");
    }
}

#[test]
fn the_note_opens_its_rows() {
    let (_d, case) = loaded();
    let r = capped(&case, &request(), 10);
    let note = &r.common[0];
    assert!(!note.open.is_empty());
    let state: GridState = serde_json::from_value(serde_json::json!({
        "relation": note.relation,
        "chips": note.open,
    }))
    .unwrap();
    let p = page(&case, &state.query().unwrap(), 1000, 0).unwrap();
    assert_eq!(p.row_ids.len(), 12);
    assert!(!p.truncated);

    // Scoped to hosts, the note opens only the rows on them (Ruling I).
    let req = FindRequest {
        hosts: s(&["WS02"]),
        value: "a".into(),
        ..request()
    };
    let r = capped(&case, &req, 1);
    let note = r.common.iter().find(|c| c.relation == MANY).unwrap();
    let state: GridState = serde_json::from_value(serde_json::json!({
        "relation": note.relation,
        "chips": note.open,
    }))
    .unwrap();
    let p = page(&case, &state.query().unwrap(), 1000, 0).unwrap();
    assert_eq!(p.row_ids.len(), 2, "WS02's beta and gamma only");
}

#[test]
fn hosts_of_a_common_relation_count_as_seen_only_where_seen() {
    let (_d, case) = loaded();
    let full = find(&case, &request(), ZONE, &mut |_| true).unwrap();
    // Broken down, WS02 is looked at in full and has nothing.
    assert_eq!(full.hosts_not_seen, s(&["WS02"]));
    let r = capped(&case, &request(), 10);
    assert!(!r.hosts_not_seen.contains(&"WS01".to_string()));
    assert!(!r.hosts_not_seen.contains(&"WS02".to_string()));
    assert!(r.hosts_not_seen.is_empty(), "{:?}", r.hosts_not_seen);
}

#[test]
fn progress_carries_the_note() {
    let (_d, case) = loaded();
    let mut steps = Vec::new();
    find_with_cap(&case, &request(), ZONE, 10, &mut |step| {
        steps.push((
            step.relation.to_string(),
            step.hits.len(),
            step.common.map(|c| c.relation.clone()),
        ));
        true
    })
    .unwrap();
    assert_eq!(
        steps,
        vec![
            (FEW.to_string(), 1, None),
            (MANY.to_string(), 0, Some(MANY.to_string())),
        ]
    );
}
