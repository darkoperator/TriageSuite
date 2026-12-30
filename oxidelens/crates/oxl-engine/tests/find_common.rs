//! A term found in more rows of a relation than the breakdown cap is
//! answered with a quick note (`FindResult.common`) instead of a hit per
//! column and host; a request can scope the find to named relations and
//! ask for some of them to be broken down whatever their count.

mod common;

use common::analyst;
use oxl_engine::{
    find, find_row_ids, find_row_ids_with_cap, find_with_cap, insertion_order_off, left_out_note,
    load_run, merged_rows, merged_rows_with_cap, page, restore_insertion_order, Case, FindCommon,
    FindHit, FindMode, FindRequest, FindResult, FindRowIds, GridState, MergedSource,
    FIND_BREAKDOWN_CAP,
};
use std::sync::atomic::AtomicBool;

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

fn loaded() -> (oxl_fixtures::TempDir, Case) {
    let d = oxl_fixtures::tempdir().unwrap();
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

/// Spec: a common relation's hosts outside its capped rows "are not listed
/// as not seen, since that relation was not fully looked at", even when
/// another relation, searched in full, also has them and no hit there.
#[test]
fn a_host_of_a_common_relation_is_never_listed_as_not_seen() {
    let (d, mut case) = loaded();
    // WS02 also in a relation searched in full, with no `alpha`; in
    // `common_many` it has no matching row, so none of the capped rows.
    let root = oxl_fixtures::probe_cells_run(
        d.path(),
        "20260122000000-wwww",
        "WS02",
        "A,B",
        &[],
        &["beta,one"],
    );
    load_run(&mut case, &root, &analyst()).unwrap();
    // Broken down, WS02 is looked at in full and has nothing.
    let full = find(&case, &request(), ZONE, &mut |_| true).unwrap();
    assert_eq!(full.hosts_not_seen, s(&["WS02"]));
    let r = capped(&case, &request(), 10);
    assert_eq!(
        r.common
            .iter()
            .map(|c| c.relation.as_str())
            .collect::<Vec<_>>(),
        vec![MANY]
    );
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

/// A case of one relation, `probe_cells` on WS01, header `A,B`, untyped.
fn probe(rows: &[&str]) -> (oxl_fixtures::TempDir, Case) {
    probe_with("A,B", rows)
}

fn probe_with(header: &str, rows: &[&str]) -> (oxl_fixtures::TempDir, Case) {
    let d = oxl_fixtures::tempdir().unwrap();
    let root =
        oxl_fixtures::probe_cells_run(d.path(), "20260122000000-pppp", "WS01", header, &[], rows);
    let mut case = oxl_fixtures::new_case(d.path());
    load_run(&mut case, &root, &analyst()).unwrap();
    (d, case)
}

fn subnet(value: &str) -> FindRequest {
    FindRequest {
        value: value.into(),
        mode: FindMode::Subnet24,
        ..request()
    }
}

/// Ruling L: the cap counts rows that truly match, so rows holding the /24's
/// prefix only inside a longer address never make a relation common.
#[test]
fn prefix_only_rows_do_not_count_toward_the_cap() {
    let (_d, case) = probe(&["110.1.2.5,x", "10.1.2.300,y", "210.1.2.9,z"]);
    let r = capped(&case, &subnet("10.1.2.7"), 2);
    assert!(r.common.is_empty(), "{:?}", r.common);
    assert!(r.hits.is_empty());
    assert_eq!(r.no_hit, s(&["probe_cells"]));
    assert_eq!(r.hosts_not_seen, s(&["WS01"]));
}

#[test]
fn true_subnet_matches_over_the_cap_open_exactly_their_rows() {
    let (_d, case) = probe(&[
        "10.1.2.5,x",
        "from 10.1.2.6,y",
        "a,10.1.2.250",
        "110.1.2.5,x",
        "10.1.2.300,y",
    ]);
    let r = capped(&case, &subnet("10.1.2.7"), 2);
    assert_eq!(r.common.len(), 1, "{:?}", r.common);
    let state: GridState = serde_json::from_value(serde_json::json!({
        "relation": "probe_cells",
        "chips": r.common[0].open,
    }))
    .unwrap();
    let p = page(&case, &state.query().unwrap(), 1000, 0).unwrap();
    assert_eq!(p.row_ids.len(), 3);
    // Not over the cap: broken down, as the uncapped find has it.
    assert!(capped(&case, &subnet("10.1.2.7"), 3).common.is_empty());
}

#[test]
fn the_cap_counts_rows_not_cells() {
    // Three rows, each matching in both columns: six cells, three rows.
    let (_d, case) = probe(&["alpha,alpha", "alpha 2,alpha", "x alpha,alpha y"]);
    let r = capped(&case, &request(), 3);
    assert!(r.common.is_empty(), "{:?}", r.common);
    assert_eq!(r.hits.iter().map(|h| h.count).sum::<u64>(), 6);
    assert_eq!(capped(&case, &request(), 2).common.len(), 1);
}

/// More searched columns than a filter takes conditions: the /24 find still
/// counts toward the cap (its test is not one filter), and the note has no
/// `open` chips.
#[test]
fn a_relation_wider_than_a_filter_still_counts_and_opens_nothing() {
    let header: Vec<String> = (0..=200).map(|i| format!("C{i}")).collect();
    let row = |ip: &str| {
        let mut cells = vec!["x".to_string(); 200];
        cells.push(ip.to_string());
        cells.join(",")
    };
    let rows = [row("10.1.2.5"), row("10.1.2.6"), row("110.1.2.5")];
    let rows: Vec<&str> = rows.iter().map(String::as_str).collect();
    let (_d, case) = probe_with(&header.join(","), &rows);
    let r = capped(&case, &subnet("10.1.2.7"), 1);
    assert_eq!(r.common.len(), 1, "{:?}", r.no_hit);
    assert!(r.common[0].open.is_empty());
    let r = capped(&case, &subnet("10.1.2.7"), 2);
    assert!(r.common.is_empty());
    assert_eq!(r.hits.iter().map(|h| h.count).sum::<u64>(), 2);
}

fn row_ids(case: &Case, req: &FindRequest, most: u32, cap: u64) -> FindRowIds {
    find_row_ids_with_cap(case, req, most, cap, &AtomicBool::new(false)).unwrap()
}

/// The ids of `relation`'s rows, each once, in order.
fn ids_of(case: &Case, relation: &str) -> Vec<i64> {
    let req = FindRequest {
        relations: s(&[relation]),
        ..request()
    };
    let ids = row_ids(case, &req, 1000, FIND_BREAKDOWN_CAP);
    assert!(ids.left_out.is_empty());
    ids.ids
}

#[test]
fn the_left_out_note_says_how_to_include_it() {
    assert_eq!(
        left_out_note("evtx"),
        "evtx not included: found in more than 1,000,000 rows. Break it down to include it."
    );
}

#[test]
fn mark_all_leaves_out_common_relations() {
    let (_d, case) = loaded();
    let few = ids_of(&case, FEW);
    assert_eq!(few.len(), 2);
    let r = row_ids(&case, &request(), 1000, 10);
    assert_eq!(r.ids, few);
    assert_eq!(r.left_out, s(&[MANY]));
    // At the cap, it is included.
    let r = row_ids(&case, &request(), 1000, 12);
    assert_eq!(r.ids.len(), 14);
    assert!(r.left_out.is_empty());
    // The public call uses the real cap.
    let r = find_row_ids(&case, &request(), 1000, &AtomicBool::new(false)).unwrap();
    assert_eq!(r.ids.len(), 14);
    assert!(r.left_out.is_empty());
}

#[test]
fn mark_all_refuses_only_on_included_hits() {
    let (_d, case) = loaded();
    // 14 rows in all, but the 12 of the common relation are left out: the
    // 2 included fit an action of 2.
    let r = row_ids(&case, &request(), 2, 10);
    assert_eq!(r.ids.len(), 2);
    assert_eq!(r.left_out, s(&[MANY]));
    // The included hits alone over the action's rows still refuse, and
    // count only themselves.
    let e = find_row_ids_with_cap(&case, &request(), 1, 10, &AtomicBool::new(false)).unwrap_err();
    assert_eq!(e.code(), "invalid");
    // The refusal names what it left out of the count, as the action would.
    assert!(
        e.to_string()
            .ends_with(&format!("this find has 2. {}", left_out_note(MANY))),
        "{e}"
    );
    // Not left out, the same find counts all 14.
    let e = find_row_ids_with_cap(&case, &request(), 1, 12, &AtomicBool::new(false)).unwrap_err();
    assert!(e.to_string().ends_with("this find has 14."), "{e}");
}

#[test]
fn all_hits_leaves_out_common_relations() {
    let (_d, case) = loaded();
    let source = MergedSource::Find(request());
    let full = merged_rows(&case, &source, 1000, 0).unwrap();
    assert_eq!(full.items.len(), 14);
    assert!(full.left_out.is_empty());

    let r = merged_rows_with_cap(&case, &source, 1000, 0, 10).unwrap();
    assert!(r.items.iter().all(|m| m.relation == FEW), "{:?}", r.items);
    let mut listed: Vec<i64> = r.items.iter().map(|m| m.row_id).collect();
    listed.sort_unstable();
    assert_eq!(listed, ids_of(&case, FEW));
    assert_eq!(r.left_out, s(&[MANY]));
    assert!(!r.truncated);
    // Paged, every page says so, an empty one past the end too.
    let first = merged_rows_with_cap(&case, &source, 1, 0, 10).unwrap();
    assert_eq!(first.items.len(), 1);
    assert!(first.truncated);
    assert_eq!(first.left_out, s(&[MANY]));
    let past = merged_rows_with_cap(&case, &source, 10, 5, 10).unwrap();
    assert!(past.items.is_empty());
    assert_eq!(past.left_out, s(&[MANY]));
    // A source that is not a find leaves nothing out.
    let around = MergedSource::Marked { marks: Vec::new() };
    assert!(merged_rows_with_cap(&case, &around, 10, 0, 10)
        .unwrap()
        .left_out
        .is_empty());
}

#[test]
fn a_broken_down_relation_is_included() {
    let (_d, case) = loaded();
    let req = FindRequest {
        break_down: s(&[MANY]),
        ..request()
    };
    let r = row_ids(&case, &req, 1000, 10);
    assert_eq!(r.ids.len(), 14);
    assert!(r.left_out.is_empty());
    let mut all = ids_of(&case, FEW);
    all.extend(ids_of(&case, MANY));
    all.sort_unstable();
    let mut got = r.ids.clone();
    got.sort_unstable();
    assert_eq!(got, all);

    let source = MergedSource::Find(req.clone());
    let m = merged_rows_with_cap(&case, &source, 1000, 0, 10).unwrap();
    assert_eq!(m.items.len(), 14);
    assert!(m.left_out.is_empty());
    // Over the action's rows, it counts toward the refusal.
    let e = find_row_ids_with_cap(&case, &req, 13, 10, &AtomicBool::new(false)).unwrap_err();
    assert!(e.to_string().ends_with("this find has 14."), "{e}");
}

/// A /24 find counts toward the cap only the rows that truly match, in mark
/// all and all hits as in the find (Ruling L).
#[test]
fn subnet_prefix_only_rows_do_not_leave_a_relation_out() {
    let (_d, case) = probe(&["10.1.2.5,x", "110.1.2.5,x", "10.1.2.300,y"]);
    let r = row_ids(&case, &subnet("10.1.2.7"), 1000, 1);
    assert_eq!(r.ids.len(), 1);
    assert!(r.left_out.is_empty());
    let m =
        merged_rows_with_cap(&case, &MergedSource::Find(subnet("10.1.2.7")), 100, 0, 1).unwrap();
    assert_eq!(m.items.len(), 1);
    assert!(m.left_out.is_empty());
}

#[test]
fn all_hits_leaves_out_every_relation_over_the_cap() {
    let (_d, case) = loaded();
    let source = MergedSource::Find(request());
    let r = merged_rows_with_cap(&case, &source, 1000, 0, 1).unwrap();
    assert!(r.items.is_empty(), "{:?}", r.items);
    assert!(!r.truncated);
    assert_eq!(r.left_out, s(&[FEW, MANY]));
    let ids = row_ids(&case, &request(), 1000, 1);
    assert!(ids.ids.is_empty());
    assert_eq!(ids.left_out, s(&[FEW, MANY]));
}

#[test]
fn mark_all_keeps_relation_order_around_a_left_out_relation() {
    let d = oxl_fixtures::tempdir().unwrap();
    let root = oxl_fixtures::common_between_run(d.path());
    let mut case = oxl_fixtures::new_case(d.path());
    load_run(&mut case, &root, &analyst()).unwrap();
    let a = ids_of(&case, "between_a");
    let c = ids_of(&case, "between_c");
    assert_eq!((a.len(), c.len()), (2, 2));
    let r = row_ids(&case, &request(), 1000, 4);
    assert_eq!(r.left_out, s(&["between_b"]));
    let mut want = a.clone();
    want.extend(&c);
    assert_eq!(r.ids, want, "by relation, then id");
    let m = merged_rows_with_cap(&case, &MergedSource::Find(request()), 1000, 0, 4).unwrap();
    assert_eq!(m.left_out, s(&["between_b"]));
    let mut listed: Vec<i64> = m.items.iter().map(|i| i.row_id).collect();
    listed.sort_unstable();
    let mut want_sorted = want;
    want_sorted.sort_unstable();
    assert_eq!(listed, want_sorted);
}

/// Capped, all hits and mark all read only the ids of stage one's rows;
/// broken down, the find's cells. Both name the same rows, for every mode
/// and for needles whose matching differs from a plain comparison.
#[test]
fn capped_ids_are_the_rows_the_cells_name() {
    let (_d, case) = probe(&[
        "WS01,x",
        "ws01x,y",
        "É1,é1",
        "a_b,aXb",
        "a%b,a\\b",
        "10.1.2.5,110.1.2.5",
        "10.1.2.300,z",
        "İx,x",
        ",",
    ]);
    let cases = [
        ("ws01", FindMode::Exact),
        ("ws01", FindMode::Contains),
        ("é1", FindMode::Exact),
        ("É1", FindMode::Contains),
        ("a_b", FindMode::Exact),
        ("a_b", FindMode::Contains),
        ("a%b", FindMode::Contains),
        ("a\\b", FindMode::Exact),
        ("İX", FindMode::Exact),
        ("1", FindMode::Contains),
        ("10.1.2.7", FindMode::Subnet24),
    ];
    let mut found = 0;
    for (value, mode) in cases {
        let capped = FindRequest {
            value: value.into(),
            mode,
            ..request()
        };
        let broken = FindRequest {
            break_down: s(&["probe_cells"]),
            ..capped.clone()
        };
        let a = row_ids(&case, &capped, 1000, FIND_BREAKDOWN_CAP);
        let b = row_ids(&case, &broken, 1000, FIND_BREAKDOWN_CAP);
        assert_eq!(a, b, "{value:?} {mode:?}");
        let listed = |req: &FindRequest| {
            let mut ids: Vec<i64> = merged_rows(&case, &MergedSource::Find(req.clone()), 1000, 0)
                .unwrap()
                .items
                .iter()
                .map(|m| m.row_id)
                .collect();
            ids.sort_unstable();
            ids
        };
        assert_eq!(listed(&capped), listed(&broken), "{value:?} {mode:?}");
        assert_eq!(listed(&capped), a.ids, "{value:?} {mode:?}");
        found += usize::from(!a.ids.is_empty());
    }
    // Every needle but none finds a row: the comparisons are not vacuous.
    assert_eq!(found, cases.len(), "needles that found rows");
}

/// Mark all and all hits turn insertion order off for their capped reads on
/// the case's own connection, which the grid and loads share; it is back on
/// when they return, whether they answered or refused.
#[test]
fn capped_reads_leave_the_case_connection_keeping_insertion_order() {
    let (_d, case) = loaded();
    let keeps = |case: &Case| {
        common::n(
            case,
            "SELECT current_setting('preserve_insertion_order')::INTEGER",
        ) == 1
    };
    assert!(keeps(&case));
    row_ids(&case, &request(), 1000, 10);
    assert!(keeps(&case), "after mark all");
    assert!(find_row_ids_with_cap(&case, &request(), 1, 10, &AtomicBool::new(false)).is_err());
    assert!(keeps(&case), "after a refused mark all");
    merged_rows_with_cap(&case, &MergedSource::Find(request()), 1000, 0, 10).unwrap();
    assert!(keeps(&case), "after all hits");
    capped(&case, &request(), 10);
    assert!(keeps(&case), "after a find");
}

/// A reader whose own reset was interrupted (the app's interrupter landing
/// on it while a cancel winds down) is left not keeping insertion order;
/// `restore_insertion_order`, which the app runs at every checkout, puts it
/// back, and does nothing to a connection already keeping it.
#[test]
fn restore_insertion_order_puts_back_an_interrupted_reset() {
    let (_d, case) = loaded();
    let keeps = |case: &Case| {
        common::n(
            case,
            "SELECT current_setting('preserve_insertion_order')::INTEGER",
        ) == 1
    };
    insertion_order_off(&case).unwrap();
    assert!(!keeps(&case), "the session is left unordered");
    restore_insertion_order(&case).unwrap();
    assert!(keeps(&case), "after the restore");
    restore_insertion_order(&case).unwrap();
    assert!(keeps(&case), "a second restore changes nothing");
}
