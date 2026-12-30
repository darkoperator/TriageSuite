//! Find everywhere, the time pivot and the merged rows both open.

mod common;

use common::{analyst, loaded, n};
use duckdb::types::Value as SqlValue;
use oxl_engine::{
    anchor_of, around, find, is_trace_relation, load_file, load_run, load_traces, mark_suspicious,
    merged_rows, merged_view, set_primary_time, EngineError, FileOptions, FindMode, FindRequest,
    MarkState, MergedListing, MergedSource, TimeSemantics, MAX_VALUE,
};
use oxl_fixtures::{empty_dataset, loose_fw_csv, new_case, trace_folder, TraceSpec};
use triage_core::output::duckdb::sql::quote_ident;

fn req(v: &str, mode: FindMode) -> FindRequest {
    FindRequest {
        value: v.into(),
        mode,
        hosts: vec![],
        from: None,
        to: None,
        relations: Vec::new(),
        break_down: Vec::new(),
    }
}

fn s(names: &[&str]) -> Vec<String> {
    names.iter().map(|n| n.to_string()).collect()
}

fn around_ws01() -> MergedSource {
    MergedSource::Around {
        host: "WS01".into(),
        at: "2026-01-05T02:15:44.380000Z".into(),
        window_seconds: 60,
    }
}

/// The `_ox_row` of the Sysmon 1 process creation of svch0st.exe on WS01.
fn svch0st_row(case: &oxl_engine::Case) -> i64 {
    n(
        case,
        "select _ox_row from evtxtriage_events where \"PayloadData1\" = 'svch0st.exe'",
    )
}

/// How many statements `call` makes the case run, a connection's session
/// settings left out: a find sets one on each worker connection it opens,
/// at most a fixed number of them, and reads nothing with it.
fn statements(case: &oxl_engine::Case, call: impl FnOnce(&oxl_engine::Case)) -> usize {
    let (_, run) = case.statements_during(|| call(case)).unwrap();
    run.iter()
        .filter(|sql| {
            let sql = sql.trim_start().to_ascii_uppercase();
            !(sql.starts_with("SET SESSION") || sql.starts_with("RESET SESSION"))
        })
        .count()
}

/// Found on the first real run: a find and a pivot read the catalog again
/// for every relation, about ten statements each, so over 164 relations a
/// pivot spent three quarters of its time on statements that count nothing.
#[test]
fn a_pivot_reads_the_catalog_once_however_many_relations_there_are() {
    let (d, mut case) = loaded();
    let costs = |case: &oxl_engine::Case| {
        let find_req = || req("203.0.113.7", FindMode::Contains);
        [
            statements(case, |c| {
                find(c, &find_req(), "UTC", &mut |_| true).unwrap();
            }),
            statements(case, |c| {
                around(c, "WS01", "2026-01-05T02:15:44.380000Z", 60).unwrap();
            }),
            statements(case, |c| {
                merged_rows(c, &MergedSource::Find(find_req()), 50, 0).unwrap();
            }),
            statements(case, |c| {
                merged_rows(c, &around_ws01(), 50, 0).unwrap();
            }),
        ]
    };
    let before = costs(&case);
    // One relation more, with a host and a time, so every pivot covers it.
    load_file(
        &mut case,
        &loose_fw_csv(d.path()),
        FileOptions {
            host: Some("WS01".into()),
            ..FileOptions::default()
        },
        None,
        &analyst(),
    )
    .unwrap();
    let after = costs(&case);
    let grew: Vec<usize> = after.iter().zip(before).map(|(a, b)| a - b).collect();
    // A find asks the new relation its one question and a pivot its one
    // count. A merged list is one statement whatever it covers, and one more
    // for each relation with rows on the page: the find's page has two rows
    // of the new relation, the pivot's has none.
    assert_eq!(grew, [1, 1, 1, 0], "before {before:?}, after {after:?}");
}

/// Found on the second real run (5.5 M rows): a search tested each row by
/// joining all its cells into one string, which cost two to four times a
/// test of each cell; and an exact find kept every row whose joined cells
/// merely contained the value, so `_` kept nearly all of them for the
/// per-cell stage. A search now tests each cell, and an exact find asks
/// each cell for equality (a whole-cell pattern) from the start.
#[test]
fn a_search_tests_each_cell_and_an_exact_find_asks_for_equality() {
    let (_d, case) = loaded();
    let ran = |call: &dyn Fn(&oxl_engine::Case)| case.statements_during(|| call(&case)).unwrap().1;
    let mut searches = ran(&|c| {
        find(
            c,
            &req("svc_backup", FindMode::Contains),
            "UTC",
            &mut |_| true,
        )
        .unwrap();
    });
    searches.extend(ran(&|c| {
        let q = oxl_engine::GridQuery {
            relation: "evtxtriage_events".into(),
            search: Some("svc_backup".into()),
            ..Default::default()
        };
        oxl_engine::page(c, &q, 10, 0).unwrap();
    }));
    // `svc_backup` holds `_`, so each cell is a lowered substring test; an
    // `ESCAPE` clause would make the predicate fallible in DuckDB 2.0.
    assert!(
        searches
            .iter()
            .any(|s| s.contains("contains(lower(\"UserName\"), lower(?))")),
        "{searches:#?}"
    );
    assert!(
        searches.iter().all(|s| !s.contains("ESCAPE")),
        "{searches:#?}"
    );
    assert!(
        searches.iter().all(|s| !s.contains("concat_ws")),
        "{searches:#?}"
    );
    let exact = ran(&|c| {
        find(c, &req("_", FindMode::Exact), "UTC", &mut |_| true).unwrap();
    });
    let finds: Vec<&String> = exact.iter().filter(|s| s.contains("unnest(")).collect();
    assert!(!finds.is_empty(), "{exact:#?}");
    assert!(
        finds
            .iter()
            .all(|s| !s.contains("contains(") && !s.contains("concat_ws")),
        "{finds:#?}"
    );
}

/// Found on the first real run: the merged list worked out a summary and
/// looked up a mark for every row of the pivot before keeping the first
/// page of them, which was 0.95 s of the 1.4 s a pivot's row list took.
#[test]
fn a_merged_list_reads_summaries_and_marks_for_its_page_only() {
    let (_d, mut case) = loaded();
    let row = svch0st_row(&case);
    assert!(mark_suspicious(&mut case, &[row], &analyst()).unwrap()[0].done);
    for source in [
        around_ws01(),
        MergedSource::Find(req("svc_backup", FindMode::Contains)),
    ] {
        let (page, statements) = case
            .statements_during(|| merged_rows(&case, &source, 2, 0).unwrap())
            .unwrap();
        // The statement that orders every row and keeps a page of them.
        let paging: Vec<&String> = statements
            .iter()
            .filter(|sql| sql.contains("UNION ALL"))
            .collect();
        assert_eq!(paging.len(), 1, "{statements:#?}");
        assert!(
            !paging[0].contains("ox.row_state")
                && !paging[0].contains("ox.row_mark")
                && !paging[0].contains("array_to_string"),
            "the paging statement reads marks or builds summaries: {}",
            paging[0]
        );
        // The page has them all the same.
        assert_eq!((page.items.len(), page.truncated), (2, true));
        assert!(page.items.iter().all(|r| !r.summary.is_empty()));
        assert!(page.items.iter().all(|r| r.host.is_some()));
        let marked: Vec<i64> = page
            .items
            .iter()
            .filter(|r| r.mark == Some(MarkState::Suspicious))
            .map(|r| r.row_id)
            .collect();
        assert_eq!(marked, [row], "{source:?}");
    }
}

/// Found on the first real run: `--host desktop-…` matched nothing on a case
/// whose host is `DESKTOP-…`, and a host the case does not have gave zero
/// counts with no word of why.
#[test]
fn a_host_matches_without_regard_to_case_and_an_unknown_one_is_not_found() {
    let (_d, case) = loaded();
    let at = "2026-01-05T02:15:44.380000Z";
    let exact = around(&case, "WS01", at, 60).unwrap();
    let lower = around(&case, "ws01", at, 60).unwrap();
    let counts = |c: &[oxl_engine::AroundCount]| c.iter().map(|x| x.count).collect::<Vec<_>>();
    assert_eq!(counts(&lower), counts(&exact));
    let rows = merged_rows(
        &case,
        &MergedSource::Around {
            host: "Ws01".into(),
            at: at.into(),
            window_seconds: 60,
        },
        50,
        0,
    )
    .unwrap();
    assert_eq!(rows.items.len(), 4);
    // Rows show the case's own spelling.
    assert!(rows.items.iter().all(|r| r.host.as_deref() == Some("WS01")));

    let mut by_host = req("svc_backup", FindMode::Exact);
    by_host.hosts = s(&["srv01"]);
    let found = find(&case, &by_host, "UTC", &mut |_| true).unwrap();
    assert_eq!(found.hits.len(), 1);
    assert_eq!(found.hits[0].host.as_deref(), Some("SRV01"));
    assert!(
        found.hosts_not_seen.is_empty(),
        "{:?}",
        found.hosts_not_seen
    );

    for e in [
        around(&case, "NOPE", at, 60).unwrap_err(),
        find(
            &case,
            &FindRequest {
                hosts: s(&["WS01", "NOPE"]),
                ..req("x", FindMode::Contains)
            },
            "UTC",
            &mut |_| true,
        )
        .unwrap_err(),
        merged_rows(
            &case,
            &MergedSource::Around {
                host: "NOPE".into(),
                at: at.into(),
                window_seconds: 60,
            },
            50,
            0,
        )
        .unwrap_err(),
    ] {
        assert_eq!(e.code(), "not_found", "{e}");
        let message = e.to_string();
        assert!(
            message.contains("NOPE") && message.contains("SRV01, WS01"),
            "{message}"
        );
    }
}

/// Found on the first real run: outside the event log and Hayabusa a
/// merged row's summary was its first four values, which for the MFT are
/// entry and sequence numbers. The relations a pivot reaches say what a row
/// is: a path, a program, a task.
#[test]
fn merged_rows_outside_the_event_log_have_readable_summaries() {
    let d = oxl_fixtures::tempdir().unwrap();
    let run = oxl_fixtures::app_timed(&d.path().join("run"));
    let mut case = new_case(d.path());
    load_run(&mut case, &run, &analyst()).unwrap();
    let rows = merged_rows(
        &case,
        &MergedSource::Around {
            host: "WS01".into(),
            at: "2026-01-05T02:17:00Z".into(),
            window_seconds: 300,
        },
        50,
        0,
    )
    .unwrap()
    .items;
    let summary = |rel: &str| {
        rows.iter()
            .find(|r| r.relation == rel)
            .unwrap_or_else(|| panic!("no {rel} row in {rows:#?}"))
            .summary
            .clone()
    };
    assert_eq!(
        summary("appcompattriage_appcompat"),
        r"C:\Tools\rclone.exe · Yes"
    );
    assert_eq!(summary("retriage_taskcache_software"), r"\Updater");
    assert_eq!(summary("sbetriage_shellbags"), r"C:\Users\svc_backup\stage");
    assert_eq!(summary("retriage_userassist_ntuser_dat"), "rclone.exe · 3");
}

/// Found on the second real run: browser, SUM and MRU rows read as their
/// browser, profile and key-path columns, and a RegBack copy as slots and
/// key paths, where the dataset it copies reads as its task.
#[test]
fn browser_sum_mru_and_regback_rows_have_readable_summaries() {
    let d = oxl_fixtures::tempdir().unwrap();
    let run = oxl_fixtures::app_timed_more(&d.path().join("run"));
    let mut case = new_case(d.path());
    load_run(&mut case, &run, &analyst()).unwrap();
    let rows = merged_rows(
        &case,
        &MergedSource::Around {
            host: "WS01".into(),
            at: "2026-01-05T02:17:00Z".into(),
            window_seconds: 300,
        },
        50,
        0,
    )
    .unwrap()
    .items;
    let summary = |rel: &str| {
        rows.iter()
            .find(|r| r.relation == rel)
            .unwrap_or_else(|| panic!("no {rel} row in {rows:#?}"))
            .summary
            .clone()
    };
    assert_eq!(
        summary("browsertriage_history"),
        "https://files.example.com/rclone.zip · rclone download"
    );
    assert_eq!(
        summary("browsertriage_timeline"),
        r"Download Start · Download · C:\Users\svc_backup\Downloads\rclone.zip"
    );
    assert_eq!(
        summary("sumetriage_clients"),
        r"LAB\svc_backup · 203.0.113.7 · File Server"
    );
    assert_eq!(
        summary("retriage_recent_documents_ntuser_dat"),
        "stage.zip · stage.lnk"
    );
    assert_eq!(summary("retriage_taskcache_software_regback"), r"\Updater");
    assert_eq!(
        summary("retriage_office_mru_ntuser_dat"),
        r"C:\Users\svc_backup\stage\list.xlsx"
    );
    assert_eq!(
        summary("retriage_first_folder_ntuser_dat"),
        r"C:\Tools\rclone.exe · C:\Users\svc_backup\stage\"
    );
    // The MRU slot without a time is not on the timeline.
    assert_eq!(
        rows.iter()
            .filter(|r| r.relation == "retriage_recent_documents_ntuser_dat")
            .count(),
        1
    );
}

#[test]
fn every_pivot_says_how_its_times_are_zoned() {
    let (d, mut case) = loaded();
    load_file(
        &mut case,
        &loose_fw_csv(d.path()),
        FileOptions {
            host: Some("WS01".into()),
            ..FileOptions::default()
        },
        None,
        &analyst(),
    )
    .unwrap();
    let (host, at, window) = ("WS01", "2026-01-05T02:15:44.380000Z", 300);
    let semantics_of = |rel: &str, counts: &[oxl_engine::AroundCount]| {
        counts
            .iter()
            .find(|c| c.relation == rel)
            .unwrap()
            .time_semantics
    };
    // A time written without a zone is compared as written, and labelled so.
    let counts = around(&case, host, at, window).unwrap();
    assert_eq!(
        semantics_of("fw_csv", &counts),
        Some(TimeSemantics::Unknown)
    );
    assert!(
        counts
            .iter()
            .find(|c| c.relation == "fw_csv")
            .unwrap()
            .count
            > 0
    );
    assert_eq!(
        semantics_of("evtxtriage_events", &counts),
        Some(TimeSemantics::Utc)
    );

    let source = MergedSource::Around {
        host: host.into(),
        at: at.into(),
        window_seconds: window,
    };
    let rows = merged_rows(&case, &source, 1000, 0).unwrap().items;
    let fw: Vec<_> = rows.iter().filter(|r| r.relation == "fw_csv").collect();
    assert!(!fw.is_empty());
    assert!(fw
        .iter()
        .all(|r| r.time_semantics == Some(TimeSemantics::Unknown)));
    assert!(rows
        .iter()
        .filter(|r| r.relation == "evtxtriage_events")
        .all(|r| r.time_semantics == Some(TimeSemantics::Utc)));
    // Serialised as the catalog spells it.
    assert_eq!(
        serde_json::to_value(fw[0]).unwrap()["time_semantics"],
        "unknown"
    );

    let found = find(
        &case,
        &req("203.0.113.7", FindMode::Exact),
        "UTC",
        &mut |_| true,
    )
    .unwrap();
    let hit = |rel: &str| {
        found
            .hits
            .iter()
            .find(|h| h.relation == rel)
            .unwrap()
            .time_semantics
    };
    assert_eq!(hit("fw_csv"), Some(TimeSemantics::Unknown));
    assert_eq!(hit("evtxtriage_events"), Some(TimeSemantics::Utc));

    let q = |rel: &str| oxl_engine::GridQuery {
        relation: rel.into(),
        ..Default::default()
    };
    let h = oxl_engine::histogram(&case, &q("fw_csv"), None, 60, "UTC").unwrap();
    assert_eq!(h.time_semantics, Some(TimeSemantics::Unknown));
    let st = oxl_engine::stack(
        &case,
        &q("evtxtriage_events"),
        &s(&["Channel"]),
        oxl_engine::StackOrder::Rarest,
        50,
        0,
        "UTC",
    )
    .unwrap();
    assert_eq!(st.time_semantics, Some(TimeSemantics::Utc));
    // A relation with no primary time says nothing.
    set_primary_time(&mut case, "fw_csv", None, &analyst()).unwrap();
    let st = oxl_engine::stack(
        &case,
        &q("fw_csv"),
        &s(&["action"]),
        oxl_engine::StackOrder::Rarest,
        50,
        0,
        "UTC",
    )
    .unwrap();
    assert_eq!(st.time_semantics, None);
    let found = find(
        &case,
        &req("203.0.113.7", FindMode::Exact),
        "UTC",
        &mut |_| true,
    )
    .unwrap();
    assert_eq!(
        found
            .hits
            .iter()
            .find(|h| h.relation == "fw_csv")
            .unwrap()
            .time_semantics,
        None
    );
}

#[test]
fn exact_find_attributes_hits_to_dataset_column_and_host() {
    let (_d, case) = loaded();
    let r = find(
        &case,
        &req("203.0.113.7", FindMode::Exact),
        "UTC",
        &mut |_| true,
    )
    .unwrap();
    assert_eq!(r.hits.len(), 1);
    let h = &r.hits[0];
    assert_eq!(
        (
            h.relation.as_str(),
            h.column.as_str(),
            h.host.as_deref(),
            h.count
        ),
        ("evtxtriage_events", "RemoteHost", Some("WS01"), 3)
    );
    assert_eq!(
        (h.first.as_deref(), h.last.as_deref()),
        (
            Some("2026-01-05T02:13:58.204000Z"),
            Some("2026-01-05T02:15:46.018000Z")
        )
    );
    assert_eq!(
        r.searched,
        s(&[
            "evtxtriage_events",
            "ext_hayabusa_csv_timeline",
            "petriage_timeline"
        ])
    );
    assert_eq!(
        r.no_hit,
        vec![
            "ext_hayabusa_csv_timeline".to_string(),
            "petriage_timeline".to_string()
        ]
    );
    assert_eq!(r.hosts_not_seen, vec!["SRV01".to_string()]);
    assert!(!r.cancelled);
}

#[test]
fn contains_find_reaches_packed_fields_and_loose_files() {
    let (d, mut case) = loaded();
    load_file(
        &mut case,
        &loose_fw_csv(d.path()),
        FileOptions::default(),
        None,
        &analyst(),
    )
    .unwrap();
    let r = find(
        &case,
        &req("203.0.113.7", FindMode::Contains),
        "UTC",
        &mut |_| true,
    )
    .unwrap();
    let got: Vec<_> = r
        .hits
        .iter()
        .map(|h| (h.relation.as_str(), h.column.as_str(), h.count))
        .collect();
    assert_eq!(
        got,
        [
            ("evtxtriage_events", "RemoteHost", 3),
            ("ext_hayabusa_csv_timeline", "Details", 1),
            ("fw_csv", "src_ip", 2)
        ]
    );
    // A loose file loaded without a host has hits with no host.
    assert_eq!(r.hits[2].host, None);
    assert_eq!(r.no_hit, s(&["petriage_timeline"]));
}

#[test]
fn find_is_case_insensitive_and_literal() {
    let (_d, case) = loaded();
    let r = find(
        &case,
        &req("SVCH0ST.EXE", FindMode::Exact),
        "UTC",
        &mut |_| true,
    )
    .unwrap();
    // evtx PayloadData1 1 + prefetch 1; "svch0st.exe:443" is not a whole-cell match.
    assert_eq!(r.hits.iter().map(|h| h.count).sum::<u64>(), 2);
    assert!(find(
        &case,
        &req("svc%backup", FindMode::Contains),
        "UTC",
        &mut |_| true
    )
    .unwrap()
    .hits
    .is_empty());
    assert!(
        find(&case, &req("s_c", FindMode::Contains), "UTC", &mut |_| true)
            .unwrap()
            .hits
            .is_empty()
    );
}

#[test]
fn the_host_column_is_not_searched() {
    let (_d, case) = loaded();
    // Computer is the source's own column; _triage_host only restates the host.
    let r = find(&case, &req("SRV01", FindMode::Exact), "UTC", &mut |_| true).unwrap();
    let got: Vec<_> = r
        .hits
        .iter()
        .map(|h| (h.relation.as_str(), h.column.as_str(), h.count))
        .collect();
    assert_eq!(got, [("evtxtriage_events", "Computer", 3)]);
}

#[test]
fn host_and_time_scope_narrow_the_search() {
    let (_d, mut case) = loaded();
    let mut by_host = req("svc_backup", FindMode::Exact);
    by_host.hosts = s(&["SRV01"]);
    let r = find(&case, &by_host, "UTC", &mut |_| true).unwrap();
    let got: Vec<_> = r
        .hits
        .iter()
        .map(|h| {
            (
                h.relation.as_str(),
                h.column.as_str(),
                h.host.as_deref(),
                h.count,
            )
        })
        .collect();
    assert_eq!(got, [("evtxtriage_events", "UserName", Some("SRV01"), 3)]);
    assert!(r.hosts_not_seen.is_empty());

    let mut by_time = req("203.0.113.7", FindMode::Exact);
    by_time.from = Some("2026-01-05T02:15:00Z".into());
    by_time.to = Some("2026-01-05T02:16:00Z".into());
    let r = find(&case, &by_time, "UTC", &mut |_| true).unwrap();
    assert_eq!(r.hits.len(), 1);
    assert_eq!(r.hits[0].count, 1);
    assert_eq!(
        (r.hits[0].first.as_deref(), r.hits[0].last.as_deref()),
        (
            Some("2026-01-05T02:15:46.018000Z"),
            Some("2026-01-05T02:15:46.018000Z")
        )
    );

    // A time scope leaves out a relation with no primary time.
    set_primary_time(&mut case, "petriage_timeline", None, &analyst()).unwrap();
    let r = find(&case, &by_time, "UTC", &mut |_| true).unwrap();
    assert_eq!(
        r.searched,
        s(&["evtxtriage_events", "ext_hayabusa_csv_timeline"])
    );
}

#[test]
fn a_host_scope_skips_relations_without_a_host_column() {
    let (d, mut case) = loaded();
    load_file(
        &mut case,
        &loose_fw_csv(d.path()),
        FileOptions::default(),
        None,
        &analyst(),
    )
    .unwrap();
    let mut q = req("203.0.113.7", FindMode::Contains);
    q.hosts = s(&["WS01"]);
    let r = find(&case, &q, "UTC", &mut |_| true).unwrap();
    assert!(!r.searched.contains(&"fw_csv".to_string()));
    assert!(r.hits.iter().all(|h| h.host.as_deref() == Some("WS01")));
}

#[test]
fn progress_is_called_per_relation_and_can_cancel() {
    let (_d, case) = loaded();
    let mut seen: Vec<(String, usize)> = Vec::new();
    let r = find(
        &case,
        &req("203.0.113.7", FindMode::Contains),
        "UTC",
        &mut |step| {
            seen.push((step.relation.to_string(), step.hits.len()));
            true
        },
    )
    .unwrap();
    assert_eq!(
        seen,
        [
            ("evtxtriage_events".to_string(), 1),
            ("ext_hayabusa_csv_timeline".to_string(), 1),
            ("petriage_timeline".to_string(), 0)
        ]
    );
    assert!(!r.cancelled);
    // Each step says how far the find is and how far it will go (ruling
    // R-11c), the total known from the first; the answer carries it too.
    let mut steps: Vec<(u32, u32)> = Vec::new();
    let whole = find(
        &case,
        &req("203.0.113.7", FindMode::Contains),
        "UTC",
        &mut |step| {
            steps.push((step.searched, step.total));
            true
        },
    )
    .unwrap();
    assert_eq!(steps, [(1, 3), (2, 3), (3, 3)]);
    assert_eq!((whole.searched.len(), whole.total), (3, 3));

    let mut calls = 0;
    let r = find(
        &case,
        &req("203.0.113.7", FindMode::Contains),
        "UTC",
        &mut |_| {
            calls += 1;
            false
        },
    )
    .unwrap();
    assert_eq!(calls, 1);
    assert!(r.cancelled);
    assert_eq!(r.searched.len(), 1);
    assert_eq!(
        r.total, 3,
        "a cancelled find still says how many it set out to search"
    );
    assert_eq!(r.hits.len(), 1);
}

#[test]
fn an_empty_relation_is_searched_without_hits() {
    let d = oxl_fixtures::tempdir().unwrap();
    let mut case = new_case(d.path());
    load_run(&mut case, &empty_dataset(d.path()), &analyst()).unwrap();
    let r = find(&case, &req("x", FindMode::Contains), "UTC", &mut |_| true).unwrap();
    assert!(r.hits.is_empty());
    assert_eq!(r.no_hit, s(&["rbtriage_main"]));
    let MergedListing {
        items: rows,
        truncated,
        ..
    } = merged_rows(
        &case,
        &MergedSource::Find(req("x", FindMode::Contains)),
        50,
        0,
    )
    .unwrap();
    assert!(rows.is_empty() && !truncated);
}

#[test]
fn empty_or_oversized_values_are_invalid() {
    let (_d, case) = loaded();
    let long = "a".repeat(MAX_VALUE + 1);
    for value in ["", long.as_str()] {
        let e = find(&case, &req(value, FindMode::Contains), "UTC", &mut |_| true).unwrap_err();
        assert!(matches!(e, EngineError::Invalid(_)), "{e}");
        let e = merged_rows(
            &case,
            &MergedSource::Find(req(value, FindMode::Exact)),
            50,
            0,
        )
        .unwrap_err();
        assert!(matches!(e, EngineError::Invalid(_)), "{e}");
    }
    // The cap counts characters, not bytes.
    let at_cap = "é".repeat(MAX_VALUE);
    assert!(
        find(&case, &req(&at_cap, FindMode::Contains), "UTC", &mut |_| {
            true
        })
        .is_ok()
    );

    for bad in ["2026-01-05 02:15:00", "yesterday", "2026-02-30T00:00:00Z"] {
        let mut q = req("x", FindMode::Contains);
        q.from = Some(bad.into());
        let e = find(&case, &q, "UTC", &mut |_| true).unwrap_err();
        assert!(matches!(e, EngineError::Invalid(_)), "{bad}: {e}");
    }
}

#[test]
fn around_counts_every_relation_on_the_host() {
    let (_d, case) = loaded();
    let a = around(&case, "WS01", "2026-01-05T02:15:44.380000Z", 60).unwrap();
    assert_eq!(
        a.iter()
            .map(|c| (c.relation.as_str(), c.count))
            .collect::<Vec<_>>(),
        [
            ("evtxtriage_events", 2),
            ("ext_hayabusa_csv_timeline", 1),
            ("petriage_timeline", 1)
        ]
    );
    // Zero counts are listed too.
    let quiet = around(&case, "SRV01", "2026-01-05T02:15:44.380000Z", 60).unwrap();
    assert_eq!(
        quiet
            .iter()
            .map(|c| (c.relation.as_str(), c.count))
            .collect::<Vec<_>>(),
        [
            ("evtxtriage_events", 0),
            ("ext_hayabusa_csv_timeline", 0),
            ("petriage_timeline", 0)
        ]
    );
}

#[test]
fn around_skips_relations_without_a_host_or_a_time() {
    let (d, mut case) = loaded();
    load_file(
        &mut case,
        &loose_fw_csv(d.path()),
        FileOptions::default(),
        None,
        &analyst(),
    )
    .unwrap();
    set_primary_time(&mut case, "petriage_timeline", None, &analyst()).unwrap();
    let a = around(&case, "WS01", "2026-01-05T02:15:44.380000Z", 60).unwrap();
    assert_eq!(
        a.iter().map(|c| c.relation.as_str()).collect::<Vec<_>>(),
        ["evtxtriage_events", "ext_hayabusa_csv_timeline"]
    );
}

#[test]
fn around_refuses_a_bad_anchor_or_window() {
    let (_d, case) = loaded();
    for at in ["", "2026-01-05 02:15:44", "not-a-time"] {
        let e = around(&case, "WS01", at, 60).unwrap_err();
        assert!(matches!(e, EngineError::Invalid(_)), "{at}: {e}");
    }
    for window in [u64::MAX, i64::MAX as u64, 1 << 50] {
        let e = around(&case, "WS01", "2026-01-05T02:15:44Z", window).unwrap_err();
        assert!(matches!(e, EngineError::Invalid(_)), "{window}: {e}");
    }
}

#[test]
fn anchor_of_reads_host_and_time_from_a_row() {
    let (_d, case) = loaded();
    let row = svch0st_row(&case);
    assert_eq!(
        anchor_of(&case, row).unwrap(),
        (
            "WS01".to_string(),
            "2026-01-05T02:15:44.380000Z".to_string()
        )
    );

    let untimed = n(
        &case,
        "select _ox_row from evtxtriage_events where \"TimeCreated__text\" = 'not-a-time'",
    );
    let e = anchor_of(&case, untimed).unwrap_err();
    assert_eq!(e.code(), "invalid", "{e}");

    let e = anchor_of(&case, -1).unwrap_err();
    assert!(matches!(e, EngineError::NotFound(_)), "{e}");
}

#[test]
fn anchor_of_a_row_with_no_host_is_invalid() {
    let (d, mut case) = loaded();
    load_file(
        &mut case,
        &loose_fw_csv(d.path()),
        FileOptions::default(),
        None,
        &analyst(),
    )
    .unwrap();
    let row = n(&case, "select min(_ox_row) from fw_csv");
    let e = anchor_of(&case, row).unwrap_err();
    assert!(matches!(e, EngineError::Invalid(_)), "{e}");
}

#[test]
fn merged_rows_are_time_ordered_with_summaries() {
    let (_d, case) = loaded();
    let MergedListing {
        items: rows,
        truncated,
        ..
    } = merged_rows(&case, &around_ws01(), 50, 0).unwrap();
    assert_eq!((rows.len(), truncated), (4, false));
    assert_eq!(
        rows[0].summary,
        "Sysmon · 1 · Process creation · svc_backup"
    );
    assert_eq!(
        rows.iter().map(|r| r.relation.as_str()).collect::<Vec<_>>(),
        [
            "evtxtriage_events",
            "ext_hayabusa_csv_timeline",
            "petriage_timeline",
            "evtxtriage_events"
        ]
    );
    // Hayabusa's listed columns.
    assert_eq!(
        rows[1].summary,
        "high · Proc Exec · Proc: svch0st.exe ¦ User: svc_backup"
    );
    // Fallback: non-metadata, non-timestamp columns.
    assert_eq!(rows[2].summary, "SVCH0ST.EXE · 1");
    assert_eq!(
        rows.iter().map(|r| r.time.as_deref()).collect::<Vec<_>>(),
        [
            Some("2026-01-05T02:15:44.380000Z"),
            Some("2026-01-05T02:15:44.380000Z"),
            Some("2026-01-05T02:15:44.412000Z"),
            Some("2026-01-05T02:15:46.018000Z")
        ]
    );
    assert!(rows.iter().all(|r| r.host.as_deref() == Some("WS01")));
    assert_eq!(rows[0].row_id, svch0st_row(&case));
    assert!(rows.iter().all(|r| r.mark.is_none()));
}

#[test]
fn merged_rows_page_and_carry_marks() {
    let (_d, mut case) = loaded();
    let row = svch0st_row(&case);
    assert!(mark_suspicious(&mut case, &[row], &analyst()).unwrap()[0].done);
    let MergedListing {
        items: first,
        truncated,
        ..
    } = merged_rows(&case, &around_ws01(), 2, 0).unwrap();
    assert_eq!((first.len(), truncated), (2, true));
    assert_eq!(first[0].mark, Some(MarkState::Suspicious));
    assert_eq!(first[1].mark, None);
    let MergedListing {
        items: rest,
        truncated,
        ..
    } = merged_rows(&case, &around_ws01(), 2, 2).unwrap();
    assert_eq!((rest.len(), truncated), (2, false));
    assert_eq!(rest[0].relation, "petriage_timeline");

    let e = merged_rows(&case, &around_ws01(), 1001, 0).unwrap_err();
    assert!(matches!(e, EngineError::Invalid(_)), "{e}");
}

#[test]
fn merged_rows_of_a_find() {
    let (_d, case) = loaded();
    let MergedListing {
        items: rows,
        truncated,
        ..
    } = merged_rows(
        &case,
        &MergedSource::Find(req("203.0.113.7", FindMode::Exact)),
        50,
        0,
    )
    .unwrap();
    assert_eq!((rows.len(), truncated), (3, false));
    assert!(rows.iter().all(|r| r.relation == "evtxtriage_events"));
    let times: Vec<_> = rows.iter().map(|r| r.time.clone().unwrap()).collect();
    assert_eq!(
        times,
        [
            "2026-01-05T02:13:58.204000Z",
            "2026-01-05T02:14:07.911000Z",
            "2026-01-05T02:15:46.018000Z"
        ]
    );
}

#[test]
fn merged_rows_of_a_find_put_untimed_rows_last() {
    let (_d, case) = loaded();
    // svc_backup on SRV01: two timed logons and one with an empty time.
    let mut q = req("svc_backup", FindMode::Exact);
    q.hosts = s(&["SRV01"]);
    let MergedListing { items: rows, .. } =
        merged_rows(&case, &MergedSource::Find(q), 50, 0).unwrap();
    assert_eq!(
        rows.iter().map(|r| r.time.is_some()).collect::<Vec<_>>(),
        [true, true, false]
    );
    assert_eq!(
        rows[2].summary,
        "Security · 4624 · Successful logon · svc_backup"
    );
}

/// `hosts_not_seen` says which hosts the search could have found the value
/// on and did not. A host only an unsearched relation has (here an untimed
/// file, which a `from`/`to` find leaves out) was never looked at.
#[test]
fn hosts_not_seen_covers_searched_relations_only() {
    let (d, mut case) = loaded();
    let p = d.path().join("users.csv");
    std::fs::write(&p, "name,group\nsvc_backup,admins\n").unwrap();
    let options = FileOptions {
        name: None,
        host: Some("SRV09".into()),
    };
    load_file(&mut case, &p, options, None, &analyst()).unwrap();

    let mut q = req("svc_backup", FindMode::Exact);
    q.from = Some("2026-01-05T00:00:00Z".into());
    q.to = Some("2026-01-06T00:00:00Z".into());
    let r = find(&case, &q, "UTC", &mut |_| true).unwrap();
    assert!(
        !r.searched.contains(&"users_csv".to_string()),
        "{:?}",
        r.searched
    );
    assert!(
        !r.hosts_not_seen.contains(&"SRV09".to_string()),
        "{:?}",
        r.hosts_not_seen
    );
    // Without a time span the file is searched, and SRV09 has the value.
    let r = find(
        &case,
        &req("nobody-has-this", FindMode::Exact),
        "UTC",
        &mut |_| true,
    )
    .unwrap();
    assert!(r.searched.contains(&"users_csv".to_string()));
    assert!(r.hosts_not_seen.contains(&"SRV09".to_string()));
}

/// `find_row_ids` with a cancel flag nothing sets.
fn find_ids(case: &oxl_engine::Case, req: &FindRequest, cap: u32) -> oxl_engine::Result<Vec<i64>> {
    let found =
        oxl_engine::find_row_ids(case, req, cap, &std::sync::atomic::AtomicBool::new(false))?;
    assert!(found.left_out.is_empty(), "{:?}", found.left_out);
    Ok(found.ids)
}

/// A case of its own holding `csv` loaded as `<name>.csv`, so a test reads
/// cells it wrote itself; its relation is `<name>_csv`.
fn csv_case(name: &str, csv: &str) -> (oxl_fixtures::TempDir, oxl_engine::Case) {
    let d = oxl_fixtures::tempdir().unwrap();
    let mut case = new_case(d.path());
    let p = d.path().join(format!("{name}.csv"));
    std::fs::write(&p, csv).unwrap();
    load_file(&mut case, &p, FileOptions::default(), None, &analyst()).unwrap();
    (d, case)
}

/// The ids of the rows of `relation` whose `id` cell is one of `ids`,
/// sorted, through the grid's own filter.
fn ids_of(case: &oxl_engine::Case, relation: &str, ids: &[&str]) -> Vec<i64> {
    let q = oxl_engine::GridQuery {
        relation: relation.into(),
        filter: Some(
            oxl_engine::parse_filter(
                &serde_json::json!({"column": "id", "op": "in", "value": ids}).to_string(),
            )
            .unwrap(),
        ),
        ..Default::default()
    };
    let mut got = oxl_engine::page(case, &q, 100, 0).unwrap().row_ids;
    assert_eq!(got.len(), ids.len(), "{relation}: {ids:?}");
    got.sort_unstable();
    got
}

/// Each hit of `r` as its column and the rows it counts.
fn counts_by_column(r: &oxl_engine::FindResult) -> Vec<(String, u64)> {
    r.hits.iter().map(|h| (h.column.clone(), h.count)).collect()
}

/// Q9: a /24 find matches an IPv4 address of the /24 wherever it sits in a
/// cell (inside a packed field, beside a port, in brackets), and never a
/// longer number that merely contains one: `1203.0.113.7` is not in
/// 203.0.113.0/24, nor is `203.0.113.256`, `203.0.113.7.5` or
/// `203.0.113.07`.
#[test]
fn subnet_matches_inside_packed_fields_and_not_lookalikes() {
    let (_d, case) = csv_case(
        "net",
        "id,v\n\
         1,x 203.0.113.250:443\n\
         2,1203.0.113.7\n\
         3,203.0.113.256\n\
         4,203.0.114.7\n\
         5,(203.0.113.9)\n\
         6,203.0.113.7.5\n\
         7,203.0.113.0\n\
         8,203.0.113.07\n\
         9,src=198.51.100.4 dst=203.0.113.7\n",
    );
    let subnet = req("203.0.113.7", FindMode::Subnet24);
    let r = find(&case, &subnet, "UTC", &mut |_| true).unwrap();
    assert_eq!(counts_by_column(&r), [("v".to_string(), 4)]);
    let mut got = find_ids(&case, &subnet, 100).unwrap();
    got.sort_unstable();
    assert_eq!(got, ids_of(&case, "net_csv", &["1", "5", "7", "9"]));
    // Any address of the /24 names the same /24.
    let other = find(
        &case,
        &req("203.0.113.200", FindMode::Subnet24),
        "UTC",
        &mut |_| true,
    )
    .unwrap();
    assert_eq!(counts_by_column(&other), [("v".to_string(), 4)]);
    // A contains find of the same value finds the lookalikes it is
    // literally inside, which the /24 mode does not.
    let contains = find(
        &case,
        &req("203.0.113.7", FindMode::Contains),
        "UTC",
        &mut |_| true,
    )
    .unwrap();
    assert_eq!(counts_by_column(&contains), [("v".to_string(), 3)]);
    let mut literal = find_ids(&case, &req("203.0.113.7", FindMode::Contains), 100).unwrap();
    literal.sort_unstable();
    assert_eq!(literal, ids_of(&case, "net_csv", &["2", "6", "9"]));
}

/// Q9 and Review Focus 3: /24 takes an IPv4 address and nothing else.
#[test]
fn subnet_refuses_non_ipv4() {
    let (_d, case) = csv_case("net", "id,v\n1,203.0.113.7\n");
    for value in [
        "fe80::1",
        "203.0.113.7/24",
        "203.0.113",
        "203.0.113.",
        "203.0.113.7.1",
        " 203.0.113.7",
        "203.0.113.256",
        "0x7f.0.0.1",
        "203.0.113.*",
        "(^|.)",
        "203.0.113.7\u{202E}",
    ] {
        let e = find(&case, &req(value, FindMode::Subnet24), "UTC", &mut |_| true).unwrap_err();
        match &e {
            EngineError::Invalid(m) => {
                assert!(m.contains("/24 needs an IPv4 address"), "{value:?}: {m}")
            }
            other => panic!("{value:?}: {other}"),
        }
        let e = find_ids(&case, &req(value, FindMode::Subnet24), 10).unwrap_err();
        assert!(matches!(e, EngineError::Invalid(_)), "{value:?}: {e}");
    }
}

/// Review Focus 3: a hostile find value is a clear `invalid` or a literal
/// match, never a wildcard. `%` and `_` are not LIKE wildcards, a regex
/// metacharacter is not a regex, a run of spaces is that run of spaces and
/// a bidi override is the character it is.
#[test]
fn find_hostile_values_are_literal() {
    let (_d, case) = csv_case(
        "hostile",
        "id,v\n\
         1,100%\n\
         2,a_b\n\
         3,a.b\n\
         4,axb\n\
         5,x\u{202E}y\n\
         6,\"a   b\"\n\
         7,plain\n\
         8,a b\n",
    );
    let found = |value: &str, mode: FindMode| {
        let r = find(&case, &req(value, mode), "UTC", &mut |_| true).unwrap();
        r.hits.iter().map(|h| h.count).sum::<u64>()
    };
    let rows_of = |value: &str, mode: FindMode| {
        let mut ids = find_ids(&case, &req(value, mode), 100).unwrap();
        ids.sort_unstable();
        ids
    };
    let ids = |which: &[&str]| ids_of(&case, "hostile_csv", which);
    assert_eq!(found("%", FindMode::Contains), 1);
    assert_eq!(rows_of("%", FindMode::Contains), ids(&["1"]));
    assert_eq!(found("_", FindMode::Contains), 1);
    assert_eq!(rows_of("_", FindMode::Contains), ids(&["2"]));
    assert_eq!(found("a.b", FindMode::Exact), 1);
    assert_eq!(rows_of("a.b", FindMode::Exact), ids(&["3"]));
    assert_eq!(found(".*", FindMode::Contains), 0);
    assert_eq!(found("a.*b", FindMode::Exact), 0);
    assert!(rows_of("a.*b", FindMode::Exact).is_empty());
    assert_eq!(found("\u{202E}", FindMode::Contains), 1);
    assert_eq!(rows_of("\u{202E}", FindMode::Contains), ids(&["5"]));
    // Three spaces are found where three spaces are, not where one is.
    assert_eq!(found("   ", FindMode::Contains), 1);
    assert_eq!(rows_of("   ", FindMode::Contains), ids(&["6"]));
    // Over the cap is `invalid` in every mode, and so is nothing at all.
    let long = "a".repeat(MAX_VALUE + 1);
    for mode in [FindMode::Exact, FindMode::Contains, FindMode::Subnet24] {
        for value in [long.as_str(), ""] {
            let e = find(&case, &req(value, mode), "UTC", &mut |_| true).unwrap_err();
            assert!(matches!(e, EngineError::Invalid(_)), "{mode:?}: {e}");
            let e = find_ids(&case, &req(value, mode), 10).unwrap_err();
            assert!(matches!(e, EngineError::Invalid(_)), "{mode:?}: {e}");
        }
    }
}

/// Q11: mark all hits takes every row the find matches, each once however
/// many of its cells match, up to the cap; over it is `invalid` naming how
/// many rows there are, never a silent cut.
#[test]
fn mark_all_refuses_over_the_cap_with_the_count() {
    let (_d, case) = csv_case("ks", "id,a,b\n1,k,k\n2,k,x\n3,x,k\n4,x,x\n5,y,y\n");
    let k = req("k", FindMode::Exact);
    // Four matching cells in three rows.
    let r = find(&case, &k, "UTC", &mut |_| true).unwrap();
    assert_eq!(r.hits.iter().map(|h| h.count).sum::<u64>(), 4);
    let mut got = find_ids(&case, &k, 3).unwrap();
    assert_eq!(got.len(), 3);
    got.sort_unstable();
    assert_eq!(got, ids_of(&case, "ks_csv", &["1", "2", "3"]));
    let e = find_ids(&case, &k, 2).unwrap_err();
    match &e {
        EngineError::Invalid(m) => {
            assert!(m.contains("at most 2 rows"), "{m}");
            assert!(m.contains("has 3"), "{m}");
        }
        other => panic!("{other}"),
    }
    // The cap is the action cap at most, and at least one row.
    let max = u32::try_from(oxl_engine::MAX_ACTION_ROWS).unwrap();
    for cap in [0, max + 1] {
        let e = find_ids(&case, &k, cap).unwrap_err();
        assert!(matches!(e, EngineError::Invalid(_)), "{cap}: {e}");
    }
    assert_eq!(find_ids(&case, &k, max).unwrap().len(), 3);
    // No hit is no rows, not an error.
    assert!(find_ids(&case, &req("zz", FindMode::Contains), 3)
        .unwrap()
        .is_empty());
}

/// The count in the refusal is the whole find's, across relations, not
/// where the cap was reached.
#[test]
fn mark_all_counts_every_relation_before_refusing() {
    let (d, mut case) = csv_case("ks", "id,a\n1,k\n2,k\n");
    let p = d.path().join("more.csv");
    std::fs::write(&p, "id,a\n1,k\n2,k\n3,k\n").unwrap();
    load_file(&mut case, &p, FileOptions::default(), None, &analyst()).unwrap();
    let k = req("k", FindMode::Exact);
    assert_eq!(find_ids(&case, &k, 5).unwrap().len(), 5);
    let e = find_ids(&case, &k, 1).unwrap_err();
    assert!(e.to_string().contains("has 5"), "{e}");
}

/// Where `mark_all_cancel_stops_a_running_statement`'s hook keeps the
/// statement, inside DuckDB, until the test lets it go on.
#[derive(Default)]
struct Hold {
    open: std::sync::Mutex<bool>,
    opened: std::sync::Condvar,
}

impl Hold {
    /// Wait until the test opens it; given up after a minute, so a test
    /// that never opens it ends red instead of hanging.
    fn wait(&self) {
        let closed = self.open.lock().unwrap();
        let _open = self
            .opened
            .wait_timeout_while(closed, std::time::Duration::from_secs(60), |open| !*open)
            .unwrap();
    }

    fn open(&self) {
        *self.open.lock().unwrap() = true;
        self.opened.notify_all();
    }
}

/// What the hook hears, in order.
#[derive(Debug, PartialEq, Eq)]
enum Heard {
    Held,
    Resumed { cancelled: bool },
    Interrupted,
}

/// Cancelling mark all hits while its statement runs stops it there, by
/// DuckDB's interrupt (as `cancel_stops_a_running_scan` proves for the
/// overview). The case has one relation, so the call runs one statement.
/// The hook is called from inside it as DuckDB executes it and keeps it
/// there; only then is the flag set, and only after that is the statement
/// let go on. Left alone the held statement runs until its own limit fails
/// it, so only the interrupt ends it in time.
///
/// Red without `interruptible` around the statement, however the flag is
/// read before or after it.
#[test]
fn mark_all_cancel_stops_a_running_statement() {
    use oxl_engine::ScanEvent;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{mpsc, Arc, Mutex};
    use std::time::{Duration, Instant};

    let (_d, case) = csv_case("ks", "id,a\n1,k\n2,k\n");
    let k = req("k", FindMode::Exact);
    let cancel = Arc::new(AtomicBool::new(false));
    let hold = Arc::new(Hold::default());
    let (heard, events) = mpsc::channel::<Heard>();
    let hook: Arc<dyn Fn(ScanEvent) + Send + Sync> = {
        let (cancel, hold) = (Arc::clone(&cancel), Arc::clone(&hold));
        let (heard, held) = (Mutex::new(heard), AtomicBool::new(false));
        let say = move |event: Heard| drop(heard.lock().unwrap().send(event));
        Arc::new(move |event: ScanEvent| match event {
            ScanEvent::Running if !held.swap(true, Ordering::SeqCst) => {
                say(Heard::Held);
                hold.wait();
                say(Heard::Resumed {
                    cancelled: cancel.load(Ordering::SeqCst),
                });
            }
            ScanEvent::Running => hold.wait(),
            ScanEvent::Interrupted => say(Heard::Interrupted),
        })
    };
    let (e, first, after_cancel, events) = std::thread::scope(|s| {
        let (cancel, hold) = (&cancel, &hold);
        let canceller = s.spawn(move || {
            let first = events.recv_timeout(Duration::from_secs(60));
            cancel.store(true, Ordering::SeqCst);
            let cancelled_at = Instant::now();
            hold.open();
            (first, cancelled_at, events)
        });
        let e = oxl_engine::find_row_ids_tested(&case, &k, 10, cancel, hook).unwrap_err();
        let ended = Instant::now();
        let (first, cancelled_at, events) = canceller.join().unwrap();
        (e, first, ended - cancelled_at, events)
    });
    assert_eq!(first, Ok(Heard::Held), "the statement never ran");
    assert_eq!(e.to_string(), "invalid: cancelled");
    assert_eq!(
        events.try_iter().collect::<Vec<_>>(),
        [Heard::Resumed { cancelled: true }, Heard::Interrupted],
        "the one statement, held until the cancel, then interrupted"
    );
    assert!(
        after_cancel < Duration::from_secs(10),
        "stopped only {after_cancel:?} after the cancel"
    );
    // A flag set before the call stops it before any statement.
    let set = AtomicBool::new(true);
    let e = oxl_engine::find_row_ids(&case, &k, 10, &set).unwrap_err();
    assert_eq!(e.to_string(), "invalid: cancelled");
}

/// Ruling R-11d: a hit's first and last times are also shown on the
/// request's display zone's clock; a time the catalog cannot place (`?tz`)
/// is shown as written, whatever the zone.
#[test]
fn find_hits_show_their_times_on_the_display_zone() {
    let (d, mut case) = loaded();
    load_file(
        &mut case,
        &loose_fw_csv(d.path()),
        FileOptions::default(),
        None,
        &analyst(),
    )
    .unwrap();
    let ip = req("203.0.113.7", FindMode::Exact);
    let madrid = find(&case, &ip, "Europe/Madrid", &mut |_| true).unwrap();
    let utc = find(&case, &ip, "UTC", &mut |_| true).unwrap();
    let hit = |r: &oxl_engine::FindResult, rel: &str| {
        r.hits.iter().find(|h| h.relation == rel).unwrap().clone()
    };
    // WS01's failed logon at 02:13:58.204 UTC, the first of three; Madrid
    // is an hour ahead in January.
    let events = hit(&madrid, "evtxtriage_events");
    assert_eq!(events.first.as_deref(), Some("2026-01-05T02:13:58.204000Z"));
    assert_eq!(
        events.first_shown.as_deref(),
        Some("2026-01-05 03:13:58.204000")
    );
    assert_eq!(
        events.last_shown.as_deref(),
        Some("2026-01-05 03:15:46.018000")
    );
    let in_utc = hit(&utc, "evtxtriage_events");
    assert_eq!(in_utc.first, events.first);
    assert_eq!(
        in_utc.first_shown.as_deref(),
        Some("2026-01-05 02:13:58.204000")
    );
    // The firewall log's time has no zone: as written in either zone.
    let fw = hit(&madrid, "fw_csv");
    assert_eq!(fw.time_semantics, Some(TimeSemantics::Unknown));
    // Its earliest matching row, 23:41 the evening before, as the file wrote it.
    assert_eq!(fw.first_shown.as_deref(), Some("2026-01-04 23:41:00"));
    assert_eq!(fw.first_shown, hit(&utc, "fw_csv").first_shown);
    // A zone this build does not know is refused before anything is read.
    let e = find(&case, &ip, "Not/AZone", &mut |_| true).unwrap_err();
    assert_eq!(e.code(), "invalid");
}

/// The ids of the rows a hit's `open` chips select in its relation's grid.
fn opened_ids(case: &oxl_engine::Case, hit: &oxl_engine::FindHit) -> Vec<i64> {
    let state: oxl_engine::GridState = serde_json::from_value(serde_json::json!({
        "relation": hit.relation,
        "chips": hit.open,
    }))
    .unwrap();
    // Every row the chips select, and no more: the count bounds the range read.
    assert_eq!(
        oxl_engine::count_view(case, &state).unwrap().rows,
        hit.count,
        "{hit:?}"
    );
    let mut ids = oxl_engine::row_ids_at(case, &state, &[(0, hit.count - 1)]).unwrap();
    ids.sort_unstable();
    ids
}

/// The SQL test, written here and not taken from the engine, that a row of
/// `hit`'s relation is one of the rows `f` counts for it: its cell in the
/// hit's column matches (exact or contains without regard to case, or the
/// /24's boundary regex of ruling Q9), its host is the hit's (NULL for
/// none), and its primary time is within the find's bounds. Every value is
/// bound; identifiers come from the catalog through `quote_ident`.
fn expected_test(
    case: &oxl_engine::Case,
    f: &FindRequest,
    hit: &oxl_engine::FindHit,
) -> (String, Vec<SqlValue>) {
    let cols = oxl_engine::columns(case, &hit.relation).unwrap();
    let info = oxl_engine::relation(case, &hit.relation).unwrap();
    let text = |name: &str| {
        let c = cols.iter().find(|c| c.name == name).unwrap();
        quote_ident(&c.text_column)
    };
    let mut params = Vec::new();
    let cell = format!("CAST({} AS VARCHAR)", text(&hit.column));
    let mut tests = vec![match f.mode {
        FindMode::Exact => {
            params.push(SqlValue::Text(f.value.clone()));
            format!("lower({cell}) = lower(?)")
        }
        FindMode::Contains => {
            params.push(SqlValue::Text(f.value.clone()));
            format!("instr(lower({cell}), lower(?)) > 0")
        }
        FindMode::Subnet24 => {
            let prefix = f.value.rsplit_once('.').unwrap().0.replace('.', r"\.");
            params.push(SqlValue::Text(format!(
                r"(^|[^0-9.]){prefix}\.(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])($|[^0-9.])"
            )));
            format!("regexp_matches({cell}, ?)")
        }
    }];
    if let Some(h) = &info.host_column {
        let host = format!("CAST({} AS VARCHAR)", text(h));
        tests.push(match &hit.host {
            Some(v) => {
                params.push(SqlValue::Text(v.clone()));
                format!("{host} = ?")
            }
            None => format!("{host} IS NULL"),
        });
    }
    if let Some(time) = &info.primary_time {
        let typed = cols
            .iter()
            .find(|c| &c.name == time)
            .and_then(|c| c.typed_column.clone());
        for (bound, cmp) in [(&f.from, ">="), (&f.to, "<=")] {
            if let Some(b) = bound {
                let typed = typed
                    .as_deref()
                    .expect("a bounded find searches typed times only");
                params.push(SqlValue::Text(b.trim_end_matches('Z').to_string()));
                tests.push(format!("{} {cmp} CAST(? AS TIMESTAMP)", quote_ident(typed)));
            }
        }
    }
    (tests.join(" AND "), params)
}

/// Ruling R-13b and review F4: a hit's `open` chips select exactly the rows
/// it counts, compared row by row with a test written independently here,
/// for an exact, a contains and a /24 find, with and without a host or time
/// scope, across two hosts with the same number of rows in one column (so a
/// chip that picked the other host would still match the count), and on a
/// relation with no host column.
#[test]
fn a_hits_open_chips_select_exactly_its_rows() {
    let check = |case: &oxl_engine::Case, f: &FindRequest| {
        let r = find(case, f, "UTC", &mut |_| true).unwrap();
        assert!(!r.hits.is_empty(), "{f:?} found nothing");
        for hit in &r.hits {
            let opened = opened_ids(case, hit);
            assert_eq!(opened.len() as u64, hit.count, "{f:?}: {hit:?}");
            let (test, params) = expected_test(case, f, hit);
            let rel = quote_ident(&hit.relation);
            let count = |extra: &str, more: &[SqlValue]| {
                let sql = format!("SELECT count(*) FROM {rel} WHERE {extra}{test}");
                let all: Vec<SqlValue> =
                    more.iter().cloned().chain(params.iter().cloned()).collect();
                case.scalar_i64_with(&sql, &all)
                    .unwrap_or_else(|e| panic!("{sql}: {e}"))
            };
            assert_eq!(count("", &[]) as u64, hit.count, "{f:?}: {test}");
            for row in &opened {
                assert_eq!(
                    count("_ox_row = ? AND ", &[SqlValue::BigInt(*row)]),
                    1,
                    "{f:?}: row {row}: {test}"
                );
            }
        }
        r
    };
    let (_d, case) = loaded();
    let mut scoped = req("203.0.113.7", FindMode::Contains);
    scoped.from = Some("2026-01-05T02:15:00Z".into());
    scoped.to = Some("2026-01-05T02:16:00Z".into());
    let mut by_host = req("svc_backup", FindMode::Exact);
    by_host.hosts = s(&["SRV01"]);
    for f in [
        req("svc_backup", FindMode::Exact),
        req("203.0.113.7", FindMode::Contains),
        req("203.0.113.7", FindMode::Subnet24),
        scoped,
        by_host,
    ] {
        check(&case, &f);
    }
    // Two hosts with two rows each in one column: each host's chips open its own two rows, not the other's.
    let r = check(&case, &req("Logon", FindMode::Contains));
    let equal: Vec<_> = r
        .hits
        .iter()
        .filter(|h| h.column == "MapDescription")
        .collect();
    assert_eq!(
        equal
            .iter()
            .map(|h| (h.host.as_deref(), h.count))
            .collect::<Vec<_>>(),
        [(Some("SRV01"), 2), (Some("WS01"), 2)]
    );
    let (a, b) = (opened_ids(&case, equal[0]), opened_ids(&case, equal[1]));
    assert!(a.iter().all(|id| !b.contains(id)), "{a:?} {b:?}");

    // A /24 opens what it matches and not its lookalikes, on a relation
    // with no host column: rows 1 and 4, not 2, 3 or 5.
    let (_d, net) = csv_case(
        "net",
        "id,v\n1,x 203.0.113.250:443\n2,1203.0.113.7\n3,203.0.113.256\n4,(203.0.113.9)\n5,203.0.113.7.5\n",
    );
    let r = check(&net, &req("203.0.113.7", FindMode::Subnet24));
    assert_eq!(r.hits.len(), 1);
    assert!(r.hits[0].open.iter().all(|c| c.id != "find-host"));
    assert_eq!(
        opened_ids(&net, &r.hits[0]),
        ids_of(&net, "net_csv", &["1", "4"])
    );
}

/// A trace's row stands beside the event it was read from, so every merged
/// list says which of the two a row is.
#[test]
fn a_merged_row_says_whether_it_is_from_a_trace() {
    let (d, mut case) = loaded();
    let spec = TraceSpec {
        name: "WS01-2026-03-14T101500Z",
        lead: "WS01",
        source_times: true,
    };
    load_traces(&mut case, &trace_folder(d.path(), spec), &analyst()).unwrap();
    let event = svch0st_row(&case);
    let action = n(
        &case,
        "select _ox_row from trace_actions where summary = 'svch0st.exe started'",
    );
    mark_suspicious(&mut case, &[event, action], &analyst()).unwrap();
    let marked = MergedSource::Marked {
        marks: vec![MarkState::Suspicious],
    };
    for source in [
        around_ws01(),
        marked,
        MergedSource::Find(req("svch0st.exe", FindMode::Contains)),
    ] {
        let rows = merged_rows(&case, &source, 1000, 0).unwrap().items;
        let derived = |id: i64| {
            rows.iter()
                .find(|r| r.row_id == id)
                .unwrap_or_else(|| panic!("{source:?} does not list row {id}"))
                .derived
        };
        assert!(!derived(event), "{source:?}");
        assert!(derived(action), "{source:?}");
        for r in &rows {
            assert_eq!(r.derived, is_trace_relation(&r.relation), "{r:?}");
        }
        let shown = merged_view(&case, &source, 1000, 0, "UTC").unwrap().items;
        assert_eq!(
            shown.iter().map(|v| v.row.derived).collect::<Vec<_>>(),
            rows.iter().map(|r| r.derived).collect::<Vec<_>>()
        );
    }
}
