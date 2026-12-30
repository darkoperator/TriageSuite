//! Trace reports in the case: a trace loads whole or not at all, every trace
//! stays, and runs and traces leave each other alone.

mod common;

use common::{agent, analyst, copy_tree, n};
use oxl_engine::load::trace_csv_columns;
use oxl_engine::{
    add_tag, columns, conversion_counts, count_view, is_trace_relation, load_file, load_run,
    load_traces, mark_suspicious, relation, remove_source, sources, Case, FileOptions, SqlType,
    TimeSemantics, TraceLoadReport, TRACE_RELATIONS,
};
use oxl_fixtures::{trace_folder, trace_without_findings, TraceSpec};
use std::path::{Path, PathBuf};

const FIRST: &str = "WS01-2026-03-14T101500Z";
const SECOND: &str = "WS01-2026-03-15T080000Z";

/// The rows `trace_folder` gives each relation.
const ROWS: [(&str, i64); 5] = [
    ("trace_sessions", 2),
    ("trace_actions", 2),
    ("trace_edges", 1),
    ("trace_gaps", 1),
    ("trace_sources", 30),
];

fn setup() -> (oxl_fixtures::TempDir, Case) {
    let d = oxl_fixtures::tempdir().unwrap();
    let case = oxl_fixtures::new_case(d.path());
    (d, case)
}

fn ws01(name: &str) -> TraceSpec<'_> {
    TraceSpec {
        name,
        lead: "WS01",
        source_times: true,
    }
}

fn load(case: &mut Case, folder: &Path) -> TraceLoadReport {
    load_traces(case, folder, &analyst()).unwrap()
}

/// `load`, of traces that all load.
fn load_all(case: &mut Case, folder: &Path) -> TraceLoadReport {
    let report = load(case, folder);
    assert!(report.failed.is_empty(), "{:?}", report.failed);
    report
}

/// The one column of `sql`, in its order.
fn texts(case: &Case, sql: &str) -> Vec<Option<String>> {
    let json = case
        .scalar_text(&format!(
            "SELECT CAST(to_json(list(CAST(v AS VARCHAR) ORDER BY i)) AS VARCHAR) \
             FROM (SELECT row_number() OVER () AS i, * FROM ({sql}) AS q(v))"
        ))
        .unwrap_or_else(|e| panic!("{sql}: {e}"));
    json.map(|j| serde_json::from_str(&j).unwrap())
        .unwrap_or_default()
}

/// `texts`, where no value is NULL.
fn names(case: &Case, sql: &str) -> Vec<String> {
    texts(case, sql).into_iter().map(Option::unwrap).collect()
}

fn rows_of(case: &Case, trace: &str) -> Vec<i64> {
    TRACE_RELATIONS
        .iter()
        .map(|r| {
            n(
                case,
                &format!("SELECT count(*) FROM {r} WHERE trace = '{trace}'"),
            )
        })
        .collect()
}

fn expected() -> Vec<i64> {
    ROWS.iter().map(|(_, rows)| *rows).collect()
}

/// The app opens these four relations from its dataset list with this chip,
/// which leaves the routine rows out.
#[test]
fn the_routine_chip_of_the_app_filters_every_relation_with_the_column() {
    let (d, mut case) = setup();
    load_all(&mut case, &trace_folder(d.path(), ws01(FIRST)));
    let shown: Vec<(&str, u64)> = TRACE_RELATIONS[..4]
        .iter()
        .map(|name| {
            let state = serde_json::from_value(serde_json::json!({
                "relation": name,
                "chips": [{
                    "id": "routine-hidden", "label": "Routine hidden", "enabled": true,
                    "origin": "preset",
                    "filter": {
                        "column": "routine", "op": "is_empty", "value": null,
                        "case_sensitive": false,
                    },
                }],
            }))
            .unwrap();
            (*name, count_view(&case, &state).unwrap().rows)
        })
        .collect();
    assert_eq!(
        shown,
        [
            ("trace_sessions", 1),
            ("trace_actions", 2),
            ("trace_edges", 1),
            ("trace_gaps", 1),
        ]
    );
    let names: Vec<String> = columns(&case, TRACE_RELATIONS[4])
        .unwrap()
        .into_iter()
        .map(|c| c.name)
        .collect();
    assert!(!names.iter().any(|n| n == "routine"), "{names:?}");
}

/// Replace the parsed `trace.json` of `folder`.
fn edit_json(folder: &Path, edit: impl FnOnce(&mut serde_json::Value)) {
    let path = folder.join("trace.json");
    let mut json = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    edit(&mut json);
    std::fs::write(path, json.to_string()).unwrap();
}

fn edit_text(path: &Path, edit: impl FnOnce(String) -> String) {
    let text = std::fs::read_to_string(path).unwrap();
    std::fs::write(path, edit(text)).unwrap();
}

#[test]
fn a_trace_loads_whole() {
    let (d, mut case) = setup();
    let folder = trace_folder(d.path(), ws01(FIRST));
    let report = load_all(&mut case, &folder);
    assert!(report.already.is_empty());
    let [loaded] = report.loaded.as_slice() else {
        panic!("{report:?}");
    };
    assert_eq!((loaded.trace.as_str(), &*loaded.folder), (FIRST, FIRST));
    let loaded = &loaded.report;
    let got: Vec<(&str, i64)> = loaded
        .relations
        .iter()
        .map(|r| (r.name.as_str(), i64::try_from(r.rows).unwrap()))
        .collect();
    assert_eq!(got, ROWS);
    assert_eq!(loaded.warnings, ["new to this case: FS02, WS01"]);
    for (name, rows) in ROWS {
        assert!(is_trace_relation(name));
        assert_eq!(n(&case, &format!("SELECT count(*) FROM {name}")), rows);
    }
    assert!(!is_trace_relation("evtxtriage_events"));

    let hosts = |relation: &str| {
        names(
            &case,
            &format!("SELECT DISTINCT _triage_host FROM {relation} ORDER BY 1"),
        )
    };
    assert_eq!(hosts("trace_sessions"), ["WS01"]);
    assert_eq!(hosts("trace_actions"), ["FS02", "WS01"]);
    assert_eq!(hosts("trace_edges"), ["WS01"]);
    assert_eq!(hosts("trace_gaps"), ["FS02"]);
    assert_eq!(hosts("trace_sources"), ["FS02", "WS01"]);

    // The CSV names 20 of the edge's sources; every one is here.
    assert_eq!(
        n(
            &case,
            "SELECT count(DISTINCT record_id) FROM trace_sources \
             WHERE row_table = 'trace_edges' AND row_id = 'e1'"
        ),
        25
    );
    assert_eq!(
        n(
            &case,
            "SELECT count(*) FROM trace_sources WHERE row_table = 'trace_sessions' \
             AND row_id = 's1' AND host = 'WS01' AND file = 'Security.evtx' \
             AND channel = 'Security' AND event_id = 4624 AND record_id = 11 \
             AND time_utc = TIMESTAMP '2026-01-05 02:40:00' \
             AND time_utc__text = '2026-01-05T02:40:00.0000000Z'"
        ),
        1
    );

    // Evidence text is stored as it was, whatever it would do elsewhere.
    assert_eq!(
        names(&case, "SELECT account FROM trace_actions WHERE id = 'a2'"),
        ["=cmd|' /C calc'!A0"]
    );
    assert_eq!(
        names(
            &case,
            "SELECT command_line FROM trace_actions WHERE id = 'a1'"
        ),
        ["svch0st.exe \u{1b}[31m--connect\u{1b}[0m \"203.0.113.7, 443\""]
    );

    // The metadata of a run's rows.
    assert_eq!(
        n(
            &case,
            &format!(
                "SELECT count(*) FROM trace_gaps WHERE _triage_run_id = '{FIRST}' \
                 AND _triage_identity IS NULL AND trace = '{FIRST}' AND trace_lead = 'WS01' \
                 AND ends_with(_triage_output_file, 'gaps.csv') \
                 AND time_utc IS NULL AND kind = 'log_missing' AND \"count\" = 1"
            )
        ),
        1
    );

    // The source, named by the folder and the content of its trace.json.
    let [source] = sources(&case).unwrap().try_into().unwrap();
    assert_eq!(source.kind, "trace");
    assert_eq!(source.run_id.as_deref(), Some(FIRST));
    assert_eq!(source.hosts, ["FS02", "WS01"]);
    assert_eq!(
        n(
            &case,
            "SELECT count(*) FROM ox.source WHERE manifest_json IS NULL \
             AND regexp_full_match(generation, '[0-9a-f]{64}')"
        ),
        1
    );
    let json = folder.join("trace.json").display().to_string();
    assert_eq!(
        n(
            &case,
            &format!(
                "SELECT count(*) FROM ox.source s, read_blob('{json}') f \
                 WHERE s.generation = sha256(f.content)"
            )
        ),
        1
    );
}

/// The first columns, the types and the default time.
#[test]
fn the_tables_read_as_a_run_s_do() {
    let (d, mut case) = setup();
    load_all(&mut case, &trace_folder(d.path(), ws01(FIRST)));
    let first = [
        "time_utc",
        "host",
        "summary",
        "account",
        "link",
        "basis",
        "routine",
        "trace",
        "trace_lead",
        "id",
    ];
    for name in &TRACE_RELATIONS[..4] {
        let all = columns(&case, name).unwrap();
        // The four metadata columns come before a relation's own.
        let got: Vec<&str> = all[4..14].iter().map(|c| c.name.as_str()).collect();
        assert_eq!(got, first, "{name}");
        assert_eq!(all[14].name, "kind", "{name}");
        let info = relation(&case, name).unwrap();
        assert_eq!(info.primary_time.as_deref(), Some("time_utc"), "{name}");
    }
    assert_eq!(relation(&case, "trace_sources").unwrap().primary_time, None);

    let typed = |relation: &str| -> Vec<(String, SqlType, Option<TimeSemantics>)> {
        columns(&case, relation)
            .unwrap()
            .into_iter()
            .filter_map(|c| Some((c.name, c.sql_type?, c.time_semantics)))
            .collect()
    };
    let time = |name: &str| (name.into(), SqlType::Timestamp, Some(TimeSemantics::Utc));
    let number = |name: &str| (name.into(), SqlType::BigInt, None);
    assert_eq!(
        typed("trace_sessions"),
        [
            time("time_utc"),
            time("end_utc"),
            number("logon_type"),
            number("source_count")
        ]
    );
    assert_eq!(
        typed("trace_actions"),
        [time("time_utc"), number("pid"), number("source_count")]
    );
    assert_eq!(
        typed("trace_edges"),
        [time("time_utc"), time("last_utc"), number("source_count")]
    );
    assert_eq!(
        typed("trace_gaps"),
        [time("time_utc"), number("count"), number("source_count")]
    );
    assert_eq!(
        typed("trace_sources"),
        [number("event_id"), number("record_id"), time("time_utc")]
    );
}

#[test]
fn one_folder_or_the_folder_above() {
    for (below, traces) in [
        (format!("trace/{FIRST}"), 1),
        ("trace".to_string(), 2),
        (String::new(), 2),
    ] {
        let (d, mut case) = setup();
        let out = d.path().join("out");
        trace_folder(&out, ws01(SECOND));
        trace_folder(&out, ws01(FIRST));
        // What else is there is no trace.
        std::fs::create_dir_all(out.join("trace/notes")).unwrap();
        std::fs::write(out.join("trace/readme.txt"), "x").unwrap();
        let report = load_all(&mut case, &out.join(&below));
        assert_eq!(report.loaded.len(), traces, "{below}");
        let loaded: Vec<String> = names(&case, "SELECT run_id FROM ox.source ORDER BY id");
        assert_eq!(loaded, [FIRST, SECOND][..traces], "{below}");
    }

    let (d, mut case) = setup();
    let nothing = d.path().join("nothing");
    std::fs::create_dir_all(nothing.join("trace/empty")).unwrap();
    let e = load_traces(&mut case, &nothing, &analyst()).unwrap_err();
    assert_eq!(e.code(), "not_found");
    let root = std::fs::canonicalize(&nothing).unwrap();
    for place in [
        root.join("trace.json"),
        root.join("*").join("trace.json"),
        root.join("trace").join("*").join("trace.json"),
    ] {
        let place = place.display().to_string();
        let place = place.trim_start_matches(r"\\?\");
        assert!(e.to_string().contains(place), "{e} lacks {place}");
    }
}

#[test]
fn two_traces_of_one_host_both_stay() {
    let (d, mut case) = setup();
    load_all(&mut case, &trace_folder(d.path(), ws01(FIRST)));
    let folder = trace_folder(d.path(), ws01(SECOND));
    edit_json(&folder, |json| json["user"] = "jdoe".into());
    let second = load_all(&mut case, &folder);
    assert!(second.loaded[0].report.superseded.is_empty());
    // Its hosts are known by now.
    assert!(second.loaded[0].report.warnings.is_empty());
    assert_eq!(rows_of(&case, FIRST), expected());
    assert_eq!(rows_of(&case, SECOND), expected());

    // Removing one leaves the other.
    remove_source(
        &mut case,
        second.loaded[0].report.source_id,
        false,
        &analyst(),
    )
    .unwrap();
    assert_eq!(rows_of(&case, FIRST), expected());
    assert_eq!(rows_of(&case, SECOND), [0; 5]);
}

#[test]
fn the_same_trace_is_not_loaded_twice() {
    let (d, mut case) = setup();
    let folder = trace_folder(d.path(), ws01(FIRST));
    let id = load_all(&mut case, &folder).loaded[0].report.source_id;
    trace_folder(d.path(), ws01(SECOND));
    let again = load_all(&mut case, d.path());
    assert_eq!(again.already, [FIRST]);
    assert_eq!(again.loaded.len(), 1);
    assert_eq!(rows_of(&case, FIRST), expected());

    // A copy elsewhere is the same trace.
    let copy = d.path().join("copy").join(FIRST);
    copy_tree(&folder, &copy);
    assert_eq!(load_all(&mut case, &copy).already, [FIRST]);

    // Once removed it can be loaded again.
    remove_source(&mut case, id, false, &analyst()).unwrap();
    let back = load_all(&mut case, &folder);
    assert_eq!((back.loaded.len(), back.already.len()), (1, 0));
    assert_eq!(rows_of(&case, FIRST), expected());
}

#[test]
fn the_same_name_from_another_folder_is_told_apart() {
    let (d, mut case) = setup();
    let first = load_all(&mut case, &trace_folder(&d.path().join("a"), ws01(FIRST)));
    // Another content under the same name: an older trace has no times.
    let other = TraceSpec {
        source_times: false,
        ..ws01(FIRST)
    };
    let report = load_all(&mut case, &trace_folder(&d.path().join("b"), other));
    let [second] = report.loaded.as_slice() else {
        panic!("{report:?}");
    };
    assert_eq!(second.folder, FIRST);
    assert_eq!(second.trace, format!("{FIRST} (2)"));
    assert_eq!(
        second.report.warnings,
        [format!(
            "another trace named {FIRST} is in the case; this one is {FIRST} (2)"
        )]
    );
    assert_eq!(rows_of(&case, FIRST), expected());
    assert_eq!(rows_of(&case, &format!("{FIRST} (2)")), expected());
    assert_eq!(
        n(
            &case,
            &format!(
                "SELECT count(*) FROM trace_sources \
                 WHERE trace = '{FIRST} (2)' AND time_utc__text IS NOT NULL"
            )
        ),
        0
    );
    // The source keeps the folder's name.
    assert_eq!(
        names(&case, "SELECT run_id FROM ox.source ORDER BY id"),
        [FIRST, FIRST]
    );

    // With the first one gone its name is free, and " (2)" is not.
    let third = trace_folder(&d.path().join("c"), ws01(FIRST));
    edit_json(&third, |json| json["user"] = "jdoe".into());
    remove_source(
        &mut case,
        first.loaded[0].report.source_id,
        false,
        &analyst(),
    )
    .unwrap();
    load_all(&mut case, &third);
    let fourth = trace_folder(&d.path().join("d"), ws01(FIRST));
    edit_json(&fourth, |json| json["user"] = "svc_backup".into());
    load_all(&mut case, &fourth);
    assert_eq!(
        names(&case, "SELECT DISTINCT trace FROM trace_edges ORDER BY 1"),
        [
            FIRST.to_string(),
            format!("{FIRST} (2)"),
            format!("{FIRST} (3)")
        ]
    );
}

#[test]
fn runs_and_traces_leave_each_other_alone() {
    const EVENTS: &str = "SELECT count(*) FROM evtxtriage_events";
    // The run first or the trace first, and then either one removed.
    for run_first in [true, false] {
        for remove_run in [true, false] {
            let (d, mut case) = setup();
            let run_root = oxl_fixtures::two_hosts_logons(d.path());
            let trace_root = trace_folder(d.path(), ws01(FIRST));
            let mut run = 0;
            if run_first {
                run = load_run(&mut case, &run_root, &analyst())
                    .unwrap()
                    .source_id;
            }
            let trace = load_all(&mut case, &trace_root).loaded.remove(0).report;
            assert!(trace.superseded.is_empty());
            if !run_first {
                let report = load_run(&mut case, &run_root, &analyst()).unwrap();
                assert!(report.superseded.is_empty());
                run = report.source_id;
            }
            assert_eq!(n(&case, EVENTS), 14);
            assert_eq!(rows_of(&case, FIRST), expected());
            assert_eq!(
                n(
                    &case,
                    "SELECT count(*) FROM ox.source_dataset WHERE NOT active"
                ),
                0
            );

            let removed = if remove_run { run } else { trace.source_id };
            remove_source(&mut case, removed, false, &analyst()).unwrap();
            if remove_run {
                assert_eq!(rows_of(&case, FIRST), expected());
                assert!(relation(&case, "evtxtriage_events").is_err());
            } else {
                assert_eq!(n(&case, EVENTS), 14);
                assert!(relation(&case, "trace_edges").is_err());
            }
        }
    }
}

#[test]
fn a_bad_trace_leaves_nothing_and_the_next_loads() {
    type Damage = fn(&Path);
    let damages: [(&str, &str, Damage); 8] = [
        ("actions.csv", "is missing", |f| {
            std::fs::remove_file(f.join("actions.csv")).unwrap()
        }),
        ("trace.json", "schema_version 2", |f| {
            edit_json(f, |json| json["schema_version"] = 2.into())
        }),
        ("sessions.csv", "1 row", |f| {
            edit_text(&f.join("sessions.csv"), |text| {
                let kept: Vec<&str> = text.lines().take(2).collect();
                kept.join("\n") + "\n"
            })
        }),
        ("trace.json", "JSON", |f| {
            edit_text(&f.join("trace.json"), |text| {
                text[..text.len() / 2].to_string()
            })
        }),
        ("gaps.csv", "routine", |f| {
            edit_text(&f.join("gaps.csv"), |text| {
                text.replacen("routine", "habit", 1)
            })
        }),
        ("edges.csv", "trace_lead", |f| {
            edit_text(&f.join("edges.csv"), |text| {
                text.replacen("sources\n", "sources,trace_lead\n", 1)
                    .replacen("trace.json\n", "trace.json,x\n", 1)
            })
        }),
        ("gaps.csv", "CSV", |f| {
            let path = f.join("gaps.csv");
            let mut bytes = std::fs::read(&path).unwrap();
            bytes.extend_from_slice(b"g2,\xff\xfe,,,,,,,,,,,\n");
            std::fs::write(path, bytes).unwrap();
        }),
        ("trace.json", "missing field", |f| {
            edit_json(f, |json| {
                json.as_object_mut().unwrap().remove("edges");
            })
        }),
    ];
    for (file, reason, damage) in damages {
        let (d, mut case) = setup();
        let bad = trace_folder(d.path(), ws01(FIRST));
        damage(&bad);
        trace_folder(d.path(), ws01(SECOND));
        let report = load(&mut case, d.path());
        let [failure] = report.failed.as_slice() else {
            panic!("{file} {reason}: {report:?}");
        };
        assert_eq!(failure.trace, FIRST);
        assert!(failure.reason.contains(file), "{file}: {}", failure.reason);
        assert!(
            failure.reason.contains(reason),
            "{reason}: {}",
            failure.reason
        );
        assert_eq!(report.loaded.len(), 1, "{file} {reason}");
        assert_eq!(rows_of(&case, SECOND), expected());

        // Nothing of the bad one: no row, source, history or file.
        assert_eq!(rows_of(&case, FIRST), [0; 5]);
        for table in ["ox.source", "ox.history WHERE action = 'source_load'"] {
            assert_eq!(n(&case, &format!("SELECT count(*) FROM {table}")), 1);
        }
        let kept = std::fs::read_dir(case.data_dir()).unwrap().count();
        assert_eq!(kept, 1, "{file} {reason}");
    }
}

#[test]
fn a_trace_without_findings_loads() {
    let (d, mut case) = setup();
    let folder = trace_without_findings(d.path(), FIRST, "WS01");
    let report = load_all(&mut case, &folder);
    assert_eq!(report.loaded.len(), 1);
    for name in TRACE_RELATIONS {
        assert_eq!(n(&case, &format!("SELECT count(*) FROM {name}")), 0);
    }
    // It says which host was looked at.
    assert_eq!(sources(&case).unwrap()[0].hosts, ["WS01"]);
    assert_eq!(load_all(&mut case, &folder).already, [FIRST]);

    // One with findings joins it.
    load_all(&mut case, &trace_folder(d.path(), ws01(SECOND)));
    assert_eq!(rows_of(&case, SECOND), expected());
}

/// A case with a loose file of each of `hosts`: only a trace joins host
/// names, so these stay as they are.
fn case_with_hosts(dir: &Path, hosts: &[&str]) -> Case {
    let mut case = oxl_fixtures::new_case(dir);
    for (at, host) in hosts.iter().enumerate() {
        let file = dir.join(format!("known{at}.csv"));
        std::fs::write(&file, "a,b\n1,x\n2,y\n").unwrap();
        let options = FileOptions {
            host: Some(host.to_string()),
            ..FileOptions::default()
        };
        load_file(&mut case, &file, options, None, &analyst()).unwrap();
    }
    case
}

#[test]
fn host_names_join_the_case() {
    // (the case's hosts, the trace's lead, the host its rows get)
    let table: [(&[&str], &str, &str); 9] = [
        (&["WS01"], "ws01", "WS01"),
        (&["WS01"], "WS01.corp.local", "WS01"),
        (&["WS01.corp.local"], "ws01", "WS01.corp.local"),
        (&["WS01.corp.local", "WS01.lab.local"], "WS01", "WS01"),
        // WS01 can be the short form of either one.
        (
            &["WS01", "WS01.lab.local"],
            "WS01.corp.local",
            "WS01.corp.local",
        ),
        (&["WS01.lab.local"], "WS01.corp.local", "WS01.corp.local"),
        (&["WS011"], "WS01", "WS01"),
        // An address has no short form.
        (&["10"], "10.0.4.9", "10.0.4.9"),
        // The case's own spelling is taken as it is.
        (&["WS01", "WS01.corp.local"], "WS01", "WS01"),
    ];
    for (known, lead, joined) in table {
        let d = oxl_fixtures::tempdir().unwrap();
        let mut case = case_with_hosts(d.path(), known);
        let folder = trace_folder(
            d.path(),
            TraceSpec {
                lead,
                ..ws01(FIRST)
            },
        );
        let report = load_all(&mut case, &folder);
        for name in ["trace_sessions", "trace_edges"] {
            // The rows keep what the trace says beside it.
            assert_eq!(
                names(
                    &case,
                    &format!(
                        "SELECT DISTINCT _triage_host || ' ' || host FROM {name} \
                         WHERE trace = '{FIRST}'"
                    )
                ),
                [format!("{joined} {lead}")],
                "{known:?} {lead}"
            );
        }
        let mut new = vec!["FS02"];
        if !known.contains(&joined) {
            new.push(joined);
            new.sort_unstable();
        }
        let warning = format!("new to this case: {}", new.join(", "));
        assert_eq!(
            report.loaded[0].report.warnings,
            [warning],
            "{known:?} {lead}"
        );
    }
}

/// One host under two names in one trace is one host in the case.
#[test]
fn the_hosts_of_a_trace_join_each_other_first() {
    for (known, joined) in [
        (&[][..], "WS01"),
        (&["WS01.corp.local"][..], "WS01.corp.local"),
        // By the short name alone it could be this one; the trace says it is
        // not.
        (&["WS01.lab.local"][..], "WS01"),
    ] {
        let d = oxl_fixtures::tempdir().unwrap();
        let mut case = case_with_hosts(d.path(), known);
        let folder = trace_folder(d.path(), ws01(FIRST));
        for file in ["sessions.csv", "trace.json"] {
            // The second session's host, and that of its source.
            edit_text(&folder.join(file), |text| {
                text.replacen("s2,WS01,", "s2,WS01.corp.local,", 1).replace(
                    r#""id":"s2","host":"WS01""#,
                    r#""id":"s2","host":"WS01.corp.local""#,
                )
            });
        }
        load_all(&mut case, &folder);
        assert_eq!(
            names(
                &case,
                "SELECT DISTINCT _triage_host FROM trace_sessions ORDER BY 1"
            ),
            [joined],
            "{known:?}"
        );
        assert_eq!(
            names(&case, "SELECT host FROM trace_sessions ORDER BY id"),
            ["WS01", "WS01.corp.local"]
        );
    }
}

/// A row that names no host is in its table all the same, and the load says
/// so.
#[test]
fn a_row_without_a_host_is_kept() {
    let (d, mut case) = setup();
    let folder = trace_folder(d.path(), ws01(FIRST));
    edit_text(&folder.join("gaps.csv"), |t| {
        t.replacen("g1,FS02,", "g1,,", 1)
    });
    let report = load_all(&mut case, &folder);
    assert_eq!(rows_of(&case, FIRST), expected());
    assert_eq!(texts(&case, "SELECT host FROM trace_gaps"), [None]);
    assert!(
        report.loaded[0]
            .report
            .warnings
            .contains(&"trace_gaps: 1 row names no host".to_string()),
        "{:?}",
        report.loaded[0].report.warnings
    );
}

/// A later TriageSuite can write more columns; they load as text.
#[test]
fn a_column_this_build_does_not_know_loads_as_text() {
    let (d, mut case) = setup();
    let folder = trace_folder(d.path(), ws01(FIRST));
    edit_text(&folder.join("gaps.csv"), |text| {
        let mut lines = text.lines();
        let (head, row) = (lines.next().unwrap(), lines.next().unwrap());
        format!("{head},seen_utc\n{row},2026-01-05T02:40:00Z\n")
    });
    load_all(&mut case, &folder);
    assert_eq!(
        names(&case, "SELECT seen_utc FROM trace_gaps"),
        ["2026-01-05T02:40:00Z"]
    );
    let all = columns(&case, "trace_gaps").unwrap();
    let last = all.last().unwrap();
    assert_eq!((last.name.as_str(), last.sql_type), ("seen_utc", None));
    // A trace without it still joins the relation.
    load_all(&mut case, &trace_folder(d.path(), ws01(SECOND)));
    assert_eq!(n(&case, "SELECT count(seen_utc) FROM trace_gaps"), 1);
    assert_eq!(n(&case, "SELECT count(*) FROM trace_gaps"), 2);
}

/// Names a path can have that DuckDB or SQL would read as something else.
#[test]
fn an_odd_folder_name_is_only_a_name() {
    for name in ["it's; DROP", "case=12", "a[1]b"] {
        let (d, mut case) = setup();
        let folder = trace_folder(d.path(), ws01(name));
        load_all(&mut case, &folder);
        assert_eq!(
            names(&case, "SELECT DISTINCT trace FROM trace_edges"),
            [name]
        );
        assert_eq!(n(&case, "SELECT count(*) FROM trace_sources"), 30);
    }
}

#[test]
fn load_run_says_to_use_load_trace() {
    let (d, mut case) = setup();
    let folder = trace_folder(d.path(), ws01(FIRST));
    let e = load_run(&mut case, &folder, &analyst()).unwrap_err();
    assert_eq!(e.code(), "invalid");
    assert!(
        e.to_string()
            .contains("this is a trace report: use load trace"),
        "{e}"
    );
}

/// So does a folder of traces, and an output root that holds nothing else.
/// Red when only a trace's own folder is known for what it is.
#[test]
fn load_run_on_a_folder_of_traces_says_to_use_load_trace() {
    let (d, mut case) = setup();
    trace_folder(d.path(), ws01(FIRST));
    for folder in [d.path().to_path_buf(), d.path().join("trace")] {
        let e = load_run(&mut case, &folder, &analyst()).unwrap_err();
        assert!(e.to_string().contains("use load trace"), "{e}");
    }
    // Without a trace it is a folder that is no run.
    let empty = d.path().join("empty");
    std::fs::create_dir(&empty).unwrap();
    let e = load_run(&mut case, &empty, &analyst()).unwrap_err();
    assert_eq!(e.code(), "not_found");
    assert!(!e.to_string().contains("load trace"), "{e}");
}

/// The trace `FIRST`, its action's `command_line` and its gap's `items` each
/// given, in the CSV files alone.
fn with_long_cells(dir: &Path, command_line: &str, items: &str) -> PathBuf {
    let of = |id: &str, cells: serde_json::Value| {
        let mut row = serde_json::json!({"id": id, "host": "WS01", "summary": "long"});
        row.as_object_mut()
            .unwrap()
            .extend(cells.as_object().unwrap().clone());
        row
    };
    let rows = [
        vec![],
        vec![
            of("a1", serde_json::json!({"command_line": command_line})),
            of("a2", serde_json::json!({})),
        ],
        vec![],
        vec![of("g1", serde_json::json!({"items": [items]}))],
    ];
    oxl_fixtures::trace_of_rows(dir, FIRST, "WS01", rows)
}

/// A line of a CSV file can be longer than the two million bytes DuckDB takes
/// by itself: the suite cuts a command line at 1 MiB, of which each quote is
/// written twice, and `items` nowhere. Red without `max_line_size`.
#[test]
fn a_very_long_line_loads() {
    let (d, mut case) = setup();
    let quotes = "\"".repeat(1024 * 1024);
    let items = r"C:\evidence\Security.evtx: damaged; ".repeat(300_000);
    load_all(&mut case, &with_long_cells(d.path(), &quotes, &items));
    let stored = |relation: &str, column: &str, id: &str| {
        names(
            &case,
            &format!("SELECT sha256(coalesce({column}, '')) FROM {relation} WHERE id = '{id}'"),
        )
    };
    let hash = |text: &str| {
        use sha2::Digest;
        [format!("{:x}", sha2::Sha256::digest(text))]
    };
    assert_eq!(stored("trace_actions", "command_line", "a1"), hash(&quotes));
    assert_eq!(stored("trace_actions", "command_line", "a2"), hash(""));
    assert_eq!(stored("trace_gaps", "items", "g1"), hash(&items));
}

/// Past the ceiling the trace is refused, and the file is named.
#[test]
fn a_line_past_the_ceiling_is_refused_with_its_file() {
    let (d, mut case) = setup();
    let items = "x".repeat(64 * 1024 * 1024 + 1);
    let report = load(&mut case, &with_long_cells(d.path(), "", &items));
    let reason = &report.failed[0].reason;
    assert!(reason.contains("gaps.csv"), "{reason}");
    assert!(
        reason.contains("a line longer than the 67108864 bytes"),
        "{reason}"
    );
    assert!(reason.len() < 1000, "{} bytes", reason.len());
}

/// The rows of a CSV file are those `trace.json` lists, one by one: with two
/// ids changed over, a row would show the records of another. Red when only
/// the number of rows is compared.
#[test]
fn ids_that_are_not_those_of_the_json_are_refused() {
    type Damage = fn(&Path);
    let damages: [(&str, Damage); 3] = [
        (
            "row 1 has the id \"s2\", and trace.json lists \"s1\"",
            |f| {
                edit_text(&f.join("sessions.csv"), |t| {
                    t.replacen("\ns1,", "\nsX,", 1)
                        .replacen("\ns2,", "\ns1,", 1)
                        .replacen("\nsX,", "\ns2,", 1)
                })
            },
        ),
        ("row 2 has the id \"\", and trace.json lists \"s2\"", |f| {
            edit_text(&f.join("sessions.csv"), |t| t.replacen("\ns2,", "\n,", 1))
        }),
        ("the id \"s1\" twice", |f| {
            edit_text(&f.join("sessions.csv"), |t| t.replacen("\ns2,", "\ns1,", 1));
            edit_json(f, |json| json["sessions"][1]["id"] = "s1".into());
        }),
    ];
    for (reason, damage) in damages {
        let (d, mut case) = setup();
        let folder = trace_folder(d.path(), ws01(FIRST));
        damage(&folder);
        let report = load(&mut case, &folder);
        let failed = &report.failed[0].reason;
        assert!(failed.contains("sessions.csv"), "{failed}");
        assert!(failed.contains(reason), "{failed}");
        assert_eq!(n(&case, "SELECT count(*) FROM ox.source"), 0);
    }
}

/// A copy of a trace under another name loads, and is said to be one. Red
/// when the hash is looked for under the folder's own name only.
#[test]
fn the_same_trace_under_another_name_is_loaded_with_a_warning() {
    let (d, mut case) = setup();
    let first = load_all(&mut case, &trace_folder(d.path(), ws01(FIRST)));
    let copy = trace_folder(d.path(), ws01(SECOND));
    let report = load_all(&mut case, &copy);
    let warning =
        format!("the same trace is in the case already, as {FIRST}: its rows count twice");
    assert_eq!(report.loaded[0].report.warnings, [warning.as_str()]);
    assert_eq!(rows_of(&case, SECOND), expected());
    // Not of one that was removed, nor of one with another content.
    remove_source(
        &mut case,
        report.loaded[0].report.source_id,
        false,
        &analyst(),
    )
    .unwrap();
    remove_source(
        &mut case,
        first.loaded[0].report.source_id,
        false,
        &analyst(),
    )
    .unwrap();
    let again = load_all(&mut case, &copy);
    assert!(!format!("{again:?}").contains("same trace"), "{again:?}");
    edit_json(&trace_folder(d.path(), ws01(FIRST)), |json| {
        json["user"] = "jdoe".into()
    });
    let other = load_all(&mut case, &d.path().join("trace").join(FIRST));
    assert!(!format!("{other:?}").contains("same trace"), "{other:?}");
}

/// The two-host run with traces under its output root.
fn run_with_traces(dir: &Path, names: &[&str]) -> PathBuf {
    let root = oxl_fixtures::two_hosts(dir);
    for name in names {
        trace_folder(&root, ws01(name));
    }
    root
}

#[test]
fn a_run_names_the_traces_not_loaded() {
    let (d, mut case) = setup();
    let root = run_with_traces(d.path(), &[FIRST, SECOND]);
    load_all(&mut case, &root.join("trace").join(FIRST));
    let report = load_run(&mut case, &root, &analyst()).unwrap();
    let [warning] = report.warnings.as_slice() else {
        panic!("{:?}", report.warnings);
    };
    assert!(warning.contains(SECOND), "{warning}");
    assert!(warning.contains("load trace"), "{warning}");
    assert!(!warning.contains(FIRST), "{warning}");
    // It is named, not loaded.
    assert_eq!(rows_of(&case, SECOND), [0; 5]);

    // A trace of that name with another content is not the one loaded.
    let (d, mut case) = setup();
    let root = run_with_traces(d.path(), &[FIRST]);
    let other = TraceSpec {
        source_times: false,
        ..ws01(FIRST)
    };
    load_all(&mut case, &trace_folder(&d.path().join("other"), other));
    let report = load_run(&mut case, &root, &analyst()).unwrap();
    assert_eq!(report.warnings.len(), 1);
    assert!(report.warnings[0].contains(FIRST));

    // No trace, no warning.
    let (d, mut case) = setup();
    let report = load_run(&mut case, &run_with_traces(d.path(), &[]), &analyst()).unwrap();
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
}

/// A trace that was stopped: its CSV files, and no `trace.json` or the empty
/// one that is made before the CSV files are written.
fn stop(folder: &Path, leaves_empty: bool) {
    let json = folder.join("trace.json");
    std::fs::remove_file(&json).unwrap();
    if leaves_empty {
        std::fs::write(json, "").unwrap();
    }
}

#[test]
fn an_unfinished_trace_is_reported() {
    for leaves_empty in [false, true] {
        // Beside one that is whole, as the only one, and as the folder given.
        for (whole, below) in [(true, ""), (false, ""), (false, FIRST)] {
            let (d, mut case) = setup();
            stop(&trace_folder(d.path(), ws01(FIRST)), leaves_empty);
            if whole {
                trace_folder(d.path(), ws01(SECOND));
            }
            let report = load(&mut case, &d.path().join("trace").join(below));
            let [failure] = report.failed.as_slice() else {
                panic!("{report:?}");
            };
            assert_eq!(failure.trace, FIRST);
            assert!(
                failure.reason.contains("did not finish"),
                "{}",
                failure.reason
            );
            assert_eq!(report.loaded.len(), usize::from(whole));
            let sources = n(&case, "SELECT count(*) FROM ox.source");
            assert_eq!(sources, i64::from(whole));
        }
    }
}

/// A folder of other CSV files is no trace, though one has a trace's name.
#[test]
fn other_csv_files_are_no_trace() {
    let (d, mut case) = setup();
    for name in ["sessions.csv", "actions.csv", "edges.csv"] {
        std::fs::write(d.path().join(name), "a,b\n1,2\n").unwrap();
    }
    let e = load_traces(&mut case, d.path(), &analyst()).unwrap_err();
    assert_eq!(e.code(), "not_found");
}

#[test]
fn a_run_names_an_unfinished_trace_as_not_finished() {
    for leaves_empty in [false, true] {
        let (d, mut case) = setup();
        let root = run_with_traces(d.path(), &[FIRST, SECOND]);
        stop(&root.join("trace").join(FIRST), leaves_empty);
        let warnings = load_run(&mut case, &root, &analyst()).unwrap().warnings;
        let [unloaded, unfinished] = warnings.as_slice() else {
            panic!("{warnings:?}");
        };
        assert!(unloaded.contains(SECOND) && !unloaded.contains(FIRST));
        assert!(unloaded.contains("use load trace"), "{unloaded}");
        assert!(unfinished.contains(FIRST) && !unfinished.contains(SECOND));
        assert!(unfinished.contains("did not finish"), "{unfinished}");
        assert!(!unfinished.contains("use load trace"), "{unfinished}");
    }
}

/// No SQL text can hold a NUL; the refusal says where it is.
#[test]
fn a_nul_in_a_name_is_refused_with_its_file() {
    type Damage = fn(&Path);
    let damages: [(&str, &str, Damage); 3] = [
        ("trace.json", "lead", |f| {
            edit_json(f, |json| json["lead"] = "WS01\0x".into())
        }),
        ("trace.json", "host", |f| {
            edit_json(f, |json| {
                json["sessions"][0]["sources"][0]["host"] = "WS01\0".into()
            })
        }),
        ("gaps.csv", "host", |f| {
            edit_text(&f.join("gaps.csv"), |t| {
                t.replacen("g1,FS02,", "g1,FS02\0,", 1)
            })
        }),
    ];
    for (file, what, damage) in damages {
        let (d, mut case) = setup();
        let folder = trace_folder(d.path(), ws01(FIRST));
        damage(&folder);
        let report = load(&mut case, &folder);
        let reason = &report.failed[0].reason;
        assert!(reason.contains(file), "{reason}");
        assert!(reason.contains(&format!("a {what} with a NUL")), "{reason}");
        assert!(!reason.contains("CSV"), "{reason}");
    }
}

#[test]
fn a_trace_reads_back_from_a_case_opened_read_only() {
    let (d, mut case) = setup();
    let folder = trace_folder(d.path(), ws01(FIRST));
    load_all(&mut case, &folder);
    let path = case.path().to_path_buf();
    drop(case);
    let mut case = Case::open_read_only(&path).unwrap();
    assert_eq!(rows_of(&case, FIRST), expected());
    assert_eq!(sources(&case).unwrap()[0].kind, "trace");
    assert_eq!(
        names(&case, "SELECT summary FROM trace_actions WHERE id = 'a1'"),
        ["svch0st.exe started"]
    );
    let again = load(&mut case, &folder);
    assert_eq!(again.already, [FIRST]);
}

#[test]
fn removing_an_annotated_trace_needs_confirmation() {
    let (d, mut case) = setup();
    let id = load_all(&mut case, &trace_folder(d.path(), ws01(FIRST))).loaded[0]
        .report
        .source_id;
    let action = n(&case, "SELECT _ox_row FROM trace_actions WHERE id = 'a1'");
    let edge = n(&case, "SELECT _ox_row FROM trace_edges");
    assert!(mark_suspicious(&mut case, &[action], &analyst()).unwrap()[0].done);
    assert!(add_tag(&mut case, &[action, edge], "lateral", &analyst()).unwrap()[0].done);

    let e = remove_source(&mut case, id, false, &analyst()).unwrap_err();
    assert_eq!(e.code(), "refused");
    assert!(e.to_string().contains("1 mark"), "{e}");
    assert_eq!(rows_of(&case, FIRST), expected());

    let report = remove_source(&mut case, id, true, &analyst()).unwrap();
    assert_eq!((report.orphaned_marks, report.orphaned_tags), (1, 2));
    assert!(relation(&case, "trace_actions").is_err());
    assert_eq!(n(&case, "SELECT count(*) FROM ox.row_mark"), 1);
}

#[test]
fn a_value_that_does_not_convert_keeps_its_text_and_is_counted() {
    let (d, mut case) = setup();
    let folder = trace_folder(d.path(), ws01(FIRST));
    edit_text(&folder.join("actions.csv"), |t| {
        assert!(t.contains(",4660,"));
        t.replacen(",4660,", ",abc,", 1)
    });
    load_all(&mut case, &folder);
    assert_eq!(
        n(
            &case,
            "SELECT count(*) FROM trace_actions \
             WHERE id = 'a1' AND pid IS NULL AND pid__text = 'abc'"
        ),
        1
    );
    let counted: Vec<(String, String, u64)> = conversion_counts(&case)
        .unwrap()
        .into_iter()
        .map(|c| (c.relation, c.column, c.failures))
        .collect();
    assert_eq!(counted, [("trace_actions".into(), "pid".into(), 1)]);
}

/// The names of a trace's relations are kept for traces, so that no loose
/// file stands in the way of a later one.
#[test]
fn a_loose_file_does_not_take_a_trace_s_name() {
    let (d, mut case) = setup();
    let csv = d.path().join("loose.csv");
    std::fs::write(&csv, "a,b\n1,x\n").unwrap();
    for name in ["trace_sessions", "TRACE_Edges", "raw_trace_sources"] {
        let options = FileOptions {
            name: Some(name.into()),
            ..FileOptions::default()
        };
        let e = load_file(&mut case, &csv, options, None, &analyst()).unwrap_err();
        assert_eq!(e.code(), "refused");
        assert!(e.to_string().contains("trace reports"), "{e}");
    }
    assert!(sources(&case).unwrap().is_empty());
}

#[test]
fn an_agent_may_not_load() {
    let (d, mut case) = setup();
    let folder = trace_folder(d.path(), ws01(FIRST));
    // Before anything is read: a folder that is not there is refused alike.
    for folder in [folder, d.path().join("gone")] {
        let e = load_traces(&mut case, &folder, &agent()).unwrap_err();
        assert_eq!(e.code(), "refused");
    }
    assert_eq!(n(&case, "SELECT count(*) FROM ox.source"), 0);
}

/// The engine's list of columns is the suite's, and so is the fixture's.
#[test]
fn the_columns_are_the_suites() {
    assert_eq!(trace_csv_columns(), triage_trace::CSV_FILES);
    let d = oxl_fixtures::tempdir().unwrap();
    let folder = trace_folder(d.path(), ws01(FIRST));
    for (file, header) in triage_trace::CSV_FILES {
        let text = std::fs::read_to_string(folder.join(file)).unwrap();
        assert_eq!(text.lines().next(), Some(header), "{file}");
    }
}
