//! The step 4 commands: overview, attention, the notebook, find's /24 mode
//! and stack's SQL.

mod common;

use common::{inner, ox, ox_raw};
use serde_json::{json, Value};

/// A case with the Needs-attention fixture run loaded.
fn attention_case() -> (oxl_fixtures::TempDir, String) {
    let d = oxl_fixtures::tempdir().unwrap();
    let p = d
        .path()
        .join("t.case.duckdb")
        .to_string_lossy()
        .into_owned();
    let run = oxl_fixtures::attention_run(&d.path().join("run"));
    assert_eq!(ox(&["case", "new", &p, "--name", "T"]).0, 0);
    assert_eq!(
        ox(&["--case", &p, "load", "run", &run.to_string_lossy()]).0,
        0
    );
    (d, p)
}

/// A case with the two-host run loaded.
fn two_hosts_case() -> (oxl_fixtures::TempDir, String) {
    let d = oxl_fixtures::tempdir().unwrap();
    let p = d
        .path()
        .join("t.case.duckdb")
        .to_string_lossy()
        .into_owned();
    let run = oxl_fixtures::two_hosts(&d.path().join("run"));
    assert_eq!(ox(&["case", "new", &p, "--name", "T"]).0, 0);
    assert_eq!(
        ox(&["--case", &p, "load", "run", &run.to_string_lossy()]).0,
        0
    );
    (d, p)
}

fn keys(v: &Value) -> Vec<&str> {
    let mut k: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
    k.sort_unstable();
    k
}

#[test]
fn overview_json_shape() {
    let (_d, p) = attention_case();
    let (code, v) = ox(&["--case", &p, "overview"]);
    assert_eq!(code, 0, "{v}");
    let data = &v["data"];
    assert_eq!(
        keys(data),
        [
            "hosts_total",
            "hosts_truncated",
            "relations_total",
            "relations_truncated",
            "tools_total",
            "tools_truncated",
            "untrusted",
            "zone"
        ]
    );
    assert_eq!(data["hosts_total"], 2);
    assert_eq!(data["hosts_truncated"], false);
    assert_eq!(data["zone"], "UTC");
    let body = inner(&data["untrusted"]);
    assert_eq!(keys(&body), ["coverage", "hosts"]);
    // Host names are evidence: inside the wrapper, and only there.
    let hosts: Vec<&str> = body["hosts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["host"].as_str().unwrap())
        .collect();
    assert_eq!(hosts, ["SRV01", "WS01"]);
    assert_eq!(body["hosts"][1]["run_state"]["kind"], "partial");
    assert_eq!(body["coverage"]["hosts"], json!(["SRV01", "WS01"]));
    let relations: Vec<&str> = body["coverage"]["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["relation"].as_str().unwrap())
        .collect();
    assert_eq!(relations, ["evtxtriage_events", "mftriage_mft"]);
    assert_eq!(data["relations_total"], 2);
    let raw = ox_raw(&["--case", &p, "overview"]).1;
    let outside = raw.split("<untrusted_data").next().unwrap();
    assert!(!outside.contains("WS01"), "{outside}");
}

#[test]
fn attention_json_shape_with_not_run() {
    // A case holding one loose file: the checks that read the event log or
    // a run's manifest cannot run, and say why.
    let d = oxl_fixtures::tempdir().unwrap();
    let p = d
        .path()
        .join("t.case.duckdb")
        .to_string_lossy()
        .into_owned();
    let fw = oxl_fixtures::loose_fw_csv(d.path());
    assert_eq!(ox(&["case", "new", &p, "--name", "T"]).0, 0);
    assert_eq!(
        ox(&["--case", &p, "load", "file", &fw.to_string_lossy()]).0,
        0
    );
    let (code, v) = ox(&["--case", &p, "attention"]);
    assert_eq!(code, 0, "{v}");
    let data = &v["data"];
    assert_eq!(
        keys(data),
        ["checks", "findings", "not_run", "ran", "untrusted"]
    );
    let body = inner(&data["untrusted"]);
    let runs = body["checks"].as_array().unwrap();
    assert_eq!(data["checks"], runs.len());
    let not_run: Vec<&Value> = runs
        .iter()
        .filter(|r| r["state"]["kind"] == "not_run")
        .collect();
    assert!(!not_run.is_empty(), "{body}");
    assert_eq!(data["not_run"], not_run.len());
    assert_eq!(data["ran"], runs.len() - not_run.len());
    for r in &not_run {
        assert!(!r["state"]["reason"].as_str().unwrap().is_empty());
        assert_eq!(r["findings"], json!([]));
    }
    let log = runs.iter().find(|r| r["check"] == "log_cleared").unwrap();
    assert!(log["state"]["reason"]
        .as_str()
        .unwrap()
        .contains("evtxtriage_events"));
    for r in runs {
        assert_eq!(
            keys(r),
            [
                "check",
                "findings",
                "state",
                "title",
                "truncated",
                "unchecked"
            ]
        );
    }
    assert_eq!(v["truncated"], false);

    // A case with a run: checks ran, and their findings are counted outside
    // and written inside.
    let (_d2, q) = attention_case();
    let (code, v) = ox(&["--case", &q, "attention"]);
    assert_eq!(code, 0, "{v}");
    let body = inner(&v["data"]["untrusted"]);
    let runs = body["checks"].as_array().unwrap();
    let findings: usize = runs
        .iter()
        .map(|r| r["findings"].as_array().unwrap().len())
        .sum();
    assert!(findings > 0);
    assert_eq!(v["data"]["findings"], findings);
    // All but two: the case has no trace, and the run no web server log.
    let not_run: Vec<&Value> = runs
        .iter()
        .filter(|r| r["state"]["kind"] == "not_run")
        .map(|r| &r["check"])
        .collect();
    assert_eq!(not_run, ["trace_gaps", "web_detections"]);
    assert_eq!(v["data"]["ran"], runs.len() - 2);
    assert_eq!(v["truncated"], runs.iter().any(|r| r["truncated"] == true));
    let raw = ox_raw(&["--case", &q, "attention"]).1;
    assert!(!raw
        .split("<untrusted_data")
        .next()
        .unwrap()
        .contains("WS01"));
}

/// What a trace could not see is a finding, its names inside the wrapper.
#[test]
fn attention_lists_the_gaps_of_a_trace() {
    let (d, p) = attention_case();
    let spec = oxl_fixtures::TraceSpec {
        name: "WS01-2026-03-14T101500Z",
        lead: "WS01",
        source_times: true,
    };
    let folder = oxl_fixtures::trace_folder(d.path(), spec);
    let (code, v) = ox(&["--case", &p, "load", "trace", &folder.to_string_lossy()]);
    assert_eq!(code, 0, "{v}");
    let (code, mut v) = ox(&["--case", &p, "attention"]);
    assert_eq!(code, 0, "{v}");
    let body = inner(&v["data"]["untrusted"]);
    let runs = body["checks"].as_array().unwrap();
    let run = runs.iter().find(|r| r["check"] == "trace_gaps").unwrap();
    assert_eq!(
        run["findings"][0]["text"],
        "Trace WS01-2026-03-14T101500Z, FS02: 1 gap: a log was not collected"
    );
    v["data"]["untrusted"] = Value::Null;
    assert!(!v.to_string().contains("WS01-2026"), "{v}");
}

fn add_query(p: &str, who: &[&str], title: &str, sql: &str) -> Value {
    let mut args = vec!["--case", p];
    args.extend_from_slice(who);
    args.extend_from_slice(&["notebook", "add", "--title", title, "--sql", sql]);
    let (code, v) = ox(&args);
    assert_eq!(code, 0, "{v}");
    v
}

#[test]
fn notebook_run_fills_params() {
    let (_d, p) = two_hosts_case();
    let v = add_query(
        &p,
        &[],
        "Echo",
        "SELECT [n] + 1 AS next, '[who]' AS who, 'a [who]' AS both",
    );
    assert_eq!(v["data"]["key"], "case:1");
    let (code, v) = ox(&[
        "--case",
        &p,
        "notebook",
        "run",
        "case:1",
        "--param",
        "n=41",
        "--param",
        "who=O'Brien",
    ]);
    assert_eq!(code, 0, "{v}");
    let body = inner(&v["data"]["untrusted"]);
    assert_eq!(body["columns"], json!(["next", "who", "both"]));
    assert_eq!(body["rows"], json!([["42", "O'Brien", "a O'Brien"]]));

    // The hostile value stays a string literal and the case is unchanged.
    let hostile = "x'); DROP TABLE ox.entry; --";
    let (code, v) = ox(&[
        "--case",
        &p,
        "notebook",
        "run",
        "case:1",
        "--param",
        "n=1",
        "--param",
        &format!("who={hostile}"),
    ]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(inner(&v["data"]["untrusted"])["rows"][0][1], hostile);
    assert_eq!(ox(&["--case", &p, "entry", "list"]).0, 0);

    // A missing value and a non-number outside a literal are invalid.
    let (code, v) = ox(&["--case", &p, "notebook", "run", "case:1", "--param", "n=1"]);
    assert_eq!((code, v["error"]["code"].as_str()), (2, Some("invalid")));
    assert!(inner(&v["error"]["untrusted"])["message"]
        .as_str()
        .unwrap()
        .contains("[who]"));
    let (code, _) = ox(&[
        "--case", &p, "notebook", "run", "case:1", "--param", "n=1;", "--param", "who=a",
    ]);
    assert_eq!(code, 2);
    // A parameter given without `=`, or twice.
    for bad in [
        vec!["--param", "n"],
        vec!["--param", "n=1", "--param", "n=2", "--param", "who=a"],
    ] {
        let mut args = vec!["--case", p.as_str(), "notebook", "run", "case:1"];
        args.extend(bad);
        assert_eq!(ox(&args).0, 2, "{args:?}");
    }
}

#[test]
fn an_agent_notebook_remove_is_refused() {
    let (_d, p) = two_hosts_case();
    add_query(&p, &[], "Mine", "SELECT 1 AS one");
    let agent = ["--as", "agent:claude"];
    // The agent may add; what it adds is labelled and its text is wrapped.
    let v = add_query(&p, &agent, "Agent's idea", "SELECT 2 AS two");
    assert_eq!(v["data"]["key"], "case:2");
    let (_, shown) = ox(&["--case", &p, "notebook", "show", "case:2"]);
    assert_eq!(shown["data"]["agent"], true);
    let body = inner(&shown["data"]["untrusted"]);
    assert_eq!(body["title"], "Agent's idea");
    assert_eq!(body["created_by"], "agent:claude");

    for args in [
        vec!["notebook", "remove", "case:1"],
        vec!["notebook", "remove", "case:2"],
        vec!["notebook", "move", "case:2", "--position", "0"],
        vec!["notebook", "edit", "case:2", "--title", "x"],
    ] {
        let mut full = vec!["--case", p.as_str(), "--as", "agent:claude"];
        full.extend(args.iter().copied());
        let (code, v) = ox(&full);
        assert_eq!(code, 4, "{args:?} -> {v}");
        assert_eq!(v["error"]["code"], "refused", "{args:?}");
        let msg = inner(&v["error"]["untrusted"])["message"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(msg.contains("D20"), "{msg}");
    }
    // Nothing changed, and the analyst may remove.
    let (_, list) = ox(&["--case", &p, "notebook", "list", "--limit", "1000"]);
    let case_keys: Vec<&str> = list["data"]["queries"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|q| q["set"] == "case")
        .map(|q| q["key"].as_str().unwrap())
        .collect();
    assert_eq!(case_keys, ["case:1", "case:2"]);
    let (code, v) = ox(&["--case", &p, "notebook", "remove", "case:2"]);
    assert_eq!(code, 0, "{v}");
    let (code, v) = ox(&["--case", &p, "notebook", "show", "case:2"]);
    assert_eq!((code, v["error"]["code"].as_str()), (3, Some("not_found")));
}

#[test]
fn the_starter_set_is_read_only_and_its_queries_run() {
    let (_d, p) = two_hosts_case();
    let (code, list) = ox(&["--case", &p, "notebook", "list", "--limit", "1000"]);
    assert_eq!(code, 0, "{list}");
    let first = list["data"]["queries"][0]["key"].as_str().unwrap();
    assert!(first.starts_with("starter:"), "{first}");
    assert_eq!(list["data"]["queries"][0]["set"], "starter");
    // The listing's text is wrapped, aligned with its keys.
    let body = inner(&list["data"]["untrusted"]);
    assert_eq!(body["queries"][0]["key"], first);
    assert!(body["queries"][0]["title"].is_string());
    for verb in [
        vec!["notebook", "remove", first],
        vec!["notebook", "edit", first, "--title", "x"],
        vec!["notebook", "move", first, "--position", "0"],
    ] {
        let mut full = vec!["--case", p.as_str()];
        full.extend(verb.iter().copied());
        let (code, v) = ox(&full);
        assert_eq!(code, 4, "{verb:?} -> {v}");
        assert_eq!(v["error"]["code"], "refused");
    }
    let (code, v) = ox(&["--case", &p, "notebook", "show", "starter:no-such"]);
    assert_eq!((code, v["error"]["code"].as_str()), (3, Some("not_found")));
    let (code, v) = ox(&["--case", &p, "notebook", "show", "bogus"]);
    assert_eq!((code, v["error"]["code"].as_str()), (2, Some("invalid")));
    // A starter query with no placeholder runs as it is.
    let (_, shown) = ox(&["--case", &p, "notebook", "show", first]);
    assert!(inner(&shown["data"]["untrusted"])["sql"].is_string());
    let params = inner(&shown["data"]["untrusted"])["params"].clone();
    if params == json!([]) {
        let (code, v) = ox(&["--case", &p, "notebook", "run", first]);
        assert_eq!(code, 0, "{v}");
    }
}

#[test]
fn notebook_edit_move_export_and_import_round_trip() {
    let (d, p) = two_hosts_case();
    add_query(&p, &[], "One", "SELECT 1 AS one");
    add_query(&p, &[], "Two", "SELECT 2 AS two");
    let (code, v) = ox(&[
        "--case",
        &p,
        "notebook",
        "edit",
        "case:2",
        "--title",
        "Second",
        "--description",
        "about two",
    ]);
    assert_eq!(code, 0, "{v}");
    let (code, v) = ox(&[
        "--case",
        &p,
        "notebook",
        "move",
        "case:2",
        "--position",
        "0",
    ]);
    assert_eq!(code, 0, "{v}");
    let (_, list) = ox(&["--case", &p, "notebook", "list", "--limit", "1000"]);
    let order: Vec<String> = inner(&list["data"]["untrusted"])["queries"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|q| q["key"].as_str().unwrap().starts_with("case:"))
        .map(|q| q["title"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(order, ["Second", "One"]);
    // Nothing to change is invalid.
    let (code, _) = ox(&["--case", &p, "notebook", "edit", "case:1"]);
    assert_eq!(code, 2);

    let out = d.path().join("book.json").to_string_lossy().into_owned();
    let (code, v) = ox(&["--case", &p, "notebook", "export", &out]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["queries"], 2);
    // Import into a second case, as an agent: its queries are marked.
    let q = d
        .path()
        .join("b.case.duckdb")
        .to_string_lossy()
        .into_owned();
    assert_eq!(ox(&["case", "new", &q, "--name", "B"]).0, 0);
    let (code, v) = ox(&[
        "--case",
        &q,
        "--as",
        "agent:claude",
        "notebook",
        "import",
        &out,
    ]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(
        (v["data"]["added"].as_i64(), v["data"]["skipped"].as_i64()),
        (Some(2), Some(0))
    );
    // The whole ordered list, both sides: title, SQL and description.
    let want = vec![
        (
            "Second".to_string(),
            "SELECT 2 AS two".to_string(),
            "about two".to_string(),
        ),
        (
            "One".to_string(),
            "SELECT 1 AS one".to_string(),
            String::new(),
        ),
    ];
    assert_eq!(case_queries(&p), want);
    assert_eq!(case_queries(&q), want);
    // Everything the agent imported is labelled.
    let (_, list) = ox(&["--case", &q, "notebook", "list", "--limit", "1000"]);
    let agent: Vec<bool> = list["data"]["queries"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|x| x["set"] == "case")
        .map(|x| x["agent"].as_bool().unwrap())
        .collect();
    assert_eq!(agent, [true, true]);
}

/// The case's own queries in order, as (title, SQL, description).
fn case_queries(p: &str) -> Vec<(String, String, String)> {
    let (_, list) = ox(&["--case", p, "notebook", "list", "--limit", "1000"]);
    let keys: Vec<String> = list["data"]["queries"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|q| q["set"] == "case")
        .map(|q| q["key"].as_str().unwrap().to_string())
        .collect();
    keys.iter()
        .map(|k| {
            let (code, shown) = ox(&["--case", p, "notebook", "show", k]);
            assert_eq!(code, 0, "{shown}");
            let t = inner(&shown["data"]["untrusted"]);
            let get = |f: &str| t[f].as_str().unwrap().to_string();
            (get("title"), get("sql"), get("description"))
        })
        .collect()
}

#[test]
fn notebook_export_over_an_existing_file_replaces_it_and_leaves_no_partial() {
    let (d, p) = two_hosts_case();
    let out = d.path().join("book.json");
    std::fs::write(&out, "old content, not a notebook").unwrap();
    add_query(&p, &[], "Fresh", "SELECT 1 AS one");
    let (code, v) = ox(&["--case", &p, "notebook", "export", &out.to_string_lossy()]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["queries"], 1);
    let text = std::fs::read_to_string(&out).unwrap();
    assert!(!text.contains("old content"), "{text}");
    assert!(
        text.contains("Fresh") && text.contains("SELECT 1 AS one"),
        "{text}"
    );
    assert!(!d.path().join("book.json.partial").exists());
    // And the file reads back.
    let q = d
        .path()
        .join("c.case.duckdb")
        .to_string_lossy()
        .into_owned();
    assert_eq!(ox(&["case", "new", &q, "--name", "C"]).0, 0);
    let (code, v) = ox(&["--case", &q, "notebook", "import", &out.to_string_lossy()]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["added"], 1);
}

#[test]
fn stack_sql_refuses_limit_and_offset() {
    let (_d, p) = two_hosts_case();
    for extra in [["--limit", "1"], ["--offset", "1"]] {
        let mut args = vec![
            "--case",
            p.as_str(),
            "stack",
            "evtxtriage_events",
            "--by",
            "UserName",
            "--sql",
        ];
        args.extend(extra);
        let (code, v) = ox(&args);
        assert_eq!(
            (code, v["error"]["code"].as_str()),
            (2, Some("invalid")),
            "{v}"
        );
        let msg = inner(&v["error"]["untrusted"])["message"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(msg.contains(extra[0]), "{msg}");
    }
    // Without --sql they still page.
    let (code, v) = ox(&[
        "--case",
        &p,
        "stack",
        "evtxtriage_events",
        "--by",
        "UserName",
        "--limit",
        "1",
    ]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["rows"], 1);
}

#[test]
fn find_subnet24() {
    let (_d, p) = two_hosts_case();
    let (code, v) = ox(&["--case", &p, "find", "203.0.113.99", "--mode", "subnet24"]);
    assert_eq!(code, 0, "{v}");
    let body = inner(&v["data"]["untrusted"]);
    assert!(!body["hits"].as_array().unwrap().is_empty(), "{body}");
    // Exact finds nothing for the neighbour, so the /24 is what matched.
    let (_, exact) = ox(&["--case", &p, "find", "203.0.113.99"]);
    assert_eq!(exact["data"]["hits"], 0);
    // A value that is no IPv4 address is invalid in this mode.
    let (code, v) = ox(&["--case", &p, "find", "svch0st", "--mode", "subnet24"]);
    assert_eq!((code, v["error"]["code"].as_str()), (2, Some("invalid")));
}

#[test]
fn stack_sql_prints_runnable_sql() {
    let (_d, p) = two_hosts_case();
    let (code, v) = ox(&[
        "--case",
        &p,
        "stack",
        "evtxtriage_events",
        "--by",
        "UserName,RemoteHost",
        "--sql",
    ]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(keys(&v["data"]), ["untrusted"]);
    let sql = inner(&v["data"]["untrusted"])["sql"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(sql.trim_start().to_uppercase().starts_with("SELECT") || sql.contains("SELECT"));
    // It runs as it is, and gives what the stack gives.
    let (code, run) = ox(&["--case", &p, "query", &sql]);
    assert_eq!(code, 0, "{run}");
    let rows = inner(&run["data"]["untrusted"])["rows"]
        .as_array()
        .unwrap()
        .len();
    let (_, stack) = ox(&[
        "--case",
        &p,
        "stack",
        "evtxtriage_events",
        "--by",
        "UserName,RemoteHost",
    ]);
    assert_eq!(rows as u64, stack["data"]["rows"].as_u64().unwrap());
    assert!(rows > 0);
    // The query's narrowing carries into the SQL.
    let (_, narrow) = ox(&[
        "--case",
        &p,
        "stack",
        "evtxtriage_events",
        "--by",
        "UserName",
        "--host",
        "SRV01",
        "--search",
        "svc_backup",
        "--sql",
    ]);
    let narrow_sql = inner(&narrow["data"]["untrusted"])["sql"]
        .as_str()
        .unwrap()
        .to_string();
    let (code, run) = ox(&["--case", &p, "query", &narrow_sql]);
    assert_eq!(code, 0, "{run}");
    let (_, plain) = ox(&[
        "--case",
        &p,
        "stack",
        "evtxtriage_events",
        "--by",
        "UserName",
        "--host",
        "SRV01",
        "--search",
        "svc_backup",
    ]);
    assert_eq!(
        inner(&run["data"]["untrusted"])["rows"]
            .as_array()
            .unwrap()
            .len() as u64,
        plain["data"]["rows"].as_u64().unwrap()
    );
}
