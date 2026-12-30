//! Contract tests: promises the whole CLI makes, checked over every command.

mod common;

use common::{inner, ox, ox_plain, ox_raw};
use serde_json::Value;

fn loaded() -> (oxl_fixtures::TempDir, String) {
    let d = oxl_fixtures::tempdir().unwrap();
    let p = d
        .path()
        .join("t.case.duckdb")
        .to_string_lossy()
        .into_owned();
    let run = oxl_fixtures::two_hosts(&d.path().join("run"));
    let loose = d.path().join("loose");
    std::fs::create_dir_all(&loose).unwrap();
    let fw = oxl_fixtures::loose_fw_csv(&loose);
    assert_eq!(ox(&["case", "new", &p, "--name", "T"]).0, 0);
    assert_eq!(
        ox(&["--case", &p, "load", "run", &run.to_string_lossy()]).0,
        0
    );
    assert_eq!(
        ox(&["--case", &p, "load", "file", &fw.to_string_lossy()]).0,
        0
    );
    (d, p)
}

fn first_row(p: &str, search: &str) -> String {
    let (_, v) = ox(&["--case", p, "rows", "evtxtriage_events", "--search", search]);
    v["data"]["row_ids"][0].as_i64().unwrap().to_string()
}

/// Stand-ins in `calls` for ids a reply gives: the `note add` reply's id and
/// the last source `sources` lists. `run_calls` replaces them just before a call.
const NOTE_ID: &str = "{note id}";
const SOURCE_ID: &str = "{source id}";

/// The id of the newest source the case's own `sources` reply lists as not
/// removed.
fn newest_source(p: &str) -> i64 {
    let (_, v) = ox(&["--case", p, "sources"]);
    let list = inner(&v["data"]["untrusted"])["sources"].clone();
    list.as_array()
        .unwrap()
        .iter()
        .filter(|s| s["removed"] == false)
        .map(|s| s["id"].as_i64().unwrap())
        .max()
        .unwrap()
}

/// Stand-ins in `calls` for the ids the record commands' own replies give:
/// the first and second record of each kind a `... add` made, and the entry
/// `entry promote` made.
const ENTRY_ID: &str = "{entry id}";
const PROMOTED_ID: &str = "{promoted entry id}";
const HOST_ID: &str = "{host id}";
const HOST2_ID: &str = "{host2 id}";
const ACCOUNT_ID: &str = "{account id}";
const ACCOUNT2_ID: &str = "{account2 id}";
const IOC_ID: &str = "{ioc id}";
const IOC2_ID: &str = "{ioc2 id}";
/// Stand-ins for what the agent's items got: its proposals (the first,
/// second and third it made), its mark batch, and the review items named as
/// `<kind>:<id>` that `review accept` and `review reject` take.
const PROPOSAL_ID: &str = "{proposal id}";
const PROPOSAL3_ID: &str = "{proposal3 id}";
const BATCH_ID: &str = "{batch id}";
const REVIEW_PROPOSAL: &str = "{review proposal}";
const REVIEW_PROPOSAL2: &str = "{review proposal2}";
const REVIEW_BATCH: &str = "{review batch}";
const REVIEW_ENTRY: &str = "{review entry}";
const REVIEW_IOC: &str = "{review ioc}";

/// The ids replies gave, by kind: `entry`, `host`, `account`, `ioc`, in the
/// order they were made, and `promoted`.
type Ids = std::collections::HashMap<&'static str, Vec<String>>;

fn stand_in(token: &str, ids: &Ids) -> Option<String> {
    let id = |kind: &str, at: usize| {
        ids.get(kind)
            .and_then(|v| v.get(at))
            .unwrap_or_else(|| panic!("no id for {token}: the call that makes it did not run"))
            .clone()
    };
    Some(match token {
        ENTRY_ID => id("entry", 0),
        PROMOTED_ID => id("promoted", 0),
        HOST_ID => id("host", 0),
        HOST2_ID => id("host", 1),
        ACCOUNT_ID => id("account", 0),
        ACCOUNT2_ID => id("account", 1),
        IOC_ID => id("ioc", 0),
        IOC2_ID => id("ioc", 1),
        PROPOSAL_ID => id("proposal", 0),
        PROPOSAL3_ID => id("proposal", 2),
        BATCH_ID => id("batch", 0),
        REVIEW_PROPOSAL => format!("proposal:{}", id("proposal", 0)),
        REVIEW_PROPOSAL2 => format!("proposal:{}", id("proposal", 1)),
        REVIEW_BATCH => format!("batch:{}", id("batch", 0)),
        // The second entry and the third IOC are the agent's: the analyst's
        // come first, in the order the calls made them.
        REVIEW_ENTRY => format!("entry:E-{}", id("entry", 1)),
        REVIEW_IOC => format!("record:I-{}", id("ioc", 2)),
        _ => return None,
    })
}

/// The words of `args` that name the command: a leading `--as <actor>`
/// (an agent's call) is not one.
fn command_words(args: &[String]) -> Vec<&str> {
    let skip = if args.first().map(String::as_str) == Some("--as") {
        2
    } else {
        0
    };
    args.iter().skip(skip).map(String::as_str).collect()
}

/// Remember the id a successful `entry add`, `host add`, ... reply gave.
fn capture(args: &[String], reply: &Value, ids: &mut Ids) {
    let words = command_words(args);
    let word = |i: usize| words.get(i).copied();
    // A change an agent made to the analyst's work is a proposal; its reply
    // names it.
    if let Some(proposal) = reply["data"]["proposal"]["id"].as_i64() {
        ids.entry("proposal")
            .or_default()
            .push(proposal.to_string());
        return;
    }
    // The first batch `batch list` shows.
    if let (Some("batch"), Some("list")) = (word(0), word(1)) {
        if let Some(batch) = reply["data"]["batches"][0]["id"].as_i64() {
            ids.entry("batch").or_default().push(batch.to_string());
        }
        return;
    }
    let kind = match (word(0), word(1)) {
        (Some("entry"), Some("add")) => "entry",
        (Some("host"), Some("add")) => "host",
        (Some("account"), Some("add")) => "account",
        (Some("ioc"), Some("add")) => "ioc",
        (Some("entry"), Some("promote")) => {
            let made = reply["data"]["outcomes"][0]["entry_id"].as_i64().unwrap();
            ids.entry("promoted").or_default().push(made.to_string());
            return;
        }
        _ => return,
    };
    let id = reply["data"]["id"].as_i64().unwrap();
    ids.entry(kind).or_default().push(id.to_string());
}

/// Run each call in `calls` in order, with the stand-in ids replaced by what
/// the case's own replies gave. `check` sees the arguments, the exit code and
/// the raw output.
fn run_calls(p: &str, dir: &std::path::Path, check: impl FnMut(&[String], i32, &str)) {
    run_calls_with(p, dir, Ids::new(), check)
}

/// `run_calls` with ids already known: what `seed` made before the case was
/// read elsewhere, so the calls that read them still have something to read.
fn run_calls_with(
    p: &str,
    dir: &std::path::Path,
    mut ids: Ids,
    mut check: impl FnMut(&[String], i32, &str),
) {
    let mut note_id = "1".to_string();
    for mut args in calls(p, dir) {
        for a in args.iter_mut() {
            if a == NOTE_ID {
                *a = note_id.clone();
            } else if a == SOURCE_ID {
                *a = newest_source(p).to_string();
            } else if let Some(id) = stand_in(a, &ids) {
                *a = id;
            }
        }
        let mut full = vec!["--case", p];
        full.extend(args.iter().map(String::as_str));
        let (code, raw) = ox_raw(&full);
        if code == 0 {
            let v: Value = serde_json::from_str(&raw).unwrap();
            capture(&args, &v, &mut ids);
            if args.len() > 1 && args[..2] == ["note", "add"] {
                note_id = v["data"]["id"].as_i64().unwrap().to_string();
            }
        }
        check(&args, code, &raw);
    }
}

/// Make the records `calls` reads, as the analyst, and return their ids.
fn seed(p: &str) -> Ids {
    let mut ids = Ids::new();
    for mut args in record_setup(p).into_iter().chain(step5_setup(p)) {
        for a in args.iter_mut() {
            if let Some(id) = stand_in(a, &ids) {
                *a = id;
            }
        }
        let mut full = vec!["--case", p];
        full.extend(args.iter().map(String::as_str));
        let (code, raw) = ox_raw(&full);
        assert_eq!(code, 0, "{args:?}: {raw}");
        capture(&args, &serde_json::from_str(&raw).unwrap(), &mut ids);
    }
    // The notebook's two queries, which the notebook calls read, run and
    // change by key.
    for args in notebook_calls(std::path::Path::new("."))
        .iter()
        .filter(|a| a[1] == "add")
    {
        let mut full = vec!["--case", p];
        full.extend(args.iter().map(String::as_str));
        let (code, raw) = ox_raw(&full);
        assert_eq!(code, 0, "{args:?}: {raw}");
    }
    ids
}

/// The notebook commands, in the order that keeps each query's key known:
/// the first query a case's notebook gets is `case:1`, the second `case:2`.
fn notebook_calls(dir: &std::path::Path) -> Vec<Vec<String>> {
    let s = |a: &[&str]| a.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    // Fresh names per call list: an export never writes over a file.
    let n = (0..)
        .find(|i| !dir.join(format!("book{i}.json")).exists())
        .unwrap();
    let book = dir
        .join(format!("book{n}.json"))
        .to_string_lossy()
        .into_owned();
    vec![
        s(&["notebook", "list"]),
        s(&[
            "notebook",
            "add",
            "--title",
            "WS01 logons",
            "--sql",
            "SELECT [n] AS n, '[who]' AS who",
        ]),
        s(&[
            "notebook",
            "add",
            "--title",
            "Second",
            "--sql",
            "SELECT 2 AS two",
        ]),
        s(&["notebook", "show", "case:1"]),
        s(&[
            "notebook",
            "run",
            "case:1",
            "--param",
            "n=7",
            "--param",
            "who=svc_backup",
        ]),
        s(&[
            "notebook",
            "edit",
            "case:2",
            "--description",
            "from 203.0.113.7",
        ]),
        s(&["notebook", "move", "case:2", "--position", "0"]),
        s(&["notebook", "export", &book]),
        s(&["notebook", "import", &book]),
        s(&["notebook", "remove", "case:2"]),
    ]
}

/// The calls that make one entry, two hosts, two accounts, two IOCs and an
/// entry from a row: what every later record call needs to exist.
fn record_setup(p: &str) -> Vec<Vec<String>> {
    let r = first_row(p, "svch0st");
    let s = |a: &[&str]| a.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    vec![
        s(&[
            "entry",
            "add",
            "--title",
            "svc_backup logon from 203.0.113.7",
            "--time",
            "2026-01-05T02:14:07Z",
        ]),
        s(&["host", "add", "--name", "WS01", "--role", "Workstation"]),
        s(&["host", "add", "--name", "SRV01"]),
        s(&["account", "add", "--name", "svc_backup", "--domain", "ACME"]),
        s(&["account", "add", "--name", "jdoe"]),
        s(&["ioc", "add", "--type", "ip", "--value", "203.0.113.7"]),
        s(&[
            "ioc",
            "add",
            "--type",
            "domain",
            "--value",
            "evil.acme.local",
        ]),
        s(&["entry", "promote", "--rows", &r]),
    ]
}

/// What an agent makes for the analyst to review: an entry, an IOC, a mark
/// batch, and three proposals to change the analyst's first entry. The
/// batch and the proposals are listed after, so their ids are known.
fn step5_setup(p: &str) -> Vec<Vec<String>> {
    let (r, r2) = (first_row(p, "svch0st"), first_row(p, "rclone"));
    // A row nothing else in the call list marks, promotes or attaches.
    let (_, all) = ox(&["--case", p, "rows", "evtxtriage_events", "--limit", "20"]);
    let spare = all["data"]["row_ids"]
        .as_array()
        .unwrap()
        .iter()
        .map(|id| id.as_i64().unwrap().to_string())
        .find(|id| *id != r && *id != r2)
        .unwrap();
    let s = |a: &[&str]| a.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    let agent = |rest: &[&str]| {
        let mut call = s(&["--as", "agent:claude"]);
        call.extend(s(rest));
        call
    };
    vec![
        agent(&[
            "entry",
            "add",
            "--title",
            "svc_backup logon from 203.0.113.7",
            "--time",
            "2026-01-05T02:15:00Z",
            "--reason",
            "svc_backup logged on to WS01 from 203.0.113.7",
        ]),
        agent(&[
            "ioc",
            "add",
            "--type",
            "ip",
            "--value",
            "198.51.100.9",
            "--reason",
            "the address svc_backup connected out to",
        ]),
        agent(&[
            "mark",
            "set",
            "--rows",
            &spare,
            "--reason",
            "svch0st started by svc_backup",
        ]),
        agent(&[
            "entry",
            "edit",
            ENTRY_ID,
            "--title",
            "svc_backup logon from 203.0.113.7 on WS01",
            "--reason",
            "the logon names WS01",
        ]),
        agent(&[
            "entry",
            "edit",
            ENTRY_ID,
            "--description",
            "svc_backup, type 10",
            "--reason",
            "the logon type is 10",
        ]),
        agent(&[
            "entry",
            "edit",
            ENTRY_ID,
            "--tactic",
            "Execution",
            "--reason",
            "svch0st ran after it",
        ]),
        s(&["batch", "list"]),
    ]
}

/// The review, proposal, batch and skill commands, after `step5_setup`: the
/// reads, then one decision of each kind.
fn step5_calls(dir: &std::path::Path) -> Vec<Vec<String>> {
    let s = |a: &[&str]| a.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    let skills = dir.join("skills").to_string_lossy().into_owned();
    vec![
        s(&["review", "list"]),
        s(&["review", "list", "--kind", "proposal", "--limit", "5"]),
        s(&["review", "counts"]),
        s(&["proposal", "list"]),
        s(&["proposal", "show", PROPOSAL_ID]),
        s(&["batch", "list"]),
        s(&["batch", "rows", BATCH_ID]),
        s(&["--as", "agent:claude", "proposal", "withdraw", PROPOSAL3_ID]),
        s(&["review", "accept", REVIEW_PROPOSAL]),
        s(&["review", "reject", REVIEW_PROPOSAL2]),
        s(&["review", "accept", REVIEW_BATCH]),
        s(&["review", "accept", REVIEW_ENTRY]),
        s(&["review", "reject", REVIEW_IOC]),
        s(&["skill", "show"]),
        s(&["skill", "install", "--dir", &skills]),
    ]
}

/// The record calls after `record_setup`: every read, every change, and the
/// exports, with the deletions and merges last.
fn record_reads(p: &str, dir: &std::path::Path) -> Vec<Vec<String>> {
    let r = first_row(p, "svch0st");
    let r2 = first_row(p, "rclone");
    // Fresh names per call list: an export never writes over a file.
    let n = (0..)
        .find(|i| !dir.join(format!("tl{i}.csv")).exists())
        .unwrap();
    let out = |name: String| dir.join(name).to_string_lossy().into_owned();
    let (csv, xlsx, md) = (
        out(format!("tl{n}.csv")),
        out(format!("wb{n}.xlsx")),
        out(format!("rp{n}.md")),
    );
    let s = |a: &[&str]| a.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    vec![
        s(&["entry", "list"]),
        s(&["entry", "show", ENTRY_ID]),
        s(&["entry", "edit", ENTRY_ID, "--description", "edited"]),
        s(&["entry", "attach", ENTRY_ID, "--rows", &r2]),
        s(&["evidence", "list", "--entry", ENTRY_ID]),
        s(&["entry", "status", ENTRY_ID, "reviewed"]),
        s(&["entry", "detach", ENTRY_ID, "--row", &r2]),
        s(&["host", "list"]),
        s(&["host", "show", HOST_ID]),
        s(&["host", "edit", HOST_ID, "--role", "Server"]),
        s(&["host", "status", HOST_ID, "unreviewed"]),
        s(&["account", "list"]),
        s(&["account", "show", ACCOUNT_ID]),
        s(&["account", "edit", ACCOUNT_ID, "--note", "n"]),
        s(&["account", "status", ACCOUNT_ID, "unreviewed"]),
        s(&["account", "logons", "--id", ACCOUNT_ID]),
        s(&["ioc", "list"]),
        s(&["ioc", "show", IOC_ID]),
        s(&["ioc", "edit", IOC_ID, "--tool", "rclone"]),
        s(&["ioc", "status", IOC_ID, "unreviewed"]),
        s(&["ioc", "sightings", "--id", IOC_ID]),
        s(&[
            "link", "add", "--entry", ENTRY_ID, "--kind", "account", "--id", ACCOUNT_ID,
        ]),
        s(&[
            "link", "remove", "--entry", ENTRY_ID, "--kind", "account", "--id", ACCOUNT_ID,
        ]),
        s(&["candidates", "--row", &r]),
        s(&["history", "--kind", "entry", "--id", ENTRY_ID]),
        s(&["export", "timeline", &csv]),
        s(&["export", "workbook", &xlsx]),
        s(&["export", "report", &md]),
        s(&["host", "merge", "--from", HOST2_ID, "--into", HOST_ID]),
        s(&[
            "account",
            "merge",
            "--from",
            ACCOUNT2_ID,
            "--into",
            ACCOUNT_ID,
        ]),
        s(&["ioc", "merge", "--from", IOC2_ID, "--into", IOC_ID]),
        s(&["entry", "delete", PROMOTED_ID]),
        s(&["host", "delete", HOST_ID]),
        s(&["account", "delete", ACCOUNT_ID]),
        s(&["ioc", "delete", IOC_ID]),
    ]
}

/// One representative successful call per command, in an order that works
/// (a mark exists before it is listed, a note before it is deleted).
/// `(arguments after --case <p>, an actor if not the default)`.
fn calls(p: &str, dir: &std::path::Path) -> Vec<Vec<String>> {
    let r = first_row(p, "svch0st");
    // A prefetch row of the first run: the later run loaded below supersedes it.
    let (_, pf) = ox(&["--case", p, "rows", "petriage_timeline", "--host", "WS01"]);
    let old = pf["data"]["row_ids"][0].as_i64().unwrap().to_string();
    let rerun = oxl_fixtures::rerun_ws01_prefetch(&dir.join("rerun"));
    let loose = dir.join("loose");
    let fw_two = loose.join("fw_two.csv");
    std::fs::copy(loose.join("fw.csv"), &fw_two).unwrap();
    let new_case = dir.join("second.case.duckdb");
    // A fresh name per call list: compacting never writes over a file.
    let compact = (0..)
        .map(|i| dir.join(format!("compact{i}.case.duckdb")))
        .find(|p| !p.exists())
        .unwrap();
    let spec = oxl_fixtures::TraceSpec {
        name: "WS01-2026-03-14T101500Z",
        lead: "WS01",
        source_times: true,
    };
    let trace = oxl_fixtures::trace_folder(dir, spec);
    let trace = trace.to_string_lossy().into_owned();
    let (rerun, fw_two, new_case, compact) = (
        rerun.to_string_lossy().into_owned(),
        fw_two.to_string_lossy().into_owned(),
        new_case.to_string_lossy().into_owned(),
        compact.to_string_lossy().into_owned(),
    );
    let s = |a: &[&str]| a.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    let ev = "evtxtriage_events";
    let list = vec![
        s(&["case", "new", &new_case, "--name", "WS01 second case"]),
        s(&["case", "info"]),
        s(&["case", "compact", &compact]),
        s(&["sources"]),
        s(&["load", "trace", &trace]),
        s(&["load", "run", &rerun]),
        s(&[
            "load", "file", &fw_two, "--name", "fw_two", "--host", "WS01",
        ]),
        s(&["mark", "set", "--rows", &old]),
        s(&["capabilities"]),
        s(&["schema"]),
        s(&["schema", ev]),
        s(&["rows", ev, "--columns", "EventId,UserName"]),
        s(&["count", ev]),
        s(&["groups", ev, "--by", "UserName"]),
        s(&["histogram", ev]),
        s(&["stack", ev, "--by", "UserName,RemoteHost"]),
        s(&["stack", ev, "--by", "UserName,RemoteHost", "--sql"]),
        s(&["overview"]),
        s(&["attention"]),
        s(&["NOTEBOOK"]),
        s(&["find", "203.0.113.9", "--mode", "subnet24"]),
        s(&["find", "203.0.113.7"]),
        s(&["find", "203.0.113.7", "--rows"]),
        s(&["around", "--row", &r, "--window", "5m"]),
        s(&["around", "--row", &r, "--window", "5m", "--rows"]),
        s(&["row", &r]),
        s(&["RECORDS"]),
        s(&["query", "SELECT 1 AS one"]),
        s(&["mark", "set", "--rows", &r]),
        s(&["mark", "list"]),
        s(&["tag", "add", "--rows", &r, "--tag", "triage"]),
        s(&["tag", "list"]),
        s(&["tag", "remove", "--rows", &r, "--tag", "triage"]),
        s(&[
            "note",
            "add",
            "--row",
            &r,
            "--text",
            "svc_backup on WS01 from 203.0.113.7",
        ]),
        s(&["note", "list", "--row", &r]),
        s(&["note", "delete", NOTE_ID]),
        s(&["source", "remove", SOURCE_ID]),
        s(&[
            "column",
            "declare",
            "ext_hayabusa_csv_timeline",
            "EventID",
            "--type",
            "BIGINT",
        ]),
        s(&["column", "primary-time", "fw_csv", "--none"]),
        s(&["history"]),
        s(&["STEP5"]),
        s(&["mark", "clear", "--rows", &r]),
    ];
    // The record commands go in where RECORDS stands: their setup, then every
    // read and change.
    list.into_iter()
        .flat_map(|call| {
            if call == ["NOTEBOOK"] {
                notebook_calls(dir)
            } else if call == ["STEP5"] {
                let mut step5 = step5_setup(p);
                step5.extend(step5_calls(dir));
                step5
            } else if call == ["RECORDS"] {
                let mut records = record_setup(p);
                records.extend(record_reads(p, dir));
                records
            } else {
                vec![call]
            }
        })
        .collect()
}

#[test]
fn every_command_is_listed_in_capabilities_and_has_help() {
    let (c, v) = ox(&["capabilities"]);
    assert_eq!(c, 0);
    let listed: Vec<String> = v["data"]["commands"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["name"].as_str().unwrap().to_string())
        .collect();
    let known = oxl_cli::command_paths();
    assert!(known.len() > 20, "{known:?}");
    for path in &known {
        assert!(listed.contains(path), "{path} is not in capabilities");
    }
    for name in &listed {
        assert!(known.contains(name), "capabilities lists unknown {name}");
    }
    for path in &known {
        let mut args: Vec<&str> = path.split(' ').collect();
        args.push("--help");
        let (code, help) = ox(&args);
        assert_eq!(code, 0, "{path} --help");
        assert_eq!(help["ok"], true, "{path} --help");
        assert!(help["data"]["untrusted"].is_string(), "{path} --help");
    }
}

#[test]
fn every_successful_command_emits_the_envelope_keys() {
    let (d, p) = loaded();
    let known = oxl_cli::command_paths();
    let mut exercised = std::collections::BTreeSet::new();
    run_calls(&p, d.path(), |args, code, raw| {
        let v: Value = serde_json::from_str(raw).unwrap();
        assert_eq!(code, 0, "{args:?} -> {v}");
        let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, ["command", "data", "ok", "truncated"], "{args:?}");
        exercised.insert(path_of(args, &known));
        assert_eq!(v["ok"], true, "{args:?}");
        let name = v["command"].as_str().unwrap().to_string();
        assert!(known.contains(&name), "{args:?} -> {name}");
    });
    // A command added without a contract call here would pass every test in
    // this file unchecked, so the calls must cover clap's whole tree.
    let all: std::collections::BTreeSet<String> = known.into_iter().collect();
    assert_eq!(exercised, all, "commands with no contract call, or unknown");
}

/// The commands that need the case named by `--case` to themselves: every
/// one that changes it, and `case compact`, which only reads it but writes
/// its copy from a case opened that way. Every other command only reads it
/// (`case new` writes a different file; `capabilities` opens none).
const CHANGES_THE_CASE: &[&str] = &[
    "case compact",
    "load run",
    "load file",
    "load trace",
    "source remove",
    "mark set",
    "mark clear",
    "tag add",
    "tag remove",
    "note add",
    "note delete",
    "column declare",
    "column primary-time",
    "entry add",
    "entry edit",
    "entry status",
    "entry delete",
    "entry promote",
    "entry attach",
    "entry detach",
    "host add",
    "host edit",
    "host delete",
    "host merge",
    "host status",
    "account add",
    "account edit",
    "account delete",
    "account merge",
    "account status",
    "ioc add",
    "ioc edit",
    "ioc delete",
    "ioc merge",
    "ioc status",
    "link add",
    "link remove",
    "notebook add",
    "notebook edit",
    "notebook move",
    "notebook remove",
    "notebook import",
    "review accept",
    "review reject",
    "proposal withdraw",
];

/// Found on the first real run: every command opened the case for writing,
/// so of four `find` calls started together three reported `case_locked`.
#[test]
fn a_command_that_only_reads_runs_while_the_case_is_read_elsewhere() {
    let (d, p) = loaded();
    let known = oxl_cli::command_paths();
    for path in CHANGES_THE_CASE {
        assert!(
            known.contains(&path.to_string()),
            "{path} is no known command"
        );
    }

    // The records the read calls name exist before the case is read elsewhere.
    let ids = seed(&p);
    // This process reads the case for as long as the commands below run.
    let _reader = oxl_engine::Case::open_read_only(std::path::Path::new(&p)).unwrap();
    run_calls_with(&p, d.path(), ids, |args, code, raw| {
        let v: Value = serde_json::from_str(raw).unwrap();
        if CHANGES_THE_CASE.contains(&path_of(args, &known).as_str()) {
            // A change needs the case to itself, and says so.
            assert_eq!(
                (code, v["error"]["code"].as_str()),
                (5, Some("case_locked")),
                "{args:?} -> {v}"
            );
        } else {
            assert_eq!(code, 0, "{args:?} -> {v}");
        }
    });
}

/// The command path an argument list runs: the known path its leading words spell.
fn path_of(args: &[String], known: &[String]) -> String {
    let given = command_words(args);
    known
        .iter()
        .find(|k| {
            let words: Vec<&str> = k.split(' ').collect();
            given.len() >= words.len() && words.iter().zip(&given).all(|(w, a)| w == a)
        })
        .unwrap_or_else(|| panic!("{args:?} is no known command"))
        .clone()
}

/// Remove every `<untrusted_data …>…</untrusted_data …>` block.
fn strip_wrappers(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(start) = rest.find("<untrusted_data boundary=") {
        out.push_str(&rest[..start]);
        let tail = &rest[start..];
        let boundary_end = tail.find('>').expect("an opening marker ends");
        let boundary = &tail["<untrusted_data boundary=".len()..boundary_end];
        let close = format!("</untrusted_data boundary={boundary}>");
        let end = tail.find(&close).expect("every wrapper is closed") + close.len();
        rest = &tail[end..];
    }
    out.push_str(rest);
    out
}

const MARKERS: &[&str] = &[
    "svc_backup",
    "203.0.113.7",
    "svch0st",
    "WS01",
    "SRV01",
    "Security.evtx",
    "fw_csv",
    "petriage_timeline",
    "evtxtriage_events",
];

fn assert_clean(label: &str, raw: &str) {
    let outside = strip_wrappers(raw);
    for marker in MARKERS {
        assert!(
            !outside.contains(marker),
            "{label}: {marker:?} escaped the wrapper:\n{outside}"
        );
    }
}

#[test]
fn no_evidence_text_escapes_the_wrapper() {
    let (d, p) = loaded();
    let mut checked = 0;
    run_calls(&p, d.path(), |args, code, raw| {
        assert_eq!(code, 0, "{args:?}: {raw}");
        // The skill's own text is the tool's, shipped with it, and its
        // examples use the same synthetic host names the fixtures do.
        if command_words(args).get(..2) != Some(&["skill", "show"][..]) {
            assert_clean(&args.join(" "), raw);
        }
        checked += 1;
    });
    assert!(checked > 20);

    // What a trace row cites: this gap names a log.
    let (_, gaps) = ox(&["--case", &p, "rows", "trace_gaps"]);
    let gap = gaps["data"]["row_ids"][0].to_string();
    let (code, raw) = ox_raw(&["--case", &p, "row", &gap, "--sources"]);
    assert_eq!(code, 0, "{raw}");
    assert!(
        raw.contains("Security.evtx") && raw.contains("log_only"),
        "{raw}"
    );
    assert_clean("row --sources", &raw);

    // The same calls as an agent: its own reasons and labels stay clean too.
    let r = first_row(&p, "svch0st");
    for args in [
        vec!["mark", "set", "--rows", r.as_str()],
        vec!["mark", "clear", "--rows", r.as_str()],
        vec!["mark", "list", "--by", "agent:claude"],
        vec!["tag", "add", "--rows", r.as_str(), "--tag", "ai:x"],
    ] {
        let mut full = vec!["--case", p.as_str(), "--as", "agent:claude"];
        full.extend(args.iter().copied());
        let (_, raw) = ox_raw(&full);
        assert_clean(&args.join(" "), &raw);
    }

    // Errors: the message quotes the evidence-shaped name, inside the wrapper.
    for name in ["svc_backup", "fw_csv_missing", "WS01"] {
        let (code, raw) = ox_raw(&["--case", &p, "rows", name]);
        assert_eq!(code, 3, "{raw}");
        assert_clean(&format!("rows {name}"), &raw);
        let v: Value = serde_json::from_str(&raw).unwrap();
        assert!(inner(&v["error"]["untrusted"])["message"]
            .as_str()
            .unwrap()
            .contains(name));
    }
    let (code, raw) = ox_raw(&["--case", &p, "schema", "svch0st"]);
    assert_eq!(code, 3);
    assert_clean("schema svch0st", &raw);
    let (_, raw) = ox_raw(&["--case", &p, "find", "x", "--mode", "WS01"]);
    assert_clean("usage error", &raw);

    // Help: argv echo and argument names are inside the wrapper.
    for args in [
        &["--help"][..],
        &["rows", "--help"],
        &["mark", "set", "--help"],
    ] {
        let (code, raw) = ox_raw(args);
        assert_eq!(code, 0);
        assert_clean(&args.join(" "), &raw);
    }
}

/// The ids `note delete` and `source remove` take come from the replies that
/// gave them, never from a count of what the call list did before.
#[test]
fn contract_ids_come_from_replies() {
    let (d, p) = loaded();
    let mut note_added = None;
    let mut deleted = None;
    let mut listed = None;
    let mut removed = None;
    run_calls(&p, d.path(), |args, code, raw| {
        assert_eq!(code, 0, "{args:?}: {raw}");
        let reply: Value = serde_json::from_str(raw).unwrap();
        match (args[0].as_str(), args.get(1).map(String::as_str)) {
            // The id the `note add` reply gave.
            ("note", Some("add")) => note_added = reply["data"]["id"].as_i64(),
            ("note", Some("delete")) => {
                deleted = Some(args[2].clone());
                // The `sources` reply taken just before the removal that
                // follows in the call list.
                listed = Some(newest_source(&p));
            }
            ("source", Some("remove")) => removed = Some(args[2].clone()),
            _ => {}
        }
    });
    let note_added = note_added.expect("a note was added");
    assert_eq!(deleted, Some(note_added.to_string()));
    let listed = listed.expect("sources were listed before the removal");
    assert_eq!(removed, Some(listed.to_string()));
}

#[test]
fn usage_errors_follow_the_compact_flag() {
    let (code, raw) = ox_plain(&["nonsense"]);
    assert_eq!(code, 2);
    assert!(raw.trim_end().lines().count() > 1, "{raw}");
    let (code, raw) = ox_plain(&["--json", "nonsense"]);
    assert_eq!(code, 2);
    assert_eq!(raw.trim_end().lines().count(), 1, "{raw}");
}

#[test]
fn usage_error_message_has_one_prefix() {
    let (code, raw) = ox_raw(&["nonsense"]);
    assert_eq!(code, 2);
    let v: Value = serde_json::from_str(&raw).unwrap();
    let message = inner(&v["error"]["untrusted"])["message"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(message.starts_with("invalid: "), "{message}");
    assert!(!message.contains("error: "), "{message}");
}

/// The trigger exists in debug builds only, which is what the tests run.
#[cfg(debug_assertions)]
#[test]
fn a_panic_prints_an_engine_envelope() {
    let out = assert_cmd::Command::cargo_bin("oxidelens")
        .unwrap()
        .env("OXIDELENS_TEST_PANIC", "1")
        .args(["--json", "capabilities"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(10));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert_eq!(stdout.trim_end().lines().count(), 1, "{stdout}");
    let v: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(v["ok"], false);
    assert_eq!(v["command"], "capabilities");
    assert_eq!(v["error"]["code"], "engine");
    assert!(inner(&v["error"]["untrusted"])["message"].is_string());
}

/// The random source failing while the panic reply is built (forced by a
/// debug-only switch) still ends in one envelope, with the fixed fallback
/// boundary and no panic text, instead of a second panic and empty stdout.
#[cfg(debug_assertions)]
#[test]
fn a_panic_in_the_panic_hook_still_prints_an_envelope() {
    let out = assert_cmd::Command::cargo_bin("oxidelens")
        .unwrap()
        .env("OXIDELENS_TEST_PANIC", "1")
        .env("OXIDELENS_TEST_BOUNDARY_FAIL", "1")
        .args(["--json", "capabilities"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(10));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert_eq!(stdout.trim_end().lines().count(), 1, "{stdout}");
    let v: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(v["ok"], false);
    assert_eq!(v["command"], "capabilities");
    assert_eq!(v["error"]["code"], "engine");
    assert_eq!(
        common::boundary_of(&v["error"]["untrusted"]),
        oxl_cli::envelope::FALLBACK_BOUNDARY
    );
    let message = inner(&v["error"]["untrusted"])["message"]
        .as_str()
        .unwrap()
        .to_string();
    // The fixed boundary is predictable, so the panic's own text stays out.
    assert!(!message.contains("OXIDELENS_TEST_PANIC"), "{message}");
}

#[test]
fn capabilities_lists_error_codes() {
    let (_, v) = ox(&["capabilities"]);
    let codes = v["data"]["error_codes"].as_array().unwrap();
    let find = |code: &str| {
        codes
            .iter()
            .find(|c| c["code"] == code)
            .unwrap_or_else(|| panic!("{code} is not listed"))
    };
    for (code, exit) in [
        ("invalid", 2),
        ("not_found", 3),
        ("refused", 4),
        ("case_locked", 5),
        ("needs_upgrade", 6),
        ("engine", 10),
        ("io", 10),
        ("internal", 11),
    ] {
        assert_eq!(find(code)["exit"], exit, "{code}");
    }
    assert_eq!(codes.len(), 8);
    let meaning = |code: &str| find(code)["meaning"].as_str().unwrap().to_string();
    assert!(
        meaning("invalid").contains("input"),
        "{}",
        meaning("invalid")
    );
    assert!(
        meaning("refused").contains("rule"),
        "{}",
        meaning("refused")
    );
}

#[test]
fn capabilities_states_rows_min() {
    let (_, v) = ox(&["capabilities"]);
    assert_eq!(v["data"]["limits"]["rows_min"], 1);
}

fn describe(v: &Value, name: &str) -> String {
    v["data"]["commands"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
        .unwrap()["description"]
        .as_str()
        .unwrap()
        .to_string()
}

#[test]
fn capabilities_semantics_wording() {
    let (_, v) = ox(&["capabilities"]);
    let declare = describe(&v, "column declare");
    assert!(
        declare
            .contains("--semantics is required for TIMESTAMP (without it the call is `invalid`)"),
        "{declare}"
    );
    let wrapper = v["data"]["untrusted_wrapper"].as_str().unwrap();
    assert!(wrapper.contains("caller-written"), "{wrapper}");
    assert!(wrapper.contains("[A-Za-z0-9._:-]"), "{wrapper}");
    assert!(
        !wrapper.contains("produced by the tool itself"),
        "{wrapper}"
    );
}

#[test]
fn capabilities_states_the_one_row_and_ai_tag_rules() {
    let (_, v) = ox(&["capabilities"]);
    let mark = describe(&v, "mark set");
    assert!(
        mark.contains("An agent may mark at most 1,000 rows per call (a row id given twice counts once toward that)"),
        "{mark}"
    );
    let tag = describe(&v, "tag add");
    assert!(
        tag.contains(
            "A row id given twice counts once, and counts once toward an agent's per-call cap"
        ),
        "{tag}"
    );
    assert!(describe(&v, "tag add").contains("at least one character after ai:"));
}

/// An agent cannot start, cancel or configure processing: the CLI, which is
/// all the agent bridge serves, has no `process` command, and a command
/// line asking for one is a usage error. Turns red if a processing command
/// is added to the CLI.
#[test]
fn no_cli_command_reaches_processing() {
    let paths = oxl_cli::command_paths();
    assert!(paths.iter().any(|p| p == "load run"), "{paths:?}");
    let processing: Vec<&String> = paths
        .iter()
        .filter(|p| p.starts_with("process") || p.contains("processing"))
        .collect();
    assert!(processing.is_empty(), "{processing:?}");
    let (code, v) = ox(&["process", "run"]);
    assert_eq!(code, 2, "{v}");
    assert_eq!(v["command"], "usage", "{v}");
    assert_eq!(v["ok"], false, "{v}");
}
