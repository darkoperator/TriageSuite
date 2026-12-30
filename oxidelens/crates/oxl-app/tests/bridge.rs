//! The agent bridge as the app serves it (rulings S1–S5, S10; Review Focus
//! 1, 2 and 5): an `AppState` in this process holds a case, and the client
//! side is the `oxidelens` binary's own entry point, `run_or_forward`, called
//! in this process with the arguments a shell would give it. That is the
//! whole of `main.rs`, so the route, the argument rewriting and the wire are
//! the binary's own; cargo builds no `oxidelens` executable for this crate's
//! tests to start.
//!
//! The discovery directory is the per-user one (`discovery_dir`), pointed at
//! a directory of this test binary's own (`LOCALAPPDATA` on Windows,
//! `OXIDELENS_BRIDGE_DIR` on Unix) before any test runs. Every test holds
//! `serial()`, because they share that directory and the process
//! environment the client reads.

mod common;

use common::{inner, oxidelens_exe, serial, unwrapped, within, Recorder};
use oxl_app::activity::ActivityRow;
use oxl_app::bridge::BridgeConfig;
use oxl_app::cmd::At;
use oxl_app::settings::SettingsStore;
use oxl_app::state::AppState;
use oxl_cli::bridge::{read_discovery, read_frame, write_request, Discovery, Request, EXIT, OUT};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

/// A query that runs far longer than any test waits (the engine's SQL tests'
/// RUNAWAY): billions of row pairs and no row to show until the end.
const RUNAWAY: &str = "SELECT a.range FROM range(300000) a, range(300000) b \
                       WHERE a.range * b.range = 7 ORDER BY 1 LIMIT 1";

/// A query that calls the test-support slow scalar `ox_scan_held` on every
/// batch of a range no machine finishes: it runs until it is interrupted.
const HELD_QUERY: &str =
    "SELECT count(*) FROM range(10000000000) WHERE ox_scan_held(range) IS NULL";

/// The message `run_with` refuses a `BRIDGE_REFUSED` command with.
const APP_CLOSED_ONLY: &str = "runs only with the app closed: close the case in the window first";

/// The discovery directory every test's app and client use.
fn bridge_dir() -> &'static Path {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let root = tempfile::Builder::new()
            .prefix("oxl-bridge-test")
            .tempdir()
            .unwrap()
            .keep();
        let dir = root.join("OxideLens");
        // The client reads these; none may leak in from the shell running
        // the tests. Set once, before any test's client runs.
        std::env::remove_var("OXIDELENS_CASE");
        std::env::remove_var("OXIDELENS_ACTOR");
        std::env::remove_var("OXIDELENS_BRIDGE_TIMEOUT");
        #[cfg(windows)]
        std::env::set_var("LOCALAPPDATA", &root);
        #[cfg(unix)]
        std::env::set_var("OXIDELENS_BRIDGE_DIR", &dir);
        assert_eq!(oxl_cli::bridge::discovery_dir().as_deref(), Some(&*dir));
        dir
    })
}

fn config() -> BridgeConfig {
    BridgeConfig::new(bridge_dir().to_path_buf())
}

/// An app state that serves the bridge with `config`, and its events.
fn app_with(config: BridgeConfig) -> (Arc<Recorder>, Arc<AppState>) {
    let recorder = Arc::new(Recorder::default());
    let state = AppState::new(SettingsStore::in_memory(), recorder.clone());
    state.serve_bridge(config);
    (recorder, Arc::new(state))
}

fn app() -> (Arc<Recorder>, Arc<AppState>) {
    app_with(config())
}

/// `agent_case` at `<dir>/t.case.duckdb`, closed.
fn fixture(dir: &Path) -> PathBuf {
    drop(oxl_fixtures::agent_case(dir));
    dir.join("t.case.duckdb")
}

fn open(state: &AppState, case: &Path) {
    oxl_app::cmd::case::case_open(state, case).unwrap();
}

/// What one CLI run printed.
#[derive(Debug, Clone)]
struct Ran {
    code: i32,
    out: Value,
    err: String,
}

/// `oxidelens --json <args>`, as the binary runs it.
fn ox(args: &[&str]) -> Ran {
    let mut full: Vec<OsString> = vec!["oxidelens".into(), "--json".into()];
    full.extend(args.iter().map(OsString::from));
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = oxl_cli::run_or_forward(full, &mut out, &mut err);
    let text = String::from_utf8(out).unwrap();
    let out = serde_json::from_str(&text)
        .unwrap_or_else(|e| panic!("stdout is not one JSON document ({e}): {text}"));
    Ran {
        code,
        out,
        err: String::from_utf8(err).unwrap(),
    }
}

/// `ox` with `--case <case>` first.
fn on(case: &Path, args: &[&str]) -> Ran {
    let case = case.to_string_lossy().into_owned();
    let mut full = vec!["--case", case.as_str()];
    full.extend_from_slice(args);
    ox(&full)
}

/// The error message an envelope carries (inside its wrapper).
fn message(v: &Value) -> String {
    inner(v["error"]["untrusted"].as_str().unwrap())["message"]
        .as_str()
        .unwrap()
        .to_string()
}

/// `unwrapped`, with the two values a proposal mints when it is stored,
/// `data.proposal.created_at` and its `created_at_shown`, replaced: the two
/// copies of the case store theirs at different moments. Each must be
/// present, so a proposal that is not one fails the comparison.
fn proposal_unwrapped(v: &Value) -> Value {
    let mut v = unwrapped(v);
    if let Some(p) = v["data"].get_mut("proposal").and_then(Value::as_object_mut) {
        for key in ["created_at", "created_at_shown"] {
            let minted = p
                .get(key)
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty());
            assert!(minted, "a proposal has its {key}: {p:?}");
            p.insert(key.to_string(), json!("<minted>"));
        }
    }
    v
}

/// The case's history rows, read through the app.
fn history(state: &AppState) -> i64 {
    state
        .read("test", "history", |c| {
            c.scalar_i64("SELECT count(*) FROM ox.history")
        })
        .unwrap()
}

/// SRV01's first event row, which nothing in `agent_case` marks.
fn srv01_row(case: &Path) -> String {
    let r = on(case, &["rows", "evtxtriage_events", "--host", "SRV01"]);
    assert_eq!(r.code, 0, "{:?}", r.out);
    r.out["data"]["row_ids"][0].as_i64().unwrap().to_string()
}

/// SRV01's event rows, none of which `agent_case` touches.
fn srv01_rows(case: &Path) -> Vec<String> {
    let r = on(case, &["rows", "evtxtriage_events", "--host", "SRV01"]);
    assert_eq!(r.code, 0, "{:?}", r.out);
    let ids: Vec<String> = r.out["data"]["row_ids"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_i64().unwrap().to_string())
        .collect();
    assert!(ids.len() >= 3, "{ids:?}");
    ids
}

fn activity(state: &AppState) -> Vec<ActivityRow> {
    oxl_app::activity::activity_list(state, 500)
}

fn wait_until(limit: Duration, what: &str, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < limit, "{what} within {limit:?}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn open_writes_discovery_and_close_removes_it() {
    let _serial = serial();
    let d = oxl_fixtures::tempdir().unwrap();
    let case = fixture(d.path());
    let (_events, state) = app();
    assert_eq!(read_discovery(bridge_dir()).unwrap(), None);
    open(&state, &case);

    let found = read_discovery(bridge_dir())
        .unwrap()
        .expect("a discovery file");
    assert_eq!(found.case, std::fs::canonicalize(&case).unwrap());
    assert_eq!(found.pid, std::process::id());
    assert_eq!(found.version, oxl_cli::bridge::VERSION);
    assert_eq!(found.token.len(), 64);
    assert!(found.token.bytes().all(|b| b.is_ascii_hexdigit()));
    assert!(oxl_engine::parse_utc_text(&found.started).is_some());
    let status = oxl_app::bridge::bridge_status(&state);
    assert!(status.serving);
    assert_eq!(status.port, Some(found.port));

    // A second open (a switch) writes a fresh token.
    open(&state, &case);
    let again = read_discovery(bridge_dir()).unwrap().unwrap();
    assert_ne!(again.token, found.token);

    oxl_app::cmd::case::case_close(&state).unwrap();
    assert_eq!(read_discovery(bridge_dir()).unwrap(), None);
    let status = oxl_app::bridge::bridge_status(&state);
    assert!(!status.serving);
    assert_eq!(status.port, None);
    // The port is closed: a client finds nothing there.
    assert!(TcpStream::connect_timeout(
        &SocketAddr::from(([127, 0, 0, 1], again.port)),
        Duration::from_secs(2)
    )
    .is_err());
    // And a CLI call runs direct, with no note: there is no file.
    let r = on(&case, &["case", "info"]);
    assert_eq!(r.code, 0, "{:?}", r.out);
    assert_eq!(r.err, "");
    assert!(activity(&state).is_empty());
}

#[test]
fn a_forwarded_read_equals_a_direct_read() {
    let _serial = serial();
    let d = oxl_fixtures::tempdir().unwrap();
    let case = fixture(d.path());
    let reads: [&[&str]; 6] = [
        &["rows", "evtxtriage_events"],
        &["find", "203.0.113.7"],
        &["stack", "evtxtriage_events", "--by", "EventId"],
        &["entry", "list"],
        &["history"],
        &["query", "SELECT count(*) FROM evtxtriage_events"],
    ];
    let (_events, state) = app();
    open(&state, &case);
    let forwarded: Vec<Ran> = reads.iter().map(|a| on(&case, a)).collect();
    // Each went over the bridge: the app logged it.
    let logged: Vec<String> = activity(&state).into_iter().map(|a| a.command).collect();
    assert_eq!(
        logged,
        ["rows", "find", "stack", "entry list", "history", "query"]
    );
    oxl_app::cmd::case::case_close(&state).unwrap();
    for (args, over) in reads.iter().zip(&forwarded) {
        let direct = on(&case, args);
        assert_eq!(over.code, 0, "{args:?}: {:?}", over.out);
        assert_eq!(
            (over.code, unwrapped(&over.out)),
            (direct.code, unwrapped(&direct.out)),
            "{args:?}"
        );
    }
}

/// An agent gets the records of a trace row from the case the app holds.
#[test]
fn row_sources_over_the_bridge_equals_direct() {
    let _serial = serial();
    let d = oxl_fixtures::tempdir().unwrap();
    let records = oxl_fixtures::trace_events();
    let run = oxl_fixtures::event_records_run(d.path(), "20260106000000-tttt", &records, true);
    let spec = oxl_fixtures::TraceSpec {
        name: "WS01-1",
        lead: "WS01",
        source_times: true,
    };
    let trace = oxl_fixtures::trace_folder(d.path(), spec);
    drop(oxl_fixtures::new_case(d.path()));
    let case = d.path().join("t.case.duckdb");
    for (what, path) in [("run", &run), ("trace", &trace)] {
        assert_eq!(on(&case, &["load", what, path.to_str().unwrap()]).code, 0);
    }
    let rows = on(&case, &["rows", "trace_edges"]);
    let edge = rows.out["data"]["row_ids"][0].to_string();
    let args = ["--as", "agent:claude", "row", &edge, "--sources"];
    let direct = on(&case, &args);
    let (_events, state) = app();
    open(&state, &case);
    let over = on(&case, &args);
    assert_eq!((over.code, direct.code), (0, 0), "{:?}", over.out);
    assert_eq!(unwrapped(&over.out), unwrapped(&direct.out));
    assert_eq!(over.out["data"]["found"].as_array().unwrap().len(), 25);
    assert_eq!(activity(&state)[0].command, "row");
}

#[test]
fn every_ownership_outcome_matches() {
    let _serial = serial();
    let d = oxl_fixtures::tempdir().unwrap();
    let held = fixture(&d.path().join("held"));
    // What the analyst owns, for the agent to meet: a mark, a notebook
    // query, evidence and a host link on the reviewed E-1, and a second host.
    let rows = srv01_rows(&held);
    let (r, r2, r3) = (rows[0].clone(), rows[1].clone(), rows[2].clone());
    assert_eq!(on(&held, &["mark", "set", "--rows", &r]).code, 0);
    let added = on(
        &held,
        &[
            "notebook",
            "add",
            "--title",
            "Mine",
            "--sql",
            "SELECT 1 AS one",
        ],
    );
    assert_eq!(added.out["data"]["key"], "case:1", "{:?}", added.out);
    let attached = on(&held, &["entry", "attach", "1", "--rows", &r2]);
    assert_eq!(attached.code, 0, "{:?}", attached.out);
    let linked = on(
        &held,
        &["link", "add", "--entry", "1", "--kind", "host", "--id", "1"],
    );
    assert_eq!(linked.code, 0, "{:?}", linked.out);
    let host = on(&held, &["host", "add", "--name", "SRV09"]);
    assert_eq!(host.code, 0, "{:?}", host.out);
    let h2 = host.out["data"]["id"]
        .as_i64()
        .unwrap_or_else(|| panic!("the new host's id: {:?}", host.out))
        .to_string();
    // The same case twice: one the app holds, one run direct.
    let direct = d.path().join("direct.duckdb");
    oxl_fixtures::copy_case(&held, &direct);

    let (_events, state) = app();
    open(&state, &held);
    let agent = ["--as", "agent:claude"];
    // The rules that refuse, or leave a row undone, whatever path asks.
    let refusals: Vec<(Vec<&str>, i32)> = vec![
        // A tag without the `ai:` prefix.
        (vec!["tag", "add", "--rows", &r, "--tag", "exfil"], 4),
        // The analyst's mark: not done, with the reason, exit 0.
        (vec!["mark", "clear", "--rows", &r], 0),
        // A relation's time and a column's zone are the analyst's.
        (
            vec!["column", "primary-time", "evtxtriage_events", "--none"],
            4,
        ),
        (
            vec![
                "column",
                "declare",
                "evtxtriage_events",
                "EventId",
                "--type",
                "BIGINT",
            ],
            4,
        ),
        // The analyst's notebook query cannot be renamed.
        (vec!["notebook", "edit", "case:1", "--title", "x"], 4),
        // Deciding a review item is the analyst's, and the same refusal
        // either way (ruling R-P4, rule 5).
        (vec!["review", "accept", "entry:E-2"], 4),
    ];
    // Every S6 change to what the analyst owns whose command exists: a
    // proposal, exit 0, of its kind.
    let proposals: Vec<(Vec<&str>, &str)> = vec![
        (
            vec![
                "entry",
                "edit",
                "1",
                "--title",
                oxl_fixtures::PROPOSED_ENTRY_TITLE,
            ],
            "entry_edit",
        ),
        (vec!["entry", "delete", "1"], "entry_delete"),
        (
            vec!["entry", "attach", "1", "--rows", &r3],
            "evidence_attach",
        ),
        (
            vec!["entry", "detach", "1", "--row", &r2],
            "evidence_detach",
        ),
        (
            vec!["link", "add", "--entry", "1", "--kind", "host", "--id", &h2],
            "link_add",
        ),
        (
            vec![
                "link", "remove", "--entry", "1", "--kind", "host", "--id", "1",
            ],
            "link_remove",
        ),
        (vec!["host", "edit", "1", "--role", "Server"], "record_edit"),
        (vec!["host", "delete", &h2], "record_delete"),
        (
            vec!["host", "merge", "--from", &h2, "--into", "1"],
            "record_merge",
        ),
    ];
    let run = |args: &[&str]| {
        let mut full = agent.to_vec();
        full.extend_from_slice(args);
        (on(&held, &full), on(&direct, &full))
    };
    for (args, code) in &refusals {
        let (over, here) = run(args);
        assert_eq!(over.code, *code, "{args:?}: {:?}", over.out);
        assert_eq!(
            (over.code, unwrapped(&over.out)),
            (here.code, unwrapped(&here.out)),
            "{args:?}"
        );
    }
    for (args, kind) in &proposals {
        let (over, here) = run(args);
        assert_eq!(over.code, 0, "{args:?}: {:?}", over.out);
        let data = &over.out["data"];
        assert_eq!(
            (data["applied"].as_bool(), data["proposal"]["kind"].as_str()),
            (Some(false), Some(*kind)),
            "{args:?}: {data}"
        );
        assert_eq!(
            (over.code, proposal_unwrapped(&over.out)),
            (here.code, proposal_unwrapped(&here.out)),
            "{args:?}"
        );
    }
    assert_eq!(
        activity(&state).len(),
        refusals.len() + proposals.len(),
        "each was forwarded"
    );
    let refused = on(
        &held,
        &["--as", "agent:claude", "mark", "clear", "--rows", &r],
    );
    assert_eq!(refused.out["data"]["not_done"], 1, "{:?}", refused.out);
}
#[test]
fn a_forwarded_write_refreshes() {
    let _serial = serial();
    let d = oxl_fixtures::tempdir().unwrap();
    let case = fixture(d.path());
    let r = srv01_row(&case);
    let (events, state) = app();
    open(&state, &case);
    events.clear();
    let ran = on(&case, &["mark", "set", "--rows", &r]);
    assert_eq!(ran.code, 0, "{:?}", ran.out);
    let changed = events.named("case-changed");
    assert_eq!(
        changed,
        [json!({ "kinds": ["marks", "review"], "generation": state.generation() })]
    );
    let row =
        oxl_app::cmd::row::row_view(&state, At::new("q1", "t1:row"), r.parse().unwrap(), "UTC")
            .unwrap();
    let row = serde_json::to_value(row).unwrap();
    assert_eq!(row["detail"]["mark"], "suspicious", "{row}");

    // An export takes the gate and changes nothing: no case-changed.
    events.clear();
    let out = d.path().join("timeline.csv");
    let ran = on(&case, &["export", "timeline", &out.to_string_lossy()]);
    assert_eq!(ran.code, 0, "{:?}", ran.out);
    assert!(out.exists());
    assert!(events.named("case-changed").is_empty());
    let rows = activity(&state);
    assert_eq!(
        rows.iter()
            .map(|a| (a.command.as_str(), a.wrote))
            .collect::<Vec<_>>(),
        [("mark set", true), ("export timeline", false)]
    );
}

/// A stale proposal's accept over the bridge is refused (exit 4), but the
/// proposal's `stale` state and history it kept are a write: the window
/// hears `case-changed` with the decision's kinds and the activity log
/// records it as one that wrote.
#[test]
fn a_stale_accept_over_the_bridge_is_logged_as_a_write() {
    let _serial = serial();
    let d = oxl_fixtures::tempdir().unwrap();
    let case = fixture(d.path());
    let (events, state) = app();
    open(&state, &case);
    // The analyst changes E-1's title after the agent proposed its own.
    let edited = on(&case, &["entry", "edit", "1", "--title", "Analyst title"]);
    assert_eq!(edited.code, 0, "{:?}", edited.out);
    events.clear();
    let before = history(&state);
    let ran = on(&case, &["review", "accept", "proposal:1"]);
    assert_eq!(ran.code, 4, "{:?}", ran.out);
    assert!(
        message(&ran.out).contains("changed since this was proposed"),
        "{:?}",
        ran.out
    );
    assert_eq!(history(&state), before + 1, "the stale history row is kept");
    assert_eq!(
        events.named("case-changed"),
        [json!({
            "kinds": ["entries", "marks", "records", "review"],
            "generation": state.generation(),
        })]
    );
    let rows = activity(&state);
    assert_eq!(
        rows.iter()
            .map(|a| (a.command.as_str(), a.exit, a.wrote))
            .collect::<Vec<_>>(),
        [("entry edit", 0, true), ("review accept", 4, true)]
    );
}

#[test]
fn refused_commands_are_refused_over_the_bridge() {
    let _serial = serial();
    let d = oxl_fixtures::tempdir().unwrap();
    let case = fixture(d.path());
    let run = oxl_fixtures::two_hosts(&d.path().join("again"));
    let loose = d.path().join("loose");
    std::fs::create_dir_all(&loose).unwrap();
    let fw = oxl_fixtures::loose_fw_csv(&loose);
    let trace = oxl_fixtures::trace_without_findings(d.path(), "WS01-1", "WS01");
    let made = d.path().join("new.duckdb");
    let compacted = d.path().join("compact.duckdb");
    let (_events, state) = app();
    open(&state, &case);
    let before = history(&state);
    let lines: Vec<(&str, Vec<String>)> = vec![
        (
            "case new",
            vec![
                "case".into(),
                "new".into(),
                made.display().to_string(),
                "--name".into(),
                "X".into(),
            ],
        ),
        (
            "case compact",
            vec![
                "case".into(),
                "compact".into(),
                compacted.display().to_string(),
            ],
        ),
        (
            "load run",
            vec!["load".into(), "run".into(), run.display().to_string()],
        ),
        (
            "load file",
            vec!["load".into(), "file".into(), fw.display().to_string()],
        ),
        (
            "load trace",
            vec!["load".into(), "trace".into(), trace.display().to_string()],
        ),
        (
            "source remove",
            vec!["source".into(), "remove".into(), "1".into()],
        ),
    ];
    assert_eq!(
        lines.iter().map(|(p, _)| *p).collect::<Vec<_>>(),
        oxl_cli::BRIDGE_REFUSED
    );
    for (path, args) in &lines {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let r = on(&case, &args);
        assert_eq!(
            (r.code, r.out["error"]["code"].as_str()),
            (4, Some("refused")),
            "{path}: {:?}",
            r.out
        );
        assert_eq!(
            message(&r.out),
            format!("refused: {path} {APP_CLOSED_ONLY}")
        );
    }
    assert_eq!(activity(&state).len(), lines.len(), "each was forwarded");
    assert_eq!(history(&state), before);
    assert!(!made.exists() && !compacted.exists());
}

/// Whether the app closed `s` without a byte of answer.
fn closed_unanswered(mut s: TcpStream) -> bool {
    let mut got = Vec::new();
    match s.read_to_end(&mut got) {
        Ok(_) => got.is_empty(),
        Err(e) => {
            got.is_empty()
                && matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                )
        }
    }
}

/// The one envelope and the exit code the app answered on `s`.
fn answered(mut s: TcpStream) -> (u8, Value) {
    let mut out = Vec::new();
    let mut code = None;
    while let Some((kind, bytes)) = read_frame(&mut s).unwrap() {
        assert!(code.is_none(), "a frame after EXIT");
        match kind {
            OUT => out.extend(bytes),
            EXIT => code = Some(bytes[0]),
            _ => {}
        }
    }
    let v = serde_json::from_slice(&out)
        .unwrap_or_else(|e| panic!("not one envelope ({e}): {}", String::from_utf8_lossy(&out)));
    (code.expect("the answer ends with EXIT"), v)
}

/// A connection to the app whose reads give up after `limit`. The timeout is
/// set here, before anything is sent: once the app has reset a connection,
/// macOS refuses `set_read_timeout` on it with EINVAL.
fn connect(d: &Discovery, limit: Duration) -> TcpStream {
    let s = TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], d.port))).unwrap();
    s.set_read_timeout(Some(limit)).unwrap();
    s
}

fn request(version: &str, args: Vec<String>) -> Request {
    Request {
        version: version.to_string(),
        args,
        cwd: std::env::current_dir().unwrap(),
        env: BTreeMap::new(),
    }
}

#[test]
fn the_hostile_wire_runs_nothing() {
    let _serial = serial();
    let d = oxl_fixtures::tempdir().unwrap();
    let case = fixture(d.path());
    let r = srv01_row(&case);
    let mut cfg = config();
    cfg.handshake = Duration::from_secs(3);
    let (events, state) = app_with(cfg);
    open(&state, &case);
    let disc = read_discovery(bridge_dir()).unwrap().unwrap();
    let before = history(&state);
    events.clear();
    let mark = vec![
        "--case".to_string(),
        case.display().to_string(),
        "mark".into(),
        "set".into(),
        "--rows".into(),
        r.clone(),
    ];
    let limit = Duration::from_secs(10);

    // A wrong token, well-formed.
    let mut s = connect(&disc, limit);
    let wrong = "0".repeat(64);
    assert_ne!(wrong, disc.token);
    write_request(
        &mut s,
        &wrong,
        &request(oxl_cli::bridge::VERSION, mark.clone()),
    )
    .unwrap();
    assert!(closed_unanswered(s), "wrong token");

    // A token line of 10 MB.
    let mut s = connect(&disc, limit);
    let _ = s.write_all(&vec![b'a'; 10 << 20]);
    assert!(closed_unanswered(s), "10 MB token line");

    // The right token: what follows is answered `invalid` with exit 2, as
    // the CLI answers a usage error, and runs nothing (ruling R7-1).
    let invalid = |s: TcpStream, what: &str, has: &str| {
        let (code, v) = answered(s);
        assert_eq!(code, 2, "{what}: {v}");
        assert_eq!(
            (v["ok"].as_bool(), v["error"]["code"].as_str()),
            (Some(false), Some("invalid")),
            "{what}"
        );
        let m = message(&v);
        assert!(m.contains(has), "{what}: {m}");
    };

    // A request line over 1 MiB.
    let mut s = connect(&disc, limit);
    let mut long = format!("{}\n", disc.token).into_bytes();
    long.extend(std::iter::repeat_n(
        b'x',
        oxl_cli::bridge::MAX_REQUEST_LINE + 16,
    ));
    long.push(b'\n');
    s.write_all(&long).unwrap();
    invalid(s, "request line over 1 MiB", "the request line is too long");

    // Invalid JSON.
    let mut s = connect(&disc, limit);
    s.write_all(format!("{}\n{{\"version\": 1,\n", disc.token).as_bytes())
        .unwrap();
    invalid(s, "invalid JSON", "the request is not valid");

    // The token, then silence past HANDSHAKE.
    let start = Instant::now();
    let mut s = connect(&disc, limit);
    s.write_all(format!("{}\n", disc.token).as_bytes()).unwrap();
    invalid(s, "silence after the token", "reading the request failed");
    let took = start.elapsed();
    assert!(
        took >= Duration::from_millis(2500) && took < Duration::from_secs(8),
        "silence after the token was answered after {took:?}"
    );
    // Silence past HANDSHAKE.
    let start = Instant::now();
    let s = connect(&disc, limit);
    assert!(closed_unanswered(s), "silence");
    let took = start.elapsed();
    assert!(
        took >= Duration::from_millis(2500) && took < Duration::from_secs(8),
        "a silent connection was closed after {took:?}"
    );

    // A version mismatch is answered, and runs nothing.
    let mut s = connect(&disc, limit);
    write_request(&mut s, &disc.token, &request("0.0.0-other", mark.clone())).unwrap();
    let (code, v) = answered(s);
    assert_eq!(code, 4);
    assert_eq!(v["error"]["code"], "refused", "{v}");
    assert_eq!(
        message(&v),
        format!(
            "refused: this oxidelens is 0.0.0-other and the app is {}; use the app's own binary",
            oxl_cli::bridge::VERSION
        )
    );

    // Eight silent connections wait; a ninth is closed at once.
    let waiting: Vec<TcpStream> = (0..8).map(|_| connect(&disc, limit)).collect();
    wait_until(limit, "eight connections waiting", || {
        state.bridge_load().is_some_and(|(_, queued)| queued == 8)
    });
    let start = Instant::now();
    let ninth = connect(&disc, limit);
    assert!(closed_unanswered(ninth), "a ninth connection");
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "{:?}",
        start.elapsed()
    );
    drop(waiting);

    // Nothing ran.
    assert_eq!(history(&state), before);
    assert!(events.named("agent-activity").is_empty());
    assert!(activity(&state).is_empty());
    let row = serde_json::to_value(
        oxl_app::cmd::row::row_view(&state, At::new("q", "t"), r.parse().unwrap(), "UTC").unwrap(),
    )
    .unwrap();
    assert_eq!(row["detail"]["mark"], Value::Null, "{row}");
    // And the bridge still serves.
    assert_eq!(on(&case, &["case", "info"]).code, 0);
}

#[test]
fn closing_mid_read_interrupts_and_answers_queued() {
    let _serial = serial();
    let d = oxl_fixtures::tempdir().unwrap();
    let case = fixture(d.path());
    let r = srv01_row(&case);
    let (_events, state) = app();
    open(&state, &case);
    // The slow scalar: every call tells this test, from inside DuckDB, that
    // the query is executing.
    let (executing_tx, executing) = std::sync::mpsc::channel::<()>();
    let executing_tx = std::sync::Mutex::new(executing_tx);
    let hook: Arc<dyn Fn(oxl_engine::ScanEvent) + Send + Sync> = Arc::new(move |_| {
        let _ = executing_tx.lock().unwrap().send(());
    });
    state
        .read("test", "hold", |c| oxl_engine::register_held_scan(c, hook))
        .unwrap();
    within(Duration::from_secs(60), move || {
        let slow = {
            let case = case.clone();
            std::thread::spawn(move || on(&case, &["query", HELD_QUERY, "--timeout", "600"]))
        };
        executing
            .recv_timeout(Duration::from_secs(20))
            .expect("the query executing inside DuckDB");
        // A read and a write queue behind it, one after the other.
        let mut queued = Vec::new();
        for (n, args) in [
            vec!["case".to_string(), "info".to_string()],
            vec!["mark".into(), "set".into(), "--rows".into(), r.clone()],
        ]
        .into_iter()
        .enumerate()
        {
            let case = case.clone();
            queued.push(std::thread::spawn(move || {
                let args: Vec<&str> = args.iter().map(String::as_str).collect();
                on(&case, &args)
            }));
            wait_until(Duration::from_secs(10), "the request queued", || {
                state
                    .bridge_load()
                    .is_some_and(|(_, queued)| queued == n + 1)
            });
        }

        let start = Instant::now();
        oxl_app::cmd::case::case_close(&state).unwrap();
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "{:?}",
            start.elapsed()
        );

        let first = slow.join().unwrap();
        assert_eq!(
            (first.code, first.out["error"]["code"].as_str()),
            (4, Some("refused")),
            "{:?}",
            first.out
        );
        assert_eq!(
            message(&first.out),
            "refused: the analyst closed the case while this ran; it was stopped and nothing was written"
        );
        for q in queued {
            let q = q.join().unwrap();
            assert_eq!(
                (q.code, q.out["error"]["code"].as_str()),
                (4, Some("refused"))
            );
            assert_eq!(
                message(&q.out),
                "refused: the analyst closed the case while this waited; nothing was written"
            );
        }
        assert_eq!(read_discovery(bridge_dir()).unwrap(), None);
        // The next call goes direct, with no note, and nothing was written.
        let next = on(&case, &["row", &r]);
        assert_eq!(next.code, 0, "{:?}", next.out);
        assert_eq!(next.err, "");
        assert_eq!(next.out["data"]["mark"], Value::Null, "{:?}", next.out);
        assert_eq!(
            activity(&state)
                .iter()
                .map(|a| (a.command.as_str(), a.exit))
                .collect::<Vec<_>>(),
            [("query", 4), ("case info", 4), ("mark set", 4)]
        );
    });
}

/// Sets `OXIDELENS_BRIDGE_TIMEOUT` for the client while alive.
struct TimeoutVar;

impl TimeoutVar {
    fn set(value: &str) -> TimeoutVar {
        std::env::set_var("OXIDELENS_BRIDGE_TIMEOUT", value);
        TimeoutVar
    }
}

impl Drop for TimeoutVar {
    fn drop(&mut self) {
        std::env::remove_var("OXIDELENS_BRIDGE_TIMEOUT");
    }
}

#[test]
fn a_read_past_the_timeout_is_stopped() {
    let _serial = serial();
    let d = oxl_fixtures::tempdir().unwrap();
    let case = fixture(d.path());
    let (_events, state) = app();
    open(&state, &case);
    within(Duration::from_secs(60), move || {
        let _var = TimeoutVar::set("1");
        let start = Instant::now();
        let r = on(&case, &["query", RUNAWAY, "--timeout", "600"]);
        let took = start.elapsed();
        assert_eq!(
            (r.code, r.out["error"]["code"].as_str()),
            (4, Some("refused")),
            "{:?}",
            r.out
        );
        assert_eq!(
            message(&r.out),
            "refused: stopped after 1 s (OXIDELENS_BRIDGE_TIMEOUT)"
        );
        assert!(
            took >= Duration::from_secs(1) && took < Duration::from_secs(20),
            "{took:?}"
        );
        // A value out of range is ignored, with a note.
        let _var = TimeoutVar::set("0");
        let r = on(&case, &["case", "info"]);
        assert_eq!(r.code, 0);
        assert!(r.err.contains("OXIDELENS_BRIDGE_TIMEOUT"), "{}", r.err);
    });
}

#[test]
fn a_write_waits_for_the_gate() {
    let _serial = serial();
    let d = oxl_fixtures::tempdir().unwrap();
    let case = fixture(d.path());
    let r = srv01_row(&case);
    let (_events, state) = app();
    open(&state, &case);
    /// The app's own write holds the gate for `hold`; answers once it holds it.
    fn hold_gate(state: &Arc<AppState>, hold: Duration) -> std::thread::JoinHandle<()> {
        let (held_tx, held) = std::sync::mpsc::channel();
        let state = state.clone();
        let t = std::thread::spawn(move || {
            state
                .write(&["notes"], |_c| {
                    held_tx.send(()).unwrap();
                    std::thread::sleep(hold);
                    Ok(())
                })
                .unwrap();
        });
        held.recv().unwrap();
        t
    }
    within(Duration::from_secs(60), move || {
        let holder = hold_gate(&state, Duration::from_secs(2));
        let start = Instant::now();
        let ran = on(&case, &["mark", "set", "--rows", &r]);
        assert_eq!(ran.code, 0, "{:?}", ran.out);
        assert!(
            start.elapsed() >= Duration::from_millis(1500),
            "{:?}",
            start.elapsed()
        );
        holder.join().unwrap();

        // With the wait shortened, it gives up as case_locked.
        let mut cfg = config();
        cfg.write_wait = Duration::from_millis(300);
        state.serve_bridge(cfg);
        open(&state, &case);
        let holder = hold_gate(&state, Duration::from_secs(2));
        let ran = on(&case, &["mark", "clear", "--rows", &r]);
        assert_eq!(
            (ran.code, ran.out["error"]["code"].as_str()),
            (5, Some("case_locked")),
            "{:?}",
            ran.out
        );
        holder.join().unwrap();
        let row = on(&case, &["row", &r]);
        assert_eq!(row.out["data"]["mark"], "suspicious", "{:?}", row.out);
        let _ = oxl_app::cmd::case::case_close(&state);
    });
}

#[test]
fn a_second_instance_leaves_the_bridge_alone() {
    let _serial = serial();
    let d = oxl_fixtures::tempdir().unwrap();
    let first_case = fixture(&d.path().join("one"));
    let second_case = d.path().join("two.duckdb");
    oxl_fixtures::copy_case(&first_case, &second_case);
    let (_e1, first) = app();
    open(&first, &first_case);
    let owner = read_discovery(bridge_dir()).unwrap().unwrap();

    let (_e2, second) = app();
    open(&second, &second_case);
    assert_eq!(read_discovery(bridge_dir()).unwrap(), Some(owner.clone()));
    let status = oxl_app::bridge::bridge_status(&second);
    assert!(!status.serving);
    assert_eq!(status.port, None);
    // The first still serves its case.
    assert_eq!(on(&first_case, &["case", "info"]).code, 0);
    assert_eq!(activity(&first).len(), 1);
    assert!(activity(&second).is_empty());

    // The second closing leaves the first's file; the first's removes it.
    oxl_app::cmd::case::case_close(&second).unwrap();
    assert_eq!(read_discovery(bridge_dir()).unwrap(), Some(owner));
    oxl_app::cmd::case::case_close(&first).unwrap();
    assert_eq!(read_discovery(bridge_dir()).unwrap(), None);
}

#[test]
fn activity_records_each_request() {
    let _serial = serial();
    let d = oxl_fixtures::tempdir().unwrap();
    let case = fixture(d.path());
    let r = srv01_row(&case);
    let (events, state) = app();
    open(&state, &case);
    events.clear();
    let c = case.to_string_lossy().into_owned();
    assert_eq!(
        on(
            &case,
            &["--as", "agent:claude", "mark", "set", "--rows", &r]
        )
        .code,
        0
    );
    assert_eq!(on(&case, &["entry", "list"]).code, 0);
    assert_eq!(
        on(
            &case,
            &[
                "--as",
                "agent:claude",
                "tag",
                "add",
                "--rows",
                &r,
                "--tag",
                "exfil"
            ]
        )
        .code,
        4
    );
    let rows = activity(&state);
    let user = oxl_engine::Actor::from_os_user(
        &std::env::var(if cfg!(windows) { "USERNAME" } else { "USER" }).unwrap_or_default(),
    )
    .label();
    assert_eq!(
        rows.iter()
            .map(|a| (
                a.command.as_str(),
                a.actor.as_str(),
                a.agent,
                a.exit,
                a.wrote
            ))
            .collect::<Vec<_>>(),
        [
            ("mark set", "agent:claude", true, 0, true),
            ("entry list", user.as_str(), false, 0, false),
            ("tag add", "agent:claude", true, 4, false),
        ]
    );
    // A path with a space is quoted.
    let c = if c.contains(' ') {
        format!("\"{c}\"")
    } else {
        c
    };
    assert_eq!(
        rows[0].args,
        format!("--json --case {c} --as agent:claude mark set --rows {r}")
    );
    for a in &rows {
        assert!(oxl_engine::parse_utc_text(&a.at).is_some(), "{}", a.at);
        assert!(!a.at_shown.is_empty());
    }
    // Each was announced as it was logged.
    let announced: Vec<ActivityRow> = events
        .named("agent-activity")
        .into_iter()
        .map(|v| serde_json::from_value(v).unwrap())
        .collect();
    assert_eq!(announced, rows);
    let status = oxl_app::bridge::bridge_status(&state);
    assert_eq!(status.last_agent.as_deref(), Some("claude"));
    assert_eq!(status.agent_working.as_deref(), Some("claude"));
    // A limit below the length gives the newest.
    let last = oxl_app::activity::activity_list(&state, 1);
    assert_eq!(last, rows[2..]);

    // The log keeps the last 500: the 501st request drops the oldest.
    for _ in 0..497 {
        assert_eq!(on(&case, &["case", "info"]).code, 0);
    }
    let full = activity(&state);
    assert_eq!((full.len(), full[0].command.as_str()), (500, "mark set"));
    assert_eq!(on(&case, &["case", "info"]).code, 0);
    let all = oxl_app::activity::activity_list(&state, 10_000);
    assert_eq!(all.len(), 500);
    assert_eq!(all[0].command, "entry list");
    assert_eq!(all[499].command, "case info");
}

/// `at` on `zone`'s clock, to the second, as the engine renders a UTC time.
fn on_clock(at: &str, zone: &str) -> String {
    let second = &at[..19];
    triage_core::timestamp::zone::render_utc_text(&format!("{second}Z"), zone)
        .expect("a known zone")
        .local
}

/// A request is logged and announced before its exit code is sent: a
/// client that has its answer finds it in the log, with no wait, even when
/// the window is slow to take the announcement.
#[test]
fn a_request_is_logged_before_its_answer_ends() {
    let _serial = serial();
    let d = oxl_fixtures::tempdir().unwrap();
    let case = fixture(d.path());
    let (events, state) = app();
    open(&state, &case);
    events.clear();
    events.slow("agent-activity", Duration::from_millis(300));
    for i in 1..=5 {
        assert_eq!(on(&case, &["--as", "agent:claude", "case", "info"]).code, 0);
        assert_eq!(activity(&state).len(), i, "request {i} logged");
        assert_eq!(
            events.named("agent-activity").len(),
            i,
            "request {i} announced"
        );
    }
}

#[test]
fn activity_times_follow_the_display_zone() {
    const NY: &str = "America/New_York";
    let _serial = serial();
    let d = oxl_fixtures::tempdir().unwrap();
    let case = fixture(d.path());
    let (events, state) = app();
    open(&state, &case);
    oxl_app::cmd::case::display_zone_set(&state, "UTC").unwrap();
    events.clear();
    assert_eq!(on(&case, &["--as", "agent:claude", "case", "info"]).code, 0);
    let before = activity(&state);
    assert_eq!(before.len(), 1);
    assert_eq!(before[0].at_shown, on_clock(&before[0].at, "UTC"));

    // The analyst moves the display zone: rows listed since are shown on its
    // clock, though they were logged before it moved.
    oxl_app::cmd::case::display_zone_set(&state, NY).unwrap();
    let listed = activity(&state);
    assert_eq!(listed[0].at, before[0].at);
    assert_eq!(listed[0].at_shown, on_clock(&listed[0].at, NY));
    assert_ne!(listed[0].at_shown, before[0].at_shown);

    // The first request after the move is announced on the new clock too.
    assert_eq!(on(&case, &["--as", "agent:claude", "case", "info"]).code, 0);
    let announced: Vec<ActivityRow> = events
        .named("agent-activity")
        .into_iter()
        .map(|v| serde_json::from_value(v).unwrap())
        .collect();
    assert_eq!(announced.len(), 2);
    assert_eq!(announced[0].at_shown, on_clock(&announced[0].at, "UTC"));
    assert_eq!(announced[1].at_shown, on_clock(&announced[1].at, NY));
    assert_eq!(activity(&state)[1], announced[1]);
}

/// `oxidelens --json --case <case> <args>`, run as a process; the discovery
/// directory reaches it through the environment this binary set
/// (`bridge_dir`).
fn exe_on(case: &Path, args: &[&str]) -> Ran {
    let out = std::process::Command::new(oxidelens_exe())
        .arg("--json")
        .arg("--case")
        .arg(case)
        .args(args)
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    Ran {
        code: out.status.code().unwrap(),
        out: serde_json::from_str(&text)
            .unwrap_or_else(|e| panic!("stdout is not one JSON document ({e}): {text}")),
        err: String::from_utf8(out.stderr).unwrap(),
    }
}

#[test]
fn the_built_binary_is_served_by_the_app() {
    let _serial = serial();
    let exe = oxidelens_exe();
    assert!(exe.is_file());
    let d = oxl_fixtures::tempdir().unwrap();
    let case = fixture(d.path());
    let r = srv01_row(&case);
    let (events, state) = app();
    open(&state, &case);
    events.clear();

    // A read: the same envelope as the in-process client gets.
    let read = exe_on(&case, &["entry", "list"]);
    assert_eq!(read.code, 0, "{:?} {}", read.out, read.err);
    assert_eq!(
        unwrapped(&read.out),
        unwrapped(&on(&case, &["entry", "list"]).out)
    );
    // A write: the window hears of it.
    let write = exe_on(
        &case,
        &["--as", "agent:claude", "mark", "set", "--rows", &r],
    );
    assert_eq!(write.code, 0, "{:?} {}", write.out, write.err);
    assert_eq!(
        events.named("case-changed"),
        [json!({ "kinds": ["marks", "review"], "generation": state.generation() })]
    );
    // A bridge-refused command: exit 4, nothing made.
    let compacted = d.path().join("compact.duckdb");
    let refused = exe_on(&case, &["case", "compact", &compacted.to_string_lossy()]);
    assert_eq!(
        (refused.code, refused.out["error"]["code"].as_str()),
        (4, Some("refused")),
        "{:?}",
        refused.out
    );
    assert_eq!(
        message(&refused.out),
        format!("refused: case compact {APP_CLOSED_ONLY}")
    );
    assert!(!compacted.exists());
    // Each went over the bridge.
    assert_eq!(
        activity(&state)
            .iter()
            .map(|a| (a.command.as_str(), a.exit, a.wrote))
            .collect::<Vec<_>>(),
        [
            ("entry list", 0, false),
            ("entry list", 0, false),
            ("mark set", 0, true),
            ("case compact", 4, false)
        ]
    );
}
