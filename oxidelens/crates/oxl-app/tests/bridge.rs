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

use common::{serial, within, Recorder};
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

/// The JSON between the wrapper lines of an `untrusted` string.
fn inner(text: &str) -> Value {
    let lines: Vec<&str> = text.lines().collect();
    assert!(lines[0].starts_with("<untrusted_data boundary="), "{text}");
    assert!(lines[lines.len() - 1].starts_with("</untrusted_data boundary="));
    serde_json::from_str(&lines[1..lines.len() - 1].join("\n")).unwrap()
}

/// The error message an envelope carries (inside its wrapper).
fn message(v: &Value) -> String {
    inner(v["error"]["untrusted"].as_str().unwrap())["message"]
        .as_str()
        .unwrap()
        .to_string()
}

/// `v` with each wrapper replaced by the JSON inside it (the boundary is
/// fresh per call either way) and each `*_at` time (and its `_shown` text) by a placeholder (a
/// change made at another moment).
fn normal(v: &Value) -> Value {
    match v {
        Value::String(s) if s.starts_with("<untrusted_data boundary=") => {
            json!({ "wrapped": normal(&inner(s)) })
        }
        Value::Array(items) => Value::Array(items.iter().map(normal).collect()),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| {
                    let v = if (k.ends_with("_at") || k.ends_with("_at_shown")) && v.is_string() {
                        json!("<time>")
                    } else {
                        normal(v)
                    };
                    (k.clone(), v)
                })
                .collect(),
        ),
        other => other.clone(),
    }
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
    let d = tempfile::tempdir().unwrap();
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
    let d = tempfile::tempdir().unwrap();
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
            (over.code, normal(&over.out)),
            (direct.code, normal(&direct.out)),
            "{args:?}"
        );
    }
}

#[test]
fn every_ownership_outcome_matches() {
    let _serial = serial();
    let d = tempfile::tempdir().unwrap();
    let held = fixture(&d.path().join("held"));
    // The analyst's own mark and notebook query, for the agent to meet.
    let r = srv01_row(&held);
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
    // The same case twice: one the app holds, one run direct.
    let direct = d.path().join("direct.duckdb");
    std::fs::copy(&held, &direct).unwrap();

    let (_events, state) = app();
    open(&state, &held);
    let agent = ["--as", "agent:claude"];
    let cases: Vec<(Vec<&str>, i32)> = vec![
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
        // The analyst's reviewed entry: a proposal, exit 0.
        (
            vec![
                "entry",
                "edit",
                "1",
                "--title",
                oxl_fixtures::PROPOSED_ENTRY_TITLE,
            ],
            0,
        ),
    ];
    for (args, code) in &cases {
        let mut full = agent.to_vec();
        full.extend_from_slice(args);
        let over = on(&held, &full);
        let here = on(&direct, &full);
        assert_eq!(over.code, *code, "{args:?}: {:?}", over.out);
        assert_eq!(
            (over.code, normal(&over.out)),
            (here.code, normal(&here.out)),
            "{args:?}"
        );
    }
    assert_eq!(activity(&state).len(), cases.len(), "each was forwarded");
    // What the outcomes are, on the forwarded side.
    let refused = on(
        &held,
        &["--as", "agent:claude", "mark", "clear", "--rows", &r],
    );
    assert_eq!(refused.out["data"]["not_done"], 1, "{:?}", refused.out);
    let proposal = on(
        &held,
        &["--as", "agent:claude", "entry", "edit", "1", "--title", "y"],
    );
    let data = &proposal.out["data"];
    assert_eq!(data["applied"], false, "{data}");
    assert!(data.to_string().contains("proposal"), "{data}");
}

#[test]
fn a_forwarded_write_refreshes() {
    let _serial = serial();
    let d = tempfile::tempdir().unwrap();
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
        [json!({ "kinds": ["marks"], "generation": state.generation() })]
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

#[test]
fn refused_commands_are_refused_over_the_bridge() {
    let _serial = serial();
    let d = tempfile::tempdir().unwrap();
    let case = fixture(d.path());
    let run = oxl_fixtures::two_hosts(&d.path().join("again"));
    let loose = d.path().join("loose");
    std::fs::create_dir_all(&loose).unwrap();
    let fw = oxl_fixtures::loose_fw_csv(&loose);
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
fn closed_unanswered(mut s: TcpStream, limit: Duration) -> bool {
    s.set_read_timeout(Some(limit)).unwrap();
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

fn connect(d: &Discovery) -> TcpStream {
    TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], d.port))).unwrap()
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
    let d = tempfile::tempdir().unwrap();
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
    let mut s = connect(&disc);
    let wrong = "0".repeat(64);
    assert_ne!(wrong, disc.token);
    write_request(
        &mut s,
        &wrong,
        &request(oxl_cli::bridge::VERSION, mark.clone()),
    )
    .unwrap();
    assert!(closed_unanswered(s, limit), "wrong token");

    // A token line of 10 MB.
    let mut s = connect(&disc);
    let _ = s.write_all(&vec![b'a'; 10 << 20]);
    assert!(closed_unanswered(s, limit), "10 MB token line");

    // The right token, then a request line over 1 MiB.
    let mut s = connect(&disc);
    let mut long = format!("{}\n", disc.token).into_bytes();
    long.extend(std::iter::repeat_n(
        b'x',
        oxl_cli::bridge::MAX_REQUEST_LINE + 16,
    ));
    long.push(b'\n');
    let _ = s.write_all(&long);
    assert!(closed_unanswered(s, limit), "request line over 1 MiB");

    // The right token, then invalid JSON.
    let mut s = connect(&disc);
    s.write_all(format!("{}\n{{\"version\": 1,\n", disc.token).as_bytes())
        .unwrap();
    assert!(closed_unanswered(s, limit), "invalid JSON");

    // Silence past HANDSHAKE.
    let start = Instant::now();
    let s = connect(&disc);
    assert!(closed_unanswered(s, limit), "silence");
    let took = start.elapsed();
    assert!(
        took >= Duration::from_millis(2500) && took < Duration::from_secs(8),
        "a silent connection was closed after {took:?}"
    );

    // A version mismatch is answered, and runs nothing.
    let mut s = connect(&disc);
    write_request(&mut s, &disc.token, &request("0.0.0-other", mark.clone())).unwrap();
    s.set_read_timeout(Some(limit)).unwrap();
    let mut answer = Vec::new();
    let mut code = None;
    while let Some((kind, bytes)) = read_frame(&mut s).unwrap() {
        match kind {
            OUT => answer.extend(bytes),
            EXIT => code = Some(bytes[0]),
            _ => {}
        }
    }
    assert_eq!(code, Some(4));
    let v: Value = serde_json::from_slice(&answer).unwrap();
    assert_eq!(v["error"]["code"], "refused", "{v}");
    assert_eq!(
        message(&v),
        format!(
            "refused: this oxidelens is 0.0.0-other and the app is {}; use the app's own binary",
            oxl_cli::bridge::VERSION
        )
    );

    // Eight silent connections wait; a ninth is closed at once.
    let waiting: Vec<TcpStream> = (0..8).map(|_| connect(&disc)).collect();
    wait_until(limit, "eight connections waiting", || {
        state.bridge_load().is_some_and(|(_, queued)| queued == 8)
    });
    let start = Instant::now();
    let ninth = connect(&disc);
    assert!(closed_unanswered(ninth, limit), "a ninth connection");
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
    let d = tempfile::tempdir().unwrap();
    let case = fixture(d.path());
    let r = srv01_row(&case);
    let (_events, state) = app();
    open(&state, &case);
    within(Duration::from_secs(60), move || {
        let slow = {
            let case = case.clone();
            std::thread::spawn(move || on(&case, &["query", RUNAWAY, "--timeout", "600"]))
        };
        wait_until(Duration::from_secs(10), "the query running", || {
            state.bridge_load().is_some_and(|(running, _)| running)
        });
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
    let d = tempfile::tempdir().unwrap();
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
    let d = tempfile::tempdir().unwrap();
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
    let d = tempfile::tempdir().unwrap();
    let first_case = fixture(&d.path().join("one"));
    let second_case = d.path().join("two.duckdb");
    std::fs::copy(&first_case, &second_case).unwrap();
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
    let d = tempfile::tempdir().unwrap();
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
