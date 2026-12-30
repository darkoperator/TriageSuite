//! The CLI's side of the bridge (ruling S3): when it forwards, what it
//! sends, when it goes direct; and the held-case dispatch the app runs a
//! forwarded command through (`run_with` with `CaseAccess::Held`).
//!
//! A fake bridge here is a TcpListener on 127.0.0.1 that the test controls;
//! no test depends on a running app. Discovery lives in a temporary
//! directory: `LOCALAPPDATA` on Windows, `OXIDELENS_BRIDGE_DIR` on Unix.

mod common;

use assert_cmd::Command;
use oxl_cli::bridge::{
    read_request, write_discovery, write_frame, Discovery, Request, DISCOVERY_FILE, ERR, EXIT, OUT,
    VERSION,
};
use oxl_cli::{CaseAccess, HeldCase};
use oxl_engine::Case;
use serde_json::Value;
use std::io::{BufReader, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

const TOKEN: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
const STALE_NOTE: &str = "note: the app's bridge file is stale; opening the case directly";

/// A home for the discovery file and the binary's environment pointing at
/// it.
struct Home {
    root: oxl_fixtures::TempDir,
}

impl Home {
    fn new() -> Home {
        Home {
            root: oxl_fixtures::tempdir().unwrap(),
        }
    }

    /// Where the binary looks, given `cmd`'s environment.
    fn dir(&self) -> PathBuf {
        self.root.path().join("OxideLens")
    }

    fn cmd(&self) -> Command {
        let mut cmd = Command::cargo_bin("oxidelens").unwrap();
        cmd.env_remove("OXIDELENS_CASE")
            .env_remove("OXIDELENS_ACTOR")
            .env("LOCALAPPDATA", self.root.path())
            .env("OXIDELENS_BRIDGE_DIR", self.dir());
        cmd
    }

    fn publish(&self, case: &Path, port: u16, pid: u32) -> Discovery {
        let d = Discovery {
            port,
            token: TOKEN.to_string(),
            case: std::fs::canonicalize(case).unwrap(),
            pid,
            version: VERSION.to_string(),
            started: "2026-12-06T10:00:00Z".to_string(),
        };
        write_discovery(&self.dir(), &d).unwrap();
        d
    }
}

/// A real case, made directly (no discovery yet).
fn real_case(dir: &Path) -> PathBuf {
    let p = dir.join("real.case.duckdb");
    let (code, _) = common::ox(&["case", "new", p.to_str().unwrap(), "--name", "IR-1"]);
    assert_eq!(code, 0);
    p
}

/// A bridge that answers one request with `answer` and hands the request
/// it read to the test.
fn fake_bridge(answer: Vec<(u8, Vec<u8>)>) -> (u16, mpsc::Receiver<Request>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut r = BufReader::new(stream.try_clone().unwrap());
        let req = read_request(&mut r, TOKEN).unwrap();
        tx.send(req).unwrap();
        // A client that stopped reading (its own write failed) closes the
        // connection; the rest of the answer then has nobody to go to.
        let mut w = stream;
        for (kind, bytes) in answer {
            if write_frame(&mut w, kind, &bytes).is_err() {
                return;
            }
        }
        let _ = w.flush();
    });
    (port, rx)
}

fn ok_answer() -> Vec<(u8, Vec<u8>)> {
    vec![
        (
            OUT,
            b"{\"ok\":true,\"command\":\"x\",\"data\":{},\"truncated\":false}\n".to_vec(),
        ),
        (EXIT, vec![0]),
    ]
}

/// A listener that must never be connected to.
fn silent_listener() -> (TcpListener, u16) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    (listener, port)
}

fn assert_never_connected(listener: &TcpListener) {
    match listener.accept() {
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
        other => panic!("the client connected: {other:?}"),
    }
}

fn same_file(a: &Path, b: &Path) -> bool {
    std::fs::canonicalize(a).unwrap() == std::fs::canonicalize(b).unwrap()
}

fn json(stdout: &[u8]) -> Value {
    serde_json::from_slice(stdout)
        .unwrap_or_else(|e| panic!("not JSON ({e}): {}", String::from_utf8_lossy(stdout)))
}

#[test]
fn a_stale_discovery_goes_direct() {
    let home = Home::new();
    let work = oxl_fixtures::tempdir().unwrap();
    let case = real_case(work.path());
    // A port nothing listens on; the pid is a live one (this test's), so
    // the refused port alone makes the file stale.
    let port = {
        let l = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        l.local_addr().unwrap().port()
    };
    home.publish(&case, port, std::process::id());
    let before = std::fs::read(home.dir().join(DISCOVERY_FILE)).unwrap();

    let out = home
        .cmd()
        .args(["--json", "--case", case.to_str().unwrap(), "case", "info"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let v = json(&out.stdout);
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["command"], "case info");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains(STALE_NOTE), "stderr: {stderr}");
    assert_eq!(
        std::fs::read(home.dir().join(DISCOVERY_FILE)).unwrap(),
        before,
        "the discovery file is left alone"
    );
}

#[test]
fn another_case_goes_direct() {
    let home = Home::new();
    let work = oxl_fixtures::tempdir().unwrap();
    let case = real_case(work.path());
    let other = work.path().join("other.case.duckdb");
    std::fs::write(&other, b"").unwrap();
    let (listener, port) = silent_listener();
    home.publish(&other, port, std::process::id());

    let out = home
        .cmd()
        .args(["--json", "--case", case.to_str().unwrap(), "case", "info"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(json(&out.stdout)["ok"], true);
    assert!(
        out.stderr.is_empty(),
        "no note: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_never_connected(&listener);
}

#[test]
fn never_forwarded_commands_stay_local() {
    let home = Home::new();
    let work = oxl_fixtures::tempdir().unwrap();
    let case = work.path().join("held.case.duckdb");
    std::fs::write(&case, b"").unwrap();
    let (listener, port) = silent_listener();
    home.publish(&case, port, std::process::id());

    for args in [
        vec!["capabilities"],
        vec!["--help"],
        vec!["case", "--help"],
        vec!["no-such-command"],
        vec!["--version"],
    ] {
        let out = home
            .cmd()
            .args(["--json", "--case", case.to_str().unwrap()])
            .args(&args)
            .output()
            .unwrap();
        let v = json(&out.stdout);
        assert!(v["command"].is_string(), "{args:?}: {v}");
        assert_never_connected(&listener);
    }
}

#[test]
fn the_answer_is_passed_through() {
    let home = Home::new();
    let work = oxl_fixtures::tempdir().unwrap();
    let case = work.path().join("held.case.duckdb");
    std::fs::write(&case, b"").unwrap();
    let (port, rx) = fake_bridge(vec![
        (OUT, b"from the app\n".to_vec()),
        (ERR, b"a warning\n".to_vec()),
        (EXIT, vec![4]),
    ]);
    home.publish(&case, port, std::process::id());

    let out = home
        .cmd()
        .args(["--case", case.to_str().unwrap(), "case", "info"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(4));
    assert_eq!(out.stdout, b"from the app\n");
    assert_eq!(out.stderr, b"a warning\n");
    let req = rx.recv().unwrap();
    assert_eq!(req.version, VERSION);
    assert_eq!(&req.args[req.args.len() - 2..], ["case", "info"]);
}

#[test]
fn a_bridge_that_closes_without_answer_is_an_error_not_a_direct_run() {
    let home = Home::new();
    let work = oxl_fixtures::tempdir().unwrap();
    // A real case: run directly, `case info` would succeed.
    let case = real_case(work.path());
    let (port, rx) = fake_bridge(Vec::new());
    home.publish(&case, port, std::process::id());

    let out = home
        .cmd()
        .args(["--json", "--case", case.to_str().unwrap(), "case", "info"])
        .output()
        .unwrap();
    rx.recv().unwrap();
    let v = json(&out.stdout);
    assert_eq!(v["ok"], false, "{v}");
    assert_eq!(v["error"]["code"], "io");
    assert_eq!(out.status.code(), Some(10));
    assert!(!String::from_utf8_lossy(&out.stderr).contains(STALE_NOTE));
}

#[test]
fn forwarded_args_are_absolute() {
    let home = Home::new();
    let work = oxl_fixtures::tempdir().unwrap();
    std::fs::write(work.path().join("rel.duckdb"), b"").unwrap();
    let case = work.path().join("rel.duckdb");

    // `--case rel` with a positional path to write.
    let (port, rx) = fake_bridge(ok_answer());
    home.publish(&case, port, std::process::id());
    let out = home
        .cmd()
        .current_dir(work.path())
        .args([
            "--json",
            "--case",
            "rel.duckdb",
            "export",
            "timeline",
            "rel.csv",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let req = rx.recv().unwrap();
    assert!(same_file(&req.cwd, work.path()));
    let at = req.args.iter().position(|a| a == "--case").unwrap();
    let sent_case = Path::new(&req.args[at + 1]);
    assert!(
        sent_case.is_absolute() && same_file(sent_case, &case),
        "{:?}",
        req.args
    );
    let csv = Path::new(req.args.last().unwrap());
    assert!(csv.is_absolute(), "{:?}", req.args);
    assert_eq!(csv.file_name().unwrap(), "rel.csv");
    assert!(same_file(csv.parent().unwrap(), work.path()));

    // `--case=rel`, and an `@file` argument.
    let (port, rx) = fake_bridge(ok_answer());
    home.publish(&case, port, std::process::id());
    let out = home
        .cmd()
        .current_dir(work.path())
        .args([
            "--case=rel.duckdb",
            "rows",
            "evtx",
            "--filter",
            "@f.json",
            "--search",
            "@not-a-file",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let req = rx.recv().unwrap();
    let case_arg = req.args.iter().find(|a| a.starts_with("--case=")).unwrap();
    assert!(same_file(Path::new(&case_arg["--case=".len()..]), &case));
    let filter = &req.args[req.args.iter().position(|a| a == "--filter").unwrap() + 1];
    let filter = Path::new(filter.strip_prefix('@').unwrap());
    assert!(filter.is_absolute() && filter.file_name().unwrap() == "f.json");
    // `--search` takes no file: its text is sent as written.
    assert!(
        req.args.iter().any(|a| a == "@not-a-file"),
        "{:?}",
        req.args
    );

    // The case named by OXIDELENS_CASE, relative to the CLI's directory.
    let (port, rx) = fake_bridge(ok_answer());
    home.publish(&case, port, std::process::id());
    let out = home
        .cmd()
        .current_dir(work.path())
        .env("OXIDELENS_CASE", "rel.duckdb")
        .args(["case", "info"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let req = rx.recv().unwrap();
    let case_arg = req.args.iter().find(|a| a.starts_with("--case=")).unwrap();
    assert!(same_file(Path::new(&case_arg["--case=".len()..]), &case));
    assert!(Path::new(&req.env["OXIDELENS_CASE"]).is_absolute());
}

#[test]
fn only_oxidelens_env_is_sent() {
    let home = Home::new();
    let work = oxl_fixtures::tempdir().unwrap();
    let case = work.path().join("held.case.duckdb");
    std::fs::write(&case, b"").unwrap();
    let (port, rx) = fake_bridge(ok_answer());
    home.publish(&case, port, std::process::id());

    let out = home
        .cmd()
        .env("OXIDELENS_ACTOR", "agent:claude")
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("NOT_OXIDELENS_SECRET", "x")
        .args(["--case", case.to_str().unwrap(), "case", "info"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let req = rx.recv().unwrap();
    assert_eq!(
        req.env.get("OXIDELENS_ACTOR").map(String::as_str),
        Some("agent:claude")
    );
    assert!(!req.env.contains_key("PATH"));
    assert!(
        req.env.keys().all(|k| k.starts_with("OXIDELENS_")),
        "{:?}",
        req.env
    );
    // The actor the environment gave is written out, so the app need not
    // read any environment to know it.
    assert!(
        req.args.iter().any(|a| a == "--as=agent:claude"),
        "{:?}",
        req.args
    );
}

// ---- the held-case dispatch (what the app runs) ----

/// A held case over a real case file, recording each call.
struct FakeHeld {
    path: PathBuf,
    case: Mutex<Case>,
    calls: Mutex<Vec<String>>,
    /// When set, `sql` sets the query's cancel flag this long after the
    /// query starts, as the app does at its time limit or on close.
    cancel_after: Option<Duration>,
}

impl HeldCase for FakeHeld {
    fn case_path(&self) -> &Path {
        &self.path
    }
    fn read(
        &self,
        work: &mut dyn FnMut(&Case) -> oxl_engine::Result<()>,
    ) -> oxl_engine::Result<()> {
        self.calls.lock().unwrap().push("read".into());
        work(&self.case.lock().unwrap())
    }
    fn write(
        &self,
        kinds: &[&str],
        work: &mut dyn FnMut(&mut Case) -> oxl_engine::Result<()>,
    ) -> oxl_engine::Result<()> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("write {}", kinds.join(",")));
        work(&mut self.case.lock().unwrap())
    }
    fn sql(
        &self,
        work: &mut dyn FnMut(&Case, &Arc<AtomicBool>) -> oxl_engine::Result<()>,
    ) -> oxl_engine::Result<()> {
        self.calls.lock().unwrap().push("sql".into());
        let cancel = Arc::new(AtomicBool::new(false));
        if let Some(after) = self.cancel_after {
            let flag = cancel.clone();
            std::thread::spawn(move || {
                std::thread::sleep(after);
                flag.store(true, Ordering::SeqCst);
            });
        }
        work(&self.case.lock().unwrap(), &cancel)
    }
}

fn held(dir: &Path) -> Arc<FakeHeld> {
    let path = real_case(dir);
    let case = Case::open(&path).unwrap();
    Arc::new(FakeHeld {
        path: std::fs::canonicalize(&path).unwrap(),
        case: Mutex::new(case),
        calls: Mutex::new(Vec::new()),
        cancel_after: None,
    })
}

fn run_held(fake: &Arc<FakeHeld>, args: &[&str]) -> (i32, Value, Vec<String>) {
    fake.calls.lock().unwrap().clear();
    let mut argv = vec!["oxidelens".to_string(), "--json".to_string()];
    argv.extend(args.iter().map(|a| a.to_string()));
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = oxl_cli::run_with(
        argv.into_iter().map(Into::into),
        &mut out,
        &mut err,
        CaseAccess::Held(fake.clone()),
    );
    let calls = fake.calls.lock().unwrap().clone();
    (code, json(&out), calls)
}

#[test]
fn a_held_case_serves_reads_writes_and_sql() {
    let work = oxl_fixtures::tempdir().unwrap();
    let fake = held(work.path());
    let p = fake.path.to_str().unwrap().to_string();

    let (code, v, calls) = run_held(&fake, &["--case", &p, "case", "info"]);
    assert_eq!((code, &v["ok"]), (0, &Value::Bool(true)), "{v}");
    assert_eq!(calls, ["read"]);

    let (code, v, calls) = run_held(
        &fake,
        &[
            "--case",
            &p,
            "--as",
            "analyst:tester",
            "entry",
            "add",
            "--title",
            "seen",
        ],
    );
    assert_eq!(code, 0, "{v}");
    assert_eq!(calls, ["write entries,review"]);

    let (code, v, calls) = run_held(&fake, &["--case", &p, "query", "SELECT 42 AS answer"]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(calls, ["sql"]);
}

#[test]
fn a_held_case_refuses_the_bridge_refused_commands() {
    let work = oxl_fixtures::tempdir().unwrap();
    let fake = held(work.path());
    let p = fake.path.to_str().unwrap().to_string();
    let elsewhere = work.path().join("new.case.duckdb");
    let run = work.path().join("run");
    for args in [
        vec!["case", "new", elsewhere.to_str().unwrap(), "--name", "x"],
        vec!["case", "compact", elsewhere.to_str().unwrap()],
        vec!["load", "run", run.to_str().unwrap()],
        vec!["load", "file", run.to_str().unwrap()],
        vec!["load", "trace", run.to_str().unwrap()],
        vec!["source", "remove", "1"],
    ] {
        let mut full = vec!["--case", p.as_str()];
        full.extend(&args);
        let (code, v, calls) = run_held(&fake, &full);
        assert_eq!(code, 4, "{args:?}: {v}");
        assert_eq!(v["error"]["code"], "refused");
        let message = common::inner(&v["error"]["untrusted"])["message"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(
            message.contains("runs only with the app closed: close the case in the window first"),
            "{message}"
        );
        assert!(calls.is_empty(), "{args:?} touched the case: {calls:?}");
        assert!(!elsewhere.exists());
    }
    // Each is a command path the CLI has.
    let known = oxl_cli::command_paths();
    for path in oxl_cli::BRIDGE_REFUSED {
        assert!(known.iter().any(|k| k == path), "{path}");
    }
}

#[test]
fn a_held_case_never_runs_a_command_for_another_case() {
    let work = oxl_fixtures::tempdir().unwrap();
    let fake = held(work.path());
    let other = work.path().join("other.case.duckdb");
    let (code, _) = common::ox(&["case", "new", other.to_str().unwrap(), "--name", "B"]);
    assert_eq!(code, 0);
    for case in [other.to_str().unwrap(), "real.case.duckdb"] {
        let (code, v, calls) = run_held(&fake, &["--case", case, "entry", "add", "--title", "x"]);
        assert_eq!(
            (code, &v["error"]["code"]),
            (4, &Value::from("refused")),
            "{v}"
        );
        assert!(calls.is_empty(), "{calls:?}");
    }
    // No case named at all: refused too, never the held one by default.
    let (code, v, calls) = run_held(&fake, &["case", "info"]);
    assert_ne!(code, 0, "{v}");
    assert!(calls.is_empty());
}

#[test]
fn a_held_case_reads_no_environment() {
    // The app's own OXIDELENS_CASE must not name the case a request runs on.
    let work = oxl_fixtures::tempdir().unwrap();
    let fake = held(work.path());
    // Tests in this binary that run with no case set name theirs with
    // --case, which wins over the environment, or expect a refusal.
    std::env::set_var("OXIDELENS_CASE", &fake.path);
    let (code, v, calls) = run_held(&fake, &["case", "info"]);
    std::env::remove_var("OXIDELENS_CASE");
    assert_eq!(v["error"]["code"], "invalid", "{v}");
    assert_eq!(code, 2);
    assert!(calls.is_empty());
}

#[test]
fn every_read_command_runs_through_case_access() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src")
        .join("cmd");
    let mut offenders = Vec::new();
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        if path.file_name().unwrap() == "mod.rs" || path.extension().unwrap_or_default() != "rs" {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        for (n, line) in text.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            for banned in [
                "Case::open",
                "open_read_only",
                "case_path()",
                "open_case()",
                "read_case()",
            ] {
                if code.contains(banned) {
                    offenders.push(format!("{}:{}: {}", path.display(), n + 1, line.trim()));
                }
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "opens outside CaseAccess:\n{}",
        offenders.join("\n")
    );
}

/// A port that takes the connection but is no app (another program reused
/// it, or the app died mid-request): the command fails naming the bridge,
/// and never runs direct, since the app may have run it (ruling R7-1).
fn assert_bridge_did_not_answer(answer: fn(std::net::TcpStream)) {
    let home = Home::new();
    let work = oxl_fixtures::tempdir().unwrap();
    // A real case: run direct, `case info` would succeed.
    let case = real_case(work.path());
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        if let Ok((stream, _)) = listener.accept() {
            answer(stream);
        }
    });
    home.publish(&case, port, std::process::id());

    let started = Instant::now();
    let out = home
        .cmd()
        .args(["--json", "--case", case.to_str().unwrap(), "case", "info"])
        .output()
        .unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(60),
        "the client hung"
    );
    assert_eq!(out.status.code(), Some(10), "exit 10, the code of io");
    let v = json(&out.stdout);
    assert_eq!(
        (&v["ok"], &v["error"]["code"]),
        (&Value::Bool(false), &Value::from("io")),
        "{v}"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(&format!("error: io: the app's bridge at 127.0.0.1:{port} did not answer; if the app is closed, delete")),
        "stderr: {stderr}"
    );
    assert!(
        stderr.contains(DISCOVERY_FILE),
        "stderr names the file: {stderr}"
    );
    assert!(!stderr.contains(STALE_NOTE), "not stale: {stderr}");
    assert!(
        home.dir().join(DISCOVERY_FILE).exists(),
        "the file is left alone"
    );
}

#[test]
fn a_port_that_accepts_and_closes_is_an_error_not_direct() {
    assert_bridge_did_not_answer(drop);
}

#[test]
fn a_port_that_answers_garbage_is_an_error_not_direct() {
    assert_bridge_did_not_answer(|mut stream| {
        let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n");
        let _ = stream.flush();
        // Long enough for the client to read it before the close.
        std::thread::sleep(Duration::from_millis(500));
    });
}

/// RUNAWAY from the engine's SQL tests: billions of row pairs and no row
/// out, so it runs for minutes unless stopped.
const RUNAWAY: &str =
    "select a.range from range(300000) a, range(300000) b where a.range * b.range = -1";

#[test]
fn a_held_query_is_stopped_by_the_app_cancel_flag() {
    let work = oxl_fixtures::tempdir().unwrap();
    let path = real_case(work.path());
    let fake = Arc::new(FakeHeld {
        path: std::fs::canonicalize(&path).unwrap(),
        case: Mutex::new(Case::open(&path).unwrap()),
        calls: Mutex::new(Vec::new()),
        cancel_after: Some(Duration::from_millis(300)),
    });
    let p = fake.path.to_str().unwrap().to_string();
    let (code, v, _) = run_held(
        &fake,
        &[
            "--case",
            &p,
            "--as",
            "analyst:tester",
            "notebook",
            "add",
            "--title",
            "slow",
            "--sql",
            RUNAWAY,
        ],
    );
    assert_eq!(code, 0, "{v}");
    let key = v["data"]["key"].as_str().unwrap().to_string();
    for args in [
        vec!["--case", p.as_str(), "query", RUNAWAY, "--timeout", "600"],
        vec![
            "--case",
            p.as_str(),
            "notebook",
            "run",
            key.as_str(),
            "--timeout",
            "600",
        ],
    ] {
        let started = Instant::now();
        let (code, v, calls) = run_held(&fake, &args);
        assert!(started.elapsed() < Duration::from_secs(60), "not stopped");
        assert_eq!(calls.last().map(String::as_str), Some("sql"), "{args:?}");
        assert_eq!(
            (code, &v["error"]["code"]),
            (2, &Value::from("invalid")),
            "{v}"
        );
        let message = common::inner(&v["error"]["untrusted"])["message"].to_string();
        assert!(message.contains("cancelled"), "{message}");
    }
}

/// A stdout that fails with `NotConnected`, the error kind a refused connect
/// also has.
struct NotConnectedOut;
impl Write for NotConnectedOut {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::ErrorKind::NotConnected.into())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The app answered and this process could not write the answer out: an
/// error, and never a second, direct run of the command, whatever error
/// kind the local writer gave (review F5). Run in process, with this test
/// binary's own discovery home: the other tests here pass theirs to the
/// binary they start, or never read one.
#[test]
fn a_local_write_failure_never_runs_the_command_again() {
    let home = Home::new();
    let work = oxl_fixtures::tempdir().unwrap();
    let case = real_case(work.path());
    let (port, rx) = fake_bridge(ok_answer());
    home.publish(&case, port, std::process::id());
    let saved = std::env::var_os("LOCALAPPDATA");
    std::env::set_var("LOCALAPPDATA", home.root.path());
    std::env::set_var("OXIDELENS_BRIDGE_DIR", home.dir());

    let argv = [
        "oxidelens",
        "--json",
        "--case",
        case.to_str().unwrap(),
        "--as",
        "analyst:tester",
        "entry",
        "add",
        "--title",
        "forwarded once",
    ];
    let mut err = Vec::new();
    let code = oxl_cli::run_or_forward(argv.iter().map(Into::into), &mut NotConnectedOut, &mut err);
    std::env::remove_var("OXIDELENS_BRIDGE_DIR");
    match saved {
        Some(v) => std::env::set_var("LOCALAPPDATA", v),
        None => std::env::remove_var("LOCALAPPDATA"),
    }
    let req = rx.recv().unwrap();
    assert_eq!(
        &req.args[req.args.len() - 4..],
        ["entry", "add", "--title", "forwarded once"]
    );
    assert_eq!(code, 10, "exit 10, the code of io");
    let err = String::from_utf8_lossy(&err);
    assert!(
        err.contains("the app's answer could not be written here"),
        "{err}"
    );
    assert!(!err.contains(STALE_NOTE), "{err}");
    // Had the command run direct after the app's answer, the entry would be
    // in the case now.
    let (code, v) = common::ox(&["--case", case.to_str().unwrap(), "entry", "list"]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["count"], 0, "the command ran again: {v}");
}
