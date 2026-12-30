//! Helpers shared by the app's integration tests: an app state with no
//! window, an emitter that records every event, and a case with the
//! two-host run loaded through the app's own commands.

// Each test file compiles this module on its own and uses only some of it.
#![allow(dead_code)]

use oxl_app::events::EventSink;
use oxl_app::settings::SettingsStore;
use oxl_app::state::AppState;
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

/// Records every event the app sends, in order.
#[derive(Default)]
pub struct Recorder {
    events: Mutex<Vec<(String, Value)>>,
    /// An event to hold before recording, and for how long: a slow window,
    /// for a test of what is sent before what.
    slow: Mutex<Option<(String, Duration)>>,
}

impl EventSink for Recorder {
    fn emit(&self, event: &str, payload: Value) {
        let slow = self.slow.lock().unwrap().clone();
        if let Some((name, pause)) = slow {
            if name == event {
                std::thread::sleep(pause);
            }
        }
        self.events
            .lock()
            .unwrap()
            .push((event.to_string(), payload));
    }
}

impl Recorder {
    pub fn events(&self) -> Vec<(String, Value)> {
        self.events.lock().unwrap().clone()
    }

    /// The payloads of every `event`, in order.
    pub fn named(&self, event: &str) -> Vec<Value> {
        self.events()
            .into_iter()
            .filter(|(name, _)| name == event)
            .map(|(_, payload)| payload)
            .collect()
    }

    /// The names of every event, in order.
    pub fn names(&self) -> Vec<String> {
        self.events().into_iter().map(|(name, _)| name).collect()
    }

    /// Hold each `event` for `pause` before recording it.
    pub fn slow(&self, event: &str, pause: Duration) {
        *self.slow.lock().unwrap() = Some((event.to_string(), pause));
    }

    pub fn clear(&self) {
        self.events.lock().unwrap().clear();
    }
}

/// An app state with settings in memory and a recorder for its events.
pub fn state() -> (Arc<Recorder>, Arc<AppState>) {
    let recorder = Arc::new(Recorder::default());
    let state = AppState::new(SettingsStore::in_memory(), recorder.clone());
    (recorder, Arc::new(state))
}

/// A case at `<dir>/case.duckdb` with the two-host run loaded through the
/// app's commands, open in a new app state. Keep the directory alive as
/// long as the state.
pub struct Loaded {
    pub case: PathBuf,
    pub run: PathBuf,
    pub events: Arc<Recorder>,
    pub state: Arc<AppState>,
    pub dir: oxl_fixtures::TempDir,
}

pub fn loaded() -> Loaded {
    let dir = oxl_fixtures::tempdir().unwrap();
    let run = oxl_fixtures::two_hosts(dir.path());
    let case = dir.path().join("case.duckdb");
    let (events, state) = state();
    oxl_app::cmd::case::case_new(&state, &case, "WS01 triage").unwrap();
    oxl_app::cmd::load::load_run(&state, &run).unwrap();
    events.clear();
    Loaded {
        dir,
        case,
        run,
        events,
        state,
    }
}

/// `loaded`, with `host_zones_run` loaded too: four relations, the two
/// hosts' own time zones among them.
pub fn loaded_with_zones() -> Loaded {
    let l = loaded();
    let zones = oxl_fixtures::host_zones_run(l.dir.path());
    oxl_app::cmd::load::load_run(&l.state, &zones).unwrap();
    l.events.clear();
    l
}

/// The grid state that shows every row of `relation`, as the window sends
/// it.
pub fn grid(relation: &str) -> oxl_engine::GridState {
    serde_json::from_value(serde_json::json!({ "relation": relation })).unwrap()
}

/// The lock every timing test holds, so that no two of them compete for
/// the machine within this test binary.
pub fn serial() -> MutexGuard<'static, ()> {
    static SERIAL: Mutex<()> = Mutex::new(());
    SERIAL.lock().unwrap_or_else(|p| p.into_inner())
}

/// Run `f` on a thread of its own and fail the test if it has not returned
/// within `limit`, so a hang fails instead of blocking the suite.
pub fn within<T: Send + 'static>(limit: Duration, f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    match rx.recv_timeout(limit) {
        Ok(value) => {
            let _ = worker.join();
            value
        }
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            panic!("the test did not finish within {limit:?}")
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            // The worker panicked; surface its panic.
            match worker.join() {
                Err(panic) => std::panic::resume_unwind(panic),
                Ok(()) => panic!("the test's worker ended without an answer"),
            }
        }
    }
}

/// The `oxidelens` executable cargo builds from oxl-cli, built now (cargo
/// builds no other package's binary for this crate's tests), once per test
/// binary, in this test's profile.
///
/// It is built into a target directory of its own beside the test's
/// (`<target>/oxidelens-bin`): cargo runs a test with an environment of its
/// own (its `PATH`, its package's variables), which DuckDB's build script
/// watches, so a build into the shared directory would rebuild DuckDB for
/// both this build and the next `cargo test`. Its own directory builds
/// DuckDB once and keeps it, and every test binary that runs the
/// executable shares it.
pub fn oxidelens_exe() -> &'static Path {
    static EXE: OnceLock<PathBuf> = OnceLock::new();
    EXE.get_or_init(|| {
        // Cargo's own temporary folder for integration tests is
        // `<target>/tmp`; the test executable's location is not used, because
        // cargo's build-dir layout moves it between releases.
        let target = std::env::var_os("CARGO_TARGET_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                Path::new(env!("CARGO_TARGET_TMPDIR"))
                    .parent()
                    .unwrap()
                    .to_path_buf()
            })
            .join("oxidelens-bin");
        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| env!("CARGO").into());
        let mut build = std::process::Command::new(cargo);
        build
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .args([
                "build",
                "-p",
                "oxl-cli",
                "--bin",
                "oxidelens",
                "--message-format=json-render-diagnostics",
                "--target-dir",
            ])
            .arg(&target)
            .stderr(std::process::Stdio::inherit());
        if !cfg!(debug_assertions) {
            build.arg("--release");
        }
        let output = build.output().expect("cargo runs");
        assert!(
            output.status.success(),
            "building oxidelens: {}",
            output.status
        );
        // The path cargo reports for the built executable, whatever its layout.
        let exe = String::from_utf8_lossy(&output.stdout)
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .filter(|msg| {
                msg["reason"] == "compiler-artifact" && msg["target"]["name"] == "oxidelens"
            })
            .find_map(|msg| msg["executable"].as_str().map(PathBuf::from))
            .expect("cargo reports the oxidelens executable");
        assert!(exe.is_file(), "{} was built", exe.display());
        exe
    })
}

/// The JSON between the wrapper lines of an `untrusted` string the CLI
/// printed.
pub fn inner(text: &str) -> Value {
    let lines: Vec<&str> = text.lines().collect();
    assert!(lines[0].starts_with("<untrusted_data boundary="), "{text}");
    assert!(lines[lines.len() - 1].starts_with("</untrusted_data boundary="));
    serde_json::from_str(&lines[1..lines.len() - 1].join("\n")).unwrap()
}

/// `v`, a CLI envelope, with each wrapper replaced by the JSON inside it:
/// the boundary is fresh per call whether the command ran over the bridge
/// or directly, and it is the only difference allowed. Every other value,
/// times included, must be equal.
pub fn unwrapped(v: &Value) -> Value {
    match v {
        Value::String(s) if s.starts_with("<untrusted_data boundary=") => {
            serde_json::json!({ "wrapped": unwrapped(&inner(s)) })
        }
        Value::Array(items) => Value::Array(items.iter().map(unwrapped).collect()),
        Value::Object(map) => {
            Value::Object(map.iter().map(|(k, v)| (k.clone(), unwrapped(v))).collect())
        }
        other => other.clone(),
    }
}

/// Wait until query `id` is running, or fail after `limit`.
pub fn wait_running(state: &AppState, id: &str, limit: Duration) {
    let start = Instant::now();
    while !state.queries.running().iter().any(|q| q == id) {
        assert!(
            start.elapsed() < limit,
            "query {id} did not start within {limit:?}"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Run `sql` for its effect: a statement that returns no row is fine.
pub fn exec(case: &oxl_engine::Case, sql: &str) -> oxl_engine::Result<()> {
    match case.scalar_i64(sql) {
        Ok(_) => Ok(()),
        Err(oxl_engine::EngineError::Db(duckdb::Error::QueryReturnedNoRows)) => Ok(()),
        Err(e) => Err(e),
    }
}

/// A query that takes far longer than any test waits: it must be stopped.
pub const ENDLESS: &str = "SELECT count(*) FROM range(10000000000) WHERE range % 7 = 3";

/// A query over `n` rows.
pub fn counting(n: u64) -> String {
    format!("SELECT count(*) FROM range({n}) WHERE range % 7 = 3")
}

/// The row count for which `counting` takes about `target` on this machine,
/// alone, measured through the app's own read path.
pub fn calibrate(state: &AppState, target: Duration) -> u64 {
    let mut n: u64 = 10_000_000;
    loop {
        let start = Instant::now();
        state
            .read("calibrate", "calibrate", |c| c.scalar_i64(&counting(n)))
            .unwrap();
        let took = start.elapsed();
        if took >= Duration::from_millis(150) || n >= 50_000_000_000 {
            let scale = target.as_secs_f64() / took.as_secs_f64().max(0.001);
            return ((n as f64) * scale) as u64;
        }
        n *= 4;
    }
}
