//! The processing queue against `oxl-fake-suite`, the scripted stand-in for
//! TriageSuite: adding validates, `processing_run_queue` takes one item at a
//! time through preflight, its run and its import into the open case, and
//! a cancel, a retry or a quit does what the Processing tab says it does.
//!
//! Every test has a case of its own, its own output folder and its own
//! script, which reaches the fake through the queue's environment seam
//! (`ProcessingManager::set_env`), never the test process's environment.

mod common;

use common::Recorder;
use oxl_app::cmd::processing::{
    processing_add, processing_cancel, processing_log_tail, processing_open,
    processing_quit_confirmed, processing_retry, processing_run_queue, processing_set_options,
    processing_set_output, processing_state, OpenKind,
};
use oxl_app::cmd::At;
use oxl_app::processing::locate::{FoundBinary, FoundSource};
use oxl_app::processing::queue::{ItemOptions, ItemState, ItemView};
use oxl_app::processing::runner::RunLimits;
use oxl_app::processing::suite::too_old;
use oxl_app::state::AppState;
use oxl_engine::RunState;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// A case of its own, open in an app state whose queue runs the fake.
struct Bench {
    events: Arc<Recorder>,
    state: Arc<AppState>,
    /// The fake's script.
    script: PathBuf,
    /// The output folder the case's runs go under.
    out: PathBuf,
    /// The evidence: a capture the fake never reads.
    capture: PathBuf,
    dir: oxl_fixtures::TempDir,
}

const CAPTURE_BYTES: &[u8] = b"PK\x05\x06 a capture the fake never reads";

/// A new empty case (`loaded` false) or the two-host case (`loaded` true),
/// the fake as the binary, `<dir>/processed` as the output folder, and a
/// one-second cancel grace.
fn bench(loaded: bool) -> Bench {
    let (dir, events, state) = if loaded {
        let l = common::loaded();
        (l.dir, l.events, l.state)
    } else {
        let dir = oxl_fixtures::tempdir().unwrap();
        let (events, state) = common::state();
        oxl_app::cmd::case::case_new(&state, &dir.path().join("case.duckdb"), "T").unwrap();
        (dir, events, state)
    };
    let out = dir.path().join("processed");
    std::fs::create_dir(&out).unwrap();
    let capture = dir.path().join("Collection-WS09.zip");
    std::fs::write(&capture, CAPTURE_BYTES).unwrap();
    let script = dir.path().join("script.json");
    state
        .settings
        .update(|s| {
            s.processing.binary = Some(oxl_fake_suite::path().display().to_string());
        })
        .unwrap();
    processing_set_output(&state, &out.display().to_string()).unwrap();
    state.processing().set_env(vec![(
        "OXL_FAKE_SUITE_SCRIPT".into(),
        script.clone().into(),
    )]);
    state.processing().set_limits(RunLimits {
        grace: Duration::from_secs(1),
        ..RunLimits::default()
    });
    events.clear();
    Bench {
        dir,
        events,
        state,
        script,
        out,
        capture,
    }
}

impl Bench {
    /// Write the fake's script: `validate` says the capture is WS09's and
    /// valid, the config check finds nothing, and `run` is `run`.
    fn script(&self, run: Value) {
        self.script_with(1, self.valid("WS09"), run);
    }

    fn script_with(&self, protocol: u32, validate: Value, run: Value) {
        self.script_slow(protocol, validate, 0, run);
    }

    /// `script_with`, `validate` answering after `validate_ms`.
    fn script_slow(&self, protocol: u32, validate: Value, validate_ms: u64, run: Value) {
        let script = json!({
            "protocol": protocol,
            "version": "0.3.0-fake",
            "validate": { "exit": 0, "json": validate, "delay_ms": validate_ms },
            "config_check": { "exit": 0, "json": { "findings": [], "tools": [] } },
            "run": run,
        });
        std::fs::write(&self.script, script.to_string()).unwrap();
    }

    fn valid(&self, host: &str) -> Value {
        json!({ "captures": [{ "path": self.capture, "host": host, "valid": true, "reason": null }] })
    }

    /// Add the capture and wait until it is validated; its id.
    fn add(&self) -> u32 {
        let view = processing_add(&self.state, &[self.capture.display().to_string()]).unwrap();
        let id = view.items.last().unwrap().id;
        self.wait(id, |s| !matches!(s, ItemState::Validating));
        id
    }

    /// Save `binary` as the TriageSuite path in the settings.
    fn save_binary(&self, binary: Option<&Path>) {
        self.state
            .settings
            .update(|s| s.processing.binary = binary.map(|p| p.display().to_string()))
            .unwrap();
    }

    /// Have the app find `path` installed.
    fn installed(&self, path: &Path) {
        let found = FoundBinary {
            path: path.display().to_string(),
            version: Some("0.3.0-fake".into()),
            source: FoundSource::BesideApp,
        };
        self.state
            .processing()
            .locate_with(Arc::new(move || Some(found.clone())));
    }

    /// Run the queue until item `id` is blocked; what blocked it.
    fn blocked(&self, id: u32) -> Vec<String> {
        processing_run_queue(&self.state).unwrap();
        let item = self.wait(id, |s| {
            !matches!(s, ItemState::Queued | ItemState::Preflight)
        });
        self.idle();
        match item.state {
            ItemState::Blocked { findings } => findings,
            other => panic!("not blocked: {other:?}"),
        }
    }

    fn item(&self, id: u32) -> ItemView {
        processing_state(&self.state)
            .items
            .into_iter()
            .find(|i| i.id == id)
            .unwrap_or_else(|| panic!("no item {id}"))
    }

    /// Wait (at most a minute) until item `id`'s state holds `done`; the item
    /// then.
    fn wait(&self, id: u32, done: impl Fn(&ItemState) -> bool) -> ItemView {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let item = self.item(id);
            if done(&item.state) {
                return item;
            }
            assert!(
                Instant::now() < deadline,
                "item {id} is still {:?}",
                item.state
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Wait until the queue has stopped working.
    fn idle(&self) {
        let deadline = Instant::now() + Duration::from_secs(60);
        while processing_state(&self.state).running {
            assert!(Instant::now() < deadline, "the queue is still running");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Wait until no worker goes, for any case.
    fn idle_any(&self) {
        let deadline = Instant::now() + Duration::from_secs(60);
        while self.state.processing().is_running() {
            assert!(Instant::now() < deadline, "a worker is still going");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn sources(&self) -> usize {
        oxl_app::cmd::case::case_summary(&self.state, At::new("q-sources", "t:sources"))
            .unwrap()
            .sources
            .len()
    }
}

fn line(v: Value) -> Value {
    json!({ "after_ms": 0, "line": v })
}

fn host_started() -> Value {
    line(
        json!({"v":1,"event":"host_started","at":"x","host":"WS01","output_id":"WS01","capture_type":"velociraptor"}),
    )
}

fn tool_finished(tool: &str, status: &str) -> Value {
    line(
        json!({"v":1,"event":"tool_finished","at":"x","host":"WS01","output_id":"WS01","tool":tool,"status":status,"rows":null,"duration_ms":5,"message":null}),
    )
}

fn run_finished(exit: i32) -> Value {
    line(json!({"v":1,"event":"run_finished","at":"x","exit_code":exit,"manifest":null}))
}

/// A drive letter nothing is mounted on.
#[cfg(windows)]
fn unmapped_drive() -> String {
    ('D'..='Z')
        .rev()
        .map(|l| format!("{l}:\\"))
        .find(|root| !Path::new(root).exists())
        .expect("a free drive letter")
}

/// The output folder is stored in its normal form: on Windows a typed `/`
/// becomes `\` and `..` is resolved, so the run folders shown under it have
/// one kind of separator. Turns red if the folder is stored as typed again.
#[test]
fn the_output_folder_is_stored_normalised() {
    let b = bench(false);
    let typed = format!("{}/sub/../runs", b.out.display());
    let view = processing_set_output(&b.state, &typed).unwrap();
    let stored = view.output_parent.unwrap();
    #[cfg(windows)]
    {
        assert!(!stored.contains('/'), "{stored}");
        assert_eq!(stored, b.out.join("runs").display().to_string());
    }
    #[cfg(not(windows))]
    assert_eq!(stored, typed, "unix keeps `..`: absolute() reads nothing");
}

/// Review focus 4: an output folder on a drive that is not there (a folder
/// under `/proc`, where nothing can be made, on unix) blocks the item in
/// preflight with a plain reason, and no run is started. Turns red if
/// preflight stops checking the folder, or checks it after the spawn.
#[test]
fn preflight_blocks_an_unwritable_parent() {
    let b = bench(false);
    let pid = b.dir.path().join("run.pid");
    b.script(json!({ "pid_file": pid, "exit": 0 }));
    #[cfg(windows)]
    let parent = format!("{}oxl-processed", unmapped_drive());
    #[cfg(not(windows))]
    let parent = "/proc/x".to_string();
    let view = processing_set_output(&b.state, &parent).unwrap();
    assert_eq!(view.output_parent.as_deref(), Some(parent.as_str()));
    let id = b.add();
    assert_eq!(b.item(id).state, ItemState::Queued);

    processing_run_queue(&b.state).unwrap();
    let item = b.wait(id, |s| matches!(s, ItemState::Blocked { .. }));
    b.idle();
    let ItemState::Blocked { findings } = &item.state else {
        unreachable!()
    };
    assert!(findings.iter().any(|f| f.contains(&parent)), "{findings:?}");
    assert_eq!(item.item_dir, None);
    assert!(!pid.exists(), "a run was started");
    assert_eq!(b.sources(), 0);
}

/// Review focus 5: preflight asks the binary for its capabilities before
/// every item, so a binary replaced by an older build between two items
/// blocks the second with the too-old copy, and starts no run. Turns red
/// if the capabilities answer is remembered.
#[test]
fn preflight_rechecks_the_binary_each_item() {
    let b = bench(false);
    let first_pid = b.dir.path().join("first.pid");
    b.script(json!({ "pid_file": first_pid, "exit": 6 }));
    let first = b.add();
    processing_run_queue(&b.state).unwrap();
    let item = b.wait(first, |s| matches!(s, ItemState::Failed { .. }));
    assert_eq!(
        item.state,
        ItemState::Failed {
            exit_code: Some(6),
            message: "TriageSuite exited 6: every artifact failed".into()
        }
    );
    assert!(first_pid.exists(), "the first item ran");
    b.idle();

    let second_pid = b.dir.path().join("second.pid");
    b.script_with(
        0,
        b.valid("WS09"),
        json!({ "pid_file": second_pid, "exit": 0 }),
    );
    let second = b.add();
    processing_run_queue(&b.state).unwrap();
    let item = b.wait(second, |s| matches!(s, ItemState::Blocked { .. }));
    assert_eq!(
        item.state,
        ItemState::Blocked {
            findings: vec![too_old(&oxl_fake_suite::path())]
        }
    );
    assert!(!second_pid.exists(), "the too-old binary was run");
}

/// With no binary saved, the installed one validates the capture and runs
/// it. The saved path is taken away and only the locator names the fake, so
/// a run that wrote its pid is the found binary's.
#[test]
fn with_no_saved_binary_the_installed_one_runs() {
    let b = bench(false);
    let pid = b.dir.path().join("run.pid");
    b.script(json!({ "pid_file": pid, "exit": 6 }));
    b.save_binary(None);
    b.installed(&oxl_fake_suite::path());
    let id = b.add();
    assert_eq!(b.item(id).state, ItemState::Queued);
    processing_run_queue(&b.state).unwrap();
    let item = b.wait(id, |s| {
        matches!(s, ItemState::Failed { .. } | ItemState::Blocked { .. })
    });
    b.idle();
    assert!(
        matches!(
            item.state,
            ItemState::Failed {
                exit_code: Some(6),
                ..
            }
        ),
        "{item:?}"
    );
    assert!(pid.exists(), "the installed binary was not run");
}

/// Review focus 3: a saved path that is gone stays the one used, and is
/// reported, though an installed TriageSuite is there. Turns red if the app
/// switches to the installed one on its own.
#[test]
fn a_saved_binary_that_is_gone_is_reported_not_replaced() {
    let b = bench(false);
    let pid = b.dir.path().join("run.pid");
    b.script(json!({ "pid_file": pid, "exit": 0 }));
    let id = b.add();
    let gone = b.dir.path().join("no-such-suite.exe");
    b.save_binary(Some(&gone));
    b.installed(&oxl_fake_suite::path());
    let findings = b.blocked(id);
    let want = format!("TriageSuite at {} could not be started", gone.display());
    assert!(
        findings.len() == 1 && findings[0].starts_with(&want),
        "{findings:?}"
    );
    assert!(!pid.exists(), "the installed binary was run");
}

#[test]
fn no_saved_and_no_installed_binary_asks_for_one() {
    let b = bench(false);
    b.script(json!({ "exit": 0 }));
    let id = b.add();
    b.save_binary(None);
    b.state.processing().locate_with(Arc::new(|| None));
    assert_eq!(b.blocked(id), ["choose the TriageSuite binary in Settings"]);
    let e = processing_add(&b.state, &[b.capture.display().to_string()]).unwrap_err();
    assert_eq!(
        e.message,
        "choose the TriageSuite binary in Settings before adding a capture"
    );
}

/// Finding the installed binary runs it, which can take seconds. A case
/// closed meanwhile gets no item. Turns red if the open case is read before
/// the lookup.
#[test]
fn a_case_closed_during_the_lookup_gets_no_item() {
    let b = bench(false);
    b.save_binary(None);
    let state = Arc::downgrade(&b.state);
    b.state.processing().locate_with(Arc::new(move || {
        state.upgrade().unwrap().close().unwrap();
        Some(FoundBinary {
            path: oxl_fake_suite::path().display().to_string(),
            version: None,
            source: FoundSource::Path,
        })
    }));
    let e = processing_add(&b.state, &[b.capture.display().to_string()]).unwrap_err();
    assert_eq!(e.code, "no_case");
}

/// And a case opened in its place gets none either: the capture was added to
/// the other one. Turns red if the case is not compared after the lookup.
#[test]
fn a_case_opened_during_the_lookup_gets_no_item() {
    let b = bench(false);
    b.save_binary(None);
    let state = Arc::downgrade(&b.state);
    let other = b.dir.path().join("other.duckdb");
    b.state.processing().locate_with(Arc::new(move || {
        let state = state.upgrade().unwrap();
        oxl_app::cmd::case::case_new(&state, &other, "Other").unwrap();
        Some(FoundBinary {
            path: oxl_fake_suite::path().display().to_string(),
            version: None,
            source: FoundSource::Path,
        })
    }));
    let e = processing_add(&b.state, &[b.capture.display().to_string()]).unwrap_err();
    assert!(e.message.contains("no longer open"), "{e:?}");
    assert!(processing_state(&b.state).items.is_empty());
}

/// Exit 0 with an external tool failed: the run is loaded and the item is
/// Done (ruling P17), but it names the tool and carries a warning. Turns red
/// if a Done item hides a failed tool again.
#[test]
fn exit_0_with_a_failed_external_tool_is_done_and_warns() {
    let b = bench(false);
    let fixture = oxl_fixtures::two_hosts_with_manifest(&b.dir.path().join("fixture"));
    b.script(json!({
        "events": [host_started(), tool_finished("evtx", "ok"), tool_finished("takajo", "failed"), run_finished(0)],
        "copy_run_from": fixture,
        "exit": 0,
    }));
    let id = b.add();
    processing_run_queue(&b.state).unwrap();
    let item = b.wait(id, |s| {
        matches!(
            s,
            ItemState::Done { .. } | ItemState::Failed { .. } | ItemState::Partial { .. }
        )
    });
    assert_eq!(
        item.state,
        ItemState::Done {
            failed: vec!["takajo".to_string()]
        },
        "{item:?}"
    );
    assert!(
        item.warnings
            .iter()
            .any(|w| w == "these tools failed: takajo (see their rows; the run still exited 0)"),
        "{:?}",
        item.warnings
    );
    b.idle();
    assert_eq!(b.sources(), 1);
}

/// Exit 0: the run's `out/` is loaded into the open case as a `load_run`
/// job, and the item is done. The item folder is
/// `<parent>/<capture name>-<stamp>/` with the run's log, progress stream
/// and output, and the capture is unchanged. Turns red if a finished run is
/// not loaded, or is loaded from anywhere but its own folder.
#[test]
fn exit_0_loads_the_run_into_the_case() {
    let b = bench(false);
    let fixture = oxl_fixtures::two_hosts_with_manifest(&b.dir.path().join("fixture"));
    b.script(json!({
        "stdout": "hello from the fake\n",
        "events": [host_started(), tool_finished("evtx", "ok"), run_finished(0)],
        "copy_run_from": fixture,
        "exit": 0,
    }));
    let id = b.add();
    processing_run_queue(&b.state).unwrap();
    let item = b.wait(id, |s| {
        matches!(
            s,
            ItemState::Done { .. } | ItemState::Failed { .. } | ItemState::Partial { .. }
        )
    });
    assert_eq!(item.state, ItemState::Done { failed: vec![] }, "{item:?}");
    b.idle();
    assert_eq!(b.sources(), 1);

    // The item folder, under the case's output folder.
    let dir = PathBuf::from(item.item_dir.clone().unwrap());
    assert_eq!(
        std::path::absolute(dir.parent().unwrap()).unwrap(),
        std::path::absolute(&b.out).unwrap()
    );
    let name = dir.file_name().unwrap().to_string_lossy().into_owned();
    let stamp = name.strip_prefix("Collection-WS09-").expect(&name);
    assert_eq!(stamp.len(), "20261214T093000Z".len(), "{name}");
    assert!(
        stamp.ends_with('Z') && stamp.as_bytes()[8] == b'T',
        "{name}"
    );
    for file in ["run.log", "progress.jsonl", "out/run_manifest.json"] {
        assert!(dir.join(file).is_file(), "{file}");
    }
    assert!(processing_log_tail(&b.state, id)
        .unwrap()
        .contains("hello from the fake"));
    assert_eq!(item.progress.hosts[0].tools[0].tool, "evtx");
    assert_eq!(std::fs::read(&b.capture).unwrap(), CAPTURE_BYTES);

    // The load was announced as the window's own load is, and the window
    // heard the queue change.
    let started = b.events.named("job-started");
    assert!(
        started.iter().any(|e| e["kind"] == "load_run"),
        "{started:?}"
    );
    let changed = b.events.named("case-changed");
    assert_eq!(changed.len(), 1, "{changed:?}");
    assert_eq!(changed[0]["kinds"], json!(["sources"]));
    assert!(!b.events.named("processing-changed").is_empty());
}

/// What the load warned of is among the item's warnings, and the item is Done
/// or Partial as it was. Turns red if the import drops the load's report.
#[test]
fn the_warnings_of_the_load_are_the_items() {
    for (exit, state) in [
        (0, ItemState::Done { failed: vec![] }),
        (5, ItemState::Partial { failed: vec![] }),
    ] {
        let b = bench(false);
        let fixture = oxl_fixtures::two_hosts_with_manifest(&b.dir.path().join("fixture"));
        // A trace in the run's output, which a run's load names and leaves.
        oxl_fixtures::trace_without_findings(&fixture, "WS01-1", "WS01");
        b.script(json!({
            "events": [host_started(), tool_finished("evtx", "ok"), run_finished(exit)],
            "copy_run_from": fixture,
            "exit": exit,
        }));
        let id = b.add();
        processing_run_queue(&b.state).unwrap();
        let item = b.wait(id, |s| {
            matches!(
                s,
                ItemState::Done { .. } | ItemState::Failed { .. } | ItemState::Partial { .. }
            )
        });
        assert_eq!(item.state, state, "{item:?}");
        let named = item.warnings.iter().filter(|w| w.contains("WS01-1"));
        assert_eq!(named.count(), 1, "{:?}", item.warnings);
        b.idle();
        assert_eq!(b.sources(), 1);
    }
}

/// *Open process logs* (ruling P16): the path is the item's own
/// `out/process_logs`, resolved in Rust from the queue, and refused while
/// it is not on disk. Turns red if any other folder reaches the opener.
#[test]
fn process_logs_opens_the_items_out_process_logs() {
    let b = bench(false);
    let fixture = oxl_fixtures::two_hosts_with_manifest(&b.dir.path().join("fixture"));
    b.script(json!({
        "events": [host_started(), tool_finished("evtx", "ok"), run_finished(0)],
        "copy_run_from": fixture,
        "exit": 0,
    }));
    let id = b.add();
    let seen = Mutex::new(Vec::<PathBuf>::new());
    let open = |p: &Path| {
        seen.lock().unwrap().push(p.to_path_buf());
        Ok(())
    };
    // Before it has run, the item has no folder.
    let e = processing_open(&b.state, OpenKind::ProcessLogs, Some(id), open).unwrap_err();
    assert_eq!(e.code, "not_found", "{e:?}");

    processing_run_queue(&b.state).unwrap();
    let item = b.wait(id, |s| {
        matches!(s, ItemState::Done { .. } | ItemState::Failed { .. })
    });
    assert_eq!(item.state, ItemState::Done { failed: vec![] }, "{item:?}");
    b.idle();
    let logs = PathBuf::from(item.item_dir.unwrap())
        .join("out")
        .join("process_logs");
    if !logs.exists() {
        let e = processing_open(&b.state, OpenKind::ProcessLogs, Some(id), open).unwrap_err();
        assert_eq!(e.code, "not_found", "{e:?}");
        std::fs::create_dir_all(&logs).unwrap();
    }
    processing_open(&b.state, OpenKind::ProcessLogs, Some(id), open).unwrap();
    assert_eq!(*seen.lock().unwrap(), vec![logs]);
}

/// Exit 5: the run is loaded the same way and reads `Partial` with the tools
/// its `tool_finished` events failed, and the Overview's card for the host
/// reads partial from the manifest (ruling P17), which names the external
/// tools that failed. Turns red if exit 5 is not loaded, or reads done.
#[test]
fn exit_5_loads_and_reads_partial() {
    let b = bench(false);
    let fixture = oxl_fixtures::two_hosts_external_failed(&b.dir.path().join("fixture"), 5);
    b.script(json!({
        "events": [
            host_started(),
            tool_finished("evtx", "ok"),
            tool_finished("hayabusa", "ok"),
            tool_finished("hayabusa", "failed"),
            tool_finished("takajo", "failed"),
            run_finished(5),
        ],
        "copy_run_from": fixture,
        "exit": 5,
    }));
    let id = b.add();
    processing_run_queue(&b.state).unwrap();
    let item = b.wait(id, |s| {
        matches!(
            s,
            ItemState::Done { .. } | ItemState::Failed { .. } | ItemState::Partial { .. }
        )
    });
    assert_eq!(
        item.state,
        ItemState::Partial {
            failed: vec!["hayabusa".into(), "takajo".into()]
        }
    );
    assert_eq!(b.sources(), 1);
    let cards =
        oxl_app::cmd::overview::host_cards(&b.state, At::new("q-cards", "t:cards"), "UTC").unwrap();
    let ws01 = cards.cards.iter().find(|c| c.host == "WS01").unwrap();
    assert_eq!(
        ws01.run_state,
        RunState::Partial {
            failed: vec!["hayabusa".into(), "takajo".into()]
        }
    );
}

/// A cancelled run loads nothing, and its folder stays on disk. Turns red
/// if a cancel waits for the run to finish, or loads what it wrote.
#[test]
fn cancel_loads_nothing() {
    let b = bench(false);
    let fixture = oxl_fixtures::two_hosts_with_manifest(&b.dir.path().join("fixture"));
    b.script(json!({
        "events": [host_started(), { "after_ms": 60_000, "line": run_finished(0)["line"] }],
        "copy_run_from": fixture,
        "exit": 0,
    }));
    let id = b.add();
    processing_run_queue(&b.state).unwrap();
    // Running, and its stream read: the run is under way.
    let deadline = Instant::now() + Duration::from_secs(60);
    while b.item(id).progress.hosts.is_empty() {
        assert!(Instant::now() < deadline, "{:?}", b.item(id));
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(b.item(id).state, ItemState::Running);
    assert!(processing_state(&b.state).running);

    let asked = Instant::now();
    processing_cancel(&b.state, id).unwrap();
    let item = b.wait(id, |s| *s != ItemState::Running);
    assert_eq!(item.state, ItemState::Cancelled);
    assert!(asked.elapsed() < Duration::from_secs(30));
    b.idle();
    assert_eq!(b.sources(), 0);
    assert!(!b
        .events
        .named("job-started")
        .iter()
        .any(|e| e["kind"] == "load_run"));
    let dir = PathBuf::from(item.item_dir.unwrap());
    assert!(dir.join("run.log").is_file());
}

/// The arguments the fake recorded for the run in `item`'s folder.
fn recorded_args(item: &ItemView) -> Vec<String> {
    let dir = PathBuf::from(item.item_dir.clone().unwrap());
    let text = std::fs::read_to_string(dir.join("args.json")).unwrap();
    serde_json::from_str(&text).unwrap()
}

fn only_of(args: &[String]) -> Vec<&String> {
    args.iter().filter(|a| a.starts_with("--only")).collect()
}

/// Ruling P11: *Retry failed tools* reruns only the in-process tools that
/// failed (`--only`, in place of the item's own `--only`) when every failed
/// tool is in-process, and the whole item, with its own options, when
/// Hayabusa or Takajo failed, since `--only` refuses their keys. Turns red
/// if the failed keys are not passed, or an external key is.
#[test]
fn retry_failed_only_passes_only_in_process_keys() {
    let b = bench(false);
    b.script(json!({
        "record_args": true,
        "events": [host_started(), tool_finished("evtx", "failed"), tool_finished("registry", "ok"), run_finished(6)],
        "exit": 6,
    }));
    let id = b.add();
    let options = ItemOptions {
        only: vec!["evtx".into(), "registry".into()],
        ..ItemOptions::default()
    };
    processing_set_options(&b.state, id, options.clone()).unwrap();
    processing_run_queue(&b.state).unwrap();
    let first = b.wait(id, |s| matches!(s, ItemState::Failed { .. }));
    assert_eq!(only_of(&recorded_args(&first)), ["--only=evtx,registry"]);
    b.idle();

    processing_retry(&b.state, id, true).unwrap();
    let second = b.wait(id, |s| matches!(s, ItemState::Failed { .. }));
    assert_ne!(second.item_dir, first.item_dir);
    assert_eq!(only_of(&recorded_args(&second)), ["--only=evtx"]);
    // The item's own options are kept for a later whole retry.
    assert_eq!(second.options, options);
    b.idle();

    // Hayabusa failed as well: the whole item runs again.
    b.script(json!({
        "record_args": true,
        "events": [host_started(), tool_finished("evtx", "failed"), tool_finished("hayabusa", "failed"), run_finished(6)],
        "exit": 6,
    }));
    processing_retry(&b.state, id, true).unwrap();
    let third = b.wait(id, |s| {
        matches!(s, ItemState::Failed { .. }) && b.item(id).item_dir != second.item_dir
    });
    b.idle();
    processing_retry(&b.state, id, true).unwrap();
    let fourth = b.wait(id, |s| {
        matches!(s, ItemState::Failed { .. }) && b.item(id).item_dir != third.item_dir
    });
    let args = recorded_args(&fourth);
    assert_eq!(only_of(&args), ["--only=evtx,registry"], "{args:?}");
    assert!(!args.iter().any(|a| a.contains("hayabusa")), "{args:?}");
}

/// Every retry runs into a folder of its own, the earlier one kept, and
/// never with `--overwrite`; a second within the same second gets `-n`.
/// Turns red if a retry reuses its folder.
#[test]
fn every_retry_gets_a_fresh_folder() {
    let b = bench(false);
    b.script(json!({ "record_args": true, "exit": 6 }));
    let id = b.add();
    processing_run_queue(&b.state).unwrap();
    let mut dirs = vec![b.wait(id, |s| matches!(s, ItemState::Failed { .. }))];
    for _ in 0..2 {
        b.idle();
        let before = dirs.last().unwrap().item_dir.clone();
        processing_retry(&b.state, id, false).unwrap();
        dirs.push(b.wait(id, |s| {
            matches!(s, ItemState::Failed { .. }) && b.item(id).item_dir != before
        }));
    }
    let paths: Vec<PathBuf> = dirs
        .iter()
        .map(|i| PathBuf::from(i.item_dir.clone().unwrap()))
        .collect();
    for (n, path) in paths.iter().enumerate() {
        assert!(path.join("run.log").is_file(), "{path:?}");
        assert!(
            !recorded_args(&dirs[n]).iter().any(|a| a == "--overwrite"),
            "{path:?}"
        );
        assert!(paths[..n].iter().all(|p| p != path), "{paths:?}");
    }
}

/// Adding validates the capture: every collection invalid is `Invalid`,
/// some invalid is `Queued` with a warning naming what `run` will skip, and
/// a host already in the case gets the re-processing note (ruling P12).
/// Turns red if the hosts are not matched, or a partly valid input is
/// refused.
#[test]
fn adding_validates_and_notes_a_host_in_the_case() {
    let b = bench(true);
    b.script_with(
        1,
        json!({ "captures": [
            { "path": "in/Collection-ws01", "host": "ws01", "valid": true, "reason": null },
            { "path": "in/Collection-EMPTY.zip", "host": null, "valid": false, "reason": "no EOCD" },
        ]}),
        json!({ "exit": 0 }),
    );
    let id = b.add();
    let item = b.item(id);
    assert_eq!(item.state, ItemState::Queued);
    assert_eq!(
        item.notes,
        ["ws01: already in this case; processing again creates a new generation"]
    );
    assert_eq!(item.warnings.len(), 1, "{:?}", item.warnings);
    assert!(
        item.warnings[0].contains("in/Collection-EMPTY.zip")
            && item.warnings[0].contains("no EOCD"),
        "{:?}",
        item.warnings
    );

    b.script_with(
        1,
        json!({ "captures": [
            { "path": "in/Collection-EMPTY.zip", "host": null, "valid": false, "reason": "no EOCD" },
        ]}),
        json!({ "exit": 0 }),
    );
    let id = b.add();
    let ItemState::Invalid { reason } = b.item(id).state else {
        panic!("{:?}", b.item(id))
    };
    assert!(reason.contains("no EOCD"), "{reason}");
    // A host not in the case gets no note.
    b.script(json!({ "exit": 0 }));
    let id = b.add();
    assert!(b.item(id).notes.is_empty());
}

/// The queue belongs to the open case (ruling P13): closing it discards
/// every item. Turns red if a queue outlives its case.
#[test]
fn closing_the_case_discards_the_queue() {
    let b = bench(false);
    b.script(json!({ "exit": 0 }));
    b.add();
    assert_eq!(processing_state(&b.state).items.len(), 1);
    oxl_app::cmd::case::case_close(&b.state).unwrap();
    let view = processing_state(&b.state);
    assert!(view.items.is_empty() && view.output_parent.is_none());
}

/// A confirmed quit cancels the run, waits for it to end, discards what was
/// queued, and only then exits. Turns red if the app is told to exit while
/// the run still goes.
#[test]
fn quit_confirmed_cancels_and_waits_before_exiting() {
    let b = bench(false);
    b.script(json!({
        "events": [host_started(), { "after_ms": 60_000, "line": run_finished(0)["line"] }],
        "exit": 0,
    }));
    let running = b.add();
    let queued = b.add();
    processing_run_queue(&b.state).unwrap();
    b.wait(running, |s| *s == ItemState::Running);

    let seen: Arc<Mutex<Vec<(bool, ItemState)>>> = Arc::default();
    let state = Arc::downgrade(&b.state);
    let record = seen.clone();
    b.state.processing().on_quit(Box::new(move || {
        let state = state.upgrade().unwrap();
        let view = processing_state(&state);
        let item = view.items.iter().find(|i| i.id == running).unwrap();
        record
            .lock()
            .unwrap()
            .push((view.running, item.state.clone()));
    }));
    processing_quit_confirmed(&b.state).unwrap();
    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen, [(false, ItemState::Cancelled)]);
    assert!(!processing_state(&b.state)
        .items
        .iter()
        .any(|i| i.id == queued));
    assert_eq!(b.sources(), 0);
}

/// A run's progress reaches the window at most four times a second, however
/// fast the stream grows, and the last of it is not held back: two seconds
/// of a line every 10 ms is a few `processing-changed` events, not one per
/// read of the stream (the runner reads it every 50 ms, which unthrottled
/// would be some forty). Turns red if progress is announced as it arrives.
#[test]
fn progress_is_announced_at_most_four_times_a_second() {
    let b = bench(false);
    let mut events = vec![host_started()];
    for n in 0..200 {
        let tool = format!("tool{}", n % 40);
        events.push(json!({ "after_ms": 10, "line": tool_finished(&tool, "ok")["line"] }));
    }
    b.script(json!({ "events": events, "exit": 6 }));
    let id = b.add();
    b.events.clear();
    let began = Instant::now();
    processing_run_queue(&b.state).unwrap();
    let item = b.wait(id, |s| matches!(s, ItemState::Failed { .. }));
    b.idle();
    let took = began.elapsed();
    // Every line was folded in: forty tools, five invocations of 5 ms each.
    let tools = &item.progress.hosts[0].tools;
    assert_eq!(tools.len(), 40);
    assert!(tools.iter().all(|t| t.duration_ms == 25), "{tools:?}");
    let announced = b.events.named("processing-changed").len();
    // Four a second over the run, and the state changes: started, preflight,
    // running, failed, stopped.
    let ticks = usize::try_from(took.as_millis() / 250).unwrap() + 1;
    assert!(
        announced <= ticks + 8,
        "{announced} announcements in {took:?}"
    );
}

/// The time range is text on the case's display-zone clock, converted to
/// UTC by the engine's `zone_to_utc` when the item runs (the window does no
/// time arithmetic); text that does not convert blocks the item with the
/// engine's own message. Turns red if the range is passed as typed, or in
/// the wrong zone.
#[test]
fn the_time_range_is_converted_on_the_case_clock() {
    let b = bench(false);
    oxl_app::cmd::case::display_zone_set(&b.state, "America/New_York").unwrap();
    b.script(json!({ "record_args": true, "exit": 6 }));
    let id = b.add();
    let options = ItemOptions {
        start: Some("2026-01-05 02:00:00".into()),
        end: Some("2026-01-05 03:00:00".into()),
        ..ItemOptions::default()
    };
    processing_set_options(&b.state, id, options).unwrap();
    processing_run_queue(&b.state).unwrap();
    let item = b.wait(id, |s| matches!(s, ItemState::Failed { .. }));
    let args = recorded_args(&item);
    // New York is five hours behind UTC in January.
    assert!(
        args.iter()
            .any(|a| a == "--start=2026-01-05T07:00:00.000000Z"),
        "{args:?}"
    );
    assert!(
        args.iter()
            .any(|a| a == "--end=2026-01-05T08:00:00.999999Z"),
        "{args:?}"
    );
    b.idle();

    let pid = b.dir.path().join("run.pid");
    b.script(json!({ "pid_file": pid, "exit": 0 }));
    let id = b.add();
    let bad = ItemOptions {
        start: Some("yesterday".into()),
        ..ItemOptions::default()
    };
    processing_set_options(&b.state, id, bad).unwrap();
    processing_run_queue(&b.state).unwrap();
    let item = b.wait(id, |s| matches!(s, ItemState::Blocked { .. }));
    let engine = oxl_engine::zone_to_utc("yesterday", "America/New_York", false)
        .unwrap_err()
        .to_string();
    assert_eq!(
        item.state,
        ItemState::Blocked {
            findings: vec![engine]
        }
    );
    assert!(!pid.exists());
}

/// Ruling P9: *Run queue* pressed while a capture is still validating runs
/// it once `validate` has answered. Turns red if the queue only takes what
/// was queued when it was pressed.
#[test]
fn run_queue_waits_for_a_capture_still_validating() {
    let b = bench(false);
    b.script_slow(1, b.valid("WS09"), 1500, json!({ "exit": 6 }));
    let view = processing_add(&b.state, &[b.capture.display().to_string()]).unwrap();
    let id = view.items[0].id;
    assert_eq!(b.item(id).state, ItemState::Validating);
    processing_run_queue(&b.state).unwrap();
    let item = b.wait(id, |s| matches!(s, ItemState::Failed { .. }));
    assert!(item.item_dir.is_some(), "{item:?}");
    b.idle();
}

/// A capture added while a run goes, and still validating when that run
/// ends, joins the queue and runs. Turns red if the worker stops when the
/// run ends with nothing queued yet.
#[test]
fn a_capture_validating_when_the_run_ends_still_runs() {
    let b = bench(false);
    b.script_slow(
        1,
        b.valid("WS09"),
        2500,
        json!({ "events": [host_started(), { "after_ms": 500, "line": run_finished(6)["line"] }], "exit": 6 }),
    );
    let first = b.add();
    processing_run_queue(&b.state).unwrap();
    b.wait(first, |s| *s == ItemState::Running);
    let view = processing_add(&b.state, &[b.capture.display().to_string()]).unwrap();
    let second = view.items.last().unwrap().id;
    b.wait(first, |s| matches!(s, ItemState::Failed { .. }));
    assert_eq!(b.item(second).state, ItemState::Validating);
    let item = b.wait(second, |s| matches!(s, ItemState::Failed { .. }));
    assert!(item.item_dir.is_some(), "{item:?}");
    b.idle();
}

/// Ruling P11 across a retry that never ran: *Retry failed tools*, blocked
/// in preflight, and *Retry failed tools* again still reruns only the
/// failed in-process tools; so does one after a cancelled retry. Turns red
/// if the scope comes from the latest attempt rather than the latest run.
#[test]
fn a_failed_only_retry_keeps_its_scope_after_a_block_or_a_cancel() {
    let b = bench(false);
    let failing = json!({
        "record_args": true,
        "events": [host_started(), tool_finished("evtx", "failed"), tool_finished("registry", "ok"), run_finished(6)],
        "exit": 6,
    });
    b.script(failing.clone());
    let id = b.add();
    processing_run_queue(&b.state).unwrap();
    let first = b.wait(id, |s| matches!(s, ItemState::Failed { .. }));
    assert!(only_of(&recorded_args(&first)).is_empty());
    b.idle();

    // Blocked: the output folder is gone.
    let out = b.out.display().to_string();
    processing_set_output(
        &b.state,
        &b.dir.path().join("gone").join("x").display().to_string(),
    )
    .unwrap();
    processing_retry(&b.state, id, true).unwrap();
    b.wait(id, |s| matches!(s, ItemState::Blocked { .. }));
    b.idle();
    processing_set_output(&b.state, &out).unwrap();
    processing_retry(&b.state, id, true).unwrap();
    let second = b.wait(id, |s| matches!(s, ItemState::Failed { .. }));
    assert_eq!(only_of(&recorded_args(&second)), ["--only=evtx"]);
    b.idle();

    // Cancelled while it ran, before any tool finished.
    b.script(json!({
        "record_args": true,
        "events": [host_started(), { "after_ms": 60_000, "line": run_finished(0)["line"] }],
        "exit": 0,
    }));
    processing_retry(&b.state, id, true).unwrap();
    b.wait(id, |s| *s == ItemState::Running);
    processing_cancel(&b.state, id).unwrap();
    b.wait(id, |s| *s == ItemState::Cancelled);
    b.idle();
    b.script(failing);
    processing_retry(&b.state, id, true).unwrap();
    let third = b.wait(id, |s| {
        matches!(s, ItemState::Failed { .. }) && b.item(id).item_dir != second.item_dir
    });
    assert_eq!(only_of(&recorded_args(&third)), ["--only=evtx"]);
}

/// The queue's `running` is the open case's: a run of a closed case still
/// ending is not this case's queue running. Turns red if `running` follows
/// any worker.
#[test]
fn running_is_the_open_cases() {
    let b = bench(false);
    b.state.processing().set_limits(RunLimits {
        grace: Duration::from_secs(5),
        ..RunLimits::default()
    });
    // A run that ignores the graceful cancel (`hang`), so it ends only at
    // the forced kill, after the grace.
    b.script(json!({ "hang": true, "events": [host_started()], "exit": 0 }));
    let id = b.add();
    processing_run_queue(&b.state).unwrap();
    b.wait(id, |s| *s == ItemState::Running);
    oxl_app::cmd::case::case_close(&b.state).unwrap();
    oxl_app::cmd::case::case_new(&b.state, &b.dir.path().join("second.duckdb"), "S").unwrap();
    assert!(
        b.state.processing().is_running(),
        "the old run is still ending"
    );
    assert!(!processing_state(&b.state).running);
    b.idle_any();
}
