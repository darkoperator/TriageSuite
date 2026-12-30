//! The runner against `oxl-fake-suite`, the scripted stand-in for TriageSuite
//! (`oxl_fake_suite::path`): a run is a real child in its own job object or
//! process group, its progress is tailed and folded, its output goes to a
//! capped `run.log`, and a cancel is graceful (stdin closed, exit 7) and then
//! forced (the whole group killed).
//!
//! Every test runs into its own item folder, and every fake gets its script
//! through its own environment (`RunSpec::env`), never the test process's.

use oxl_app::processing::events::{HostStatus, ToolStatus};
use oxl_app::processing::runner::{self, RunLimits, RunSpec};
use oxl_app::processing::RunProgress;
use serde_json::{json, Value};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};
use sysinfo::{Pid, ProcessRefreshKind, ProcessStatus, ProcessesToUpdate, System};

/// A spec that runs the fake with `script`, into `dir` as the item folder.
fn scripted(dir: &Path, script: Value) -> RunSpec {
    let path = dir.join("script.json");
    std::fs::write(&path, json!({ "run": script }).to_string()).unwrap();
    let item = dir.join("item");
    std::fs::create_dir(&item).unwrap();
    RunSpec {
        binary: oxl_fake_suite::path(),
        capture: dir.join("Collection-WS01.zip"),
        item_dir: item,
        env: vec![("OXL_FAKE_SUITE_SCRIPT".into(), path.into())],
        ..RunSpec::default()
    }
}

/// A test's grace and cap: forced cancel after 1 s, the log at the default.
fn short_grace() -> RunLimits {
    RunLimits {
        grace: Duration::from_secs(1),
        ..RunLimits::default()
    }
}

/// Whether `pid` is a live process (a zombie is not).
fn alive(pid: u32) -> bool {
    let mut sys = System::new();
    let pid = Pid::from_u32(pid);
    sys.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[pid]),
        true,
        ProcessRefreshKind::nothing(),
    );
    sys.process(pid)
        .is_some_and(|p| !matches!(p.status(), ProcessStatus::Zombie | ProcessStatus::Dead))
}

/// Kills `pid` when dropped, if it still runs and is still the fake: a
/// failing test leaves no stray process behind. Disarmed (`None`) once the
/// pid is seen dead, so a reused pid is never touched.
struct Reaper(Option<u32>);

impl Drop for Reaper {
    fn drop(&mut self) {
        let Some(pid) = self.0 else { return };
        let mut sys = System::new();
        let pid = Pid::from_u32(pid);
        sys.refresh_processes(ProcessesToUpdate::Some(&[pid]), true);
        // Only the fake: a pid Windows has reused belongs to someone else.
        if let Some(p) = sys.process(pid) {
            if p.name().to_string_lossy().starts_with("oxl-fake-suite") {
                p.kill();
            }
        }
    }
}

/// Poll `cond` every 20 ms until it holds or `within` passes.
fn eventually(within: Duration, mut cond: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + within;
    loop {
        if cond() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn host_started() -> Value {
    json!({"v":1,"event":"host_started","at":"x","host":"WS01","output_id":"WS01_20260724T045726","capture_type":"velociraptor"})
}

#[test]
fn argv_keeps_odd_paths_as_one_argument() {
    let odd = PathBuf::from("-x dir/ünï cöde");
    let item = PathBuf::from("/cases/WS01-20261214093000");
    let bare = RunSpec {
        binary: "TriageSuite".into(),
        capture: odd.clone(),
        item_dir: item.clone(),
        ..RunSpec::default()
    };
    let want: Vec<OsString> = vec![
        "run".into(),
        "--out".into(),
        item.join("out").into(),
        "--csv".into(),
        "--layout".into(),
        "velo".into(),
        "--no-progress".into(),
        "--progress-json".into(),
        item.join("progress.jsonl").into(),
        "--cancel-on-stdin-eof".into(),
        "--".into(),
        "-x dir/ünï cöde".into(),
    ];
    assert_eq!(runner::argv(&bare), want);

    // Every option set: each one present once, the capture still last and
    // whole, values that start with `-` joined to their flag.
    let full = RunSpec {
        config: Some(PathBuf::from("/cfg/triage.toml")),
        profile: Some("-quick".into()),
        start_utc: Some("2026-07-01T00:00:00Z".into()),
        end_utc: Some("2026-07-31T23:59:59Z".into()),
        only: vec!["evtx".into(), "registry".into()],
        skip: vec!["hayabusa".into()],
        skip_hashes: true,
        jobs: Some(4),
        heavy_jobs: Some(2),
        ..bare.clone()
    };
    let args = runner::argv(&full);
    let tail: Vec<OsString> = vec![
        "--config".into(),
        PathBuf::from("/cfg/triage.toml").into(),
        "--profile=-quick".into(),
        "--start=2026-07-01T00:00:00Z".into(),
        "--end=2026-07-31T23:59:59Z".into(),
        "--only=evtx,registry".into(),
        "--skip=hayabusa".into(),
        "--skip-hashes".into(),
        "--jobs".into(),
        "4".into(),
        "--heavy-jobs".into(),
        "2".into(),
        "--".into(),
        "-x dir/ünï cöde".into(),
    ];
    assert_eq!(&args[..10], &want[..10]);
    assert_eq!(&args[10..], &tail[..]);
    assert_eq!(args.iter().filter(|a| *a == "-x dir/ünï cöde").count(), 1);
    assert!(!args.iter().any(|a| a == "--overwrite"));
}

#[test]
fn a_scripted_run_reports_progress_and_exit() {
    let d = oxl_fixtures::tempdir().unwrap();
    let spec = scripted(
        d.path(),
        json!({
            "stdout": "hello from the fake\n",
            "stderr": "a warning on stderr\n",
            "events": [
                {"after_ms": 0, "line": {"v":1,"event":"run_started","at":"x","inputs":["c"],"out":"o","layout":"velo"}},
                {"after_ms": 0, "line": host_started()},
                {"after_ms": 0, "line": {"v":1,"event":"tool_started","at":"x","host":"WS01","output_id":"WS01_20260724T045726","tool":"evtx"}},
                {"after_ms": 50, "line": {"v":1,"event":"tool_finished","at":"x","host":"WS01","output_id":"WS01_20260724T045726","tool":"evtx","status":"failed","rows":12,"duration_ms":40,"message":"bad chunk"}},
                {"after_ms": 0, "line": "not json at all"},
                {"after_ms": 0, "line": {"v":1,"event":"host_finished","at":"x","host":"WS01","output_id":"WS01_20260724T045726","status":"partial","run_dir":"o/WS01"}},
                {"after_ms": 0, "line": {"v":1,"event":"run_finished","at":"x","exit_code":5,"manifest":"o/m.json"}}
            ],
            "exit": 5
        }),
    );
    let item = spec.item_dir.clone();
    let (tx, rx) = mpsc::channel::<RunProgress>();
    let run = runner::spawn(spec, move |p| {
        let _ = tx.send(p.clone());
    })
    .unwrap();
    let outcome = run.wait();

    assert_eq!(outcome.exit_code, Some(5));
    assert!(!outcome.cancelled);
    let p = &outcome.progress;
    assert_eq!(p.exit_code, Some(5));
    assert_eq!(p.manifest.as_deref(), Some("o/m.json"));
    assert_eq!(p.hosts.len(), 1);
    assert_eq!(p.hosts[0].output_id, "WS01_20260724T045726");
    assert_eq!(p.hosts[0].status, HostStatus::Partial);
    let tool = &p.hosts[0].tools[0];
    assert_eq!(
        (tool.tool.as_str(), tool.status, tool.rows),
        ("evtx", ToolStatus::Failed, Some(12))
    );
    // The window was told as the stream grew, and last of all the whole run.
    let seen: Vec<RunProgress> = rx.try_iter().collect();
    assert!(!seen.is_empty(), "on_progress was never called");
    assert_eq!(seen.last(), Some(&outcome.progress));
    // Both streams went to the item's log.
    let log = std::fs::read_to_string(item.join("run.log")).unwrap();
    assert!(log.contains("hello from the fake"), "{log}");
    assert!(log.contains("a warning on stderr"), "{log}");
}

#[test]
fn graceful_cancel_exits_7() {
    let d = oxl_fixtures::tempdir().unwrap();
    // The replay waits 30 s after the first host: the cancel lands mid-way,
    // so the only `run_finished` is the one the cancel writes.
    let spec = scripted(
        d.path(),
        json!({
            "events": [
                {"after_ms": 0, "line": host_started()},
                {"after_ms": 30000, "line": {"v":1,"event":"run_finished","at":"x","exit_code":0,"manifest":null}}
            ],
            "exit": 0
        }),
    );
    let (tx, rx) = mpsc::channel::<RunProgress>();
    let run = runner::spawn_with_limits(spec, RunLimits::default(), move |p| {
        let _ = tx.send(p.clone());
    })
    .unwrap();
    let started = rx
        .recv_timeout(Duration::from_secs(10))
        .expect("the run reported no progress");
    assert_eq!(started.hosts.len(), 1);
    let at = Instant::now();
    run.cancel();
    let outcome = run.wait();

    assert_eq!(outcome.exit_code, Some(7));
    assert!(outcome.cancelled);
    assert_eq!(outcome.progress.exit_code, Some(7));
    // Graceful: it ended on its own, well inside the 10 s grace.
    assert!(at.elapsed() < Duration::from_secs(5), "{:?}", at.elapsed());
}

#[test]
fn a_canceller_cancels_a_run_another_thread_is_waiting_on() {
    let d = oxl_fixtures::tempdir().unwrap();
    // A 30 s gap after the first host: the cancel lands mid-replay.
    let spec = scripted(
        d.path(),
        json!({
            "events": [
                {"after_ms": 0, "line": host_started()},
                {"after_ms": 30000, "line": {"v":1,"event":"run_finished","at":"x","exit_code":0,"manifest":null}}
            ],
            "exit": 0
        }),
    );
    let (tx, rx) = mpsc::channel::<RunProgress>();
    let run = runner::spawn_with_limits(spec, RunLimits::default(), move |p| {
        let _ = tx.send(p.clone());
    })
    .unwrap();
    let canceller = run.canceller();
    // The handle is gone into the waiting thread; only the canceller is left.
    let waiter = thread::spawn(move || run.wait());
    rx.recv_timeout(Duration::from_secs(10))
        .expect("the run reported no progress");
    assert!(!waiter.is_finished());

    let at = Instant::now();
    let from_elsewhere = canceller.clone();
    thread::spawn(move || from_elsewhere.cancel())
        .join()
        .unwrap();
    let outcome = waiter.join().unwrap();

    assert_eq!(outcome.exit_code, Some(7), "graceful, not killed");
    assert!(outcome.cancelled);
    assert_eq!(outcome.progress.exit_code, Some(7));
    assert!(at.elapsed() < Duration::from_secs(5), "{:?}", at.elapsed());
    // A cancel after the run has ended changes nothing and does not fail.
    canceller.cancel();
}

#[test]
fn a_hung_run_is_killed_after_the_grace() {
    let d = oxl_fixtures::tempdir().unwrap();
    // `hang`: the fake ignores its stdin and never exits by itself.
    let spec = scripted(
        d.path(),
        json!({"events": [{"after_ms": 0, "line": host_started()}], "exit": 0, "hang": true}),
    );
    let (tx, rx) = mpsc::channel::<RunProgress>();
    let run = runner::spawn_with_limits(spec, short_grace(), move |p| {
        let _ = tx.send(p.clone());
    })
    .unwrap();
    rx.recv_timeout(Duration::from_secs(10))
        .expect("the run reported no progress");
    let at = Instant::now();
    run.cancel();
    let outcome = run.wait();
    let took = at.elapsed();

    // It got its grace, and was then killed.
    assert!(took >= Duration::from_millis(900), "{took:?}");
    assert!(took < Duration::from_secs(5), "{took:?}");
    assert!(outcome.cancelled);
    assert_eq!(outcome.exit_code, None, "a killed run has no exit code");
    assert_eq!(outcome.progress.exit_code, None);
    assert_eq!(outcome.progress.hosts.len(), 1);
}

#[test]
fn dropping_the_handle_kills_the_grandchild() {
    let d = oxl_fixtures::tempdir().unwrap();
    let spec = scripted(
        d.path(),
        json!({"events": [], "exit": 0, "grandchild": true, "hang": true}),
    );
    let pid_file = spec.item_dir.join("grandchild.pid");
    let run = runner::spawn(spec, |_| {}).unwrap();
    let mut reaper = Reaper(None);
    assert!(
        eventually(Duration::from_secs(10), || pid_file.exists()),
        "the fake never started its grandchild"
    );
    let mut pid = None;
    assert!(eventually(Duration::from_secs(2), || {
        pid = std::fs::read_to_string(&pid_file)
            .ok()
            .and_then(|t| t.trim().parse::<u32>().ok());
        pid.is_some()
    }));
    let pid = pid.unwrap();
    reaper.0 = Some(pid);
    assert!(alive(pid), "the grandchild is not running");

    drop(run);
    assert!(
        eventually(Duration::from_secs(5), || !alive(pid)),
        "the grandchild {pid} outlived its dropped run"
    );
    reaper.0 = None;
}

#[test]
fn the_log_stops_at_the_cap() {
    let d = oxl_fixtures::tempdir().unwrap();
    // Far more than a pipe holds on either stream: the run only exits if the
    // log keeps draining past the cap.
    let spec = scripted(
        d.path(),
        json!({
            "stdout": "a".repeat(200 * 1024),
            "stderr": "b".repeat(200 * 1024),
            "events": [],
            "exit": 0
        }),
    );
    let item = spec.item_dir.clone();
    let limits = RunLimits {
        log_cap: 1024,
        ..short_grace()
    };
    let outcome = runner::spawn_with_limits(spec, limits, |_| {})
        .unwrap()
        .wait();
    assert_eq!(outcome.exit_code, Some(0));

    let log = std::fs::read(item.join("run.log")).unwrap();
    let marker = b"[log truncated at 1 KiB]\n";
    assert!(log.ends_with(marker), "{}", String::from_utf8_lossy(&log));
    let head = &log[..log.len() - marker.len()];
    // The cap's worth of output, then the newline that ends it, then the
    // closing line: once.
    assert_eq!(head.len(), 1025);
    assert_eq!(head[1024], b'\n');
    assert!(head[..1024].iter().all(|b| *b == b'a' || *b == b'b'));
    // The default cap is P6's 50 MiB, and the grace P7's 10 s.
    assert_eq!(RunLimits::default().log_cap, 50 * 1024 * 1024);
    assert_eq!(runner::cap_text(RunLimits::default().log_cap), "50 MiB");
    assert_eq!(RunLimits::default().grace, Duration::from_secs(10));
}
