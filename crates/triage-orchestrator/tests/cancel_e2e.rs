//! A run stops cleanly when it is cancelled: OxideLens closes the child's
//! stdin (`--cancel-on-stdin-eof`), a terminal sends Ctrl-C, a supervisor
//! sends SIGTERM. Whichever way, the run kills the external tool it is
//! waiting on, writes its manifest with `final_exit_status` 7, skips the
//! DuckDB views and ends the progress stream with `run_finished` 7.
//!
//! Hayabusa's `bin` is a stub that writes its pid and then sleeps, so the
//! run is reliably inside an external tool when it is cancelled. Runs with
//! `--no-validate` over the minimal synthetic collection, like the other
//! external-tool tests.

use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::time::{Duration, Instant};
use sysinfo::{Pid, ProcessesToUpdate, System};
use tempfile::TempDir;
use triage_testkit::suite;
use triage_testkit::synthetic::{write_collection, write_sleeping_stub};

/// How long a cancelled run may take to exit.
const EXIT_WITHIN: Duration = Duration::from_secs(15);

struct Fixture {
    _td: TempDir,
    coll: PathBuf,
    out: PathBuf,
    progress: PathBuf,
    pid_file: PathBuf,
    config: PathBuf,
    stderr: PathBuf,
}

fn fixture() -> Fixture {
    let td = TempDir::new().unwrap();
    let coll = td.path().join("Collection-WS01-2026");
    write_collection(&coll, "WS01");
    let bin_dir = td.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let pid_file = td.path().join("hayabusa.pid");
    let stub = write_sleeping_stub(&bin_dir, "hayabusa", &pid_file);
    let config = td.path().join("triage.toml");
    fs::write(
        &config,
        format!(
            "[hayabusa]\nbin = '{}'\njson = false\nlogon_summary = false\n\n[takajo]\nenabled = false\n",
            stub.to_str().unwrap()
        ),
    )
    .unwrap();
    Fixture {
        coll,
        out: td.path().join("out"),
        progress: td.path().join("progress.jsonl"),
        pid_file,
        config,
        stderr: td.path().join("stderr.txt"),
        _td: td,
    }
}

/// Kills the run and the stub if a test fails before they exit, so a
/// failure does not leave a two-minute process behind.
struct Cleanup {
    run: Child,
    stub: Option<u32>,
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = self.run.kill();
        let _ = self.run.wait();
        if let Some(pid) = self.stub {
            let mut sys = System::new();
            let pid = Pid::from_u32(pid);
            sys.refresh_processes(ProcessesToUpdate::Some(&[pid]), true);
            if let Some(process) = sys.process(pid) {
                process.kill();
            }
        }
    }
}

fn start(f: &Fixture, extra: &[&str]) -> Cleanup {
    let mut cmd = suite::command(env!("CARGO_BIN_EXE_TriageSuite"));
    cmd.args([
        "run",
        "--no-validate",
        f.coll.to_str().unwrap(),
        "--out",
        f.out.to_str().unwrap(),
        "--csv",
        "--overwrite",
        "--config",
        f.config.to_str().unwrap(),
        "--progress-json",
        f.progress.to_str().unwrap(),
    ])
    .args(extra)
    .stdin(Stdio::piped())
    .stdout(Stdio::null())
    .stderr(fs::File::create(&f.stderr).unwrap());
    Cleanup {
        run: cmd.spawn().unwrap(),
        stub: None,
    }
}

fn events(path: &Path) -> Vec<Value> {
    fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect()
}

fn alive(pid: u32) -> bool {
    let mut sys = System::new();
    let pid = Pid::from_u32(pid);
    sys.refresh_processes(ProcessesToUpdate::Some(&[pid]), true);
    sys.process(pid).is_some()
}

/// Wait until Hayabusa has started and the stub has written its pid, and
/// return that pid.
fn wait_for_hayabusa(f: &Fixture, run: &mut Cleanup) -> u32 {
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        if let Some(status) = run.run.try_wait().unwrap() {
            panic!(
                "run exited ({status}) before Hayabusa started: {}",
                fs::read_to_string(&f.stderr).unwrap_or_default()
            );
        }
        let started = events(&f.progress)
            .iter()
            .any(|e| e["event"] == "tool_started" && e["tool"] == "hayabusa");
        let pid = fs::read_to_string(&f.pid_file)
            .ok()
            .and_then(|text| text.trim().parse::<u32>().ok());
        if let (true, Some(pid)) = (started, pid) {
            run.stub = Some(pid);
            return pid;
        }
        assert!(
            Instant::now() < deadline,
            "Hayabusa never started: {}",
            fs::read_to_string(&f.stderr).unwrap_or_default()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The run's exit code, which must arrive within `EXIT_WITHIN` of `from`.
fn exit_code_within(f: &Fixture, run: &mut Cleanup, from: Instant) -> i32 {
    loop {
        if let Some(status) = run.run.try_wait().unwrap() {
            return status.code().expect("the run exits, it is not killed");
        }
        assert!(
            from.elapsed() < EXIT_WITHIN,
            "a cancelled run must exit within {EXIT_WITHIN:?}: {}",
            fs::read_to_string(&f.stderr).unwrap_or_default()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// What every cancelled run leaves behind, however it was cancelled.
fn assert_cancelled_run(f: &Fixture, code: i32, stub_pid: u32) {
    let stderr = fs::read_to_string(&f.stderr).unwrap_or_default();
    assert_eq!(code, 7, "{stderr}");
    assert!(
        !alive(stub_pid),
        "the external tool (pid {stub_pid}) must have been killed"
    );

    let manifest: Value =
        serde_json::from_str(&fs::read_to_string(f.out.join("run_manifest.json")).unwrap())
            .unwrap();
    assert_eq!(manifest["final_exit_status"], 7, "{manifest}");

    assert!(
        !f.out.join("duckdb/views.sql").exists(),
        "a cancelled run writes no DuckDB views"
    );

    let evs = events(&f.progress);
    let last = evs.last().expect("the stream has events");
    assert_eq!(last["event"], "run_finished", "{evs:?}");
    assert_eq!(last["exit_code"], 7, "{evs:?}");
    assert!(last["manifest"].is_string(), "{last}");

    let hayabusa_finished: Vec<&Value> = evs
        .iter()
        .filter(|e| e["event"] == "tool_finished" && e["tool"] == "hayabusa")
        .collect();
    assert_eq!(hayabusa_finished.len(), 1, "{evs:?}");
    assert_eq!(hayabusa_finished[0]["status"], "cancelled", "{evs:?}");
    let host = evs
        .iter()
        .find(|e| e["event"] == "host_finished")
        .expect("the host that was running finishes");
    assert_eq!(host["status"], "cancelled", "{evs:?}");
}

#[test]
fn stdin_eof_cancels_a_running_external_tool() {
    let f = fixture();
    let mut run = start(&f, &["--cancel-on-stdin-eof"]);
    let stub_pid = wait_for_hayabusa(&f, &mut run);
    assert!(alive(stub_pid), "the stub is running before the cancel");

    drop(run.run.stdin.take());
    let code = exit_code_within(&f, &mut run, Instant::now());

    assert_cancelled_run(&f, code, stub_pid);
}

#[cfg(unix)]
#[test]
fn sigterm_cancels() {
    let f = fixture();
    let mut run = start(&f, &[]);
    let stub_pid = wait_for_hayabusa(&f, &mut run);
    assert!(alive(stub_pid), "the stub is running before the cancel");

    let sent = Instant::now();
    let status = std::process::Command::new("kill")
        .arg("-TERM")
        .arg(run.run.id().to_string())
        .status()
        .unwrap();
    assert!(status.success());
    let code = exit_code_within(&f, &mut run, sent);

    assert_cancelled_run(&f, code, stub_pid);
}

/// Without `--cancel-on-stdin-eof`, closing stdin changes nothing: the run
/// is still inside Hayabusa a moment later.
#[test]
fn stdin_eof_is_ignored_without_the_flag() {
    let f = fixture();
    let mut run = start(&f, &[]);
    let stub_pid = wait_for_hayabusa(&f, &mut run);

    drop(run.run.stdin.take());
    std::thread::sleep(Duration::from_secs(2));

    assert!(
        run.run.try_wait().unwrap().is_none(),
        "the run must keep going"
    );
    assert!(alive(stub_pid));
}
