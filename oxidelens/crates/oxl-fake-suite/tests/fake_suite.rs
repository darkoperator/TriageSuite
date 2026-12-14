//! The fake TriageSuite replays a script: the runner and queue tests spawn it
//! in place of the real binary to exercise progress tailing and cancel.

use serde_json::{json, Value};
use std::path::Path;
use std::process::{Command, Stdio};

const FAKE: &str = env!("CARGO_BIN_EXE_oxl-fake-suite");

fn script(dir: &Path, run: Value) -> std::path::PathBuf {
    let path = dir.join("script.json");
    let doc = json!({
        "protocol": 1,
        "version": "9.9.9-fake",
        "validate": {"exit": 0, "json": {"ok": true}},
        "config_check": {"exit": 2, "json": {"ok": false}},
        "run": run,
    });
    std::fs::write(&path, doc.to_string()).unwrap();
    path
}

fn lines(path: &Path) -> Vec<Value> {
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

#[test]
fn fake_suite_replays_its_script() {
    let tmp = tempfile::tempdir().unwrap();
    let source = tmp.path().join("source_run");
    std::fs::create_dir_all(source.join("sub")).unwrap();
    std::fs::write(source.join("sub").join("a.csv"), "x,y\n1,2\n").unwrap();
    let script = script(
        tmp.path(),
        json!({
            "events": [
                {"after_ms": 1, "line": {"v": 1, "event": "run_started", "at": "t0"}},
                {"after_ms": 1, "line": "{\"v\":1,\"event\":\"host_started\",\"at\":\"t1\"}"},
                {"after_ms": 1, "line": {"v": 1, "event": "run_finished", "at": "t2", "exit_code": 0, "manifest": null}},
            ],
            "exit": 0,
            "stdout": "hello out\n",
            "stderr": "hello err\n",
            "copy_run_from": source,
            "grandchild": false,
            "hang": false,
        }),
    );
    let item = tmp.path().join("WS01-item");
    let out = item.join("out");
    let progress = item.join("progress.jsonl");
    std::fs::create_dir_all(&item).unwrap();
    let output = Command::new(FAKE)
        .env("OXL_FAKE_SUITE_SCRIPT", &script)
        .args(["run", "WS01.zip", "--out"])
        .arg(&out)
        .arg("--progress-json")
        .arg(&progress)
        .args(["--config", "x.toml", "--only", "evtx"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&output.stdout), "hello out\n");
    assert_eq!(String::from_utf8_lossy(&output.stderr), "hello err\n");
    let events: Vec<String> = lines(&progress)
        .iter()
        .map(|e| e["event"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(events, ["run_started", "host_started", "run_finished"]);
    assert_eq!(
        std::fs::read_to_string(out.join("sub").join("a.csv")).unwrap(),
        "x,y\n1,2\n"
    );
}

#[test]
fn fake_suite_answers_capabilities_validate_and_config_check() {
    let tmp = tempfile::tempdir().unwrap();
    let script = script(tmp.path(), json!({"events": [], "exit": 0}));
    let run = |args: &[&str]| {
        Command::new(FAKE)
            .env("OXL_FAKE_SUITE_SCRIPT", &script)
            .args(args)
            .output()
            .unwrap()
    };
    let caps = run(&["capabilities", "--json"]);
    let v: Value = serde_json::from_slice(&caps.stdout).unwrap();
    assert_eq!(v["protocol"], 1);
    assert_eq!(v["version"], "9.9.9-fake");
    let validate = run(&["validate", "WS01.zip", "--json"]);
    assert_eq!(validate.status.code(), Some(0));
    assert_eq!(
        serde_json::from_slice::<Value>(&validate.stdout).unwrap(),
        json!({"ok": true})
    );
    let check = run(&["config", "check", "c.toml", "--json"]);
    assert_eq!(check.status.code(), Some(2));
    assert_eq!(
        serde_json::from_slice::<Value>(&check.stdout).unwrap(),
        json!({"ok": false})
    );
}

#[test]
fn fake_suite_cancels_on_stdin_eof_unless_it_hangs() {
    let tmp = tempfile::tempdir().unwrap();
    let script = script(
        tmp.path(),
        json!({
            "events": [
                {"after_ms": 0, "line": {"v": 1, "event": "run_started", "at": "t0"}},
                {"after_ms": 30000, "line": {"v": 1, "event": "run_finished", "at": "t9", "exit_code": 0, "manifest": null}},
            ],
            "exit": 0,
            "grandchild": true,
        }),
    );
    let item = tmp.path().join("WS01-item");
    std::fs::create_dir_all(&item).unwrap();
    let progress = item.join("progress.jsonl");
    let mut child = Command::new(FAKE)
        .env("OXL_FAKE_SUITE_SCRIPT", &script)
        .args(["run", "WS01.zip", "--out"])
        .arg(item.join("out"))
        .arg("--progress-json")
        .arg(&progress)
        .arg("--cancel-on-stdin-eof")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let stdin = child.stdin.take().unwrap();
    // Wait for the first event, so the cancel lands mid-replay.
    for _ in 0..500 {
        if progress.exists() && !lines(&progress).is_empty() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    drop(stdin);
    let status = child.wait().unwrap();
    assert_eq!(status.code(), Some(7));
    let all = lines(&progress);
    let last = all.last().unwrap();
    assert_eq!(last["event"], "run_finished");
    assert_eq!(last["exit_code"], 7);
    assert!(last["manifest"].is_null());
    let pid: u32 = std::fs::read_to_string(item.join("grandchild.pid"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(pid > 0);
    // The grandchild outlives the fake by design; end it so the test leaks nothing.
    let killer = if cfg!(windows) {
        (
            "taskkill",
            vec!["/F".to_string(), "/PID".to_string(), pid.to_string()],
        )
    } else {
        ("kill", vec![pid.to_string()])
    };
    Command::new(killer.0).args(killer.1).output().unwrap();
}
