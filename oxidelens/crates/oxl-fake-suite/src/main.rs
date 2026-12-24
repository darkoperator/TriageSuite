//! A scripted stand-in for the `triage` binary, for the app's runner tests.
//!
//! Its behaviour comes from the JSON file named by `OXL_FAKE_SUITE_SCRIPT`:
//! `{protocol, version, commands, validate: {exit, json, delay_ms}, config_check: {exit, json,
//! delay_ms}, tools: {exit, json, delay_ms}, run: {events: [{after_ms, line}], exit, stdout, stderr, copy_run_from,
//! grandchild, hang, pid_file, record_args}}`. `run.pid_file` names a file
//! the run writes its pid to as it starts, so a test can tell whether a run
//! was started at all; with `run.record_args` the run writes its arguments,
//! as a JSON array of strings, to `<out>/../args.json` (the item folder).
//! Flags the fake does not use are accepted and ignored, as the real
//! suite's flag set grows. `commands` replaces the ones `capabilities` lists,
//! which are a suite's from before `tools`. A canned answer (`validate`,
//! `config_check`, `tools`) can also have `stderr`, lines printed before the
//! delay, and `args_file`, which the arguments are written to; without `json`
//! it prints nothing on stdout. The hidden `sleep` subcommand is the
//! grandchild: it only sleeps, so a test can check that a forced kill takes
//! the whole process tree.
//!
//! Test scaffolding: it panics on a malformed script or an I/O failure rather
//! than reporting it, because that is a broken test, not a case to handle.

use serde_json::{json, Value};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// The suite's exit code for a cancelled run.
const EXIT_CANCELLED: i32 = 7;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("sleep") => sleep_forever(),
        Some("capabilities") => capabilities(&load_script()),
        Some("validate") => canned(&load_script()["validate"], &args),
        Some("config") => canned(&load_script()["config_check"], &args),
        Some("tools") => canned(&load_script()["tools"], &args),
        Some("run") => run(&load_script()["run"], &args[1..]),
        other => {
            eprintln!("oxl-fake-suite: unknown subcommand {other:?}");
            std::process::exit(64);
        }
    }
}

fn load_script() -> Value {
    let path = std::env::var_os("OXL_FAKE_SUITE_SCRIPT").expect("OXL_FAKE_SUITE_SCRIPT is not set");
    let text = std::fs::read_to_string(&path).expect("script is unreadable");
    serde_json::from_str(&text).expect("script is not JSON")
}

fn sleep_forever() -> ! {
    loop {
        std::thread::sleep(Duration::from_secs(3600));
    }
}

fn capabilities(script: &Value) {
    let commands = script.get("commands").cloned().unwrap_or_else(|| {
        json!([
            "run",
            "validate",
            "config check",
            "capabilities",
            "duckdb regenerate"
        ])
    });
    let doc = json!({
        "protocol": script["protocol"],
        "version": script["version"],
        "commands": commands,
        "run_flags": ["progress-json", "cancel-on-stdin-eof"],
        "validate_flags": ["json"],
    });
    println!("{doc}");
}

/// Print `section.json` verbatim and exit with `section.exit`, after
/// `section.delay_ms` when the script gives one (a slow `validate`).
fn canned(section: &Value, args: &[String]) {
    if let Some(file) = section["args_file"].as_str() {
        std::fs::write(file, json!(args).to_string()).expect("args file");
    }
    for line in section["stderr"].as_array().into_iter().flatten() {
        eprintln!("{}", line.as_str().expect("a stderr line is text"));
    }
    std::thread::sleep(Duration::from_millis(
        section["delay_ms"].as_u64().unwrap_or(0),
    ));
    if let Some(json) = section.get("json") {
        println!("{json}");
    }
    std::process::exit(section["exit"].as_i64().unwrap_or(0) as i32);
}

/// The value after `--flag`, if the flag is present.
fn flag_value(args: &[String], flag: &str) -> Option<PathBuf> {
    let at = args.iter().position(|a| a == flag)?;
    args.get(at + 1).map(PathBuf::from)
}

/// An event's `line` is either a JSON value (written compactly) or text
/// (written as given).
fn event_text(line: &Value) -> String {
    match line {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

fn append(file: &Mutex<File>, text: &str) {
    let mut file = file.lock().unwrap();
    writeln!(file, "{text}").expect("progress write failed");
    file.flush().expect("progress flush failed");
}

fn run(run: &Value, args: &[String]) {
    let out = flag_value(args, "--out").expect("run needs --out");
    let progress_path = flag_value(args, "--progress-json").expect("run needs --progress-json");
    let hang = run["hang"].as_bool().unwrap_or(false);
    if let Some(pid_file) = run["pid_file"].as_str() {
        std::fs::write(pid_file, std::process::id().to_string()).expect("pid file");
    }
    let progress = Arc::new(Mutex::new(
        File::create(&progress_path).expect("progress file"),
    ));
    std::fs::create_dir_all(&out).expect("out dir");
    if run["record_args"].as_bool().unwrap_or(false) {
        let item = out.parent().expect("out has a parent");
        std::fs::write(item.join("args.json"), json!(args).to_string()).expect("args file");
    }

    print!("{}", run["stdout"].as_str().unwrap_or(""));
    eprint!("{}", run["stderr"].as_str().unwrap_or(""));
    std::io::stdout().flush().ok();
    std::io::stderr().flush().ok();

    if run["grandchild"].as_bool().unwrap_or(false) {
        spawn_grandchild(&out);
    }
    if args.iter().any(|a| a == "--cancel-on-stdin-eof") && !hang {
        watch_stdin(Arc::clone(&progress));
    }

    for event in run["events"].as_array().cloned().unwrap_or_default() {
        std::thread::sleep(Duration::from_millis(
            event["after_ms"].as_u64().unwrap_or(0),
        ));
        append(&progress, &event_text(&event["line"]));
    }
    if let Some(source) = run["copy_run_from"].as_str() {
        copy_tree(Path::new(source), &out);
    }
    if hang {
        sleep_forever();
    }
    std::process::exit(run["exit"].as_i64().unwrap_or(0) as i32);
}

/// Graceful cancel is the parent closing our stdin: on EOF record the
/// cancelled finish and exit 7, whatever the replay was doing.
fn watch_stdin(progress: Arc<Mutex<File>>) {
    std::thread::spawn(move || {
        let mut sink = [0u8; 256];
        let mut stdin = std::io::stdin();
        while matches!(stdin.read(&mut sink), Ok(n) if n > 0) {}
        let finished = json!({
            "v": 1, "event": "run_finished", "at": "1970-01-01T00:00:00Z",
            "exit_code": EXIT_CANCELLED, "manifest": null,
        });
        append(&progress, &finished.to_string());
        std::process::exit(EXIT_CANCELLED);
    });
}

/// Start ourselves in `sleep` mode and record its pid in the item folder,
/// `<out>/../grandchild.pid`. No shell: the executable and an argument vector.
fn spawn_grandchild(out: &Path) {
    let exe = std::env::current_exe().expect("current_exe");
    // The grandchild must outlive this process: the test is about it surviving
    // a graceful cancel, so waiting on it would defeat the purpose.
    #[allow(clippy::zombie_processes)]
    let child = Command::new(exe)
        .arg("sleep")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("grandchild spawn");
    let item = out.parent().expect("out has a parent");
    std::fs::write(item.join("grandchild.pid"), child.id().to_string()).expect("pid file");
}

fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("create copy target");
    for entry in std::fs::read_dir(from).expect("read copy source") {
        let entry = entry.expect("dir entry");
        let target = to.join(entry.file_name());
        if entry.file_type().expect("file type").is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            let mut dst = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&target)
                .expect("create copied file");
            dst.write_all(&std::fs::read(entry.path()).expect("read copied file"))
                .expect("write copied file");
        }
    }
}
