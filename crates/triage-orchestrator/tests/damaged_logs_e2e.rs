//! `run` over event logs that lost data: they count as parsed, so the exit
//! code, the manifest, the process log and the progress stream have to say it.

use assert_cmd::Command;
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::TempDir;
use triage_testkit::evtx::{simple_event, EvtxBuilder};
use triage_testkit::suite;
use triage_testkit::synthetic::write_collection;

const LOGS: &str = "uploads/auto/C%3A/Windows/System32/winevt/Logs";
const HEADER: usize = 0x1000;
const CHUNK: usize = 0x1_0000;

/// A log of two chunks, with records 1 and 2 in the first and 3 in the other.
fn log() -> Vec<u8> {
    let mut log = EvtxBuilder::new();
    for ids in [&[1, 2][..], &[3]] {
        let chunk = log.chunk();
        for &id in ids {
            let time = "2026-01-01T00:00:00.0000000Z";
            chunk.record(id, 0, |r| simple_event(r, 4624, id, time, "Security"), None);
        }
    }
    log.build()
}

/// The log cut off in its second chunk.
fn cut() -> Vec<u8> {
    let mut log = log();
    log.truncate(HEADER + CHUNK + CHUNK / 2);
    log
}

/// The log without the signature of the last record of its first chunk.
fn bad_record() -> Vec<u8> {
    let mut log = log();
    let chunk = &log[HEADER..HEADER + CHUNK];
    let at = chunk
        .windows(4)
        .rposition(|w| w == b"\x2a\x2a\0\0")
        .unwrap();
    log[HEADER + at..HEADER + at + 4].fill(b'X');
    log
}

struct Ran {
    code: Option<i32>,
    stderr: String,
    /// EvtxTriage's entry in the manifest.
    entry: Value,
    manifest_exit: Value,
    /// EvtxTriage's `tool_finished`, and the host's `host_finished`.
    tool: Value,
    host: Value,
    process_log: String,
}

fn run(logs: &[(&str, Vec<u8>)]) -> Ran {
    let dir = TempDir::new().unwrap();
    let collection = dir.path().join("Collection-WS01-2026");
    write_collection(&collection, "WS01");
    fs::create_dir_all(collection.join(LOGS)).unwrap();
    for (name, bytes) in logs {
        fs::write(collection.join(LOGS).join(name), bytes).unwrap();
    }
    let (out, stream) = (dir.path().join("out"), dir.path().join("progress.jsonl"));
    let run = Command::from_std(suite::command(env!("CARGO_BIN_EXE_TriageSuite")))
        .args(["run", "--no-validate", "--csv", "--only", "evtx"])
        .args(["--skip", "hayabusa,takajo", "--progress-json"])
        .args([stream.as_os_str(), "--out".as_ref(), out.as_os_str()])
        .arg(&collection)
        .output()
        .unwrap();
    let json = |text: &str| -> Value { serde_json::from_str(text).unwrap() };
    let manifest = json(&fs::read_to_string(out.join("run_manifest.json")).unwrap());
    let events = fs::read_to_string(&stream).unwrap();
    let event = |name: &str| {
        let mut events = events.lines().map(json);
        events.find(|e| e["event"] == name).unwrap()
    };
    let process_log = files(&out)
        .into_iter()
        .filter_map(|path| fs::read_to_string(path).ok())
        .find(|text| text.contains("records: ") && text.contains("parsed: "))
        .expect("a process log");
    Ran {
        code: run.status.code(),
        stderr: String::from_utf8(run.stderr).unwrap(),
        entry: manifest["hosts"][0]["tools"][0].clone(),
        manifest_exit: manifest["final_exit_status"].clone(),
        tool: event("tool_finished"),
        host: event("host_finished"),
        process_log,
    }
}

fn files(dir: &Path) -> Vec<PathBuf> {
    let entries = fs::read_dir(dir).unwrap().map(|e| e.unwrap().path());
    let nested = entries.map(|p| if p.is_dir() { files(&p) } else { vec![p] });
    nested.flatten().collect()
}

#[test]
fn a_log_that_lost_a_chunk_makes_the_run_partial() {
    let ran = run(&[("Security.evtx", cut()), ("System.evtx", log())]);
    assert_eq!(ran.code, Some(5), "{}", ran.stderr);
    assert_eq!(ran.manifest_exit, 5);
    // It is no failure: its other rows are there, and a rerun gives the same.
    assert_eq!(
        (&ran.entry["parsed"], &ran.entry["failed"]),
        (&2.into(), &0.into())
    );
    // Five events, each in the main file and in that of its channel.
    assert_eq!(ran.entry["records"], 10);
    assert_eq!(ran.entry["damaged"], 1);
    let samples = ran.entry["damaged_samples"].as_array().unwrap();
    let sample = samples[0].as_str().unwrap();
    assert_eq!(samples.len(), 1);
    assert!(sample.contains("Security.evtx"), "{sample}");
    assert!(sample.ends_with(": lost 1 chunk (64 KB block)"), "{sample}");

    assert_eq!(
        (&ran.tool["status"], &ran.host["status"]),
        (&"ok".into(), &"partial".into())
    );
    assert_eq!(ran.tool["message"], "1 file(s) damaged, read in part");
    assert!(
        ran.stderr.contains("10 records, 1 file(s) damaged"),
        "{}",
        ran.stderr
    );
    let line = ran.process_log.lines().find(|l| l.contains("damaged: "));
    let line = line.expect("a line in the process log");
    assert!(line.contains("Security.evtx"), "{line}");
}

/// As EvtxTriage by itself does: reported, with the exit code left alone.
#[test]
fn a_log_that_lost_a_record_is_reported_only() {
    let ran = run(&[("Security.evtx", bad_record())]);
    assert_eq!(ran.code, Some(0), "{}", ran.stderr);
    assert_eq!(ran.host["status"], "ok");
    assert_eq!(ran.entry["damaged"], 1, "{}", ran.entry);
    let sample = ran.entry["damaged_samples"][0].as_str().unwrap();
    assert!(sample.ends_with(": lost 1 record or more"), "{sample}");
}

#[test]
fn a_whole_log_says_nothing_of_damage() {
    let ran = run(&[("Security.evtx", log())]);
    assert_eq!(ran.code, Some(0), "{}", ran.stderr);
    assert!(ran.entry.get("damaged").is_none(), "{}", ran.entry);
    assert!(ran.entry.get("damaged_samples").is_none());
    assert!(ran.tool["message"].is_null(), "{}", ran.tool);
    assert!(!ran.process_log.contains("damaged"));
}
