//! `run --progress-json <path>`: the JSONL stream a front end (OxideLens)
//! tails to show a run's progress. Drives the real binary and checks the
//! stream against the manifest the same run wrote, so the two records of one
//! run cannot drift apart.
//!
//! Runs with `--no-validate` over the minimal synthetic collection, and a
//! `--config` whose Hayabusa binary does not exist, so the external tools
//! report deterministically (`not_found`, then Takajo `skipped`) whether or
//! not Hayabusa is installed on the machine running the suite.

use assert_cmd::Command;
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::TempDir;
use triage_testkit::suite;
use triage_testkit::synthetic::{write_collection, write_collection_zip};

const STAMP: &str = "2026-03-13T192553Z";

/// A config whose Hayabusa `bin` names a file that does not exist.
fn missing_hayabusa_config(dir: &Path) -> PathBuf {
    let config = dir.join("triage.toml");
    let missing = dir.join("no-such-dir").join("hayabusa-missing");
    fs::write(
        &config,
        format!("[hayabusa]\nbin = '{}'\n", missing.to_str().unwrap()),
    )
    .unwrap();
    config
}

fn run(args: &[&str]) -> std::process::Output {
    Command::from_std(suite::command(env!("CARGO_BIN_EXE_TriageSuite")))
        .env("TRIAGE_RUN_STAMP", STAMP)
        .args(args)
        .output()
        .unwrap()
}

fn events(path: &Path) -> Vec<Value> {
    let text = fs::read_to_string(path).expect("progress stream must exist");
    assert!(text.ends_with('\n'), "every line is terminated: {text:?}");
    text.lines()
        .map(|line| {
            serde_json::from_str(line).unwrap_or_else(|e| panic!("not JSON ({e}): {line:?}"))
        })
        .collect()
}

fn named<'a>(events: &'a [Value], name: &str) -> Vec<&'a Value> {
    events.iter().filter(|e| e["event"] == name).collect()
}

fn manifest(out: &Path) -> Value {
    let text = fs::read_to_string(out.join("run_manifest.json")).expect("manifest must exist");
    serde_json::from_str(&text).unwrap()
}

/// The stderr lines that carry no duration, with `out` replaced so two runs
/// into different output roots compare equal.
fn timeless_lines(stderr: &[u8], out: &Path) -> Vec<String> {
    let text = String::from_utf8_lossy(stderr).replace(out.to_str().unwrap(), "<OUT>");
    text.lines()
        .filter(|line| !carries_duration(line))
        .map(str::to_string)
        .collect()
}

/// `fmt_dur` renders `3s` or `1m4s`; a line holding such a token is a timing
/// line.
fn carries_duration(line: &str) -> bool {
    line.split(|c: char| !c.is_ascii_alphanumeric())
        .any(|token| {
            let Some(digits) = token.strip_suffix('s') else {
                return false;
            };
            let digits = digits.replace('m', "");
            !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit())
        })
}

/// A per-host identity: the manifest's `host` and its unique `output_id`.
fn identity(e: &Value) -> (String, String) {
    let field = |k: &str| {
        e[k].as_str()
            .unwrap_or_else(|| panic!("{k} must be a string: {e}"))
            .to_string()
    };
    (field("host"), field("output_id"))
}

/// The structural checks shared by every run: tool pairs match, and the
/// hosts and per-host tool sets equal the manifest's, keyed by `output_id`
/// because `host` repeats when one machine is collected twice.
fn assert_stream_matches_manifest(evs: &[Value], m: &Value) {
    // Every tool_started has a later tool_finished for the same collection
    // and tool.
    for (i, started) in evs.iter().enumerate() {
        if started["event"] != "tool_started" {
            continue;
        }
        assert!(
            evs[i + 1..].iter().any(|e| e["event"] == "tool_finished"
                && identity(e) == identity(started)
                && e["tool"] == started["tool"]),
            "no tool_finished for {started}"
        );
    }
    for finished in named(evs, "tool_finished") {
        let status = finished["status"].as_str().unwrap();
        assert!(
            ["ok", "failed", "skipped", "not_found", "cancelled"].contains(&status),
            "{finished}"
        );
        assert!(finished["duration_ms"].is_u64(), "{finished}");
        assert!(
            finished["rows"].is_u64() || finished["rows"].is_null(),
            "{finished}"
        );
        assert!(
            finished["message"].is_string() || finished["message"].is_null(),
            "{finished}"
        );
    }

    // Hosts equal the manifest's, each started once and finished once.
    let hosts = m["hosts"].as_array().unwrap();
    let manifest_hosts: BTreeSet<(String, String)> = hosts.iter().map(identity).collect();
    assert_eq!(manifest_hosts.len(), hosts.len(), "output_id is unique");
    for event in ["host_started", "host_finished"] {
        let streamed: Vec<(String, String)> = named(evs, event).into_iter().map(identity).collect();
        assert_eq!(streamed.len(), hosts.len(), "one {event} per host");
        let streamed: BTreeSet<(String, String)> = streamed.into_iter().collect();
        assert_eq!(streamed, manifest_hosts, "{event}");
    }
    for e in named(evs, "host_started") {
        assert_eq!(e["capture_type"], m["capture_type"], "{e}");
    }
    for e in named(evs, "host_finished") {
        let status = e["status"].as_str().unwrap();
        assert!(
            ["ok", "partial", "failed", "cancelled"].contains(&status),
            "{e}"
        );
    }

    // Tools per host equal the manifest's: in-process keys, plus each
    // external report folded to its `--skip` key (`takajo-automagic` is
    // Takajo's).
    for host in hosts {
        let id = identity(host);
        let mut expected: BTreeSet<String> = host["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["key"].as_str().unwrap().to_string())
            .collect();
        for ext in host["external_tools"].as_array().unwrap() {
            let report = ext["tool"].as_str().unwrap();
            let key = ["hayabusa", "takajo"]
                .into_iter()
                .find(|k| report == *k || report.starts_with(&format!("{k}-")))
                .unwrap_or_else(|| panic!("unknown external report {report}"));
            expected.insert(key.to_string());
        }
        let streamed: BTreeSet<String> = named(evs, "tool_finished")
            .into_iter()
            .filter(|e| identity(e) == id)
            .map(|e| e["tool"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(streamed, expected, "collection {id:?}");
    }
}

#[test]
fn progress_stream_matches_the_manifest() {
    let td = TempDir::new().unwrap();
    let coll = td.path().join("Collection-WS01-2026");
    write_collection(&coll, "WS01");
    let config = missing_hayabusa_config(td.path());
    let out = td.path().join("out");
    let stream = td.path().join("progress.jsonl");

    let common = |out: &Path| -> Vec<String> {
        vec![
            "run".into(),
            "--no-validate".into(),
            coll.to_str().unwrap().into(),
            "--out".into(),
            out.to_str().unwrap().into(),
            "--csv".into(),
            "--only".into(),
            "evtx,mft".into(),
            "--config".into(),
            config.to_str().unwrap().into(),
        ]
    };
    let mut with_flag = common(&out);
    with_flag.extend(["--progress-json".into(), stream.to_str().unwrap().into()]);
    let with_flag: Vec<&str> = with_flag.iter().map(String::as_str).collect();
    let o = run(&with_flag);
    let code = o.status.code().expect("exit code");

    let evs = events(&stream);
    for e in &evs {
        assert_eq!(e["v"], 1, "{e}");
        let at = e["at"].as_str().unwrap_or_else(|| panic!("at: {e}"));
        assert!(at.ends_with('Z') && at.len() == 28, "suite ISO 8601: {at}");
    }

    // First and last.
    let first = evs.first().unwrap();
    assert_eq!(first["event"], "run_started", "{first}");
    assert_eq!(first["inputs"], serde_json::json!([coll.to_str().unwrap()]));
    assert_eq!(first["out"], out.to_str().unwrap());
    assert_eq!(first["layout"], "velo");
    let last = evs.last().unwrap();
    assert_eq!(last["event"], "run_finished", "{last}");
    assert_eq!(last["exit_code"], code, "{last}");
    let m = manifest(&out);
    let run_id = m["run_id"].as_str().unwrap();
    let named_manifest = Path::new(last["manifest"].as_str().unwrap());
    assert_eq!(
        named_manifest,
        out.join(format!("run_manifest_{run_id}.json")),
        "{last}"
    );
    assert!(named_manifest.is_file(), "{last}");
    assert_eq!(named(&evs, "run_started").len(), 1);
    assert_eq!(named(&evs, "run_finished").len(), 1);

    assert_stream_matches_manifest(&evs, &m);
    for e in named(&evs, "host_finished") {
        let run_dir = Path::new(e["run_dir"].as_str().unwrap());
        assert_eq!(run_dir, out.join(format!("Processed-WS01-{STAMP}")), "{e}");
    }
    assert!(m["hosts"][0]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .any(|t| t["key"] == "evtx"));
    let status_of = |tool: &str| -> String {
        named(&evs, "tool_finished")
            .into_iter()
            .find(|e| e["tool"] == tool)
            .map(|e| e["status"].as_str().unwrap().to_string())
            .unwrap()
    };
    assert_eq!(status_of("hayabusa"), "not_found");
    assert_eq!(status_of("takajo"), "skipped");
    assert_eq!(status_of("evtx"), "ok");
    let evtx = named(&evs, "tool_finished")
        .into_iter()
        .find(|e| e["tool"] == "evtx")
        .unwrap();
    assert_eq!(evtx["rows"], 0, "{evtx}");

    // stderr is the same run's without the flag, timing lines aside.
    let plain_out = td.path().join("plain").join("out");
    let without: Vec<String> = common(&plain_out);
    let without: Vec<&str> = without.iter().map(String::as_str).collect();
    let plain = run(&without);
    assert_eq!(plain.status.code(), Some(code));
    assert_eq!(
        timeless_lines(&o.stderr, &out),
        timeless_lines(&plain.stderr, &plain_out),
    );
    assert!(!timeless_lines(&o.stderr, &out).is_empty());
}

/// One machine collected twice in one run: both collections report `host`
/// `WS01`, and only `output_id` tells their events apart.
#[test]
fn a_machine_collected_twice_streams_two_output_ids() {
    let td = TempDir::new().unwrap();
    let folder = td.path().join("captures");
    write_collection(&folder.join("Collection-WS01-a"), "WS01");
    write_collection(&folder.join("Collection-WS01-b"), "WS01");
    let config = missing_hayabusa_config(td.path());
    let out = td.path().join("out");
    let stream = td.path().join("progress.jsonl");

    let o = run(&[
        "run",
        "--no-validate",
        folder.to_str().unwrap(),
        "--out",
        out.to_str().unwrap(),
        "--only",
        "evtx",
        "--config",
        config.to_str().unwrap(),
        "--progress-json",
        stream.to_str().unwrap(),
    ]);
    assert_eq!(o.status.code(), Some(0), "{o:?}");

    let evs = events(&stream);
    let m = manifest(&out);
    assert_eq!(m["hosts"].as_array().unwrap().len(), 2);
    assert_stream_matches_manifest(&evs, &m);
    let ids: BTreeSet<String> = named(&evs, "host_finished")
        .into_iter()
        .map(|e| identity(e).1)
        .collect();
    assert_eq!(ids.len(), 2, "{ids:?}");
}

#[test]
fn extraction_is_reported_for_a_zip_input() {
    let td = TempDir::new().unwrap();
    let zip = td.path().join("Collection-WS01.zip");
    write_collection_zip(&zip, "", "WS01");
    let config = missing_hayabusa_config(td.path());
    let out = td.path().join("out");
    let stream = td.path().join("progress.jsonl");

    let o = run(&[
        "run",
        "--no-validate",
        zip.to_str().unwrap(),
        "--out",
        out.to_str().unwrap(),
        "--only",
        "evtx",
        "--config",
        config.to_str().unwrap(),
        "--progress-json",
        stream.to_str().unwrap(),
    ]);
    assert_eq!(o.status.code(), Some(0), "{o:?}");

    let evs = events(&stream);
    let order: Vec<&str> = evs.iter().map(|e| e["event"].as_str().unwrap()).collect();
    let pos = |name: &str| order.iter().position(|e| *e == name).unwrap();
    assert!(pos("run_started") < pos("extract_started"), "{order:?}");
    assert!(
        pos("extract_started") < pos("extract_finished"),
        "{order:?}"
    );
    assert!(pos("extract_finished") < pos("host_started"), "{order:?}");
    let finished = named(&evs, "extract_finished")[0];
    assert_eq!(finished["archive"], zip.to_str().unwrap(), "{finished}");
    assert_eq!(finished["status"], "extracted", "{finished}");
    assert_eq!(
        named(&evs, "extract_started")[0]["archive"],
        zip.to_str().unwrap()
    );
}

/// A rejected input still writes its manifest, so the stream still ends in
/// `run_finished` naming it.
#[test]
fn a_rejected_input_still_finishes_the_stream() {
    let td = TempDir::new().unwrap();
    let out = td.path().join("out");
    let stream = td.path().join("progress.jsonl");
    let missing = td.path().join("no-such-capture");

    let o = run(&[
        "run",
        missing.to_str().unwrap(),
        "--out",
        out.to_str().unwrap(),
        "--progress-json",
        stream.to_str().unwrap(),
    ]);
    assert_eq!(o.status.code(), Some(3), "{o:?}");

    let evs = events(&stream);
    assert_eq!(evs.first().unwrap()["event"], "run_started");
    let last = evs.last().unwrap();
    assert_eq!(last["event"], "run_finished", "{last}");
    assert_eq!(last["exit_code"], 3);
    let run_id = manifest(&out)["run_id"].as_str().unwrap().to_string();
    let named_manifest = Path::new(last["manifest"].as_str().unwrap());
    assert_eq!(
        named_manifest,
        out.join(format!("run_manifest_{run_id}.json"))
    );
    assert!(named_manifest.is_file());
    assert!(named(&evs, "host_started").is_empty());
}

/// The stream is opened with `create_new`: an existing file is never
/// overwritten or appended to, and the run stops with exit 4 before it
/// touches the evidence.
#[test]
fn existing_progress_file_is_refused() {
    let td = TempDir::new().unwrap();
    let coll = td.path().join("Collection-WS01-2026");
    write_collection(&coll, "WS01");
    let out = td.path().join("out");
    let stream = td.path().join("progress.jsonl");
    fs::write(&stream, "earlier run\n").unwrap();

    let o = run(&[
        "run",
        "--no-validate",
        coll.to_str().unwrap(),
        "--out",
        out.to_str().unwrap(),
        "--only",
        "evtx",
        "--progress-json",
        stream.to_str().unwrap(),
    ]);
    assert_eq!(o.status.code(), Some(4), "{o:?}");
    assert_eq!(fs::read_to_string(&stream).unwrap(), "earlier run\n");
    assert!(!out.join("run_manifest.json").exists());
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert!(stderr.contains("progress"), "{stderr}");
}

/// A usage error is caught before the stream opens, so no file appears and
/// the exit code is all the consumer gets.
#[test]
fn a_usage_error_writes_no_stream() {
    let td = TempDir::new().unwrap();
    let coll = td.path().join("Collection-WS01-2026");
    write_collection(&coll, "WS01");
    let stream = td.path().join("progress.jsonl");

    let o = run(&[
        "run",
        coll.to_str().unwrap(),
        "--out",
        td.path().join("out").to_str().unwrap(),
        "--only",
        "no-such-tool",
        "--progress-json",
        stream.to_str().unwrap(),
    ]);
    assert_eq!(o.status.code(), Some(2), "{o:?}");
    assert!(!stream.exists());
}
