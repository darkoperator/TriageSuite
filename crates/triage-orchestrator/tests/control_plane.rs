//! Control-plane contracts for `run`: how a tool's failures are accounted
//! for in the manifest and its exit status, and how a hostile hostname is
//! kept out of the output path.
//!
//! `manifest_preserves_host_and_uses_safe_output_id` uses the gate-passing
//! collection (`synthetic::write_gate_passing_collection`) so it runs with
//! the pre-flight gate active; `corrupt_only_run_exits_six_and_audits_failure`
//! cannot, for the reason stated at its own `--no-validate`.

use assert_cmd::Command;
use serde_json::Value;
use std::fs;
use triage_testkit::suite;
use triage_testkit::synthetic::write_gate_passing_collection;

#[test]
fn corrupt_only_run_exits_six_and_audits_failure() {
    let temp = tempfile::tempdir().unwrap();
    let capture = temp.path().join("capture");
    fs::create_dir_all(&capture).unwrap();
    fs::write(capture.join("broken.pf"), b"not a prefetch file").unwrap();
    let out = temp.path().join("out");

    Command::from_std(suite::command(env!("CARGO_BIN_EXE_TriageSuite")))
        .args([
            "run",
            capture.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
            // A bare directory holding one corrupt Prefetch file: a raw
            // capture with no hives and no event logs, deliberately, because
            // the point is a tool's failure accounting and not a collection's
            // completeness. The pre-flight gate would reject it first.
            "--no-validate",
            "--only",
            "pe",
        ])
        .assert()
        .code(6);

    let manifest: Value =
        serde_json::from_slice(&fs::read(out.join("run_manifest.json")).unwrap()).unwrap();
    assert_eq!(manifest["final_exit_status"], 6);
    assert_eq!(manifest["hosts"][0]["tools"][0]["corrupt"], 1);
    assert_eq!(manifest["hosts"][0]["tools"][0]["parsed"], 0);
}

#[test]
fn manifest_preserves_host_and_uses_safe_output_id() {
    let temp = tempfile::tempdir().unwrap();
    let collection = temp.path().join("Collection-hostile");
    write_gate_passing_collection(&collection, "../CON");
    let out = temp.path().join("out");

    Command::from_std(suite::command(env!("CARGO_BIN_EXE_TriageSuite")))
        .args([
            "run",
            collection.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
            "--only",
            "pe",
        ])
        .assert()
        .success();

    let manifest: Value =
        serde_json::from_slice(&fs::read(out.join("run_manifest.json")).unwrap()).unwrap();
    assert_eq!(manifest["hosts"][0]["host"], "../CON");
    let output_id = manifest["hosts"][0]["output_id"].as_str().unwrap();
    assert!(!output_id.contains(['/', '\\']));
    let run_id = manifest["run_id"].as_str().unwrap();
    assert!(out.join(format!("run_manifest_{run_id}.json")).is_file());
}
