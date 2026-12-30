//! `TriageSuite capabilities`: what a front end (OxideLens) reads before it
//! drives the suite, so it can refuse a binary that speaks a different
//! protocol instead of misreading its output.

use assert_cmd::Command;
use triage_testkit::suite;

#[test]
fn capabilities_json_lists_protocol_and_flags() {
    let output = Command::from_std(suite::command(env!("CARGO_BIN_EXE_TriageSuite")))
        .args(["capabilities", "--json"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0), "{output:?}");

    let caps: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(caps["protocol"], 1, "got {caps}");
    assert_eq!(caps["version"], env!("CARGO_PKG_VERSION"), "got {caps}");

    let strings = |key: &str| -> Vec<String> {
        caps[key]
            .as_array()
            .unwrap_or_else(|| panic!("{key} must be an array: {caps}"))
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect()
    };
    let commands = strings("commands");
    for command in [
        "run",
        "trace",
        "validate",
        "capabilities",
        "duckdb regenerate",
    ] {
        assert!(
            commands.iter().any(|c| c == command),
            "commands must list {command:?}: {caps}"
        );
    }
    assert!(
        strings("validate_flags").iter().any(|f| f == "json"),
        "got {caps}"
    );
    assert!(
        strings("run_flags").iter().any(|f| f == "progress-json"),
        "run --progress-json must be advertised: {caps}"
    );
}

/// `run --cancel-on-stdin-eof` is how a front end cancels a run gracefully,
/// so a binary that has it says so.
#[test]
fn capabilities_json_lists_cancel_on_stdin_eof() {
    let output = Command::from_std(suite::command(env!("CARGO_BIN_EXE_TriageSuite")))
        .args(["capabilities", "--json"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let caps: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(
        caps["run_flags"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f == "cancel-on-stdin-eof"),
        "run --cancel-on-stdin-eof must be advertised: {caps}"
    );
}

/// Without `--json` the same facts print as `key: value` lines.
#[test]
fn capabilities_without_json_prints_key_value_lines() {
    Command::from_std(suite::command(env!("CARGO_BIN_EXE_TriageSuite")))
        .arg("capabilities")
        .assert()
        .code(0)
        .stdout(predicates::str::contains("protocol: 1"))
        .stdout(predicates::str::contains(format!(
            "version: {}",
            env!("CARGO_PKG_VERSION")
        )))
        .stdout(predicates::str::contains("validate_flags: json"));
}
