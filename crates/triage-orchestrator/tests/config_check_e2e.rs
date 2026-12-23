//! `TriageSuite config check`: the exit codes a front end gates a run on,
//! and the JSON report it reads the findings from.

use assert_cmd::Command;
use std::fs;
use std::path::Path;
use tempfile::TempDir;
use triage_testkit::suite;

fn config_check(toml: &Path, extra: &[&str]) -> std::process::Output {
    Command::from_std(suite::command(env!("CARGO_BIN_EXE_TriageSuite")))
        .args(["config", "check"])
        .arg(toml)
        .args(extra)
        .output()
        .unwrap()
}

#[test]
fn config_check_exit_codes() {
    let td = TempDir::new().unwrap();
    let toml = td.path().join("triage.toml");

    // Valid, with Hayabusa (and so Takajo) disabled: nothing to find.
    fs::write(
        &toml,
        "[hayabusa]\nenabled = false\n[takajo]\nenabled = false\n",
    )
    .unwrap();
    let out = config_check(&toml, &[]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");

    // An invalid value: exit 2, the finding on stdout as one human line.
    let absent = td.path().join("absent-hayabusa");
    fs::write(
        &toml,
        format!(
            "[hayabusa]\nbin = '{}'\nthreads = 0\n[takajo]\nenabled = false\n",
            absent.display()
        ),
    )
    .unwrap();
    let out = config_check(&toml, &[]);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(
        stdout
            .lines()
            .any(|l| l.starts_with("error  hayabusa.threads  ")),
        "{stdout}"
    );

    // A missing binary alone: exit 3.
    fs::write(
        &toml,
        format!(
            "[hayabusa]\nbin = '{}'\n[takajo]\nenabled = false\n",
            absent.display()
        ),
    )
    .unwrap();
    let out = config_check(&toml, &[]);
    assert_eq!(out.status.code(), Some(3), "{out:?}");

    // `--skip hayabusa` drops the missing binary: exit 0.
    let out = config_check(&toml, &["--skip", "hayabusa"]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");

    // `--json`: one object in CheckReport's shape, same exit code.
    fs::write(
        &toml,
        format!(
            "[hayabusa]\nbin = '{}'\n[takajo]\nenabled = false\n\
             [profiles.quick.hayabusa]\nmin_level = \"high\"\n",
            absent.display()
        ),
    )
    .unwrap();
    let out = config_check(&toml, &["--json", "--profile", "quick"]);
    assert_eq!(out.status.code(), Some(3), "{out:?}");
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["config"], toml.display().to_string(), "{report}");
    assert_eq!(report["profile"], "quick", "{report}");
    assert_eq!(report["profiles"], serde_json::json!(["quick"]), "{report}");
    let finding = &report["findings"][0];
    assert_eq!(finding["severity"], "error", "{report}");
    assert_eq!(finding["code"], "bin_not_found", "{report}");
    assert_eq!(finding["tool"], "hayabusa", "{report}");
    assert_eq!(finding["key"], "bin", "{report}");
    assert!(finding["message"].is_string(), "{report}");
    let tools = report["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 3, "{report}");
    assert_eq!(tools[0]["tool"], "hayabusa", "{report}");
    assert_eq!(tools[0]["enabled"], true, "{report}");
    assert!(tools[0]["bin"].is_null(), "{report}");
    for key in ["version", "rules", "rules_newest_utc"] {
        assert!(tools[0].get(key).is_some(), "{key} missing: {report}");
    }
    assert_eq!(tools[1]["tool"], "takajo", "{report}");
    assert_eq!(tools[1]["enabled"], false, "{report}");
    assert_eq!(tools[2]["tool"], "iis", "{report}");
    assert_eq!(tools[2]["enabled"], true, "{report}");
}

#[test]
fn capabilities_lists_config_check() {
    let output = Command::from_std(suite::command(env!("CARGO_BIN_EXE_TriageSuite")))
        .args(["capabilities", "--json"])
        .output()
        .unwrap();
    let caps: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(
        caps["commands"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c == "config check"),
        "got {caps}"
    );
}
