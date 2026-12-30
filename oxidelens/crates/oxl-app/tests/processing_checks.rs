//! The suite checks against `oxl-fake-suite`, the scripted stand-in for
//! TriageSuite (`oxl_fake_suite::path`): the binary, the config and the
//! capture checks run a real child process, read its exit and its output,
//! and stop one that hangs.

mod common;

use oxl_app::cmd::processing;
use oxl_app::processing::locate::{self, FoundBinary, FoundSource};
use oxl_app::processing::suite::{self, ConfigSeverity, Suite};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// A script for the fake in `dir`, and the suite that runs with it. The
/// script reaches the child through its own environment (`Suite::env`),
/// never the test process's, which every test thread shares.
fn scripted(dir: &Path, script: Value) -> Suite {
    let path = dir.join("script.json");
    std::fs::write(&path, script.to_string()).unwrap();
    Suite::new(oxl_fake_suite::path()).env("OXL_FAKE_SUITE_SCRIPT", path)
}

fn script(protocol: u32) -> Value {
    json!({
        "protocol": protocol,
        "version": "9.9.9-fake",
        "validate": {"exit": 3, "json": {"captures": [
            {"path": "cases/Collection-EMPTY.zip", "host": null, "valid": false,
             "reason": "invalid Zip archive: Could not find EOCD"},
            {"path": "cases/Collection-WS01", "host": "WS01", "valid": true, "reason": null}
        ]}},
        "config_check": {"exit": 2, "json": {
            "config": "triage.toml", "profile": "quick", "profiles": ["quick"],
            "findings": [
                {"severity": "error", "code": "threads_zero", "tool": "hayabusa", "key": "threads",
                 "message": "threads = 0 is passed through as --threads 0"},
                {"severity": "warning", "code": "some_future_code", "tool": null, "key": null,
                 "message": "a finding this build does not know", "extra": [1, 2]}
            ],
            "tools": [{"tool": "hayabusa", "enabled": true, "bin": "C:/tools/hayabusa.exe",
                       "version": "4.0.0", "rules": null, "rules_newest_utc": null}]
        }},
        "run": {"events": [], "exit": 0, "hang": true}
    })
}

#[test]
fn binary_check_reads_version_and_protocol() {
    let d = oxl_fixtures::tempdir().unwrap();
    let check = suite::check_binary(&scripted(d.path(), script(1)));
    assert!(check.ok, "{check:?}");
    assert_eq!(check.version.as_deref(), Some("9.9.9-fake"));
    assert_eq!(check.protocol, Some(1));
    assert_eq!(check.message, None);
}

#[test]
fn too_old_protocol_says_rebuild() {
    let d = oxl_fixtures::tempdir().unwrap();
    let fake = scripted(d.path(), script(0));
    let check = suite::check_binary(&fake);
    assert!(!check.ok);
    assert_eq!(check.protocol, Some(0));
    assert_eq!(
        check.message.unwrap(),
        format!(
            "TriageSuite at {} is too old for this OxideLens; rebuild it",
            fake.binary().display()
        )
    );
}

#[test]
fn a_missing_binary_is_a_plain_message() {
    let d = oxl_fixtures::tempdir().unwrap();
    let gone = d.path().join("no-such-suite.exe");
    let check = processing::processing_check_binary(&gone.to_string_lossy()).unwrap();
    assert!(!check.ok);
    let message = check.message.unwrap();
    assert!(
        message.starts_with(&format!(
            "TriageSuite at {} could not be started",
            gone.display()
        )),
        "{message}"
    );
    // An empty path is refused before anything runs.
    let e = processing::processing_check_binary("").unwrap_err();
    assert_eq!(e.code, "invalid");
}

/// Each candidate is run for its capabilities: one too old is passed over
/// for a current one after it.
#[test]
fn the_installed_binary_is_the_first_current_one() {
    let d = oxl_fixtures::tempdir().unwrap();
    let old = d.path().join(oxl_fake_suite::path().file_name().unwrap());
    std::fs::copy(oxl_fake_suite::path(), &old).unwrap();
    let old_script = d.path().join("old.json");
    std::fs::write(&old_script, script(0).to_string()).unwrap();
    let current = scripted(d.path(), script(1));
    let cands = [
        (old.clone(), FoundSource::BesideApp),
        (current.binary().to_path_buf(), FoundSource::Path),
    ];
    let found = locate::find_installed(&cands, |path| {
        if path == old {
            suite::check_binary(&Suite::new(path).env("OXL_FAKE_SUITE_SCRIPT", &old_script))
        } else {
            suite::check_binary(&current)
        }
    });
    assert_eq!(
        found,
        Some(FoundBinary {
            path: current.binary().display().to_string(),
            version: Some("9.9.9-fake".into()),
            source: FoundSource::Path,
        })
    );
}

/// The command answers what the locator finds, also beside a saved path:
/// the window offers it when the saved one is gone.
#[test]
fn the_found_binary_is_the_locators() {
    let (_events, state) = common::state();
    assert_eq!(processing::processing_found_binary(&state), None);
    let found = FoundBinary {
        path: "/opt/TriageSuite".into(),
        version: Some("0.4.0".into()),
        source: FoundSource::InstallDir,
    };
    let answer = found.clone();
    state
        .processing()
        .locate_with(Arc::new(move || Some(answer.clone())));
    state
        .settings
        .update(|s| s.processing.binary = Some("/gone/TriageSuite".into()))
        .unwrap();
    assert_eq!(processing::processing_found_binary(&state), Some(found));
}

#[test]
fn config_check_answers_the_report_whatever_it_finds() {
    let d = oxl_fixtures::tempdir().unwrap();
    let fake = scripted(d.path(), script(1));
    // The config path is one argument even with a space and a leading `-`.
    let config = d.path().join("-odd dir").join("triage.toml");
    let report = suite::check_config(&fake, Some(&config), Some("quick"), &[], &[]).unwrap();
    assert_eq!(report.profile.as_deref(), Some("quick"));
    let findings: Vec<(ConfigSeverity, &str)> = report
        .findings
        .iter()
        .map(|f| (f.severity, f.code.as_str()))
        .collect();
    assert_eq!(
        findings,
        [
            (ConfigSeverity::Error, "threads_zero"),
            (ConfigSeverity::Warning, "some_future_code"),
        ]
    );
    assert_eq!(report.tools[0].version.as_deref(), Some("4.0.0"));

    // Output that is not a report is an error naming the binary.
    let mut broken = script(1);
    broken["config_check"] = json!({"exit": 1, "json": "boom"});
    let fake = scripted(d.path(), broken);
    let e = suite::check_config(&fake, Some(&config), None, &[], &[]).unwrap_err();
    assert!(
        e.starts_with(&format!("TriageSuite at {}", fake.binary().display()))
            && e.contains("exit 1"),
        "{e}"
    );
}

#[test]
fn validate_reports_each_capture() {
    let d = oxl_fixtures::tempdir().unwrap();
    let fake = scripted(d.path(), script(1));
    let report = suite::validate(&fake, Path::new("-cases")).unwrap();
    let verdicts: Vec<(&str, Option<&str>, bool)> = report
        .captures
        .iter()
        .map(|c| (c.path.as_str(), c.host.as_deref(), c.valid))
        .collect();
    assert_eq!(
        verdicts,
        [
            ("cases/Collection-EMPTY.zip", None, false),
            ("cases/Collection-WS01", Some("WS01"), true),
        ]
    );
    assert_eq!(
        report.captures[0].reason.as_deref(),
        Some("invalid Zip archive: Could not find EOCD")
    );
}

/// P8: a child that does not answer in time is killed and reported as a
/// plain message. The fake's `run` with `hang` never exits on its own.
#[test]
fn a_hung_check_is_killed_at_its_deadline() {
    let d = oxl_fixtures::tempdir().unwrap();
    let fake = scripted(d.path(), script(1));
    let out: PathBuf = d.path().join("item").join("out");
    let progress = d.path().join("item").join("progress.jsonl");
    std::fs::create_dir_all(out.parent().unwrap()).unwrap();
    let cmd = fake.command([
        "run".as_ref(),
        "--out".as_ref(),
        out.as_os_str(),
        "--progress-json".as_ref(),
        progress.as_os_str(),
    ]);
    let started = Instant::now();
    let e = suite::output_within(cmd, Duration::from_millis(500)).unwrap_err();
    assert_eq!(e, "did not answer within 500 ms");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
}
