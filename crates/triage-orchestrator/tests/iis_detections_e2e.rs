//! `[iis.detections]`, `--detections-only` and `--no-detect` through the real
//! binary: what a run writes, and what stops it before anything is extracted.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;
use triage_testkit::suite;

use assert_cmd::Command;
use tempfile::TempDir;
use triage_testkit::synthetic::{write_collection, write_collection_zip};

const STAMP: &str = "2026-12-22T101112Z";
const LOG_DIR: &str = "uploads/auto/C%3A/inetpub/logs/LogFiles/W3SVC1";
/// The second request matches only `MARKER_RULE`.
const LOG: &str = "#Software: Microsoft Internet Information Services 10.0\n\
#Fields: date time c-ip cs-method cs-uri-stem sc-status\n\
2026-12-02 10:00:00 192.0.2.10 GET /index.htm 200\n\
2026-12-02 10:00:01 192.0.2.11 GET /zz-marker-page 200\n";
const MARKER_RULE: &str = "title: Marker page\nid: marker\nlevel: high\n\
logsource:\n  category: webserver\n\
detection:\n  sel:\n    cs-uri-stem|contains: zz-marker\n  condition: sel\n";
const BAD_RULE: &str = "title: Broken rule\nid: broken\nlevel: high\n\
logsource:\n  category: webserver\n\
detection:\n  sel:\n    cs-uri-stem: /x\n  condition: nope\n";

/// A collection holding one IIS log, and a directory beside it for the config.
struct Case {
    td: TempDir,
}

impl Case {
    fn new() -> Self {
        let td = TempDir::new().unwrap();
        let coll = td.path().join("Collection-WEB01-2026");
        write_collection(&coll, "WEB01");
        fs::create_dir_all(coll.join(LOG_DIR)).unwrap();
        fs::write(coll.join(LOG_DIR).join("u_ex261202.log"), LOG).unwrap();
        fs::create_dir_all(td.path().join("conf/rules")).unwrap();
        Case { td }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.td.path().join(name)
    }

    fn rule(&self, text: &str) {
        fs::write(self.path("conf/rules/rule.yml"), text).unwrap();
    }

    fn config(&self, text: &str) {
        fs::write(self.path("conf/triage.toml"), text).unwrap();
    }

    fn run_on(&self, input: &str, extra: &[&str]) -> Output {
        Command::from_std(suite::command(env!("CARGO_BIN_EXE_TriageSuite")))
            .env("TRIAGE_RUN_STAMP", STAMP)
            .args(["run", "--no-validate", "--no-progress", "--csv"])
            .args(["--skip", "hayabusa,takajo"])
            .arg(self.path(input))
            .arg("--out")
            .arg(self.path("out"))
            .args(extra)
            .output()
            .unwrap()
    }

    /// A run over the collection with `conf/triage.toml`.
    fn run(&self, extra: &[&str]) -> Output {
        let config = self.path("conf/triage.toml");
        let mut args = vec!["--config", config.to_str().unwrap()];
        args.extend(extra);
        self.run_on("Collection-WEB01-2026", &args)
    }

    /// Asserts a run that stopped with exit 2 before writing anything.
    fn assert_refused(&self, output: &Output, message: &str) {
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(message), "{message:?} not in {stderr}");
        assert!(!self.path("out").exists(), "the run wrote output");
    }

    fn iis_entry(&self) -> serde_json::Value {
        let text = fs::read_to_string(self.path("out/run_manifest.json")).unwrap();
        let manifest: serde_json::Value = serde_json::from_str(&text).unwrap();
        manifest["hosts"][0]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["key"] == "iis")
            .unwrap()
            .clone()
    }

    /// The CSV files under `WebServer/`, sorted.
    fn web_server_files(&self) -> Vec<String> {
        let dir = self.path(&format!("out/Processed-WEB01-{STAMP}/WebServer"));
        let mut names: Vec<String> = fs::read_dir(&dir)
            .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|n| n.ends_with(".csv"))
            .collect();
        names.sort();
        names
    }
}

fn assert_ok(output: &Output) {
    assert!(output.status.success(), "{output:?}");
}

/// A zipped collection is the case that matters: extraction is the first
/// expensive step, and the run must stop ahead of it.
#[test]
fn bad_rule_fails_run_before_extraction() {
    let case = Case::new();
    write_collection_zip(&case.path("Collection-WEB01.zip"), "", "WEB01");
    case.rule(BAD_RULE);
    case.config("[iis.detections]\nrules = [\"rules\"]\n");
    let config = case.path("conf/triage.toml");
    let args = ["--config", config.to_str().unwrap()];

    let output = case.run_on("Collection-WEB01.zip", &args);
    case.assert_refused(&output, "Broken rule");
    case.assert_refused(&output, "rule.yml");
}

#[test]
fn every_detection_problem_is_reported_at_once() {
    let case = Case::new();
    case.rule(BAD_RULE);
    case.config("[iis.detections]\nrules = [\"rules\", \"absent\"]\nmin_level = \"severe\"\n");
    let output = case.run(&[]);
    for message in ["Broken rule", "absent", "severe"] {
        case.assert_refused(&output, message);
    }
}

#[test]
fn detections_only_requires_iis() {
    let case = Case::new();
    case.config("");
    for selection in [["--only", "evtx"], ["--skip", "iis"]] {
        let mut args = vec!["--detections-only"];
        args.extend(selection);
        case.assert_refused(&case.run(&args), "--detections-only");
    }
    // The same setting in a config shared between runs says nothing about a
    // run without IISTriage, and neither does a rule that does not load.
    case.rule(BAD_RULE);
    case.config("[iis.detections]\ndetections_only = true\nrules = [\"rules\"]\n");
    assert_ok(&case.run(&["--only", "evtx"]));
}

#[test]
fn detections_only_run_writes_only_detection_files() {
    // By the flag, and by the config through a profile.
    for (config, extra) in [
        (
            "[iis.detections]\nrules = [\"rules\"]\n",
            vec!["--detections-only"],
        ),
        (
            "[iis.detections]\nrules = [\"rules\"]\n\
             [profiles.rescan.iis.detections]\ndetections_only = true\n",
            vec!["--profile", "rescan"],
        ),
    ] {
        let case = Case::new();
        case.rule(MARKER_RULE);
        case.config(config);
        let mut args = vec!["--only", "iis"];
        args.extend(extra);
        assert_ok(&case.run(&args));

        assert_eq!(
            case.web_server_files(),
            [
                format!("{STAMP}_IISTriage_results_Detections.csv"),
                format!("{STAMP}_IISTriage_results_Detections_Summary.csv"),
            ]
        );
        let detections = &case.iis_entry()["detections"];
        assert_eq!(detections["detections_only"], true, "{detections}");
        assert_eq!(detections["hits"]["marker"], 1, "{detections}");
    }
}

#[test]
fn a_run_detects_with_the_builtin_rules_by_default() {
    let case = Case::new();
    assert_ok(&case.run_on("Collection-WEB01-2026", &["--only", "iis"]));
    let detections = &case.iis_entry()["detections"];
    assert!(!detections["rules_loaded"].as_array().unwrap().is_empty());
    assert_eq!(detections["detections_only"], false);
    assert_eq!(
        case.web_server_files(),
        [format!("{STAMP}_IISTriage_results.csv")]
    );
}

#[test]
fn no_detect_wins_over_the_config() {
    let case = Case::new();
    // Not even loaded: this rule would stop the run.
    case.rule(BAD_RULE);
    case.config("[iis.detections]\nenabled = true\nrules = [\"rules\"]\n");
    assert_ok(&case.run(&["--only", "iis", "--no-detect"]));
    assert_eq!(case.iis_entry().get("detections"), None);
    assert_eq!(
        case.web_server_files(),
        [format!("{STAMP}_IISTriage_results.csv")]
    );
}

#[test]
fn detections_only_with_detection_disabled_is_refused() {
    let case = Case::new();
    case.config("");
    let both = case.run(&["--detections-only", "--no-detect"]);
    case.assert_refused(&both, "--no-detect");

    case.config("[iis.detections]\nenabled = false\n");
    let output = case.run(&["--detections-only"]);
    case.assert_refused(&output, "detection is disabled");

    case.config("[iis.detections]\ndetections_only = true\n");
    let output = case.run(&["--no-detect"]);
    case.assert_refused(&output, "detection is disabled");
}

#[test]
fn a_run_with_no_rules_left_is_refused() {
    let case = Case::new();
    case.config("[iis.detections]\nbuiltin = false\n");
    case.assert_refused(&case.run(&[]), "no detection rules to run");
}

/// A rule left out for its log source would otherwise go unnoticed.
#[test]
fn a_run_names_the_rules_it_skipped() {
    let case = Case::new();
    case.rule(&MARKER_RULE.replace("category: webserver", "product: windows"));
    case.config("[iis.detections]\nrules = [\"rules\"]\n");
    let output = case.run(&["--only", "iis"]);
    assert_ok(&output);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("Marker page"), "{stderr}");
}

fn config_check(toml: &Path, extra: &[&str]) -> Output {
    Command::from_std(suite::command(env!("CARGO_BIN_EXE_TriageSuite")))
        .args(["config", "check"])
        .arg(toml)
        .args(["--skip", "hayabusa,takajo"])
        .args(extra)
        .output()
        .unwrap()
}

#[test]
fn config_check_exits_on_detection_problems() {
    let case = Case::new();
    let toml = case.path("conf/triage.toml");
    case.rule(BAD_RULE);
    case.config("[iis.detections]\nrules = [\"rules\"]\n");
    let output = config_check(&toml, &[]);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        stdout.starts_with("error  iis.detections.rules  "),
        "{stdout}"
    );
    assert_eq!(
        config_check(&toml, &["--skip", "iis"]).status.code(),
        Some(0)
    );

    case.config("[iis.detections]\nrules = [\"absent\"]\n");
    let output = config_check(&toml, &[]);
    assert_eq!(output.status.code(), Some(3), "{output:?}");
}
