//! The suite's `tools` commands, as the window runs them: what they are
//! started with, what their recorded answers decode to, and, against
//! `oxl-fake-suite`, how a real child's exit, output and progress lines come
//! back.

mod common;

use common::Recorder;
use oxl_app::cmd::{processing, tools};
use oxl_app::processing::suite::{self, BinSource, ConfigSeverity, Suite};
use oxl_app::processing::tools as runner;
use oxl_app::processing::tools::{InstallReport, OutcomeStatus, RulesStatus};
use oxl_app::settings::SettingsStore;
use oxl_app::state::AppState;
use serde_json::{json, Value};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use triage_testkit::boundary::assert_total;

// Recorded from TriageSuite 0.3.0 against `triage_testkit`'s `FakeGithub` and
// release zips, with the temporary folder's path replaced.

/// `tools status --json` with nothing installed; exit 3.
const STATUS_FRESH: &str = r#"{"folder":"C:\\Users\\Ana María\\my tools","tools":[{"tool":"hayabusa","installed_version":null,"bin":null,"bin_source":null,"rules_newest_utc":null,"latest_version":"4.5.2"},{"tool":"takajo","installed_version":null,"bin":null,"bin_source":null,"rules_newest_utc":null,"latest_version":"2.17.0"}]}"#;

/// `tools status --json` after an install, GitHub out of reach; exit 0.
const STATUS_OFFLINE: &str = r#"{"folder":"C:\\Users\\Ana María\\my tools","tools":[{"tool":"hayabusa","installed_version":"4.5.2","bin":"C:\\Users\\Ana María\\my tools\\hayabusa\\4.5.2\\hayabusa-4.5.2-win-x64.exe","bin_source":"managed","rules_newest_utc":"2026-12-24T01:35:46.1009560Z"},{"tool":"takajo","installed_version":"2.17.0","bin":"C:\\Users\\Ana María\\my tools\\takajo\\2.17.0\\takajo-2.17.0-win-x64.exe","bin_source":"managed","rules_newest_utc":null}],"note":"the latest version of hayabusa and takajo is unknown: cannot reach GitHub: http://127.0.0.1:56569/repos/Yamato-Security/hayabusa/releases/latest: Connection Failed: Connect error: No connection could be made because the target machine actively refused it. (os error 10061); check the connection, HTTPS_PROXY and GITHUB_TOKEN, or install from a release zip with --from"}"#;

/// `tools install --json`; exit 0.
const INSTALLED: &str = r#"{"tools":[{"tool":"hayabusa","status":"installed","version":"4.5.2","previous":null,"bin":"C:\\Users\\Ana María\\my tools\\hayabusa\\4.5.2\\hayabusa-4.5.2-win-x64.exe","sha256":"8703b2678abf43699d6d703e55948ec65d627b6eaff71175f36250a1dc862adb","message":null},{"tool":"takajo","status":"installed","version":"2.17.0","previous":null,"bin":"C:\\Users\\Ana María\\my tools\\takajo\\2.17.0\\takajo-2.17.0-win-x64.exe","sha256":"4ad1c63a789c06993de6598ac3b31d13bda8f5956a24ccc927a1b4f01f43f517","message":null}],"rules":{"status":"updated","newest_utc":"2026-12-24T01:36:18.5798747Z","sha256":null,"message":null},"refused":[],"config":null,"findings":[{"severity":"info","code":"rules_age","tool":"hayabusa","key":"rules","message":"rules last updated 0 days ago"}]}"#;

/// `tools install --json`, GitHub out of reach; exit 3.
const INSTALL_FAILED: &str = r#"{"tools":[{"tool":"hayabusa","status":"failed","version":null,"previous":null,"bin":null,"sha256":null,"message":"cannot reach GitHub: http://127.0.0.1:56569/repos/Yamato-Security/hayabusa/releases/latest: Connection Failed: Connect error: No connection could be made because the target machine actively refused it. (os error 10061); check the connection, HTTPS_PROXY and GITHUB_TOKEN, or install from a release zip with --from"},{"tool":"takajo","status":"failed","version":null,"previous":null,"bin":null,"sha256":null,"message":"cannot reach GitHub: http://127.0.0.1:56569/repos/Yamato-Security/takajo/releases/latest: Connection Failed: Connect error: No connection could be made because the target machine actively refused it. (os error 10061); check the connection, HTTPS_PROXY and GITHUB_TOKEN, or install from a release zip with --from"}],"rules":null,"refused":[],"config":null,"findings":[]}"#;

/// `tools install --json --from "notes (1).zip"`, not a zip; exit 2.
const INSTALL_REFUSED: &str = r#"{"tools":[],"rules":null,"refused":[{"file":"notes (1).zip","sha256":"a3989126344744ef800dbc88bf7e744853f3f2eac75c9ab3301f4e845ef22078","message":"C:\\Users\\Ana María\\notes (1).zip cannot be unpacked: invalid Zip archive: Could not find EOCD"}],"config":null,"findings":[]}"#;

/// `tools update-rules --json` with nothing installed; exit 3.
const RULES_SKIPPED: &str = r#"{"status":"skipped","newest_utc":null,"sha256":null,"message":"Hayabusa is not installed, so it has no rules to update"}"#;

/// What `tools install --json` prints on stderr, with nothing on stdout, when
/// it has no folder to install into; exit 3.
const NO_FOLDER: &str = "Error: cannot tell where your data folder is (LOCALAPPDATA on Windows, HOME elsewhere, is not set); set TRIAGE_TOOLS_DIR to a folder for the tools";

/// `config check --json` without a TOML and without the tools; exit 3.
const DEFAULTS_CHECKED: &str = r#"{"config":null,"profile":null,"profiles":[],"findings":[{"severity":"error","code":"bin_not_found","tool":"hayabusa","key":"bin","message":"hayabusa binary not found: hayabusa (a run would produce no Hayabusa timeline)"},{"severity":"warning","code":"bin_not_found","tool":"takajo","key":"bin","message":"takajo binary not found: takajo (a run would skip it)"}],"tools":[{"tool":"hayabusa","enabled":true,"bin":null,"bin_source":null,"version":null,"rules":null,"rules_newest_utc":null},{"tool":"takajo","enabled":true,"bin":null,"bin_source":null,"version":null,"rules":null,"rules_newest_utc":null},{"tool":"iis","enabled":true,"bin":null,"bin_source":null,"version":null,"rules":null,"rules_newest_utc":null}]}"#;

/// `capabilities --json`'s commands.
const COMMANDS: [&str; 9] = [
    "run",
    "validate",
    "config check",
    "capabilities",
    "duckdb regenerate",
    "tools status",
    "tools install",
    "tools update-rules",
    "tools use",
];

const ZIP: &str = "-Ana María/hayabusa-4.5.2-win-x64 (1).zip";

fn recorded(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

/// A fake suite in `dir` that offers `commands` and answers each of its
/// `tools` commands with `answer`. It writes the arguments it was given to
/// `dir/args.json`.
fn fake(dir: &Path, commands: &[&str], answer: Value) -> Suite {
    let mut answer = answer;
    answer["args_file"] = json!(dir.join("args.json"));
    let script = json!({
        "protocol": 1,
        "version": "0.3.0-fake",
        "commands": commands,
        "config_check": {"exit": 3, "json": recorded(DEFAULTS_CHECKED), "args_file": dir.join("args.json")},
        "tools": answer,
    });
    let path = dir.join("script.json");
    std::fs::write(&path, script.to_string()).unwrap();
    Suite::new(oxl_fake_suite::path()).env("OXL_FAKE_SUITE_SCRIPT", path)
}

/// The arguments the fake was given; `None` when it was not run.
fn given(dir: &Path) -> Option<Vec<String>> {
    let text = std::fs::read_to_string(dir.join("args.json")).ok()?;
    Some(serde_json::from_str(&text).unwrap())
}

fn install(suite: &Suite, from: &[PathBuf]) -> Result<InstallReport, String> {
    runner::tools_install(suite, from, &mut |_| {})
}

fn os(args: &[&str]) -> Vec<OsString> {
    args.iter().map(OsString::from).collect()
}

#[test]
fn a_path_stays_one_argument() {
    let rules = "C:/Ana María/hayabusa-rules-main.zip";
    assert_eq!(
        runner::tools_install_args(&[ZIP.into(), rules.into()]),
        os(&[
            "tools",
            "install",
            "--json",
            &format!("--from={ZIP}"),
            &format!("--from={rules}"),
        ])
    );
    assert_eq!(
        runner::tools_install_args(&[]),
        os(&["tools", "install", "--json"])
    );
    assert_eq!(
        runner::tools_update_rules_args(Some(Path::new(ZIP))),
        os(&["tools", "update-rules", "--json", &format!("--from={ZIP}")])
    );
    assert_eq!(
        runner::tools_update_rules_args(None),
        os(&["tools", "update-rules", "--json"])
    );
    // Without a TOML there is no path, and no `--` that announces one.
    assert_eq!(
        suite::config_check_args(None, None, &[], &["takajo".to_string()]),
        os(&["config", "check", "--json", "--skip=takajo"])
    );
}

/// The same through a real child, which reads its own command line.
#[test]
fn the_child_gets_the_path_as_one_argument() {
    let d = oxl_fixtures::tempdir().unwrap();
    let ok = json!({"exit": 0, "json": recorded(INSTALLED)});
    let suite = fake(d.path(), &COMMANDS, ok);
    install(&suite, &[ZIP.into()]).unwrap();
    assert_eq!(
        given(d.path()).unwrap(),
        ["tools", "install", "--json", &format!("--from={ZIP}")]
    );
}

#[test]
fn a_recorded_status_decodes() {
    let fresh = runner::decode_tools_status(STATUS_FRESH.as_bytes()).unwrap();
    assert_eq!(
        fresh.folder.as_deref(),
        Some(r"C:\Users\Ana María\my tools")
    );
    let tools: Vec<_> = fresh
        .tools
        .iter()
        .map(|t| (t.tool.as_str(), t.bin_source, t.latest_version.as_deref()))
        .collect();
    assert_eq!(
        tools,
        [
            ("hayabusa", None, Some("4.5.2")),
            ("takajo", None, Some("2.17.0"))
        ]
    );
    assert_eq!(fresh.note, None);

    let offline = runner::decode_tools_status(STATUS_OFFLINE.as_bytes()).unwrap();
    let hayabusa = &offline.tools[0];
    assert_eq!(hayabusa.installed_version.as_deref(), Some("4.5.2"));
    assert_eq!(
        hayabusa.bin.as_deref(),
        Some(r"C:\Users\Ana María\my tools\hayabusa\4.5.2\hayabusa-4.5.2-win-x64.exe")
    );
    assert_eq!(hayabusa.bin_source, Some(BinSource::Managed));
    assert_eq!(
        hayabusa.rules_newest_utc.as_deref(),
        Some("2026-12-24T01:35:46.1009560Z")
    );
    assert_eq!(hayabusa.latest_version, None);
    assert_eq!(
        offline.tools[1].installed_version.as_deref(),
        Some("2.17.0")
    );
    assert!(offline.note.unwrap().contains("cannot reach GitHub"));
}

#[test]
fn a_recorded_install_decodes() {
    let report = runner::decode_install_report(INSTALLED.as_bytes()).unwrap();
    let takajo = &report.tools[1];
    assert_eq!(takajo.tool, "takajo");
    assert_eq!(takajo.status, OutcomeStatus::Installed);
    assert_eq!(takajo.version.as_deref(), Some("2.17.0"));
    assert!(takajo.bin.as_deref().unwrap().contains("Ana María"));
    assert!(takajo.sha256.as_deref().unwrap().starts_with("4ad1c6"));
    let rules = report.rules.unwrap();
    assert_eq!(rules.status, RulesStatus::Updated);
    assert_eq!(
        rules.newest_utc.as_deref(),
        Some("2026-12-24T01:36:18.5798747Z")
    );
    assert_eq!(report.findings[0].severity, ConfigSeverity::Info);
}

#[test]
fn what_a_newer_suite_adds_does_not_break_an_answer() {
    let status = br#"{"tools":[{"tool":"other","bin_source":"registry","size":1}],"x":[]}"#;
    let status = runner::decode_tools_status(status).unwrap();
    assert_eq!(status.tools[0].bin_source, Some(BinSource::Unknown));
    let report = br#"{"tools":[{"tool":"other","status":"queued"}],"rules":{"status":"queued"}}"#;
    let report = runner::decode_install_report(report).unwrap();
    assert_eq!(report.tools[0].status, OutcomeStatus::Unknown);
    assert_eq!(report.rules.unwrap().status, RulesStatus::Unknown);
}

#[test]
fn the_decoders_are_total() {
    fn sweep<T: std::fmt::Debug>(text: &str, decode: impl Fn(&[u8]) -> Option<T>) {
        let bytes = text.as_bytes();
        let ends: Vec<usize> = (0..=bytes.len()).collect();
        assert_total("a cut answer", &ends, |n| decode(&bytes[..n]));
        assert!((0..bytes.len()).all(|n| decode(&bytes[..n]).is_none()));
        for other in ["null", "[]", "7", r#"{"tools":7,"status":7}"#] {
            assert!(decode(other.as_bytes()).is_none(), "{other}");
        }
    }
    sweep(STATUS_OFFLINE, runner::decode_tools_status);
    sweep(INSTALLED, runner::decode_install_report);
    sweep(RULES_SKIPPED, runner::decode_rules_outcome);
}

#[test]
fn an_answer_is_read_on_exit_0_2_and_3() {
    let d = oxl_fixtures::tempdir().unwrap();
    let answer = |exit: i32, text| {
        fake(
            d.path(),
            &COMMANDS,
            json!({"exit": exit, "json": recorded(text)}),
        )
    };
    let status = runner::tools_status(&answer(3, STATUS_FRESH)).unwrap();
    assert_eq!(status.tools.len(), 2);
    assert_eq!(given(d.path()).unwrap(), ["tools", "status", "--json"]);

    let report = install(&answer(0, INSTALLED), &[]).unwrap();
    assert_eq!(report.tools[0].status, OutcomeStatus::Installed);

    let report = install(&answer(2, INSTALL_REFUSED), &[ZIP.into()]).unwrap();
    assert_eq!(report.refused[0].file, "notes (1).zip");
    assert!(report.refused[0].message.contains("cannot be unpacked"));

    let report = install(&answer(3, INSTALL_FAILED), &[]).unwrap();
    assert_eq!(report.tools[1].status, OutcomeStatus::Failed);
    let message = report.tools[1].message.as_deref().unwrap();
    assert!(message.contains("GITHUB_TOKEN"), "{message}");

    let rules = runner::tools_update_rules(&answer(3, RULES_SKIPPED), None, &mut |_| {}).unwrap();
    assert_eq!(rules.status, RulesStatus::Skipped);
    assert!(rules.message.unwrap().contains("not installed"));

    // Any other exit is not an answer, whatever was printed.
    assert!(install(&answer(1, INSTALLED), &[]).is_err());
}

/// The progress lines come first on stderr; the reason is the `Error:` line.
#[test]
fn exit_3_without_a_report_gives_the_suites_message() {
    let d = oxl_fixtures::tempdir().unwrap();
    let suite = fake(
        d.path(),
        &COMMANDS,
        json!({"exit": 3, "stderr": ["hayabusa: looking up the latest release", NO_FOLDER]}),
    );
    let e = install(&suite, &[]).unwrap_err();
    let named = format!("TriageSuite at {}", suite.binary().display());
    assert!(e.starts_with(&named) && e.contains("exit 3"), "{e}");
    assert!(e.ends_with(NO_FOLDER.trim_start_matches("Error: ")), "{e}");
    assert!(!e.contains("looking up"), "{e}");
}

/// Each line is handed on when it is printed, not when the command ends.
#[test]
fn progress_arrives_while_the_install_runs() {
    let d = oxl_fixtures::tempdir().unwrap();
    let lines = [
        "hayabusa: looking up the latest release",
        "hayabusa: downloading 0% of 48.1 MB",
    ];
    let suite = fake(
        d.path(),
        &COMMANDS,
        json!({"exit": 0, "json": recorded(INSTALLED), "stderr": lines, "delay_ms": 1500}),
    );
    let mut seen = Vec::new();
    runner::tools_install(&suite, &[], &mut |line| {
        seen.push((line.to_string(), Instant::now()));
    })
    .unwrap();
    let ended = Instant::now();
    let texts: Vec<&str> = seen.iter().map(|(line, _)| line.as_str()).collect();
    assert_eq!(texts, lines);
    for (line, at) in &seen {
        assert!(
            ended.duration_since(*at) > Duration::from_millis(700),
            "{line} was late"
        );
    }
}

/// A suite that predates the commands is not asked to run one: it would
/// answer with a usage error.
#[test]
fn an_older_suite_offers_no_tools() {
    let d = oxl_fixtures::tempdir().unwrap();
    let current = fake(d.path(), &COMMANDS, json!({"exit": 0}));
    assert!(suite::check_binary(&current).tools);

    let answer = json!({"exit": 0, "json": recorded(INSTALLED)});
    let older = fake(d.path(), &COMMANDS[..5], answer);
    let check = suite::check_binary(&older);
    assert!(check.ok && !check.tools, "{check:?}");
    let refusals = [
        runner::tools_status(&older).unwrap_err(),
        install(&older, &[]).unwrap_err(),
        runner::tools_update_rules(&older, None, &mut |_| {}).unwrap_err(),
        suite::check_config(&older, None, None, &[], &[]).unwrap_err(),
    ];
    for e in refusals {
        assert!(e.contains("does not have the `tools` commands"), "{e}");
    }
    assert_eq!(given(d.path()), None, "nothing but `capabilities` ran");
    // With a TOML it checks as before.
    suite::check_config(&older, Some(Path::new("t.toml")), None, &[], &[]).unwrap();
}

#[test]
fn a_config_check_needs_no_toml() {
    let d = oxl_fixtures::tempdir().unwrap();
    let suite = fake(d.path(), &COMMANDS, json!({"exit": 0}));
    let report = suite::check_config(&suite, None, None, &[], &[]).unwrap();
    assert_eq!(report.config, None);
    assert_eq!(report.findings[0].code, "bin_not_found");
    assert_eq!(given(d.path()).unwrap(), ["config", "check", "--json"]);

    let managed = DEFAULTS_CHECKED.replacen(r#""bin_source":null"#, r#""bin_source":"managed""#, 1);
    let report = suite::decode_config_report(managed.as_bytes()).unwrap();
    assert_eq!(report.tools[0].bin_source, Some(BinSource::Managed));
}

/// The commands refuse what cannot be meant before anything is run, and an
/// empty choice of zips is not an install from the network.
#[test]
fn the_commands_check_what_they_are_given() {
    let recorder = Arc::new(Recorder::default());
    let state = AppState::new(SettingsStore::in_memory(), recorder);
    let d = oxl_fixtures::tempdir().unwrap();
    let gone = d.path().join("no-such-suite").display().to_string();
    let zip = d.path().join("a.zip").display().to_string();
    let code =
        |from: Option<&[String]>| tools::tools_install(&state, &gone, from).unwrap_err().code;
    assert_eq!(code(Some(&[])), "invalid");
    assert_eq!(code(Some(&["a.zip".into()])), "invalid");
    assert_eq!(
        code(Some(&vec![zip.clone(); tools::MAX_ZIPS + 1])),
        "invalid"
    );
    assert_eq!(code(Some(&[zip])), "suite_failed");
    assert_eq!(code(None), "suite_failed");
    let e = tools::tools_update_rules(&state, &gone, Some("a.zip")).unwrap_err();
    assert_eq!(e.code, "invalid");
    assert_eq!(tools::tools_status("").unwrap_err().code, "invalid");
    assert_eq!(tools::tools_status(&gone).unwrap_err().code, "suite_failed");
    let e = processing::processing_check_config(&gone, None, None).unwrap_err();
    assert_eq!(e.code, "suite_failed");
}

/// The window hears each line as `tools-progress`, before the answer.
#[test]
fn the_window_hears_the_progress() {
    let d = oxl_fixtures::tempdir().unwrap();
    let recorder = Arc::new(Recorder::default());
    let state = AppState::new(SettingsStore::in_memory(), recorder.clone());
    let line = "hayabusa: updating the rules";
    let answer = |text| json!({"exit": 0, "json": recorded(text), "stderr": [line]});
    let suite = fake(d.path(), &COMMANDS, answer(INSTALLED));
    tools::install(&state, &suite, None).unwrap();
    let suite = fake(d.path(), &COMMANDS, answer(RULES_SKIPPED));
    tools::update_rules(&state, &suite, None).unwrap();
    assert_eq!(
        recorder.events(),
        vec![("tools-progress".to_string(), json!({"line": line})); 2]
    );
}

#[test]
fn a_second_install_or_update_is_refused_while_one_runs() {
    let d = oxl_fixtures::tempdir().unwrap();
    let recorder = Arc::new(Recorder::default());
    let state = AppState::new(SettingsStore::in_memory(), recorder.clone());
    let slow =
        json!({"exit": 0, "json": recorded(INSTALLED), "stderr": ["at work"], "delay_ms": 3000});
    let slow = fake(d.path(), &COMMANDS, slow);
    // The second suite is one of its own, which says whether it was run.
    let other = oxl_fixtures::tempdir().unwrap();
    let answer = json!({"exit": 0, "json": recorded(INSTALLED)});
    let second = fake(other.path(), &COMMANDS, answer);

    std::thread::scope(|scope| {
        let first = scope.spawn(|| tools::install(&state, &slow, None));
        let deadline = Instant::now() + Duration::from_secs(30);
        while recorder.events().is_empty() {
            assert!(Instant::now() < deadline, "the first install never began");
            std::thread::sleep(Duration::from_millis(10));
        }
        let refusals = [
            tools::install(&state, &second, None).unwrap_err(),
            tools::update_rules(&state, &second, None).unwrap_err(),
        ];
        assert!(!first.is_finished(), "the first was over too soon to tell");
        for e in refusals {
            assert_eq!(e.code, "busy");
            assert!(e.message.contains("already being installed"), "{e}");
        }
        assert_eq!(given(other.path()), None);
        first.join().unwrap().unwrap();
    });
    // Over, whether it worked or not, it is in nobody's way.
    let gone = Suite::new(d.path().join("no-such-suite"));
    let e = tools::install(&state, &gone, None).unwrap_err();
    assert_eq!(e.code, "suite_failed");
    tools::install(&state, &second, None).unwrap();
}
