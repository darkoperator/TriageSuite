use assert_cmd::Command;
use std::path::{Path, PathBuf};

fn find_output(root: &Path, suffix: &str) -> Option<PathBuf> {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for e in std::fs::read_dir(&dir).ok()?.flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if p
                .file_name()
                .is_some_and(|n| n.to_string_lossy().ends_with(suffix))
            {
                return Some(p);
            }
        }
    }
    None
}

/// Synthetic, but shaped exactly like IIS 10 output: header block, a restart
/// that writes a second header with a different field selection, and the
/// NemesIIS request line (U+2028 and `#If` inside the URI).
const ACCESS_LOG: &str = "#Software: Microsoft Internet Information Services 10.0\r\n\
#Version: 1.0\r\n\
#Date: 2026-12-09 00:00:00\r\n\
#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken\r\n\
2026-12-09 11:02:34 10.0.0.5 GET /:\u{201d},1)\u{2028}/Windows/WinSxS/default.aspx a=#If+P=0 443 - 203.0.113.7 Mozilla/5.0 - 200 0 0 15\r\n\
#Software: Microsoft Internet Information Services 10.0\r\n\
#Version: 1.0\r\n\
#Date: 2026-12-09 16:10:00\r\n\
#Fields: date time c-ip cs-method cs-uri-stem sc-status X-Forwarded-For\r\n\
2026-12-09 17:00:01 198.51.100.4 POST /login 400 192.0.2.1\r\n";

const HTTPERR_LOG: &str = "#Software: Microsoft HTTP API 2.0\r\n\
#Version: 1.0\r\n\
#Date: 2026-12-09 12:00:00\r\n\
#Fields: date time c-ip c-port s-ip s-port cs-version cs-method cs-uri streamid streamid_ex sc-status s-siteid s-reason s-queuename transport\r\n\
2026-12-09 12:00:01 203.0.113.7 51234 10.0.0.5 443 HTTP/1.1 GET /bad - - 400 - BadRequest - -\r\n";

#[test]
fn parses_access_and_httperr_logs_from_a_capture_tree() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("capture/uploads/auto/C%3A");
    let w3svc = root.join("inetpub/logs/LogFiles/W3SVC1");
    let httperr = root.join("Windows/System32/LogFiles/HTTPERR");
    std::fs::create_dir_all(&w3svc).unwrap();
    std::fs::create_dir_all(&httperr).unwrap();
    std::fs::write(w3svc.join("u_ex261209.log"), ACCESS_LOG).unwrap();
    // AppleDouble sidecar and a non-W3C file matching `ex*.log`: neither is
    // a log, and neither may fail the run.
    std::fs::write(w3svc.join("._u_ex261209.log"), b"\x00\x05\x16\x07").unwrap();
    std::fs::write(root.join("export.log"), "plain text log\n").unwrap();
    std::fs::write(httperr.join("httperr1.log"), HTTPERR_LOG).unwrap();

    let out = tmp.path().join("out");
    Command::cargo_bin("IISTriage")
        .unwrap()
        .arg("-d")
        .arg(tmp.path().join("capture"))
        .arg("--csv")
        .arg(&out)
        .arg("-q")
        .assert()
        .code(0);

    let access = find_output(&out, "IISTriage_Output.csv").expect("access output");
    let mut rdr = csv::Reader::from_path(&access).unwrap();
    let headers = rdr.headers().unwrap().clone();
    let rows: Vec<csv::StringRecord> = rdr.records().map(Result::unwrap).collect();
    assert_eq!(rows.len(), 2, "{rows:?}");
    let col = |row: &csv::StringRecord, name: &str| {
        let i = headers.iter().position(|h| h == name).unwrap();
        row.get(i).unwrap().to_string()
    };
    assert_eq!(col(&rows[0], "Timestamp"), "2026-12-09T11:02:34.0000000Z");
    assert_eq!(
        col(&rows[0], "UriStem"),
        "/:\u{201d},1)<U+2028>/Windows/WinSxS/default.aspx"
    );
    assert_eq!(col(&rows[0], "UriQuery"), "a=#If+P=0");
    assert_eq!(col(&rows[0], "Status"), "200");
    assert_eq!(col(&rows[0], "LogDirectory"), "W3SVC1");
    assert_eq!(col(&rows[0], "LineNumber"), "5");
    // The second header changed the field set mid-file.
    assert_eq!(col(&rows[1], "ClientIp"), "198.51.100.4");
    assert_eq!(col(&rows[1], "Status"), "400");
    assert_eq!(col(&rows[1], "ServerIp"), "");
    assert_eq!(
        col(&rows[1], "ExtraFields"),
        r#"{"x-forwarded-for":"192.0.2.1"}"#
    );
    assert_eq!(col(&rows[1], "Anomaly"), "");

    let err = find_output(&out, "IISTriage_Output_HttpErr.csv").expect("httperr output");
    let text = std::fs::read_to_string(err).unwrap();
    assert!(text.contains("BadRequest"), "{text}");
    assert!(text.contains("2026-12-09T12:00:01.0000000Z"), "{text}");
}

#[test]
fn time_range_flags_filter_rows_and_reject_a_reversed_range() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("logs");
    std::fs::create_dir_all(&dir).unwrap();
    let mut body = String::from("#Fields: date time c-ip cs-method cs-uri-stem sc-status\n");
    for t in ["09:00:00", "10:00:00", "11:00:00"] {
        body.push_str(&format!("2026-12-02 {t} 10.0.0.1 GET /a 200\n"));
    }
    std::fs::write(dir.join("u_ex261202.log"), body).unwrap();

    let out = tmp.path().join("out");
    Command::cargo_bin("IISTriage")
        .unwrap()
        .arg("-f")
        .arg(dir.join("u_ex261202.log"))
        .args([
            "--sd",
            "2026-12-02T10:00:00Z",
            "--ed",
            "2026-12-02T10:00:00Z",
        ])
        .arg("--csv")
        .arg(&out)
        .arg("-q")
        .assert()
        .code(0);
    let access = find_output(&out, "IISTriage_Output.csv").expect("access output");
    let rows = csv::Reader::from_path(access).unwrap().records().count();
    assert_eq!(rows, 1);

    let assert = Command::cargo_bin("IISTriage")
        .unwrap()
        .arg("-d")
        .arg(&dir)
        .args([
            "--sd",
            "2026-12-03T00:00:00Z",
            "--ed",
            "2026-12-02T00:00:00Z",
        ])
        .arg("--csv")
        .arg(tmp.path().join("out2"))
        .assert()
        .code(2);
    let err = String::from_utf8_lossy(&assert.get_output().stderr).into_owned();
    assert!(err.contains("--sd") && err.contains("--ed"), "{err}");
}

/// One request the built-in JNDIExploit rule and the analyst rules below match.
const JNDI_LOG: &str = "#Fields: date time c-ip cs-method cs-uri-stem sc-status\n\
2026-12-02 10:00:00 203.0.113.7 GET /Basic/Command/Base64/x 200\n";

const BUILTIN_JNDI: &str = "412d55bc-7737-4d25-9542-5b396867ce55";

fn analyst_rule(id: &str, level: &str, field: &str) -> String {
    format!(
        "title: Analyst {level}\nid: {id}\nlevel: {level}\n\
logsource:\n  category: webserver\ndetection:\n  sel:\n    {field}: '/Basic/'\n  condition: sel\n"
    )
}

fn iis() -> Command {
    Command::cargo_bin("IISTriage").unwrap()
}

/// Runs over [`JNDI_LOG`] with `args` and returns the `RuleId` of every
/// detection written.
fn detected_rule_ids(tmp: &Path, args: &[&std::ffi::OsStr]) -> Vec<String> {
    let log = tmp.join("u_ex261202.log");
    std::fs::write(&log, JNDI_LOG).unwrap();
    let out = tmp.join("out");
    iis()
        .arg("-f")
        .arg(&log)
        .arg("--csv")
        .arg(&out)
        .arg("-q")
        .args(args)
        .assert()
        .code(0);
    let path = find_output(&out, "IISTriage_Detections.csv").expect("detections output");
    let mut rdr = csv::Reader::from_path(path).unwrap();
    let column = rdr
        .headers()
        .unwrap()
        .iter()
        .position(|h| h == "RuleId")
        .unwrap();
    rdr.records()
        .map(|r| r.unwrap()[column].to_string())
        .collect()
}

#[test]
fn check_rules_lists_rules_and_exits_0() {
    let assert = iis().arg("--check-rules").assert().code(0);
    let stdout = String::from_utf8_lossy(&assert.get_output().stdout).into_owned();
    let builtin = triage_sigma::load(&triage_sigma::RuleSetOptions::default()).unwrap();
    assert!(!builtin.rules().is_empty());
    for rule in builtin.rules() {
        let line = stdout
            .lines()
            .find(|l| l.contains(&rule.meta.id))
            .unwrap_or_else(|| panic!("{} not listed:\n{stdout}", rule.meta.id));
        assert!(line.contains(&rule.meta.level.to_string()), "{line}");
        assert!(line.contains(&rule.meta.title), "{line}");
    }
}

#[test]
fn check_rules_bad_rule_exits_1_naming_file_and_construct() {
    let tmp = tempfile::tempdir().unwrap();
    let bad = tmp.path().join("bad.yml");
    std::fs::write(&bad, analyst_rule("bad-1", "high", "cs-uri-stem|base64")).unwrap();
    let assert = iis()
        .arg("--check-rules")
        .arg("--rules")
        .arg(&bad)
        .assert()
        .code(1);
    let err = String::from_utf8_lossy(&assert.get_output().stderr).into_owned();
    assert!(err.contains("bad.yml") && err.contains("base64"), "{err}");
}

#[test]
fn bad_rule_in_a_run_exits_2_before_reading_logs() {
    let tmp = tempfile::tempdir().unwrap();
    let log = tmp.path().join("u_ex261202.log");
    std::fs::write(&log, JNDI_LOG).unwrap();
    let rules = tmp.path().join("rules");
    std::fs::create_dir_all(&rules).unwrap();
    std::fs::write(
        rules.join("one.yml"),
        analyst_rule("bad-1", "high", "cs-uri-stem|base64"),
    )
    .unwrap();
    std::fs::write(
        rules.join("two.yml"),
        analyst_rule("bad-2", "high", "cs-uri-stme"),
    )
    .unwrap();
    let out = tmp.path().join("out");
    let assert = iis()
        .arg("-f")
        .arg(&log)
        .arg("--csv")
        .arg(&out)
        .arg("--rules")
        .arg(&rules)
        .assert()
        .code(2);
    let err = String::from_utf8_lossy(&assert.get_output().stderr).into_owned();
    // Every bad rule is reported, not only the first.
    assert!(err.contains("one.yml") && err.contains("two.yml"), "{err}");
    assert!(!out.exists());
}

#[test]
fn no_builtin_rules_runs_only_analyst() {
    let tmp = tempfile::tempdir().unwrap();
    let rule = tmp.path().join("mine.yml");
    std::fs::write(
        &rule,
        analyst_rule("mine-1", "medium", "cs-uri-stem|contains"),
    )
    .unwrap();

    let with_builtin = detected_rule_ids(tmp.path(), &["--rules".as_ref(), rule.as_os_str()]);
    assert!(
        with_builtin.iter().any(|id| id == BUILTIN_JNDI),
        "{with_builtin:?}"
    );

    let other = tempfile::tempdir().unwrap();
    let ids = detected_rule_ids(
        other.path(),
        &[
            "--no-builtin-rules".as_ref(),
            "--rules".as_ref(),
            rule.as_os_str(),
        ],
    );
    assert_eq!(ids, ["mine-1"]);
}

#[test]
fn min_level_high_drops_medium_hits() {
    let tmp = tempfile::tempdir().unwrap();
    let rules = tmp.path().join("rules");
    std::fs::create_dir_all(&rules).unwrap();
    for level in ["medium", "high"] {
        std::fs::write(
            rules.join(format!("{level}.yml")),
            analyst_rule(level, level, "cs-uri-stem|contains"),
        )
        .unwrap();
    }
    let ids = detected_rule_ids(
        tmp.path(),
        &[
            "--no-builtin-rules".as_ref(),
            "--rules".as_ref(),
            rules.as_os_str(),
            "--min-level".as_ref(),
            "high".as_ref(),
        ],
    );
    assert_eq!(ids, ["high"]);
}

#[test]
fn no_detect_conflicts_with_rules() {
    let tmp = tempfile::tempdir().unwrap();
    let log = tmp.path().join("u_ex261202.log");
    std::fs::write(&log, JNDI_LOG).unwrap();
    let out = tmp.path().join("out");
    for extra in [&["--rules", "x.yml"][..], &["--detections-only"][..]] {
        let assert = iis()
            .arg("-f")
            .arg(&log)
            .arg("--csv")
            .arg(&out)
            .arg("--no-detect")
            .args(extra)
            .assert()
            .code(2);
        let err = String::from_utf8_lossy(&assert.get_output().stderr).into_owned();
        assert!(
            err.contains("cannot be used with") && err.contains("--no-detect"),
            "{err}"
        );
    }
    assert!(!out.exists());
}

#[test]
fn detection_is_on_by_default_and_detections_only_leaves_out_the_rows() {
    let tmp = tempfile::tempdir().unwrap();
    let ids = detected_rule_ids(tmp.path(), &[]);
    assert!(ids.iter().any(|id| id == BUILTIN_JNDI), "{ids:?}");
    let out = tmp.path().join("out");
    assert!(find_output(&out, "IISTriage_Output.csv").is_some());

    let only = tempfile::tempdir().unwrap();
    detected_rule_ids(only.path(), &["--detections-only".as_ref()]);
    assert!(find_output(&only.path().join("out"), "IISTriage_Output.csv").is_none());

    let off = only.path().join("off");
    iis()
        .arg("-f")
        .arg(only.path().join("u_ex261202.log"))
        .arg("--csv")
        .arg(&off)
        .args(["--no-detect", "-q"])
        .assert()
        .code(0);
    assert!(find_output(&off, "IISTriage_Output.csv").is_some());
    assert!(find_output(&off, "IISTriage_Detections.csv").is_none());
}

#[test]
fn a_run_with_no_rules_to_run_exits_2() {
    let tmp = tempfile::tempdir().unwrap();
    let log = tmp.path().join("u_ex261202.log");
    std::fs::write(&log, JNDI_LOG).unwrap();
    let rule = tmp.path().join("medium.yml");
    std::fs::write(&rule, analyst_rule("m", "medium", "cs-uri-stem|contains")).unwrap();
    let rule = rule.to_str().unwrap();
    let out = tmp.path().join("out");
    for extra in [
        &["--no-builtin-rules"][..],
        &[
            "--no-builtin-rules",
            "--rules",
            rule,
            "--min-level",
            "critical",
        ][..],
    ] {
        let assert = iis()
            .arg("-f")
            .arg(&log)
            .arg("--csv")
            .arg(&out)
            .args(extra)
            .assert()
            .code(2);
        let err = String::from_utf8_lossy(&assert.get_output().stderr).into_owned();
        assert!(err.contains("no detection rules to run"), "{err}");
    }
    assert!(!out.exists());
}

#[test]
fn no_detect_conflicts_with_the_other_rule_flags() {
    let tmp = tempfile::tempdir().unwrap();
    let log = tmp.path().join("u_ex261202.log");
    std::fs::write(&log, JNDI_LOG).unwrap();
    let out = tmp.path().join("out");
    for extra in [&["--no-builtin-rules"][..], &["--min-level", "high"][..]] {
        let assert = iis()
            .arg("-f")
            .arg(&log)
            .arg("--csv")
            .arg(&out)
            .arg("--no-detect")
            .args(extra)
            .assert()
            .code(2);
        let err = String::from_utf8_lossy(&assert.get_output().stderr).into_owned();
        assert!(
            err.contains("cannot be used with") && err.contains(extra[0]),
            "{err}"
        );
    }
    assert!(!out.exists());
}

/// A rules directory with a rule that replaces the built-in JNDIExploit rule
/// and one for another log source.
fn replacing_and_skipped_rules(dir: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(
        dir.join("good.yml"),
        analyst_rule(BUILTIN_JNDI, "high", "cs-uri-stem|contains"),
    )
    .unwrap();
    std::fs::write(
        dir.join("windows.yml"),
        analyst_rule("w", "high", "cs-uri-stem").replace("webserver", "process_creation"),
    )
    .unwrap();
}

#[test]
fn check_rules_lists_the_good_rules_beside_the_bad_ones() {
    let tmp = tempfile::tempdir().unwrap();
    let rules = tmp.path().join("rules");
    replacing_and_skipped_rules(&rules);
    std::fs::write(
        rules.join("bad.yml"),
        analyst_rule("bad-1", "low", "cs-uri-stem|base64"),
    )
    .unwrap();
    let assert = iis()
        .arg("--check-rules")
        .arg("--rules")
        .arg(&rules)
        .assert()
        .code(1);
    let stdout = String::from_utf8_lossy(&assert.get_output().stdout).into_owned();
    let err = String::from_utf8_lossy(&assert.get_output().stderr).into_owned();
    let line = stdout
        .lines()
        .find(|l| l.contains(BUILTIN_JNDI))
        .unwrap_or_else(|| panic!("good rule not listed:\n{stdout}"));
    assert!(
        line.contains("high") && line.contains("Analyst high"),
        "{line}"
    );
    assert!(err.contains("bad.yml") && err.contains("base64"), "{err}");
    assert!(
        err.contains("skipped") && err.contains("windows.yml"),
        "{err}"
    );
    assert!(err.contains("replaces built-in rule"), "{err}");
}

#[test]
fn skipped_and_replaced_rules_are_reported_unless_quiet() {
    let tmp = tempfile::tempdir().unwrap();
    let log = tmp.path().join("u_ex261202.log");
    std::fs::write(&log, JNDI_LOG).unwrap();
    let rules = tmp.path().join("rules");
    replacing_and_skipped_rules(&rules);
    for (quiet, out) in [(false, "loud"), (true, "quiet")] {
        let mut cmd = iis();
        cmd.arg("-f")
            .arg(&log)
            .arg("--csv")
            .arg(tmp.path().join(out))
            .arg("--rules")
            .arg(&rules);
        if quiet {
            cmd.arg("-q");
        }
        let assert = cmd.assert().code(0);
        let err = String::from_utf8_lossy(&assert.get_output().stderr).into_owned();
        assert_eq!(
            err.contains("skipped") && err.contains("windows.yml"),
            !quiet,
            "{err}"
        );
        assert_eq!(err.contains("replaces built-in rule"), !quiet, "{err}");
    }
}

#[test]
fn check_rules_with_nothing_to_run_says_so_and_exits_0() {
    let assert = iis()
        .args(["--check-rules", "--no-builtin-rules"])
        .assert()
        .code(0);
    let err = String::from_utf8_lossy(&assert.get_output().stderr).into_owned();
    assert!(err.contains("no detection rules to run"), "{err}");
}
