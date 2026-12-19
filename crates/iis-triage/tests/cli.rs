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
