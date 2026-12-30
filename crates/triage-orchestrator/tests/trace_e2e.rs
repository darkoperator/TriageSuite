//! `TriageSuite trace` over synthetic collections: its exit codes, what it
//! writes and where, and that neither the captures nor an extracted tree
//! change. What the report says is tested in `triage-trace`.

use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::time::SystemTime;
use tempfile::TempDir;
use triage_testkit::captures;
use triage_testkit::evtx::{data_event, Body, Event, EvtxBuilder};
use triage_testkit::suite;
use triage_testkit::synthetic::write_collection;

const STAMP: &str = "20260311T120000";
const LOG: &str = "uploads/auto/C%3A/Windows/System32/winevt/Logs/Security.evtx";
const FILES: [&str; 5] = [
    "actions.csv",
    "edges.csv",
    "gaps.csv",
    "sessions.csv",
    "trace.json",
];

type Data<'a> = &'a [(&'a str, &'a str)];

/// A Security log of `computer`: event ID, time on 2026-03-11, and fields.
fn security(computer: &str, events: &[(u32, &str, Data)]) -> Vec<u8> {
    let mut log = EvtxBuilder::new();
    let chunk = log.chunk();
    for (number, (event_id, clock, data)) in (1..).zip(events) {
        let event = Event {
            event_id: *event_id,
            record_id: number,
            system_time: &format!("2026-03-11T{clock}.0000000Z"),
            channel: "Security",
            provider: "Microsoft-Windows-Security-Auditing",
            computer,
            body: Body::EventData(data),
        };
        chunk.record(number, 0, |c| data_event(c, &event), None);
    }
    log.build()
}

/// A collection of `host` with that log.
fn collection(dir: &Path, host: &str, log: &[u8]) {
    write_collection(dir, host);
    let path = dir.join(LOG);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, log).unwrap();
}

fn logon<'a>(user: &'a str, id: &'a str, ip: &'a str) -> [(&'a str, &'a str); 6] {
    [
        ("TargetUserName", user),
        ("TargetDomainName", "CORP"),
        ("TargetLogonId", id),
        ("LogonType", "3"),
        ("IpAddress", ip),
        ("AuthenticationPackageName", "Kerberos"),
    ]
}

/// A computer asks for a ticket for itself, which shows its address.
fn own_ticket<'a>(account: &'a str, ip: &'a str) -> [(&'a str, &'a str); 5] {
    [
        ("TargetUserName", account),
        ("TargetDomainName", "CORP.TEST"),
        ("ServiceName", account),
        ("IpAddress", ip),
        ("Status", "0x0"),
    ]
}

/// A raw tree, with that Security log.
fn raw_tree(dir: &Path, log: &[u8]) {
    let logs = dir.join("C/Windows/System32/winevt/Logs");
    fs::create_dir_all(&logs).unwrap();
    fs::write(logs.join("Security.evtx"), log).unwrap();
}

fn fs02() -> Vec<u8> {
    let logon = logon("bob", "0x333", "10.0.0.5");
    security("FS02.corp.test", &[(4624, "10:03:00", &logon)])
}

fn ws01() -> Vec<u8> {
    security(
        "WS01.corp.test",
        &[
            (4624, "10:00:00", &logon("bob", "0x111", "10.0.0.7")),
            (
                4688,
                "10:01:00",
                &[
                    ("SubjectUserName", "bob"),
                    ("SubjectDomainName", "CORP"),
                    ("SubjectLogonId", "0x111"),
                    ("NewProcessId", "0x100"),
                    ("ProcessId", "0x10"),
                    ("NewProcessName", r"C:\Users\Public\tool.exe"),
                    ("CommandLine", "tool.exe -a"),
                ],
            ),
        ],
    )
}

/// The controller: it knows the address of WS01, and bob came from there.
fn dc01() -> Vec<u8> {
    security(
        "DC01.corp.test",
        &[
            (4769, "09:00:00", &own_ticket("WS01$", "10.0.0.5")),
            (4624, "10:02:00", &logon("bob", "0x222", "10.0.0.5")),
        ],
    )
}

struct Case {
    dir: TempDir,
}

/// `path` with this system's separator.
fn native(path: &str) -> String {
    path.replace('/', std::path::MAIN_SEPARATOR_STR)
}

/// `path` as `trace` prints it to be given as an argument.
fn shown(path: &Path) -> String {
    let path = path.display().to_string();
    let quote = if cfg!(windows) { '"' } else { '\'' };
    match path.contains(' ') {
        true => format!("{quote}{path}{quote}"),
        false => path,
    }
}

impl Case {
    /// `captures/` with the collections of WS01 and DC01.
    fn new() -> Case {
        let case = Case::empty();
        collection(&case.path("captures/Collection-WS01"), "WS01", &ws01());
        collection(&case.path("captures/Collection-DC01"), "DC01", &dc01());
        case
    }

    fn empty() -> Case {
        let dir = TempDir::new().unwrap();
        fs::create_dir(dir.path().join("captures")).unwrap();
        Case { dir }
    }

    fn path(&self, inside: &str) -> PathBuf {
        self.dir.path().join(native(inside))
    }

    /// Runs `trace` on paths in the case, into `out`.
    fn trace(&self, captures: &[&str], out: &str, args: &[&str]) -> Output {
        let mut command = suite::command(env!("CARGO_BIN_EXE_TriageSuite"));
        command.arg("trace");
        command.args(captures.iter().map(|capture| self.path(capture)));
        command.arg("--out").arg(self.path(out)).args(args);
        command.env("TRIAGE_RUN_STAMP", STAMP);
        command.stdin(Stdio::null()).output().unwrap()
    }

    /// The folder of the report on `host`.
    fn report(&self, out: &str, host: &str) -> PathBuf {
        self.path(out).join("trace").join(format!("{host}-{STAMP}"))
    }

    fn json(&self, out: &str, host: &str) -> Value {
        let text = fs::read(self.report(out, host).join("trace.json")).unwrap();
        serde_json::from_slice(&text).unwrap()
    }
}

/// Every file and folder below `root`, with its size and when it was changed.
fn snapshot(root: &Path) -> BTreeMap<PathBuf, (u64, SystemTime)> {
    let mut found = BTreeMap::new();
    let mut folders = vec![root.to_path_buf()];
    while let Some(folder) = folders.pop() {
        for entry in fs::read_dir(&folder).unwrap() {
            let entry = entry.unwrap();
            // Not `entry.metadata()`: on Windows that is what the folder's list says,
            // and the times in it can be late.
            let about = fs::symlink_metadata(entry.path()).unwrap();
            if about.is_dir() {
                folders.push(entry.path());
            }
            found.insert(entry.path(), (about.len(), about.modified().unwrap()));
        }
    }
    found
}

fn names(folder: &Path) -> Vec<String> {
    let entries = fs::read_dir(folder).unwrap();
    let names = entries.map(|entry| entry.unwrap().file_name().into_string().unwrap());
    let mut names: Vec<String> = names.collect();
    names.sort();
    names
}

/// Zips the collection in `dir`, its files at the root of the archive.
fn zip(dir: &Path, to: &Path) {
    use std::io::Write;
    fs::create_dir_all(to.parent().unwrap()).unwrap();
    let mut archive = zip::ZipWriter::new(fs::File::create(to).unwrap());
    let stored =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    for path in snapshot(dir).into_keys().filter(|path| path.is_file()) {
        let parts = path.strip_prefix(dir).unwrap().components();
        let parts: Vec<_> = parts.map(|c| c.as_os_str().to_str().unwrap()).collect();
        archive.start_file(parts.join("/"), stored).unwrap();
        archive.write_all(&fs::read(&path).unwrap()).unwrap();
    }
    archive.finish().unwrap();
}

#[track_caller]
fn exits(output: &Output, code: i32) -> (String, String) {
    let text = |bytes: &[u8]| String::from_utf8(bytes.to_vec()).unwrap();
    let (out, err) = (text(&output.stdout), text(&output.stderr));
    assert_eq!(
        output.status.code(),
        Some(code),
        "stdout:\n{out}\nstderr:\n{err}"
    );
    (out, err)
}

#[test]
fn a_folder_of_collections_gives_a_page_and_five_files() {
    let case = Case::new();
    let before = snapshot(&case.path("captures"));
    let output = case.trace(&["captures"], "out", &["--host", "ws01"]);
    let (page, _) = exits(&output, 0);
    let report = case.report("out", "WS01");
    assert_eq!(names(&report), FILES);
    for text in ["TRACE of WS01", "\nIN ", "\nOUT ", "\nGAPS ", "tool.exe"] {
        assert!(page.contains(text), "{text}: {page}");
    }
    // Where the files are comes right after the page.
    let after = &page[page.find("\nGAPS ").unwrap()..];
    assert!(after.contains(report.to_str().unwrap()), "{after}");
    assert!(after.contains("trace.json"), "{after}");
    // No terminal: no color, and 100 columns.
    assert!(!page.contains('\u{1b}'));
    let lines = page
        .lines()
        .filter(|line| !line.contains(&native("/trace/")));
    assert!(lines.map(|line| line.chars().count()).max().unwrap() <= 100);
    let json = case.json("out", "WS01");
    assert_eq!(json["lead"], "WS01");
    let edges = json["edges"].as_array().unwrap();
    assert!(edges.iter().any(|edge| edge["to"] == "DC01"));
    assert_eq!(json["unread_logs"], 0);
    assert_eq!(snapshot(&case.path("captures")), before);
    assert_eq!(names(&case.path("out")), ["trace"]);
}

#[test]
fn collections_given_one_by_one_are_the_same_as_their_folder() {
    let case = Case::new();
    let host = ["--host", "WS01"];
    exits(&case.trace(&["captures"], "one", &host), 0);
    let (dc, ws) = ("captures/Collection-DC01", "captures/Collection-WS01");
    exits(&case.trace(&[ws, dc], "two", &host), 0);
    // One that is given twice is read once.
    exits(&case.trace(&[ws, "captures", dc, ws], "three", &host), 0);
    let of = |out| fs::read_to_string(case.report(out, "WS01").join("trace.json")).unwrap();
    assert_eq!(of("one"), of("two"));
    assert_eq!(of("one"), of("three"));
}

#[test]
fn a_host_that_nothing_names_is_exit_3_with_the_hosts_seen() {
    let case = Case::new();
    let output = case.trace(&["captures"], "out", &["--host", "WS99"]);
    let (out, err) = exits(&output, 3);
    assert_eq!(out, "");
    for text in ["WS99", "DC01", "WS01", "10.0.0.7"] {
        assert!(err.contains(text), "{text}: {err}");
    }
    assert!(!case.path("out/trace").exists());
}

/// A host may be missing because the log that names it could not be read.
#[test]
fn a_host_that_is_not_found_with_logs_unread_says_so() {
    let case = Case::new();
    fs::write(
        case.path("captures/Collection-DC01").join(LOG),
        "no log at all",
    )
    .unwrap();
    let output = case.trace(&["captures"], "out", &["--host", "WS99"]);
    let (_, err) = exits(&output, 3);
    assert!(err.contains("1 file could not be read in full"), "{err}");
}

#[test]
fn wrong_arguments_are_exit_2_before_anything_is_written() {
    let case = Case::new();
    let (from, to) = ("2026-03-11T10:00:00Z", "2026-03-10T10:00:00Z");
    for (args, says) in [
        (
            &["--host", "WS01", "--start", from, "--end", to][..],
            "--end must not be before --start",
        ),
        (&["--host", "WS01", "--start", "yesterday"], "--start"),
        (
            &["--host", "WS01", "--start", "2026-03-11"],
            "as in 2026-03-11T00:00:00Z",
        ),
        (&["--host", " "], "--host"),
        (&["--host", "WS01", "--user", ""], "--user"),
        (&[], "--host"),
    ] {
        let (_, err) = exits(&case.trace(&["captures"], "out", args), 2);
        assert!(err.contains(says), "{says}: {err}");
    }
    // Addresses that say nothing about a host.
    let output = case.trace(&["captures"], "out", &["--host", "127.0.0.1"]);
    let (_, err) = exits(&output, 2);
    assert!(err.contains("loopback"), "{err}");
    assert!(!case.path("out/trace").exists());
}

#[test]
fn an_input_that_is_not_there_is_exit_3_and_nothing_is_extracted() {
    let case = Case::new();
    zip(
        &case.path("captures/Collection-WS01"),
        &case.path("zips/WS01.zip"),
    );
    fs::write(case.path("notes.txt"), "x").unwrap();
    for wrong in ["missing", "missing.zip", "notes.txt"] {
        let output = case.trace(&["zips/WS01.zip", wrong], "out", &["--host", "WS01"]);
        let (_, err) = exits(&output, 3);
        assert!(err.contains(wrong), "{err}");
        assert!(!case.path("out").exists());
    }
}

#[test]
fn an_address_of_two_hosts_at_once_is_exit_2_and_names_both() {
    let case = Case::new();
    let log = security(
        "DC01.corp.test",
        &[
            (4769, "09:00:00", &own_ticket("WS01$", "10.0.0.5")),
            (4769, "10:00:00", &own_ticket("PC02$", "10.0.0.5")),
            (4769, "11:00:00", &own_ticket("WS01$", "10.0.0.5")),
        ],
    );
    fs::write(case.path("captures/Collection-DC01").join(LOG), log).unwrap();
    let output = case.trace(&["captures"], "out", &["--host", "10.0.0.5"]);
    let (_, err) = exits(&output, 2);
    assert!(err.contains("PC02") && err.contains("WS01"), "{err}");
}

#[test]
fn a_log_that_cannot_be_read_is_exit_5_with_everything_else() {
    let case = Case::new();
    fs::write(
        case.path("captures/Collection-DC01").join(LOG),
        "no log at all",
    )
    .unwrap();
    let output = case.trace(&["captures"], "out", &["--host", "WS01"]);
    let (page, err) = exits(&output, 5);
    assert!(page.contains("tool.exe"), "{page}");
    let gaps = &page[page.find("\nGAPS ").unwrap()..];
    assert!(gaps.contains("the Security log of DC01"), "{gaps}");
    assert!(err.contains("1 file could not be read in full"), "{err}");
    assert_eq!(names(&case.report("out", "WS01")), FILES);
    let json = case.json("out", "WS01");
    assert_eq!(json["unread_logs"], 1);
    assert_eq!(json["actions"].as_array().unwrap().len(), 1);
}

#[test]
fn json_is_the_document_of_the_file_and_messages_go_to_stderr() {
    let case = Case::new();
    let args = ["--host", "WS01", "--json"];
    let output = case.trace(&["captures"], "out", &args);
    let (json, err) = exits(&output, 0);
    let report = case.report("out", "WS01");
    let file = fs::read_to_string(report.join("trace.json")).unwrap();
    assert_eq!(json, file);
    serde_json::from_str::<Value>(&json).unwrap();
    assert!(err.contains(report.to_str().unwrap()), "{err}");
}

#[test]
fn a_window_a_user_and_all_reach_the_report() {
    let case = Case::new();
    let window = ["--start", "2026-03-11T10:01:30Z", "--host", "WS01"];
    exits(&case.trace(&["captures"], "late", &window), 0);
    let late = case.json("late", "WS01");
    assert_eq!(late["window"]["start_utc"], "2026-03-11T10:01:30.0000000Z");
    assert!(late["actions"].as_array().unwrap().is_empty());
    let user = ["--user", "eve", "--host", "WS01"];
    exits(&case.trace(&["captures"], "eve", &user), 0);
    assert!(case.json("eve", "WS01")["sessions"]
        .as_array()
        .unwrap()
        .is_empty());
    let hidden = |args: &[&str], out| {
        let (page, _) = exits(&case.trace(&["captures"], out, args), 0);
        page.contains("hidden as routine")
    };
    assert!(hidden(&["--host", "WS01"], "some"));
    assert!(!hidden(&["--host", "WS01", "--all"], "all"));
}

#[test]
fn an_extracted_archive_is_used_again_and_never_changed() {
    let case = Case::new();
    for host in ["WS01", "DC01"] {
        let from = case.path(&format!("captures/Collection-{host}"));
        zip(&from, &case.path(&format!("zips/{host}.zip")));
    }
    let evidence = snapshot(&case.path("zips"));
    let window = ["--host", "WS01", "--start", "2026-03-11T10:00:00Z"];
    exits(&case.trace(&["zips"], "out", &window), 0);
    let extracted = case.path("out/_extracted");
    let before = snapshot(&extracted);
    assert!(before.contains_key(&extracted.join("WS01").join(LOG)));
    exits(&case.trace(&["zips"], "out", &["--host", "DC01"]), 0);
    assert_eq!(snapshot(&extracted), before);

    let run = suite::command(env!("CARGO_BIN_EXE_TriageSuite"))
        .args(["run", "--no-validate", "--only", "pe"])
        .arg(case.path("zips"))
        .arg("--out")
        .arg(case.path("out"))
        .output()
        .unwrap();
    exits(&run, 0);
    let manifest = fs::read(case.path("out/run_manifest.json")).unwrap();
    let manifest: Value = serde_json::from_slice(&manifest).unwrap();
    let archives = manifest["archives"].as_array().unwrap();
    assert_eq!(archives.len(), 2);
    assert!(archives.iter().all(|a| a["status"] == "reused"));
    assert_eq!(snapshot(&extracted), before);
    assert_eq!(snapshot(&case.path("zips")), evidence);
}

/// `run --start` leaves IIS logs packed, and marks the extraction as limited.
/// The event logs are all there.
#[test]
fn an_extraction_that_a_run_limited_is_used_as_it_is() {
    let case = Case::new();
    let ws = case.path("captures/Collection-WS01");
    let old = "uploads/auto/C%3A/inetpub/logs/LogFiles/W3SVC1/u_ex250101.log";
    fs::create_dir_all(ws.join(old).parent().unwrap()).unwrap();
    fs::write(ws.join(old), "old").unwrap();
    zip(&ws, &case.path("WS01.zip"));
    let run = suite::command(env!("CARGO_BIN_EXE_TriageSuite"))
        .args(["run", "--no-validate", "--only", "pe"])
        .args(["--start", "2026-03-01T00:00:00Z"])
        .arg(case.path("WS01.zip"))
        .arg("--out")
        .arg(case.path("out"))
        .output()
        .unwrap();
    exits(&run, 0);
    let extracted = case.path("out/_extracted");
    let before = snapshot(&extracted);
    assert!(before.contains_key(&extracted.join("WS01.source.limited.json")));
    assert!(!before.contains_key(&extracted.join("WS01").join(old)));
    exits(&case.trace(&["WS01.zip"], "out", &["--host", "WS01"]), 0);
    assert_eq!(snapshot(&extracted), before);
}

/// Its folder has no marker, as after a run that was stopped.
#[test]
fn an_incomplete_extraction_is_left_alone_and_the_message_says_what_to_do() {
    let case = Case::new();
    zip(
        &case.path("captures/Collection-WS01"),
        &case.path("WS01.zip"),
    );
    let part = case.path("out/_extracted/WS01");
    fs::create_dir_all(&part).unwrap();
    fs::write(part.join("part"), "x").unwrap();
    let before = snapshot(&case.path("out"));
    let output = case.trace(&["WS01.zip"], "out", &["--host", "WS01"]);
    let (_, err) = exits(&output, 3);
    assert!(err.contains("incomplete"), "{err}");
    assert!(err.contains("remove _extracted/WS01"), "{err}");
    // `trace` has no such option.
    assert!(!err.contains("--overwrite"), "{err}");
    assert_eq!(snapshot(&case.path("out")), before);
}

#[test]
fn archives_that_would_share_a_folder_are_exit_2() {
    let case = Case::new();
    zip(
        &case.path("captures/Collection-WS01"),
        &case.path("a/Host.zip"),
    );
    zip(
        &case.path("captures/Collection-DC01"),
        &case.path("b/host.ZIP"),
    );
    // As files, and one of them in a folder.
    for captures in [["a/Host.zip", "b/host.ZIP"], ["a", "b/host.ZIP"]] {
        let output = case.trace(&captures, "out", &["--host", "WS01"]);
        let (_, err) = exits(&output, 2);
        assert!(
            err.contains("Host.zip") && err.contains("host.ZIP"),
            "{err}"
        );
        assert!(!case.path("out").exists());
    }
    // The same one twice is no conflict, and an archive that is no capture is
    // never extracted.
    fs::write(case.path("a/notes.zip"), "x").unwrap();
    fs::create_dir(case.path("c")).unwrap();
    fs::write(case.path("c/notes.zip"), "y").unwrap();
    fs::rename(case.path("b/host.ZIP"), case.path("c/dc.zip")).unwrap();
    let output = case.trace(&["a/Host.zip", "a", "c"], "out", &["--host", "WS01"]);
    // They were not read, which the exit code says.
    exits(&output, 5);
    let json = case.json("out", "WS01");
    assert_eq!(json["collected"], serde_json::json!(["DC01", "WS01"]));
}

#[test]
fn an_archive_that_is_skipped_is_exit_5_and_in_the_report() {
    let case = Case::new();
    fs::write(case.path("captures/Collection-FS02.zip"), "no archive").unwrap();
    let output = case.trace(&["captures"], "out", &["--host", "WS01"]);
    let (page, err) = exits(&output, 5);
    let gaps = &page[page.find("\nGAPS ").unwrap()..];
    assert!(gaps.contains("Collection-FS02.zip"), "{gaps}");
    assert!(err.contains("Collection-FS02.zip"), "{err}");
    let json = case.json("out", "WS01");
    let gaps = json["gaps"].as_array().unwrap();
    let gap = gaps.iter().find(|g| g["kind"] == "input_unread").unwrap();
    assert!(gap["summary"]
        .as_str()
        .unwrap()
        .contains("Collection-FS02.zip"));
    assert_eq!(gap["id"], "gap/WS01/input_unread/1");
}

/// The marker says that the archive was extracted: what it could not give is
/// told again by every later run.
#[test]
fn a_file_that_an_archive_could_not_give_is_exit_5_each_time() {
    let case = Case::new();
    for host in ["WS01", "DC01"] {
        let from = case.path(&format!("captures/Collection-{host}"));
        zip(&from, &case.path(&format!("zips/{host}.zip")));
    }
    let damaged = case.path("zips/DC01.zip");
    let mut bytes = fs::read(&damaged).unwrap();
    let log = bytes.windows(7).position(|w| w == b"ElfFile").unwrap();
    bytes[log + 5000] ^= 0xff;
    fs::write(&damaged, bytes).unwrap();
    for out in 0..2 {
        let stamp = format!("run{out}");
        let output = suite::command(env!("CARGO_BIN_EXE_TriageSuite"))
            .arg("trace")
            .arg(case.path("zips"))
            .args(["--host", "WS01", "--json", "--out"])
            .arg(case.path("out"))
            .env("TRIAGE_RUN_STAMP", stamp)
            .output()
            .unwrap();
        let (json, err) = exits(&output, 5);
        assert!(json.contains("input_unread"), "run {out}");
        assert!(err.contains("Security.evtx"), "run {out}: {err}");
    }
}

#[test]
fn a_second_report_never_replaces_the_first() {
    let case = Case::new();
    let host = ["--host", "WS01"];
    exits(&case.trace(&["captures"], "out", &host), 0);
    let before = snapshot(&case.path("out"));
    let output = case.trace(&["captures"], "out", &["--host", "WS01", "--user", "bob"]);
    let (page, err) = exits(&output, 4);
    assert_eq!(page, "");
    assert!(err.contains(&format!("WS01-{STAMP}")), "{err}");
    assert_eq!(snapshot(&case.path("out")), before);
    // Not even a folder that is empty, or a file.
    fs::create_dir_all(case.report("empty", "WS01")).unwrap();
    exits(&case.trace(&["captures"], "empty", &host), 4);
    fs::write(case.path("file"), "x").unwrap();
    exits(&case.trace(&["captures"], "file", &host), 4);
}

/// Writing below a capture changes evidence, and the next run would read it.
#[test]
fn an_output_folder_inside_a_capture_is_exit_2() {
    let case = Case::new();
    let raw = case.path("raw/C/Windows/System32/winevt/Logs");
    fs::create_dir_all(&raw).unwrap();
    fs::write(raw.join("Security.evtx"), ws01()).unwrap();
    let before = snapshot(case.dir.path());
    let ws = "captures/Collection-WS01";
    for (capture, out) in [
        (ws, "captures/Collection-WS01/out"),
        ("captures", "captures/Collection-WS01/uploads/new/out"),
        ("captures", "captures/new/../Collection-WS01/out"),
        ("raw", "raw/out"),
        ("raw", "raw"),
    ] {
        let output = case.trace(&[capture], out, &["--host", "WS01"]);
        let (_, err) = exits(&output, 2);
        assert!(err.contains("inside a capture"), "{out}: {err}");
        assert_eq!(snapshot(case.dir.path()), before, "{out}");
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(case.path(ws), case.path("link")).unwrap();
        let output = case.trace(&["captures"], "link/out", &["--host", "WS01"]);
        exits(&output, 2);
        assert!(!case.path(ws).join("out").exists());
    }
    // Beside them is fine.
    let output = case.trace(&["captures"], "captures/out", &["--host", "WS01"]);
    exits(&output, 0);
}

/// Names from the evidence never decide a path, and cannot write to the
/// terminal what they like.
#[test]
fn a_hostile_host_name_stays_inside_the_output_folder() {
    let case = Case::empty();
    let name = "x/../../../y\u{202e}";
    let log = security(
        name,
        &[(4624, "10:00:00", &logon("bob", "0x1", "10.0.0.7"))],
    );
    let dir = case.path("captures/Collection-X");
    collection(&dir, "../../../z", &log);
    let output = case.trace(&["captures"], "a/b/out", &["--host", "WS99"]);
    let (_, err) = exits(&output, 3);
    // Nothing that a shell would act on, if it is pasted after `--host`.
    assert!(err.contains(r#"hosts seen: "x\u{2f}""#), "{err}");
    assert!(!err.contains('\u{202e}'), "{err}");
    exits(&case.trace(&["captures"], "a/b/out", &["--host", "x/"]), 0);
    assert_eq!(names(&case.path("a/b/out/trace")), [format!("x_-{STAMP}")]);
    assert_eq!(names(&case.path("a/b/out")), ["trace"]);
    assert_eq!(names(&case.path("a/b")), ["out"]);
    assert_eq!(names(case.dir.path()), ["a", "captures"]);
}

fn gap(json: &Value, kind: &str) -> Value {
    let gaps = json["gaps"].as_array().unwrap();
    let gap = gaps.iter().find(|gap| gap["kind"] == kind);
    gap.unwrap_or_else(|| panic!("no {kind}: {gaps:#?}"))
        .clone()
}

#[test]
fn a_folder_above_raw_trees_of_two_hosts_is_exit_2_with_what_to_give() {
    let case = Case::empty();
    raw_tree(&case.path("raws/first case"), &ws01());
    raw_tree(&case.path("raws/b"), &fs02());
    for host in ["FS02", "WS01"] {
        let output = case.trace(&["raws"], "out", &["--host", host]);
        let (out, err) = exits(&output, 2);
        assert_eq!(out, "");
        let first = shown(&case.path("raws/first case"));
        let second = shown(&case.path("raws/b"));
        assert!(err.contains(&format!("WS01: {first}")), "{err}");
        assert!(err.contains(&format!("FS02: {second}")), "{err}");
        assert!(err.contains(&format!("{second} {first}")), "{err}");
        assert!(!case.path("out").exists());
    }
    // What the message says to give works.
    let given = ["raws/first case", "raws/b"];
    exits(&case.trace(&given, "out", &["--host", "FS02"]), 0);
    assert_eq!(case.json("out", "FS02")["lead"], "FS02");
}

#[test]
fn a_folder_above_two_trees_of_one_host_is_one_host() {
    let case = Case::empty();
    raw_tree(&case.path("raws/a"), &ws01());
    let later = logon("eve", "0x444", "10.0.0.8");
    let log = security("WS01.corp.test", &[(4624, "11:00:00", &later)]);
    raw_tree(&case.path("raws/b"), &log);
    let output = case.trace(&["raws"], "out", &["--host", "WS01"]);
    exits(&output, 0);
    let json = case.json("out", "WS01");
    assert_eq!(json["sessions"].as_array().unwrap().len(), 2);
}

#[test]
fn a_renamed_host_that_is_asked_for_by_its_old_name_has_a_warning_first() {
    let case = Case::empty();
    let mut log = EvtxBuilder::new();
    let chunk = log.chunk();
    for (number, computer) in [(1, "OLD01.corp.test"), (2, "WS01.corp.test")] {
        let event = Event {
            event_id: 4624,
            record_id: number,
            system_time: &format!("2026-03-11T1{number}:00:00.0000000Z"),
            channel: "Security",
            provider: "Microsoft-Windows-Security-Auditing",
            computer,
            body: Body::EventData(&logon("bob", "0x111", "10.0.0.7")),
        };
        chunk.record(number, 0, |c| data_event(c, &event), None);
    }
    raw_tree(&case.path("raw"), &log.build());
    let (page, err) = exits(&case.trace(&["raw"], "a", &["--host", "WS01"]), 0);
    assert_eq!(err.lines().find(|line| line.starts_with("Warning")), None);
    assert!(words(&page).contains("OLD01.corp.test"), "{page}");

    let (page, err) = exits(&case.trace(&["raw"], "b", &["--host", "OLD01"]), 0);
    let why = "asked for OLD01, but this report is on WS01";
    assert!(err.lines().next().unwrap().contains(why), "{err}");
    assert!(page.contains(why), "{page}");
    assert!(gap(&case.json("b", "WS01"), "other_name_asked")["summary"]
        .as_str()
        .unwrap()
        .contains(why));
}

/// `run` drops them, too, and says nothing.
#[test]
fn a_raw_tree_beside_a_collection_or_a_zip_is_exit_5_and_no_place_for_out() {
    let case = Case::empty();
    collection(&case.path("captures/Collection-DC01"), "DC01", &dc01());
    raw_tree(&case.path("captures/raw ws"), &ws01());
    zip(
        &case.path("captures/Collection-DC01"),
        &case.path("zips/DC01.zip"),
    );
    raw_tree(&case.path("zips/raw ws"), &ws01());
    for folder in ["captures", "zips"] {
        let before = snapshot(&case.path(folder));
        let inside = format!("{folder}/raw ws/out");
        let output = case.trace(&[folder], &inside, &["--host", "DC01"]);
        let (_, err) = exits(&output, 2);
        assert!(err.contains("inside a capture"), "{err}");
        assert_eq!(snapshot(&case.path(folder)), before);

        let out = format!("out-{folder}");
        let output = case.trace(&[folder], &out, &["--host", "DC01"]);
        let (page, err) = exits(&output, 5);
        for text in [&page, &err] {
            // The page breaks its lines.
            let words: Vec<&str> = text.split_whitespace().collect();
            let words = words.join(" ");
            assert!(words.contains("raw ws holds 1 event log"), "{text}");
        }
        assert!(err.contains("give it as an argument of its own"), "{err}");
        assert_eq!(snapshot(&case.path(folder)), before);

        // As an argument, it is read.
        let raw = format!("{folder}/raw ws");
        let out = format!("both-{folder}");
        let output = case.trace(&[folder, &raw], &out, &["--host", "WS01"]);
        exits(&output, 0);
        let json = case.json(&out, "WS01");
        assert_eq!(json["collected"], serde_json::json!(["DC01", "WS01"]));
    }
    // An output folder with what it extracted before is no evidence.
    let host = ["--host", "DC01"];
    exits(&case.trace(&["zips"], "zips/out", &host), 5);
    let output = suite::command(env!("CARGO_BIN_EXE_TriageSuite"))
        .arg("trace")
        .args([case.path("zips"), case.path("zips/raw ws")])
        .args(["--host", "DC01", "--out"])
        .arg(case.path("zips/out"))
        .env("TRIAGE_RUN_STAMP", "later")
        .output()
        .unwrap();
    exits(&output, 0);
}

#[test]
fn logs_directly_beside_a_collection_are_named_too() {
    let case = Case::new();
    fs::write(case.path("captures/Security.evtx"), fs02()).unwrap();
    let output = case.trace(&["captures"], "out", &["--host", "WS01"]);
    let (_, err) = exits(&output, 5);
    assert!(err.contains("1 event log directly in captures"), "{err}");
}

/// An older version extracted it, and did not write down what was lost.
#[test]
fn a_marker_that_does_not_say_what_was_lost_is_checked_against_the_archive() {
    let case = Case::new();
    let from = case.path("captures/Collection-WS01");
    fs::write(from.join("uploads/auto/notes.txt"), "x").unwrap();
    zip(&from, &case.path("WS01.zip"));
    let trace = |stamp: &str| {
        suite::command(env!("CARGO_BIN_EXE_TriageSuite"))
            .arg("trace")
            .arg(case.path("WS01.zip"))
            .args(["--host", "WS01", "--out"])
            .arg(case.path("out"))
            .env("TRIAGE_RUN_STAMP", stamp)
            .output()
            .unwrap()
    };
    exits(&trace("1"), 0);
    let marker = case.path("out/_extracted/WS01.source.json");
    let text = fs::read_to_string(&marker).unwrap();
    let mut old: Value = serde_json::from_str(&text).unwrap();
    for field in ["skipped_entries", "skipped_reasons"] {
        assert!(old.as_object_mut().unwrap().remove(field).is_some());
    }
    fs::write(&marker, old.to_string()).unwrap();
    exits(&trace("2"), 0);
    // A file that `trace` does not read is no loss.
    let extracted = case.path("out/_extracted/WS01");
    fs::remove_file(extracted.join("uploads/auto/notes.txt")).unwrap();
    exits(&trace("3"), 0);
    // Neither one that is gone, nor one that is cut, is passed over.
    let log = fs::read(extracted.join(LOG)).unwrap();
    fs::write(extracted.join(LOG), &log[..log.len() - 1]).unwrap();
    exits(&trace("4"), 5);
    fs::remove_file(extracted.join(LOG)).unwrap();
    let output = trace("5");
    let (_, err) = exits(&output, 5);
    for text in ["WS01.zip", "Security.evtx", "remove _extracted/WS01"] {
        assert!(err.contains(text), "{text}: {err}");
    }
    assert!(!extracted.join(LOG).exists());
}

#[test]
fn a_zip_that_is_no_capture_is_ignored_with_a_message_as_by_run() {
    let case = Case::new();
    let notes = case.path("notes");
    fs::create_dir(&notes).unwrap();
    fs::write(notes.join("notes.txt"), "x").unwrap();
    zip(&notes, &case.path("captures/notes.zip"));
    let output = case.trace(&["captures"], "out", &["--host", "WS01"]);
    let (_, err) = exits(&output, 0);
    assert!(err.contains("notes.zip skipped"), "{err}");
}

const HIVE: &str = "uploads/auto/C%3A/Windows/System32/config/SYSTEM";

#[test]
fn a_damaged_hive_prefetch_file_or_odd_log_is_exit_5() {
    for file in [HIVE, "uploads/auto/A.EXE-1.pf", "uploads/auto/odd.evtx"] {
        let case = Case::new();
        let path = case.path("captures/Collection-WS01").join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, "damaged").unwrap();
        let output = case.trace(&["captures"], "out", &["--host", "WS01"]);
        let (page, err) = exits(&output, 5);
        assert!(err.contains("1 file could not be read in full"), "{err}");
        let name = file.rsplit('/').next().unwrap();
        assert!(page.contains(name), "{name}: {page}");
    }
}

/// The hive of a running computer is as good as always dirty.
#[test]
fn a_dirty_hive_is_a_note_and_exit_0() {
    let root = captures::root();
    let host = ["DESKTOP-OA8SHHC", "STCL1"]
        .into_iter()
        .find_map(captures::find);
    let Some(host) = host else {
        assert!(triage_testkit::skip_if_missing(
            &root.join("Collection-STCL1"),
            "captures"
        ));
        return;
    };
    let case = Case::new();
    let path = case.path("captures/Collection-WS01").join(HIVE);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    // Without its transaction logs.
    let mut hive = fs::read(host.path.join(HIVE)).unwrap();
    hive[4] = hive[4].wrapping_add(1);
    triage_testkit::regf::fix_checksum(&mut hive);
    fs::write(&path, hive).unwrap();
    let output = case.trace(&["captures"], "out", &["--host", "WS01"]);
    let (page, _) = exits(&output, 0);
    assert!(page.contains("the hive is dirty"), "{page}");
}

#[cfg(unix)]
#[test]
fn an_output_folder_that_cannot_take_the_extraction_is_exit_4() {
    let case = Case::new();
    let from = case.path("captures/Collection-WS01");
    zip(&from, &case.path("WS01.zip"));
    fs::create_dir(case.path("out")).unwrap();
    fs::write(case.path("out/_extracted"), "a file").unwrap();
    let output = case.trace(&["WS01.zip"], "out", &["--host", "WS01"]);
    let (_, err) = exits(&output, 4);
    assert!(err.contains("_extracted"), "{err}");
}

/// The report's folders can be links into the evidence, too.
#[cfg(unix)]
#[test]
fn links_in_the_output_folder_do_not_lead_into_a_capture() {
    let case = Case::new();
    let evidence = case.path("captures/Collection-WS01");
    for link in ["trace", "_extracted"] {
        let out = case.path(&format!("out-{link}"));
        fs::create_dir(&out).unwrap();
        std::os::unix::fs::symlink(&evidence, out.join(link)).unwrap();
        let before = snapshot(&evidence);
        let out = format!("out-{link}");
        let output = case.trace(&["captures"], &out, &["--host", "WS01"]);
        let (_, err) = exits(&output, 2);
        assert!(err.contains("inside a capture"), "{err}");
        assert_eq!(snapshot(&evidence), before);
    }
}

#[test]
fn a_reader_that_stops_early_changes_no_exit_code() {
    let case = Case::new();
    for (out, args) in [
        ("page", &["--host", "WS01"][..]),
        ("json", &["--host", "WS01", "--json"]),
    ] {
        let mut command = suite::command(env!("CARGO_BIN_EXE_TriageSuite"));
        command.arg("trace").arg(case.path("captures"));
        command.arg("--out").arg(case.path(out)).args(args);
        command.env("TRIAGE_RUN_STAMP", STAMP);
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = command.spawn().unwrap();
        drop(child.stdout.take());
        exits(&child.wait_with_output().unwrap(), 0);
        assert_eq!(names(&case.report(out, "WS01")), FILES);
    }
}

#[test]
fn a_capture_without_a_log_is_a_warning() {
    let case = Case::new();
    write_collection(&case.path("captures/Collection-FS02"), "FS02");
    let output = case.trace(&["captures"], "out", &["--host", "WS01"]);
    let (_, err) = exits(&output, 0);
    assert!(err.contains("no event log in the capture of FS02"), "{err}");
}

/// A host that two others could be meant by is no lead.
#[test]
fn a_name_of_two_hosts_is_exit_2_with_what_to_ask_for() {
    let case = Case::empty();
    for domain in ["corp", "lab"] {
        let log = security(
            &format!("WS01.{domain}.test"),
            &[(4624, "10:00:00", &logon("bob", "0x1", "10.0.0.7"))],
        );
        let dir = format!("captures/Collection-{domain}");
        collection(&case.path(&dir), "WS01", &log);
    }
    let output = case.trace(&["captures"], "out", &["--host", "WS01"]);
    let (_, err) = exits(&output, 2);
    for text in ["WS01.corp.test", "WS01.lab.test", "trace one of them"] {
        assert!(err.contains(text), "{text}: {err}");
    }
}

fn empty_log() -> Vec<u8> {
    EvtxBuilder::new().build()
}

fn put(path: &Path, bytes: &[u8]) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, bytes).unwrap();
}

/// Whitespace as one space each: a page breaks its lines.
fn words(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// What the shell makes of `line`, of which nothing may be run.
#[cfg(unix)]
#[track_caller]
fn pasted(line: &str) -> Vec<String> {
    let empty = TempDir::new().unwrap();
    let output = std::process::Command::new("sh")
        .args(["-c", &format!("printf '%s\\n' {line}")])
        .current_dir(empty.path())
        .output()
        .unwrap();
    assert_eq!(names(empty.path()), [""; 0], "{line}");
    let (out, _) = exits(&output, 0);
    out.lines().map(str::to_owned).collect()
}

/// Another host's Prefetch and hive were listed as the one's that has a name.
#[test]
fn a_tree_that_gives_no_name_is_not_its_neighbours() {
    for (own, other) in [
        // Loose, with an empty or a damaged log.
        ("B/Security.evtx", Some(empty_log())),
        ("B/Security.evtx", Some(b"damaged".to_vec())),
        // In a Windows folder, with and without a log.
        (
            "B/C/Windows/System32/winevt/Logs/Security.evtx",
            Some(empty_log()),
        ),
        (
            "B/C/Windows/System32/config/SYSTEM",
            Some(b"damaged".to_vec()),
        ),
        ("B/C/Windows/Prefetch/B.EXE-1.pf", None),
    ] {
        let case = Case::empty();
        raw_tree(&case.path("mb/A"), &fs02());
        put(&case.path("mb/B/Prefetch/TOOL.EXE-1.pf"), b"damaged");
        let path = case.path("mb").join(own);
        put(&path, &other.unwrap_or_else(|| b"damaged".to_vec()));
        let output = case.trace(&["mb"], "out", &["--host", "FS02"]);
        let (_, err) = exits(&output, 2);
        assert!(err.contains("FS02: "), "{own}: {err}");
        assert!(err.contains("no name in its files: "), "{own}: {err}");
        assert!(!case.path("out").exists());
    }
    // Each on its own is read, and a damaged log is of the host it lies in.
    let case = Case::empty();
    raw_tree(&case.path("mb/A"), &fs02());
    put(&case.path("mb/B/Security.evtx"), b"damaged");
    let given = ["mb/A", "mb/B"];
    exits(&case.trace(&given, "out", &["--host", "FS02"]), 5);
    let json = case.json("out", "FS02");
    assert_eq!(gap(&json, "log_unread")["host"], "B");
}

#[test]
fn a_hive_names_the_tree_whose_logs_do_not() {
    let Some(host) = captures::find("DESKTOP-OA8SHHC") else {
        let path = captures::root().join("Collection-DESKTOP-OA8SHHC");
        assert!(triage_testkit::skip_if_missing(&path, "captures"));
        return;
    };
    let hive = fs::read(host.path.join(HIVE)).unwrap();
    let case = Case::empty();
    raw_tree(&case.path("mb/A"), &fs02());
    put(&case.path("mb/B/Registry/config/SYSTEM"), &hive);
    put(&case.path("mb/B/Logs/Security.evtx"), &empty_log());
    let name = "DESKTOP-OA8SHHC";
    for asked in ["FS02", name] {
        let output = case.trace(&["mb"], "out", &["--host", asked]);
        let (_, err) = exits(&output, 2);
        let named = format!("{name}: {}\n", shown(&case.path("mb/B")));
        assert!(err.contains(&named), "{err}");
        assert!(!err.contains("both names"), "{err}");
    }
    // The folders of one host, sorted by kind.
    let (_, err) = exits(&case.trace(&["mb/B"], "b", &["--host", name]), 0);
    assert!(err.contains("Warning: "), "{err}");
}

#[test]
fn the_data_of_one_host_sorted_into_folders_is_one_host_with_a_warning() {
    let case = Case::empty();
    put(&case.path("raw/Logs/Security.evtx"), &ws01());
    fs::create_dir_all(case.path("raw/Registry/config")).unwrap();
    put(&case.path("raw/Prefetch/TOOL.EXE-1.pf"), b"damaged");
    let output = case.trace(&["raw"], "out", &["--host", "WS01"]);
    // The damaged file is what makes it 5.
    let (page, err) = exits(&output, 5);
    let says = "Prefetch in raw gives no computer name, and is taken for the same host's";
    assert!(words(&err).contains(says), "{err}");
    assert!(words(&page).contains(says), "{page}");
    gap(&case.json("out", "WS01"), "one_host_assumed");
}

#[test]
fn what_holds_logs_and_is_not_read_is_exit_5_and_in_gaps() {
    let raw = Case::empty();
    raw_tree(&raw.path("ws"), &ws01());
    raw_tree(&raw.path("both/kape"), &ws01());
    collection(&raw.path("both/Collection-DC01"), "DC01", &dc01());
    zip(&raw.path("ws"), &raw.path("kape.zip"));
    zip(&raw.path("both"), &raw.path("both.zip"));
    collection(&raw.path("dc"), "DC01", &dc01());
    zip(&raw.path("dc"), &raw.path("dc.zip"));
    fs::create_dir(raw.path("packed")).unwrap();
    put(&raw.path("packed/inner.7z"), b"7z");
    zip(&raw.path("packed"), &raw.path("packed.zip"));
    for (from, to, says) in [
        (
            "kape.zip",
            "kape.zip",
            "kape.zip holds 1 event log and no collection",
        ),
        (
            "kape.zip",
            "a/b/kape.zip",
            "a/b/kape.zip holds 1 event log and no collection",
        ),
        (
            "both.zip",
            "both.zip",
            "both.zip holds 1 event log beside its collection",
        ),
        (
            "dc.zip",
            "sub/dc.zip",
            "sub/dc.zip is a capture that lies too deep",
        ),
        (
            "dc.zip",
            "sub/more/DC.ZIP",
            "sub/more/DC.ZIP is a capture that lies too deep",
        ),
        (
            "packed.zip",
            "packed.zip",
            "packed.zip holds 1 archive that was not opened",
        ),
        ("packed/inner.7z", "x.7z", "x.7z was not opened"),
        ("packed/inner.7z", "sub/x.tar", "sub/x.tar was not opened"),
        ("packed/inner.7z", "x.tar.gz", "x.tar.gz was not opened"),
        ("packed/inner.7z", "x.RAR", "x.RAR was not opened"),
        (
            "packed/inner.7z",
            "sub/x.zip",
            "sub/x.zip could not be looked into",
        ),
        (
            "ws",
            "sub/raw",
            "sub holds 1 event log and is no collection",
        ),
        (
            "dc",
            "sub/Collection-DC01",
            "sub/Collection-DC01 is a capture that lies too deep",
        ),
        (
            "ws",
            "1/2/3/4/5/6/7/8/9",
            "1 holds 1 event log and is no collection",
        ),
    ] {
        let case = Case::empty();
        collection(&case.path("captures/Collection-WS01"), "WS01", &ws01());
        let to = case.path("captures").join(to);
        fs::create_dir_all(to.parent().unwrap()).unwrap();
        if raw.path(from).is_file() {
            fs::copy(raw.path(from), &to).unwrap();
        } else {
            for path in snapshot(&raw.path(from))
                .into_keys()
                .filter(|p| p.is_file())
            {
                let inside = path.strip_prefix(raw.path(from)).unwrap();
                put(&to.join(inside), &fs::read(&path).unwrap());
            }
        }
        let output = case.trace(&["captures"], "out", &["--host", "WS01"]);
        let (page, err) = exits(&output, 5);
        let says = native(says);
        let says = says.as_str();
        assert!(words(&err).contains(says), "{says}: {err}");
        assert!(words(&page).contains(says), "{says}: {page}");
        // Once, not twice.
        assert_eq!(words(&err).matches(says).count(), 1, "{err}");
        gap(&case.json("out", "WS01"), "input_unread");
    }
}

#[test]
fn a_folder_with_a_capture_further_down_alone_says_where_it_is() {
    let case = Case::empty();
    let dc = case.path("dc");
    collection(&dc, "DC01", &dc01());
    zip(&dc, &case.path("captures/sub/dc.zip"));
    let output = case.trace(&["captures"], "out", &["--host", "DC01"]);
    let (_, err) = exits(&output, 3);
    assert!(err.contains(&native("sub/dc.zip is a capture")), "{err}");
    // As it says.
    exits(
        &case.trace(&["captures/sub/dc.zip"], "out", &["--host", "DC01"]),
        0,
    );
    // One that is given, too, is no omission.
    let given = ["captures", "captures/sub/dc.zip"];
    raw_tree(&case.path("captures/raw"), &ws01());
    exits(&case.trace(&given, "both", &["--host", "DC01"]), 0);

    // A ZIP that holds no collection and is given itself.
    raw_tree(&case.path("ws"), &ws01());
    zip(&case.path("ws"), &case.path("kape.zip"));
    let output = case.trace(&["kape.zip"], "kape", &["--host", "WS01"]);
    let (_, err) = exits(&output, 3);
    assert!(err.contains("kape.zip holds 1 event log"), "{err}");
}

/// What the host's user kept there is evidence of the host, and not a capture.
#[test]
fn an_archive_within_a_hosts_own_tree_is_no_omission() {
    let case = Case::new();
    let kept = "uploads/auto/C%3A/Users/bob/kept.7z";
    put(&case.path("captures/Collection-WS01").join(kept), b"7z");
    let host = ["--host", "WS01"];
    exits(&case.trace(&["captures"], "a", &host), 0);
    raw_tree(&case.path("raw"), &ws01());
    put(&case.path("raw/C/Users/bob/kept.7z"), b"7z");
    put(&case.path("raw/C/Users/bob/kept.zip"), b"PK");
    exits(&case.trace(&["raw"], "b", &host), 0);
    // Beside the tree it can be another host's.
    put(&case.path("raw/other.7z"), b"7z");
    let (_, err) = exits(&case.trace(&["raw"], "c", &host), 5);
    assert!(err.contains("other.7z was not opened"), "{err}");
}

const HOSTILE: &str = "a$(touch PWN)`touch PWN`'b \"c;&|!x";

/// The names of folders and archives are evidence, and so is what is in them.
#[cfg(unix)]
#[test]
fn what_is_printed_to_be_pasted_runs_nothing() {
    let case = Case::empty();
    raw_tree(&case.path("raws").join(HOSTILE), &ws01());
    raw_tree(&case.path("raws/b"), &fs02());
    let output = case.trace(&["raws"], "out", &["--host", "FS02"]);
    let (_, err) = exits(&output, 2);
    let paths = [HOSTILE, "b"].map(|name| case.path("raws").join(name).display().to_string());
    let (_, given) = err
        .split_once("Give each as a capture of its own: ")
        .unwrap();
    let mut given = pasted(given.lines().next().unwrap());
    given.sort();
    assert_eq!(given, paths);
    // One that has no safe form on one line is only shown.
    raw_tree(&case.path("raws/x\ny"), &dc01());
    let output = case.trace(&["raws"], "out", &["--host", "FS02"]);
    let (_, err) = exits(&output, 2);
    let (shown, given) = err
        .split_once("Give each as a capture of its own: ")
        .unwrap();
    assert!(shown.contains("x\\ny"), "{err}");
    let mut given = pasted(given.lines().next().unwrap());
    given.sort();
    assert_eq!(given, paths);
    assert!(err.contains("cannot be printed as an argument"), "{err}");
}

#[cfg(unix)]
#[test]
fn the_folder_to_remove_is_named_so_that_pasting_it_runs_nothing() {
    let case = Case::new();
    let archive = format!("zips/{}.zip", HOSTILE.replace(['"', '|'], ""));
    zip(&case.path("captures/Collection-WS01"), &case.path(&archive));
    exits(&case.trace(&["zips"], "out", &["--host", "WS01"]), 0);
    let extracted = case.path("out/_extracted");
    for name in names(&extracted) {
        if name.ends_with(".source.json") {
            fs::remove_file(extracted.join(name)).unwrap();
        }
    }
    let output = case.trace(&["zips"], "out", &["--host", "WS01"]);
    let (_, err) = exits(&output, 3);
    assert!(
        err.contains("unless another run is extracting it now"),
        "{err}"
    );
    let (_, rest) = err.rsplit_once("remove ").unwrap();
    let (folder, _) = rest.split_once(" from the output folder").unwrap();
    let folder = pasted(folder);
    assert_eq!(folder.len(), 1);
    assert!(case.path("out").join(&folder[0]).is_dir(), "{folder:?}");
}

/// `script` gives the program a terminal.
#[cfg(target_os = "macos")]
#[test]
fn a_terminal_has_colors_and_its_own_width_and_no_color_is_heard() {
    let case = Case::new();
    let page = |out: &str, no_color: Option<&str>| {
        let mut command = suite::command("/usr/bin/script");
        command.args(["-q", "/dev/null", "sh", "-c"]);
        command.arg("stty rows 40 cols 70; exec \"$0\" \"$@\"");
        command.arg(env!("CARGO_BIN_EXE_TriageSuite")).arg("trace");
        command.arg(case.path("captures"));
        command
            .args(["--host", "WS01", "--out"])
            .arg(case.path(out));
        command.env("TERM", "xterm-256color").env_remove("NO_COLOR");
        command.envs(no_color.map(|value| ("NO_COLOR", value)));
        exits(&command.stdin(Stdio::null()).output().unwrap(), 0).0
    };
    let colored = page("a", None);
    assert!(colored.contains("\u{1b}["), "{colored}");
    let plain = page("b", Some("1"));
    let start = plain.find("TRACE of").unwrap();
    let plain = &plain[start..plain.find("Files: ").unwrap()];
    assert!(!plain.contains('\u{1b}'), "{plain}");
    let widest = plain.lines().map(|line| line.trim_end().chars().count());
    let widest = widest.max().unwrap();
    assert!((60..=70).contains(&widest), "{widest}: {plain}");
}

#[test]
fn a_former_name_is_in_gaps_and_not_on_stderr() {
    let case = Case::empty();
    let log = |names: &[&str]| {
        let mut log = EvtxBuilder::new();
        let chunk = log.chunk();
        for (number, computer) in (1..).zip(names) {
            let event = Event {
                // No event that is used: its name counts all the same.
                event_id: if computer.starts_with("WIN-") {
                    1
                } else {
                    4624
                },
                record_id: number,
                system_time: &format!("2026-03-11T1{number}:00:00.0000000Z"),
                channel: "Security",
                provider: "Microsoft-Windows-Security-Auditing",
                computer,
                body: Body::EventData(&logon("bob", "0x111", "10.0.0.7")),
            };
            chunk.record(number, 0, |c| data_event(c, &event), None);
        }
        log.build()
    };
    raw_tree(
        &case.path("setup"),
        &log(&["WIN-SETUP", "WS01", "WS01.corp.test"]),
    );
    let (page, err) = exits(&case.trace(&["setup"], "a", &["--host", "WS01"]), 0);
    assert!(!err.contains("WIN-SETUP"), "{err}");
    assert!(words(&page).contains("WIN-SETUP"), "{page}");
    gap(&case.json("a", "WS01"), "former_names");
    // While Windows is set up, the clock can be hours ahead.
    let times = ["18:00:00", "10:00:00", "11:00:00"];
    let mut log_of = EvtxBuilder::new();
    let chunk = log_of.chunk();
    for (number, clock) in (1..).zip(times) {
        let event = Event {
            event_id: 4624,
            record_id: number,
            system_time: &format!("2026-03-11T{clock}.0000000Z"),
            channel: "Security",
            provider: "Microsoft-Windows-Security-Auditing",
            computer: if number == 1 { "WIN-SETUP" } else { "WS01" },
            body: Body::EventData(&logon("bob", "0x111", "10.0.0.7")),
        };
        chunk.record(number, 0, |c| data_event(c, &event), None);
    }
    let ahead = log_of.build();
    let later = security(
        "WS01",
        &[(4624, "20:00:00", &logon("eve", "0x1", "10.0.0.7"))],
    );
    raw_tree(&case.path("ahead"), &ahead);
    let logs = "ahead/C/Windows/System32/winevt/Logs/Archive-Security-1.evtx";
    put(&case.path(logs), &later);
    let (_, err) = exits(&case.trace(&["ahead"], "d", &["--host", "WS01"]), 0);
    assert!(!err.contains("WIN-SETUP"), "{err}");
    gap(&case.json("d", "WS01"), "former_names");
    // Records of another among its own are no former name.
    raw_tree(&case.path("mixed"), &log(&["WS01", "FS02", "WS01"]));
    let (_, err) = exits(&case.trace(&["mixed"], "b", &["--host", "WS01"]), 0);
    let several = "the logs of WS01 name several computers: WS01, FS02";
    assert_eq!(err.matches(several).count(), 1, "{err}");
    // Asked for by that name, one warning says it.
    let (_, err) = exits(&case.trace(&["mixed"], "c", &["--host", "FS02"]), 0);
    assert!(
        err.contains("asked for FS02, but this report is on WS01"),
        "{err}"
    );
    assert!(!err.contains(several), "{err}");
}

#[cfg(unix)]
#[test]
fn a_folder_that_cannot_be_listed_is_exit_5() {
    use std::os::unix::fs::PermissionsExt;
    let case = Case::new();
    let closed = case.path("captures/closed");
    raw_tree(&closed, &fs02());
    let set = |mode| fs::set_permissions(&closed, fs::Permissions::from_mode(mode)).unwrap();
    set(0o0);
    let output = case.trace(&["captures"], "out", &["--host", "WS01"]);
    set(0o700);
    let (_, err) = exits(&output, 5);
    assert!(err.contains("closed could not be listed"), "{err}");
}

/// A browser profile goes deeper than any folder of captures.
const PROFILE: &str = "Users/bob/AppData/Local/App/User Data/Default/Service Worker/Cache/a/b/c";

#[test]
fn a_deep_folder_without_logs_is_no_omission() {
    let host = ["--host", "WS01"];
    let case = Case::new();
    for (at, folder) in [("D", "kape"), ("VSS1/C", "vss"), ("E", "captures")] {
        if folder != "captures" {
            raw_tree(&case.path(folder), &ws01());
        }
        let deep = case.path(folder).join(at).join(PROFILE);
        put(&deep.join("data_1"), b"x");
        exits(&case.trace(&[folder], &format!("out-{folder}"), &host), 0);
    }
    // One with a log is named, however deep it is.
    put(
        &case.path("captures/E").join(PROFILE).join("a.evtx"),
        &fs02(),
    );
    let (page, err) = exits(&case.trace(&["captures"], "deep", &host), 5);
    for text in [&page, &err] {
        assert!(words(text).contains("E holds 1 event log"), "{text}");
    }
}

/// On the second drive of a host they are its user's, as on the first.
#[test]
fn an_archive_on_another_drive_of_a_host_is_no_omission() {
    let case = Case::empty();
    raw_tree(&case.path("raw"), &ws01());
    put(&case.path("raw/D/backup/kept.7z"), b"7z");
    put(&case.path("raw/VSS1/C/Users/bob/kept.tar.gz"), b"gz");
    let host = ["--host", "WS01"];
    exits(&case.trace(&["raw"], "a", &host), 0);
    // This is no drive.
    put(&case.path("raw/other/kept.7z"), b"7z");
    let (_, err) = exits(&case.trace(&["raw"], "b", &host), 5);
    assert!(
        err.contains(&native("other/kept.7z was not opened")),
        "{err}"
    );
}

#[cfg(unix)]
#[test]
fn a_link_back_into_the_captures_leads_nowhere() {
    let case = Case::new();
    let link = |to: &str, from: &str| {
        std::os::unix::fs::symlink(case.path(to), case.path(from)).unwrap();
    };
    fs::create_dir(case.path("captures/more")).unwrap();
    link("captures", "captures/more/loop");
    link("captures", "captures/loop");
    link("", "captures/up");
    exits(&case.trace(&["captures"], "out", &["--host", "WS01"]), 0);
}

#[test]
fn a_folder_with_logs_that_hold_no_record_mixes_nothing_in() {
    let case = Case::empty();
    raw_tree(&case.path("mb/A"), &fs02());
    let logs = "C/Windows/System32/winevt/Logs/Security.evtx";
    put(&case.path("mb/B/Security.evtx"), &empty_log());
    put(&case.path("mb/E").join(logs), &empty_log());
    let (page, err) = exits(&case.trace(&["mb"], "out", &["--host", "FS02"]), 0);
    for text in [&page, &err] {
        assert!(
            words(text).contains("in mb give no computer name"),
            "{text}"
        );
    }
    // A Prefetch file is something.
    put(&case.path("mb/E/C/Windows/Prefetch/A.EXE-1.pf"), b"x");
    exits(&case.trace(&["mb"], "two", &["--host", "FS02"]), 2);
}

#[test]
fn a_hive_that_names_another_computer_than_the_logs_is_a_warning() {
    let Some(host) = captures::find("DESKTOP-OA8SHHC") else {
        let path = captures::root().join("Collection-DESKTOP-OA8SHHC");
        assert!(triage_testkit::skip_if_missing(&path, "captures"));
        return;
    };
    let case = Case::new();
    let hive = fs::read(host.path.join(HIVE)).unwrap();
    put(&case.path("captures/Collection-WS01").join(HIVE), &hive);
    let says = "the SYSTEM hive of WS01 names another computer, DESKTOP-OA8SHHC, than all of its \
                logs: WS01.corp.test";
    let (page, err) = exits(&case.trace(&["captures"], "a", &["--host", "WS01"]), 0);
    assert_eq!(words(&err).matches(says).count(), 1, "{err}");
    assert!(words(&page).contains(says), "{page}");
    // Asked for by that name, one warning says it.
    let asked = ["--host", "desktop-oa8shhc"];
    let (_, err) = exits(&case.trace(&["captures"], "b", &asked), 0);
    assert_eq!(err.matches("Warning: ").count(), 1, "{err}");
    // One that the logs know is an earlier or a later name.
    let events = [(4624, "09:00:00", &logon("bob", "0x1", "10.0.0.7")[..])];
    let log = "uploads/auto/C%3A/Windows/System32/winevt/Logs/Archive-Security-1.evtx";
    let path = case.path("captures/Collection-WS01").join(log);
    put(&path, &security("DESKTOP-OA8SHHC", &events));
    let (_, err) = exits(&case.trace(&["captures"], "c", &["--host", "WS01"]), 0);
    assert!(!err.contains("SYSTEM hive of"), "{err}");
}

/// The hives of two captures, with their computers' names.
fn two_hives() -> Option<[(Vec<u8>, &'static str); 2]> {
    let hive = |name: &'static str| {
        let host = captures::find(name)?;
        Some((fs::read(host.path.join(HIVE)).unwrap(), name))
    };
    let names = ["DESKTOP-OA8SHHC", "STCL1", "STDC1"];
    let mut found = names.into_iter().filter_map(hive);
    let two = found.next().zip(found.next());
    if two.is_none() {
        let path = captures::root().join("Collection-STDC1");
        assert!(triage_testkit::skip_if_missing(&path, "captures"));
    }
    two.map(|(one, other)| [one, other])
}

#[test]
fn a_hive_outside_config_is_read_when_there_is_none_in_it() {
    let Some([(hive, name), (other, other_name)]) = two_hives() else {
        return;
    };
    let warns =
        |case: &Case, out: &str, args: &[&str]| exits(&case.trace(&["raw"], out, args), 0).1;
    let names_another = |err: &str, name: &str| {
        err.contains("the SYSTEM hive of WS01 names another computer") && err.contains(name)
    };
    let ws = ["--host", "WS01"];
    let case = Case::empty();
    raw_tree(&case.path("raw"), &ws01());
    // Old copies, and a file that is no hive, are none.
    for old in ["RegBack", "Windows/repair", "Windows.old/kept"] {
        put(&case.path("raw/C").join(old).join("SYSTEM"), &hive);
    }
    put(&case.path("raw/C/notes/SYSTEM"), b"no hive");
    let err = warns(&case, "none", &ws);
    assert!(!err.contains("Warning"), "{err}");
    put(&case.path("raw/C/Registry/SYSTEM"), &hive);
    let err = warns(&case, "one", &ws);
    assert!(names_another(&err, name), "{err}");
    // Of two that differ, neither tells whose the tree is.
    put(&case.path("raw/C/More/SYSTEM"), &other);
    let err = warns(&case, "two", &ws);
    assert!(!err.contains("names another computer"), "{err}");
    let notes = gap(&case.json("two", "WS01"), "source_notes").to_string();
    for text in ["Registry/SYSTEM", "More/SYSTEM", name, other_name] {
        assert!(notes.contains(text), "{text}: {notes}");
    }
    // The one in `config` is the live one.
    let live = "raw/C/Windows/System32/config/SYSTEM";
    put(&case.path(live), &other);
    let err = warns(&case, "live", &ws);
    assert!(names_another(&err, other_name), "{err}");

    // It names a host whose logs do not, and tells two hosts apart.
    let case = Case::empty();
    put(&case.path("raw/B/Registry/SYSTEM"), &hive);
    put(&case.path("raw/B/Logs/Security.evtx"), &empty_log());
    let output = case.trace(&["raw/B"], "b", &["--host", name]);
    exits(&output, 0);
    raw_tree(&case.path("raw/A"), &ws01());
    let (_, err) = exits(&case.trace(&["raw"], "c", &ws), 2);
    let named = format!("{name}: {}\n", shown(&case.path("raw/B")));
    assert!(err.contains(&named), "{err}");
}

/// A copy that a user kept is none of the host's own, and no second host.
#[test]
fn a_hive_kept_on_another_drive_is_no_other_host() {
    let Some([(hive, name), (other, _)]) = two_hives() else {
        return;
    };
    let case = Case::empty();
    let log = security(
        name,
        &[(4624, "10:00:00", &logon("bob", "0x1", "10.0.0.7"))],
    );
    raw_tree(&case.path("raw"), &log);
    put(&case.path("raw/C/Windows/System32/config/SYSTEM"), &hive);
    put(&case.path("raw/D/backup/SYSTEM"), &other);
    let (_, err) = exits(&case.trace(&["raw"], "out", &["--host", name]), 0);
    assert!(!err.contains("Warning"), "{err}");
}

#[test]
fn another_drive_is_a_shadow_copy_by_any_of_its_names() {
    for copy in ["HarddiskVolumeShadowCopy1", "VSS1", "vss_1"] {
        let case = Case::empty();
        raw_tree(&case.path("raw"), &ws01());
        let kept = case.path("raw").join(copy).join("Users/bob/kept.7z");
        put(&kept, b"7z");
        let (_, err) = exits(&case.trace(&["raw"], "out", &["--host", "WS01"]), 0);
        assert!(!err.contains("not opened"), "{copy}: {err}");
    }
}

#[cfg(unix)]
#[test]
fn what_is_read_through_a_link_is_not_reported_as_unread() {
    let case = Case::new();
    fs::create_dir(case.path("captures/sub")).unwrap();
    let dc = "captures/Collection-DC01";
    zip(&case.path(dc), &case.path("captures/sub/zipped.zip"));
    fs::rename(case.path(dc), case.path("captures/sub/dc")).unwrap();
    let link = |to: &str, from: &str| {
        std::os::unix::fs::symlink(case.path(to), case.path(from)).unwrap();
    };
    let host = ["--host", "DC01"];
    let (_, err) = exits(&case.trace(&["captures"], "none", &host), 3);
    assert!(err.contains("sub/dc is a capture"), "{err}");
    link("captures/sub/dc", "captures/dc-link");
    link("captures/sub/zipped.zip", "captures/link.zip");
    exits(&case.trace(&["captures"], "both", &host), 0);
    // What lies beside the collection in it is not read by that.
    put(&case.path("captures/sub/dc/more/a.evtx"), &fs02());
    let (_, err) = exits(&case.trace(&["captures"], "more", &host), 5);
    assert!(err.contains("holds 1 event log"), "{err}");
}

/// Only what `trace` would have read makes the exit code 5.
#[test]
fn a_lost_hive_outside_config_counts_only_when_there_is_none_in_it() {
    let Some([(hive, _), _]) = two_hives() else {
        return;
    };
    for (has_live, code) in [(true, 0), (false, 5)] {
        let case = Case::empty();
        let dir = case.path("Collection-WS01");
        collection(&dir, "WS01", &ws01());
        if has_live {
            put(&dir.join(HIVE), &hive);
        }
        let kept = "uploads/auto/C%3A/Users/bob/SYSTEM";
        put(&dir.join(kept), &hive);
        zip(&dir, &case.path("captures/ws.zip"));
        let run = || case.trace(&["captures"], "out", &["--host", "WS01"]);
        exits(&run(), 0);
        fs::remove_dir_all(case.path("out/trace")).unwrap();
        let extracted = snapshot(&case.path("out/_extracted")).into_keys();
        let mut lost = extracted.filter(|path| path.ends_with("Users/bob/SYSTEM"));
        fs::remove_file(lost.next().unwrap()).unwrap();
        let (_, err) = exits(&run(), code);
        assert_eq!(err.contains("not extracted"), !has_live, "{err}");
    }
}
