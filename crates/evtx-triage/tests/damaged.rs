//! What a run says of a log that it does not write out in full.

use assert_cmd::Command;
use triage_testkit::evtx::{simple_event, EvtxBuilder};
use triage_testkit::{hostile, large};

/// A log of 1.4 MB with over 60 MB of text, and a good one. The rows are there,
/// those without their text say so, and so do a warning and the exit code (5,
/// partial; it is 6 when no log was read in full).
#[test]
fn text_that_is_left_out_is_said_in_the_output_and_the_exit_code() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("Security.evtx");
    let bytes = hostile::events_of_much_text(20);
    std::fs::write(&log, &bytes).unwrap();
    let good = dir.path().join("Good.evtx");
    std::fs::write(&good, hostile::events_of_much_text(0)).unwrap();
    let out = dir.path().join("out");
    let run = Command::cargo_bin("EvtxTriage")
        .unwrap()
        .args(["-q", "--no-individual", "-f"])
        .arg(&log)
        .arg("-f")
        .arg(&good)
        .arg("--csv")
        .arg(&out)
        .arg("--json")
        .arg(&out)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&run.stderr);
    assert_eq!(run.status.code(), Some(5), "{stderr}");
    assert!(stderr.contains("records is left out, the first is record "));

    let files = std::fs::read_dir(&out).unwrap().map(|f| f.unwrap().path());
    let files: Vec<_> = files.collect();
    assert_eq!(files.len(), 2);
    for file in files {
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(text.len() < 17 * bytes.len(), "{file:?}: {}", text.len());
        assert!(text.contains("Left out by TriageSuite: "), "{file:?}");
        let rows = text.lines().count();
        let header = usize::from(file.extension().unwrap() == "csv");
        // One row in each first chunk, and five in each of the others.
        assert_eq!(rows, header + 102, "{file:?}");
    }
}

/// The one row of a record without an event ID: an empty cell, and no key in
/// JSON, which is written without nulls. The warning says what became of it.
#[test]
fn a_record_without_an_event_id_has_none_in_the_files() {
    let event = large::Event {
        kind: ("4624x", "Security", "P"),
        fields: &[("Text", "value")],
    };
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("Security.evtx");
    std::fs::write(&log, large::log(&event, 1)).unwrap();
    let run = |out: &str, more: &[&str]| {
        let out = dir.path().join(out);
        let run = Command::cargo_bin("EvtxTriage")
            .unwrap()
            .args([
                "-q",
                "--no-individual",
                "--csvf",
                "e.csv",
                "--jsonf",
                "e.json",
            ])
            .args(more)
            .arg("-f")
            .arg(&log)
            .arg("--csv")
            .arg(&out)
            .arg("--json")
            .arg(&out)
            .output()
            .unwrap();
        assert_eq!(run.status.code(), Some(0));
        (out, String::from_utf8(run.stderr).unwrap())
    };
    // One file of each kind.
    let file = |out: &std::path::Path, kind: &str| {
        let files = std::fs::read_dir(out).unwrap().map(|f| f.unwrap().path());
        let mut files = files.filter(|f| f.extension().is_some_and(|e| e == kind));
        files.next().unwrap()
    };
    let note = "1 record has no event ID that is a number, record 2 (\"4624x\"): ";

    let (out, stderr) = run("all", &[]);
    assert_eq!(stderr.matches(note).count(), 1, "{stderr}");
    assert!(
        stderr.contains(&format!("{note}shown without one\n")),
        "{stderr}"
    );
    let json = std::fs::read_to_string(file(&out, "json")).unwrap();
    let row = json
        .lines()
        .find(|l| l.contains(r#""Provider":"P""#))
        .unwrap();
    assert!(row.contains(r#""EventRecordId":2"#), "{row}");
    assert!(!row.contains(r#""EventId""#), "{row}");
    let mut csv = csv::Reader::from_path(file(&out, "csv")).unwrap();
    assert_eq!(&csv.headers().unwrap()[3], "EventId");
    let rows: Vec<_> = csv.records().map(Result::unwrap).collect();
    assert_eq!((&rows[1][1], &rows[1][3]), ("2", ""));

    let (_, stderr) = run("some", &["--id", "4624"]);
    let left = format!("{note}left out, as only some event IDs are asked for\n");
    assert!(stderr.contains(&left), "{stderr}");
}

/// A log that lost chunks gives exit code 5, alone or beside a good one, and
/// the rows of its other chunks are written. The same log whole gives 0.
#[test]
fn a_log_that_lost_chunks_is_said_in_the_exit_code() {
    const HEADER: usize = 0x1000;
    const CHUNK: usize = 0x1_0000;
    let event = |builder: &mut EvtxBuilder, id: u64| {
        builder.chunk().record(
            id,
            134_116_992_000_000_000,
            |r| simple_event(r, 4624, id, "2026-01-01T00:00:00.0000000Z", "Security"),
            None,
        );
    };
    let mut builder = EvtxBuilder::new();
    event(&mut builder, 1);
    event(&mut builder, 2);
    let whole = builder.build();
    let mut cut = whole.clone();
    cut.truncate(HEADER + CHUNK + CHUNK / 2);
    let mut zeroed = whole.clone();
    zeroed[HEADER..HEADER + CHUNK].fill(0);
    let mut unreadable = whole.clone();
    unreadable[HEADER..HEADER + 8].fill(b'X');

    let dir = tempfile::tempdir().unwrap();
    let run = |name: &str, logs: &[&[u8]]| {
        let out = dir.path().join(name);
        let mut command = Command::cargo_bin("EvtxTriage").unwrap();
        command.args(["-q", "--no-individual", "--csv"]).arg(&out);
        for (i, bytes) in logs.iter().enumerate() {
            let log = dir.path().join(format!("{name}{i}.evtx"));
            std::fs::write(&log, bytes).unwrap();
            command.arg("-f").arg(&log);
        }
        let run = command.output().unwrap();
        let file = std::fs::read_dir(&out).unwrap().next().unwrap().unwrap();
        let rows = csv::Reader::from_path(file.path())
            .unwrap()
            .records()
            .count();
        (run.status.code(), rows)
    };
    assert_eq!(run("whole", &[&whole]), (Some(0), 2));
    assert_eq!(run("cut", &[&cut]), (Some(5), 1));
    assert_eq!(run("zeroed", &[&zeroed]), (Some(5), 1));
    assert_eq!(run("unreadable", &[&unreadable]), (Some(5), 1));
    assert_eq!(run("beside", &[&cut, &whole]), (Some(5), 3));
}
