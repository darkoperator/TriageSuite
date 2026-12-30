//! A case written by DuckDB 1.5.5, checked in as a fixture, so that the
//! engine proves it still opens cases an older build wrote.
//!
//! `make_duckdb15_fixture` builds it and is run by hand, on a build that
//! bundles DuckDB 1.5 (see the fixture's README).

mod common;

use common::{
    analyst, copy_tree, duckdb15_copy, duckdb15_fixture, duckdb15_format6_fixture, n,
    storage_header, DUCKDB15_STORAGE,
};
use oxl_engine::{
    add_note, add_tag, load_file, load_run, mark_suspicious, marks, notes, sources, tags, Case,
    FileOptions,
};
use std::path::{Path, PathBuf};

const LOGON: &str =
    "select _ox_row from evtxtriage_events where EventId = 4624 and _triage_host = 'WS01'";
const SOURCES: usize = 2;
const RELATIONS: &[(&str, i64)] = &[
    ("evtxtriage_events", 11),
    ("ext_hayabusa_csv_timeline", 5),
    ("petriage_timeline", 5),
    ("fw_csv", 3),
];
const NOTE: &str = "a logon on WS01 from acme.local";
/// The format-6 fixture's annotated row: the firewall's denied connection.
const DENY: &str = "select _ox_row from fw_csv where action = 'deny'";
const F6_NOTE: &str = "denied from 203.0.113.7 to WS01";

/// Build the fixture case in the folder named by `OXL_FIXTURE_OUT`.
///
/// The case records the paths of what it loaded and of its data folder, and
/// the fixture is checked in to a public repository, so every input is
/// copied under `OXL_FIXTURE_WORK` (a neutral path, such as `C:\\w\\fx`), the
/// case is built there, and only the finished case and its data folder are
/// copied to the output. Run with `TMP` and `TEMP` neutral too.
#[test]
#[ignore = "run by hand on DuckDB 1.5 to write the fixture"]
fn make_duckdb15_fixture() {
    let (out, work) = fixture_folders();
    let (out, work) = (out.as_path(), work.as_path());
    let inputs = oxl_fixtures::tempdir().unwrap();
    let run = oxl_fixtures::two_hosts(&inputs.path().join("run"));
    let fw = oxl_fixtures::loose_fw_csv(inputs.path());
    copy_tree(&run, &work.join("run"));
    std::fs::copy(&fw, work.join("fw.csv")).unwrap();
    let path = work.join("ws01.case.duckdb");
    let mut case = Case::create(&path, "WS01 fixture", &analyst()).unwrap();
    load_run(&mut case, &work.join("run"), &analyst()).unwrap();
    load_file(
        &mut case,
        &work.join("fw.csv"),
        FileOptions::default(),
        None,
        &analyst(),
    )
    .unwrap();
    let row = n(&case, LOGON);
    mark_suspicious(&mut case, &[row], &analyst()).unwrap();
    add_tag(&mut case, &[row], "lateral", &analyst()).unwrap();
    add_note(&mut case, row, NOTE, &analyst()).unwrap();
    drop(case);
    assert_eq!(storage_header(&path), DUCKDB15_STORAGE);
    std::fs::copy(&path, out.join("ws01.case.duckdb")).unwrap();
    copy_tree(&work.join("ws01.case.data"), &out.join("ws01.case.data"));
}

/// The neutral work and output folders a generator is run with.
fn fixture_folders() -> (PathBuf, PathBuf) {
    let out = std::env::var("OXL_FIXTURE_OUT").expect("OXL_FIXTURE_OUT names the output folder");
    let work = std::env::var("OXL_FIXTURE_WORK").expect("OXL_FIXTURE_WORK names a neutral folder");
    let (out, work) = (PathBuf::from(out), PathBuf::from(work));
    assert!(
        work.read_dir().map_or(true, |mut d| d.next().is_none()),
        "{} is not empty",
        work.display()
    );
    std::fs::create_dir_all(&work).unwrap();
    std::fs::create_dir_all(&out).unwrap();
    (out, work)
}

/// Build the format-6 fixture, `ws01-f6.case.duckdb`, in the folder named
/// by `OXL_FIXTURE_OUT`: a case at format 6 (`Case::create_at_format_6`),
/// one loose CSV loaded into it (table storage, as format 6 has no other),
/// and one mark, one tag and one note on its denied row. Run as
/// `make_duckdb15_fixture` is, with the same neutral folders.
#[test]
#[ignore = "run by hand on DuckDB 1.5 to write the fixture"]
fn make_duckdb15_format6_fixture() {
    let (out, work) = fixture_folders();
    let inputs = oxl_fixtures::tempdir().unwrap();
    let fw = oxl_fixtures::loose_fw_csv(inputs.path());
    std::fs::copy(&fw, work.join("fw.csv")).unwrap();
    let path = work.join("ws01-f6.case.duckdb");
    let mut case = Case::create_at_format_6(&path, "WS01 format 6", &analyst()).unwrap();
    load_file(
        &mut case,
        &work.join("fw.csv"),
        FileOptions::default(),
        None,
        &analyst(),
    )
    .unwrap();
    let row = n(&case, DENY);
    mark_suspicious(&mut case, &[row], &analyst()).unwrap();
    add_tag(&mut case, &[row], "blocked", &analyst()).unwrap();
    add_note(&mut case, row, F6_NOTE, &analyst()).unwrap();
    assert_eq!(case.format(), 6);
    drop(case);
    assert_eq!(storage_header(&path), DUCKDB15_STORAGE);
    std::fs::copy(&path, out.join("ws01-f6.case.duckdb")).unwrap();
    let data = work.join("ws01-f6.case.data");
    if data.is_dir() {
        copy_tree(&data, &out.join("ws01-f6.case.data"));
    }
}

#[test]
fn a_duckdb15_case_reads() {
    assert_eq!(storage_header(&duckdb15_fixture()), DUCKDB15_STORAGE);
    let d = oxl_fixtures::tempdir().unwrap();
    let path = duckdb15_copy(d.path());
    // The copy is still the 1.5 file.
    assert_eq!(storage_header(&path), DUCKDB15_STORAGE);
    let case = Case::open_read_only(&path).unwrap();
    assert_eq!(case.format(), 7);

    let sources = sources(&case).unwrap();
    assert_eq!(sources.len(), SOURCES);
    assert_eq!(sources.iter().filter(|s| s.kind == "run").count(), 1);
    assert_eq!(sources.iter().filter(|s| s.kind == "file").count(), 1);

    for (relation, rows) in RELATIONS {
        assert_eq!(
            n(&case, &format!("select count(*) from {relation}")),
            *rows,
            "{relation}"
        );
    }

    let row = n(&case, LOGON);
    let marked = marks(&case, None, 10, 0).unwrap();
    assert_eq!(marked.items.len(), 1);
    assert_eq!(marked.items[0].row_id, row);
    let tagged = tags(&case, 10, 0).unwrap();
    assert_eq!(tagged.items.len(), 1);
    assert_eq!(tagged.items[0].name, "lateral");
    assert_eq!(tagged.items[0].rows, 1);
    let written = notes(&case, row, 10, 0).unwrap();
    assert_eq!(written.items.len(), 1);
    assert_eq!(written.items[0].text, NOTE);
}

/// Every file of `dir`, recursively.
fn files_under(dir: &Path, into: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files_under(&path, into);
        } else {
            into.push(path);
        }
    }
}

/// The fixture is checked in to a public repository: no path of the machine
/// that made it, and so no user name, may be inside any of its files.
#[test]
fn fixture_holds_no_local_paths() {
    let case = duckdb15_fixture();
    let mut files = vec![case.clone()];
    files_under(&case.with_file_name("ws01.case.data"), &mut files);
    assert!(files.len() > 1, "the data folder is missing");
    assert_no_local_paths(files);
}

/// The format-6 fixture holds no path of the machine that made it either.
#[test]
fn format6_fixture_holds_no_local_paths() {
    let case = duckdb15_format6_fixture();
    let mut files = vec![case.clone()];
    let data = case.with_file_name("ws01-f6.case.data");
    if data.is_dir() {
        files_under(&data, &mut files);
    }
    assert_no_local_paths(files);
}

/// No file of `files` holds a user, temp or checkout path.
fn assert_no_local_paths(files: Vec<PathBuf>) {
    let mut needles: Vec<Vec<u8>> = Vec::new();
    // The product name is in the schema's comments, so only a path to the
    // checkout counts.
    for text in [
        "\\users\\",
        "/users/",
        "appdata",
        "\\triagesuite\\",
        "/triagesuite/",
    ] {
        needles.push(text.as_bytes().to_vec());
    }
    // DuckDB might store a wide string.
    needles.push(
        "users\\"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect(),
    );
    for file in files {
        let bytes = std::fs::read(&file).unwrap().to_ascii_lowercase();
        for needle in &needles {
            assert!(
                !bytes.windows(needle.len()).any(|w| w == needle.as_slice()),
                "{} holds {:?}",
                file.display(),
                String::from_utf8_lossy(needle)
            );
        }
    }
}

/// DuckDB 2.0 reads and writes a 1.5 file in its own format: a case an
/// older build wrote, opened read-write and changed, keeps the 1.5 storage
/// header, so the build that wrote it can still open it, and the change is
/// there when the case is read back.
#[test]
fn a_duckdb15_case_changes_without_converting() {
    let d = oxl_fixtures::tempdir().unwrap();
    let path = duckdb15_copy(d.path());
    let mut case = Case::open(&path).unwrap();
    let row = n(
        &case,
        "select _ox_row from evtxtriage_events where EventId = 4624 and _triage_host = 'SRV01' \
         order by _ox_row limit 1",
    );
    mark_suspicious(&mut case, &[row], &analyst()).unwrap();
    add_note(&mut case, row, "changed under a newer build", &analyst()).unwrap();
    drop(case);
    assert_eq!(storage_header(&path), DUCKDB15_STORAGE);

    let case = Case::open_read_only(&path).unwrap();
    let marked = marks(&case, None, 10, 0).unwrap();
    assert_eq!(marked.items.len(), 2);
    assert!(marked.items.iter().any(|m| m.row_id == row));
    let written = notes(&case, row, 10, 0).unwrap();
    assert_eq!(written.items.len(), 1);
    assert_eq!(written.items[0].text, "changed under a newer build");
}

/// A format-6 case DuckDB 1.5 wrote upgrades under 2.0: the upgrade's
/// create, copy, drop, rename and comments run in one transaction on the
/// 1.5 file, the case reads as the current format with its annotations
/// intact, and the file keeps the 1.5 storage header.
#[test]
fn a_duckdb15_format6_case_upgrades_without_converting() {
    let fixture = duckdb15_format6_fixture();
    assert_eq!(storage_header(&fixture), DUCKDB15_STORAGE);
    let d = oxl_fixtures::tempdir().unwrap();
    // Copied by hand: `oxl_fixtures::copy_case` would open, so upgrade, it.
    let path = d.path().join("ws01-f6.case.duckdb");
    std::fs::copy(&fixture, &path).unwrap();
    let data = fixture.with_file_name("ws01-f6.case.data");
    if data.is_dir() {
        copy_tree(&data, &d.path().join("ws01-f6.case.data"));
    }
    assert_eq!(Case::open_read_only(&path).unwrap().format(), 6);

    let case = Case::open(&path).unwrap();
    assert_eq!(case.format(), oxl_engine::CASE_FORMAT);
    drop(case);
    assert_eq!(storage_header(&path), DUCKDB15_STORAGE);

    let case = Case::open_read_only(&path).unwrap();
    assert_eq!(case.format(), oxl_engine::CASE_FORMAT);
    assert_eq!(case.info().unwrap().format, oxl_engine::CASE_FORMAT);
    assert_eq!(n(&case, "select count(*) from fw_csv"), 3);
    assert_eq!(
        n(
            &case,
            "select count(*) from ox.source_table where storage <> 'table'"
        ),
        0
    );
    let row = n(&case, DENY);
    let marked = marks(&case, None, 10, 0).unwrap();
    assert_eq!(marked.items.len(), 1);
    assert_eq!(marked.items[0].row_id, row);
    let tagged = tags(&case, 10, 0).unwrap();
    assert_eq!(tagged.items.len(), 1);
    assert_eq!(tagged.items[0].name, "blocked");
    assert_eq!(tagged.items[0].rows, 1);
    let written = notes(&case, row, 10, 0).unwrap();
    assert_eq!(written.items.len(), 1);
    assert_eq!(written.items[0].text, F6_NOTE);
}
