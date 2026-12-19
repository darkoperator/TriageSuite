//! A run loads as Parquet files in the case data folder: each relation of
//! the run's source is a view over its files, not a table, its rows keep
//! one contiguous block of ids, and everything the case holds about a row
//! reads as it did when rows were copied in.

mod common;

use common::{analyst, n};
use oxl_engine::{
    add_note, add_tag, conversion_counts, load_run, mark_suspicious, row_detail, Case, EngineError,
    MarkState,
};
use std::path::{Path, PathBuf};

const RELATIONS: [&str; 3] = [
    "evtxtriage_events",
    "ext_hayabusa_csv_timeline",
    "petriage_timeline",
];

/// The first column of `sql`'s rows, as text, in the order `sql` gives
/// them (each value must hold no newline).
fn strings(case: &Case, sql: &str) -> Vec<String> {
    let joined = case
        .scalar_text(&format!(
            "SELECT string_agg(CAST(v AS VARCHAR), chr(10) ORDER BY i) \
             FROM (SELECT row_number() OVER () AS i, * FROM ({sql}) AS q(v))"
        ))
        .unwrap_or_else(|e| panic!("{sql}: {e}"));
    joined
        .map(|j| j.split('\n').map(str::to_string).collect())
        .unwrap_or_default()
}

/// A case at `<dir>/t.case.duckdb` with the two-host run loaded.
fn two_host_case(dir: &Path) -> Case {
    let mut case = oxl_fixtures::new_case(dir);
    load_run(
        &mut case,
        &oxl_fixtures::two_hosts(&dir.join("run")),
        &analyst(),
    )
    .unwrap();
    case
}

/// The entries of the case data folder whose name starts `src_`.
fn source_folders(data_dir: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(data_dir) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("src_"))
        .collect();
    names.sort();
    names
}

#[test]
fn run_loads_as_views_not_tables() {
    let d = tempfile::tempdir().unwrap();
    let case = two_host_case(d.path());
    assert_eq!(
        n(
            &case,
            "SELECT count(*) FROM duckdb_tables() WHERE schema_name = 'src_1'"
        ),
        0
    );
    assert_eq!(
        strings(
            &case,
            "SELECT view_name FROM duckdb_views() WHERE schema_name = 'src_1' ORDER BY view_name"
        ),
        RELATIONS
    );
    assert_eq!(
        n(
            &case,
            "SELECT count(*) FROM ox.source_table WHERE source_id = 1 AND storage <> 'parquet'"
        ),
        0
    );
    // One file per relation and host, numbered from 0 in the source's
    // folder, each one there; no host name in any of them.
    let files = strings(
        &case,
        "SELECT file FROM ox.source_file WHERE source_id = 1 ORDER BY first_row",
    );
    // events: WS01, SRV01; hayabusa: WS01; prefetch: WS01, SRV01.
    assert_eq!(files.len(), 5, "{files:?}");
    let mut expected: Vec<String> = (0..5).map(|i| format!("src_1/{i}.parquet")).collect();
    let mut sorted = files.clone();
    sorted.sort();
    expected.sort();
    assert_eq!(sorted, expected);
    for file in &files {
        assert!(case.data_dir().join(file).is_file(), "{file}");
    }
    assert_eq!(source_folders(&case.data_dir()), ["src_1"]);
    // The rows read as they did from tables.
    assert_eq!(n(&case, "SELECT count(*) FROM evtxtriage_events"), 11);
    assert_eq!(n(&case, "SELECT count(*) FROM petriage_timeline"), 5);
    assert_eq!(
        n(&case, "SELECT count(*) FROM ext_hayabusa_csv_timeline"),
        5
    );
    // The folder the views read is recorded, so a read-only open works.
    assert_eq!(
        case.scalar_text("SELECT value FROM ox.meta WHERE key = 'data_dir'")
            .unwrap()
            .unwrap(),
        std::path::absolute(case.data_dir())
            .unwrap()
            .to_string_lossy()
    );
    let path = d.path().join("t.case.duckdb");
    drop(case);
    let case = Case::open_read_only(&path).unwrap();
    assert_eq!(n(&case, "SELECT count(*) FROM evtxtriage_events"), 11);
}

/// Each relation's rows take one block of ids, the block
/// `ox.source_table` records; the ids are the same after the case is
/// closed and opened again.
#[test]
fn row_ids_are_contiguous_and_survive_reopen() {
    let d = tempfile::tempdir().unwrap();
    let case = two_host_case(d.path());
    let ids = |case: &Case, relation: &str| {
        strings(
            case,
            &format!(
                "SELECT CAST(_ox_row AS VARCHAR) || '|' || _triage_host || '|' || _ox_hash \
                 FROM src_1.{relation} ORDER BY _ox_row"
            ),
        )
    };
    let mut before = Vec::new();
    for relation in RELATIONS {
        let (first, last, rows) = (
            n(
                &case,
                &format!("SELECT first_row FROM ox.source_table WHERE relation = '{relation}'"),
            ),
            n(
                &case,
                &format!("SELECT last_row FROM ox.source_table WHERE relation = '{relation}'"),
            ),
            n(
                &case,
                &format!("SELECT rows FROM ox.source_table WHERE relation = '{relation}'"),
            ),
        );
        assert_eq!(last - first + 1, rows, "{relation}");
        assert_eq!(
            n(&case, &format!("SELECT min(_ox_row) FROM src_1.{relation}")),
            first,
            "{relation}"
        );
        assert_eq!(
            n(&case, &format!("SELECT max(_ox_row) FROM src_1.{relation}")),
            last,
            "{relation}"
        );
        assert_eq!(
            n(
                &case,
                &format!("SELECT count(DISTINCT _ox_row) FROM src_1.{relation}")
            ),
            rows,
            "{relation}"
        );
        before.push(ids(&case, relation));
    }
    let path = d.path().join("t.case.duckdb");
    drop(case);
    for read_only in [false, true] {
        let case = if read_only {
            Case::open_read_only(&path).unwrap()
        } else {
            Case::open(&path).unwrap()
        };
        for (relation, before) in RELATIONS.iter().zip(&before) {
            assert_eq!(&ids(&case, relation), before, "{relation}");
        }
    }
}

#[test]
fn marks_tags_notes_round_trip_on_parquet_rows() {
    let d = tempfile::tempdir().unwrap();
    let mut case = two_host_case(d.path());
    let row = n(
        &case,
        "SELECT _ox_row FROM petriage_timeline \
         WHERE ExecutableName = 'RCLONE.EXE' AND _triage_host = 'WS01'",
    );
    assert!(mark_suspicious(&mut case, &[row], &analyst()).unwrap()[0].done);
    assert!(add_tag(&mut case, &[row], "exfil", &analyst()).unwrap()[0].done);
    add_note(&mut case, row, "rclone ran three times", &analyst()).unwrap();
    let path = d.path().join("t.case.duckdb");
    drop(case);

    let case = Case::open_read_only(&path).unwrap();
    let detail = row_detail(&case, row).unwrap();
    assert_eq!(detail.mark, Some(MarkState::Suspicious));
    assert_eq!(detail.tags, ["exfil"]);
    assert_eq!(detail.notes.len(), 1);
    assert_eq!(detail.notes[0].text, "rclone ran three times");
    assert!(detail.active);
    assert_eq!(detail.host.as_deref(), Some("WS01"));
    let field = |name: &str| {
        detail
            .fields
            .iter()
            .find(|(k, _)| k == name)
            .and_then(|(_, c)| c.text.clone())
    };
    assert_eq!(field("ExecutableName").as_deref(), Some("RCLONE.EXE"));
    assert_eq!(field("RunCount").as_deref(), Some("3"));
    assert!(detail.hash.is_some());
}

/// The conversion counts of a run loaded as Parquet are those of the same
/// run copied into tables (the storage a case before format 7 used).
#[test]
fn conversion_counts_match_a_table_load() {
    let d = tempfile::tempdir().unwrap();
    let run = oxl_fixtures::two_hosts(&d.path().join("run"));
    let mut tables = Case::create(&d.path().join("tables.case.duckdb"), "T", &analyst()).unwrap();
    oxl_engine::load::load_run_as_tables(&mut tables, &run, &analyst()).unwrap();
    assert_eq!(
        n(
            &tables,
            "SELECT count(*) FROM duckdb_tables() WHERE schema_name = 'src_1'"
        ),
        3,
        "the comparison load really is tables"
    );
    let mut parquet = Case::create(&d.path().join("parquet.case.duckdb"), "P", &analyst()).unwrap();
    load_run(&mut parquet, &run, &analyst()).unwrap();

    let expected = conversion_counts(&tables).unwrap();
    assert!(!expected.is_empty(), "the fixture has failed conversions");
    assert_eq!(conversion_counts(&parquet).unwrap(), expected);
}

/// A load that fails after it has written a dataset's files leaves none of
/// them, and records none.
#[test]
fn failed_load_leaves_no_files() {
    let d = tempfile::tempdir().unwrap();
    let mut case = oxl_fixtures::new_case(d.path());
    let run = oxl_fixtures::second_dataset_with_column(&d.path().join("run"), "_ox_extra");
    let e = load_run(&mut case, &run, &analyst()).unwrap_err();
    assert!(matches!(e, EngineError::Invalid(_)), "{e}");
    assert!(e.to_string().contains("odd_columns"), "{e}");
    assert_eq!(source_folders(&case.data_dir()), Vec::<String>::new());
    assert_eq!(n(&case, "SELECT count(*) FROM ox.source_file"), 0);
    assert_eq!(n(&case, "SELECT count(*) FROM ox.source"), 0);
}

/// `file_row_number` is the column a Parquet view numbers rows by, so a
/// dataset may not bring its own.
#[test]
fn a_column_named_file_row_number_is_refused() {
    let d = tempfile::tempdir().unwrap();
    let mut case = oxl_fixtures::new_case(d.path());
    let run = oxl_fixtures::second_dataset_with_column(&d.path().join("run"), "File_Row_Number");
    let e = load_run(&mut case, &run, &analyst()).unwrap_err();
    assert!(matches!(e, EngineError::Invalid(_)), "{e}");
    assert!(e.to_string().contains("File_Row_Number"), "{e}");
    assert_eq!(source_folders(&case.data_dir()), Vec::<String>::new());
    assert_eq!(n(&case, "SELECT count(*) FROM ox.source"), 0);
}

#[test]
fn host_names_with_path_characters_load() {
    let d = tempfile::tempdir().unwrap();
    let mut case = oxl_fixtures::new_case(d.path());
    let run = oxl_fixtures::path_character_host_run(&d.path().join("run"));
    load_run(&mut case, &run, &analyst()).unwrap();
    assert_eq!(
        n(
            &case,
            "SELECT count(*) FROM petriage_timeline WHERE _triage_host = 'WS01/..:é'"
        ),
        4
    );
    assert_eq!(
        strings(&case, "SELECT file FROM ox.source_file"),
        ["src_1/0.parquet"]
    );
    // Nothing was written outside the source's folder.
    let written: Vec<PathBuf> = walk(&case.data_dir())
        .into_iter()
        .filter(|p| !p.starts_with(case.data_dir().join("tmp")))
        .collect();
    assert_eq!(written, [case.data_dir().join("src_1").join("0.parquet")]);
    assert_eq!(
        strings(&case, "SELECT host FROM ox.source_file"),
        ["WS01/..:é"]
    );
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };
    for entry in entries {
        let path = entry.unwrap().path();
        if path.is_dir() {
            out.extend(walk(&path));
        } else {
            out.push(path);
        }
    }
    out
}

/// A dataset with no rows writes no file, and the case still loads, reads
/// and opens.
#[test]
fn an_empty_dataset_loads_and_opens() {
    let d = tempfile::tempdir().unwrap();
    let mut case = two_host_case(d.path());
    let report = load_run(
        &mut case,
        &oxl_fixtures::empty_dataset(&d.path().join("empty")),
        &analyst(),
    )
    .unwrap();
    assert_eq!(report.relations.len(), 1);
    assert_eq!(report.relations[0].rows, 0);
    let id = report.source_id;
    assert_eq!(n(&case, "SELECT count(*) FROM rbtriage_main"), 0);
    assert_eq!(
        n(
            &case,
            &format!("SELECT count(*) FROM ox.source_file WHERE source_id = {id} AND rows > 0")
        ),
        0
    );
    assert_eq!(
        n(
            &case,
            &format!(
                "SELECT count(*) FROM ox.source_table WHERE source_id = {id} \
                 AND first_row IS NULL AND last_row IS NULL AND rows = 0"
            )
        ),
        1
    );
    // Its columns are there to query.
    assert_eq!(n(&case, "SELECT count(FileName) FROM rbtriage_main"), 0);
    let path = d.path().join("t.case.duckdb");
    drop(case);
    let case = Case::open(&path).unwrap();
    assert_eq!(n(&case, "SELECT count(*) FROM rbtriage_main"), 0);
    drop(case);
    let case = Case::open_read_only(&path).unwrap();
    assert_eq!(n(&case, "SELECT count(*) FROM evtxtriage_events"), 11);
}

/// A case moved without its data folder cannot re-point its views; a
/// read-write open says which folder it looked for.
#[test]
fn a_moved_case_without_its_data_folder_names_the_folder() {
    let d = tempfile::tempdir().unwrap();
    let case = two_host_case(d.path());
    drop(case);
    let moved = d.path().join("moved");
    std::fs::create_dir(&moved).unwrap();
    std::fs::copy(d.path().join("t.case.duckdb"), moved.join("t.case.duckdb")).unwrap();
    let Err(e) = Case::open(&moved.join("t.case.duckdb")) else {
        panic!("a case with no data folder opened");
    };
    assert!(matches!(e, EngineError::Invalid(_)), "{e}");
    let expected = std::path::absolute(moved.join("t.case.data")).unwrap();
    assert!(
        e.to_string().contains(&expected.display().to_string()),
        "{e}"
    );
}
