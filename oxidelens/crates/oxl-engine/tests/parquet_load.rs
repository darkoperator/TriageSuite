//! A run loads as Parquet files in the case data folder: each relation of
//! the run's source is a view over its files, not a table, its rows keep
//! one contiguous block of ids, and everything the case holds about a row
//! reads as it did when rows were copied in.

mod common;

use common::{analyst, n};
use oxl_engine::catalog::{declare_type, SqlType};
use oxl_engine::{
    add_note, add_tag, conversion_counts, load_run, mark_suspicious, remove_source, row_detail,
    Case, EngineError, MarkState,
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
    let d = oxl_fixtures::tempdir().unwrap();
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
    let d = oxl_fixtures::tempdir().unwrap();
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
    let d = oxl_fixtures::tempdir().unwrap();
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
    let d = oxl_fixtures::tempdir().unwrap();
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
    let d = oxl_fixtures::tempdir().unwrap();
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
    let d = oxl_fixtures::tempdir().unwrap();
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
    let d = oxl_fixtures::tempdir().unwrap();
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
    let d = oxl_fixtures::tempdir().unwrap();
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
    let d = oxl_fixtures::tempdir().unwrap();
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

/// Other spellings of the path of the file at `path` that name the same
/// file: through a `..` segment and, on Windows (where making a path
/// absolute removes `..`), with its drive letter in the other case.
fn other_spellings(path: &Path) -> Vec<PathBuf> {
    let sub = path.parent().unwrap().join("sub");
    std::fs::create_dir_all(&sub).unwrap();
    // Only Windows adds a second spelling; elsewhere nothing is pushed.
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut out = vec![sub.join("..").join(path.file_name().unwrap())];
    #[cfg(windows)]
    {
        let text = std::path::absolute(path)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let mut chars = text.chars();
        if let (Some(drive), Some(':')) = (chars.next(), chars.next()) {
            let flipped = if drive.is_ascii_uppercase() {
                drive.to_ascii_lowercase()
            } else {
                drive.to_ascii_uppercase()
            };
            out.push(PathBuf::from(format!("{flipped}{}", &text[1..])));
        }
    }
    out
}

/// `sql`'s single value through the locked `query` instance on the case
/// at `path`.
fn locked_value(path: &Path, sql: &str) -> String {
    let result = oxl_engine::query_sql(path, sql, 10, 0)
        .unwrap_or_else(|e| panic!("query on {}: {e}", path.display()));
    result.rows[0][0].clone().unwrap()
}

/// A case reached by another spelling of its path (`..`, another
/// drive-letter case) is where its views were made: a read-only open and
/// the locked `query` read it, and a read-write open leaves its views as
/// they are rather than re-point them at the new spelling, which would
/// flip the refusal to the first.
#[test]
fn another_spelling_of_the_case_path_is_not_a_move() {
    let d = oxl_fixtures::tempdir().unwrap();
    let case = two_host_case(d.path());
    let path = case.path().to_path_buf();
    let views = view_sql(&case, 1, "evtxtriage_events");
    drop(case);
    for other in other_spellings(&path) {
        let shown = other.display().to_string();
        let case = Case::open_read_only(&other).unwrap_or_else(|e| panic!("{shown}: {e}"));
        assert_eq!(n(&case, "SELECT count(*) FROM evtxtriage_events"), 11);
        drop(case);
        assert_eq!(
            locked_value(&other, "SELECT count(*) FROM evtxtriage_events"),
            "11"
        );
        let case = Case::open(&other).unwrap_or_else(|e| panic!("{shown}: {e}"));
        assert_eq!(view_sql(&case, 1, "evtxtriage_events"), views, "{shown}");
        drop(case);
        Case::open_read_only(&path).unwrap_or_else(|e| panic!("after {shown}: {e}"));
        assert_eq!(
            locked_value(&path, "SELECT count(*) FROM evtxtriage_events"),
            "11"
        );
    }
}

/// A run loaded through another spelling of the case path names its files
/// as the case's other views do, so the locked `query` instance, which
/// allows the files by their text, reads all of them by either spelling.
#[test]
fn a_load_through_another_spelling_names_files_as_the_case_does() {
    let d = oxl_fixtures::tempdir().unwrap();
    let case = two_host_case(d.path());
    let path = case.path().to_path_buf();
    drop(case);
    let other = other_spellings(&path).pop().unwrap();
    let mut case = Case::open(&other).unwrap();
    load_run(
        &mut case,
        &oxl_fixtures::rerun_ws01_events(&d.path().join("rerun")),
        &analyst(),
    )
    .unwrap();
    let first = view_sql(&case, 1, "evtxtriage_events");
    let second = view_sql(&case, 2, "evtxtriage_events");
    drop(case);
    let folder = |sql: &str| {
        let at = sql.find("read_parquet('").unwrap() + "read_parquet('".len();
        let end = sql[at..].find("/src_").unwrap();
        sql[at..at + end].to_string()
    };
    assert_eq!(folder(&first), folder(&second));
    for p in [&path, &other] {
        Case::open_read_only(p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
        assert_eq!(
            locked_value(p, "SELECT count(*) FROM src_2.evtxtriage_events"),
            "8"
        );
        locked_value(p, "SELECT count(*) FROM src_1.evtxtriage_events");
    }
}

/// A copy of a case, its data folder beside it, while the original and its
/// folder are still where they were: both folders exist and resolve, to
/// two directories, so the copy is moved, and a read-only open and the
/// locked `query` refuse it until a read-write open re-points its views.
#[test]
fn a_copy_beside_its_original_is_still_moved() {
    let d = oxl_fixtures::tempdir().unwrap();
    let case = two_host_case(d.path());
    let path = case.path().to_path_buf();
    let views = view_sql(&case, 1, "evtxtriage_events");
    drop(case);
    let copy = d.path().join("copy");
    std::fs::create_dir(&copy).unwrap();
    std::fs::copy(&path, copy.join("t.case.duckdb")).unwrap();
    let copy_data = copy.join("t.case.data").join("src_1");
    std::fs::create_dir_all(&copy_data).unwrap();
    for entry in std::fs::read_dir(d.path().join("t.case.data").join("src_1")).unwrap() {
        let entry = entry.unwrap();
        std::fs::copy(entry.path(), copy_data.join(entry.file_name())).unwrap();
    }
    let copy = copy.join("t.case.duckdb");
    let moved = "invalid: this case was moved; open it once read-write to re-point its data folder";
    let Err(e) = Case::open_read_only(&copy) else {
        panic!("a copy opened read-only before its views were re-pointed");
    };
    assert_eq!(e.to_string(), moved);
    let e = oxl_engine::query_sql(&copy, "SELECT 1", 10, 0).unwrap_err();
    assert_eq!(e.to_string(), moved);
    let case = Case::open(&copy).unwrap();
    assert_ne!(view_sql(&case, 1, "evtxtriage_events"), views);
    drop(case);
    assert_eq!(
        locked_value(&copy, "SELECT count(*) FROM evtxtriage_events"),
        "11"
    );
    assert_eq!(
        locked_value(&path, "SELECT count(*) FROM evtxtriage_events"),
        "11"
    );
}

/// What `duckdb_views()` holds as the SQL of view `src_<id>."<relation>"`:
/// DuckDB's own rendering of it, which quotes only what needs quoting and
/// brackets every `CASE` arm.
fn view_sql(case: &Case, source_id: i64, relation: &str) -> String {
    case.scalar_text(&format!(
        "SELECT sql FROM duckdb_views() \
         WHERE schema_name = 'src_{source_id}' AND view_name = '{relation}'"
    ))
    .unwrap()
    .unwrap_or_else(|| panic!("no view src_{source_id}.{relation}"))
}

/// `(column_name, column_type)` of every column of `table` whose name
/// starts with `prefix`, by name.
fn typed_like(case: &Case, table: &str, prefix: &str) -> Vec<String> {
    strings(
        case,
        &format!(
            "SELECT column_name || ' ' || column_type FROM (DESCRIBE SELECT * FROM {table}) \
             WHERE column_name LIKE '{prefix}%' ORDER BY column_name"
        ),
    )
}

/// A column declared on a relation whose rows are Parquet gets its
/// companion as an expression of the source's view: the source still has
/// no table, and the companion reads the text converted.
#[test]
fn declare_type_on_parquet_relation_adds_companion_in_view() {
    let d = oxl_fixtures::tempdir().unwrap();
    let mut case = two_host_case(d.path());
    let rel = "ext_hayabusa_csv_timeline";
    declare_type(&mut case, rel, "EventID", SqlType::BigInt, None, &analyst()).unwrap();
    assert_eq!(
        n(
            &case,
            "SELECT count(*) FROM duckdb_tables() WHERE schema_name = 'src_1'"
        ),
        0
    );
    assert!(
        view_sql(&case, 1, rel).contains("TRY_CAST(EventID AS BIGINT) AS EventID__typed"),
        "{}",
        view_sql(&case, 1, rel)
    );
    assert_eq!(
        typed_like(&case, &format!("src_1.{rel}"), "EventID"),
        ["EventID VARCHAR", "EventID__typed BIGINT"]
    );
    assert_eq!(
        n(
            &case,
            &format!("SELECT count(*) FROM {rel} WHERE \"EventID__typed\" IS NOT NULL")
        ),
        5
    );
    assert_eq!(
        n(
            &case,
            &format!(
                "SELECT count(*) FROM {rel} \
                 WHERE CAST(\"EventID__typed\" AS VARCHAR) = \"EventID\""
            )
        ),
        5
    );
}

/// Declaring the column again makes the view again: one companion, of the
/// new type, and nothing of the old type left in the view.
#[test]
fn redeclare_replaces_companion() {
    let d = oxl_fixtures::tempdir().unwrap();
    let mut case = two_host_case(d.path());
    let rel = "ext_hayabusa_csv_timeline";
    for sql_type in [SqlType::BigInt, SqlType::UBigInt] {
        declare_type(&mut case, rel, "EventID", sql_type, None, &analyst()).unwrap();
    }
    let sql = view_sql(&case, 1, rel);
    // As DuckDB 2.0 stores the view's text: the type bare (1.x quoted it).
    assert!(
        sql.contains("TRY_CAST(EventID AS UBIGINT) AS EventID__typed"),
        "{sql}"
    );
    assert!(!sql.contains("TRY_CAST(EventID AS BIGINT)"), "{sql}");
    assert_eq!(sql.matches("AS EventID__typed").count(), 1, "{sql}");
    assert_eq!(
        typed_like(&case, &format!("src_1.{rel}"), "EventID"),
        ["EventID VARCHAR", "EventID__typed UBIGINT"]
    );
    assert_eq!(
        typed_like(&case, rel, "EventID"),
        ["EventID VARCHAR", "EventID__typed UBIGINT"]
    );
}

/// The app's `UtcWhenTextEndsInZ` rule is the view's expression too: of
/// Hayabusa's five timestamps, the one without `Z` stays NULL.
#[test]
fn utc_when_text_ends_in_z_rule_applies_in_view() {
    let d = oxl_fixtures::tempdir().unwrap();
    let case = two_host_case(d.path());
    let rel = "ext_hayabusa_csv_timeline";
    let sql = view_sql(&case, 1, rel);
    assert!(
        sql.contains(
            r#"CASE  WHEN (ends_with("Timestamp", 'Z')) THEN (TRY_CAST("Timestamp" AS TIMESTAMP)) ELSE NULL END AS Timestamp__typed"#
        ),
        "{sql}"
    );
    assert_eq!(
        n(
            &case,
            &format!("SELECT count(*) FROM src_1.{rel} WHERE \"Timestamp__typed\" IS NOT NULL")
        ),
        4
    );
    assert_eq!(n(&case, &format!("SELECT count(*) FROM src_1.{rel}")), 5);
}

/// A case built before the app typed a column has an older Parquet source
/// whose view lacks the companion. The next load types it, and the older
/// source's view gets the companion as well, filled from its own files.
#[test]
fn later_load_gives_older_parquet_source_the_companion() {
    let d = oxl_fixtures::tempdir().unwrap();
    let rel = "ext_hayabusa_csv_timeline";
    let run = oxl_fixtures::two_hosts(&d.path().join("run"));
    let case = two_host_case(d.path());
    let path = case.path().to_path_buf();
    // What a build without the app's entry for Hayabusa's Timestamp left:
    // the column as text, its views without the companion.
    case.scalar_i64(&format!(
        "UPDATE ox.column_catalog SET typed_column = NULL, sql_type = NULL, \
         time_semantics = NULL, origin = 'text' \
         WHERE relation = '{rel}' AND name = 'Timestamp' RETURNING 1"
    ))
    .unwrap();
    case.scalar_i64("UPDATE ox.meta SET value = 'elsewhere' WHERE key = 'data_dir' RETURNING 1")
        .unwrap();
    drop(case);
    // Opened read-write, its views are made again from the catalog.
    let mut case = Case::open(&path).unwrap();
    assert_eq!(
        typed_like(&case, &format!("src_1.{rel}"), "Timestamp"),
        ["Timestamp VARCHAR"]
    );

    let later = d.path().join("later");
    common::copy_tree(&run, &later);
    let inventory = later.join("duckdb").join("datasets.json");
    let mut json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&inventory).unwrap()).unwrap();
    json["run_id"] = "20260104000000-dddd".into();
    json["generation"] = "20260104000000-dddd-g1".into();
    std::fs::write(&inventory, serde_json::to_string_pretty(&json).unwrap()).unwrap();
    let report = load_run(&mut case, &later, &analyst()).unwrap();
    assert_eq!(report.source_id, 2);

    for source in [1, 2] {
        let table = format!("src_{source}.{rel}");
        assert_eq!(
            typed_like(&case, &table, "Timestamp"),
            ["Timestamp VARCHAR", "Timestamp__typed TIMESTAMP"],
            "{table}"
        );
        assert_eq!(
            n(
                &case,
                &format!("SELECT count(*) FROM {table} WHERE \"Timestamp__typed\" IS NOT NULL")
            ),
            4,
            "{table}"
        );
    }
    assert_eq!(
        n(
            &case,
            "SELECT count(*) FROM duckdb_tables() WHERE schema_name LIKE 'src_%'"
        ),
        0
    );
}

/// Removing a source drops its views and schema and, once the removal is
/// committed, deletes its folder of the case data folder; another source's
/// folder stays. A removal refused for its annotations deletes nothing.
#[test]
fn remove_source_deletes_its_folder_after_commit() {
    let d = oxl_fixtures::tempdir().unwrap();
    let mut case = two_host_case(d.path());
    let later = load_run(
        &mut case,
        &oxl_fixtures::rerun_ws01_events(&d.path().join("rerun")),
        &analyst(),
    )
    .unwrap()
    .source_id;
    let data = case.data_dir();
    assert_eq!(source_folders(&data), ["src_1", "src_2"]);
    let row = n(
        &case,
        &format!("SELECT min(_ox_row) FROM src_{later}.evtxtriage_events"),
    );
    assert!(mark_suspicious(&mut case, &[row], &analyst()).unwrap()[0].done);

    let e = remove_source(&mut case, later, false, &analyst()).unwrap_err();
    assert!(matches!(e, EngineError::Refused(_)), "{e}");
    assert_eq!(source_folders(&data), ["src_1", "src_2"]);

    let report = remove_source(&mut case, later, true, &analyst()).unwrap();
    assert_eq!(report.warnings, Vec::<String>::new());
    assert_eq!(source_folders(&data), ["src_1"]);
    assert_eq!(
        n(
            &case,
            &format!("SELECT count(*) FROM duckdb_schemas() WHERE schema_name = 'src_{later}'")
        ),
        0
    );
    assert_eq!(n(&case, "SELECT count(*) FROM evtxtriage_events"), 11);
    let path = case.path().to_path_buf();
    drop(case);
    let case = Case::open_read_only(&path).unwrap();
    assert_eq!(n(&case, "SELECT count(*) FROM evtxtriage_events"), 11);
}

/// Removing a later run reinstates the older run it superseded, whose
/// files are untouched and read again.
#[test]
fn remove_then_reinstate_older_run_keeps_its_files() {
    let d = oxl_fixtures::tempdir().unwrap();
    let mut case = two_host_case(d.path());
    let data = case.data_dir();
    let mut older = walk(&data.join("src_1"));
    older.sort();
    let sizes = |files: &[PathBuf]| -> Vec<u64> {
        files
            .iter()
            .map(|f| std::fs::metadata(f).unwrap().len())
            .collect()
    };
    let older_sizes = sizes(&older);
    let ws01_rows = "SELECT count(*) FROM evtxtriage_events WHERE _triage_host = 'WS01' \
                     AND _ox_row IN (SELECT _ox_row FROM src_1.evtxtriage_events)";
    let ws01_before = n(&case, ws01_rows);
    assert_eq!(ws01_before, 8);

    let later = load_run(
        &mut case,
        &oxl_fixtures::rerun_ws01_events(&d.path().join("rerun")),
        &analyst(),
    )
    .unwrap()
    .source_id;
    assert_eq!(n(&case, ws01_rows), 0, "the later run supersedes WS01");

    let report = remove_source(&mut case, later, false, &analyst()).unwrap();
    assert_eq!(report.warnings, Vec::<String>::new());
    assert_eq!(source_folders(&data), ["src_1"]);
    let mut now = walk(&data.join("src_1"));
    now.sort();
    assert_eq!(now, older);
    assert_eq!(sizes(&now), older_sizes);
    assert_eq!(n(&case, ws01_rows), ws01_before);
    assert_eq!(n(&case, "SELECT count(*) FROM evtxtriage_events"), 11);
}

/// A filesystem that refuses mode changes (exFAT, some CIFS mounts) does
/// not fail the load: sealing is best effort there, as at open, because
/// the locked `query` instance's probe refuses unsealed files anyway.
#[test]
fn a_load_succeeds_where_the_filesystem_refuses_mode_changes() {
    let dir = oxl_fixtures::tempdir().unwrap();
    let mut case = oxl_fixtures::new_case(dir.path());
    oxl_engine::load::refuse_mode_changes_on_this_thread(true);
    let loaded = load_run(
        &mut case,
        &oxl_fixtures::two_hosts(&dir.path().join("run")),
        &analyst(),
    );
    oxl_engine::load::refuse_mode_changes_on_this_thread(false);
    loaded.unwrap();
    assert_eq!(
        strings(&case, "SELECT count(*) FROM evtxtriage_events"),
        vec!["11".to_string()]
    );
    // Nothing was sealed, which the locked `query` refuses until the case is
    // opened read-write where mode changes work.
    let folder = case.data_dir().join("src_1");
    let file = std::fs::read_dir(&folder)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    assert!(!std::fs::metadata(&file).unwrap().permissions().readonly());
    let path = case.path().to_path_buf();
    drop(case);
    let e = oxl_engine::query_sql(&path, "SELECT 1", 10, 0).unwrap_err();
    assert_eq!(e.code(), "refused", "{e}");
}
