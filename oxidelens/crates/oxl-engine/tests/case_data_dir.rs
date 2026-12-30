//! Case format 7: the case data folder beside the case file, the
//! `ox.source_file` table and the `storage` of `ox.source_table`.

mod common;

use common::{analyst, n};
use oxl_engine::{load_run, Case};
use std::path::Path;

fn text(case: &Case, sql: &str) -> String {
    case.scalar_text(sql).unwrap().unwrap()
}

#[test]
fn new_case_is_format_7_with_source_file_table() {
    let d = oxl_fixtures::tempdir().unwrap();
    let case = oxl_fixtures::new_case(d.path());
    assert_eq!(case.format(), 7);
    assert_eq!(case.info().unwrap().format, 7);
    let columns = text(
        &case,
        "SELECT string_agg(column_name || ':' || data_type || ':' || is_nullable, ',' \
         ORDER BY ordinal_position) FROM information_schema.columns \
         WHERE table_schema = 'ox' AND table_name = 'source_file'",
    );
    assert_eq!(
        columns,
        "source_id:BIGINT:NO,relation:VARCHAR:NO,host:VARCHAR:YES,file:VARCHAR:NO,\
         first_row:BIGINT:NO,rows:BIGINT:NO"
    );
    let storage = text(
        &case,
        "SELECT data_type || ':' || is_nullable || ':' || column_default \
         FROM information_schema.columns \
         WHERE table_schema = 'ox' AND table_name = 'source_table' AND column_name = 'storage'",
    );
    assert_eq!(storage, "VARCHAR:NO:'table'");
}

#[test]
fn format_6_case_upgrades_and_its_sources_are_table_storage() {
    let d = oxl_fixtures::tempdir().unwrap();
    let path = d.path().join("v6.case.duckdb");
    let mut case = Case::create_at_format_6(&path, "IR-1", &analyst()).unwrap();
    assert_eq!(case.format(), 6);
    load_run(
        &mut case,
        &oxl_fixtures::two_hosts(&d.path().join("a")),
        &analyst(),
    )
    .unwrap();
    drop(case);
    let case = Case::open(&path).unwrap();
    assert_eq!(case.format(), 7);
    assert_eq!(case.info().unwrap().format, 7);
    assert!(n(&case, "SELECT count(*) FROM ox.source_table") > 0);
    assert_eq!(
        n(
            &case,
            "SELECT count(*) FROM ox.source_table WHERE storage <> 'table'"
        ),
        0
    );
    assert_eq!(n(&case, "SELECT count(*) FROM ox.source_file"), 0);
}

#[test]
fn data_dir_sits_beside_the_case_file() {
    let d = oxl_fixtures::tempdir().unwrap();
    let case = oxl_fixtures::new_case(d.path());
    let stem = case
        .path()
        .file_name()
        .unwrap()
        .to_str()
        .unwrap()
        .strip_suffix(".duckdb")
        .unwrap()
        .to_string();
    assert_eq!(
        case.data_dir(),
        case.path().with_file_name(format!("{stem}.data"))
    );
    assert_eq!(case.data_dir().parent(), case.path().parent());
}

#[test]
fn case_temp_directory_is_inside_data_dir() {
    let d = oxl_fixtures::tempdir().unwrap();
    let case = oxl_fixtures::new_case(d.path());
    let temp = text(&case, "SELECT current_setting('temp_directory')");
    let temp = temp.replace('\\', "/");
    let data = case.data_dir().to_string_lossy().replace('\\', "/");
    assert!(temp.ends_with(".data/tmp"), "{temp}");
    assert!(temp.starts_with(&data), "{temp} vs {data}");
}

#[test]
fn opening_a_case_does_not_need_the_data_dir() {
    let d = oxl_fixtures::tempdir().unwrap();
    let case = oxl_fixtures::new_case(d.path());
    let path = case.path().to_path_buf();
    drop(case);
    let _ = std::fs::remove_dir_all(Path::new(&path).with_extension("data"));
    Case::open(&path).unwrap();
    Case::open_read_only(&path).unwrap();
}

#[test]
fn orphan_source_folder_is_removed_on_open() {
    let d = oxl_fixtures::tempdir().unwrap();
    let mut case = oxl_fixtures::new_case(d.path());
    load_run(
        &mut case,
        &oxl_fixtures::two_hosts(&d.path().join("run")),
        &analyst(),
    )
    .unwrap();
    let live = n(&case, "SELECT min(id) FROM ox.source");
    let data = case.data_dir();
    let path = case.path().to_path_buf();
    drop(case);
    let kept = data.join(format!("src_{live}"));
    let orphan = data.join("src_9999");
    let other = data.join("notes");
    // The live source's folder holds its sealed files already.
    assert!(kept.join("0.parquet").exists());
    for dir in [&orphan, &other] {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("0.parquet"), b"x").unwrap();
    }
    // A read-only open writes nothing.
    drop(Case::open_read_only(&path).unwrap());
    assert!(orphan.exists());
    drop(Case::open(&path).unwrap());
    assert!(!orphan.exists());
    assert!(kept.exists());
    assert!(other.exists());
}

/// The folder of a removed source is what a removal whose delete failed
/// (or that stopped between its commit and the delete) left: the next
/// read-write open removes it, as it does a crashed load's.
#[test]
fn removed_source_folder_is_removed_on_open() {
    let d = oxl_fixtures::tempdir().unwrap();
    let mut case = oxl_fixtures::new_case(d.path());
    load_run(
        &mut case,
        &oxl_fixtures::two_hosts(&d.path().join("run")),
        &analyst(),
    )
    .unwrap();
    let later = load_run(
        &mut case,
        &oxl_fixtures::rerun_ws01_events(&d.path().join("rerun")),
        &analyst(),
    )
    .unwrap()
    .source_id;
    oxl_engine::remove_source(&mut case, later, false, &analyst()).unwrap();
    let data = case.data_dir();
    let path = case.path().to_path_buf();
    drop(case);
    let left = data.join(format!("src_{later}"));
    std::fs::create_dir_all(&left).unwrap();
    std::fs::write(left.join("0.parquet"), b"x").unwrap();
    drop(Case::open_read_only(&path).unwrap());
    assert!(left.exists());
    drop(Case::open(&path).unwrap());
    assert!(!left.exists());
    assert!(data.join("src_1").exists());
}
