//! Loading is the analyst's: an agent's `load_run` or `load_file` is
//! refused before anything is read or written (spec rule: an agent may
//! never load or remove a source).

mod common;

use common::{agent, analyst, n};
use oxl_engine::{load_file, load_run, load_run_with, Case, FileOptions, RunOptions};
use std::path::Path;

const REFUSAL: &str = "an agent may not load a source; an analyst must";

/// What a load could have written: every table and schema in the case, its
/// sources and its history, and the files beside the case.
fn state(case: &Case, dir: &Path) -> (i64, i64, i64, i64, Vec<String>) {
    let mut beside: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    beside.sort();
    (
        n(case, "SELECT count(*) FROM duckdb_tables()"),
        n(case, "SELECT count(*) FROM duckdb_schemas()"),
        n(case, "SELECT count(*) FROM ox.source"),
        n(case, "SELECT count(*) FROM ox.history"),
        beside,
    )
}

fn refused<T: std::fmt::Debug>(result: oxl_engine::Result<T>) {
    let e = result.expect_err("an agent loaded a source");
    assert_eq!(e.code(), "refused", "{e}");
    assert!(e.to_string().contains(REFUSAL), "{e}");
}

#[test]
fn an_agent_cannot_load() {
    let d = oxl_fixtures::tempdir().unwrap();
    let case_dir = d.path().join("case");
    std::fs::create_dir(&case_dir).unwrap();
    let mut case = oxl_fixtures::new_case(&case_dir);
    let run = oxl_fixtures::two_hosts(&d.path().join("run"));
    let files = d.path().join("files");
    std::fs::create_dir(&files).unwrap();
    let csv = oxl_fixtures::loose_fw_csv(&files);
    let workbook = oxl_fixtures::xlsx_file(&files);
    let before = state(&case, &case_dir);

    refused(load_run(&mut case, &run, &agent()));
    refused(load_run_with(
        &mut case,
        &run,
        RunOptions::default(),
        &agent(),
    ));
    refused(load_file(
        &mut case,
        &csv,
        FileOptions::default(),
        None,
        &agent(),
    ));
    // A workbook is converted beside the case before it loads; refused
    // first, nothing is converted.
    refused(load_file(
        &mut case,
        &workbook,
        FileOptions::default(),
        Some("log".into()),
        &agent(),
    ));
    // Refused whatever the path: the actor is checked before the source.
    refused(load_run(&mut case, &d.path().join("nowhere"), &agent()));
    refused(load_file(
        &mut case,
        &d.path().join("nowhere.txt"),
        FileOptions::default(),
        None,
        &agent(),
    ));
    assert_eq!(state(&case, &case_dir), before);

    // The same loads as the analyst go through.
    load_run(&mut case, &run, &analyst()).unwrap();
    load_file(&mut case, &csv, FileOptions::default(), None, &analyst()).unwrap();
    assert_eq!(n(&case, "SELECT count(*) FROM ox.source"), 2);
}
