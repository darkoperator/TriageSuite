//! Deep paging of a large Parquet-backed run stays within a small memory
//! cap: the grid sorts only the row id and the sort key, then reads the
//! page's cells by id, so an offset of millions of rows never materialises
//! whole rows.

use oxl_engine::{load_run, page_view, Actor, GridState, PageOptions, SearchState, SortKey};
use std::collections::BTreeMap;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use triage_core::output::duckdb::inventory::{
    Dataset, DatasetFile, EffectiveType, FileRole, Inventory, MetadataColumns, ReaderOptions,
    Status, SCHEMA_VERSION,
};
use triage_core::output::duckdb::types::{SqlType, TimeSemantics};

const ROWS: u64 = 3_000_000;
const COLUMNS: usize = 20;
const RELATION: &str = "deep_events";

/// The time of row `i`: one second apart from 2026-01-01, so the last row is
/// the latest.
fn time_of(i: u64) -> String {
    let secs = 1_767_225_600 + i64::try_from(i).unwrap();
    let t = chrono::DateTime::from_timestamp(secs, 0).unwrap();
    t.format("%Y-%m-%dT%H:%M:%S.0000000Z").to_string()
}

/// A single-host run of `ROWS` rows and `COLUMNS` VARCHAR columns (the
/// first is the time), its CSV streamed to disk.
fn write_big_run(dir: &Path) -> PathBuf {
    let root = dir.join("run-20260101000000-bbbb");
    let csv_rel = PathBuf::from("Processed-WS01-20260101000000/Deep/events.csv");
    let csv = root.join(&csv_rel);
    std::fs::create_dir_all(csv.parent().unwrap()).unwrap();
    let header: Vec<String> = std::iter::once("TimeCreated".to_string())
        .chain((1..COLUMNS).map(|c| format!("C{c}")))
        .collect();
    let mut out = BufWriter::new(std::fs::File::create(&csv).unwrap());
    writeln!(out, "{}", header.join(",")).unwrap();
    for i in 0..ROWS {
        write!(out, "{}", time_of(i)).unwrap();
        for c in 1..COLUMNS {
            write!(out, ",v{}", (i + c as u64) % 997).unwrap();
        }
        writeln!(out).unwrap();
    }
    out.flush().unwrap();

    let mut effective_types = BTreeMap::new();
    effective_types.insert(
        "TimeCreated".to_string(),
        EffectiveType::new(
            SqlType::Timestamp,
            "TimeCreated__text".into(),
            Some(TimeSemantics::Utc),
        ),
    );
    let inventory = Inventory {
        schema_version: SCHEMA_VERSION,
        generation: "20260101000000-bbbb-g1".into(),
        run_id: "20260101000000-bbbb".into(),
        generated_utc: "2026-01-01T00:00:00.0000000Z".into(),
        out_root: root.clone(),
        status: Status::Ok,
        reader_options: ReaderOptions::default(),
        datasets: vec![Dataset {
            view: RELATION.into(),
            raw_view: format!("raw_{RELATION}"),
            tool: "EvtxTriage".into(),
            dataset_id: "deep".into(),
            source: "internal".into(),
            reader: Default::default(),
            metadata_columns: MetadataColumns {
                run_id: "_triage_run_id".into(),
                host: "_triage_host".into(),
                identity: "_triage_identity".into(),
                output_file: "_triage_output_file".into(),
            },
            evidence_path_column: None,
            columns: header.clone(),
            effective_types,
            files: vec![DatasetFile {
                path: csv_rel,
                host: "WS01".into(),
                identity: None,
                role: FileRole::Primary,
                included_in_view: true,
                derived_into: None,
                header: Some(header),
                warnings: Vec::new(),
                run_id: None,
            }],
        }],
        inventory_only: Vec::new(),
        dropped_overrides: Vec::new(),
        warnings: Vec::new(),
    };
    let duckdb_dir = root.join("duckdb");
    std::fs::create_dir_all(&duckdb_dir).unwrap();
    std::fs::write(
        duckdb_dir.join("datasets.json"),
        serde_json::to_string_pretty(&inventory).unwrap(),
    )
    .unwrap();
    root
}

#[test]
#[ignore = "builds a 3M-row run; run with --ignored"]
fn deep_page_of_three_million_rows_fits_in_one_gib() {
    let dir = oxl_fixtures::tempdir().unwrap();
    let root = write_big_run(dir.path());
    let mut case = oxl_fixtures::new_case(dir.path());
    load_run(&mut case, &root, &Actor::Analyst("tester".into())).unwrap();

    // A SET returns no rows, so the one-row reader reports that; the
    // setting is checked right after.
    let _ = case.scalar_text("SET memory_limit = '1GB'");
    // No spilling: a sort that does not fit in the cap fails instead of
    // quietly going to disk, so the test pins "stays lean", not "works".
    let _ = case.scalar_text("SET max_temp_directory_size = '0B'");
    let spill = case
        .scalar_text("SELECT current_setting('max_temp_directory_size')")
        .unwrap()
        .unwrap();
    assert!(
        spill.starts_with("0 bytes") || spill.starts_with("0B"),
        "no spill, got {spill}"
    );
    let limit = case
        .scalar_text("SELECT current_setting('memory_limit')")
        .unwrap()
        .unwrap();
    assert!(
        limit.starts_with("953.6 MiB") || limit.starts_with("1.0 GB"),
        "the cap is 1 GB, got {limit}"
    );

    let state = GridState {
        relation: RELATION.into(),
        chips: Vec::new(),
        search: SearchState::default(),
        hosts: Vec::new(),
        sort: vec![SortKey {
            column: "TimeCreated".into(),
            descending: false,
        }],
        columns: None,
        highlight: Vec::new(),
    };
    let opts = PageOptions {
        zone: "UTC".into(),
        rules: Vec::new(),
    };
    let started = std::time::Instant::now();
    let page = page_view(&case, &state, 200, ROWS - 200, &opts).unwrap();
    eprintln!("deep page took {:?}", started.elapsed());

    assert_eq!(page.cells.len(), 200);
    let t = page
        .columns
        .iter()
        .position(|c| c.name == "TimeCreated")
        .unwrap();
    let last = page.cells[199][t].text.clone().unwrap();
    let expected = time_of(ROWS - 1);
    assert!(
        last.starts_with(&expected[..19].replace('T', " ")) || last.starts_with(&expected[..19]),
        "the last row is the latest time {expected}, got {last}"
    );
}
