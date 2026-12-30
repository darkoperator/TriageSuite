//! `ox.conversion_count`: the cells of each typed column whose text did not
//! convert, counted in the load's transaction, recounted when an analyst
//! types a column, deleted with their source, and summed by
//! `conversion_counts` over the datasets active for each host.

mod common;

use common::{analyst, loaded};
use oxl_engine::{
    conversion_counts, declare_type, load_file, load_run, remove_source, Case, ConversionCount,
    FileOptions, SqlType, TimeSemantics,
};

fn counts(case: &Case) -> Vec<(String, String, u64)> {
    conversion_counts(case)
        .unwrap()
        .into_iter()
        .map(
            |ConversionCount {
                 relation,
                 column,
                 failures,
             }| (relation, column, failures),
        )
        .collect()
}

fn of(relation: &str, column: &str, failures: u64) -> (String, String, u64) {
    (relation.to_string(), column.to_string(), failures)
}

/// The stored rows of one source, `host|relation|column|failures`.
fn stored(case: &Case, source: i64) -> Vec<String> {
    let rows = case
        .scalar_text(&format!(
            "SELECT coalesce(string_agg(coalesce(host, '-') || '|' || relation || '|' || \
                    \"column\" || '|' || failures, ', ' ORDER BY ALL), '') \
             FROM ox.conversion_count WHERE source_id = {source}"
        ))
        .unwrap()
        .unwrap_or_default();
    if rows.is_empty() {
        Vec::new()
    } else {
        rows.split(", ").map(str::to_string).collect()
    }
}

/// The two-host run's failures: WS01's `not-a-time` event and Hayabusa's
/// `2026-01-05 02:40:00` (no `Z`, so the app's typing leaves it NULL). A
/// blank time (SRV01's event) is not a failure.
#[test]
fn a_load_counts_each_typed_column_per_host() {
    let (_d, case) = loaded();
    assert_eq!(
        counts(&case),
        [
            of("evtxtriage_events", "TimeCreated", 1),
            of("ext_hayabusa_csv_timeline", "Timestamp", 1),
        ]
    );
    assert_eq!(
        stored(&case, 1),
        [
            "WS01|evtxtriage_events|TimeCreated|1",
            "WS01|ext_hayabusa_csv_timeline|Timestamp|1",
        ]
    );
}

#[test]
fn the_attention_run_has_three_failures_in_created() {
    let d = oxl_fixtures::tempdir().unwrap();
    let mut case = oxl_fixtures::new_case(d.path());
    load_run(
        &mut case,
        &oxl_fixtures::attention_run(d.path()),
        &analyst(),
    )
    .unwrap();
    assert_eq!(counts(&case), [of("mftriage_mft", "Created0x10", 3)]);
}

/// WS01's events are superseded by the rerun, which has the same
/// `not-a-time` row; SRV01's stay with the first run. Counted per source
/// alone, the first run (still active for SRV01) would add WS01's failure
/// a second time. Removing the rerun deletes its rows and the first run's
/// count is back.
#[test]
fn counts_follow_supersession() {
    let (d, mut case) = loaded();
    let rerun = load_run(
        &mut case,
        &oxl_fixtures::rerun_ws01_events(&d.path().join("b")),
        &analyst(),
    )
    .unwrap();
    assert!(!rerun.superseded.is_empty());
    assert_eq!(stored(&case, 1).len(), 2, "the first run keeps its rows");
    assert_eq!(
        stored(&case, rerun.source_id),
        ["WS01|evtxtriage_events|TimeCreated|1"]
    );
    assert_eq!(
        counts(&case),
        [
            of("evtxtriage_events", "TimeCreated", 1),
            of("ext_hayabusa_csv_timeline", "Timestamp", 1),
        ]
    );

    // A rerun of WS01 whose bad row is now good: only the active source
    // counts, so the event failure is gone though the first run keeps it.
    let fixed = d.path().join("fixed");
    common::copy_tree(
        &oxl_fixtures::rerun_ws01_events(&d.path().join("c")),
        &fixed,
    );
    let csv = fixed.join("Processed-WS01-20260108000000/EventLogs/evtx.csv");
    let text = std::fs::read_to_string(&csv).unwrap();
    std::fs::write(
        &csv,
        text.replace("not-a-time", "2026-01-05T03:00:00.0000000Z"),
    )
    .unwrap();
    let inventory = fixed.join("duckdb/datasets.json");
    let json = std::fs::read_to_string(&inventory).unwrap();
    std::fs::write(
        &inventory,
        json.replace("20260108000000-gggg-g1", "fixed-g2"),
    )
    .unwrap();
    let third = load_run(&mut case, &fixed, &analyst()).unwrap();
    assert!(stored(&case, third.source_id).is_empty());
    assert_eq!(
        counts(&case),
        [of("ext_hayabusa_csv_timeline", "Timestamp", 1)]
    );

    remove_source(&mut case, third.source_id, true, &analyst()).unwrap();
    assert!(stored(&case, third.source_id).is_empty());
    remove_source(&mut case, rerun.source_id, true, &analyst()).unwrap();
    assert!(stored(&case, rerun.source_id).is_empty());
    assert_eq!(
        counts(&case),
        [
            of("evtxtriage_events", "TimeCreated", 1),
            of("ext_hayabusa_csv_timeline", "Timestamp", 1),
        ]
    );
    remove_source(&mut case, 1, true, &analyst()).unwrap();
    assert!(stored(&case, 1).is_empty());
    assert!(counts(&case).is_empty());
}

/// An analyst's type is counted when it is declared: Hayabusa's `EventID`
/// (`4625`, `1`, ...) as a timestamp fails on every one of WS01's 5 rows.
/// Declared again as a number, its companion is replaced and every value
/// converts, so its count goes away.
#[test]
fn declaring_a_type_recounts_the_relation() {
    let (_d, mut case) = loaded();
    let declare = |case: &mut Case, sql_type, semantics| {
        declare_type(
            case,
            "ext_hayabusa_csv_timeline",
            "EventID",
            sql_type,
            semantics,
            &analyst(),
        )
        .unwrap()
    };
    declare(&mut case, SqlType::Timestamp, Some(TimeSemantics::Unknown));
    assert_eq!(
        counts(&case),
        [
            of("evtxtriage_events", "TimeCreated", 1),
            of("ext_hayabusa_csv_timeline", "EventID", 5),
            of("ext_hayabusa_csv_timeline", "Timestamp", 1),
        ]
    );
    declare(&mut case, SqlType::BigInt, None);
    assert_eq!(
        counts(&case),
        [
            of("evtxtriage_events", "TimeCreated", 1),
            of("ext_hayabusa_csv_timeline", "Timestamp", 1),
        ]
    );
}

/// A loose file is counted too, with no host: `action` declared a number
/// fails on all three rows (`allow`, `deny`, `allow`).
#[test]
fn a_loose_file_is_counted_without_a_host() {
    let d = oxl_fixtures::tempdir().unwrap();
    let mut case = oxl_fixtures::new_case(d.path());
    let report = load_file(
        &mut case,
        &oxl_fixtures::loose_fw_csv(d.path()),
        FileOptions::default(),
        None,
        &analyst(),
    )
    .unwrap();
    let relation = report.relations[0].name.clone();
    assert_eq!(relation, "fw_csv");
    assert!(counts(&case).is_empty());
    declare_type(
        &mut case,
        &relation,
        "action",
        SqlType::BigInt,
        None,
        &analyst(),
    )
    .unwrap();
    assert_eq!(counts(&case), [of("fw_csv", "action", 3)]);
    assert_eq!(stored(&case, report.source_id), ["-|fw_csv|action|3"]);
}

/// A stored count below zero is a damaged case, not an input mistake: the
/// sum is reported as `internal`, never read as no failures.
#[test]
fn a_negative_stored_count_is_internal() {
    let (d, case) = loaded();
    let path = case.path().to_path_buf();
    drop(case);
    {
        let conn = duckdb::Connection::open(&path).unwrap();
        conn.execute(
            "UPDATE ox.conversion_count SET failures = -5 WHERE relation = 'evtxtriage_events'",
            [],
        )
        .unwrap();
    }
    let case = Case::open(&path).unwrap();
    let e = conversion_counts(&case).expect_err("a negative count was read");
    assert_eq!(e.code(), "internal", "{e}");
    assert!(e.to_string().contains("evtxtriage_events"), "{e}");
    drop((case, d));
}

/// A damaged count (a sum below zero) is reported as one sentence: the
/// message's two halves are joined by one space, not by the indentation of
/// the source line it was continued on.
#[test]
fn the_conversion_error_reads_as_one_sentence() {
    let (d, case) = loaded();
    let path = case.path().to_path_buf();
    drop(case);
    {
        let conn = duckdb::Connection::open(&path).unwrap();
        let changed = conn
            .execute(
                "UPDATE ox.conversion_count SET failures = -1 \
                 WHERE relation = 'evtxtriage_events'",
                [],
            )
            .unwrap();
        assert_eq!(changed, 1, "the setup damages exactly one count");
    }
    let case = Case::open(&path).unwrap();
    let e = conversion_counts(&case).unwrap_err().to_string();
    assert!(e.contains("sums to -1"), "{e}");
    assert!(!e.contains("  "), "{e:?}");
    drop((case, d));
}
