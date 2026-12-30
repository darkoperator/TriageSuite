//! Find leaves out the columns that cannot hold the value: a typed column
//! whose text cannot contain one of the needle's characters (only when no
//! value of it failed to convert), and a column NULL in every Parquet file
//! of every active source. Pruning never loses a hit.

mod common;

use common::analyst;
use oxl_engine::{
    conversion_counts, find, find_accepted_chars, find_searched, find_unpruned, load_run, Case,
    FindHit, FindMode, FindRequest, SqlType, TimeSemantics,
};
use std::path::Path;

const ZONE: &str = "UTC";

fn request(value: &str, mode: FindMode) -> FindRequest {
    FindRequest {
        value: value.to_string(),
        mode,
        hosts: Vec::new(),
        from: None,
        to: None,
        relations: Vec::new(),
        break_down: Vec::new(),
    }
}

/// Every hit, as `relation.column@host×count`.
fn hits_of(hits: &[FindHit]) -> Vec<String> {
    hits.iter()
        .map(|h| {
            format!(
                "{}.{}@{}x{} {:?} {:?}",
                h.relation,
                h.column,
                h.host.as_deref().unwrap_or("-"),
                h.count,
                h.first,
                h.last
            )
        })
        .collect()
}

fn found(case: &Case, value: &str, mode: FindMode) -> Vec<String> {
    hits_of(
        &find(case, &request(value, mode), ZONE, &mut |_| true)
            .unwrap()
            .hits,
    )
}

fn found_unpruned(case: &Case, value: &str, mode: FindMode) -> Vec<String> {
    hits_of(
        &find_unpruned(case, &request(value, mode), ZONE, &mut |_| true)
            .unwrap()
            .hits,
    )
}

/// The columns the find of `value` searches in `probe_cells`.
fn searched(case: &Case, value: &str, mode: FindMode) -> Vec<String> {
    find_searched(case, &request(value, mode))
        .unwrap()
        .into_iter()
        .find(|(relation, _)| relation == "probe_cells")
        .map(|(_, columns)| columns)
        .unwrap_or_default()
}

/// The typed columns of `probe_cells` with failed conversions.
fn failing(case: &Case) -> Vec<String> {
    conversion_counts(case)
        .unwrap()
        .into_iter()
        .filter(|c| c.relation == "probe_cells")
        .map(|c| c.column)
        .collect()
}

fn case_with(dir: &Path, root: &Path) -> Case {
    let mut case = oxl_fixtures::new_case(dir);
    load_run(&mut case, root, &analyst()).unwrap();
    case
}

#[test]
fn accepted_chars_is_a_superset_of_what_try_cast_takes() {
    let conn = duckdb::Connection::open_in_memory().unwrap();
    let templates = [
        "{ch}1",
        "1{ch}",
        "1{ch}2",
        "2026-12-19{ch}10:00:00",
        "{ch}true",
        "true{ch}",
        "{ch}",
    ];
    let chars = (0u32..=0xFF)
        .filter_map(char::from_u32)
        .chain(['\u{3000}', '\u{00A0}']);
    let mut checked = 0;
    for ch in chars {
        for t in [
            SqlType::Timestamp,
            SqlType::BigInt,
            SqlType::UBigInt,
            SqlType::Boolean,
        ] {
            if find_accepted_chars(t)(ch) {
                continue;
            }
            for template in templates {
                let text = template.replace("{ch}", &ch.to_string());
                let converted: bool = conn
                    .query_row(
                        &format!("SELECT TRY_CAST(? AS {}) IS NOT NULL", t.sql()),
                        [&text],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert!(
                    !converted,
                    "{} takes {text:?}, but {ch:?} (U+{:04X}) is not in its accepted set",
                    t.sql(),
                    ch as u32
                );
                checked += 1;
            }
        }
    }
    assert!(checked > 1_000, "only {checked} texts were checked");
}

#[test]
fn unusual_spellings_are_not_pruned() {
    let d = oxl_fixtures::tempdir().unwrap();
    let root = oxl_fixtures::probe_cells_run(
        d.path(),
        "20260201000000-pppp",
        "WS01",
        "Name,Big,Ts,Flag,Flag2",
        &[
            ("Big", SqlType::BigInt, None),
            ("Ts", SqlType::Timestamp, Some(TimeSemantics::Utc)),
            ("Flag", SqlType::Boolean, None),
            ("Flag2", SqlType::Boolean, None),
        ],
        &[
            "one,\" 42\",infinity,yes,Y",
            "two,+5,epoch,no,F",
            "three,1_000,2026-12-19T10:00:00Z,true,",
        ],
    );
    let case = case_with(d.path(), &root);
    // Every typed column converted every value, so each is a pruning
    // candidate. (` t ` would not do: `TRY_CAST(' t ' AS BOOLEAN)` is NULL,
    // a failure, which keeps the column whatever the needle.)
    for column in ["Big", "Ts", "Flag", "Flag2"] {
        assert!(
            !failing(&case).contains(&column.to_string()),
            "{column} has failures: {:?}",
            failing(&case)
        );
    }
    for (column, cell) in [
        ("Big", " 42"),
        ("Big", "+5"),
        ("Big", "1_000"),
        ("Ts", "infinity"),
        ("Ts", "epoch"),
        ("Ts", "2026-12-19T10:00:00Z"),
        ("Flag", "yes"),
        ("Flag2", "Y"),
        ("Flag2", "F"),
    ] {
        let hits = found(&case, cell, FindMode::Contains);
        assert!(
            hits.iter()
                .any(|h| h.starts_with(&format!("probe_cells.{column}@"))),
            "a find of {cell:?} misses {column}: {hits:?}"
        );
    }
}

/// The characters DuckDB's case folding turns into ASCII letters (found by
/// sweeping U+0080..U+10FFFF): dotted capital I, dotless i, long s, Kelvin.
const FOLDS_TO_ASCII: [char; 4] = ['\u{0130}', '\u{0131}', '\u{017F}', '\u{212A}'];

/// A needle holding a character DuckDB folds to ASCII still finds a typed
/// column whose text matches it: whenever DuckDB's `ILIKE` (what find
/// compares with) matches the cell, the column is searched.
#[test]
fn a_needle_character_duckdb_folds_to_ascii_never_prunes_a_match() {
    let d = oxl_fixtures::tempdir().unwrap();
    let cells = [
        ("Ts", "infinity"),
        ("Ts2", "epoch"),
        ("Big", "0xabcdef"),
        ("Flag", "true"),
        ("Flag2", "yes"),
        ("Ts3", "2026-12-19T10:00:00Z"),
    ];
    let header = format!(
        "Name,{}",
        cells.iter().map(|(c, _)| *c).collect::<Vec<_>>().join(",")
    );
    let row = format!(
        "one,{}",
        cells.iter().map(|(_, v)| *v).collect::<Vec<_>>().join(",")
    );
    let root = oxl_fixtures::probe_cells_run(
        d.path(),
        "20260201000000-pppp",
        "WS01",
        &header,
        &[
            ("Ts", SqlType::Timestamp, Some(TimeSemantics::Utc)),
            ("Ts2", SqlType::Timestamp, Some(TimeSemantics::Utc)),
            ("Big", SqlType::BigInt, None),
            ("Flag", SqlType::Boolean, None),
            ("Flag2", SqlType::Boolean, None),
            ("Ts3", SqlType::Timestamp, Some(TimeSemantics::Utc)),
        ],
        &[row.as_str()],
    );
    let case = case_with(d.path(), &root);
    assert!(failing(&case).is_empty(), "{:?}", failing(&case));
    let duck = duckdb::Connection::open_in_memory().unwrap();
    let ilike = |cell: &str, pattern: String| -> bool {
        duck.query_row("SELECT ? ILIKE ?", [cell, pattern.as_str()], |r| r.get(0))
            .unwrap()
    };
    let mut matched = 0;
    for (column, cell) in cells {
        for fold in FOLDS_TO_ASCII {
            // The fold alone, and the cell with each character in turn
            // replaced by it.
            let chars: Vec<char> = cell.chars().collect();
            let mut needles = vec![fold.to_string()];
            for i in 0..chars.len() {
                let mut needle = chars.clone();
                needle[i] = fold;
                needles.push(needle.into_iter().collect());
            }
            for needle in needles {
                for (mode, pattern) in [
                    (FindMode::Contains, format!("%{needle}%")),
                    (FindMode::Exact, needle.clone()),
                ] {
                    if !ilike(cell, pattern) {
                        continue;
                    }
                    matched += 1;
                    assert!(
                        searched(&case, &needle, mode).contains(&column.to_string()),
                        "{mode:?} {needle:?} matches {column} ({cell:?}) in DuckDB but prunes it"
                    );
                }
            }
        }
    }
    assert!(
        matched > 0,
        "no folded needle matched; the test checks nothing"
    );
}

#[test]
fn a_letter_needle_skips_an_integer_column() {
    let d = oxl_fixtures::tempdir().unwrap();
    let root = oxl_fixtures::probe_cells_run(
        d.path(),
        "20260201000000-pppp",
        "WS01",
        "Name,Big",
        &[("Big", SqlType::BigInt, None)],
        &["ws01-a,1", "other,2"],
    );
    let case = case_with(d.path(), &root);
    assert!(failing(&case).is_empty());
    // `w` and `s` are in no integer's text (`abc` is: `0xabc` is one).
    for mode in [FindMode::Contains, FindMode::Exact] {
        assert_eq!(searched(&case, "ws01", mode), ["Name"], "{mode:?}");
        assert_eq!(
            found(&case, "ws01", mode),
            found_unpruned(&case, "ws01", mode)
        );
    }
    assert_eq!(
        searched(&case, "WS01", FindMode::Contains),
        ["Name"],
        "the needle's case does not matter"
    );
    // A needle an integer's text could hold keeps the column.
    assert_eq!(searched(&case, "1", FindMode::Contains), ["Name", "Big"]);
    assert_eq!(searched(&case, "abc", FindMode::Contains), ["Name", "Big"]);
}

#[test]
fn a_column_with_failed_conversions_is_kept() {
    let d = oxl_fixtures::tempdir().unwrap();
    let root = oxl_fixtures::probe_cells_run(
        d.path(),
        "20260201000000-pppp",
        "WS01",
        "Name,Big",
        &[("Big", SqlType::BigInt, None)],
        &["one,1", "two,N/A"],
    );
    let case = case_with(d.path(), &root);
    assert_eq!(failing(&case), ["Big"]);
    assert_eq!(searched(&case, "n/a", FindMode::Contains), ["Name", "Big"]);
    let hits = found(&case, "n/a", FindMode::Contains);
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert!(hits[0].starts_with("probe_cells.Big@WS01x1"), "{hits:?}");
}

#[test]
fn an_all_null_parquet_column_is_skipped() {
    let d = oxl_fixtures::tempdir().unwrap();
    let root = oxl_fixtures::probe_cells_run(
        d.path(),
        "20260201000000-pppp",
        "WS01",
        "Name,Empty,Half",
        &[],
        &["one,,x", "two,,"],
    );
    let case = case_with(d.path(), &root);
    // `Empty` is NULL in every file; `Half` is not.
    assert_eq!(searched(&case, "x", FindMode::Contains), ["Name", "Half"]);
    assert_eq!(
        found(&case, "x", FindMode::Contains),
        found_unpruned(&case, "x", FindMode::Contains)
    );
}

#[test]
fn a_mixed_table_and_parquet_relation_is_not_null_pruned() {
    let d = oxl_fixtures::tempdir().unwrap();
    // WS01's rows as Parquet, `Note` NULL throughout.
    let parquet = oxl_fixtures::probe_cells_run(
        d.path(),
        "20260201000000-pppp",
        "WS01",
        "Name,Note",
        &[],
        &["one,", "two,"],
    );
    // SRV01's rows as a table, `Note` set.
    let table = oxl_fixtures::probe_cells_run(
        d.path(),
        "20260202000000-qqqq",
        "SRV01",
        "Name,Note",
        &[],
        &["three,zeta-note"],
    );
    let mut case = oxl_fixtures::new_case(d.path());
    load_run(&mut case, &parquet, &analyst()).unwrap();
    // Before the table source, `Note` is NULL in every file and skipped.
    assert_eq!(searched(&case, "zeta", FindMode::Contains), ["Name"]);
    oxl_engine::load::load_run_as_tables(&mut case, &table, &analyst()).unwrap();
    assert_eq!(
        searched(&case, "zeta", FindMode::Contains),
        ["Name", "Note"]
    );
    let hits = found(&case, "zeta", FindMode::Contains);
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert!(hits[0].starts_with("probe_cells.Note@SRV01x1"), "{hits:?}");
}

#[test]
fn pruning_never_changes_hits() {
    let d = oxl_fixtures::tempdir().unwrap();
    let root = oxl_fixtures::probe_cells_run(
        d.path(),
        "20260201000000-pppp",
        "WS01",
        "Name,Big,Ts,Flag,Empty,Odd",
        &[
            ("Big", SqlType::BigInt, None),
            ("Ts", SqlType::Timestamp, Some(TimeSemantics::Utc)),
            ("Flag", SqlType::Boolean, None),
            ("Odd", SqlType::BigInt, None),
        ],
        &[
            "ws01-abc,12026,2026-12-19T10:00:00Z,true,,1",
            r"path\to,0xabc,2026-01-05T02:13:58Z,false,,ws01\abc",
            "other,1,epoch,yes,,2026",
        ],
    );
    let mut case = case_with(d.path(), &root);
    // The two-host run too: typed suite columns with and without failures.
    load_run(&mut case, &oxl_fixtures::two_hosts(d.path()), &analyst()).unwrap();
    for needle in ["ws01", "2026", "1", "abc", "\\"] {
        for mode in [FindMode::Contains, FindMode::Exact] {
            assert_eq!(
                found(&case, needle, mode),
                found_unpruned(&case, needle, mode),
                "{needle:?} {mode:?}"
            );
        }
    }
    assert_eq!(
        found(&case, "203.0.113.7", FindMode::Subnet24),
        found_unpruned(&case, "203.0.113.7", FindMode::Subnet24)
    );
    // And something was pruned, so the comparison means something.
    assert!(!searched(&case, "ws01", FindMode::Contains).contains(&"Empty".to_string()));
    assert!(!searched(&case, "ws01", FindMode::Contains).contains(&"Big".to_string()));
}
