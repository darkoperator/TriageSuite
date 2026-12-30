//! Every amc-triage decode entry point swept over inputs that break parsing
//! and arithmetic. The decoders' own tests pin what they return; this file
//! pins that they return at all (see `triage_testkit::boundary`).

use amc_triage::databases::{
    as_registry_data, last_modified, newest_per_item_key, other_table_basename, read_database,
    render_metadata_value, render_table_cell, DbTable,
};
use amc_triage::old_format::{
    build_old_file_entry, build_old_program, dotnet_hex_i32, dotnet_parse_hex_name,
    mft_from_key_name, parse_files_links, OldValue,
};
use chrono::{TimeZone, Utc};
use triage_sqlite::SqliteValue;
use triage_testkit::boundary::{assert_total, EXTREME_I64, EXTREME_U64};

/// The hostile strings for the number parsers: empty, blank, a bare prefix,
/// 8/9/17 hex digits (fits, overflows a u32, overflows a u64), a sign,
/// multi-byte characters, and a very long run of zeros.
fn hostile_strings() -> Vec<String> {
    vec![
        String::new(),
        " ".to_string(),
        "0x".to_string(),
        "F".repeat(8),
        "F".repeat(9),
        "F".repeat(17),
        "-1".to_string(),
        "ß".to_string(),
        "😀".to_string(),
        "0".repeat(100_000),
    ]
}

#[test]
fn old_format_number_parsers_are_total() {
    let owned = hostile_strings();
    let inputs: Vec<&str> = owned.iter().map(String::as_str).collect();
    assert_total("old_format::dotnet_hex_i32", &inputs, dotnet_hex_i32);
    assert_total(
        "old_format::dotnet_parse_hex_name",
        &inputs,
        dotnet_parse_hex_name,
    );
    assert_total("old_format::mft_from_key_name", &inputs, mft_from_key_name);
}

fn value(name: &str, data: &str) -> OldValue {
    OldValue {
        name: name.to_string(),
        data: data.to_string(),
        raw: Vec::new(),
    }
}

/// Every integer the builders parse, as decimal text: the i64 and u64
/// extremes, plus the hostile strings above.
fn numeric_texts() -> Vec<String> {
    let mut texts: Vec<String> = EXTREME_I64.iter().map(i64::to_string).collect();
    texts.extend(EXTREME_U64.iter().map(u64::to_string));
    texts.extend(hostile_strings());
    texts
}

#[test]
fn old_format_builders_are_total() {
    let lw = Utc.with_ymd_and_hms(2020, 9, 18, 22, 37, 30).unwrap();
    let owned = numeric_texts();
    let texts: Vec<&str> = owned.iter().map(String::as_str).collect();

    // Every numeric file-value id (FileEntryOld), each beside a FullPath so
    // the whole key is decoded.
    for id in [
        "3", "6", "7", "9", "a", "b", "d", "f", "10", "11", "12", "16", "17", "106",
    ] {
        assert_total(
            &format!("old_format::build_old_file_entry value {id}"),
            &texts,
            |text| {
                let values = [value(id, text), value("15", r"C:\x.exe")];
                build_old_file_entry("vol", lw, "200004f06", lw, &values)
            },
        );
    }
    // The key names, with a FullPath so `mft_from_key_name` runs.
    assert_total("old_format::build_old_file_entry key", &texts, |key| {
        build_old_file_entry("vol", lw, key, lw, &[value("15", r"C:\x.exe")])
    });

    // Every numeric program value (ProgramsEntryOld).
    for name in ["5", "13", "17", "18", "a", "b"] {
        assert_total(
            &format!("old_format::build_old_program value {name}"),
            &texts,
            |text| build_old_program("p", lw, &[value(name, text)]),
        );
    }

    let many_at = "@".repeat(10_000);
    assert_total(
        "old_format::parse_files_links",
        &["", "@", " @ ", "a@", many_at.as_str()],
        parse_files_links,
    );
}

/// `as_registry_data` over every integer extreme, in the `DriverTimeStamp`
/// column that adds 2^32 and in a plain one, plus the REALs that format
/// oddly and the empty and a 1 MiB BLOB; `last_modified` over the same.
#[test]
fn database_value_decoders_are_total() {
    let mut cells: Vec<SqliteValue> = EXTREME_I64
        .iter()
        .map(|&i| SqliteValue::Integer(i))
        .collect();
    cells.extend(
        [
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            f64::MIN_POSITIVE,
            -0.0,
            f64::MAX,
            f64::MIN,
        ]
        .map(SqliteValue::Real),
    );
    cells.push(SqliteValue::Blob(Vec::new()));
    cells.push(SqliteValue::Blob(vec![0xFF; 1 << 20]));
    cells.push(SqliteValue::Null);
    cells.push(SqliteValue::Text("😀".into()));
    let refs: Vec<&SqliteValue> = cells.iter().collect();
    assert_total(
        "databases::as_registry_data (DriverTimeStamp)",
        &refs,
        |v| as_registry_data("InventoryDriverBinary", "DriverTimeStamp", v),
    );
    assert_total("databases::as_registry_data", &refs, |v| {
        as_registry_data("InventoryApplicationFile", "Size", v)
    });
    assert_total("databases::last_modified", &refs, last_modified);
}

/// `newest_per_item_key` with every `LastModified` extreme and an `ItemKey`
/// that is Null, Integer or Blob (all the key ""), plus short rows that lack
/// the key or time cell.
#[test]
fn newest_per_item_key_is_total() {
    let keys = [
        SqliteValue::Null,
        SqliteValue::Integer(7),
        SqliteValue::Blob(vec![1, 2]),
        SqliteValue::Text("k".into()),
    ];
    let mut rows: Vec<Vec<SqliteValue>> = Vec::new();
    for key in &keys {
        for &t in EXTREME_I64 {
            rows.push(vec![key.clone(), SqliteValue::Integer(t)]);
        }
        rows.push(vec![key.clone(), SqliteValue::Real(f64::NAN)]);
        rows.push(vec![key.clone()]);
    }
    rows.push(Vec::new());
    let table = DbTable {
        database: "x.db".into(),
        name: "x_0".into(),
        columns: vec!["ItemKey".into(), "LastModified".into()],
        rows,
    };
    let inputs = [&table];
    assert_total("databases::newest_per_item_key", &inputs, |t| {
        newest_per_item_key(t.clone())
    });
}

/// `read_database` over a real database damaged the ways evidence is:
/// truncated anywhere and bytes overwritten anywhere (upstream's
/// `RandomDamage`), plus a zero-length file, one that is not a database and
/// one that does not exist.
#[test]
fn read_database_is_total_on_damaged_files() {
    let dir = tempfile::tempdir().unwrap();
    let good = dir.path().join("good.db");
    {
        let c = rusqlite::Connection::open(&good).unwrap();
        c.execute_batch(
            "CREATE TABLE InventoryApplicationFile_0 (ItemKey TEXT PRIMARY KEY, Name TEXT, LastModified INTEGER);
             CREATE TABLE Metadata_0 (Name TEXT PRIMARY KEY, Value TEXT);",
        )
        .unwrap();
        for i in 0..200_i64 {
            c.execute(
                "INSERT INTO InventoryApplicationFile_0 VALUES (?1, ?2, ?3)",
                rusqlite::params![
                    format!("f{i}.exe|{i}"),
                    "x".repeat(100),
                    134_298_448_576_863_666_i64 + i
                ],
            )
            .unwrap();
        }
    }
    let original = std::fs::read(&good).unwrap();
    let mut paths = Vec::new();
    // A fixed LCG, so a failure reproduces.
    let mut seed: u64 = 26;
    let mut next = |n: usize| {
        seed = seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (seed >> 33) as usize % n.max(1)
    };
    for round in 0..60 {
        let mut damaged = original.clone();
        for _ in 0..(1 + next(40)) {
            let at = next(damaged.len());
            damaged[at] = next(256) as u8;
        }
        if round % 10 == 0 {
            damaged.truncate(next(damaged.len()));
        }
        let p = dir.path().join(format!("damaged{round}.db"));
        std::fs::write(&p, &damaged).unwrap();
        paths.push(p);
    }
    let empty = dir.path().join("empty.db");
    std::fs::write(&empty, b"").unwrap();
    paths.push(empty);
    let junk = dir.path().join("junk.db");
    std::fs::write(
        &junk,
        b"not a database at all, but long enough to look like one",
    )
    .unwrap();
    paths.push(junk);
    paths.push(dir.path().join("missing.db"));

    let refs: Vec<&std::path::Path> = paths.iter().map(|p| p.as_path()).collect();
    assert_total("databases::read_database", &refs, read_database);
}

/// The other-table renderers: a Metadata time name over every extreme
/// FILETIME as text (in and out of the plausible window, signed, with
/// trailing NULs), the `LastModified` column over every extreme integer,
/// and the suffix strip over empty, bare, multi-byte and very long names.
#[test]
fn database_table_renderers_are_total() {
    let mut texts: Vec<SqliteValue> = Vec::new();
    for &v in EXTREME_I64 {
        texts.push(SqliteValue::Text(v.to_string()));
        texts.push(SqliteValue::Text(format!("{v}\0")));
    }
    for &v in EXTREME_U64 {
        texts.push(SqliteValue::Text(v.to_string()));
    }
    texts.push(SqliteValue::Text("\0".into()));
    texts.push(SqliteValue::Text("9".repeat(100_000)));
    let refs: Vec<&SqliteValue> = texts.iter().collect();
    let name = SqliteValue::Text("time".into());
    assert_total("databases::render_metadata_value", &refs, |v| {
        render_metadata_value(&name, v)
    });

    let ints: Vec<SqliteValue> = EXTREME_I64
        .iter()
        .map(|&v| SqliteValue::Integer(v))
        .collect();
    let refs: Vec<&SqliteValue> = ints.iter().collect();
    assert_total("databases::render_table_cell (LastModified)", &refs, |v| {
        render_table_cell("LastModified", v)
    });

    let long = "_1".repeat(10_000);
    let names = ["", "_", "_1", "\u{1F600}_1", "_1\n", "\n", long.as_str()];
    assert_total(
        "databases::other_table_basename",
        &names,
        other_table_basename,
    );
}
