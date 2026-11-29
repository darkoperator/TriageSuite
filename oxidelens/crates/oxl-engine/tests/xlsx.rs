//! Loading an XLSX workbook as a loose file (Q14): its first worksheet, or a
//! named one, as text, through the loose-file loader exactly as a CSV; the
//! size cap checked before the workbook is read; a corrupt workbook refused
//! as `invalid`; and the cell-to-text conversion swept for totality.

mod common;

use calamine::{CellErrorType, Data, ExcelDateTime, ExcelDateTimeType, Reader, SheetType, Xlsx};
use common::{analyst, n};
use oxl_engine::{
    columns, load_file, relation, sources, xlsx_cell_text, Case, FileOptions, TimeSemantics,
    TypeOrigin, MAX_XLSX_BYTES,
};
use oxl_fixtures::{loose_fw_csv, new_case, xlsx_file};
use std::collections::BTreeSet;
use std::path::Path;
use triage_testkit::boundary::{assert_total, assert_total2};

fn code<T>(result: oxl_engine::Result<T>) -> (&'static str, String) {
    match result {
        Ok(_) => ("ok", String::new()),
        Err(e) => (e.code(), e.to_string()),
    }
}

fn fresh() -> (tempfile::TempDir, Case) {
    let d = tempfile::tempdir().unwrap();
    let case = new_case(d.path());
    (d, case)
}

/// The names in `dir`, so a test can see that a load left nothing behind.
fn listing(dir: &Path) -> BTreeSet<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect()
}

/// What a load may add to the case's directory: the case's own log.
fn only_case_files(before: &BTreeSet<String>, after: &BTreeSet<String>) {
    let added: Vec<&String> = after
        .difference(before)
        .filter(|name| !name.starts_with("t.case.duckdb"))
        .collect();
    assert!(added.is_empty(), "left behind: {added:?}");
}

fn nothing_loaded(case: &Case) {
    assert_eq!(n(case, "select count(*) from ox.source"), 0);
    assert_eq!(n(case, "select count(*) from ox.history"), 0);
    assert_eq!(n(case, "select count(*) from ox.relation"), 0);
    assert_eq!(
        n(
            case,
            "select count(*) from duckdb_schemas() where schema_name like 'src_%'"
        ),
        0
    );
}

/// The fixture itself, read back through calamine rather than the loader:
/// sheet order, the date cells, the formula's cached value and the boolean
/// are what `xlsx_file` documents. Turns red if the fixture stops writing
/// any of them (the step 3 test only checked the zip signature).
#[test]
fn the_fixture_workbook_holds_what_it_documents() {
    let d = tempfile::tempdir().unwrap();
    let mut book: Xlsx<_> = calamine::open_workbook(xlsx_file(d.path())).unwrap();
    let sheets: Vec<(String, SheetType)> = book
        .sheets_metadata()
        .iter()
        .map(|s| (s.name.clone(), s.typ))
        .collect();
    assert_eq!(
        sheets,
        [
            ("log".to_string(), SheetType::WorkSheet),
            ("other".to_string(), SheetType::WorkSheet)
        ]
    );
    let log = book.worksheet_range("log").unwrap();
    assert_eq!(log.get_size(), (4, 3));
    let header: Vec<&Data> = log.rows().next().unwrap().iter().collect();
    assert_eq!(
        header,
        [
            &Data::String("Time".into()),
            &Data::String("Action".into()),
            &Data::String("Src".into())
        ]
    );
    for row in 1..4 {
        match log.get((row, 0)) {
            Some(Data::DateTime(dt)) => assert!(dt.is_datetime(), "row {row}: {dt:?}"),
            other => panic!("row {row}: not a date cell: {other:?}"),
        }
    }
    assert_eq!(log.get((2, 1)), Some(&Data::String("deny".into())));
    assert_eq!(log.get((3, 1)), Some(&Data::Bool(true)));
    assert_eq!(log.get((3, 2)), Some(&Data::String("198.51.100.9".into())));
    let formulas = book.worksheet_formula("log").unwrap();
    assert_eq!(
        formulas.get_value((2, 1)).map(String::as_str),
        Some("LOWER(\"DENY\")")
    );
    let other = book.worksheet_range("other").unwrap();
    assert_eq!(
        other.get((1, 0)),
        Some(&Data::String("not the first sheet".into()))
    );
}

/// The first sheet becomes three rows of text: each date ISO 8601 with no
/// zone (so its column is catalogued `unknown`, shown `?tz`, and sniffed as
/// a timestamp like a CSV's), the formula its cached value, the boolean
/// `TRUE`. The workbook is the source; no temporary file is left beside the
/// case and the workbook is unchanged.
#[test]
fn xlsx_loads_its_first_sheet_as_text() {
    let (d, mut case) = fresh();
    let path = xlsx_file(d.path());
    let bytes = std::fs::read(&path).unwrap();
    let before = listing(d.path());
    let r = load_file(&mut case, &path, FileOptions::default(), None, &analyst()).unwrap();
    assert_eq!(
        (r.relations[0].name.as_str(), r.relations[0].rows),
        ("fw_export_xlsx", 3)
    );
    for (time, action, src) in [
        ("2026-01-05T02:14:00", "allow", "203.0.113.7"),
        ("2026-01-04T23:41:00", "deny", "203.0.113.7"),
        ("2026-01-05T02:20:00", "TRUE", "198.51.100.9"),
    ] {
        assert_eq!(
            n(
                &case,
                &format!(
                    "select count(*) from fw_export_xlsx where \"Time\" = '{time}' \
                     and \"Action\" = '{action}' and \"Src\" = '{src}'"
                )
            ),
            1,
            "{time} {action} {src}"
        );
    }
    assert_eq!(
        n(
            &case,
            "select count(*) from fw_export_xlsx where typeof(\"Time\") = 'VARCHAR' \
             and \"Time__typed\" is not null"
        ),
        3
    );
    let cols = columns(&case, "fw_export_xlsx").unwrap();
    let time = cols.iter().find(|c| c.name == "Time").unwrap();
    assert_eq!(
        (
            time.typed_column.as_deref(),
            time.time_semantics,
            time.origin
        ),
        (
            Some("Time__typed"),
            Some(TimeSemantics::Unknown),
            Some(TypeOrigin::Sniffed)
        )
    );
    assert_eq!(
        relation(&case, "fw_export_xlsx")
            .unwrap()
            .primary_time
            .as_deref(),
        Some("Time")
    );
    let src = sources(&case).unwrap();
    assert_eq!(src.len(), 1);
    assert_eq!(src[0].kind, "file");
    assert!(src[0].path.ends_with("fw_export.xlsx"), "{}", src[0].path);
    // The history row names the sheet the rows came from.
    assert_eq!(
        case.scalar_text(
            "select after_json->>'sheet' from ox.history where action = 'source_load'"
        )
        .unwrap()
        .as_deref(),
        Some("log")
    );
    assert_eq!(std::fs::read(&path).unwrap(), bytes, "the workbook changed");
    only_case_files(&before, &listing(d.path()));
}

/// `sheet` picks another worksheet; one the workbook does not have is
/// `not_found`, naming the sheets it does; a sheet asked of a CSV is
/// `invalid`.
#[test]
fn a_named_sheet_loads_that_sheet() {
    let (d, mut case) = fresh();
    let path = xlsx_file(d.path());
    let r = load_file(
        &mut case,
        &path,
        FileOptions::default(),
        Some("other".into()),
        &analyst(),
    )
    .unwrap();
    assert_eq!(r.relations[0].rows, 1);
    assert_eq!(
        case.scalar_text(&format!("select \"Note\" from {}", r.relations[0].name))
            .unwrap()
            .as_deref(),
        Some("not the first sheet")
    );
    assert_eq!(
        case.scalar_text(
            "select after_json->>'sheet' from ox.history where action = 'source_load'"
        )
        .unwrap()
        .as_deref(),
        Some("other")
    );

    let (d2, mut other) = fresh();
    let path2 = xlsx_file(d2.path());
    let (c, m) = code(load_file(
        &mut other,
        &path2,
        FileOptions::default(),
        Some("missing".into()),
        &analyst(),
    ));
    assert_eq!(c, "not_found", "{m}");
    assert!(
        m.contains("missing") && m.contains("log") && m.contains("other"),
        "{m}"
    );
    nothing_loaded(&other);

    let (c, m) = code(load_file(
        &mut other,
        &loose_fw_csv(d2.path()),
        FileOptions::default(),
        Some("log".into()),
        &analyst(),
    ));
    assert_eq!(c, "invalid", "{m}");
    nothing_loaded(&other);
    drop(d);
}

/// A file over `MAX_XLSX_BYTES` (200 MiB) is refused on its size alone: it
/// holds no workbook, and the refusal names the cap, not a zip error. A file
/// of exactly the cap is read (and refused as the zeros it is).
#[test]
fn an_oversized_xlsx_is_refused_before_reading() {
    assert_eq!(MAX_XLSX_BYTES, 200 * 1024 * 1024);
    let (d, mut case) = fresh();
    let huge = d.path().join("huge.xlsx");
    let f = std::fs::File::create(&huge).unwrap();
    f.set_len(MAX_XLSX_BYTES + 1).unwrap();
    drop(f);
    let (c, m) = code(load_file(
        &mut case,
        &huge,
        FileOptions::default(),
        None,
        &analyst(),
    ));
    assert_eq!(c, "invalid", "{m}");
    assert!(m.contains("huge.xlsx") && m.contains("200 MiB"), "{m}");
    nothing_loaded(&case);

    let at_cap = d.path().join("at_cap.xlsx");
    let f = std::fs::File::create(&at_cap).unwrap();
    f.set_len(MAX_XLSX_BYTES).unwrap();
    drop(f);
    let (c, m) = code(load_file(
        &mut case,
        &at_cap,
        FileOptions::default(),
        None,
        &analyst(),
    ));
    assert_eq!(c, "invalid", "{m}");
    assert!(!m.contains("200 MiB") && m.contains("workbook"), "{m}");
    std::fs::remove_file(&huge).unwrap();
    std::fs::remove_file(&at_cap).unwrap();
}

/// Truncated bytes, and a zip that holds no workbook, are each `invalid`
/// naming the file, with nothing of the load left in the case or beside it.
#[test]
fn a_corrupt_xlsx_is_invalid_not_a_panic() {
    let (d, mut case) = fresh();
    let whole = std::fs::read(xlsx_file(d.path())).unwrap();
    let truncated = d.path().join("truncated.xlsx");
    std::fs::write(&truncated, &whole[..whole.len() / 2]).unwrap();

    let not_a_book = d.path().join("not_a_book.xlsx");
    {
        let mut zip = zip::ZipWriter::new(std::fs::File::create(&not_a_book).unwrap());
        zip.start_file("hello.txt", zip::write::SimpleFileOptions::default())
            .unwrap();
        std::io::Write::write_all(&mut zip, b"not a workbook").unwrap();
        zip.finish().unwrap();
    }
    let before = listing(d.path());
    for (path, name) in [
        (&truncated, "truncated.xlsx"),
        (&not_a_book, "not_a_book.xlsx"),
    ] {
        let (c, m) = code(load_file(
            &mut case,
            path,
            FileOptions::default(),
            None,
            &analyst(),
        ));
        assert_eq!(c, "invalid", "{name}: {m}");
        assert!(m.contains(name) && m.contains("workbook"), "{m}");
        nothing_loaded(&case);
    }
    only_case_files(&before, &listing(d.path()));
}

/// A load refused after the workbook was converted (its relation name is
/// taken) removes the temporary text it read, and leaves the case as it was.
#[test]
fn a_refused_xlsx_load_leaves_no_temporary_file() {
    let (d, mut case) = fresh();
    let csv = loose_fw_csv(d.path());
    let named = || FileOptions {
        name: Some("fw".into()),
        host: None,
    };
    load_file(&mut case, &csv, named(), None, &analyst()).unwrap();
    let path = xlsx_file(d.path());
    let before = listing(d.path());
    let (c, m) = code(load_file(&mut case, &path, named(), None, &analyst()));
    assert_eq!(c, "refused", "{m}");
    assert_eq!(n(&case, "select count(*) from ox.source"), 1);
    only_case_files(&before, &listing(d.path()));
}

/// The f64 values that break arithmetic on a cell's number: both infinities,
/// NaN, the extremes and the smallest magnitudes, both zeros, and the edges
/// of Excel's date range (serial 60 is the 1900 leap-year bug's 29 Feb,
/// 2958465 is 9999-12-31, 2958466 is past it).
const EXTREME_F64: &[f64] = &[
    f64::NAN,
    f64::INFINITY,
    f64::NEG_INFINITY,
    f64::MAX,
    f64::MIN,
    f64::MIN_POSITIVE,
    -f64::MIN_POSITIVE,
    5e-324,
    -5e-324,
    f64::EPSILON,
    0.0,
    -0.0,
    -1.0,
    -0.5,
    0.5,
    59.0,
    60.0,
    61.0,
    1e15,
    9_007_199_254_740_993.0,
    i64::MAX as f64,
    i64::MIN as f64,
    u64::MAX as f64,
    2_957_003.999_999_9,
    2_958_465.999_999_9,
    2_958_466.0,
    1e300,
];

/// Every cell kind turns into text for any value its number can hold: a
/// float, a date in either epoch and a duration, swept over `EXTREME_F64`;
/// then the pinned texts of Q14 for each kind.
#[test]
fn the_cell_text_conversion_is_total() {
    assert_total("load::xlsx::xlsx_cell_text(Float)", EXTREME_F64, |v| {
        xlsx_cell_text(&Data::Float(v))
    });
    assert_total2(
        "load::xlsx::xlsx_cell_text(DateTime)",
        EXTREME_F64,
        &[false, true],
        |v, is_1904| {
            xlsx_cell_text(&Data::DateTime(ExcelDateTime::new(
                v,
                ExcelDateTimeType::DateTime,
                is_1904,
            )))
        },
    );
    assert_total2(
        "load::xlsx::xlsx_cell_text(TimeDelta)",
        EXTREME_F64,
        &[false, true],
        |v, is_1904| {
            xlsx_cell_text(&Data::DateTime(ExcelDateTime::new(
                v,
                ExcelDateTimeType::TimeDelta,
                is_1904,
            )))
        },
    );
    assert_total(
        "load::xlsx::xlsx_cell_text(Int)",
        triage_testkit::boundary::EXTREME_I64,
        |v| xlsx_cell_text(&Data::Int(v)),
    );

    // Every finite number's text reads back as the same number, in the
    // fewest digits that do (Rust's shortest round-trip digits, in either
    // form, so never more significant digits than `{:e}` writes).
    for &v in EXTREME_F64.iter().filter(|v| v.is_finite()) {
        let text = xlsx_cell_text(&Data::Float(v));
        assert_eq!(text.parse::<f64>().unwrap().to_bits(), v.to_bits(), "{v:?}");
        assert!(
            text == format!("{v}") || text == format!("{v:e}"),
            "{v:?}: {text}"
        );
    }
    // Plain decimal from 1e-7 up to 1e21, exponent form outside: a port
    // number stays `50000`, never `5e4`.
    let plain = |v: f64| xlsx_cell_text(&Data::Float(v));
    assert_eq!(
        [
            plain(50_000.0),
            plain(1e20),
            plain(1e-7),
            plain(9.9e-8),
            plain(-1e21)
        ],
        [
            "50000",
            "100000000000000000000",
            "0.0000001",
            "9.9e-8",
            "-1e21"
        ]
    );
    let float = |v: f64| xlsx_cell_text(&Data::Float(v));
    assert_eq!(
        [
            float(3.0),
            float(0.1),
            float(-2.5),
            float(1e21),
            float(1.5e-10)
        ],
        ["3", "0.1", "-2.5", "1e21", "1.5e-10"]
    );
    assert_eq!(
        [
            float(f64::NAN),
            float(f64::INFINITY),
            float(f64::NEG_INFINITY)
        ],
        ["NaN", "inf", "-inf"]
    );
    assert_eq!(xlsx_cell_text(&Data::Int(-42)), "-42");

    let date = |v: f64, is_1904: bool| {
        xlsx_cell_text(&Data::DateTime(ExcelDateTime::new(
            v,
            ExcelDateTimeType::DateTime,
            is_1904,
        )))
    };
    // 46027 is 2026-01-05 in the 1900 system (Excel's own serial for it).
    assert_eq!(date(46_027.0, false), "2026-01-05T00:00:00");
    assert_eq!(date(46_027.5, false), "2026-01-05T12:00:00");
    assert_eq!(
        date(46_027.0 + 0.25 / 86_400.0, false),
        "2026-01-05T00:00:00.250"
    );
    // The 1904 system counts 1462 days fewer for the same day.
    assert_eq!(date(46_027.0 - 1_462.0, true), "2026-01-05T00:00:00");
    assert_eq!(date(2_958_465.0, false), "9999-12-31T00:00:00");
    // A serial below 1 is a time of day with no date (a `hh:mm` cell).
    assert_eq!(date(0.5, false), "12:00:00");
    assert_eq!(date(0.0, true), "00:00:00");
    // Outside Excel's range a date is not clamped to an edge it never held:
    // the cell keeps its number.
    assert_eq!(date(2_958_466.0, false), "2958466");
    assert_eq!(date(-1.0, false), "-1");
    assert_eq!(date(f64::NAN, false), "NaN");

    let duration = |v: f64| {
        xlsx_cell_text(&Data::DateTime(ExcelDateTime::new(
            v,
            ExcelDateTimeType::TimeDelta,
            false,
        )))
    };
    assert_eq!(duration(1.5), "PT36H0M0S");
    assert_eq!(duration(-(90.5 / 86_400.0)), "-PT0H1M30.500S");
    assert_eq!(duration(f64::INFINITY), "inf");

    assert_eq!(
        [
            xlsx_cell_text(&Data::Bool(true)),
            xlsx_cell_text(&Data::Bool(false))
        ],
        ["TRUE", "FALSE"]
    );
    // The error literals of ECMA-376 Part 1, 18.17.4 (`#DIV/0!`, `#N/A`,
    // `#NAME?`, `#NULL!`, `#NUM!`, `#REF!`, `#VALUE!`) and Excel's `#DATA!`
    // (calamine's `GettingData`), each after `#ERR:` without its own `#`.
    let errors: Vec<String> = [
        CellErrorType::Div0,
        CellErrorType::NA,
        CellErrorType::Name,
        CellErrorType::Null,
        CellErrorType::Num,
        CellErrorType::Ref,
        CellErrorType::Value,
        CellErrorType::GettingData,
    ]
    .into_iter()
    .map(|e| xlsx_cell_text(&Data::Error(e)))
    .collect();
    assert_eq!(
        errors,
        [
            "#ERR:DIV/0!",
            "#ERR:N/A",
            "#ERR:NAME?",
            "#ERR:NULL!",
            "#ERR:NUM!",
            "#ERR:REF!",
            "#ERR:VALUE!",
            "#ERR:DATA!"
        ]
    );
    assert_eq!(xlsx_cell_text(&Data::Empty), "");
    assert_eq!(xlsx_cell_text(&Data::String("a,\"b\"".into())), "a,\"b\"");
    assert_eq!(
        xlsx_cell_text(&Data::DateTimeIso("2026-01-05T02:14:00".into())),
        "2026-01-05T02:14:00"
    );
    assert_eq!(xlsx_cell_text(&Data::DurationIso("PT1H".into())), "PT1H");
}
