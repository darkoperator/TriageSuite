//! Loading an XLSX workbook as a loose file (Q14): its first worksheet, or a
//! named one, as text, through the loose-file loader exactly as a CSV; the
//! size cap checked before the workbook is read; a corrupt workbook refused
//! as `invalid`; and the cell-to-text conversion swept for totality.

mod common;

use calamine::{CellErrorType, Data, ExcelDateTime, ExcelDateTimeType, Reader, SheetType, Xlsx};
use common::{analyst, n};
use oxl_engine::{
    columns, conversion_counts, declare_type, load_file, page_view, relation, sources,
    xlsx_cell_text, Case, FileOptions, GridState, PageOptions, SearchState, SqlType, TimeSemantics,
    TypeOrigin, MAX_RELATION_NAME, MAX_XLSX_BYTES, MAX_XLSX_CELLS, MAX_XLSX_EXPANDED_BYTES,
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

fn fresh() -> (oxl_fixtures::TempDir, Case) {
    let d = oxl_fixtures::tempdir().unwrap();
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

fn grid(relation: &str) -> GridState {
    GridState {
        relation: relation.into(),
        chips: Vec::new(),
        search: SearchState::default(),
        hosts: Vec::new(),
        sort: Vec::new(),
        columns: None,
        highlight: Vec::new(),
    }
}

/// The fixture itself, read back through calamine rather than the loader:
/// sheet order, the date cells, the formula's cached value and the boolean
/// are what `xlsx_file` documents. Turns red if the fixture stops writing
/// any of them (the step 3 test only checked the zip signature).
#[test]
fn the_fixture_workbook_holds_what_it_documents() {
    let d = oxl_fixtures::tempdir().unwrap();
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
        ("fw_export_xlsx_log", 3)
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
                    "select count(*) from fw_export_xlsx_log where \"Time\" = '{time}' \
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
            "select count(*) from fw_export_xlsx_log where typeof(\"Time\") = 'VARCHAR' \
             and \"Time__typed\" is not null"
        ),
        3
    );
    let cols = columns(&case, "fw_export_xlsx_log").unwrap();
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
        relation(&case, "fw_export_xlsx_log")
            .unwrap()
            .primary_time
            .as_deref(),
        Some("Time")
    );
    // As the grid shows it: the column is `unknown` (the app's `?tz`
    // badge), so no cell is converted into the display zone, and every
    // cell's text is the workbook's, not a failure.
    let page = page_view(
        &case,
        &grid("fw_export_xlsx_log"),
        1000,
        0,
        &PageOptions {
            zone: "America/New_York".into(),
            rules: Vec::new(),
        },
    )
    .unwrap();
    let t = page.columns.iter().position(|c| c.name == "Time").unwrap();
    assert_eq!(
        (page.columns[t].sql_type, page.columns[t].time_semantics),
        (Some(SqlType::Timestamp), Some(TimeSemantics::Unknown))
    );
    let shown: Vec<(Option<&str>, Option<&str>, bool)> = page
        .cells
        .iter()
        .map(|r| (r[t].text.as_deref(), r[t].display.as_deref(), r[t].failed))
        .collect();
    assert_eq!(shown.len(), 3);
    for (text, display, failed) in shown {
        assert!(text.is_some_and(|t| t.starts_with("2026-01-0")), "{text:?}");
        assert_eq!((display, failed), (None, false), "{text:?}");
    }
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

/// A workbook with a long name keeps each sheet's part in its relation
/// names: the file's part is cut so the name fits `MAX_RELATION_NAME`, and
/// two sheets that differ only at the end stay apart.
#[test]
fn a_long_workbook_name_keeps_its_sheets_apart_within_the_cap() {
    let (d, mut case) = fresh();
    let path = d.path().join(format!("{}.xlsx", "w".repeat(190)));
    let sheets = [
        format!("{}a", "s".repeat(30)),
        format!("{}b", "s".repeat(30)),
    ];
    let mut book = rust_xlsxwriter::Workbook::new();
    for name in &sheets {
        let sheet = book.add_worksheet();
        sheet.set_name(name).unwrap();
        sheet.write_string(0, 0, "Note").unwrap();
        sheet.write_string(1, 0, "a row").unwrap();
    }
    book.save(&path).unwrap();

    let names: Vec<String> = sheets
        .iter()
        .map(|sheet| {
            let r = load_file(
                &mut case,
                &path,
                FileOptions::default(),
                Some(sheet.clone()),
                &analyst(),
            )
            .unwrap();
            r.relations[0].name.clone()
        })
        .collect();
    for (name, sheet) in names.iter().zip(&sheets) {
        assert!(name.len() <= MAX_RELATION_NAME, "{name}");
        assert!(name.ends_with(&format!("_{sheet}")), "{name}");
    }
    assert_ne!(names[0], names[1]);
}

/// A long workbook name that starts with a digit gets a leading `_`; the cut
/// leaves room for it, so the sheet's part still ends the relation name whole.
#[test]
fn a_long_digit_led_workbook_name_keeps_its_whole_sheet_name() {
    let (d, mut case) = fresh();
    let path = d.path().join(format!("2{}.xlsx", "w".repeat(190)));
    let sheet = "sheet_one".to_string();
    let mut book = rust_xlsxwriter::Workbook::new();
    let ws = book.add_worksheet();
    ws.set_name(&sheet).unwrap();
    ws.write_string(0, 0, "Note").unwrap();
    ws.write_string(1, 0, "a row").unwrap();
    book.save(&path).unwrap();

    let r = load_file(
        &mut case,
        &path,
        FileOptions::default(),
        Some(sheet.clone()),
        &analyst(),
    )
    .unwrap();
    let name = &r.relations[0].name;
    assert!(name.len() <= MAX_RELATION_NAME, "{name}");
    assert!(name.starts_with("_2"), "{name}");
    assert!(name.ends_with("_sheet_one"), "{name}");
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
    // Serial 60 of the 1900 system is Excel's phantom 1900-02-29 (Lotus
    // 1-2-3's leap-year bug, kept for compatibility): no such day, so the
    // cell keeps its number. 59 and 61 are the days either side of it, and
    // 60 in the 1904 system is a real day.
    assert_eq!(date(59.0, false), "1900-02-28T00:00:00");
    assert_eq!(date(60.0, false), "60");
    assert_eq!(date(60.5, false), "60.5");
    assert_eq!(date(61.0, false), "1900-03-01T00:00:00");
    assert_eq!(date(60.0, true), "1904-03-01T00:00:00");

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

/// Two sheets of one workbook are two sources: each loads, as a relation
/// named after the file and the sheet; loading either sheet again, by name
/// or as the first sheet, is refused.
#[test]
fn two_sheets_of_one_workbook_both_load() {
    let (d, mut case) = fresh();
    let path = xlsx_file(d.path());
    let first = load_file(&mut case, &path, FileOptions::default(), None, &analyst()).unwrap();
    let other = load_file(
        &mut case,
        &path,
        FileOptions::default(),
        Some("other".into()),
        &analyst(),
    )
    .unwrap();
    assert_eq!(
        (
            first.relations[0].name.as_str(),
            first.relations[0].rows,
            other.relations[0].name.as_str(),
            other.relations[0].rows
        ),
        ("fw_export_xlsx_log", 3, "fw_export_xlsx_other", 1)
    );
    assert_eq!(n(&case, "select count(*) from fw_export_xlsx_log"), 3);
    assert_eq!(n(&case, "select count(*) from fw_export_xlsx_other"), 1);
    for sheet in [Some("log".to_string()), None, Some("other".to_string())] {
        let (c, m) = code(load_file(
            &mut case,
            &path,
            FileOptions::default(),
            sheet.clone(),
            &analyst(),
        ));
        assert_eq!(c, "refused", "{sheet:?}: {m}");
        assert!(m.contains("already in this case"), "{m}");
    }
    assert_eq!(n(&case, "select count(*) from ox.source"), 2);
    // The identity is ox.source's own column, NULL for a CSV.
    load_file(
        &mut case,
        &loose_fw_csv(d.path()),
        FileOptions::default(),
        None,
        &analyst(),
    )
    .unwrap();
    assert_eq!(
        case.scalar_text(
            "select string_agg(coalesce(sheet, '<null>'), ',' order by id) from ox.source"
        )
        .unwrap()
        .as_deref(),
        Some("log,other,<null>")
    );
}

/// A decoy `<sst>` with harmless counts where calamine's XML reader skips
/// it, before the real root whose `uniqueCount` is 2^31: in a comment, a
/// processing instruction and a CDATA section (which XML allows only
/// inside an element, but which the reader skips wherever it is). The
/// pre-flight reads the root as calamine does, so each is refused on the
/// real count.
#[test]
fn a_decoy_shared_string_root_is_not_what_is_checked() {
    let (d, mut case) = fresh();
    let fixture = xlsx_file(d.path());
    let decoy = r#"<sst uniqueCount="0" count="0">"#;
    for (place, wrapped) in [
        ("comment", format!("<!-- {decoy} -->")),
        ("pi", format!("<?decoy {decoy} ?>")),
        ("cdata", format!("<![CDATA[{decoy}]]>")),
    ] {
        let file = format!("decoy_{place}.xlsx");
        let book = d.path().join(&file);
        rewritten(&fixture, &book, "xl/sharedStrings.xml", |xml| {
            with_sst_attr(xml, "uniqueCount", "2147483648").replacen(
                "<sst",
                &format!("{wrapped}<sst"),
                1,
            )
        });
        let (c, m) = code(load_file(
            &mut case,
            &book,
            FileOptions::default(),
            None,
            &analyst(),
        ));
        assert_eq!(c, "invalid", "{place}: {m}");
        assert!(
            m.contains(&file) && m.contains("uniqueCount 2147483648"),
            "{place}: {m}"
        );
        nothing_loaded(&case);
    }
}

/// One cell written over and over (`A1`, `MAX_XLSX_CELLS` + 1 times) spans
/// a single cell, so the span cap never fires; the count of cells read
/// does. Below the cap a repeat replaces the cell before it: of five
/// `A1`s, the last (`7`) is the sheet's one cell.
#[test]
fn a_sheet_repeating_one_cell_past_the_cap_is_refused() {
    let (d, mut case) = fresh();
    let fixture = xlsx_file(d.path());
    let sheet_xml = |out: &mut dyn std::io::Write, repeats: u64, last: &str| {
        out.write_all(
            br#"<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1">"#,
        )
        .unwrap();
        let chunk = br#"<c r="A1"><v>1</v></c>"#.repeat(1000);
        let mut left = repeats - 1;
        while left >= 1000 {
            out.write_all(&chunk).unwrap();
            left -= 1000;
        }
        for _ in 0..left {
            out.write_all(br#"<c r="A1"><v>1</v></c>"#).unwrap();
        }
        out.write_all(format!(r#"<c r="A1"><v>{last}</v></c>"#).as_bytes())
            .unwrap();
        out.write_all(b"</row></sheetData></worksheet>").unwrap();
    };

    let small = d.path().join("repeats.xlsx");
    rewritten_streaming(&fixture, &small, "xl/worksheets/sheet1.xml", |out| {
        sheet_xml(out, 5, "7")
    });
    let r = load_file(&mut case, &small, FileOptions::default(), None, &analyst()).unwrap();
    assert_eq!(r.relations[0].rows, 0, "a lone cell is the header");
    let names: Vec<String> = columns(&case, &r.relations[0].name)
        .unwrap()
        .into_iter()
        .map(|c| c.name)
        .collect();
    assert_eq!(names, ["7"], "the last of the repeats stands");

    let big = d.path().join("repeat_bomb.xlsx");
    rewritten_streaming(&fixture, &big, "xl/worksheets/sheet1.xml", |out| {
        sheet_xml(out, MAX_XLSX_CELLS + 1, "1")
    });
    let (c, m) = code(load_file(
        &mut case,
        &big,
        FileOptions::default(),
        None,
        &analyst(),
    ));
    assert_eq!(c, "invalid", "{m}");
    assert!(
        m.contains("repeat_bomb.xlsx") && m.contains("more than 20000000 cells"),
        "{m}"
    );
    assert_eq!(n(&case, "select count(*) from ox.source"), 1);
}

/// `rewritten`, with the one entry written by `write` as a stream.
fn rewritten_streaming(
    from: &Path,
    to: &Path,
    name: &str,
    write: impl Fn(&mut dyn std::io::Write),
) {
    let mut src = zip::ZipArchive::new(std::fs::File::open(from).unwrap()).unwrap();
    let mut out = zip::ZipWriter::new(std::fs::File::create(to).unwrap());
    let mut seen = false;
    for i in 0..src.len() {
        let mut entry = src.by_index(i).unwrap();
        let entry_name = entry.name().to_string();
        out.start_file(
            entry_name.as_str(),
            zip::write::SimpleFileOptions::default(),
        )
        .unwrap();
        if entry_name == name {
            seen = true;
            write(&mut out);
        } else {
            std::io::copy(&mut entry, &mut out).unwrap();
        }
    }
    out.finish().unwrap();
    assert!(seen, "no {name} in the fixture");
}

/// A workbook rewritten with every entry of the fixture but one: `name`
/// holds `replace(text)` instead. Built with the tests' own zip writer.
fn rewritten(from: &Path, to: &Path, name: &str, replace: impl Fn(&str) -> String) {
    let mut src = zip::ZipArchive::new(std::fs::File::open(from).unwrap()).unwrap();
    let mut out = zip::ZipWriter::new(std::fs::File::create(to).unwrap());
    let mut seen = false;
    for i in 0..src.len() {
        let mut entry = src.by_index(i).unwrap();
        let entry_name = entry.name().to_string();
        let mut text = Vec::new();
        std::io::Read::read_to_end(&mut entry, &mut text).unwrap();
        if entry_name == name {
            seen = true;
            text = replace(std::str::from_utf8(&text).unwrap()).into_bytes();
        }
        out.start_file(entry_name, zip::write::SimpleFileOptions::default())
            .unwrap();
        std::io::Write::write_all(&mut out, &text).unwrap();
    }
    out.finish().unwrap();
    assert!(seen, "no {name} in the fixture");
}

/// The value of the attribute `attr` of the `<sst>` element, replaced.
fn with_sst_attr(xml: &str, attr: &str, value: &str) -> String {
    let at = xml.find(&format!(" {attr}=\"")).expect("the attribute") + attr.len() + 3;
    let end = at + xml[at..].find('"').unwrap();
    format!("{}{value}{}", &xml[..at], &xml[end..])
}

/// calamine reserves room for `uniqueCount` shared strings when it opens a
/// workbook, before any sheet is read: 2^31 of them is 48 GiB the process
/// cannot recover from. A count the shared-strings part's bytes cannot
/// hold, `uniqueCount` or `count`, is refused before calamine opens the
/// workbook; the fixture's own counts load (the other tests).
#[test]
fn a_shared_string_count_past_its_bytes_is_refused_before_reading() {
    let (d, mut case) = fresh();
    let fixture = xlsx_file(d.path());
    for (attr, file) in [("uniqueCount", "unique.xlsx"), ("count", "count.xlsx")] {
        let book = d.path().join(file);
        rewritten(&fixture, &book, "xl/sharedStrings.xml", |xml| {
            with_sst_attr(xml, attr, "2147483648")
        });
        let (c, m) = code(load_file(
            &mut case,
            &book,
            FileOptions::default(),
            None,
            &analyst(),
        ));
        assert_eq!(c, "invalid", "{attr}: {m}");
        assert!(
            m.contains(file) && m.contains(&format!("{attr} 2147483648")),
            "{m}"
        );
        nothing_loaded(&case);
    }
}

/// The zip's headers state each entry's expanded size. Patch both copies
/// (the local header and the central directory) of every entry's to `size`.
fn declare_sizes(path: &Path, size: u32) {
    let mut bytes = std::fs::read(path).unwrap();
    let mut at = 0;
    while let Some(found) = bytes[at..]
        .windows(4)
        .position(|w| w == b"PK\x03\x04" || w == b"PK\x01\x02")
    {
        let start = at + found;
        // The uncompressed size: offset 22 of a local header, 24 of a
        // central-directory header (APPNOTE.TXT 4.3.7 and 4.3.12).
        let field = if bytes[start + 2] == 3 {
            start + 22
        } else {
            start + 24
        };
        bytes[field..field + 4].copy_from_slice(&size.to_le_bytes());
        at = start + 4;
    }
    std::fs::write(path, bytes).unwrap();
}

/// A small archive whose entries declare more expanded bytes than
/// `MAX_XLSX_EXPANDED_BYTES` (1 GiB), one entry alone or two together, is
/// refused on its central directory before anything is decompressed or
/// calamine is called.
#[test]
fn an_entry_declaring_a_huge_size_is_refused_before_reading() {
    assert_eq!(MAX_XLSX_EXPANDED_BYTES, 1 << 30);
    let (d, mut case) = fresh();
    let stored =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    for (file, entries, size, says) in [
        (
            "one.xlsx",
            1,
            0xFFFF_FFFE_u32,
            "xl/e0.xml declares 4294967294 bytes",
        ),
        ("two.xlsx", 2, 0x2800_0000_u32, "declare 1342177280 bytes"),
    ] {
        let book = d.path().join(file);
        let mut out = zip::ZipWriter::new(std::fs::File::create(&book).unwrap());
        for e in 0..entries {
            out.start_file(format!("xl/e{e}.xml"), stored).unwrap();
            std::io::Write::write_all(&mut out, b"<x/>").unwrap();
        }
        out.finish().unwrap();
        declare_sizes(&book, size);
        let (c, m) = code(load_file(
            &mut case,
            &book,
            FileOptions::default(),
            None,
            &analyst(),
        ));
        assert_eq!(c, "invalid", "{file}: {m}");
        assert!(
            m.contains(file) && m.contains(says) && m.contains("1 GiB"),
            "{m}"
        );
        nothing_loaded(&case);
    }
}

/// An entry that declares a few bytes but inflates to more (a zip bomb:
/// 1 GiB and a MiB of zeros deflates to about a megabyte) is refused while
/// it is inflated, before calamine opens the workbook: the zip reader stops
/// at the size the entry declared, which the pre-flight has bounded (and the
/// pre-flight's own count stops at `MAX_XLSX_EXPANDED_BYTES` besides).
#[test]
fn an_entry_inflating_past_its_declared_size_is_refused() {
    let (d, mut case) = fresh();
    let book = d.path().join("bomb.xlsx");
    let mut out = zip::ZipWriter::new(std::fs::File::create(&book).unwrap());
    out.start_file(
        "xl/sharedStrings.xml",
        zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated),
    )
    .unwrap();
    let zeros = vec![0u8; 1 << 20];
    for _ in 0..1025 {
        std::io::Write::write_all(&mut out, &zeros).unwrap();
    }
    out.finish().unwrap();
    assert!(std::fs::metadata(&book).unwrap().len() < 8 << 20);
    // It declares 100 bytes, in both of its headers.
    declare_sizes(&book, 100);
    let (c, m) = code(load_file(
        &mut case,
        &book,
        FileOptions::default(),
        None,
        &analyst(),
    ));
    assert_eq!(c, "invalid", "{m}");
    assert!(
        m.contains("bomb.xlsx") && m.contains("larger than its declared uncompressed size"),
        "{m}"
    );
    nothing_loaded(&case);
}

/// calamine turns a sheet into one dense rectangle from its first used
/// cell to its last: two cells at opposite corners of a sheet are 17
/// billion. A sheet whose cells span more than `MAX_XLSX_CELLS` is refused
/// without that rectangle being built.
#[test]
fn a_sheet_spanning_more_cells_than_the_cap_is_refused() {
    assert_eq!(MAX_XLSX_CELLS, 20_000_000);
    let (d, mut case) = fresh();
    let book = d.path().join("corners.xlsx");
    let mut wb = rust_xlsxwriter::Workbook::new();
    let sheet = wb.add_worksheet();
    sheet.write_string(0, 0, "A").unwrap();
    sheet.write_string(1_048_575, 16_383, "far").unwrap();
    wb.save(&book).unwrap();
    let (c, m) = code(load_file(
        &mut case,
        &book,
        FileOptions::default(),
        None,
        &analyst(),
    ));
    assert_eq!(c, "invalid", "{m}");
    assert!(
        m.contains("corners.xlsx") && m.contains("17179869184 cells"),
        "{m}"
    );
    nothing_loaded(&case);
}

/// A date column holding Excel's phantom 1900-02-29 (serial 60): that cell
/// keeps its number, `60`, and the others their ISO text. DuckDB's sniffer
/// cannot read `60` as a timestamp, so the column is sniffed as text, as a
/// CSV with one such cell would be; typed by the analyst, the other dates
/// convert and the `60` is the one conversion failure.
#[test]
fn excels_phantom_leap_day_keeps_its_number() {
    let (d, mut case) = fresh();
    let book = d.path().join("leap.xlsx");
    let mut wb = rust_xlsxwriter::Workbook::new();
    let date = rust_xlsxwriter::Format::new().set_num_format("yyyy-mm-dd hh:mm:ss");
    let sheet = wb.add_worksheet();
    sheet.write_string(0, 0, "When").unwrap();
    for (row, serial) in [(1, 46_027.25), (2, 60.0), (3, 46_028.5)] {
        sheet
            .write_number_with_format(row, 0, serial, &date)
            .unwrap();
    }
    wb.save(&book).unwrap();
    load_file(&mut case, &book, FileOptions::default(), None, &analyst()).unwrap();
    let texts = case
        .scalar_text("select string_agg(\"When\", '|' order by \"When\") from leap_xlsx_sheet1")
        .unwrap();
    assert_eq!(
        texts.as_deref(),
        Some("2026-01-05T06:00:00|2026-01-06T12:00:00|60")
    );
    let when = columns(&case, "leap_xlsx_sheet1")
        .unwrap()
        .into_iter()
        .find(|c| c.name == "When")
        .unwrap();
    assert_eq!((when.typed_column, when.sql_type), (None, None));

    declare_type(
        &mut case,
        "leap_xlsx_sheet1",
        "When",
        SqlType::Timestamp,
        Some(TimeSemantics::Unknown),
        &analyst(),
    )
    .unwrap();
    assert_eq!(
        n(
            &case,
            "select count(*) from leap_xlsx_sheet1 where \"When__typed\" is not null"
        ),
        2
    );
    let failures: Vec<(String, u64)> = conversion_counts(&case)
        .unwrap()
        .into_iter()
        .map(|c| (c.column, c.failures))
        .collect();
    assert_eq!(failures, [("When".to_string(), 1)]);
}
