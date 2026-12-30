//! Exports of the case record: the timeline as CSV, a workbook of the
//! Timeline, Hosts, Accounts and IOCs sheets, and a Markdown report, each
//! written whole or not at all and never into the case file or evidence;
//! and the history of one target.

mod common;

use common::{analyst, loaded, n};
use oxl_engine::Outcome;
use oxl_engine::{
    edit_entry, evidence, export_report, export_timeline_csv, export_workbook, history,
    load_traces, merged_rows, new_entry, promote_rows, remove_source, row_view, sources,
    upsert_account, upsert_host, upsert_ioc, AccountSpec, Case, EngineError, EntryEdit, HostSpec,
    IocSpec, IocType, MarkState, MergedSource, MAX_TITLE,
};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

const FAILED_LOGON_WS01: &str =
    "select _ox_row from evtxtriage_events where MapDescription = 'Failed logon'";

fn go() -> AtomicBool {
    AtomicBool::new(false)
}

fn partial(path: &Path) -> PathBuf {
    let mut p = path.as_os_str().to_owned();
    p.push(".partial");
    PathBuf::from(p)
}

fn entry(case: &mut Case, title: &str, description: &str, time: Option<&str>) -> i64 {
    let edit = EntryEdit {
        title: Some(title.to_string()),
        description: Some(description.to_string()),
        time: time.map(|t| Some(t.to_string())),
        ..Default::default()
    };
    new_entry(case, &edit, &analyst(), None).unwrap().id
}

/// An entry, a host, an account and an IOC per hostile value of the
/// fixture, each value where its field holds it whole (a title holds 200
/// characters, an IOC value 4,096; the description and notes the rest).
fn hostile_record(case: &mut Case) {
    for (i, v) in oxl_fixtures::hostile_record_values()
        .into_iter()
        .enumerate()
    {
        let title = if v.chars().count() <= MAX_TITLE {
            v.to_string()
        } else {
            format!("long {i}")
        };
        entry(case, &title, v, Some("2026-01-05T10:00:00Z"));
        upsert_host(
            case,
            &HostSpec {
                name: format!("WS{i:02}"),
                note: v.to_string(),
                ..Default::default()
            },
            &analyst(),
            None,
        )
        .and_then(Outcome::applied)
        .unwrap();
        upsert_account(
            case,
            &AccountSpec {
                name: format!("user{i}"),
                domain: Some("acme.local".into()),
                note: v.to_string(),
                ..Default::default()
            },
            &analyst(),
            None,
        )
        .and_then(Outcome::applied)
        .unwrap();
        let value = if v.chars().count() <= oxl_engine::MAX_IOC_VALUE {
            v.to_string()
        } else {
            format!("long-{i}")
        };
        upsert_ioc(
            case,
            &IocSpec {
                id: None,
                ioc_type: IocType::Other,
                value,
                tool: None,
                attack_ids: Vec::new(),
                note: v.to_string(),
            },
            &analyst(),
            None,
        )
        .and_then(Outcome::applied)
        .unwrap();
    }
}

fn read_csv(path: &Path) -> (Vec<String>, Vec<Vec<String>>) {
    let mut r = csv::Reader::from_path(path).unwrap();
    let header = r.headers().unwrap().iter().map(str::to_string).collect();
    let rows = r
        .records()
        .map(|rec| rec.unwrap().iter().map(str::to_string).collect())
        .collect();
    (header, rows)
}

fn at(header: &[String], name: &str) -> usize {
    header
        .iter()
        .position(|h| h == name)
        .unwrap_or_else(|| panic!("no column {name} in {header:?}"))
}

#[test]
fn timeline_csv_has_undated_last() {
    let (d, mut case) = loaded();
    let undated = entry(&mut case, "no time yet", "", None);
    let late = entry(&mut case, "late", "", Some("2026-01-05T10:00:00Z"));
    let early = entry(&mut case, "early", "", Some("2026-01-01T09:00:00Z"));
    let undated_too = entry(&mut case, "also no time", "", None);
    // An entry M made, whose time is its row's and whose evidence is the row.
    let row = n(&case, FAILED_LOGON_WS01);
    let promoted = promote_rows(&mut case, &[row], &analyst(), None).unwrap()[0]
        .entry_id
        .unwrap();
    // Hostile text goes out as the case holds it.
    let values = oxl_fixtures::hostile_record_values();
    let hostile = entry(
        &mut case,
        values[0],
        &format!("{}\nsecond line", values[3]),
        Some("2026-01-03T00:00:00Z"),
    );

    let out = d.path().join("timeline.csv");
    let report = export_timeline_csv(&case, &out, &go()).unwrap();
    assert_eq!(report.rows, 6);
    assert!(!partial(&out).exists());

    let (header, rows) = read_csv(&out);
    let ids: Vec<&str> = rows.iter().map(|r| r[at(&header, "id")].as_str()).collect();
    let promoted_time = rows
        .iter()
        .find(|r| r[at(&header, "id")] == format!("E-{promoted}"))
        .unwrap()[at(&header, "time")]
    .clone();
    // Dated by time (the promoted row's time is its own), undated last by id.
    let mut dated: Vec<(String, String)> = vec![
        ("2026-01-01T09:00:00.000000Z".into(), format!("E-{early}")),
        ("2026-01-03T00:00:00.000000Z".into(), format!("E-{hostile}")),
        ("2026-01-05T10:00:00.000000Z".into(), format!("E-{late}")),
        (promoted_time.clone(), format!("E-{promoted}")),
    ];
    dated.sort();
    let mut expected: Vec<String> = dated.into_iter().map(|(_, id)| id).collect();
    expected.push(format!("E-{undated}"));
    expected.push(format!("E-{undated_too}"));
    assert_eq!(ids, expected);
    assert!(!promoted_time.is_empty());

    let undated_row = &rows[4];
    assert_eq!(undated_row[at(&header, "time")], "");
    assert_eq!(undated_row[at(&header, "time_source")], "");
    assert_eq!(undated_row[at(&header, "needs_time")], "true");
    assert_eq!(rows[0][at(&header, "needs_time")], "false");
    assert_eq!(rows[0][at(&header, "time_source")], "typed");

    let by_id = |id: i64| {
        rows.iter()
            .find(|r| r[at(&header, "id")] == format!("E-{id}"))
            .unwrap()
    };
    // Byte for byte, a formula and a line break included.
    let h = by_id(hostile);
    assert_eq!(h[at(&header, "title")], values[0]);
    assert_eq!(
        h[at(&header, "description")],
        format!("{}\nsecond line", values[3])
    );
    let raw = std::fs::read_to_string(&out).unwrap();
    assert!(raw.contains("\"=HYPERLINK(\"\"http://x\"\")\""), "{raw}");
    // The promoted entry names its evidence row and its host.
    let p = by_id(promoted);
    assert_eq!(p[at(&header, "time_source")], "row");
    assert_eq!(
        p[at(&header, "evidence")],
        format!("evtxtriage_events#{row}")
    );
    assert_eq!(p[at(&header, "hosts")], "WS01");
    assert_eq!(p[at(&header, "evidence_rows")], "1");
}

/// Every `<c>` element's attributes and every `<f>` in a sheet's XML.
fn sheet_cells(xml: &str) -> Vec<&str> {
    xml.match_indices("<c ")
        .map(|(i, _)| {
            let end = xml[i..].find('>').unwrap();
            &xml[i..i + end]
        })
        .collect()
}

fn unxml(text: &str) -> String {
    text.replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

fn zip_text(archive: &mut zip::ZipArchive<std::fs::File>, name: &str) -> String {
    let mut text = String::new();
    archive
        .by_name(name)
        .unwrap_or_else(|e| panic!("{name}: {e}"))
        .read_to_string(&mut text)
        .unwrap();
    text
}

#[test]
fn workbook_cells_are_strings() {
    let d = oxl_fixtures::tempdir().unwrap();
    let mut case = oxl_fixtures::new_case(d.path());
    hostile_record(&mut case);
    let undated = entry(&mut case, "no time yet", "", None);

    let out = d.path().join("record.xlsx");
    let report = export_workbook(&case, &out, &go()).unwrap();
    // Six entries, five of each record.
    assert_eq!(report.rows, 6 + 5 + 5 + 5);
    assert!(!partial(&out).exists());

    let mut archive = zip::ZipArchive::new(std::fs::File::open(&out).unwrap()).unwrap();
    let workbook = zip_text(&mut archive, "xl/workbook.xml");
    let names: Vec<&str> = workbook
        .match_indices("<sheet name=\"")
        .map(|(i, m)| {
            let rest = &workbook[i + m.len()..];
            &rest[..rest.find('"').unwrap()]
        })
        .collect();
    assert_eq!(names, ["Timeline", "Hosts", "Accounts", "IOCs"]);

    let mut cells = 0;
    for sheet in 1..=4 {
        let xml = zip_text(&mut archive, &format!("xl/worksheets/sheet{sheet}.xml"));
        assert!(!xml.contains("<f>") && !xml.contains("<f "), "sheet{sheet}");
        for c in sheet_cells(&xml) {
            assert!(c.contains("t=\"s\""), "sheet{sheet}: {c}");
            cells += 1;
        }
    }
    assert!(cells > 100, "{cells} cells");
    // No formula anywhere in the package, nor a calculation chain.
    for i in 0..archive.len() {
        let name = archive.by_index(i).unwrap().name().to_string();
        assert_ne!(name, "xl/calcChain.xml");
    }

    let shared = unxml(&zip_text(&mut archive, "xl/sharedStrings.xml"));
    for v in oxl_fixtures::hostile_record_values() {
        assert!(shared.contains(&format!(">{v}<")), "{:.80}", v);
    }
    assert!(shared.contains(">=HYPERLINK(\"http://x\")<"));

    // The Timeline sheet's header, then its rows with the undated last.
    let timeline = zip_text(&mut archive, "xl/worksheets/sheet1.xml");
    let rows = timeline.matches("<row ").count();
    assert_eq!(rows, 1 + 6);
    assert!(shared.contains(">needs_time<"));
    assert!(shared.contains(&format!(">E-{undated}<")));
}

/// The pipes that delimit a table row's cells: those no backslash escapes.
fn bare_pipes(line: &str) -> usize {
    let b = line.as_bytes();
    (0..b.len())
        .filter(|&i| b[i] == b'|' && (i == 0 || b[i - 1] != b'\\'))
        .count()
}

#[test]
fn report_escapes_case_text() {
    let d = oxl_fixtures::tempdir().unwrap();
    let mut case = Case::create(
        &d.path().join("t.case.duckdb"),
        "Case <b>one</b> | *two* [x](y) `z` _w_ \\",
        &analyst(),
    )
    .unwrap();
    hostile_record(&mut case);
    // Every invisible formatting character the report shows as an escape.
    let invisible: Vec<char> = (0x200B..=0x200F)
        .chain(0x202A..=0x202E)
        .chain(0x2066..=0x2069)
        .chain([0xFEFF])
        .map(|c| char::from_u32(c).unwrap())
        .collect();
    let hidden: String = invisible.iter().map(|c| format!("{c}x")).collect();
    entry(&mut case, "hidden", &hidden, Some("2026-01-06T00:00:00Z"));
    let undated = entry(&mut case, "no time yet", "first\r\nsecond\nthird", None);

    let out = d.path().join("report.md");
    export_report(&case, &out, &go()).unwrap();
    assert!(!partial(&out).exists());
    let md = std::fs::read_to_string(&out).unwrap();

    // The title, the case's name escaped, the export time.
    let mut lines = md.lines();
    assert_eq!(lines.next(), Some("# Case record"));
    assert!(
        md.contains("Case: Case \\<b\\>one\\</b\\> \\| \\*two\\* \\[x\\](y) \\`z\\` \\_w\\_ \\\\")
    );
    assert!(md.contains("\nExported: "), "{md:.400}");

    // Each section in order, each a table.
    let at = |heading: &str| md.find(heading).unwrap_or_else(|| panic!("{heading}"));
    assert!(at("## Timeline") < at("## Hosts"));
    assert!(at("## Hosts") < at("## Accounts"));
    assert!(at("## Accounts") < at("## IOCs"));

    // Every hostile value, escaped as S11 says, appears; none raw.
    let values = oxl_fixtures::hostile_record_values();
    // A URL cannot autolink: every `://` in a value is defanged.
    assert!(md.contains("=HYPERLINK(\"http[:]//x\")"), "{md:.400}");
    assert!(!md.contains("://"));
    assert!(md.contains("\\<img src=x onerror=1\\>"));
    // No `<` or `>` but escaped ones: no tag can open.
    let unescaped = md.replace("\\\\", "").replace("\\<", "").replace("\\>", "");
    assert!(!unescaped.contains('<') && !unescaped.contains('>'));
    // A bidi override or an invisible character is shown, never applied.
    assert!(md.contains("invoice\\u{202E}fdp.exe"));
    let shown: String = invisible
        .iter()
        .map(|&c| format!("\\u{{{:04X}}}x", u32::from(c)))
        .collect();
    assert!(md.contains(&shown), "{shown}");
    assert!(shown.starts_with("\\u{200B}x") && shown.ends_with("\\u{FEFF}x"));
    for c in &invisible {
        assert!(
            !md.contains(*c),
            "U+{:04X} raw in the report",
            u32::from(*c)
        );
    }
    assert!(md.contains(values[3]));
    assert!(md.contains("a \\| b \\`c\\` d"));
    assert!(!md.contains("a | b"));
    // Line breaks in a description become spaces: one line per row.
    assert!(md.contains("first second third"));

    // Every table row has as many cells as its header.
    let mut tables = 0;
    let mut widths: Option<usize> = None;
    for line in md.lines() {
        if line.starts_with('|') {
            let pipes = bare_pipes(line);
            match widths {
                None => {
                    widths = Some(pipes);
                    tables += 1;
                }
                Some(w) => assert_eq!(pipes, w, "{line:.200}"),
            }
        } else {
            widths = None;
        }
    }
    assert_eq!(tables, 4);

    // The undated entry is the Timeline table's last row.
    let timeline = &md[at("## Timeline")..at("## Hosts")];
    let last = timeline.lines().rfind(|l| l.starts_with('|')).unwrap();
    assert!(last.starts_with(&format!("| E-{undated} |")), "{last}");
}

#[test]
fn exports_refuse_the_case_and_evidence_paths() {
    let (d, case) = loaded();
    let root = PathBuf::from(&sources(&case).unwrap()[0].path);
    let evidence = root
        .join("Processed-WS01-20260101000000")
        .join("EventLogs")
        .join("evtx.csv");
    let before = std::fs::read(&evidence).unwrap();
    let mut wal = case.path().as_os_str().to_owned();
    wal.push(".wal");
    let targets = [
        case.path().to_path_buf(),
        PathBuf::from(wal),
        evidence.clone(),
        root.join("record.out"),
        root.join("duckdb").join("..").join("record.out"),
    ];
    type Export = fn(&Case, &Path, &AtomicBool) -> oxl_engine::Result<oxl_engine::ExportReport>;
    let exports: [(&str, Export); 3] = [
        ("csv", export_timeline_csv),
        ("workbook", export_workbook),
        ("report", export_report),
    ];
    for (what, export) in exports {
        for path in &targets {
            let err = export(&case, path, &go()).unwrap_err();
            assert!(
                matches!(err, EngineError::Refused(_)),
                "{what} {path:?}: {err}"
            );
            assert!(!partial(path).exists(), "{what} {path:?}");
        }
        // Cancelled: nothing written, what was at the path left as it was.
        let out = d.path().join(format!("{what}.out"));
        std::fs::write(&out, "an earlier export\n").unwrap();
        let err = export(&case, &out, &AtomicBool::new(true)).unwrap_err();
        assert!(
            matches!(&err, EngineError::Invalid(m) if m.contains("cancelled")),
            "{what}: {err}"
        );
        assert!(!partial(&out).exists(), "{what}");
        assert_eq!(
            std::fs::read_to_string(&out).unwrap(),
            "an earlier export\n"
        );
        // An existing partial file is not this export's: left as it is.
        std::fs::write(partial(&out), "not this export's\n").unwrap();
        let err = export(&case, &out, &go()).unwrap_err();
        assert!(
            matches!(&err, EngineError::Invalid(m) if m.contains("already exists")),
            "{what}: {err}"
        );
        assert_eq!(
            std::fs::read_to_string(partial(&out)).unwrap(),
            "not this export's\n"
        );
        std::fs::remove_file(partial(&out)).unwrap();
        // And beside the case, it writes.
        export(&case, &out, &go()).unwrap();
        assert_ne!(std::fs::read(&out).unwrap(), b"an earlier export\n");
    }
    assert!(!root.join("record.out").exists());
    assert_eq!(std::fs::read(&evidence).unwrap(), before);
}

#[test]
fn history_of_one_entry() {
    let d = oxl_fixtures::tempdir().unwrap();
    let mut case = oxl_fixtures::new_case(d.path());
    let one = entry(&mut case, "one", "", None);
    let two = entry(&mut case, "two", "", None);
    let edit = EntryEdit {
        title: Some("one, edited".into()),
        ..Default::default()
    };
    edit_entry(&mut case, one, &edit, &analyst(), None)
        .and_then(Outcome::applied)
        .unwrap();
    // A host record with the same id as the entry, which its history must
    // not list.
    let host = upsert_host(
        &mut case,
        &HostSpec {
            name: "WS01".into(),
            ..Default::default()
        },
        &analyst(),
        None,
    )
    .and_then(Outcome::applied)
    .unwrap();
    assert_eq!(host.id, one);

    let id = one.to_string();
    let rows = history(&case, Some("entry"), Some(&id), 50, 0).unwrap();
    let actions: Vec<(&str, &str)> = rows
        .items
        .iter()
        .map(|r| (r.target_id.as_str(), r.action.as_str()))
        .collect();
    assert_eq!(
        actions,
        [(id.as_str(), "entry_edit"), (id.as_str(), "entry_create")]
    );
    assert!(!rows.truncated);
    // Paged like every listing.
    let first = history(&case, Some("entry"), Some(&id), 1, 0).unwrap();
    assert_eq!(first.items.len(), 1);
    assert!(first.truncated);
    assert_eq!(first.items[0].action, "entry_edit");
    let second = history(&case, Some("entry"), Some(&id), 1, 1).unwrap();
    assert_eq!(second.items[0].action, "entry_create");
    assert!(!second.truncated);

    let other = history(&case, Some("entry"), Some(&two.to_string()), 50, 0).unwrap();
    assert_eq!(other.items.len(), 1);
    assert_eq!(other.items[0].target_id, two.to_string());
    let host_rows = history(&case, Some("host"), Some(&id), 50, 0).unwrap();
    assert!(host_rows.items.iter().all(|r| r.target_kind == "host"));
    assert_eq!(host_rows.items.len(), 1);
    // An id the history does not name lists nothing.
    assert!(history(&case, Some("entry"), Some("99"), 50, 0)
        .unwrap()
        .items
        .is_empty());
    // A hostile id is a bound value, matched as text.
    assert!(history(&case, Some("entry"), Some("1' OR '1'='1"), 50, 0)
        .unwrap()
        .items
        .is_empty());

    // An id means nothing without its kind; an over-long one is refused.
    let err = history(&case, None, Some(&id), 50, 0).unwrap_err();
    assert_eq!(err.code(), "invalid", "{err}");
    let long = "1".repeat(1_001);
    let err = history(&case, Some("entry"), Some(&long), 50, 0).unwrap_err();
    assert_eq!(err.code(), "invalid", "{err}");
    // Unfiltered, as before.
    assert_eq!(
        history(&case, Some("entry"), None, 50, 0)
            .unwrap()
            .items
            .len(),
        3
    );
}

/// Each export reads the case in one read transaction: a second connection
/// that commits between two of its reads (once the timeline is read, before
/// its evidence and the records) changes nothing the export writes. Without
/// the transaction the new evidence row and host record would be read.
#[test]
fn an_export_is_one_snapshot() {
    type Paused = fn(
        &Case,
        &Path,
        &AtomicBool,
        &mut dyn FnMut(),
    ) -> oxl_engine::Result<oxl_engine::ExportReport>;
    let exports: [(&str, Paused); 3] = [
        ("csv", oxl_engine::export_timeline_csv_paused),
        ("workbook", oxl_engine::export_workbook_paused),
        ("report", oxl_engine::export_report_paused),
    ];
    for (what, export) in exports {
        let (d, mut case) = loaded();
        let target = entry(&mut case, "target", "", Some("2026-01-05T10:00:00Z"));
        let row = n(&case, FAILED_LOGON_WS01);
        let mut other = case.try_clone().unwrap();
        let mut committed = false;
        let mut pause = || {
            oxl_engine::attach_rows(&mut other, target, &[row], &analyst(), None)
                .and_then(Outcome::applied)
                .unwrap();
            upsert_host(
                &mut other,
                &HostSpec {
                    name: "SRV77".into(),
                    ..Default::default()
                },
                &analyst(),
                None,
            )
            .and_then(Outcome::applied)
            .unwrap();
            committed = true;
        };
        let during = d.path().join(format!("during.{what}"));
        let rows = export(&case, &during, &go(), &mut pause).unwrap().rows;
        assert!(committed, "{what}: the pause ran");
        // The commit is visible to the next read outside the export.
        let after = d.path().join(format!("after.{what}"));
        let rows_after = export(&case, &after, &go(), &mut || {}).unwrap().rows;

        match what {
            "csv" => {
                let (header, during) = read_csv(&during);
                let (_, after) = read_csv(&after);
                assert_eq!(during[0][at(&header, "evidence")], "", "{what}");
                assert_eq!(during[0][at(&header, "evidence_rows")], "0", "{what}");
                assert_eq!(
                    after[0][at(&header, "evidence")],
                    format!("evtxtriage_events#{row}")
                );
                assert_eq!(rows, rows_after);
            }
            "workbook" => {
                let shared = |path: &Path| {
                    let mut z = zip::ZipArchive::new(std::fs::File::open(path).unwrap()).unwrap();
                    unxml(&zip_text(&mut z, "xl/sharedStrings.xml"))
                };
                assert!(!shared(&during).contains(">SRV77<"), "{what}");
                assert!(!shared(&during).contains("evtxtriage_events#"), "{what}");
                assert!(shared(&after).contains(">SRV77<"));
                assert!(shared(&after).contains(&format!(">evtxtriage_events#{row}<")));
                // SRV77, and WS01, which attaching its row created (S7).
                assert_eq!(rows + 2, rows_after, "{what}: two more hosts");
            }
            _ => {
                let during = std::fs::read_to_string(&during).unwrap();
                let after = std::fs::read_to_string(&after).unwrap();
                assert!(!during.contains("SRV77"), "{what}");
                assert!(!during.contains("evtxtriage\\_events#"), "{what}");
                assert!(after.contains("SRV77"));
                assert!(after.contains(&format!("evtxtriage\\_events#{row}")));
                // SRV77, and WS01, which attaching its row created (S7).
                assert_eq!(rows + 2, rows_after, "{what}: two more hosts");
            }
        }
    }
}

/// Each export reads the cancel flag while it reads an entry's evidence,
/// not only between pages: cancelled at the first evidence row it reads,
/// it reads no other, and writes nothing.
#[test]
fn an_export_is_cancelled_inside_the_evidence_loop() {
    type Hooked = fn(
        &Case,
        &Path,
        &AtomicBool,
        &mut dyn FnMut(),
    ) -> oxl_engine::Result<oxl_engine::ExportReport>;
    let exports: [(&str, Hooked); 3] = [
        ("csv", oxl_engine::export_timeline_csv_on_evidence),
        ("workbook", oxl_engine::export_workbook_on_evidence),
        ("report", oxl_engine::export_report_on_evidence),
    ];
    for (what, export) in exports {
        let (d, mut case) = loaded();
        let id = entry(&mut case, "target", "", Some("2026-01-05T10:00:00Z"));
        let rows: Vec<i64> = (0..3)
            .map(|k| {
                n(
                    &case,
                    &format!(
                        "select _ox_row from evtxtriage_events order by _ox_row limit 1 offset {k}"
                    ),
                )
            })
            .collect();
        oxl_engine::attach_rows(&mut case, id, &rows, &analyst(), None)
            .and_then(Outcome::applied)
            .unwrap();
        let out = d.path().join(format!("cancelled.{what}"));
        let cancel = AtomicBool::new(false);
        let mut read = 0;
        let err = export(&case, &out, &cancel, &mut || {
            read += 1;
            cancel.store(true, std::sync::atomic::Ordering::Relaxed);
        })
        .unwrap_err();
        assert!(
            matches!(&err, EngineError::Invalid(m) if m.contains("cancelled")),
            "{what}: {err}"
        );
        assert_eq!(read, 1, "{what}: no evidence row is read after the cancel");
        assert!(!out.exists(), "{what}");
        assert!(!partial(&out).exists(), "{what}");
        // Not cancelled, the hook sees every evidence row once.
        let mut read = 0;
        export(&case, &out, &go(), &mut || read += 1).unwrap();
        assert_eq!(read, 3, "{what}");
    }
}

/// Found in step 4's walkthrough: reading each entry's evidence with its own
/// statement made the record exports of 1,002 entries take ~1.7 s, against
/// ~0.4 s when step 3 read a page of entries' evidence at once. A page of
/// entries now has its evidence read in statements of `MAX_LIMIT` rows,
/// whichever entries they belong to: here 1,008 rows for the first page
/// (one entry's run of 9 crossing the first statement's end) and 2 for the
/// second, so 3 statements, and the file as written entry by entry.
#[test]
fn a_page_of_entries_has_its_evidence_read_together() {
    let d = oxl_fixtures::tempdir().unwrap();
    let names: Vec<String> = (0..1_010).map(|i| format!(r"ACME\user{i}")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let run = oxl_fixtures::ws01_user_names_run(&d.path().join("run"), &names);
    let mut case = oxl_fixtures::new_case(d.path());
    oxl_engine::load_run(&mut case, &run, &analyst()).unwrap();
    let first = n(&case, "select min(_ox_row) from evtxtriage_events");
    let promoted: Vec<i64> = (first..first + 1_002).collect();
    let extra: Vec<i64> = (first + 1_002..first + 1_010).collect();
    let outcomes = promote_rows(&mut case, &promoted, &analyst(), None).unwrap();
    let mut evidence_of = std::collections::HashMap::new();
    for o in &outcomes {
        assert!(o.created, "{o:?}");
        evidence_of.insert(o.entry_id.unwrap(), vec![o.row_id]);
    }
    let list = |case: &Case| -> Vec<oxl_engine::Entry> {
        let q = oxl_engine::EntryQuery::default();
        let mut all = oxl_engine::entries(case, &q, oxl_engine::MAX_LIMIT, 0)
            .unwrap()
            .items;
        let more = oxl_engine::entries(case, &q, oxl_engine::MAX_LIMIT, 1_000).unwrap();
        assert!(!more.truncated);
        all.extend(more.items);
        all
    };
    let target = list(&case)[995].id;
    oxl_engine::attach_rows(&mut case, target, &extra, &analyst(), None)
        .and_then(Outcome::applied)
        .unwrap();
    evidence_of.get_mut(&target).unwrap().extend(&extra);
    entry(&mut case, "bare", "", None);

    let listed = list(&case);
    assert_eq!(listed.len(), 1_003);
    assert_eq!(listed[995].id, target, "the long run crosses row 1,000");
    let mut expected = csv::Writer::from_writer(Vec::new());
    expected.write_record(TIMELINE_HEADER).unwrap();
    for e in &listed {
        let evidence: Vec<String> = evidence_of
            .get(&e.id)
            .map(|rows| {
                rows.iter()
                    .map(|r| format!("evtxtriage_events#{r}"))
                    .collect()
            })
            .unwrap_or_default();
        expected
            .write_record(timeline_record(e, &evidence))
            .unwrap();
    }
    let expected = expected.into_inner().unwrap();

    let out = d.path().join("timeline.csv");
    oxl_engine::take_evidence_statements();
    let mut read = 0;
    let report =
        oxl_engine::export_timeline_csv_on_evidence(&case, &out, &go(), &mut || read += 1).unwrap();
    let statements = oxl_engine::take_evidence_statements();
    assert_eq!(report.rows, 1_003);
    assert_eq!(read, 1_010, "every evidence row is read once");
    assert_eq!(statements, 3, "evidence statements for 1,003 entries");
    assert!(
        std::fs::read(&out).unwrap() == expected,
        "the export differs from the entries written one by one"
    );
}

/// The Timeline CSV's header, as `export_timeline_csv` writes it.
const TIMELINE_HEADER: [&str; 18] = [
    "id",
    "time",
    "time_source",
    "needs_time",
    "title",
    "description",
    "tactic",
    "technique_ids",
    "status",
    "hosts",
    "evidence_rows",
    "evidence",
    "created_by",
    "created_at",
    "modified_by",
    "modified_at",
    "reviewed_by",
    "agent_added",
];

/// The CSV record `export_timeline_csv` writes for entry `e` with
/// `evidence`, written out here field by field, so that a change to how an
/// export reads evidence cannot also change what it writes.
fn timeline_record(e: &oxl_engine::Entry, evidence: &[String]) -> Vec<String> {
    let opt = |v: &Option<String>| v.clone().unwrap_or_default();
    vec![
        format!("E-{}", e.id),
        opt(&e.time),
        opt(&e.time_source),
        e.needs_time.to_string(),
        e.title.clone(),
        e.description.clone(),
        opt(&e.tactic),
        e.technique_ids.join("; "),
        e.status.as_str().to_string(),
        e.hosts.join("; "),
        e.evidence_rows.to_string(),
        evidence.join("; "),
        e.created_by.clone(),
        e.created_at.clone(),
        e.modified_by.clone(),
        e.modified_at.clone(),
        opt(&e.reviewed_by),
        e.agent_added.to_string(),
    ]
}

/// Evidence is read a page of `MAX_LIMIT` rows at a time: an entry holding
/// 2,500 rows never has them read in one statement, and the file is the one
/// the whole-page read wrote, byte for byte. Reading a page of entries'
/// evidence in one unbounded statement (as step 3 did) reads 2,502 rows at
/// once and turns this red.
#[test]
fn a_timeline_export_reads_evidence_a_page_at_a_time() {
    let d = oxl_fixtures::tempdir().unwrap();
    let names: Vec<String> = (0..2_500).map(|i| format!(r"ACME\user{i}")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let run = oxl_fixtures::ws01_user_names_run(&d.path().join("run"), &names);
    let mut case = oxl_fixtures::new_case(d.path());
    oxl_engine::load_run(&mut case, &run, &analyst()).unwrap();
    let first = n(&case, "select min(_ox_row) from evtxtriage_events");
    let last = n(&case, "select max(_ox_row) from evtxtriage_events");
    assert_eq!(last - first + 1, 2_500, "the rows' ids are one run");
    let rows: Vec<i64> = (first..=last).collect();

    let big = entry(&mut case, "big", "", Some("2026-01-05T10:00:00Z"));
    let small = entry(&mut case, "small", "", Some("2026-01-04T10:00:00Z"));
    let bare = entry(&mut case, "bare", "", None);
    oxl_engine::attach_rows(&mut case, big, &rows, &analyst(), None)
        .and_then(Outcome::applied)
        .unwrap();
    oxl_engine::attach_rows(&mut case, small, &rows[..2], &analyst(), None)
        .and_then(Outcome::applied)
        .unwrap();

    let refs = |ids: &[i64]| -> Vec<String> {
        ids.iter()
            .map(|r| format!("evtxtriage_events#{r}"))
            .collect()
    };
    let listed = oxl_engine::entries(
        &case,
        &oxl_engine::EntryQuery::default(),
        oxl_engine::MAX_LIMIT,
        0,
    )
    .unwrap()
    .items;
    assert_eq!(
        listed.iter().map(|e| e.id).collect::<Vec<_>>(),
        [small, big, bare]
    );
    let mut expected = csv::Writer::from_writer(Vec::new());
    expected
        .write_record([
            "id",
            "time",
            "time_source",
            "needs_time",
            "title",
            "description",
            "tactic",
            "technique_ids",
            "status",
            "hosts",
            "evidence_rows",
            "evidence",
            "created_by",
            "created_at",
            "modified_by",
            "modified_at",
            "reviewed_by",
            "agent_added",
        ])
        .unwrap();
    for e in &listed {
        let evidence = match e.id {
            id if id == big => refs(&rows),
            id if id == small => refs(&rows[..2]),
            _ => Vec::new(),
        };
        expected
            .write_record(timeline_record(e, &evidence))
            .unwrap();
    }
    let expected = expected.into_inner().unwrap();

    let out = d.path().join("timeline.csv");
    oxl_engine::take_largest_evidence_read();
    let mut read = 0;
    let report =
        oxl_engine::export_timeline_csv_on_evidence(&case, &out, &go(), &mut || read += 1).unwrap();
    let largest = oxl_engine::take_largest_evidence_read();
    assert_eq!(report.rows, 3);
    assert_eq!(read, 2_502, "every evidence row is read once");
    assert!(
        largest <= u64::from(oxl_engine::MAX_LIMIT),
        "one evidence read returned {largest} rows, past a page of {}",
        oxl_engine::MAX_LIMIT
    );
    assert_eq!(
        largest,
        u64::from(oxl_engine::MAX_LIMIT),
        "the big entry is read in full pages"
    );
    let written = std::fs::read(&out).unwrap();
    assert!(
        written == expected,
        "the export differs:\n{}",
        String::from_utf8_lossy(&written)
            .lines()
            .zip(String::from_utf8_lossy(&expected).lines())
            .filter(|(a, b)| a != b)
            .map(|(a, b)| format!("written  {:.200}\nexpected {:.200}", a, b))
            .collect::<Vec<_>>()
            .join("\n")
    );
}

/// However long its text, what is cut of a trace's row says that only the
/// time ties it: in the lists, the entry M makes and the exports, which the
/// row itself does not go with. Red when the summary is cut with its `link`.
#[test]
fn a_time_only_row_says_so_wherever_its_summary_is_cut() {
    let d = oxl_fixtures::tempdir().unwrap();
    let mut case = oxl_fixtures::new_case(d.path());
    let texts = [200, 189, 188, 5000].map(|n| "é".repeat(n));
    let long_link = "x".repeat(5000);
    let mut cells: Vec<(&str, &str)> = texts.iter().map(|t| (t.as_str(), "time_only")).collect();
    cells.extend([
        (texts[0].as_str(), "exact"),
        (texts[0].as_str(), ""),
        ("", "time_only"),
        (texts[0].as_str(), long_link.as_str()),
    ]);
    let rows = cells.iter().enumerate().map(|(i, (summary, link))| {
        serde_json::json!({
            "id": format!("a{i}"), "host": "WS01", "summary": summary, "link": link,
            "time_utc": format!("2026-01-05T10:00:{i:02}.0000000Z"),
        })
    });
    let rows = [vec![], rows.collect(), vec![], vec![]];
    let folder = oxl_fixtures::trace_of_rows(d.path(), "WS01-1", "WS01", rows);
    let report = load_traces(&mut case, &folder, &analyst()).unwrap();
    let source = report.loaded[0].report.source_id;

    let within = |max: usize, (text, link): &(&str, &str)| -> String {
        let link: String = link.chars().take(32).collect();
        if text.is_empty() || link.is_empty() {
            return format!("{text}{link}").chars().take(max).collect();
        }
        let room = max - 3 - link.chars().count();
        let text: String = text.chars().take(room).collect();
        format!("{text} · {link}")
    };
    let summaries: Vec<String> = cells.iter().map(|c| within(300, c)).collect();
    let titles: Vec<String> = cells.iter().map(|c| within(MAX_TITLE, c)).collect();
    assert!(titles[0].ends_with(" · time_only") && titles[4].ends_with(" · exact"));
    assert_eq!(titles[0].chars().count(), MAX_TITLE);

    let first = n(&case, "SELECT min(_ox_row) FROM trace_actions");
    let ids: Vec<i64> = (first..).take(cells.len()).collect();
    let entries = promote_rows(&mut case, &ids, &analyst(), None).unwrap();
    let marked = MergedSource::Marked {
        marks: vec![MarkState::Malicious],
    };
    let merged = merged_rows(&case, &marked, 100, 0).unwrap();
    let merged: Vec<&String> = merged.items.iter().map(|r| &r.summary).collect();
    assert_eq!(merged, summaries.iter().collect::<Vec<_>>());
    for (row, summary) in ids.iter().zip(&summaries) {
        let view = row_view(&case, *row, "UTC").unwrap();
        assert_eq!(view.summary.as_ref(), Some(summary));
    }
    let attached = |case: &Case| -> Vec<String> {
        let of = |o: &oxl_engine::PromoteOutcome| {
            let mut list = evidence(case, o.entry_id.unwrap(), 10, 0).unwrap();
            list.items.remove(0).summary
        };
        entries.iter().map(of).collect()
    };
    assert_eq!(attached(&case), summaries);

    let out = d.path().join("timeline.csv");
    export_timeline_csv(&case, &out, &go()).unwrap();
    let (header, rows) = read_csv(&out);
    let title = at(&header, "title");
    let exported: Vec<&String> = rows.iter().map(|r| &r[title]).collect();
    assert_eq!(exported, titles.iter().collect::<Vec<_>>());

    // From the snapshot, once the trace is gone.
    remove_source(&mut case, source, true, &analyst()).unwrap();
    assert_eq!(attached(&case), summaries);
}
