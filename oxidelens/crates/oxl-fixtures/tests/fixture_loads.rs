//! The fixtures are only useful if the suite's own view renderer accepts
//! them: every later task loads them through `render_sql`.

use std::path::Path;
use triage_core::output::duckdb::inventory::{Inventory, Status};
use triage_core::output::duckdb::render::render_sql;

fn inventory(root: &Path) -> Inventory {
    let text = std::fs::read_to_string(root.join("duckdb").join("datasets.json")).unwrap();
    let mut inv: Inventory = serde_json::from_str(&text).unwrap();
    for dataset in &inv.datasets {
        for file in &dataset.files {
            assert!(
                file.path.is_relative(),
                "{} is stored absolute",
                file.path.display()
            );
        }
    }
    inv.out_root = root.to_path_buf();
    inv
}

fn count(conn: &duckdb::Connection, sql: &str) -> i64 {
    conn.query_row(sql, [], |r| r.get(0)).unwrap()
}

fn views(root: &Path) -> duckdb::Connection {
    let conn = duckdb::Connection::open_in_memory().unwrap();
    conn.execute_batch(&render_sql(&inventory(root))).unwrap();
    conn
}

#[test]
fn the_two_host_fixture_renders_views_duckdb_accepts() {
    let d = oxl_fixtures::tempdir().unwrap();
    let root = oxl_fixtures::two_hosts(d.path());
    let inv = inventory(&root);
    assert_eq!(
        (inv.run_id.as_str(), inv.status),
        ("20260101000000-aaaa", Status::Ok)
    );

    let conn = views(&root);
    assert_eq!(count(&conn, "select count(*) from evtxtriage_events"), 11);
    assert_eq!(count(&conn, "select count(*) from petriage_timeline"), 5);
    assert_eq!(
        count(&conn, "select count(*) from ext_hayabusa_csv_timeline"),
        5
    );

    // The declared types reach the typed view; the bad cell stays visible as text.
    assert_eq!(
        count(
            &conn,
            "select count(*) from evtxtriage_events \
             where TimeCreated is null and TimeCreated__text is not null"
        ),
        1
    );
    assert_eq!(
        count(
            &conn,
            "select count(*) from evtxtriage_events where EventId > 4000"
        ),
        6
    );
    assert_eq!(
        count(&conn, "select sum(RunCount) from petriage_timeline"),
        427
    );
    assert_eq!(
        count(
            &conn,
            "select count(distinct _triage_host) from evtxtriage_events"
        ),
        2
    );
    assert_eq!(
        count(
            &conn,
            "select count(*) from evtxtriage_events where _triage_host = 'WS01'"
        ),
        8
    );
}

#[test]
fn the_rerun_has_five_ws01_prefetch_rows() {
    let d = oxl_fixtures::tempdir().unwrap();
    let root = oxl_fixtures::rerun_ws01_prefetch(d.path());
    let inv = inventory(&root);
    assert_eq!(inv.run_id, "20260102000000-bbbb");
    assert_eq!(inv.datasets.len(), 1);
    let conn = views(&root);
    assert_eq!(count(&conn, "select count(*) from petriage_timeline"), 5);
    assert_eq!(
        count(
            &conn,
            "select count(*) from petriage_timeline where ExecutableName = 'PSEXESVC.EXE'"
        ),
        1
    );
}

#[test]
fn the_empty_dataset_has_a_header_and_no_rows() {
    let d = oxl_fixtures::tempdir().unwrap();
    let root = oxl_fixtures::empty_dataset(d.path());
    assert_eq!(inventory(&root).run_id, "20260103000000-cccc");
    let conn = views(&root);
    assert_eq!(count(&conn, "select count(*) from rbtriage_main"), 0);
}

#[test]
fn the_fixtures_coexist_in_one_directory() {
    let d = oxl_fixtures::tempdir().unwrap();
    let a = oxl_fixtures::two_hosts(d.path());
    let b = oxl_fixtures::rerun_ws01_prefetch(d.path());
    let c = oxl_fixtures::empty_dataset(d.path());
    let f = oxl_fixtures::loose_fw_csv(d.path());
    assert!(a != b && b != c && a != c);
    assert_eq!(
        std::fs::read_to_string(&f).unwrap().lines().count(),
        4,
        "fw.csv is a header and three rows"
    );
    let case = oxl_fixtures::new_case(d.path());
    assert_eq!(case.info().unwrap().name, "T");
}

/// A logon row: `EventId`, `Computer`, `PayloadData1`, `PayloadData2`,
/// `RemoteHost`.
type Logon = (i64, String, String, Option<String>, Option<String>);

/// The logon rows of `two_hosts_logons` are WS01's, in `Security`, with the
/// account in `PayloadData1` and the logon type in `PayloadData2`; the rest
/// of the run is `two_hosts`'s, which itself is unchanged.
#[test]
fn the_logons_run_adds_three_security_rows_to_ws01() {
    let d = oxl_fixtures::tempdir().unwrap();
    let plain = views(&oxl_fixtures::two_hosts(&d.path().join("a")));
    let root = oxl_fixtures::two_hosts_logons(&d.path().join("b"));
    assert_eq!(inventory(&root).run_id, "20260101000000-aaaa");
    let conn = views(&root);
    assert_eq!(count(&plain, "select count(*) from evtxtriage_events"), 11);
    assert_eq!(count(&conn, "select count(*) from evtxtriage_events"), 14);
    assert_eq!(
        count(
            &conn,
            "select count(*) from evtxtriage_events where _triage_host = 'WS01'"
        ),
        11
    );
    for table in ["petriage_timeline", "ext_hayabusa_csv_timeline"] {
        let sql = format!("select count(*) from {table}");
        assert_eq!(count(&conn, &sql), count(&plain, &sql), "{table}");
    }
    let logons: Vec<Logon> = conn
        .prepare(
            "select EventId, Computer, PayloadData1, PayloadData2, RemoteHost \
             from evtxtriage_events where PayloadData2 is not null \
             order by TimeCreated",
        )
        .unwrap()
        .query_map([], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(
        logons,
        [
            (
                4624,
                "WS01".to_string(),
                r"Target: ACME\jdoe".to_string(),
                Some("LogonType 10".to_string()),
                Some("203.0.113.7".to_string())
            ),
            (
                4625,
                "WS01".to_string(),
                r"Target: ACME\jdoe".to_string(),
                Some("LogonType 3".to_string()),
                None
            ),
            (
                4624,
                "WS01".to_string(),
                "Target: -".to_string(),
                Some("LogonType 3".to_string()),
                None
            ),
        ]
    );
    assert_eq!(
        count(
            &conn,
            "select count(*) from evtxtriage_events \
             where Channel = 'Security' and _triage_host = 'WS01' and PayloadData2 is not null"
        ),
        3
    );
}

/// A row that differs between two files: its line number, and each cell
/// that differs as (column, before, after).
type ChangedRow<'a> = (usize, Vec<(&'a str, &'a str, &'a str)>);

/// The later WS01 event run holds WS01's eight rows, one of them with its
/// `MapDescription` changed: seven rows match `two_hosts`'s exactly.
#[test]
fn the_event_rerun_changes_one_ws01_row() {
    let d = oxl_fixtures::tempdir().unwrap();
    let root = oxl_fixtures::rerun_ws01_events(d.path());
    let inv = inventory(&root);
    assert_eq!(inv.run_id, "20260108000000-gggg");
    assert_eq!(inv.datasets.len(), 1);
    let conn = views(&root);
    assert_eq!(count(&conn, "select count(*) from evtxtriage_events"), 8);
    assert_eq!(
        count(
            &conn,
            "select count(*) from evtxtriage_events where _triage_host <> 'WS01'"
        ),
        0
    );
    // The files themselves, compared whole: same header, same rows in the
    // same order, and one row that differs in one cell, its MapDescription.
    let old = oxl_fixtures::two_hosts(&d.path().join("old"));
    let read = |root: &Path, folder: &str| -> Vec<String> {
        std::fs::read_to_string(root.join(folder).join("EventLogs").join("evtx.csv"))
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect()
    };
    let before = read(&old, "Processed-WS01-20260101000000");
    let after = read(&root, "Processed-WS01-20260108000000");
    assert_eq!(after.len(), before.len());
    assert_eq!(after[0], before[0], "the header changed");
    let header: Vec<&str> = before[0].split(',').collect();
    let changed: Vec<ChangedRow> = before
        .iter()
        .zip(&after)
        .enumerate()
        .skip(1)
        .filter(|(_, (b, a))| b != a)
        .map(|(at, (b, a))| {
            let (b, a): (Vec<&str>, Vec<&str>) = (b.split(',').collect(), a.split(',').collect());
            assert_eq!(a.len(), b.len(), "row {at} changed its cell count");
            let cells = header
                .iter()
                .zip(b.iter().zip(&a))
                .filter(|(_, (b, a))| b != a)
                .map(|(name, (b, a))| (*name, *b, *a))
                .collect();
            (at, cells)
        })
        .collect();
    assert_eq!(changed.len(), 1, "{changed:?}");
    assert_eq!(
        changed[0].1,
        [(
            "MapDescription",
            "Process creation",
            "Process creation (edited)"
        )]
    );
    assert!(before[changed[0].0].contains(",rclone.exe,"));
}

/// What the event rerun changed reaches the loaded view: `MapDescription`
/// reads `Process creation (edited)` on rclone's row, and on no other.
/// The file comparison above cannot see a view that misreads the column.
#[test]
fn the_loaded_view_shows_the_edited_map_description() {
    let d = oxl_fixtures::tempdir().unwrap();
    let conn = views(&oxl_fixtures::rerun_ws01_events(d.path()));
    let edited: Vec<(String, String)> = conn
        .prepare(
            "select _triage_host, PayloadData1 from evtxtriage_events              where MapDescription = 'Process creation (edited)'",
        )
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(edited, [("WS01".to_string(), "rclone.exe".to_string())]);
    assert_eq!(
        count(
            &conn,
            "select count(*) from evtxtriage_events where MapDescription = 'Process creation'"
        ),
        count(
            &views(&oxl_fixtures::two_hosts(&d.path().join("old"))),
            "select count(*) from evtxtriage_events              where MapDescription = 'Process creation' and _triage_host = 'WS01'"
        ) - 1
    );
}

#[test]
fn the_untimed_file_has_a_zoneless_time_and_a_blank_one() {
    let d = oxl_fixtures::tempdir().unwrap();
    let path = oxl_fixtures::untimed_file(d.path());
    assert_eq!(path.file_name().unwrap(), "notes.csv");
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        "When,What\n2026-01-05 10:00:00,disk wiped\n,blank\n"
    );
}

#[test]
fn the_hostile_values_cover_review_focus_3() {
    let values = oxl_fixtures::hostile_record_values();
    for needle in [
        "=HYPERLINK(\"http://x\")",
        "<img src=x onerror=1>",
        "\u{202E}",
        "|",
        "`",
    ] {
        assert!(
            values.iter().any(|v| v.contains(needle)),
            "no value holds {needle:?}"
        );
    }
    assert!(values.iter().any(|v| v.chars().count() == 5_000));
}

/// Every row of `sql`, each column as text joined by `|`.
fn rows(conn: &duckdb::Connection, sql: &str) -> Vec<String> {
    let mut stmt = conn.prepare(sql).unwrap();
    stmt.query_map([], |row| {
        (0..row.as_ref().column_count())
            .map(|i| {
                row.get::<_, Option<String>>(i)
                    .map(|v| v.unwrap_or_else(|| "NULL".into()))
            })
            .collect::<Result<Vec<_>, _>>()
            .map(|cells| cells.join("|"))
    })
    .unwrap()
    .collect::<Result<_, _>>()
    .unwrap()
}

/// The facts `attention_run`'s doc comment states, read back with plain SQL
/// over the suite's own views: every gap of 24 h or more per host and
/// channel, each channel's span, the record gaps per host and file, the
/// conversion failures, the inventory notes and the manifest's tools. A
/// changed row that adds or moves a finding turns this red.
#[test]
fn the_attention_run_holds_exactly_the_findings_it_documents() {
    let d = oxl_fixtures::tempdir().unwrap();
    let root = oxl_fixtures::attention_run(d.path());
    let inv = inventory(&root);
    assert_eq!(inv.run_id, "20260120000000-nnnn");
    let conn = views(&root);
    assert_eq!(
        rows(
            &conn,
            "SELECT _triage_host, Channel, CAST(count(*) AS VARCHAR), \
                    CAST(min(TimeCreated) AS VARCHAR), CAST(max(TimeCreated) AS VARCHAR) \
             FROM evtxtriage_events GROUP BY ALL ORDER BY 1, 2"
        ),
        [
            "SRV01|Security|10|2026-01-04 00:00:00|2026-01-04 09:00:00",
            "WS01|Application|12|2025-10-01 00:00:00|2026-01-04 00:00:00",
            "WS01|Microsoft-Windows-Sysmon/Operational|12|2025-12-01 00:00:00|2026-01-04 23:00:00",
            "WS01|Security|12|2026-01-01 00:00:00|2026-01-05 00:00:00",
            "WS01|System|12|2025-12-01 00:00:00|2026-01-05 00:00:00",
        ]
    );
    // Every gap of 24 h or more, per host and channel.
    assert_eq!(
        rows(
            &conn,
            "SELECT host, Channel, CAST(prev AS VARCHAR), CAST(t AS VARCHAR) FROM ( \
               SELECT _triage_host AS host, Channel, TimeCreated AS t, \
                      lag(TimeCreated) OVER (PARTITION BY _triage_host, Channel \
                                             ORDER BY TimeCreated) AS prev \
               FROM evtxtriage_events) \
             WHERE t - prev >= INTERVAL 24 HOUR ORDER BY 1, 2, 3"
        ),
        [
            "WS01|Application|2025-10-01 00:00:00|2026-01-01 06:00:00",
            "WS01|Application|2026-01-02 00:00:00|2026-01-03 02:00:00",
            "WS01|Microsoft-Windows-Sysmon/Operational|2025-12-01 00:00:00|2026-01-01 00:00:00",
            "WS01|Microsoft-Windows-Sysmon/Operational|2026-01-02 00:00:00|2026-01-03 02:00:00",
            "WS01|Security|2026-01-02 00:00:00|2026-01-03 02:00:00",
            "WS01|Security|2026-01-03 06:00:00|2026-01-04 12:00:00",
            "WS01|System|2025-12-01 00:00:00|2026-01-01 00:00:00",
            "WS01|System|2026-01-02 00:00:00|2026-01-03 02:00:00",
        ]
    );
    // Events strictly inside each of those gaps, from the other two of
    // Security, System and Sysmon on the same host: only Security's 30 h.
    assert_eq!(
        rows(
            &conn,
            "WITH e AS (SELECT _triage_host AS host, Channel, TimeCreated AS t \
                        FROM evtxtriage_events \
                        WHERE Channel IN ('Security', 'System', \
                                          'Microsoft-Windows-Sysmon/Operational')), \
                  g AS (SELECT host, Channel, prev, t FROM ( \
                          SELECT host, Channel, t, \
                                 lag(t) OVER (PARTITION BY host, Channel ORDER BY t) AS prev \
                          FROM e) \
                        WHERE t - prev >= INTERVAL 24 HOUR) \
             SELECT g.Channel, CAST(g.prev AS VARCHAR), e.Channel, CAST(e.t AS VARCHAR) \
             FROM g JOIN e ON e.host = g.host AND e.Channel <> g.Channel \
                          AND e.t > g.prev AND e.t < g.t \
             ORDER BY 1, 2, 3, 4"
        ),
        [
            "Security|2026-01-03 06:00:00|Microsoft-Windows-Sysmon/Operational|2026-01-03 12:00:00",
            "Security|2026-01-03 06:00:00|Microsoft-Windows-Sysmon/Operational|2026-01-04 00:00:00",
            "Security|2026-01-03 06:00:00|Microsoft-Windows-Sysmon/Operational|2026-01-04 10:00:00",
            "Security|2026-01-03 06:00:00|System|2026-01-03 18:00:00",
            "Security|2026-01-03 06:00:00|System|2026-01-04 06:00:00",
        ]
    );
    // No event of any channel inside the aligned gap.
    assert_eq!(
        count(
            &conn,
            "SELECT count(*) FROM evtxtriage_events WHERE _triage_host = 'WS01' \
             AND TimeCreated > TIMESTAMP '2026-01-02 00:00:00' \
             AND TimeCreated < TIMESTAMP '2026-01-03 02:00:00'"
        ),
        0
    );
    // Record gaps per host and file; by file alone, SRV01's records 1-10
    // fill WS01's.
    let gaps = |partition: &str| {
        rows(
            &conn,
            &format!(
                "SELECT host, SourceFile, CAST(prev AS VARCHAR), CAST(id AS VARCHAR) FROM ( \
                   SELECT _triage_host AS host, SourceFile, EventRecordId AS id, \
                          lag(EventRecordId) OVER (PARTITION BY {partition} \
                                                   ORDER BY EventRecordId) AS prev \
                   FROM evtxtriage_events) WHERE id - prev > 1 ORDER BY 1, 2"
            ),
        )
    };
    assert_eq!(
        gaps("_triage_host, SourceFile"),
        [r"WS01|C:\Windows\System32\winevt\Logs\Security.evtx|4|8"]
    );
    assert!(gaps("SourceFile").is_empty());
    assert_eq!(
        rows(
            &conn,
            "SELECT CAST(TimeCreated AS VARCHAR) FROM evtxtriage_events \
             WHERE EventId IN (1102, 104, 1100)"
        ),
        ["2026-01-03 02:33:20"]
    );
    // The only cells whose text does not convert.
    let mut failed = Vec::new();
    for dataset in &inv.datasets {
        for (column, typed) in &dataset.effective_types {
            let n = count(
                &conn,
                &format!(
                    "SELECT count(*) FROM {} WHERE \"{column}\" IS NULL \
                     AND coalesce(\"{}\", '') <> ''",
                    dataset.view, typed.text_column
                ),
            );
            if n > 0 {
                failed.push(format!("{}.{column}={n}", dataset.view));
            }
        }
    }
    assert_eq!(failed, ["mftriage_mft.Created0x10=3"]);
    assert_eq!(
        (inv.warnings.len(), inv.dropped_overrides.len()),
        (1, 1),
        "one warning and one dropped override"
    );
    // The manifest's tools, as the loader stores the file's text.
    let manifest: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(root.join("run_manifest.json")).unwrap())
            .unwrap();
    let tools: Vec<String> = manifest["hosts"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|h| {
            h["tools"].as_array().unwrap().iter().map(move |t| {
                format!(
                    "{} {} records={} failed={} error={}",
                    h["host"].as_str().unwrap(),
                    t["tool"].as_str().unwrap(),
                    t["records"],
                    t["failed"],
                    t.get("error").map_or("-".to_string(), |e| e.to_string())
                )
            })
        })
        .collect();
    assert_eq!(
        tools,
        [
            "WS01 EvtxTriage records=48 failed=0 error=-",
            "WS01 MFTriage records=4 failed=0 error=-",
            "WS01 PETriage records=0 failed=0 error=\"exit 5\"",
            "WS01 SrumETriage records=0 failed=0 error=-",
            "SRV01 EvtxTriage records=10 failed=0 error=-",
        ]
    );
}

/// `hayabusa_stacks_run`'s rows feed each Takajo stack; the successful
/// logons keep 2 rows of 4 under Takajo's default filter.
#[test]
fn the_hayabusa_stacks_run_feeds_every_stack() {
    let d = oxl_fixtures::tempdir().unwrap();
    let root = oxl_fixtures::hayabusa_stacks_run(d.path());
    assert_eq!(inventory(&root).run_id, "20260121000000-pppp");
    let conn = views(&root);
    assert_eq!(
        rows(
            &conn,
            "SELECT _triage_host, CAST(count(*) AS VARCHAR), \
                    trim(regexp_extract(Details, 'Proc: ([^¦]*)', 1)) \
             FROM ext_hayabusa_csv_timeline WHERE EventID IN ('1', '4688') \
             GROUP BY ALL ORDER BY 1, 2 DESC, 3"
        ),
        [
            r"SRV01|1|C:\Windows\PSEXESVC.exe",
            r"WS01|2|C:\Users\svc_backup\svch0st.exe",
            r"WS01|1|C:\Users\svc_backup\stage\rclone.exe",
            r"WS01|1|C:\Windows\System32\cmd.exe",
        ]
    );
    let logons = |filter: &str| {
        rows(
            &conn,
            &format!(
                "SELECT host, CAST(count(*) AS VARCHAR), u, t FROM ( \
                   SELECT _triage_host AS host, \
                          trim(regexp_extract(Details, 'TgtUser: ([^¦]*)', 1)) AS u, \
                          trim(regexp_extract(Details, 'Type: ([^¦]*)', 1)) AS t \
                   FROM ext_hayabusa_csv_timeline WHERE EventID = '4624') \
                 WHERE true {filter} GROUP BY ALL ORDER BY 1, 3"
            ),
        )
    };
    assert_eq!(
        logons(""),
        [
            "SRV01|2|svc_backup|3",
            "WS01|1|SYSTEM|0",
            "WS01|1|WS01$|3",
            "WS01|1|svc_backup|10"
        ]
    );
    assert_eq!(
        logons("AND u NOT IN ('SYSTEM', 'ANONYMOUS LOGON') AND u NOT LIKE '%$'"),
        ["SRV01|2|svc_backup|3", "WS01|1|svc_backup|10"]
    );
    for (event, key) in [
        ("7045", "Svc"),
        ("4625", "TgtUser"),
        ("4698", "Name"),
        ("22", "Query"),
        ("13", "TgtObj"),
    ] {
        assert!(
            count(
                &conn,
                &format!(
                    "SELECT count(*) FROM ext_hayabusa_csv_timeline WHERE EventID = '{event}' \
                     AND regexp_extract(Details, '{key}: ([^¦]*)', 1) <> ''"
                )
            ) > 0,
            "no {event} row with {key}:"
        );
    }
    assert_eq!(
        count(&conn, "SELECT count(*) FROM ext_hayabusa_csv_timeline"),
        17
    );
}

/// `xlsx_file` writes a workbook (a zip), named as the step 4 tests expect.
#[test]
fn the_xlsx_file_is_a_workbook() {
    let d = oxl_fixtures::tempdir().unwrap();
    let path = oxl_fixtures::xlsx_file(d.path());
    assert_eq!(path.file_name().unwrap(), "fw_export.xlsx");
    let bytes = std::fs::read(&path).unwrap();
    assert_eq!(&bytes[..4], b"PK\x03\x04");
}
