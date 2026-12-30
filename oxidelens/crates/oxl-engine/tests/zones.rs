//! Each host's own Windows time zone, read from RETriage's
//! `retriage_timezoneinfo_system`, for the app's zone picker.

mod common;

use common::{analyst, loaded};
use oxl_engine::{host_zones, load_file, load_run, remove_source, FileOptions, HostZone};

fn zone(host: &str, windows_name: &str, iana: Option<&str>) -> HostZone {
    HostZone {
        host: host.into(),
        windows_name: windows_name.into(),
        iana: iana.map(str::to_string),
    }
}

#[test]
fn host_zones_from_the_registry() {
    let (d, mut case) = loaded();
    let root = oxl_fixtures::host_zones_run(d.path());
    let report = load_run(&mut case, &root, &analyst()).unwrap();
    // Only the `TimeZoneKeyName` rows: WS01's `Bias` row is not a zone.
    assert_eq!(
        host_zones(&case).unwrap(),
        vec![
            zone("SRV01", "UTC", Some("Etc/UTC")),
            zone("WS01", "Eastern Standard Time", Some("America/New_York")),
        ]
    );

    // A removed source's rows are no longer the case's.
    remove_source(&mut case, report.source_id, true, &analyst()).unwrap();
    assert_eq!(host_zones(&case).unwrap(), Vec::new());
}

#[test]
fn host_zones_without_the_relation_is_empty() {
    let (_d, case) = loaded();
    assert_eq!(host_zones(&case).unwrap(), Vec::new());
}

#[test]
fn an_unknown_windows_zone_has_no_iana_name() {
    // A zone name no CLDR mapping has is reported as written, never guessed.
    let d = oxl_fixtures::tempdir().unwrap();
    let mut case = oxl_fixtures::new_case(d.path());
    let file = d.path().join("tz.csv");
    std::fs::write(
        &file,
        "ValueName,ValueData\nTimeZoneKeyName,Mars Standard Time\nBias,0\n",
    )
    .unwrap();
    load_file(
        &mut case,
        &file,
        FileOptions {
            name: Some("retriage_timezoneinfo_system".into()),
            host: Some("WS01".into()),
        },
        None,
        &analyst(),
    )
    .unwrap();
    assert_eq!(
        host_zones(&case).unwrap(),
        vec![zone("WS01", "Mars Standard Time", None)]
    );
}

/// DuckDB 2.0 moved time zones out of its core into the `icu` extension,
/// and a case's instance never installs or autoloads an extension
/// (`INSTANCE_SETTINGS`). The crate's bundled ICU is compiled in, so a page
/// in a named display zone still converts on a case open as the engine
/// opens it, with nothing loaded by hand.
#[test]
fn zone_conversion_needs_no_extension_load() {
    use oxl_engine::{page_view, Case, GridState, PageOptions, SearchState};
    let d = oxl_fixtures::tempdir().unwrap();
    let path = oxl_fixtures::new_case(d.path()).path().to_path_buf();
    let mut case = Case::open(&path).unwrap();
    let file = d.path().join("utc.csv");
    std::fs::write(&file, "t,what\n2024-01-15T12:00:00Z,noon in UTC\n").unwrap();
    let report = load_file(&mut case, &file, FileOptions::default(), None, &analyst()).unwrap();
    let state = GridState {
        relation: report.relations[0].name.clone(),
        chips: Vec::new(),
        search: SearchState::default(),
        hosts: Vec::new(),
        sort: Vec::new(),
        columns: None,
        highlight: Vec::new(),
    };
    let opts = PageOptions {
        zone: "America/New_York".into(),
        rules: Vec::new(),
    };
    let page = page_view(&case, &state, 10, 0, &opts).unwrap();
    let t = page.columns.iter().position(|c| c.name == "t").unwrap();
    let cell = &page.cells[0][t];
    assert!(!cell.failed, "{cell:?}");
    assert_eq!(cell.display.as_deref(), Some("2024-01-15 07:00:00"));

    assert_eq!(
        case.scalar_i64(
            "SELECT CAST(loaded AS BIGINT) FROM duckdb_extensions() WHERE extension_name = 'icu'"
        )
        .unwrap(),
        1
    );
}

/// DuckDB 2.0's ICU reads and renders a `TIMESTAMPTZ` in the machine's own
/// zone unless told otherwise. Every connection the engine opens is in UTC,
/// so a case reads the same on every machine: the case's own, a clone of
/// it (the app's SQL tab), and the locked instance of `query_sql`.
#[test]
fn duckdb_reads_zoned_times_in_utc() {
    use oxl_engine::{query_sql, query_sql_on, Case};
    const SQL: &str = "SELECT CAST(TIMESTAMPTZ '2024-01-15 12:00:00+00' AS VARCHAR) AS t";
    const UTC: &str = "2024-01-15 12:00:00+00";
    let d = oxl_fixtures::tempdir().unwrap();
    let path = oxl_fixtures::new_case(d.path()).path().to_path_buf();
    let opens: [fn(&std::path::Path) -> oxl_engine::Result<Case>; 2] =
        [Case::open, Case::open_read_only];
    for open in opens {
        let case = open(&path).unwrap();
        assert_eq!(case.scalar_text(SQL).unwrap().as_deref(), Some(UTC));
        let cancel = std::sync::atomic::AtomicBool::new(false);
        let r = query_sql_on(
            &case,
            SQL,
            10,
            0,
            std::time::Duration::from_secs(10),
            &cancel,
        )
        .unwrap();
        assert_eq!(r.rows, vec![vec![Some(UTC.to_string())]]);
    }
    let r = query_sql(&path, SQL, 10, 0).unwrap();
    assert_eq!(r.rows, vec![vec![Some(UTC.to_string())]]);
}
