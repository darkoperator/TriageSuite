//! PCA decoders are total over hostile text: no input panics.
use triage_testkit::boundary::{assert_total, EXTREME_I64};

/// Lines a `PcaAppLaunchDic.txt` was never meant to contain: empty, nothing
/// but pipes, no pipe at all, a trailing empty path, a leading empty time,
/// and a CRLF/LF mix within one `text` blob.
const HOSTILE_APP_LAUNCH_LINES: &[&str] = &[
    "",
    "|||||||||",
    "no-pipe-at-all",
    "C:\\a.exe|",
    "|2026-01-01 00:00:00.000",
    "a\r\nb|2026-01-01 00:00:00.000\r\n\r\nC:\\c.exe|2026-01-01 00:00:00.000",
];

/// Date-shaped text that is either out of range or malformed in a way a
/// naive parser could still mishandle: year boundaries, an invalid month,
/// an invalid day, a leap second (23:59:60), and a fractional-second run
/// longer than the 9 digits `%.f` normally carries.
const DATE_SHAPED_EXTREMES: &[&str] = &[
    "0001-01-01 00:00:00.000",
    "9999-12-31 23:59:59.999",
    "2026-13-01 00:00:00.000",
    "2026-01-32 00:00:00.000",
    "2026-06-30 23:59:60.500",
    "2026-01-01 00:00:00.1234567890123",
];

#[test]
fn pca_decoders_are_total() {
    assert_total("parse_pca_time(i64 as text)", EXTREME_I64, |v| {
        pca_triage::parse_pca_time(&v.to_string()).to_string()
    });
    assert_total(
        "parse_pca_time(date-shaped extremes)",
        DATE_SHAPED_EXTREMES,
        |s: &str| pca_triage::parse_pca_time(s).to_string(),
    );
    assert_total(
        "parse_app_launch(hostile lines)",
        HOSTILE_APP_LAUNCH_LINES,
        |s: &str| pca_triage::parse_app_launch(s).len(),
    );
    assert_total(
        "parse_app_launch(huge line)",
        &[0_i64, 1, 10_000, 1_000_000],
        |n| {
            let line = format!("{}|2026-01-01 00:00:00.000", "A".repeat(n as usize));
            pca_triage::parse_app_launch(&line).len()
        },
    );
    assert_total("parse_general_db(run_status)", EXTREME_I64, |v| {
        pca_triage::parse_general_db(&format!("2026-01-01 00:00:00.000|{v}|p|d|v|f|id|m\n")).len()
    });
    assert_total("decode_general_db(odd length)", &[0_i64, 1, 3, 7], |n| {
        pca_triage::decode_general_db(&vec![0x41u8; n as usize]).len()
    });
}
