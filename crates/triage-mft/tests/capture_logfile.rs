//! `$LogFile` over each capture host's real C: `$LogFile`, and over the
//! DFIR Artifact Museum log (which always runs).
//!
//! MFTECmd 2026.10.4 writes one row per LFS record, so the records walked
//! must number exactly the host's `logfile` count in
//! `private/fixtures/mftecmd/<HOST>/counts.txt`; none is truncated on any host
//! (plan-context, measured 2026-10-24). The whole log is read into memory, as
//! upstream does (plan R15).
//!
//! The NTFS half is checked against the ClientRestart, decoded restart area
//! and `TargetInferred=True` row counts measured from MFTECmd, and every row
//! of the sampled oracle (`logfile_sample.csv`) against the row builder's
//! row, paths aside.

use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};

use triage_mft::logfile::{log_rows, parse_lfs, parse_logfile, LogFile, LogFileRecord, LogRecord};
use triage_testkit::captures;

const SWEEP: &[&str] = &["DESKTOP", "STCL1", "STDC1"];
const NTFS_ROOT: &str = "uploads/ntfs/%5C%5C.%5CC%3A";

fn fixtures(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../private/fixtures/mftecmd")
        .join(name)
}

fn logfile_path(host: &str) -> PathBuf {
    captures::find(host)
        .map(|c| c.path.join(NTFS_ROOT).join("$LogFile"))
        .unwrap_or_else(|| captures::root().join(format!("Collection-{host}*")))
}

fn oracle_count(host: &str) -> usize {
    let text = std::fs::read_to_string(fixtures(host).join("counts.txt")).expect("counts.txt");
    text.lines()
        .find_map(|l| l.strip_prefix("logfile "))
        .and_then(|n| n.trim().parse().ok())
        .expect("a logfile count")
}

/// The capture's `$LogFile`, or `None` when this host is not in the sweep or
/// its evidence is absent.
fn host_logfile(host: &str) -> Option<Vec<u8>> {
    if !captures::in_sweep(host, SWEEP) {
        return None;
    }
    // The committed oracle first: a checkout without `private/` has none.
    if triage_testkit::skip_if_missing(&fixtures(host), &format!("{host} MFTECmd fixtures")) {
        return None;
    }
    let path = logfile_path(host);
    if triage_testkit::skip_if_missing(&path, &format!("{host} $LogFile")) {
        return None;
    }
    Some(std::fs::read(&path).expect("read $LogFile"))
}

/// The museum `$LogFile`, or `None` where the committed fixtures are not
/// checked out and skipping is allowed.
fn museum() -> Option<Vec<u8>> {
    if triage_testkit::skip_if_missing(&fixtures("museum"), "museum $LogFile fixtures") {
        return None;
    }
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(
        std::fs::File::open(fixtures("museum").join("$LogFile.gz")).expect("museum $LogFile.gz"),
    )
    .read_to_end(&mut out)
    .expect("gunzip");
    Some(out)
}

fn records_match_the_oracle(host: &str) {
    let Some(bytes) = host_logfile(host) else {
        return;
    };
    let lf = parse_lfs(&bytes).expect("a valid $LogFile");

    assert_eq!(lf.major_version, 2, "{host}: every capture log is LFS 2.0");
    assert_eq!(lf.page_size, 0x1000);
    assert_eq!(
        lf.records.len(),
        oracle_count(host),
        "{host}: records walked"
    );
    assert!(lf.records.windows(2).all(|w| w[0].lsn < w[1].lsn));
    assert_eq!(lf.records.iter().filter(|r| r.truncated).count(), 0);
    assert!(lf.parse_errors.is_empty(), "{host}: {:?}", lf.parse_errors);
}

#[test]
fn desktop_logfile_records_match_mftecmd() {
    records_match_the_oracle("DESKTOP");
}

#[test]
fn stcl1_logfile_records_match_mftecmd() {
    records_match_the_oracle("STCL1");
}

#[test]
fn stdc1_logfile_records_match_mftecmd() {
    records_match_the_oracle("STDC1");
}

/// MFTECmd's `TargetInferred`: set only for a record without a target
/// `$MFT` entry whose open attribute is known.
fn target_inferred(r: &LogRecord) -> bool {
    r.ntfs.as_ref().is_some_and(|n| {
        n.target_mft_entry.is_none() && n.target_open_attribute.is_some() && n.target_inferred
    })
}

/// The measured row counts of plan-context ("What MFTECmd 2026.10.4
/// produces").
struct Expected {
    client_restart: usize,
    target_inferred: usize,
}

/// Restart areas decoded: every ClientRestart record of these logs holds
/// one (at least 0x40 bytes), so the count equals `client_restart`.
fn restart_areas(lf: &LogFile) -> usize {
    lf.records.iter().filter(|r| r.restart.is_some()).count()
}

/// Every sampled oracle row against our row for the same LSN, built by the
/// real row builder (`log_rows`) without an `$MFT`: every column but the
/// paths (the oracle was generated with `-m`) and `SourceFile`.
/// `TargetAttributeName` may be empty on our side where `-m` filled it from
/// the `$MFT` (Windows 7 open records). The full column-for-column parity,
/// paths included, is `compat_mftecmd`'s `logfile_*` gates. Returns the
/// number of rows compared.
fn check_sample(lf: &LogFile, name: &str) -> usize {
    let path = fixtures(name).join("logfile_sample.csv");
    let ours: HashMap<u64, Vec<(String, String)>> = log_rows(lf, None, Path::new("$LogFile"))
        .map(|row| (row.lsn, columns(&row)))
        .collect();
    let mut reader = csv::Reader::from_path(&path).expect("logfile_sample.csv");
    let headers: Vec<String> = reader
        .headers()
        .expect("a header")
        .iter()
        .map(|h| h.trim_start_matches('\u{feff}').to_string())
        .collect();
    let mut mismatches = Vec::new();
    let mut rows = 0;
    for row in reader.records() {
        let row = row.expect("a CSV row");
        rows += 1;
        let lsn: u64 = row.get(0).and_then(|l| l.parse().ok()).expect("an LSN");
        let Some(mine) = ours.get(&lsn) else {
            mismatches.push(format!("LSN {lsn}: no such record"));
            continue;
        };
        assert_eq!(
            mine.iter().map(|(h, _)| h).collect::<Vec<_>>(),
            headers.iter().collect::<Vec<_>>(),
            "the header"
        );
        for ((column, got), want) in mine.iter().zip(row.iter()) {
            let want = triage_testkit::normalize_reference_timestamp(want);
            let skipped = matches!(column.as_str(), "TargetPath" | "ParentPath" | "SourceFile")
                || (column == "TargetAttributeName" && got.is_empty());
            if !skipped && *got != want {
                mismatches.push(format!("LSN {lsn} {column}: oracle {want:?}, ours {got:?}"));
            }
        }
    }
    assert!(
        mismatches.is_empty(),
        "{name}: {} mismatches in {rows} rows, first: {:#?}",
        mismatches.len(),
        &mismatches[..mismatches.len().min(20)]
    );
    rows
}

/// A row's columns as CSV text, in header order.
fn columns(row: &LogFileRecord) -> Vec<(String, String)> {
    let mut w = csv::Writer::from_writer(Vec::new());
    w.serialize(row).expect("serialize");
    let text = String::from_utf8(w.into_inner().expect("csv")).expect("utf-8");
    let mut r = csv::Reader::from_reader(text.as_bytes());
    let headers = r.headers().expect("headers").clone();
    let values = r.records().next().expect("a row").expect("a record");
    headers
        .iter()
        .map(String::from)
        .zip(values.iter().map(String::from))
        .collect()
}

fn ntfs_matches_mftecmd(name: &str, lf: &LogFile, expected: &Expected) {
    assert_eq!(lf.cluster_size, 4096, "{name}: the inferred cluster size");
    assert_eq!(
        lf.records.iter().filter(|r| r.lfs.record_type == 2).count(),
        expected.client_restart,
        "{name}: ClientRestart rows"
    );
    assert_eq!(
        restart_areas(lf),
        expected.client_restart,
        "{name}: restart areas decoded"
    );
    assert_eq!(
        lf.records.iter().filter(|r| target_inferred(r)).count(),
        expected.target_inferred,
        "{name}: TargetInferred=True rows"
    );
    assert!(check_sample(lf, name) > 0);
}

fn host_ntfs_matches_mftecmd(host: &str, expected: &Expected) {
    let Some(bytes) = host_logfile(host) else {
        return;
    };
    let lf = parse_logfile(&bytes).expect("a valid $LogFile");
    assert_eq!(lf.records.len(), oracle_count(host), "{host}: records");
    ntfs_matches_mftecmd(host, &lf, expected);
}

#[test]
fn museum_ntfs_matches_mftecmd() {
    let Some(museum) = museum() else {
        return;
    };
    let lf = parse_logfile(&museum).expect("the museum $LogFile");
    assert_eq!(lf.records.len(), oracle_count("museum"));
    ntfs_matches_mftecmd(
        "museum",
        &lf,
        &Expected {
            client_restart: 12,
            target_inferred: 15,
        },
    );
}

#[test]
fn desktop_ntfs_matches_mftecmd() {
    host_ntfs_matches_mftecmd(
        "DESKTOP",
        &Expected {
            client_restart: 15,
            target_inferred: 4_744,
        },
    );
}

#[test]
fn stcl1_ntfs_matches_mftecmd() {
    host_ntfs_matches_mftecmd(
        "STCL1",
        &Expected {
            client_restart: 1_095,
            target_inferred: 0,
        },
    );
}

#[test]
fn stdc1_ntfs_matches_mftecmd() {
    host_ntfs_matches_mftecmd(
        "STDC1",
        &Expected {
            client_restart: 13,
            target_inferred: 0,
        },
    );
}
