//! MFTriage integration tests (ported from the standalone project).
//!
//! - $Boot: deterministic, uses the committed 8 KiB sample fixture.
//! - $MFT / $J: gated on `test captures/` presence (suite convention); run against
//!   the smallest real $MFT (DESKTOP capture) and its sibling $J.

use std::path::{Path, PathBuf};

use assert_cmd::Command;

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn captures_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test captures")
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        if let Ok(rd) = std::fs::read_dir(&d) {
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    stack.push(p);
                } else {
                    out.push(p);
                }
            }
        }
    }
    out
}

fn run(input: &Path, extra: &[&str]) -> PathBuf {
    let tmp = Box::leak(Box::new(tempfile::tempdir().unwrap()));
    let out = tmp.path().to_path_buf();
    let mut cmd = Command::cargo_bin("MFTriage").unwrap();
    cmd.arg("-f").arg(input).arg("--csv").arg(&out);
    for e in extra {
        cmd.arg(e);
    }
    cmd.assert().success();
    out
}

fn read_produced(root: &Path, basename: &str) -> String {
    let p = walk(root)
        .into_iter()
        .find(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .map(|n| n.ends_with(basename))
                .unwrap_or(false)
        })
        .unwrap_or_else(|| panic!("no {basename} produced"));
    std::fs::read_to_string(p).unwrap()
}

// The committed $Boot fixture referenced by the doc comment above is a real
// NTFS boot sector pulled from a test-capture host, so it isn't included in
// this public repo. Skip rather than fail on the missing file.
#[test]
#[ignore = "requires tests/fixtures/$Boot, a real captured boot sector not distributed publicly"]
fn boot_csv_matches_header() {
    let boot = fixtures().join("$Boot");
    let out = run(&boot, &[]);
    let csv = read_produced(&out, "MFTriage_$Boot_Output.csv");
    let header = std::fs::read_to_string(fixtures().join("boot_expected_header.txt")).unwrap();
    assert!(
        csv.starts_with(header.trim_end()),
        "boot header mismatch:\n{}",
        csv.lines().next().unwrap()
    );
}

fn find_capture_artifact(name_suffix: &str) -> Option<PathBuf> {
    let root = captures_root();
    if !root.exists() {
        return None;
    }
    let mut hits: Vec<PathBuf> = walk(&root)
        .into_iter()
        .filter(|p| {
            p.to_string_lossy().contains("ntfs")
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| n.ends_with(name_suffix))
                    .unwrap_or(false)
        })
        .collect();
    // Prefer the DESKTOP capture (smallest $MFT).
    hits.sort_by_key(|p| !p.to_string_lossy().contains("Collection-DESKTOP"));
    hits.into_iter().next()
}

#[test]
fn mft_csv_matches_header_when_evidence_present() {
    let Some(mft) = find_capture_artifact("$MFT") else {
        return;
    };
    let out = run(&mft, &["--fl"]);
    let csv = read_produced(&out, "MFTriage_$MFT_Output.csv");
    let header = std::fs::read_to_string(fixtures().join("mft_expected_header.txt")).unwrap();
    assert!(csv.starts_with(header.trim_end()), "mft header mismatch");
    assert!(
        csv.contains(",$MFT,"),
        "expected the $MFT self entry in output"
    );
    let listing = read_produced(&out, "MFTriage_$MFT_Output_FileListing.csv");
    let lheader = std::fs::read_to_string(fixtures().join("mft_file_listing_header.txt")).unwrap();
    assert!(
        listing.starts_with(lheader.trim_end()),
        "file-listing header mismatch"
    );
}

#[test]
fn usn_csv_matches_header_and_resolves_parent_paths_when_evidence_present() {
    let Some(j) = find_capture_artifact("UsnJrnl%3A$J") else {
        return;
    };
    let out = run(&j, &[]);
    let csv = read_produced(&out, "MFTriage_$J_Output.csv");
    let header = std::fs::read_to_string(fixtures().join("usn_expected_header.txt")).unwrap();
    assert!(csv.starts_with(header.trim_end()), "usn header mismatch");
    let any_parent = csv.lines().skip(1).any(|line| {
        line.split(',')
            .nth(6)
            .map(|c| !c.is_empty())
            .unwrap_or(false)
    });
    assert!(
        any_parent,
        "expected $J ParentPath populated from the sibling $MFT"
    );
}

// ---- time range ----------------------------------------------------------

/// 2026-04-23T17:15:59Z as Unix seconds.
const BASE_UNIX: u64 = 1_776_964_559;

fn filetime(unix_secs: u64, ticks: u64) -> i64 {
    ((unix_secs + 11_644_473_600) * 10_000_000 + ticks) as i64
}

/// One USN_RECORD_V2 (8-byte aligned) for a synthetic file.
fn usn_record(name: &str, usn: u64, ft: i64) -> Vec<u8> {
    let utf16: Vec<u8> = name.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    let len = (60 + utf16.len()).div_ceil(8) * 8;
    let mut r = vec![0u8; len];
    r[0..4].copy_from_slice(&(len as u32).to_le_bytes());
    r[4..6].copy_from_slice(&2u16.to_le_bytes());
    r[8..16].copy_from_slice(&(100u64 + usn).to_le_bytes());
    r[16..24].copy_from_slice(&5u64.to_le_bytes());
    r[24..32].copy_from_slice(&usn.to_le_bytes());
    r[32..40].copy_from_slice(&ft.to_le_bytes());
    r[40..44].copy_from_slice(&0x100u32.to_le_bytes());
    r[52..56].copy_from_slice(&0x20u32.to_le_bytes());
    r[56..58].copy_from_slice(&(utf16.len() as u16).to_le_bytes());
    r[58..60].copy_from_slice(&60u16.to_le_bytes());
    r[60..60 + utf16.len()].copy_from_slice(&utf16);
    r
}

/// Five records: T-10s, T (twice, distinct names), T+10s, and one with a zero
/// FILETIME (undated), where T = 2026-04-23T17:15:59.1095084Z.
fn synthetic_j(dir: &Path) -> PathBuf {
    let t = filetime(BASE_UNIX, 1_095_084);
    let mut data = Vec::new();
    data.extend(usn_record(
        "early.txt",
        1,
        filetime(BASE_UNIX - 10, 1_095_084),
    ));
    data.extend(usn_record("mid_a.txt", 2, t));
    data.extend(usn_record("mid_b.txt", 3, t));
    data.extend(usn_record(
        "late.txt",
        4,
        filetime(BASE_UNIX + 10, 1_095_084),
    ));
    data.extend(usn_record("undated.txt", 5, 0));
    let p = dir.join("$J");
    std::fs::write(&p, data).unwrap();
    p
}

fn usn_rows(input: &Path, extra: &[&str]) -> usize {
    let out = run(input, extra);
    // A run that keeps no records writes no file at all.
    let produced = walk(&out).into_iter().find(|p| {
        p.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.ends_with("MFTriage_$J_Output.csv"))
    });
    produced.map_or(0, |p| {
        std::fs::read_to_string(p)
            .unwrap()
            .lines()
            .skip(1)
            .filter(|l| !l.is_empty())
            .count()
    })
}

#[test]
fn usn_records_outside_range_are_dropped() {
    let dir = tempfile::tempdir().unwrap();
    let j = synthetic_j(dir.path());
    assert_eq!(usn_rows(&j, &[]), 5);
    // Ends one second before the earliest dated record; only the undated one
    // (zero FILETIME) survives.
    assert_eq!(usn_rows(&j, &["--ed", "2026-04-23T17:15:48.1095084Z"]), 1);
    // A start bound after every dated record still keeps the undated one.
    assert_eq!(usn_rows(&j, &["--sd", "2026-05-01T00:00:00Z"]), 1);
    assert_eq!(
        usn_rows(
            &j,
            &[
                "--sd",
                "2026-04-23T17:00:00Z",
                "--ed",
                "2026-04-23T18:00:00Z"
            ]
        ),
        5
    );
}

#[test]
fn usn_range_is_inclusive() {
    let dir = tempfile::tempdir().unwrap();
    let j = synthetic_j(dir.path());
    let t = "2026-04-23T17:15:59.1095084Z";
    assert_eq!(usn_rows(&j, &["--sd", t, "--ed", t]), 3);
}

fn synthetic_boot(dir: &Path) -> PathBuf {
    let mut b = vec![0u8; 512];
    b[3..11].copy_from_slice(b"NTFS    ");
    b[11..13].copy_from_slice(&512u16.to_le_bytes());
    b[13] = 8;
    b[64] = 0xF6;
    b[68] = 1;
    b[510] = 0x55;
    b[511] = 0xAA;
    let p = dir.join("$Boot");
    std::fs::write(&p, b).unwrap();
    p
}

#[test]
fn mft_and_boot_are_never_filtered() {
    let dir = tempfile::tempdir().unwrap();
    let boot = synthetic_boot(dir.path());
    let excl = ["--ed", "1990-01-01T00:00:00Z"];
    let count = |input: &Path, extra: &[&str], name: &str| {
        let out = run(input, extra);
        read_produced(&out, name).lines().skip(1).count()
    };
    let b = count(&boot, &[], "MFTriage_$Boot_Output.csv");
    assert_eq!(b, 1);
    assert_eq!(count(&boot, &excl, "MFTriage_$Boot_Output.csv"), b);

    // $MFT: gated on the captures like the header test above.
    if let Some(mft) = find_capture_artifact("$MFT") {
        let all = count(&mft, &[], "MFTriage_$MFT_Output.csv");
        assert_eq!(count(&mft, &excl, "MFTriage_$MFT_Output.csv"), all);
    }
}

#[test]
fn ed_before_sd_exits_2() {
    let dir = tempfile::tempdir().unwrap();
    let j = synthetic_j(dir.path());
    let out = tempfile::tempdir().unwrap();
    let result = Command::cargo_bin("MFTriage")
        .unwrap()
        .arg("-f")
        .arg(&j)
        .arg("--csv")
        .arg(out.path())
        .args([
            "--sd",
            "2026-04-24T00:00:00Z",
            "--ed",
            "2026-04-23T00:00:00Z",
        ])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(2));
    let err = String::from_utf8_lossy(&result.stderr);
    assert!(
        err.contains("--ed") && err.contains("--sd"),
        "stderr: {err}"
    );
}
