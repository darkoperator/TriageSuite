//! MFTriage integration tests (ported from the standalone project).
//!
//! - $Boot: deterministic, uses an 8 KiB sample from a capture host, kept in
//!   private/fixtures/ and skipped without it.
//! - $MFT / $J: gated on `test captures/` presence (suite convention); run against
//!   the smallest real $MFT (DESKTOP capture) and its sibling $J.
//!
//! Each expected header is MFTECmd 2026.10's own, the first line of the
//! DESKTOP oracle under private/fixtures/mftecmd/ (see its README).

use std::path::{Path, PathBuf};

use assert_cmd::Command;

fn private_fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../private/fixtures/mftecmd")
}

/// The sample `$Boot`, or `None` when it is absent (a checkout without
/// `private/`) and skipping is allowed.
fn boot() -> Option<PathBuf> {
    let path = private_fixtures().join("$Boot");
    (!triage_testkit::skip_if_missing(&path, "sample $Boot")).then_some(path)
}

/// The header line of MFTECmd's DESKTOP output `file` (BOM stripped), or
/// `None` when the oracle fixtures are absent (a checkout without `private/`).
fn ez_header(file: &str) -> Option<String> {
    let path = private_fixtures().join("DESKTOP").join(file);
    if triage_testkit::skip_if_missing(&path, "DESKTOP mftecmd fixtures") {
        return None;
    }
    let text = std::fs::read_to_string(&path).unwrap();
    let line = text.lines().next().unwrap_or_default();
    Some(line.trim_start_matches('\u{feff}').to_string())
}

/// The first line of `csv`.
fn header_of(csv: &str) -> &str {
    csv.lines().next().unwrap_or_default()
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

#[test]
fn boot_csv_matches_header() {
    let Some(boot) = boot() else {
        return;
    };
    let out = run(&boot, &[]);
    let csv = read_produced(&out, "MFTriage_$Boot_Output.csv");
    let Some(header) = ez_header("boot.csv") else {
        return;
    };
    assert_eq!(header_of(&csv), header, "boot header mismatch");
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
    let Some(header) = ez_header("mft_sample.csv") else {
        return;
    };
    assert_eq!(header_of(&csv), header, "mft header mismatch");
    assert!(
        csv.contains(",$MFT,"),
        "expected the $MFT self entry in output"
    );
    let listing = read_produced(&out, "MFTriage_$MFT_Output_FileListing.csv");
    // Plan Ruling R8: MFTECmd's listing header plus a trailing SourceFile.
    let lheader = ez_header("mft_FileListing_sample.csv").unwrap();
    assert_eq!(
        header_of(&listing),
        format!("{lheader},SourceFile"),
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
    let Some(header) = ez_header("j_sample.csv") else {
        return;
    };
    assert_eq!(header_of(&csv), header, "usn header mismatch");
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

/// A one-entry `$SDS`: SYSTEM owner, Administrators group, no ACLs.
fn tiny_sds() -> Vec<u8> {
    let mut sd = vec![1u8, 0, 0x00, 0x80];
    sd.extend_from_slice(&0x14_u32.to_le_bytes());
    sd.extend_from_slice(&0x20_u32.to_le_bytes());
    sd.extend_from_slice(&[0; 8]);
    sd.extend_from_slice(&[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]);
    sd.extend_from_slice(&[1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0]);
    let mut bytes = 0x32FE_C6CB_u32.to_le_bytes().to_vec();
    bytes.extend_from_slice(&256_u32.to_le_bytes());
    bytes.extend_from_slice(&0_u64.to_le_bytes());
    bytes.extend_from_slice(&((0x14 + sd.len()) as u32).to_le_bytes());
    bytes.extend_from_slice(&sd);
    bytes.resize(0x80, 0);
    bytes
}

/// The text of the one produced CSV whose name contains `part`.
fn produced_containing(root: &Path, part: &str) -> String {
    let hits: Vec<PathBuf> = walk(root)
        .into_iter()
        .filter(|p| p.to_string_lossy().contains(part))
        .collect();
    assert_eq!(
        hits.len(),
        1,
        "expected one *{part}* under {root:?}: {hits:?}"
    );
    std::fs::read_to_string(&hits[0]).unwrap()
}

/// Directory mode discovers `$Secure%3A$SDS` (T22 Ruling R7), and `-f`
/// types a file whose name says nothing by its first bytes.
#[test]
fn sds_is_discovered_by_name_and_typed_by_signature() {
    let dir = tempfile::tempdir().unwrap();
    let ntfs = dir.path().join("ntfs");
    std::fs::create_dir(&ntfs).unwrap();
    std::fs::write(ntfs.join("$Secure%3A$SDS"), tiny_sds()).unwrap();
    let out = dir.path().join("out");
    Command::cargo_bin("MFTriage")
        .unwrap()
        .arg("-d")
        .arg(&ntfs)
        .arg("--csv")
        .arg(&out)
        .arg("-q")
        .assert()
        .success();
    let csv = produced_containing(&out, "$SDS_Output");
    let rows: Vec<&str> = csv.lines().collect();
    assert_eq!(rows.len(), 2, "{csv}");
    assert!(
        rows[1].starts_with("CBC6FE32,256,0,S-1-5-18,S-1-5-32-544,SeSelfRelative,0,,0,,0,"),
        "{}",
        rows[1]
    );
    assert!(rows[1].ends_with(",False"), "{}", rows[1]);

    // Typed from its content, which an info line says (once; shown with
    // --debug, as info lines are).
    let renamed = dir.path().join("security.bin");
    std::fs::write(&renamed, tiny_sds()).unwrap();
    let out = dir.path().join("renamed");
    let output = Command::cargo_bin("MFTriage")
        .unwrap()
        .arg("-f")
        .arg(&renamed)
        .arg("--csv")
        .arg(&out)
        .arg("--debug")
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    let note = "name is not an NTFS metadata file's; typed as $SDS from its content";
    assert_eq!(stderr.matches(note).count(), 1, "{stderr}");
    let csv = produced_containing(&out, "$SDS_Output");
    assert_eq!(csv.lines().count(), 2, "{csv}");
}

/// One in-use 0x400-byte FILE record, entry `entry`, sequence 1, holding a
/// Windows `$FILE_NAME` `name` under the root and a resident unnamed
/// `$DATA` attribute number 1 with `data`. The fixup array and the sector
/// ends are zero, so the fixups check out.
fn tiny_record(entry: u32, name: &str, data: &[u8]) -> Vec<u8> {
    fn resident(attr_type: u32, number: u16, content: &[u8]) -> Vec<u8> {
        let size = (0x18 + content.len()).div_ceil(8) * 8;
        let mut a = vec![0u8; size];
        a[0..4].copy_from_slice(&attr_type.to_le_bytes());
        a[4..8].copy_from_slice(&(size as u32).to_le_bytes());
        a[0x0E..0x10].copy_from_slice(&number.to_le_bytes());
        a[0x10..0x14].copy_from_slice(&(content.len() as u32).to_le_bytes());
        a[0x14..0x16].copy_from_slice(&0x18_u16.to_le_bytes());
        a[0x18..0x18 + content.len()].copy_from_slice(content);
        a
    }
    let units: Vec<u16> = name.encode_utf16().collect();
    let mut fname = vec![0u8; 0x42 + units.len() * 2];
    fname[0..8].copy_from_slice(&((5_u64 << 48) | 5).to_le_bytes());
    fname[0x40] = units.len() as u8;
    fname[0x41] = 1;
    for (i, unit) in units.iter().enumerate() {
        fname[0x42 + i * 2..0x44 + i * 2].copy_from_slice(&unit.to_le_bytes());
    }
    let attributes = [resident(0x30, 0, &fname), resident(0x80, 1, data)].concat();
    let mut raw = vec![0u8; 0x400];
    raw[0..4].copy_from_slice(b"FILE");
    raw[0x04..0x06].copy_from_slice(&0x30_u16.to_le_bytes());
    raw[0x06..0x08].copy_from_slice(&3_u16.to_le_bytes());
    raw[0x10..0x12].copy_from_slice(&1_u16.to_le_bytes());
    raw[0x14..0x16].copy_from_slice(&0x38_u16.to_le_bytes());
    raw[0x16..0x18].copy_from_slice(&1_u16.to_le_bytes());
    raw[0x1C..0x20].copy_from_slice(&0x400_u32.to_le_bytes());
    raw[0x2C..0x30].copy_from_slice(&entry.to_le_bytes());
    let end = 0x38 + attributes.len();
    raw[0x38..end].copy_from_slice(&attributes);
    raw[end..end + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    raw[0x18..0x1C].copy_from_slice(&(end as u32 + 8).to_le_bytes());
    raw
}

/// A two-record `$MFT` in a fresh directory; record 1 is named "../evil".
fn tiny_mft() -> (tempfile::TempDir, PathBuf, Vec<u8>) {
    let dir = tempfile::tempdir().unwrap();
    let bytes = [
        tiny_record(0, "$MFT", b"first"),
        tiny_record(1, "../evil", b"payload"),
    ]
    .concat();
    let mft = dir.path().join("$MFT");
    std::fs::write(&mft, &bytes).unwrap();
    (dir, mft, bytes)
}

fn mftriage(args: &[&std::ffi::OsStr]) -> std::process::Output {
    Command::cargo_bin("MFTriage")
        .unwrap()
        .args(args)
        .output()
        .unwrap()
}

fn names_in(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// T22 Ruling R12: `--dr` needs exactly one `-f` input and an output root.
#[test]
fn dr_requires_single_file_input() {
    let (dir, mft, _) = tiny_mft();
    let out = dir.path().join("out");
    let usage = |args: &[&std::ffi::OsStr]| {
        let output = mftriage(args);
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        assert_eq!(output.status.code(), Some(2), "{args:?}: {stderr}");
        assert!(stderr.contains("--dr needs"), "{args:?}: {stderr}");
    };
    usage(&[
        "-d".as_ref(),
        dir.path().as_os_str(),
        "--csv".as_ref(),
        out.as_os_str(),
        "--dr".as_ref(),
    ]);
    usage(&[
        "-f".as_ref(),
        mft.as_os_str(),
        "-f".as_ref(),
        mft.as_os_str(),
        "--csv".as_ref(),
        out.as_os_str(),
        "--dr".as_ref(),
    ]);
    usage(&["-f".as_ref(), mft.as_os_str(), "--dr".as_ref()]);
    // Only an $MFT has resident data to dump; another input is not ignored
    // silently.
    if let Some(boot) = boot() {
        usage(&[
            "-f".as_ref(),
            boot.as_os_str(),
            "--csv".as_ref(),
            out.as_os_str(),
            "--dr".as_ref(),
        ]);
    }
    assert!(!out.exists());

    // One -f: the dumps land in <csv>/Resident and nowhere else, a crafted
    // "../evil" included.
    let output = mftriage(&[
        "-f".as_ref(),
        mft.as_os_str(),
        "--csv".as_ref(),
        out.as_os_str(),
        "-q".as_ref(),
        "--dr".as_ref(),
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        names_in(&out.join("Resident")),
        ["0-1-1_$MFT.bin", "1-1-1_.._evil.bin"]
    );
    assert_eq!(
        std::fs::read(out.join("Resident/1-1-1_.._evil.bin")).unwrap(),
        b"payload"
    );
    assert_eq!(names_in(dir.path()), ["$MFT", "out"]);
    assert!(names_in(&out).contains(&"Resident".to_string()));
    assert!(!out.join("evil.bin").exists() && !dir.path().join("evil.bin").exists());
}

/// `--dd` and `--do` come together (clap), and an offset upstream cannot
/// parse is a usage error naming it.
#[test]
fn dd_requires_do() {
    let (dir, mft, bytes) = tiny_mft();
    let dd = dir.path().join("dd");
    for (args, missing) in [
        (
            vec![
                "-f".as_ref(),
                mft.as_os_str(),
                "--dd".as_ref(),
                dd.as_os_str(),
            ],
            "--do",
        ),
        (
            vec![
                "-f".as_ref(),
                mft.as_os_str(),
                "--do".as_ref(),
                "1".as_ref(),
            ],
            "--dd",
        ),
    ] {
        let output = mftriage(&args);
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        assert_eq!(output.status.code(), Some(2), "{stderr}");
        assert!(stderr.contains(missing), "{stderr}");
    }
    let output = mftriage(&[
        "-f".as_ref(),
        mft.as_os_str(),
        "--dd".as_ref(),
        dd.as_os_str(),
        "--do".as_ref(),
        "0X1".as_ref(),
    ]);
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert_eq!(output.status.code(), Some(2), "{stderr}");
    assert!(
        stderr.contains("Could not parse 0X1 to valid value"),
        "{stderr}"
    );
    assert!(!dd.exists());

    // Inspect mode needs no --csv (T22 Ruling R11): entry 1 times 0x400.
    let output = mftriage(&[
        "-f".as_ref(),
        mft.as_os_str(),
        "--dd".as_ref(),
        dd.as_os_str(),
        "--do".as_ref(),
        "0x1".as_ref(),
    ]);
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(output.status.success(), "{stderr}");
    let dumped = dd.join("MFTriage_FILE_Offset0x1.bin");
    assert!(stderr.contains(&dumped.display().to_string()), "{stderr}");
    assert_eq!(std::fs::read(&dumped).unwrap(), &bytes[0x400..0x800]);

    // With --csv it runs after the export.
    let out = dir.path().join("out");
    let output = mftriage(&[
        "-f".as_ref(),
        mft.as_os_str(),
        "--csv".as_ref(),
        out.as_os_str(),
        "-q".as_ref(),
        "--dd".as_ref(),
        dd.as_os_str(),
        "--do".as_ref(),
        "0".as_ref(),
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(read_produced(&out, "MFTriage_$MFT_Output.csv").contains("evil"));
    assert_eq!(
        std::fs::read(dd.join("MFTriage_FILE_Offset0x0.bin")).unwrap(),
        &bytes[..0x400]
    );
}
