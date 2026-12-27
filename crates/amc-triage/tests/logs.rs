//! AmcacheTriage pairs transaction logs like AmcacheParser 2026.10's
//! `Helper.LogFiles`, including the bare `.LOG` of Windows 8 and earlier
//! (`triage_registry::amcache_log_files`, plan ruling R7).
//!
//! Inputs: the DFIRArtifactMuseum Win2012R2/StolenSzechuan hive (MIT), committed
//! gzipped under `private/fixtures/amcacheparser/museum-win2012r2/input`.

mod common;

use common::museum_hive;
use triage_registry::{amcache_log_files, replay::checksum, Hive};

/// Subkeys of `Root\File` in `hive` opened with `logs`.
fn root_file_subkeys(hive: &std::path::Path, logs: &[std::path::PathBuf]) -> usize {
    let mut hive = Hive::open(hive, logs, true).expect("open museum hive");
    let mut file = hive.get_key(r"Root\File").expect(r"Root\File");
    hive.sub_keys(&mut file).len()
}

/// A Windows 8.0-style `.LOG` (a `regf` base block, then `DIRT`) is paired
/// first, and opening with it reads the same tree. This proves pairing only:
/// the museum hive is clean, so replay is never invoked, and this `.LOG` is
/// too short for replay's old-format check anyway. The replay path is
/// `dirt_format_dot_log_on_a_dirty_hive_is_recognized_and_not_applied`.
#[test]
fn dirt_format_dot_log_is_paired_first_on_a_clean_hive() {
    if common::museum_missing() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let hive = museum_hive(tmp.path());
    let log1 = std::fs::read(tmp.path().join("Amcache.hve.LOG1")).expect("LOG1");
    let mut dot_log = log1[..0x200].to_vec();
    dot_log.extend_from_slice(b"DIRT");
    dot_log.extend_from_slice(&[0u8; 0x1FC]);
    let dot_log_path = tmp.path().join("Amcache.hve.LOG");
    std::fs::write(&dot_log_path, &dot_log).expect("write .LOG");

    let logs = amcache_log_files(&hive);
    assert!(logs.contains(&dot_log_path), "{logs:?}");
    assert_eq!(
        logs.iter()
            .map(|p| p.file_name().expect("name").to_string_lossy().into_owned())
            .collect::<Vec<_>>(),
        ["Amcache.hve.LOG", "Amcache.hve.LOG1", "Amcache.hve.LOG2"]
    );
    let with_logs = root_file_subkeys(&hive, &logs);
    assert!(with_logs > 0);
    assert_eq!(with_logs, root_file_subkeys(&hive, &[]));
}

/// The museum hive made dirty, beside a well-formed Windows 8.0 `.LOG` and
/// nothing else: a valid base block of file type 1 followed by a `DIRT`
/// vector long enough for replay to take it as an old-format log. Replay
/// recognizes it and applies nothing (R7), so the hive reads as it is.
#[test]
fn dirt_format_dot_log_on_a_dirty_hive_is_recognized_and_not_applied() {
    if common::museum_missing() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let hive = museum_hive(tmp.path());
    std::fs::remove_file(tmp.path().join("Amcache.hve.LOG1")).expect("rm LOG1");
    std::fs::remove_file(tmp.path().join("Amcache.hve.LOG2")).expect("rm LOG2");
    let clean = root_file_subkeys(&hive, &[]);

    let mut bytes = std::fs::read(&hive).expect("hive");
    let primary = u32::from_le_bytes(bytes[4..8].try_into().expect("seq"));
    bytes[8..12].copy_from_slice(&(primary - 1).to_le_bytes());
    let sum = checksum(&bytes[..512]).expect("checksum");
    bytes[508..512].copy_from_slice(&sum.to_le_bytes());
    std::fs::write(&hive, &bytes).expect("write dirty hive");

    // The log's base block: the hive's own (same last-written time), clean,
    // file type 1 (a pre-8.1 log).
    let mut dot_log = bytes[..0x200].to_vec();
    dot_log[8..12].copy_from_slice(&primary.to_le_bytes());
    dot_log[28..32].copy_from_slice(&1u32.to_le_bytes());
    let sum = checksum(&dot_log).expect("checksum");
    dot_log[508..512].copy_from_slice(&sum.to_le_bytes());
    dot_log.extend_from_slice(b"DIRT");
    // Room for the dirty vector of a 0x3F000-byte hive bins area and a page.
    dot_log.resize(0x1000, 0);
    let dot_log_path = tmp.path().join("Amcache.hve.LOG");
    std::fs::write(&dot_log_path, &dot_log).expect("write .LOG");

    // Replay takes it down the old-format path, not as unusable.
    let replayed = triage_registry::replay::replay(
        &bytes,
        &[triage_registry::replay::LogFile {
            name: "Amcache.hve.LOG",
            bytes: &dot_log,
        }],
    );
    assert!(!replayed.recovered);
    assert!(
        replayed
            .messages
            .iter()
            .any(|m| m == "Amcache.hve.LOG: old format log, not applied"),
        "{:?}",
        replayed.messages
    );

    let logs = amcache_log_files(&hive);
    assert_eq!(logs, [dot_log_path]);
    let opened = Hive::open(&hive, &logs, true).expect("open");
    assert!(opened.logs_applied().is_empty());
    assert_eq!(root_file_subkeys(&hive, &logs), clean);
}

/// The museum hive made dirty (secondary sequence one behind the primary,
/// checksum fixed up), with its `.LOG1` renamed to a bare `.LOG` and no other
/// log beside it. `Helper.LogFiles` pairs the `.LOG`, so AmcacheParser replays
/// it; AmcacheTriage must too, and so must not report the hive as read dirty.
#[test]
fn amcache_triage_replays_a_bare_dot_log() {
    if common::museum_missing() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let hive = dirty_museum_with_bare_dot_log(tmp.path());

    let opened = Hive::open(&hive, &amcache_log_files(&hive), true).expect("open");
    assert_eq!(opened.logs_applied(), [tmp.path().join("Amcache.hve.LOG")]);

    assert_amcache_triage_replays(tmp.path(), &hive);
}

/// `-f Amcache.hve` run from inside the hive's directory: the primary's
/// parent is empty, which `Helper.LogFiles` reads as `"."`.
#[test]
fn amcache_triage_pairs_logs_for_a_bare_relative_primary() {
    if common::museum_missing() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    dirty_museum_with_bare_dot_log(tmp.path());
    assert_amcache_triage_replays(tmp.path(), std::path::Path::new("Amcache.hve"));
}

/// The museum hive in `dir`, made dirty (secondary sequence one behind the
/// primary, checksum fixed up), with its `.LOG1` renamed to a bare `.LOG` and
/// no other log beside it.
fn dirty_museum_with_bare_dot_log(dir: &std::path::Path) -> std::path::PathBuf {
    let hive = museum_hive(dir);
    std::fs::remove_file(dir.join("Amcache.hve.LOG2")).expect("rm LOG2");
    std::fs::rename(dir.join("Amcache.hve.LOG1"), dir.join("Amcache.hve.LOG"))
        .expect("rename LOG1");
    let mut bytes = std::fs::read(&hive).expect("hive");
    let primary = u32::from_le_bytes(bytes[4..8].try_into().expect("seq"));
    bytes[8..12].copy_from_slice(&(primary - 1).to_le_bytes());
    let sum = checksum(&bytes[..512]).expect("checksum");
    bytes[508..512].copy_from_slice(&sum.to_le_bytes());
    std::fs::write(&hive, &bytes).expect("write dirty hive");
    hive
}

/// Runs `AmcacheTriage -f <hive>` from `cwd` and asserts that it replayed a
/// log rather than reading the dirty hive as it is.
fn assert_amcache_triage_replays(cwd: &std::path::Path, hive: &std::path::Path) {
    let out = tempfile::tempdir().expect("out");
    let run = assert_cmd::Command::cargo_bin("AmcacheTriage")
        .expect("AmcacheTriage binary")
        .current_dir(cwd)
        .arg("-f")
        .arg(hive)
        .arg("--csv")
        .arg(out.path())
        .output()
        .expect("run AmcacheTriage");
    let stderr = String::from_utf8_lossy(&run.stderr);
    assert!(
        stderr.contains("Processing: Amcache.hve"),
        "AmcacheTriage did not process the hive:\n{stderr}"
    );
    assert!(
        !stderr.contains("no transaction log could be applied"),
        "AmcacheTriage did not replay the bare .LOG:\n{stderr}"
    );
}

const SWEEP: &[&str] = &["DESKTOP", "STCL1", "STDC1"];

/// The capture's `Amcache.hve` (the `AppCompat` casing varies by host).
fn capture_amcache(host: &str) -> Option<std::path::PathBuf> {
    let capture = triage_testkit::captures::find(host)?;
    ["AppCompat", "appcompat"]
        .iter()
        .map(|d| {
            capture
                .path
                .join("uploads/auto/C%3A/Windows")
                .join(d)
                .join("Programs/Amcache.hve")
        })
        .find(|p| p.is_file())
}

/// Pairing the bare `.LOG` changes nothing on the real hives: every capture
/// host pairs the same logs as `log_siblings` did before this change, and
/// replay applies the same ones.
fn capture_log_selection_is_unchanged(host: &str) {
    if triage_testkit::skip_if_missing(&triage_testkit::captures::root(), "test captures") {
        return;
    }
    if !triage_testkit::captures::in_sweep(host, SWEEP) {
        return;
    }
    let hive = capture_amcache(host).unwrap_or_else(|| panic!("{host}: no Amcache.hve"));
    let amcache = amcache_log_files(&hive);
    let siblings = triage_registry::log_siblings(&hive);
    assert_eq!(amcache, siblings, "{host}: paired logs differ");
    assert!(
        !amcache.is_empty(),
        "{host}: expected .LOG1/.LOG2 beside the hive"
    );
    let applied_new = Hive::open(&hive, &amcache, false)
        .expect("open")
        .logs_applied()
        .to_vec();
    let applied_old = Hive::open(&hive, &siblings, false)
        .expect("open")
        .logs_applied()
        .to_vec();
    assert_eq!(applied_new, applied_old, "{host}: applied logs differ");
    eprintln!("{host}: paired {amcache:?}; applied {applied_new:?}");
}

#[test]
fn capture_log_selection_is_unchanged_desktop() {
    capture_log_selection_is_unchanged("DESKTOP");
}

#[test]
fn capture_log_selection_is_unchanged_stcl1() {
    capture_log_selection_is_unchanged("STCL1");
}

#[test]
fn capture_log_selection_is_unchanged_stdc1() {
    capture_log_selection_is_unchanged("STDC1");
}
