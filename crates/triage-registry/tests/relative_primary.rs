//! A primary given as a bare relative name (`-f Amcache.hve` from inside the
//! hive's directory) has an empty parent. `Helper.LogFiles` maps an empty
//! directory to `"."`; both pairing functions must too, or they pair nothing
//! and a dirty hive is read as it is.
//!
//! This binary holds a single test because it changes the process's current
//! directory, which every other test in the same binary would see.

use std::path::{Path, PathBuf};

use triage_registry::{amcache_log_files, log_siblings};

fn names(paths: &[PathBuf]) -> Vec<String> {
    paths
        .iter()
        .map(|p| p.file_name().expect("name").to_string_lossy().into_owned())
        .collect()
}

#[test]
fn a_bare_relative_primary_pairs_the_logs_in_the_current_directory() {
    let dir = tempfile::tempdir().expect("tempdir");
    for (name, bytes) in [
        ("Amcache.hve", &b"regf"[..]),
        ("Amcache.hve.LOG", b"x"),
        ("Amcache.hve.LOG1", b"x"),
        ("Amcache.hve.LOG2", b"x"),
        ("NTUSER.DAT", b"regf"),
        ("ntuser.dat.LOG1", b"x"),
        ("ntuser.dat.LOG2", b"x"),
    ] {
        std::fs::write(dir.path().join(name), bytes).expect("write");
    }
    let before = std::env::current_dir().expect("cwd");
    std::env::set_current_dir(dir.path()).expect("chdir");

    let amcache = amcache_log_files(Path::new("Amcache.hve"));
    let siblings = log_siblings(Path::new("NTUSER.DAT"));
    // Every path found must open from the current directory.
    let all_exist = amcache.iter().chain(&siblings).all(|p| p.is_file());

    std::env::set_current_dir(before).expect("restore cwd");
    assert_eq!(
        names(&amcache),
        ["Amcache.hve.LOG", "Amcache.hve.LOG1", "Amcache.hve.LOG2"]
    );
    assert_eq!(names(&siblings), ["ntuser.dat.LOG1", "ntuser.dat.LOG2"]);
    assert!(all_exist, "{amcache:?} {siblings:?}");
}
