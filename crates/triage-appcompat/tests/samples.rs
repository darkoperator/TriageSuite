//! The upstream sample blobs (`AppCompatCacheParserTest/TestFiles`, MIT, Eric
//! Zimmerman) read entry by entry as the AppCompatCache 2026.10.3 library
//! reads them. The `.jsonl` oracles come from a harness over that library;
//! see `fixtures/samples/README.md`.

use std::path::PathBuf;

use serde_json::Value;
use triage_appcompat::{parse_cache, Executed, Os};

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/samples")
        .join(name)
}

fn sample_matches_appcompatcache_2026_10(name: &str, hint: bool) {
    let bin = std::fs::read(fixture(&format!("{name}.bin"))).unwrap();
    let oracle = std::fs::read_to_string(fixture(&format!("{name}.jsonl"))).unwrap();
    let mut lines = oracle
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap());
    let header = lines.next().unwrap();
    let expected: Vec<Value> = lines.collect();

    let cache = parse_cache(&bin, hint).unwrap();
    assert_eq!(cache.os.ez_name(), header["os"], "{name}: os");
    assert_eq!(
        cache.entries.len() as u64,
        header["entries"],
        "{name}: entries"
    );
    assert_eq!(expected.len(), cache.entries.len(), "{name}: entry lines");
    let errors = header["errors"].as_array().unwrap();
    assert_eq!(
        cache.errors.len(),
        errors.len(),
        "{name}: {:?}",
        cache.errors
    );

    for (e, x) in cache.entries.iter().zip(&expected) {
        let at = format!("{name} entry {}", e.position);
        assert_eq!(e.position as u64, x["position"], "{at}: position");
        assert_eq!(e.path, x["path"], "{at}: path");
        let modified = e
            .modified_time
            .map(|t| {
                // `yyyy-MM-dd HH:mm:ss.fffffff`; chrono has no 7-digit `%.7f`.
                let ticks = t.timestamp_subsec_nanos() / 100;
                format!("{}.{ticks:07}", t.format("%Y-%m-%d %H:%M:%S"))
            })
            .unwrap_or_default();
        assert_eq!(modified, x["modified"], "{at}: modified");
        assert_eq!(e.executed.as_str(), x["executed"], "{at}: executed");
        assert_eq!(u64::from(e.path_size), x["path_size"], "{at}: path_size");
        assert!(!e.from_slack, "{at}: from_slack");
    }
}

#[test]
fn win80_matches_appcompatcache_2026_10() {
    sample_matches_appcompatcache_2026_10("Win80", false);
}

#[test]
fn win81_matches_appcompatcache_2026_10() {
    sample_matches_appcompatcache_2026_10("Win81", false);
}

#[test]
fn win10_matches_appcompatcache_2026_10() {
    sample_matches_appcompatcache_2026_10("Win10", false);
}

#[test]
fn win10_creators_matches_appcompatcache_2026_10() {
    sample_matches_appcompatcache_2026_10("Win10Creators", false);
}

#[test]
fn winxp_matches_appcompatcache_2026_10() {
    sample_matches_appcompatcache_2026_10("WinXPx86", true);
}

#[test]
fn win2k8_matches_appcompatcache_2026_10() {
    sample_matches_appcompatcache_2026_10("Win2k8Standard", false);
}

#[test]
fn win7x86_matches_appcompatcache_2026_10() {
    sample_matches_appcompatcache_2026_10("win7x86", true);
}

#[test]
fn win7x64_matches_appcompatcache_2026_10() {
    sample_matches_appcompatcache_2026_10("win7x64", false);
}

/// The hive's architecture value can be wrong: the entry table's layout is
/// checked against the data and wins over the hint.
#[test]
fn layout_check_overrides_a_wrong_hint() {
    let read = |name: &str, hint: bool| {
        let bin = std::fs::read(fixture(&format!("{name}.bin"))).unwrap();
        parse_cache(&bin, hint).unwrap()
    };
    let c = read("win7x86", false);
    assert_eq!((c.os, c.entries.len()), (Os::Windows7x86, 91));
    let c = read("win7x64", true);
    assert_eq!((c.os, c.entries.len()), (Os::Windows7x64, 304));
    let c = read("Win2k8Standard", true);
    assert_eq!((c.os, c.entries.len()), (Os::Vista, 873));
    // Read with the 64-bit layout, where the flags mean executed.
    assert_eq!(c.entries[0].executed, Executed::Yes);
}
