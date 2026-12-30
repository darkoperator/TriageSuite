//! The DFIR Artifact Museum Win11 hive's `AppCompatCache` value has entries
//! in its data slack, all copies of entries still in the cache. The museum
//! compat gate proves none of them becomes a row; this proves they are found
//! in the first place, so that gate is not passing for want of recovery.

use std::path::Path;

use triage_appcompat::{parse_cache, recover_slack, slack_entries, Os};
use triage_registry::value::{plugin_raw_bytes, value_content};
use triage_registry::{log_siblings, DirtyRule, Hive, OpenOptions};

#[test]
fn museum_slack_holds_five_copies_of_live_entries() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../private/fixtures/appcompatcacheparser/MUSEUM");
    if triage_testkit::skip_if_missing(&src, "AppCompatCacheParser museum fixture") {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    for name in ["SYSTEM", "SYSTEM.LOG1", "SYSTEM.LOG2"] {
        let gz = std::fs::File::open(src.join(format!("{name}.gz"))).unwrap();
        let mut out = std::fs::File::create(dir.path().join(name)).unwrap();
        std::io::copy(&mut flate2::read::GzDecoder::new(gz), &mut out).unwrap();
    }
    let hive_path = dir.path().join("SYSTEM");
    let mut hive = Hive::open_with(
        &hive_path,
        &log_siblings(&hive_path),
        OpenOptions {
            recover_deleted: true,
            dirty_rule: DirtyRule::SequenceOnly,
            read_as_is: false,
        },
    )
    .unwrap();
    assert_eq!(hive.logs_applied().len(), 2, "both logs replay");

    let key = hive
        .get_key(r"ControlSet001\Control\Session Manager\AppCompatCache")
        .expect("cache key");
    let value = key
        .value_iter()
        .find(|v| v.get_pretty_name() == "AppCompatCache")
        .expect("cache value");
    let data = plugin_raw_bytes(&value_content(&value));
    let slack = hive.value_data_slack(&value);
    let cache = parse_cache(&data, false).unwrap();
    assert_eq!(cache.os, Os::Windows10Creators);
    assert_eq!(cache.entries.len(), 359);

    assert_eq!(recover_slack(&slack, Os::Windows10Creators, 0).len(), 5);
    assert!(slack_entries(&cache, &slack).is_empty());
}
