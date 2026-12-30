//! A transaction log written before its hive was last reorganized must not be
//! replayed onto it.
//!
//! Windows 10 rewrites a hive from time to time, stamps the new base block
//! with the time it did so, and can restart the sequence numbers, while the
//! old `.LOG1`/`.LOG2` stay beside the new primary. notatin skips log entries
//! numbered *below* the primary's secondary sequence number, but stale
//! entries can be numbered far *above* it, so it replays them and the hive
//! that comes back is the old one's pages over the new one's. On
//! WS-Laptop02 (Amcache reorganized at 0x2df, logs 0x9042 from before)
//! that emptied `Root\InventoryApplicationFile` and AmcacheTriage emitted
//! nothing.
//!
//! The fixture pairs DESKTOP-OA8SHHC's Amcache (reorganized 2026-03-12) with
//! STCL1's logs (2026-03-11, sequence 12402/12403 against 211): the same
//! shape, from evidence already on disk.

use std::path::{Path, PathBuf};
use triage_registry::Hive;
use triage_testkit::skip_if_missing;

fn programs(host_dir: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test captures")
        .join(host_dir)
        .join("uploads/auto/C%3A/Windows/appcompat/Programs")
}

fn file_entry_names(hive: &mut Hive) -> Vec<String> {
    let mut key = hive
        .get_key(r"Root\InventoryApplicationFile")
        .expect("Root\\InventoryApplicationFile");
    let mut names: Vec<String> = hive
        .sub_keys(&mut key)
        .into_iter()
        .map(|k| k.key_name)
        .collect();
    names.sort();
    names
}

#[test]
fn a_foreign_higher_sequence_log_is_not_replayed() {
    let own = programs("Collection-DESKTOP-OA8SHHC-2026-03-12T22_54_56Z");
    let foreign = programs("Collection-STCL1_umbralabs_dev-2026-03-11T21_20_14Z");
    if skip_if_missing(&own.join("Amcache.hve"), "DESKTOP-OA8SHHC Amcache.hve")
        || skip_if_missing(&foreign.join("Amcache.hve.LOG1"), "STCL1 Amcache.hve.LOG1")
    {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let primary = dir.path().join("Amcache.hve");
    std::fs::copy(own.join("Amcache.hve"), &primary).unwrap();
    let mut logs = Vec::new();
    for name in ["Amcache.hve.LOG1", "Amcache.hve.LOG2"] {
        let log = dir.path().join(name);
        std::fs::copy(foreign.join(name), &log).unwrap();
        logs.push(log);
    }

    let mut bare = Hive::open(&primary, &[], true).expect("open without logs");
    let expected = file_entry_names(&mut bare);
    assert!(!expected.is_empty());

    let mut paired = Hive::open(&primary, &logs, true).expect("open with stale logs");
    assert_eq!(paired.stale_logs(), logs.as_slice());
    assert!(paired.logs_applied().is_empty());
    assert_eq!(file_entry_names(&mut paired), expected);
}

/// The hive's own logs continue its sequence and are still replayed.
#[test]
fn the_hives_own_logs_are_kept() {
    let own = programs("Collection-DESKTOP-OA8SHHC-2026-03-12T22_54_56Z");
    if skip_if_missing(
        &own.join("Amcache.hve.LOG1"),
        "DESKTOP-OA8SHHC Amcache.hve.LOG1",
    ) {
        return;
    }
    let logs = vec![own.join("Amcache.hve.LOG1"), own.join("Amcache.hve.LOG2")];
    let hive = Hive::open(&own.join("Amcache.hve"), &logs, true).expect("open");
    assert!(hive.stale_logs().is_empty());
}

/// DESKTOP-OA8SHHC's SYSTEM sits at 6983 with logs from 6992 to 7023, all
/// carrying the hive's reorganization time. The gap is ordinary, the RECmd
/// oracle replays them, and a sequence-gap rule wrongly threw both away.
#[test]
fn a_gapped_log_chain_from_the_same_reorganization_is_kept() {
    let config = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test captures")
        .join("Collection-DESKTOP-OA8SHHC-2026-03-12T22_54_56Z")
        .join("uploads/auto/C%3A/Windows/System32/config");
    if skip_if_missing(&config.join("SYSTEM.LOG1"), "DESKTOP-OA8SHHC SYSTEM.LOG1") {
        return;
    }
    let logs = vec![config.join("SYSTEM.LOG1"), config.join("SYSTEM.LOG2")];
    let hive = Hive::open(&config.join("SYSTEM"), &logs, false).expect("open");
    assert!(hive.stale_logs().is_empty(), "{:?}", hive.stale_logs());
}
