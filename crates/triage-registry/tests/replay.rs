//! `replay::replay` on synthetic hives and logs: the rules of Registry
//! 2026.10.1's `LogReplay`, one test per rule, plus the bounds this port adds.

mod support;

use support::{
    new_format_log, open_in_tempdir, open_in_tempdir_with, root_value, set_entry_u32, Entry,
};
use triage_registry::replay::{checksum, is_dirty, replay, DirtyRule, LogFile, Replayed};
use triage_registry::OpenOptions;
use triage_testkit::regf::{regf_checksum, RegfBuilder, Vk, VkData, VkName};

const REG_DWORD: u32 = 4;
/// The first log entry, right after the log's 512-byte base block.
const FIRST_ENTRY: usize = 512;

fn v_value(n: u32) -> Vk {
    Vk {
        name: VkName::Latin1(b"v".to_vec()),
        data_type: REG_DWORD,
        data: VkData::Resident {
            len: 4,
            field: n.to_le_bytes(),
        },
        cell_slack: Vec::new(),
    }
}

fn hive(primary: u32, secondary: u32, v: u32) -> Vec<u8> {
    RegfBuilder::new()
        .sequence(primary, secondary)
        .value(v_value(v))
        .build()
}

/// The hive-bins page of a builder hive whose `v` is `n`.
fn page_with_v(n: u32) -> Vec<u8> {
    hive(1, 1, n)[4096..8192].to_vec()
}

fn entry(seq: u32, v: u32) -> Entry {
    Entry {
        seq,
        hive_bins_data_size: 4096,
        pages: vec![(0, page_with_v(v))],
        bad_hash: false,
    }
}

/// The dirty primary every test starts from: sequence numbers 10/9, `v = 1`.
fn primary() -> Vec<u8> {
    hive(10, 9, 1)
}

fn u32_at(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().expect("4 bytes"))
}

fn run(primary: &[u8], logs: &[&[u8]]) -> Replayed {
    let names = ["NAME.LOG1", "NAME.LOG2"];
    let files: Vec<LogFile<'_>> = logs
        .iter()
        .zip(names)
        .map(|(bytes, name)| LogFile { name, bytes })
        .collect();
    replay(primary, &files)
}

/// The two checksum implementations (the test builder's and the engine's)
/// must agree, or synthetic hives stop meaning what their tests say.
#[test]
fn builder_checksum_matches_replay_checksum() {
    let mut block = vec![0u8; 512];
    for (i, b) in block.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(37).wrapping_add(11);
    }
    assert_eq!(regf_checksum(&block), checksum(&block).expect("512 bytes"));
    let built = primary();
    assert_eq!(
        regf_checksum(&built),
        checksum(&built).expect("a base block")
    );
}

#[test]
fn log_replay_stops_at_sequence_gap_in_the_port() {
    let primary = primary();
    let log = new_format_log(&primary, 10, &[entry(10, 2), entry(11, 3), entry(13, 4)]);
    let r = run(&primary, &[&log]);
    assert!(r.recovered);
    assert_eq!(r.last_sequence, Some(11));
    assert_eq!(r.applied, [0]);
    assert_eq!(&r.image[4096..8192], &page_with_v(3)[..]);
}

/// Entries are taken from the log's own base block sequence number on, so a
/// log whose first entry is one later applies nothing. Registry 2026.10.1
/// still counts the log as applied (`ApplyNewLog` increments `ApplyCount`
/// whatever `ApplyEntries` returns), so the hive is "recovered": its base
/// block is rewritten with equal sequence numbers and a new checksum, and
/// its hive bins are untouched.
#[test]
fn replay_starts_at_the_logs_own_sequence_number() {
    let primary = primary();
    let log = new_format_log(&primary, 10, &[entry(11, 2)]);
    let r = run(&primary, &[&log]);
    assert_eq!(r.last_sequence, None);
    assert_eq!(&r.image[4096..], &primary[4096..]);
    assert!(r.recovered);
    assert_eq!(r.applied, [0]);
    assert_eq!((u32_at(&r.image, 4), u32_at(&r.image, 8)), (10, 10));
    assert!(r
        .messages
        .iter()
        .any(|m| m == "NAME.LOG1: no log entries to apply"));
}

#[test]
fn second_log_applies_only_when_it_continues_the_first() {
    let primary = primary();
    let log1 = new_format_log(&primary, 10, &[entry(10, 2), entry(11, 3)]);

    let log2 = new_format_log(&primary, 12, &[entry(12, 4)]);
    let r = run(&primary, &[&log1, &log2]);
    assert_eq!(r.applied, [0, 1]);
    assert_eq!(r.last_sequence, Some(12));
    assert_eq!(&r.image[4096..8192], &page_with_v(4)[..]);

    let log2 = new_format_log(&primary, 13, &[entry(13, 4)]);
    let r = run(&primary, &[&log1, &log2]);
    assert_eq!(r.applied, [0]);
    assert_eq!(r.last_sequence, Some(11));
    assert_eq!(&r.image[4096..8192], &page_with_v(3)[..]);
}

#[test]
fn the_log_with_earlier_entries_goes_first() {
    let primary = primary();
    let log1 = new_format_log(&primary, 12, &[entry(12, 4)]);
    let log2 = new_format_log(&primary, 10, &[entry(10, 2), entry(11, 3)]);
    let r = run(&primary, &[&log1, &log2]);
    assert_eq!(r.applied, [1, 0]);
    assert_eq!(r.last_sequence, Some(12));
    assert_eq!(&r.image[4096..8192], &page_with_v(4)[..]);
}

#[test]
fn invalid_primary_uses_only_the_latest_log() {
    let clean = hive(10, 10, 1);
    let mut primary = clean.clone();
    primary[508] ^= 0xFF;
    let log1 = new_format_log(&clean, 10, &[entry(10, 2)]);
    let log2 = new_format_log(&clean, 11, &[entry(11, 3)]);
    let r = run(&primary, &[&log1, &log2]);
    assert_eq!(r.applied, [1]);
    assert!(r.recovered);
    assert_eq!(&r.image[4096..8192], &page_with_v(3)[..]);

    // The base block is LOG2's, made a primary's again.
    let mut expected = log2[..512].to_vec();
    expected[4..8].copy_from_slice(&11u32.to_le_bytes());
    expected[8..12].copy_from_slice(&11u32.to_le_bytes());
    expected[28..32].copy_from_slice(&0u32.to_le_bytes());
    let sum = checksum(&expected).expect("512");
    expected[508..512].copy_from_slice(&sum.to_le_bytes());
    assert_eq!(&r.image[..512], &expected[..]);
    assert_eq!(u32_at(&r.image, 28), 0);
    assert_eq!(u32_at(&r.image, 508), checksum(&r.image).expect("512"));
    // The rest of the 4096-byte base block is zeros, as upstream builds it.
    assert!(r.image[512..4096].iter().all(|&b| b == 0));
}

#[test]
fn replay_stops_at_a_bad_hash() {
    let primary = primary();
    let mut bad = entry(11, 3);
    bad.bad_hash = true;
    let log = new_format_log(&primary, 10, &[entry(10, 2), bad, entry(12, 4)]);
    let r = run(&primary, &[&log]);
    assert_eq!(r.last_sequence, Some(10));
    assert_eq!(&r.image[4096..8192], &page_with_v(2)[..]);
}

#[test]
fn clean_primary_is_not_recovered() {
    let primary = hive(10, 10, 1);
    let log = new_format_log(&primary, 10, &[entry(10, 2)]);
    let r = run(&primary, &[&log]);
    assert!(!r.recovered);
    assert!(r.applied.is_empty());
    assert_eq!(r.last_sequence, None);
    assert_eq!(r.image, primary);
    assert_eq!(r.messages, ["The hive is not dirty"]);
}

/// The two bounds this port adds to `LogReplay`: an entry claiming more than
/// 2 GiB of hive bins, and a page past `primary.len() + Σ log lengths`, are
/// invalid entries (replay stops there), so a corrupt log cannot make the
/// image allocate gigabytes. The log is still counted as applied, as in
/// `replay_starts_at_the_logs_own_sequence_number`.
#[test]
fn replay_never_grows_past_its_inputs() {
    let primary = primary();

    let huge = Entry {
        hive_bins_data_size: 0x8000_1000,
        ..entry(10, 2)
    };
    let log = new_format_log(&primary, 10, &[huge]);
    let r = run(&primary, &[&log]);
    assert_eq!(r.last_sequence, None);
    assert_eq!(r.image.len(), primary.len());
    assert_eq!(&r.image[4096..], &primary[4096..]);

    let far = Entry {
        seq: 10,
        hive_bins_data_size: 8192,
        pages: vec![(0x7FFF_F000, page_with_v(2))],
        bad_hash: false,
    };
    let log = new_format_log(&primary, 10, &[far]);
    let r = run(&primary, &[&log]);
    assert_eq!(r.last_sequence, None);
    assert_eq!(r.image.len(), primary.len());
    assert_eq!(&r.image[4096..], &primary[4096..]);

    // A page ending within primary.len() + the log's length still grows it.
    let near = Entry {
        seq: 10,
        hive_bins_data_size: 8192,
        pages: vec![(4096, page_with_v(2))],
        bad_hash: false,
    };
    let log = new_format_log(&primary, 10, &[near]);
    assert!(4096 + 4096 + 4096 <= primary.len() + log.len());
    let r = run(&primary, &[&log]);
    assert_eq!(r.last_sequence, Some(10));
    assert_eq!(r.image.len(), 4096 + 8192);
    assert_eq!(&r.image[8192..], &page_with_v(2)[..]);
}

#[test]
fn recovered_base_block_carries_the_last_entry() {
    let primary = primary();
    let second = Entry {
        hive_bins_data_size: 8192,
        ..entry(11, 3)
    };
    let mut log = new_format_log(&primary, 10, &[entry(10, 2), second]);
    let second_at = FIRST_ENTRY + u32_at(&log, FIRST_ENTRY + 4) as usize;
    set_entry_u32(&mut log, second_at, 8, 1, true);
    let r = run(&primary, &[&log]);
    assert_eq!(r.last_sequence, Some(11));
    let b = &r.image;
    assert_eq!((u32_at(b, 4), u32_at(b, 8)), (11, 11));
    assert_eq!(u32_at(b, 40), 8192);
    assert_eq!(u32_at(b, 144) & 1, 1);
    assert_eq!(u32_at(b, 28), 0);
    assert_eq!(u32_at(b, 508), checksum(b).expect("512"));
}

#[test]
fn old_format_logs_are_not_applied() {
    let primary = primary();
    let mut log = primary[..512].to_vec();
    log[4..8].copy_from_slice(&10u32.to_le_bytes());
    log[8..12].copy_from_slice(&10u32.to_le_bytes());
    log[28..32].copy_from_slice(&1u32.to_le_bytes());
    let sum = checksum(&log).expect("512");
    log[508..512].copy_from_slice(&sum.to_le_bytes());
    log.extend_from_slice(b"DIRT");
    log.resize(512 + 512 + 512, 0xFF);
    let r = run(&primary, &[&log]);
    assert!(!r.recovered);
    assert_eq!(r.image, primary);
    assert_eq!(r.messages, ["NAME.LOG1: old format log, not applied"]);
}

#[test]
fn is_dirty_rules() {
    use DirtyRule::{SequenceOnly, SequenceOrChecksum};
    let seq_differ = hive(10, 9, 1);
    for rule in [SequenceOrChecksum, SequenceOnly] {
        for logs in [true, false] {
            assert!(is_dirty(&seq_differ, rule, logs), "{rule:?} logs={logs}");
        }
    }

    let mut bad_sum = hive(10, 10, 1);
    bad_sum[508] ^= 0xFF;
    assert!(is_dirty(&bad_sum, SequenceOrChecksum, true));
    assert!(!is_dirty(&bad_sum, SequenceOrChecksum, false));
    assert!(!is_dirty(&bad_sum, SequenceOnly, true));
    assert!(!is_dirty(&bad_sum, SequenceOnly, false));

    let clean = hive(10, 10, 1);
    assert!(!is_dirty(&clean, SequenceOrChecksum, true));
    assert!(!is_dirty(&seq_differ[..511], SequenceOrChecksum, true));
    assert!(!is_dirty(&seq_differ[..511], SequenceOnly, true));
    assert_eq!(DirtyRule::default(), SequenceOrChecksum);
}

// `Hive::open_with`: when the hive replays itself, and what it reports.

#[test]
fn clean_hive_ignores_its_logs() {
    let primary = hive(10, 10, 1);
    let log = new_format_log(&primary, 10, &[entry(10, 2)]);
    let (_dir, mut opened) = open_in_tempdir(&primary, &[log]);
    assert!(opened.logs_applied().is_empty());
    assert_eq!(opened.image(), &primary[..]);
    assert_eq!(root_value(&mut opened, "v"), "1");
}

/// AppCompatCacheParser 2026.10 replays only when the sequence numbers
/// differ, so a hive whose only fault is its checksum is read as it is.
#[test]
fn appcompat_rule_does_not_replay_a_checksum_only_dirty_hive() {
    let clean = hive(10, 10, 1);
    let mut primary = clean.clone();
    primary[0x30] ^= 0xFF;
    let log = new_format_log(&clean, 10, &[entry(10, 2)]);

    let sequence_only = OpenOptions {
        dirty_rule: DirtyRule::SequenceOnly,
        ..OpenOptions::default()
    };
    let (_dir, mut opened) =
        open_in_tempdir_with(&primary, std::slice::from_ref(&log), sequence_only);
    assert!(opened.logs_applied().is_empty());
    assert_eq!(root_value(&mut opened, "v"), "1");

    let (_dir, mut opened) = open_in_tempdir(&primary, &[log]);
    assert_eq!(opened.logs_applied().len(), 1);
    assert_eq!(root_value(&mut opened, "v"), "2");
}

/// A log whose only entry is bad still counts as applied, as Registry
/// 2026.10.1 counts it (see `replay_starts_at_the_logs_own_sequence_number`):
/// the hive bins are the primary's. A log that cannot be used at all (its own
/// base block is invalid) leaves the hive read as it is.
#[test]
fn dirty_hive_with_no_applicable_log_opens_as_is() {
    let primary = primary();
    let mut bad = entry(10, 2);
    bad.bad_hash = true;
    let log = new_format_log(&primary, 10, &[bad]);
    let (dir, mut opened) = open_in_tempdir(&primary, std::slice::from_ref(&log));
    assert_eq!(opened.logs_applied(), [dir.path().join("NAME.LOG1")]);
    assert_eq!(&opened.image()[4096..], &primary[4096..]);
    assert_eq!(root_value(&mut opened, "v"), "1");

    let mut unusable = log;
    unusable[508] ^= 0xFF;
    let (_dir, mut opened) = open_in_tempdir(&primary, &[unusable]);
    assert!(opened.logs_applied().is_empty());
    assert_eq!(opened.image(), &primary[..]);
    assert_eq!(root_value(&mut opened, "v"), "1");
}

#[test]
fn logs_applied_names_the_files() {
    let primary = primary();
    let log = new_format_log(&primary, 10, &[entry(10, 2), entry(11, 3), entry(13, 4)]);
    let (dir, mut opened) = open_in_tempdir(&primary, &[log]);
    assert_eq!(opened.logs_applied(), [dir.path().join("NAME.LOG1")]);
    assert_eq!(opened.minor_version(), u32_at(&primary, 0x18));
    assert_eq!(root_value(&mut opened, "v"), "3");
}
