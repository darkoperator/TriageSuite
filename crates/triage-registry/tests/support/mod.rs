//! Shared helpers for the synthetic-hive tests: new-format transaction logs
//! built from `triage_testkit::regf` hives, and opening a hive with its logs.

// Each test binary that includes this module uses a different subset of it.
#![allow(dead_code)]

use std::path::PathBuf;
use triage_registry::replay::{checksum, marvin32, MARVIN_SEED};
use triage_registry::{value, Hive, OpenOptions};

/// The file name a hive is written under; its logs are `NAME.LOG1`/`NAME.LOG2`.
const NAME: &str = "NAME";
/// A new-format log's base block, and the alignment of its entries.
const LOG_BLOCK: usize = 512;

/// One `HvLE` log entry.
pub struct Entry {
    pub seq: u32,
    pub hive_bins_data_size: u32,
    /// Dirty pages: (offset relative to the hive bins data, bytes).
    pub pages: Vec<(u32, Vec<u8>)>,
    /// Store a hash1 that does not match the entry.
    pub bad_hash: bool,
}

/// A new-format log: base block = `hive[..512]` with both sequence numbers = `base_seq`,
/// file type 6 at 28 and a fixed checksum, then each entry ("HvLE", size padded to 512,
/// hash1 = marvin32(entry[40..size]), then hash2 = marvin32(entry[..32])).
pub fn new_format_log(hive: &[u8], base_seq: u32, entries: &[Entry]) -> Vec<u8> {
    let mut log = hive[..LOG_BLOCK].to_vec();
    log[4..8].copy_from_slice(&base_seq.to_le_bytes());
    log[8..12].copy_from_slice(&base_seq.to_le_bytes());
    log[28..32].copy_from_slice(&6u32.to_le_bytes());
    let sum = checksum(&log).expect("a whole base block");
    log[508..512].copy_from_slice(&sum.to_le_bytes());

    for e in entries {
        let mut entry = Vec::new();
        entry.extend_from_slice(b"HvLE");
        entry.extend_from_slice(&0u32.to_le_bytes()); // size, set below
        entry.extend_from_slice(&0u32.to_le_bytes()); // flags
        entry.extend_from_slice(&e.seq.to_le_bytes());
        entry.extend_from_slice(&e.hive_bins_data_size.to_le_bytes());
        entry.extend_from_slice(&(e.pages.len() as u32).to_le_bytes());
        entry.extend_from_slice(&[0u8; 16]); // hash1, hash2, set below
        for (offset, bytes) in &e.pages {
            entry.extend_from_slice(&offset.to_le_bytes());
            entry.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        }
        for (_, bytes) in &e.pages {
            entry.extend_from_slice(bytes);
        }
        entry.resize(entry.len().next_multiple_of(LOG_BLOCK), 0);
        let size = entry.len() as u32;
        entry[4..8].copy_from_slice(&size.to_le_bytes());

        let mut hash1 = marvin32(MARVIN_SEED, &entry[40..]);
        if e.bad_hash {
            hash1 ^= 1;
        }
        entry[24..32].copy_from_slice(&hash1.to_le_bytes());
        let hash2 = marvin32(MARVIN_SEED, &entry[..32]);
        entry[32..40].copy_from_slice(&hash2.to_le_bytes());
        log.extend_from_slice(&entry);
    }
    log
}

/// Sets the u32 at byte `field` of the log entry that starts at `entry_at`,
/// then (when `rehash`) recomputes the entry's hashes as `new_format_log` does,
/// over as much of its stored size as the log holds.
pub fn set_entry_u32(log: &mut [u8], entry_at: usize, field: usize, v: u32, rehash: bool) {
    let at = entry_at + field;
    log[at..at + 4].copy_from_slice(&v.to_le_bytes());
    if !rehash {
        return;
    }
    let size = u32::from_le_bytes(log[entry_at + 4..entry_at + 8].try_into().expect("4 bytes"));
    let end = entry_at
        .saturating_add(size as usize)
        .min(log.len())
        .max(entry_at + 40);
    let hash1 = marvin32(MARVIN_SEED, &log[entry_at + 40..end]);
    log[entry_at + 24..entry_at + 32].copy_from_slice(&hash1.to_le_bytes());
    let hash2 = marvin32(MARVIN_SEED, &log[entry_at..entry_at + 32]);
    log[entry_at + 32..entry_at + 40].copy_from_slice(&hash2.to_le_bytes());
}

/// Opens `hive` (written to a tempdir as `NAME`) with `logs` written beside it as `NAME.LOG1`, `NAME.LOG2`.
pub fn open_in_tempdir(hive: &[u8], logs: &[Vec<u8>]) -> (tempfile::TempDir, Hive) {
    open_in_tempdir_with(hive, logs, OpenOptions::default())
}

/// [`open_in_tempdir`] with explicit [`OpenOptions`].
pub fn open_in_tempdir_with(
    hive: &[u8],
    logs: &[Vec<u8>],
    options: OpenOptions,
) -> (tempfile::TempDir, Hive) {
    let dir = tempfile::tempdir().expect("tempdir");
    let primary = dir.path().join(NAME);
    std::fs::write(&primary, hive).expect("write hive");
    let log_paths: Vec<PathBuf> = logs
        .iter()
        .enumerate()
        .map(|(i, bytes)| {
            let path = dir.path().join(format!("{NAME}.LOG{}", i + 1));
            std::fs::write(&path, bytes).expect("write log");
            path
        })
        .collect();
    let opened = Hive::open_with(&primary, &log_paths, options).expect("open synthetic hive");
    (dir, opened)
}

/// The DWORD value `v` under the root, rendered by `value::render`.
pub fn root_value(hive: &mut Hive, name: &str) -> String {
    let root = hive.root().expect("root key");
    let v = root
        .value_iter()
        .find(|v| v.detail.value_name() == name)
        .unwrap_or_else(|| panic!("no value {name:?} under the root"));
    value::render(&v).value_data
}
