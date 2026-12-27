//! `filetime_to_utc` decodes a FILETIME read out of the AppCompatCache blob,
//! whose length and contents are attacker-controlled. It keeps its own copy of
//! the FILETIME arithmetic rather than depending on `triage-core`, because this
//! crate is deliberately a leaf with one dependency; that copy has to be swept
//! here instead.
//!
//! `parse_cache` reads every size and offset out of the value itself; each
//! field that drives the walk is swept over the values that break arithmetic,
//! and every prefix of a valid value is parsed.
//!
//! `recover_slack` scans bytes that are not even claimed to be a cache: the
//! size field of an entry found there is swept, every prefix of a slack is
//! scanned, and a slack of nothing but signatures must not make the scan
//! worse than linear.

mod common;

use common::{recovered_slack, table, tags, utf16, win10, win10_entry, win8, xp};
use triage_appcompat::{data_tags, filetime_to_utc, parse_cache, recover_slack, Os, EXECUTED_TAG};
use triage_testkit::boundary::{assert_total, EXTREME_I64, EXTREME_U32, EXTREME_U64};

/// The path every swept entry carries: `C:\a.exe`, 16 bytes of UTF-16.
const PATH: &str = r"C:\a.exe";
/// The second entry's path in the legacy values.
const PATH_B: &str = r"C:\b.exe";
/// Every swept entry's last-modified FILETIME (2024-07-17 14:42:23 UTC).
const FT: i64 = 0x01da_d857_8959_b0c1;
/// Where the one entry of [`win10_value`] starts (the Creators header size).
const WIN10_ENTRY: usize = 0x34;
/// Where the one entry of [`win8_value`] starts.
const WIN8_ENTRY: usize = 128;

/// A Windows 10 Creators value with one executed entry.
fn win10_value() -> Vec<u8> {
    let data = tags(&[(EXECUTED_TAG, &1u32.to_le_bytes())]);
    win10(true, &[win10_entry(PATH, FT, &data)])
}

/// A Windows 8.1 value with one executed entry carrying 3 bytes of package
/// data.
fn win8_value() -> Vec<u8> {
    win8(true, &[(PATH, FT, 0x2, &[9, 9, 9])])
}

/// A Windows 7 (header 128) or Vista (header 8) value with two entries, the
/// first executed.
fn table_value(win7: bool, is32: bool) -> Vec<u8> {
    table(win7, is32, &[(PATH, FT, 0x2), (PATH_B, FT, 0)])
}

/// A Windows XP value: 96 slots, the first two used, and the LRU array
/// `[1, 0]`.
fn xp_value() -> Vec<u8> {
    xp(&[1, 0], &[(PATH, FT, FT), (PATH_B, FT, FT)])
}

/// What a parse produced, so a sweep that silently changed shape would show.
fn summary(raw: &[u8]) -> Result<(usize, usize), String> {
    parse_cache(raw, false)
        .map(|c| (c.entries.len(), c.errors.len()))
        .map_err(|e| e.message)
}

/// `value` with the bytes at `at` replaced by `field`.
fn patched(mut value: Vec<u8>, at: usize, field: &[u8]) -> Vec<u8> {
    value[at..at + field.len()].copy_from_slice(field);
    value
}

#[test]
fn swept_values_read_one_entry() {
    assert_eq!(summary(&win10_value()), Ok((1, 0)));
    assert_eq!(summary(&win8_value()), Ok((1, 0)));
}

#[test]
fn swept_legacy_values_read_two_entries() {
    for (win7, is32) in [(true, true), (true, false), (false, true), (false, false)] {
        assert_eq!(
            summary(&table_value(win7, is32)),
            Ok((2, 0)),
            "{win7} {is32}"
        );
    }
    assert_eq!(summary(&xp_value()), Ok((2, 0)));
}

#[test]
fn parse_cache_is_total_over_table_count() {
    for (name, win7) in [("win7", true), ("vista", false)] {
        assert_total(
            &format!("parse_cache table count ({name})"),
            EXTREME_U32,
            |count: u32| summary(&patched(table_value(win7, false), 4, &count.to_le_bytes())),
        );
    }
}

#[test]
fn parse_cache_is_total_over_win7x64_path_offset() {
    assert_total(
        "parse_cache win7x64 path offset",
        EXTREME_I64,
        |offset: i64| {
            summary(&patched(
                table_value(true, false),
                128 + 8,
                &offset.to_le_bytes(),
            ))
        },
    );
}

#[test]
fn parse_cache_is_total_over_win7x86_path_offset() {
    assert_total(
        "parse_cache win7x86 path offset",
        EXTREME_U32,
        |offset: u32| {
            summary(&patched(
                table_value(true, true),
                128 + 4,
                &offset.to_le_bytes(),
            ))
        },
    );
}

#[test]
fn parse_cache_is_total_over_xp_lru_count() {
    assert_total("parse_cache xp lru count", EXTREME_U32, |count: u32| {
        summary(&patched(xp_value(), 8, &count.to_le_bytes()))
    });
}

#[test]
fn parse_cache_is_total_over_xp_slot() {
    assert_total("parse_cache xp slot", EXTREME_U32, |slot: u32| {
        summary(&patched(xp_value(), 16, &slot.to_le_bytes()))
    });
}

#[test]
fn parse_cache_is_total_over_legacy_truncation() {
    for (name, value) in [
        ("win7x86", table_value(true, true)),
        ("win7x64", table_value(true, false)),
        ("vista32", table_value(false, true)),
        ("vista64", table_value(false, false)),
        ("xp", xp_value()),
    ] {
        assert_total(
            &format!("parse_cache {name} (truncated)"),
            &(0..=value.len()).collect::<Vec<_>>(),
            |n| summary(&value[..n]),
        );
    }
}

/// Fixed-seed xorshift64, standing in for upstream's `System.Random(1234)`.
struct XorShift(u64);

impl XorShift {
    /// A value in `lo..hi` (`hi > lo`).
    fn below(&mut self, lo: usize, hi: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        lo + (self.0 % (hi - lo) as u64) as usize
    }
}

/// A port of `RandomDamageDoesNotThrowUnexpectedExceptions`: damaged values
/// of every format parse to entries or an error, never a panic.
#[test]
fn parse_cache_survives_random_damage() {
    let values = [
        win10_value(),
        win8_value(),
        table_value(true, false),
        table_value(false, true),
        xp_value(),
    ];
    let mut random = XorShift(1234);
    for original in &values {
        for round in 0..500 {
            let mut b = original.clone();
            for _ in 0..8 {
                // Keep the signature, so the format's parser is the one hit.
                let at = random.below(4, b.len());
                b[at] = random.below(0, 256) as u8;
            }
            if round % 5 == 0 {
                let len = random.below(8, b.len());
                b.truncate(len);
            }
            let _ = parse_cache(&b, false);
        }
    }
}

#[test]
fn parse_cache_is_total_over_win10_entry_size() {
    assert_total("parse_cache win10 entry size", EXTREME_U32, |size: u32| {
        summary(&patched(
            win10_value(),
            WIN10_ENTRY + 8,
            &size.to_le_bytes(),
        ))
    });
}

#[test]
fn parse_cache_is_total_over_win10_path_size() {
    assert_total(
        "parse_cache win10 path size",
        &[0u16, 1, 2, 3, 0x7FFF, 0xFFFE, 0xFFFF],
        |size| {
            summary(&patched(
                win10_value(),
                WIN10_ENTRY + 12,
                &size.to_le_bytes(),
            ))
        },
    );
}

#[test]
fn parse_cache_is_total_over_win10_data_size() {
    let at = WIN10_ENTRY + 14 + utf16(PATH).len() + 8;
    assert_total("parse_cache win10 data size", EXTREME_U32, |size: u32| {
        summary(&patched(win10_value(), at, &size.to_le_bytes()))
    });
}

#[test]
fn parse_cache_is_total_over_win10_header_size() {
    assert_total("parse_cache win10 header", EXTREME_U32, |size: u32| {
        summary(&patched(win10_value(), 0, &size.to_le_bytes()))
    });
}

#[test]
fn parse_cache_is_total_over_win8_package_size() {
    let at = WIN8_ENTRY + 14 + utf16(PATH).len();
    assert_total(
        "parse_cache win8 package size",
        &[0u16, 1, 0xFFFF],
        |size| summary(&patched(win8_value(), at, &size.to_le_bytes())),
    );
}

#[test]
fn parse_cache_is_total_over_truncation() {
    for (name, value) in [("win10", win10_value()), ("win8", win8_value())] {
        assert_total(
            &format!("parse_cache {name} (truncated)"),
            &(0..=value.len()).collect::<Vec<_>>(),
            |n| summary(&value[..n]),
        );
    }
}

/// A tag record's size is read out of evidence; near `u32::MAX` it must stop
/// the walk, not overflow the offset arithmetic.
#[test]
fn data_tags_is_total_over_record_size() {
    assert_total("data_tags", EXTREME_U32, |size: u32| {
        let mut data = EXECUTED_TAG.to_le_bytes().to_vec();
        data.extend_from_slice(&size.to_le_bytes());
        data.extend_from_slice(&[1, 0, 0, 0]);
        data_tags(&data).count()
    });
}

#[test]
fn data_tags_is_total_over_truncation() {
    let mut data = 0x800u32.to_le_bytes().to_vec();
    data.extend_from_slice(&2u32.to_le_bytes());
    data.extend_from_slice(&[0x64, 0x86, 0, 0]);
    data.extend_from_slice(&EXECUTED_TAG.to_le_bytes());
    data.extend_from_slice(&4u32.to_le_bytes());
    data.extend_from_slice(&[1, 0, 0, 0]);
    assert_total(
        "data_tags (truncated)",
        &(0..=data.len()).collect::<Vec<_>>(),
        |n| data_tags(&data[..n]).count(),
    );
}

#[test]
fn filetime_to_utc_is_total() {
    assert_total("filetime_to_utc", EXTREME_U64, filetime_to_utc);
}

#[test]
fn zero_is_unset_rather_than_the_1601_epoch() {
    assert!(filetime_to_utc(0).is_none());
    assert!(filetime_to_utc(u64::MAX).is_none());
}

/// What a slack scan produced: each entry's path and position.
fn slack_summary(slack: &[u8]) -> Vec<(String, usize)> {
    recover_slack(slack, Os::Windows10Creators, 0)
        .into_iter()
        .map(|e| (e.path, e.position))
        .collect()
}

#[test]
fn recover_slack_is_total_over_entry_size() {
    // A whole entry 5 bytes into the slack, then another after it.
    let mut slack = vec![0u8; 5];
    slack.extend(win10_entry(PATH, FT, &[]));
    slack.extend(win10_entry(PATH_B, FT, &[]));
    assert_eq!(slack_summary(&slack).len(), 2);
    assert_total("recover_slack entry size", EXTREME_U32, |size: u32| {
        slack_summary(&patched(slack.clone(), 5 + 8, &size.to_le_bytes()))
    });
}

#[test]
fn recover_slack_is_total_over_truncation() {
    let slack = recovered_slack();
    assert_eq!(slack_summary(&slack).len(), 2);
    assert_total(
        "recover_slack truncated",
        &(0..=slack.len()).collect::<Vec<_>>(),
        |n| slack_summary(&slack[..n]),
    );
}

#[test]
fn recover_slack_is_linear_over_signatures_only() {
    assert_total(
        "recover_slack signatures only",
        &[12usize, 13, 4096, 65_536],
        |n| {
            let found = recover_slack(&b"10ts".repeat(n / 4), Os::Windows10, 0).len();
            assert_eq!(found, 0, "{n}");
            found
        },
    );
}
