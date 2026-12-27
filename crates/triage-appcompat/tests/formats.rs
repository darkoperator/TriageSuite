//! Format tests over the public API, ports of upstream `FormatTests`.
//! The values come from the shared `common` builders (`CacheBuilder`).

mod common;

mod win10 {
    use crate::common::{tags, when, win10, win10_entry, win10_entry_bytes};
    use chrono::{TimeZone, Utc};
    use triage_appcompat::{parse_cache, Cache, Executed, Os, EXECUTED_TAG};

    fn paths(c: &Cache) -> Vec<&str> {
        c.entries.iter().map(|e| e.path.as_str()).collect()
    }

    const ONE: [u8; 4] = [1, 0, 0, 0];
    const ZERO: [u8; 4] = [0; 4];
    const AMD64: [u8; 2] = [0x64, 0x86];

    #[test]
    fn windows10_executed_is_tag_0x100() {
        // Issue #6: "the last 4 bytes are 1" only works when tag 0x100 is last.
        let value = win10(
            true,
            &[
                win10_entry(
                    r"C:\a.exe",
                    when(),
                    &tags(&[
                        (0x200, &ZERO),
                        (0x800, &AMD64),
                        (EXECUTED_TAG, &ONE),
                        (0x20, &ZERO),
                    ]),
                ),
                win10_entry(
                    r"C:\b.exe",
                    when(),
                    &tags(&[(0x200, &ZERO), (0x800, &AMD64), (0x40, &ONE)]),
                ),
                win10_entry(
                    r"C:\c.exe",
                    when(),
                    &tags(&[(0x200, &ONE), (EXECUTED_TAG, &ONE)]),
                ),
                win10_entry(
                    r"C:\d.exe",
                    when(),
                    &tags(&[(0x200, &ZERO), (0x800, &AMD64)]),
                ),
            ],
        );
        let c = parse_cache(&value, false).unwrap();
        assert_eq!(c.os, Os::Windows10Creators);
        assert_eq!(
            paths(&c),
            [r"C:\a.exe", r"C:\b.exe", r"C:\c.exe", r"C:\d.exe"]
        );
        let executed: Vec<Executed> = c.entries.iter().map(|e| e.executed).collect();
        assert_eq!(
            executed,
            [Executed::Yes, Executed::No, Executed::Yes, Executed::No]
        );
        let t = c.entries[0].modified_time.unwrap();
        assert_eq!(t, Utc.with_ymd_and_hms(2024, 5, 6, 7, 8, 9).unwrap());
        assert_eq!(c.entries[0].filetime, when() as u64);
        let positions: Vec<usize> = c.entries.iter().map(|e| e.position).collect();
        assert_eq!(positions, [0, 1, 2, 3]);
        assert_eq!(c.entries[0].path_size, 16);
        assert!(!c.entries[0].from_slack);
    }

    #[test]
    fn windows10_entries_with_little_or_no_data_are_read() {
        // An entry with less than 4 bytes of data stopped parsing (the
        // executed check read before the data).
        let value = win10(
            false,
            &[
                win10_entry(r"C:\a.exe", when(), &[]),
                win10_entry(r"C:\b.exe", 0, &[1, 2]),
                win10_entry(r"C:\c.exe", when(), &tags(&[(EXECUTED_TAG, &ONE)])),
            ],
        );
        let c = parse_cache(&value, false).unwrap();
        assert_eq!(c.os, Os::Windows10);
        assert_eq!(paths(&c), [r"C:\a.exe", r"C:\b.exe", r"C:\c.exe"]);
        assert_eq!(c.entries[1].modified_time, None);
        assert_eq!(c.entries[1].filetime, 0);
        assert_eq!(c.entries[2].executed, Executed::Yes);
        assert!(c.errors.is_empty(), "{:?}", c.errors);
    }

    #[test]
    fn truncated_windows10_value_keeps_the_entries_before() {
        let value = win10(
            true,
            &[
                win10_entry(r"C:\a.exe", when(), &tags(&[(EXECUTED_TAG, &ONE)])),
                win10_entry(r"C:\b.exe", when(), &tags(&[(EXECUTED_TAG, &ONE)])),
            ],
        );
        let cut = &value[..value.len() - 6];
        let c = parse_cache(cut, false).unwrap();
        assert_eq!(paths(&c), [r"C:\a.exe"]);
        assert_eq!(c.errors.len(), 1, "{:?}", c.errors);
        assert!(c.errors[0].contains("Entry 1"), "{:?}", c.errors);
    }

    /// Ruling 4: a path past its entry ends the walk with an error; the
    /// valid entry after it is not read.
    #[test]
    fn win10_path_past_its_entry_stops_the_walk() {
        let mut bad = win10_entry(r"C:\a.exe", when(), &tags(&[(EXECUTED_TAG, &ONE)]));
        let entry_size = u32::from_le_bytes(bad[8..12].try_into().unwrap());
        bad[12..14].copy_from_slice(&(entry_size as u16).to_le_bytes());
        let good = win10_entry(r"C:\b.exe", when(), &tags(&[(EXECUTED_TAG, &ONE)]));
        let c = parse_cache(&win10(true, &[bad, good]), false).unwrap();
        assert!(c.entries.is_empty(), "{:?}", c.entries);
        assert_eq!(c.errors.len(), 1, "{:?}", c.errors);
        assert!(c.errors[0].contains("Path size"), "{:?}", c.errors);
    }

    #[test]
    fn odd_path_size_ends_in_a_replacement_char() {
        let value = win10(true, &[win10_entry_bytes(&[0x41, 0, 0x42], when(), &[])]);
        let c = parse_cache(&value, false).unwrap();
        assert_eq!(paths(&c), ["A\u{FFFD}"]);
        assert_eq!(c.entries[0].path_size, 3);
        assert!(c.errors.is_empty(), "{:?}", c.errors);
    }

    #[test]
    fn win10_paths_lose_the_nt_prefix() {
        let value = win10(true, &[win10_entry(r"\??\C:\a.exe", when(), &[])]);
        let c = parse_cache(&value, false).unwrap();
        assert_eq!(paths(&c), [r"C:\a.exe"]);
    }

    /// The old rule ("the last 4 bytes are 1") said executed here.
    #[test]
    fn not_executed_when_last_four_bytes_are_one_but_no_tag() {
        let value = win10(
            true,
            &[win10_entry(r"C:\a.exe", when(), &tags(&[(0x800, &ONE)]))],
        );
        let c = parse_cache(&value, false).unwrap();
        assert_eq!(c.entries[0].executed, Executed::No);
    }

    #[test]
    fn data_size_past_the_entry_is_an_error() {
        let mut e = win10_entry(r"C:\a.exe", when(), &ONE);
        let at = e.len() - 8; // the data-size field
        e[at..at + 4].copy_from_slice(&5u32.to_le_bytes());
        let c = parse_cache(&win10(true, &[e]), false).unwrap();
        assert!(c.entries.is_empty());
        assert_eq!(c.errors.len(), 1, "{:?}", c.errors);
        assert!(
            c.errors[0].starts_with("Entry 0 at offset 0x34: Data size 0x5"),
            "{:?}",
            c.errors
        );
    }

    #[test]
    fn wrong_signature_stops_the_walk() {
        let mut value = win10(true, &[]);
        value.extend_from_slice(b"10ts");
        value.extend_from_slice(&[0; 12]);
        // "10ts" at the header size makes it Win10; an entry of size 0 lacks
        // its path size.
        let c = parse_cache(&value, false).unwrap();
        assert!(c.entries.is_empty());
        assert_eq!(c.errors.len(), 1, "{:?}", c.errors);
        let mut value = win10(true, &[win10_entry(r"C:\a.exe", when(), &[])]);
        value.extend_from_slice(b"XXXX\0\0\0\0\0\0\0\0");
        let c = parse_cache(&value, false).unwrap();
        assert_eq!(paths(&c), [r"C:\a.exe"]);
        assert!(c.errors.is_empty());
    }
}

mod win8 {
    use crate::common::{when, win8};
    use triage_appcompat::{parse_cache, Executed, Os};

    #[test]
    fn windows8() {
        let value = win8(
            true,
            &[
                (r"\??\C:\a.exe", when(), 0x2, &[9, 9, 9]),
                (r"C:\b.exe", when(), 0x4, &[]),
            ],
        );
        let c = parse_cache(&value, false).unwrap();
        assert_eq!(c.os, Os::Windows81);
        let paths: Vec<&str> = c.entries.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(paths, [r"C:\a.exe", r"C:\b.exe"]);
        let executed: Vec<Executed> = c.entries.iter().map(|e| e.executed).collect();
        assert_eq!(executed, [Executed::Yes, Executed::No]);
        assert_eq!(c.entries[1].filetime, when() as u64);
        assert!(c.entries[1].modified_time.is_some());
        assert_eq!(c.entries[1].position, 1);
        assert!(c.errors.is_empty(), "{:?}", c.errors);

        let c = parse_cache(&win8(false, &[(r"C:\a.exe", when(), 0, &[])]), false).unwrap();
        assert_eq!(c.os, Os::Windows80);
        assert_eq!(c.entries.len(), 1);
    }

    #[test]
    fn truncated_windows8_value_keeps_the_entries_before() {
        let value = win8(
            false,
            &[
                (r"C:\a.exe", when(), 0x2, &[]),
                (r"C:\b.exe", when(), 0x2, &[]),
            ],
        );
        let c = parse_cache(&value[..value.len() - 6], false).unwrap();
        assert_eq!(c.entries.len(), 1);
        assert_eq!(c.errors.len(), 1, "{:?}", c.errors);
        assert!(c.errors[0].contains("Entry 1"), "{:?}", c.errors);
    }
}

mod table {
    use crate::common::{table, when};
    use triage_appcompat::{parse_cache, Cache, Executed, Os};

    fn paths(c: &Cache) -> Vec<&str> {
        c.entries.iter().map(|e| e.path.as_str()).collect()
    }

    fn executed(c: &Cache) -> Vec<Executed> {
        c.entries.iter().map(|e| e.executed).collect()
    }

    #[test]
    fn windows7_layout_is_checked_against_the_data() {
        for is32 in [true, false] {
            let value = table(
                true,
                is32,
                &[(r"\??\C:\a.exe", when(), 0x2), (r"C:\b.exe", when(), 0)],
            );
            // The architecture value can be wrong (or missing, when 64-bit is assumed).
            for hint in [true, false] {
                let c = parse_cache(&value, hint).unwrap();
                let os = if is32 {
                    Os::Windows7x86
                } else {
                    Os::Windows7x64
                };
                assert_eq!(c.os, os, "is32 {is32} hint {hint}");
                assert_eq!(paths(&c), [r"C:\a.exe", r"C:\b.exe"]);
                assert_eq!(executed(&c), [Executed::Yes, Executed::No]);
                assert!(c.errors.is_empty(), "{:?}", c.errors);
                // A layout other than the hinted one is a warning in the cache, not stderr.
                if hint == is32 {
                    assert!(c.warnings.is_empty(), "{:?}", c.warnings);
                } else {
                    let bits = if is32 { 32 } else { 64 };
                    assert_eq!(
                        c.warnings,
                        [format!("The AppCompatCache entries are laid out as on {bits} bit Windows, which is how they will be read")]
                    );
                }
            }
        }
    }

    #[test]
    fn vista() {
        for is32 in [true, false] {
            let value = table(
                false,
                is32,
                &[(r"C:\a.exe", when(), 0x2), (r"C:\b.exe", when(), 0)],
            );
            let c = parse_cache(&value, !is32).unwrap();
            assert_eq!(c.os, Os::Vista);
            assert_eq!(paths(&c), [r"C:\a.exe", r"C:\b.exe"]);
            // Windows 2003 has the file size where 32-bit Vista has the flags.
            let expected = if is32 {
                [Executed::NotApplicable; 2]
            } else {
                [Executed::Yes, Executed::No]
            };
            assert_eq!(executed(&c), expected, "is32 {is32}");
            assert_eq!(c.entries[1].filetime, when() as u64);
            assert!(c.entries[1].modified_time.is_some());
        }
    }

    #[test]
    fn damaged_windows7_entry_is_reported_and_the_rest_read() {
        let mut value = table(
            true,
            false,
            &[
                (r"C:\a.exe", when(), 0x2),
                (r"C:\b.exe", when(), 0),
                (r"C:\c.exe", when(), 0),
            ],
        );
        // Entry 1's path offset past the end.
        value[128 + 48 + 8..128 + 48 + 16].copy_from_slice(&0x7FFF_FFFFi64.to_le_bytes());
        let c = parse_cache(&value, false).unwrap();
        assert_eq!(paths(&c), [r"C:\a.exe", r"C:\c.exe"]);
        let positions: Vec<usize> = c.entries.iter().map(|e| e.position).collect();
        assert_eq!(positions, [0, 2]);
        assert_eq!(c.errors.len(), 1, "{:?}", c.errors);
        assert!(c.errors[0].contains("Entry 1"), "{:?}", c.errors);
    }

    #[test]
    fn count_past_the_data_stops_with_one_error() {
        let mut value = table(
            true,
            false,
            &[(r"C:\a.exe", when(), 0x2), (r"C:\b.exe", when(), 0)],
        );
        value[4..8].copy_from_slice(&0x7FFF_FFFFu32.to_le_bytes());
        let c = parse_cache(&value, false).unwrap();
        assert_eq!(&paths(&c)[..2], [r"C:\a.exe", r"C:\b.exe"]);
        // Entries 2 and up read the path data as entries, which may add errors.
        let last = c.errors.last().expect("an error");
        assert!(last.contains("past the end"), "{:?}", c.errors);
    }
}

mod xp {
    use crate::common::xp;
    use chrono::{TimeZone, Utc};
    use triage_appcompat::{parse_cache, Executed, Os};

    /// A FILETIME `years` years and `days` days before 2024-05-06 07:08:09 UTC.
    fn ft(years: i32, days: i64) -> i64 {
        let t = Utc.with_ymd_and_hms(2024 - years, 5, 6, 7, 8, 9).unwrap()
            - chrono::Duration::days(days);
        (t.timestamp() + 11_644_473_600) * 10_000_000
    }

    #[test]
    fn windows_xp_entries_are_the_lru_array_in_order() {
        // 3 of 96 slots used; the LRU array lists them most recently updated first.
        let value = xp(
            &[2, 0, 1],
            &[
                (r"C:\old.exe", ft(3, 0), ft(0, 2)),
                (r"C:\older.exe", ft(4, 0), ft(0, 3)),
                (r"C:\new.exe", ft(1, 0), ft(0, 0)),
            ],
        );
        // XP x64 uses the Windows 2003 format, so the hint never matters.
        for hint in [true, false] {
            let c = parse_cache(&value, hint).unwrap();
            assert_eq!(c.os, Os::WindowsXp);
            let paths: Vec<&str> = c.entries.iter().map(|e| e.path.as_str()).collect();
            assert_eq!(paths, [r"C:\new.exe", r"C:\old.exe", r"C:\older.exe"]);
            let positions: Vec<usize> = c.entries.iter().map(|e| e.position).collect();
            assert_eq!(positions, [0, 1, 2]);
            assert!(c
                .entries
                .iter()
                .all(|e| e.executed == Executed::NotApplicable && e.path_size == 528));
            assert_eq!(c.entries[0].filetime, ft(1, 0) as u64);
            assert!(c.entries[0].modified_time.is_some());
            assert!(c.errors.is_empty(), "{:?}", c.errors);
        }
    }

    #[test]
    fn xp_duplicate_slot_is_an_error() {
        let value = xp(&[0, 0], &[(r"C:\a.exe", ft(0, 0), ft(0, 0))]);
        let c = parse_cache(&value, true).unwrap();
        assert_eq!(c.entries.len(), 1);
        assert_eq!(c.errors.len(), 1, "{:?}", c.errors);
        assert!(c.errors[0].contains("more than once"), "{:?}", c.errors);
    }

    #[test]
    fn xp_lru_count_over_96_is_clamped() {
        // Every one of the 96 LRU positions names a distinct slot.
        let lru: Vec<u32> = (0..96).collect();
        let mut value = xp(&lru, &[]);
        value[8..12].copy_from_slice(&200u32.to_le_bytes());
        let c = parse_cache(&value, true).unwrap();
        assert_eq!(c.errors.len(), 1, "{:?}", c.errors);
        assert!(c.errors[0].contains("room for 96"), "{:?}", c.errors);
        assert_eq!(c.entries.len(), 96);
    }

    #[test]
    fn xp_path_stops_at_nul_and_is_trimmed() {
        let mut value = xp(&[0], &[]);
        let p: Vec<u8> = "  C:\\x.exe \0junk"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        value[400..400 + p.len()].copy_from_slice(&p);
        let c = parse_cache(&value, true).unwrap();
        assert_eq!(c.entries[0].path, r"C:\x.exe");
    }
}
