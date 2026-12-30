//! Entries left in the slack of the value's cell (`Slack`): the space after
//! the data when the cache shrank, or older data the cell was reused over.
//! They are entries that dropped out of the cache. Only the Windows 8 to 11
//! formats can be found there, since their entries start with a signature and
//! say how big they are.

use crate::read::{ascii4, fits};
use crate::{win10, win8, Cache, Os, ShimEntry};

/// The whole, plausible entries in `slack`, numbered from `first_position`
/// and marked `from_slack` (`Slack.Recover`). Windows 8.0 entries are found
/// by `"00ts"`; Windows 8.1, 10 and 11 entries by `"10ts"`. Every other format
/// has no signature to find, so its slack gives nothing.
///
/// The scan tries every offset holding the signature. An offset that does not
/// start a whole, plausible entry (slack that starts mid-entry, garbage after
/// a signature, an entry cut off at the end) moves the scan one byte on; a
/// recovered entry moves it past that entry.
pub fn recover_slack(slack: &[u8], os: Os, first_position: usize) -> Vec<ShimEntry> {
    let mut entries: Vec<ShimEntry> = Vec::new();
    let signature: &[u8; 4] = match os {
        Os::Windows80 => b"00ts",
        Os::Windows81 | Os::Windows10 | Os::Windows10Creators => b"10ts",
        _ => return entries,
    };
    let windows10 = matches!(os, Os::Windows10 | Os::Windows10Creators);
    let mut i: u64 = 0;
    while fits(slack, i, 12) {
        if ascii4(slack, i).as_ref() != Some(signature) {
            i = i.saturating_add(1);
            continue;
        }
        let position = first_position.saturating_add(entries.len());
        let read = if windows10 {
            win10::read_entry(slack, i, position)
        } else {
            win8::read_entry(slack, i, signature, position)
        };
        match read {
            // `next` is past the entry's 12-byte header, so the scan advances.
            Ok((mut entry, next)) if plausible(&entry) => {
                entry.from_slack = true;
                entries.push(entry);
                i = next;
            }
            _ => i = i.saturating_add(1),
        }
    }
    entries
}

/// A non-empty path of whole UTF-16 characters without control characters
/// other than tab, which packaged apps' entries carry (`Slack.Plausible`).
fn plausible(entry: &ShimEntry) -> bool {
    !entry.path.is_empty()
        && entry.path_size.is_multiple_of(2)
        && entry.path.chars().all(|c| c >= '\u{20}' || c == '\t')
}

/// The entries in the slack of `cache`'s value that are no longer in the
/// cache, numbered on from its last entry (`AppCompatCache.LoadCaches`). The
/// slack usually holds an older copy of entries that still are; those are
/// dropped by [`ShimEntry::key`].
pub fn slack_entries(cache: &Cache, slack: &[u8]) -> Vec<ShimEntry> {
    let live: std::collections::HashSet<String> =
        cache.entries.iter().map(ShimEntry::key).collect();
    let mut recovered: Vec<ShimEntry> = recover_slack(slack, cache.os, 0)
        .into_iter()
        .filter(|e| !live.contains(&e.key()))
        .collect();
    for (n, entry) in recovered.iter_mut().enumerate() {
        entry.position = cache.entries.len().saturating_add(n);
    }
    recovered
}

/// The value builders the integration tests use, so the slack tests build
/// entries with the same layouts.
#[cfg(test)]
#[path = "../tests/common/mod.rs"]
mod test_common;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{parse_cache, Executed};

    use super::test_common::{
        recovered_slack, utf16, when, win10, win10_entry, win10_entry_bytes, win8,
    };

    fn paths(entries: &[ShimEntry]) -> Vec<&str> {
        entries.iter().map(|e| e.path.as_str()).collect()
    }

    fn positions(entries: &[ShimEntry]) -> Vec<usize> {
        entries.iter().map(|e| e.position).collect()
    }

    #[test]
    fn slack_entries_are_recovered() {
        let slack = recovered_slack();
        let found = recover_slack(&slack, Os::Windows10Creators, 10);
        assert_eq!(paths(&found), [r"C:\evicted.exe", r"C:\also.exe"]);
        assert_eq!(positions(&found), [10, 11]);
        assert!(found.iter().all(|e| e.from_slack));
        assert_eq!(found[0].executed, Executed::Yes);

        assert!(recover_slack(&slack, Os::Windows7x64, 0).is_empty());
    }

    #[test]
    fn win8_slack_uses_its_own_signature() {
        // A Windows 8.0 value's one entry, without its 128-byte header.
        let value = win8(false, &[(r"C:\eight.exe", when(), 0x2, &[])]);
        let mut slack = vec![0u8; 7];
        slack.extend_from_slice(&value[128..]);

        let found = recover_slack(&slack, Os::Windows80, 0);
        assert_eq!(paths(&found), [r"C:\eight.exe"]);
        assert_eq!(found[0].executed, Executed::Yes);
        assert!(found[0].from_slack);

        assert!(recover_slack(&slack, Os::Windows81, 0).is_empty());
    }

    #[test]
    fn slack_rejects_odd_path_size_and_control_chars() {
        let mut odd = utf16(r"C:\x.exe");
        odd.truncate(3);
        for path in [odd, utf16("C:\\\u{1}.exe"), Vec::new()] {
            let slack = win10_entry_bytes(&path, when(), &[]);
            assert!(
                recover_slack(&slack, Os::Windows10, 0).is_empty(),
                "{path:?}"
            );
        }
        let packaged = "Microsoft.App_8wekyb3d8bbwe\tApp";
        let slack = win10_entry(packaged, when(), &[]);
        assert_eq!(paths(&recover_slack(&slack, Os::Windows10, 0)), [packaged]);
    }

    #[test]
    fn slack_copies_of_live_entries_are_dropped() {
        let a = win10_entry(r"C:\A.exe", when(), &[]);
        let b = win10_entry(r"C:\Dir\B.exe", when(), &[]);
        let cache = parse_cache(&win10(true, &[a, b]), false).unwrap();
        assert_eq!(cache.entries.len(), 2);

        let mut slack = win10_entry(r"c:\dir\b.EXE", when(), &[]);
        slack.extend(win10_entry(r"C:\C.exe", when(), &[]));
        slack.extend(win10_entry(r"C:\A.exe", when() + 10_000_000, &[]));

        let found = slack_entries(&cache, &slack);
        assert_eq!(paths(&found), [r"C:\C.exe", r"C:\A.exe"]);
        assert_eq!(positions(&found), [2, 3]);
        assert_eq!(found[1].filetime, (when() + 10_000_000).cast_unsigned());
    }

    #[test]
    fn slack_shorter_than_12_bytes_is_empty() {
        let entry = win10_entry(r"C:\x.exe", when(), &[]);
        for n in 0..12 {
            assert!(recover_slack(&entry[..n], Os::Windows10, 0).is_empty());
        }
        assert!(recover_slack(b"10ts10ts10t", Os::Windows10, 0).is_empty());
    }

    fn entry(path: &str, filetime: u64, timed: bool) -> ShimEntry {
        ShimEntry {
            position: 0,
            path: path.to_string(),
            path_size: 0,
            modified_time: timed.then(|| crate::filetime_to_utc(filetime)).flatten(),
            filetime,
            executed: Executed::No,
            from_slack: false,
        }
    }

    #[test]
    fn key_matches_cacheentry_getkey() {
        assert_eq!(entry(r"C:\x.exe", 132_699, true).key(), r"132699C:\X.EXE");
        assert_eq!(entry(r"C:\x.exe", 5, false).key(), r"0C:\X.EXE");
        assert_eq!(entry("straße.exe", 132_699, true).key(), "132699STRAßE.EXE");
        // Moved from AppCompatTriage's dedup_key, which this replaced.
        assert_eq!(entry(r"c:\Foo.exe", 7, false).key(), r"0C:\FOO.EXE");
        assert_eq!(
            entry(r"c:\x.exe", 100, true).key(),
            entry(r"C:\X.EXE", 100, true).key()
        );
    }
}
