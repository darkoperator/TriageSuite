//! `$J` parent paths as they were when each record was written: MFTECmd
//! 2026.10.4's `UsnRewind.GetParentPaths`.
//!
//! The `$MFT` directories are the state at the end of the journal. Walking
//! the records from newest to oldest, a `RenameOldName` record gives the name
//! and parent its entry had before that rename, and the newest record of an
//! entry the state does not hold (a directory since deleted and its record
//! reused) gives its name and parent at that time. Technique by Yogesh Khatri
//! (CyberCX, `usnjrnl_rewind`), as upstream credits it.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;

use crate::mft::MftPathIndex;
use crate::usn::{visit_usn_entries, UsnEntry, UsnVisitError};

/// `(5 << 16) | 5`: the root directory, entry 5 sequence 5.
const ROOT_KEY: u64 = (5 << 16) | 5;

/// What the rewind needs of one `$J` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RewindEntry {
    pub entry: u64,
    pub sequence: u16,
    pub parent_entry: u64,
    pub parent_sequence: u16,
    /// `UpdateReasons` has `RenameOldName`.
    pub rename_old: bool,
    pub name: String,
}

/// `UsnRewind.Key`: the entry number shifted over the 16-bit sequence.
fn key(entry: u64, sequence: u16) -> u64 {
    (entry << 16) | u64::from(sequence)
}

/// `UsnRewind.KeyString`: `{entry:X8}-{sequence:X8}`.
fn key_string(key: u64) -> String {
    format!("{:08X}-{:08X}", key >> 16, key & 0xFFFF)
}

/// `UsnRewind.GetParentPaths`: one parent path per entry, in the same order.
/// `entries` are in file (USN) order.
pub fn parent_paths(index: &MftPathIndex, entries: &[RewindEntry]) -> Vec<Arc<str>> {
    let mut rewind = Rewind::new(index);
    let mut paths: Vec<Arc<str>> = Vec::with_capacity(entries.len());
    for e in entries.iter().rev() {
        let parent = key(e.parent_entry, e.parent_sequence);
        rewind.record(key(e.entry, e.sequence), parent, e.rename_old, &e.name);
        paths.push(rewind.resolve(parent));
    }
    paths.reverse();
    paths
}

/// [`parent_paths`] for every V2/V3 entry of the journal at `j_path`, without
/// holding every entry: the same paths, kept as one 4-byte id per entry.
///
/// Only an entry whose own key a lookup can reach changes anything
/// observable: a lookup starts at an entry's parent key and follows parent
/// keys taken from entries or from the `$MFT` seed, and the cache is dropped
/// only for keys a lookup touched. So pass A collects those parent keys, and
/// pass B keeps each entry's parent key plus, for the entries whose own key is
/// among them, the key, `RenameOldName` and name. The walk runs over that.
pub fn journal_parent_paths<E>(
    index: &MftPathIndex,
    j_path: &Path,
) -> Result<ParentPaths, UsnVisitError<E>> {
    // Pass A: every key a lookup can reach.
    let mut reachable: HashSet<u64> = index
        .rewind_seed()
        .map(|(_, _, _, parent_entry, parent_sequence)| key(parent_entry, parent_sequence))
        .collect();
    scan(j_path, |e| {
        reachable.insert(key(e.parent_entry, e.parent_sequence));
    })?;

    // Pass B: each entry's parent key, and the changes that can matter.
    let mut parents: Vec<u64> = Vec::new();
    let mut changes: Vec<Change> = Vec::new();
    scan(j_path, |e| {
        let own = key(e.entry, e.sequence);
        if reachable.contains(&own) {
            changes.push(Change {
                at: parents.len(),
                own,
                rename_old: e.reasons & RENAME_OLD_NAME != 0,
                name: e.name.into_boxed_str(),
            });
        }
        parents.push(key(e.parent_entry, e.parent_sequence));
    })?;
    drop(reachable);

    let mut rewind = Rewind::new(index);
    let mut ids: Vec<u32> = vec![0; parents.len()];
    let mut table: Vec<Arc<str>> = Vec::new();
    let mut table_ids: HashMap<Arc<str>, u32> = HashMap::new();
    let mut pending = changes.iter().rev().peekable();
    for (at, &parent) in parents.iter().enumerate().rev() {
        while let Some(change) = pending.next_if(|c| c.at == at) {
            rewind.record(change.own, parent, change.rename_old, &change.name);
        }
        let path = rewind.resolve(parent);
        let id = match table_ids.get(&path) {
            Some(&id) => id,
            None => {
                let id = u32::try_from(table.len()).unwrap_or(u32::MAX);
                table.push(Arc::clone(&path));
                table_ids.insert(path, id);
                id
            }
        };
        if let Some(slot) = ids.get_mut(at) {
            *slot = id;
        }
    }
    Ok(ParentPaths { ids, table })
}

/// Every V2/V3 entry of the journal, for a visitor that cannot fail.
fn scan<E>(j_path: &Path, mut visitor: impl FnMut(UsnEntry)) -> Result<(), UsnVisitError<E>> {
    match visit_usn_entries(j_path, |entry| {
        visitor(entry);
        Ok::<(), std::convert::Infallible>(())
    }) {
        Ok(()) => Ok(()),
        Err(UsnVisitError::Parse(error)) => Err(UsnVisitError::Parse(error)),
        Err(UsnVisitError::Visitor(never)) => match never {},
    }
}

/// `UsnEntry.UpdateReasonFlag.RenameOldName`.
pub const RENAME_OLD_NAME: u32 = 0x0000_1000;

/// One entry whose own key a lookup can reach.
struct Change {
    /// The entry's position in the journal.
    at: usize,
    own: u64,
    rename_old: bool,
    name: Box<str>,
}

/// One parent path per journal entry, each distinct path stored once.
#[derive(Debug, Default)]
pub struct ParentPaths {
    ids: Vec<u32>,
    table: Vec<Arc<str>>,
}

impl ParentPaths {
    /// The parent path of the `at`-th entry (empty past the end).
    pub fn get(&self, at: usize) -> &str {
        self.ids
            .get(at)
            .and_then(|&id| self.table.get(id as usize))
            .map_or("", |path| &**path)
    }

    pub fn len(&self) -> usize {
        self.ids.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }
}

/// The walk's state: each key's name and parent key, and the paths cached by
/// parent key until a change touches a key one of them used, or adds a key
/// one of them lacked.
struct Rewind<'a> {
    index: &'a MftPathIndex,
    state: HashMap<u64, (&'a str, u64)>,
    cache: HashMap<u64, Arc<str>>,
    used: HashSet<u64>,
    missing: HashSet<u64>,
}

impl<'a> Rewind<'a> {
    /// The seed: every `$MFT` directory, later ones replacing earlier ones
    /// with the same key (`state[key] =`).
    fn new(index: &'a MftPathIndex) -> Self {
        let mut state = HashMap::new();
        for (entry, sequence, name, parent_entry, parent_sequence) in index.rewind_seed() {
            state.insert(
                key(entry, sequence),
                (name, key(parent_entry, parent_sequence)),
            );
        }
        Rewind {
            index,
            state,
            cache: HashMap::new(),
            used: HashSet::new(),
            missing: HashSet::new(),
        }
    }

    /// One entry, walking newest first: a `RenameOldName` record gives the
    /// name and parent the entry had before that rename; the newest record of
    /// an entry the state does not have gives its name and parent then.
    fn record(&mut self, own: u64, parent: u64, rename_old: bool, name: &'a str) {
        let changed = if rename_old {
            self.state.get(&own) != Some(&(name, parent))
        } else {
            !self.state.contains_key(&own)
        };
        if changed {
            self.state.insert(own, (name, parent));
            self.changed(own);
        }
    }

    fn changed(&mut self, key: u64) {
        if self.used.contains(&key) || self.missing.contains(&key) {
            self.cache.clear();
            self.used.clear();
            self.missing.clear();
        }
    }

    /// The path of the directory `parent`: its names from the root down. A
    /// key the state lacks, or one seen twice, ends the walk with
    /// `GetFullParentPath`'s answer for it, or the `PathUnknown` form for that
    /// key when the `$MFT` cannot place it either.
    fn resolve(&mut self, parent: u64) -> Arc<str> {
        if let Some(path) = self.cache.get(&parent) {
            return Arc::clone(path);
        }
        let mut names: Vec<&str> = Vec::new();
        let mut seen = HashSet::new();
        let mut at = parent;
        let fallback;
        loop {
            if at == ROOT_KEY {
                self.used.insert(at);
                names.push(".");
                break;
            }
            let known = if seen.insert(at) {
                self.state.get(&at).copied()
            } else {
                None
            };
            let Some((name, next)) = known else {
                self.missing.insert(at);
                // `at & 0xFFFF` is the 16-bit sequence the key was built from.
                let mft = self.index.full_parent_path(at >> 16, (at & 0xFFFF) as u16);
                fallback = if mft.contains("PathUnknown") {
                    format!(r".\PathUnknown\Directory with ID 0x{}", key_string(at))
                } else {
                    mft
                };
                names.push(&fallback);
                break;
            };
            self.used.insert(at);
            names.push(name);
            at = next;
        }
        names.reverse();
        let path: Arc<str> = Arc::from(names.join("\\"));
        self.cache.insert(parent, Arc::clone(&path));
        path
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mft::{MftPathIndex, TestDir};

    const ROOT: (u64, u16) = (5, 5);

    /// An index holding the root and `dirs` `(entry, sequence, name, parent,
    /// unassociated)`, as `Mft.BuildMaps` would have found them.
    fn index(dirs: &[TestDir<'_>]) -> MftPathIndex {
        let mut all = vec![(5, 5, ".", ROOT, false)];
        all.extend_from_slice(dirs);
        MftPathIndex::from_test_dirs(&all)
    }

    fn entry(key: (u64, u16), parent: (u64, u16), name: &str) -> RewindEntry {
        RewindEntry {
            entry: key.0,
            sequence: key.1,
            parent_entry: parent.0,
            parent_sequence: parent.1,
            rename_old: false,
            name: name.to_string(),
        }
    }

    fn rename_old(key: (u64, u16), parent: (u64, u16), name: &str) -> RewindEntry {
        RewindEntry {
            rename_old: true,
            ..entry(key, parent, name)
        }
    }

    fn strs(paths: &[Arc<str>]) -> Vec<&str> {
        paths.iter().map(|p| &**p).collect()
    }

    #[test]
    fn rename_old_name_gives_the_path_before_the_rename() {
        let index = index(&[(100, 1, "new", ROOT, false)]);
        let entries = [
            entry((200, 1), (100, 1), "f"),
            rename_old((100, 1), ROOT, "old"),
            entry((100, 1), ROOT, "new"),
        ];
        assert_eq!(strs(&parent_paths(&index, &entries)), [r".\old", ".", "."]);
    }

    /// The cache by parent key is dropped when a change touches a key a
    /// cached path used: the newest child keeps the current name.
    #[test]
    fn a_cached_path_is_dropped_when_its_directory_is_renamed() {
        let index = index(&[(100, 1, "new", ROOT, false)]);
        let entries = [
            entry((200, 1), (100, 1), "older"),
            rename_old((100, 1), ROOT, "old"),
            entry((201, 1), (100, 1), "newer"),
        ];
        assert_eq!(
            strs(&parent_paths(&index, &entries)),
            [r".\old", ".", r".\new"]
        );
    }

    /// The `$MFT` record 300 now holds a file (sequence 5); the journal
    /// remembers directory 300-4. Its newest record (the FileDelete) names it
    /// for every older record. A child written after the directory's last
    /// record would be walked before the rewind learns the name.
    #[test]
    fn deleted_and_reused_directory_gets_its_journal_name() {
        let index = index(&[]);
        let entries = [
            entry((300, 4), ROOT, "gone"),
            entry((301, 1), (300, 4), "child"),
            entry((300, 4), ROOT, "gone"),
        ];
        let paths = parent_paths(&index, &entries);
        assert_eq!(&*paths[1], r".\gone");

        // Upstream walks newest first: with no record of 300-4 newer than the
        // child, the child's parent is unknown when it is resolved.
        let entries = [
            entry((300, 4), ROOT, "gone"),
            entry((301, 1), (300, 4), "child"),
        ];
        assert_eq!(
            &*parent_paths(&index, &entries)[1],
            r".\PathUnknown\Directory with ID 0x0000012C-00000004"
        );
    }

    #[test]
    fn unknown_parent_uses_path_unknown_marker() {
        let index = index(&[]);
        let entries = [entry((400, 1), (0x12C, 4), "x")];
        assert_eq!(
            strs(&parent_paths(&index, &entries)),
            [r".\PathUnknown\Directory with ID 0x0000012C-00000004"]
        );
    }

    /// A directory from an extension record whose base record is gone is in
    /// the `$MFT` directory map but not in the rewind seed:
    /// `GetFullParentPath`'s answer is used verbatim.
    #[test]
    fn unknown_parent_known_to_mft_uses_mft_path() {
        let index = index(&[
            (300, 2, "ext", (310, 1), true),
            (310, 1, "base", ROOT, false),
        ]);
        let entries = [entry((400, 1), (300, 2), "x")];
        assert_eq!(strs(&parent_paths(&index, &entries)), [r".\base\ext"]);
    }

    /// A chain the journal makes circular stops at the key it saw twice,
    /// which resolves through the `$MFT` (here: unknown).
    #[test]
    fn a_cycle_in_the_rewound_state_terminates() {
        let index = index(&[]);
        let entries = [
            entry((500, 1), (600, 1), "child"),
            rename_old((600, 1), (700, 1), "a"),
            rename_old((700, 1), (600, 1), "b"),
        ];
        assert_eq!(
            &*parent_paths(&index, &entries)[0],
            r".\PathUnknown\Directory with ID 0x00000258-00000001\b\a"
        );
    }

    /// `entries` as a `$J` of V2 records.
    fn journal(entries: &[RewindEntry]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for e in entries {
            let name: Vec<u8> = e.name.encode_utf16().flat_map(u16::to_le_bytes).collect();
            let size = (0x3C + name.len()).div_ceil(8) * 8;
            let mut r = vec![0u8; size];
            r[0..4].copy_from_slice(&(size as u32).to_le_bytes());
            r[4..6].copy_from_slice(&2u16.to_le_bytes());
            let own = (u64::from(e.sequence) << 48) | e.entry;
            let parent = (u64::from(e.parent_sequence) << 48) | e.parent_entry;
            r[8..16].copy_from_slice(&own.to_le_bytes());
            r[16..24].copy_from_slice(&parent.to_le_bytes());
            let reasons: u32 = if e.rename_old { RENAME_OLD_NAME } else { 0x100 };
            r[40..44].copy_from_slice(&reasons.to_le_bytes());
            r[56..58].copy_from_slice(&(name.len() as u16).to_le_bytes());
            r[58..60].copy_from_slice(&0x3Cu16.to_le_bytes());
            r[0x3C..0x3C + name.len()].copy_from_slice(&name);
            bytes.extend(r);
        }
        bytes
    }

    /// The two-pass journal walk, which keeps only the changes a lookup can
    /// reach, gives exactly `parent_paths` over every entry.
    #[test]
    fn journal_walk_matches_parent_paths() {
        let index = index(&[
            (100, 1, "new", ROOT, false),
            (300, 2, "ext", (310, 1), true),
            (310, 1, "base", ROOT, false),
        ]);
        let entries = vec![
            entry((300, 4), ROOT, "gone"),
            entry((200, 1), (100, 1), "older"),
            entry((301, 1), (300, 4), "child"),
            rename_old((100, 1), ROOT, "old"),
            entry((201, 1), (100, 1), "newer"),
            entry((300, 4), ROOT, "gone"),
            entry((400, 1), (300, 2), "x"),
            entry((401, 1), (0x12C, 4), "y"),
            entry((500, 1), (600, 1), "cyc"),
            rename_old((600, 1), (700, 1), "a"),
            rename_old((700, 1), (600, 1), "b"),
            entry((202, 1), (201, 1), "under-a-file"),
        ];
        let expected = parent_paths(&index, &entries);
        let temp = tempfile::tempdir().unwrap();
        let j = temp.path().join("$J");
        std::fs::write(&j, journal(&entries)).unwrap();
        let walked = journal_parent_paths::<std::convert::Infallible>(&index, &j)
            .unwrap_or_else(|_| panic!("journal walk failed"));
        assert_eq!(walked.len(), entries.len());
        let walked: Vec<&str> = (0..walked.len()).map(|i| walked.get(i)).collect();
        assert_eq!(walked, strs(&expected));
        assert_eq!(walked[2], r".\gone");
        assert_eq!(walked[1], r".\old");
    }

    /// The journal walk equals `parent_paths` on a few hundred random small
    /// journals: a key space small enough that parents, renames, reused
    /// directories and cycles collide often, a few `$MFT` seed directories,
    /// and the root itself sometimes written as an entry.
    #[test]
    fn journal_walk_matches_parent_paths_on_random_journals() {
        /// xorshift64*: deterministic, no dependency.
        struct Rng(u64);
        impl Rng {
            fn below(&mut self, bound: u64) -> u64 {
                self.0 ^= self.0 >> 12;
                self.0 ^= self.0 << 25;
                self.0 ^= self.0 >> 27;
                self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) % bound
            }
            /// Entry 6..=11 with sequence 1..=2, or the root one time in
            /// `root_odds`.
            fn key(&mut self, root_odds: u64) -> (u64, u16) {
                if self.below(root_odds) == 0 {
                    ROOT
                } else {
                    (6 + self.below(6), 1 + self.below(2) as u16)
                }
            }
            fn name(&mut self) -> &'static str {
                ["a", "b", "c", "d"][self.below(4) as usize]
            }
        }
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
        let temp = tempfile::tempdir().unwrap();
        let j = temp.path().join("$J");
        for case in 0..300 {
            let mut seeds: Vec<TestDir<'_>> = Vec::new();
            for _ in 0..rng.below(4) {
                let (e, s) = rng.key(u64::MAX);
                if seeds.iter().all(|d| d.0 != e) {
                    let parent = rng.key(3);
                    seeds.push((e, s, rng.name(), parent, false));
                }
            }
            let index = index(&seeds);
            let entries: Vec<RewindEntry> = (0..1 + rng.below(16))
                .map(|_| RewindEntry {
                    rename_old: rng.below(3) == 0,
                    ..entry(rng.key(8), rng.key(3), rng.name())
                })
                .collect();
            let expected = parent_paths(&index, &entries);
            std::fs::write(&j, journal(&entries)).unwrap();
            let walked = journal_parent_paths::<std::convert::Infallible>(&index, &j)
                .unwrap_or_else(|_| panic!("case {case}: journal walk failed"));
            let walked: Vec<&str> = (0..walked.len()).map(|i| walked.get(i)).collect();
            assert_eq!(
                walked,
                strs(&expected),
                "case {case}: {seeds:?} {entries:?}"
            );
        }
    }

    #[test]
    fn no_entries_give_no_paths() {
        assert!(parent_paths(&index(&[]), &[]).is_empty());
    }
}
