//! What MFTECmd's `LogFileRows` reads from the `$MFT` of the same volume
//! (`-m`): the records by entry number and by key, their first attribute
//! offset, their name and parent for paths, and their attribute names.
//!
//! Upstream keeps the whole `Mft`; this keeps one small summary per record
//! that `Mft.FileRecords` or `Mft.FreeFileRecords` holds: the base records
//! with their extension records' attributes merged in, and the extension
//! records themselves with their own attributes.

use std::collections::HashMap;
use std::path::Path;

use crate::error::Result;
use crate::mft::{MftPathIndex, MftTable, MftVisitError};
use crate::record::{AttributeBody, FileRecord, RecordKey};

/// The root directory's entry: its target path is `.`.
const ROOT_ENTRY: u64 = 5;
const NAME_TYPE_DOS: u8 = 2;

/// One `$MFT` record, as `LogFileRows` uses it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetRecord {
    /// `FirstAttributeOffset`, as stored.
    pub first_attribute_offset: i16,
    /// The first non-DOS `$FILE_NAME`, else the first: (name, parent entry,
    /// parent sequence).
    pub name: Option<(String, u64, u16)>,
    /// Every attribute's (type, name or ""), in record order.
    pub attribute_names: Vec<(u32, String)>,
}

impl TargetRecord {
    fn of(record: &FileRecord) -> Self {
        let file_names = || {
            record.attributes.iter().filter_map(|a| match &a.body {
                AttributeBody::FileName(f) => Some(f),
                _ => None,
            })
        };
        let name = file_names()
            .find(|f| f.name_type != NAME_TYPE_DOS)
            .or_else(|| file_names().next())
            .map(|f| (f.name.clone(), f.parent_entry, f.parent_sequence));
        TargetRecord {
            first_attribute_offset: record.first_attribute_offset,
            name,
            attribute_names: record
                .attributes
                .iter()
                .map(|a| (a.attr_type, a.name.clone()))
                .collect(),
        }
    }
}

/// The `$MFT` lookups of `LogFileRows`.
pub struct LogTargetIndex {
    index: MftPathIndex,
    records: Vec<TargetRecord>,
    /// `_byEntry`: free records, then in-use records, each in file order, a
    /// later one replacing an earlier one with the same entry number.
    by_entry: HashMap<u64, usize>,
    /// `FileRecords.TryGetValue(key)`, else `FreeFileRecords`.
    by_key: HashMap<RecordKey, usize>,
}

/// One record of the build pass: its set, file offset, key and entry.
struct Seen {
    in_use: bool,
    offset: u64,
    key: RecordKey,
    entry: u64,
}

impl LogTargetIndex {
    /// One [`MftTable::visit_merged`] pass and one
    /// [`MftTable::visit_extension_records`] pass over `path`, the `$MFT`
    /// `table` was built from.
    pub fn build(table: MftTable, path: &Path) -> Result<LogTargetIndex> {
        let mut records = Vec::new();
        let mut seen = Vec::new();
        let mut add = |record: &FileRecord| {
            seen.push(Seen {
                in_use: record.in_use(),
                offset: record.offset,
                key: record.key(),
                entry: u64::from(record.entry_number),
            });
            records.push(TargetRecord::of(record));
            Ok::<(), std::convert::Infallible>(())
        };
        let parse_error = |e: MftVisitError<std::convert::Infallible>| match e {
            MftVisitError::Parse(e) => e,
            MftVisitError::Visitor(never) => match never {},
        };
        table.visit_merged(path, &mut add).map_err(parse_error)?;
        table
            .visit_extension_records(path, &mut add)
            .map_err(parse_error)?;

        // Upstream's dictionaries are in file order within each set.
        let mut order: Vec<usize> = (0..seen.len()).collect();
        order.sort_by_key(|&i| (seen[i].in_use, seen[i].offset));
        let by_entry = order.iter().map(|&i| (seen[i].entry, i)).collect();
        // Keys are unique within each set; an in-use key wins.
        let mut by_key = HashMap::with_capacity(seen.len());
        let in_use_first = order.iter().filter(|&&i| seen[i].in_use);
        for &i in in_use_first.chain(order.iter().filter(|&&i| !seen[i].in_use)) {
            by_key.entry(seen[i].key).or_insert(i);
        }
        Ok(LogTargetIndex {
            index: table.into_index(),
            records,
            by_entry,
            by_key,
        })
    }

    fn by_entry(&self, entry: i64) -> Option<&TargetRecord> {
        let entry = u64::try_from(entry).ok()?;
        self.by_entry.get(&entry).and_then(|&i| self.records.get(i))
    }

    /// `TargetPath`: `.` for the root, else the record's path; `""` when no
    /// record has that entry number or it has no `$FILE_NAME`.
    pub fn target_path(&self, entry: i64) -> String {
        match self.by_entry(entry) {
            Some(_) if entry == ROOT_ENTRY as i64 => ".".to_string(),
            Some(record) => self.path_of(record),
            None => String::new(),
        }
    }

    /// The record with this reference's key: in use, else free.
    pub fn open_target(&self, entry: u64, sequence: u16) -> Option<&TargetRecord> {
        let key = RecordKey {
            entry,
            sequence: i64::from(sequence),
        };
        self.by_key.get(&key).and_then(|&i| self.records.get(i))
    }

    /// `PathOf`: `{full parent path}\{name}`, or `""` without a name.
    pub fn path_of(&self, record: &TargetRecord) -> String {
        record
            .name
            .as_ref()
            .map(|(name, entry, sequence)| {
                format!("{}\\{name}", self.index.full_parent_path(*entry, *sequence))
            })
            .unwrap_or_default()
    }

    /// The `FirstAttributeOffset` of the record with this entry number.
    pub fn first_attribute_offset(&self, entry: i64) -> Option<i16> {
        self.by_entry(entry).map(|r| r.first_attribute_offset)
    }

    /// `GetFullParentPath` of a parent reference.
    pub fn parent_path(&self, entry: u64, sequence: u16) -> String {
        self.index.full_parent_path(entry, sequence)
    }
}

/// Synthetic `$MFT` files for this module's and the row builder's tests.
#[cfg(test)]
pub(crate) mod testutil {
    use super::LogTargetIndex;
    use crate::mft::MftTable;
    use crate::record::testutil::{
        build_record, file_name_content, resident_attribute, standard_info_content,
    };

    pub const IN_USE: u16 = 1;
    pub const DIR: u16 = 2;

    pub fn si() -> Vec<u8> {
        resident_attribute(0x10, "", &standard_info_content(0x48))
    }

    /// A `$FILE_NAME` of `name_type` under `parent`.
    pub fn fname(parent: (u64, u16), name_type: u8, name: &str) -> Vec<u8> {
        resident_attribute(
            0x30,
            "",
            &file_name_content(parent.0, parent.1, name_type, name),
        )
    }

    /// A 0x400-byte record with this entry, sequence, flags and base record.
    pub fn file_record(
        entry: u32,
        sequence: u16,
        flags: u16,
        base: (u64, u16),
        attributes: &[Vec<u8>],
    ) -> Vec<u8> {
        let mut raw = build_record(attributes);
        raw[0x10..0x12].copy_from_slice(&sequence.to_le_bytes());
        raw[0x16..0x18].copy_from_slice(&flags.to_le_bytes());
        raw[0x20..0x28].copy_from_slice(&((u64::from(base.1) << 48) | base.0).to_le_bytes());
        raw[0x2C..0x30].copy_from_slice(&entry.to_le_bytes());
        raw
    }

    /// The root directory 5-5.
    pub fn root() -> Vec<u8> {
        file_record(5, 5, IN_USE | DIR, (0, 0), &[si(), fname((5, 5), 1, ".")])
    }

    /// The targets of an `$MFT` made of `records`.
    pub fn targets(records: &[Vec<u8>]) -> LogTargetIndex {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("$MFT");
        std::fs::write(&path, records.concat()).expect("write $MFT");
        let table = MftTable::build(&path).expect("an $MFT");
        LogTargetIndex::build(table, &path).expect("targets")
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::*;
    use crate::record::testutil::resident_attribute;

    fn users() -> Vec<u8> {
        file_record(
            30,
            1,
            IN_USE | DIR,
            (0, 0),
            &[si(), fname((5, 5), 1, "Users")],
        )
    }

    #[test]
    fn target_path_root_is_dot_and_unknown_entry_is_empty() {
        let file = file_record(
            40,
            3,
            IN_USE,
            (0, 0),
            &[
                si(),
                fname((30, 1), 2, "A~1.TXT"),
                fname((30, 1), 1, "a.txt"),
            ],
        );
        let t = targets(&[root(), users(), file]);
        assert_eq!(t.target_path(5), ".");
        assert_eq!(t.target_path(30), r".\Users");
        // the first non-DOS name
        assert_eq!(t.target_path(40), r".\Users\a.txt");
        assert_eq!(t.target_path(999), "");
        assert_eq!(t.target_path(-1), "");
        assert_eq!(t.parent_path(30, 1), r".\Users");
        assert_eq!(
            t.parent_path(77, 2),
            r".\PathUnknown\Directory with ID 0x0000004D-00000002"
        );
    }

    #[test]
    fn a_record_without_a_file_name_has_no_path() {
        let nameless = file_record(40, 3, IN_USE, (0, 0), &[si()]);
        let t = targets(&[root(), nameless]);
        assert_eq!(t.target_path(40), "");
        assert_eq!(t.first_attribute_offset(40), Some(0x38));
        assert_eq!(t.first_attribute_offset(41), None);
    }

    #[test]
    fn in_use_record_wins_its_entry_over_a_later_free_one() {
        let live = file_record(40, 3, IN_USE, (0, 0), &[si(), fname((5, 5), 1, "live.txt")]);
        // freed since: its sequence moved on, and its key is 40-3 too
        let free = file_record(40, 4, 0, (0, 0), &[si(), fname((5, 5), 1, "old.txt")]);
        let t = targets(&[root(), live, free]);
        assert_eq!(t.target_path(40), r".\live.txt");
        let by_key = t.open_target(40, 3).expect("40-3");
        assert_eq!(by_key.name.as_ref().map(|n| n.0.as_str()), Some("live.txt"));
        assert!(t.open_target(40, 4).is_none());
    }

    #[test]
    fn a_later_free_record_replaces_an_earlier_one_by_entry() {
        let first = file_record(40, 3, 0, (0, 0), &[si(), fname((5, 5), 1, "first.txt")]);
        let second = file_record(40, 6, 0, (0, 0), &[si(), fname((5, 5), 1, "second.txt")]);
        let t = targets(&[root(), first, second]);
        assert_eq!(t.target_path(40), r".\second.txt");
        // free keys are the sequence before it was freed
        assert!(t.open_target(40, 2).is_some() && t.open_target(40, 5).is_some());
    }

    #[test]
    fn extension_records_are_targets_with_their_own_attributes() {
        let base = file_record(
            40,
            3,
            IN_USE | DIR,
            (0, 0),
            &[si(), fname((5, 5), 1, "dir")],
        );
        let index = resident_attribute(0xA0, "$I30", &[0u8; 8]);
        let extension = file_record(41, 1, IN_USE, (40, 3), &[index]);
        let t = targets(&[root(), base, extension]);
        let ext = t.open_target(41, 1).expect("the extension record");
        assert_eq!(ext.attribute_names, [(0xA0, "$I30".to_string())]);
        assert_eq!(t.target_path(41), "");
        // the base record has them merged in
        let base = t.open_target(40, 3).expect("the base record");
        assert_eq!(
            base.attribute_names,
            [
                (0x10, String::new()),
                (0x30, String::new()),
                (0xA0, "$I30".to_string())
            ]
        );
    }

    #[test]
    fn a_duplicate_key_is_not_a_target() {
        let first = file_record(
            40,
            3,
            IN_USE,
            (0, 0),
            &[si(), fname((5, 5), 1, "first.txt")],
        );
        let again = file_record(
            40,
            3,
            IN_USE,
            (0, 0),
            &[si(), fname((5, 5), 1, "again.txt")],
        );
        // a later duplicate extension record is skipped too
        let ext = file_record(41, 1, IN_USE, (40, 3), &[]);
        let ext_again = file_record(41, 1, IN_USE, (40, 3), &[fname((5, 5), 1, "x")]);
        let t = targets(&[root(), first, again, ext, ext_again]);
        assert_eq!(t.target_path(40), r".\first.txt");
        assert_eq!(t.open_target(41, 1).map(|r| r.name.clone()), Some(None));
    }
}
