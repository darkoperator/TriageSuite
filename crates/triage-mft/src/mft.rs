use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use crate::dotnet::{decode_cp1252, flags_to_string, get_extension, guid_to_string, SI_FLAGS};
use crate::error::{MftriageError, Result};
use crate::record::{
    parse_file_record, AttributeBody, DataBody, FileNameAttr, FileRecord, RecordKey, RecordKind,
    StandardInfo,
};
use serde::Serialize;
use triage_core::output::dataset::DotNetBool;

/// One `$MFT` CSV row: MFTECmd 2026.10.4's `MFTRecordOut` in its CSV map's
/// column order (`Program.cs:2108-2179`), without the resident-data columns
/// that need `--ir` (Ruling R4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct MftRecord {
    pub entry_number: u32,
    pub sequence_number: u16,
    pub in_use: DotNetBool,
    pub parent_entry_number: u64,
    pub parent_sequence_number: u16,
    pub parent_path: String,
    pub file_name: String,
    pub extension: String,
    pub file_size: u64,
    pub reference_count: i32,
    pub reparse_target: String,
    pub is_directory: DotNetBool,
    pub has_ads: DotNetBool,
    pub is_ads: DotNetBool,
    #[serde(rename = "SI<FN")]
    pub timestomped: DotNetBool,
    #[serde(rename = "uSecZeros")]
    pub usec_zeros: DotNetBool,
    pub copied: DotNetBool,
    pub si_flags: String,
    pub name_type: String,
    pub created0x10: String,
    pub created0x30: String,
    pub last_modified0x10: String,
    pub last_modified0x30: String,
    pub last_record_change0x10: String,
    pub last_record_change0x30: String,
    pub last_access0x10: String,
    pub last_access0x30: String,
    pub update_sequence_number: i64,
    pub logfile_sequence_number: i64,
    pub security_id: i32,
    pub object_id_file_droid: String,
    pub logged_util_stream: String,
    pub zone_id_contents: String,
    pub source_file: PathBuf,
    /// The record's `ParseErrors`, joined with `"; "`; empty when it has none.
    pub parse_errors: String,
}

/// One file-listing row: MFTECmd's `FileListEntry`, plus `SourceFile`
/// (Ruling R8: rows of several volumes share one listing file).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct FileListingRecord {
    pub full_path: String,
    pub extension: String,
    pub is_directory: DotNetBool,
    pub file_size: u64,
    pub created0x10: String,
    pub last_modified0x10: String,
    pub source_file: PathBuf,
}

impl From<&MftRecord> for FileListingRecord {
    /// `FileListEntry(MFTRecordOut)`: `FullPath` is `ParentPath` and
    /// `FileName` joined by a backslash, nothing more, so the root directory
    /// is `.\.`.
    fn from(record: &MftRecord) -> Self {
        Self {
            full_path: format!("{}\\{}", record.parent_path, record.file_name),
            extension: record.extension.clone(),
            is_directory: record.is_directory,
            file_size: record.file_size,
            created0x10: record.created0x10.clone(),
            last_modified0x10: record.last_modified0x10.clone(),
            source_file: record.source_file.clone(),
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct MftParseOptions {
    pub include_dos_names: bool,
    pub include_all_file_name_timestamps: bool,
}

/// The directory map of `Mft.BuildMaps`: every directory's first non-DOS
/// `$FILE_NAME` (after extension records are merged), by record key.
#[derive(Debug, Clone, Default)]
pub struct MftPathIndex {
    /// In `BuildMaps` order: in-use records, then free records, each in file
    /// order, then the unassociated extension directories. A directory whose
    /// key an earlier one already took is kept here (the journal rewind seed
    /// takes every directory) but is not in `by_key`.
    dirs: Vec<DirEntry>,
    /// The first entry of `dirs` with each key, as `_directoryNameMap`'s
    /// `ContainsKey` check keeps the first.
    by_key: HashMap<RecordKey, usize>,
}

#[derive(Debug, Clone)]
struct DirEntry {
    key: RecordKey,
    name: String,
    /// The `$FILE_NAME` parent reference: entry and sequence.
    parent: (u64, u16),
    /// From an extension record whose base record is not in the `$MFT`.
    unassociated: bool,
}

/// A directory's name and parent, from its first non-DOS `$FILE_NAME`.
#[derive(Debug, Clone)]
struct DirName {
    name: String,
    parent: (u64, u16),
}

/// The `$MFT` after upstream's `Mft` constructor: the record size, which
/// records are visited, the extension records each one absorbs, and the
/// directory map.
pub struct MftTable {
    record_size: usize,
    index: MftPathIndex,
    /// One [`Slot`] per record, in file order.
    slots: Vec<Slot>,
    /// `ExtensionFileRecords`: the offsets of the extension records naming each
    /// base key, in file order. Only lists that have a base record are kept.
    extensions: HashMap<RecordKey, Vec<u64>>,
    /// The offset of the record each extension list merges into: the in-use
    /// record with that key, else the free one.
    merge_targets: HashMap<RecordKey, u64>,
    /// Records whose key an earlier record of the same set already took
    /// (Ruling R14).
    skipped_duplicates: Vec<u64>,
    /// The allocated size (0x1C) of the first in-use record that took its
    /// key: upstream's `FileRecords.Values.First().AllocatedRecordSize`.
    first_in_use_allocated_size: Option<i32>,
    /// `FileRecords` and `FreeFileRecords`: the offset of the first record of
    /// each set with each key (extension records included, under their own
    /// key). Built in pass 1 either way; kept for `--de`.
    in_use_keys: HashMap<RecordKey, u64>,
    free_keys: HashMap<RecordKey, u64>,
}

/// Where a record [`MftTable::locate`] found sits, and what merges into it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordLocation {
    /// The record's byte offset in the `$MFT`.
    pub offset: u64,
    /// Found in `FileRecords` (true) or `FreeFileRecords` (false).
    pub in_use: bool,
    /// The offsets of the extension records whose attributes upstream appends
    /// to this record, in file order: empty unless it is their merge target.
    pub extensions: Vec<u64>,
}

/// What the visit passes do with one record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Slot {
    /// Not a FILE record, an extension record, or a duplicate key.
    Skip,
    /// The first in-use record with its key: visited in pass 2.
    InUse,
    /// The first free record with its key: visited in pass 3.
    Free,
    /// An extension record that is the first record of its set (in use or
    /// free) with its own key: in upstream's `FileRecords` or
    /// `FreeFileRecords` with its own attributes, but not visited by
    /// [`MftTable::visit_merged`].
    Extension,
}

#[derive(Debug)]
pub enum MftVisitError<E> {
    Parse(MftriageError),
    Visitor(E),
}

/// The FILE record sizes `Mft` accepts: 1024 normally, 4096 on 4Kn disks
/// (`Mft.cs:57`).
const MIN_RECORD_SIZE: u32 = 0x100;
const MAX_RECORD_SIZE: u32 = 0x10000;
/// The smallest `$MFT` `Mft` opens, and the bytes of it [`first_record_size`]
/// reads.
const HEAD_SIZE: usize = 0x20;
/// The root directory's key.
const ROOT_KEY: RecordKey = RecordKey {
    entry: 5,
    sequence: 5,
};
const INVALID_HEADER: &str = "Invalid header! Expected 'FILE' Signature.";
const READ_BUFFER: usize = 1 << 20;

/// The FILE record size, from the allocated size at 0x1C of the first record,
/// checked as `Mft.cs:35-60` checks it. `head` is the start of the file
/// (0x20 bytes are enough) and `file_len` its length.
///
/// The size is checked before any record is read, so a size of 0 (which made
/// older MFTECmd loop forever) or one that is not a power of two is an error.
pub fn first_record_size(head: &[u8], file_len: u64) -> Result<usize> {
    if file_len < HEAD_SIZE as u64 || head.get(0..4) != Some(b"FILE".as_slice()) {
        return Err(malformed_mft(INVALID_HEADER));
    }
    let Some(size) = head
        .get(0x1C..0x20)
        .and_then(|bytes| bytes.try_into().ok())
        .map(i32::from_le_bytes)
    else {
        return Err(malformed_mft(INVALID_HEADER));
    };
    match u32::try_from(size) {
        Ok(valid)
            if (MIN_RECORD_SIZE..=MAX_RECORD_SIZE).contains(&valid) && valid.is_power_of_two() =>
        {
            Ok(valid as usize)
        }
        _ => Err(malformed_mft(format!(
            "Invalid FILE record size 0x{size:X} in the first record (expected a power of two such as 0x400)"
        ))),
    }
}

/// Fills `buf` from `reader` and returns how much was read: less than
/// `buf.len()` only at the end of the input (`Mft.ReadFully`).
fn read_fully(reader: &mut impl Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut total = 0;
    while let Some(rest) = buf.get_mut(total..).filter(|rest| !rest.is_empty()) {
        match reader.read(rest) {
            Ok(0) => break,
            Ok(read) => total += read,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

/// Reads the record at the reader's position into `raw`, zero-filling a
/// partial last record as `Mft.cs:70-74` does. `None` at the end of the file.
fn read_record(reader: &mut impl Read, raw: &mut [u8]) -> std::io::Result<Option<usize>> {
    let read = read_fully(reader, raw)?;
    if read == 0 {
        return Ok(None);
    }
    if let Some(rest) = raw.get_mut(read..) {
        rest.fill(0);
    }
    Ok(Some(read))
}

/// The first non-DOS `$FILE_NAME` of `record`, as a directory map value.
fn first_dir_name(record: &FileRecord) -> Option<DirName> {
    record
        .attributes
        .iter()
        .find_map(|attribute| match &attribute.body {
            AttributeBody::FileName(file_name) if file_name.name_type != NAME_TYPE_DOS => {
                Some(DirName {
                    name: file_name.name.clone(),
                    parent: (file_name.parent_entry, file_name.parent_sequence),
                })
            }
            _ => None,
        })
}

/// A directory record that may enter the directory map.
struct DirCandidate {
    key: RecordKey,
    offset: u64,
    own: Option<DirName>,
}

/// What pass 1 keeps of each record: no attributes beyond the directory names.
#[derive(Default)]
struct PassOne {
    slots: Vec<Slot>,
    in_use_keys: HashMap<RecordKey, u64>,
    free_keys: HashMap<RecordKey, u64>,
    skipped_duplicates: Vec<u64>,
    extensions: HashMap<RecordKey, Vec<u64>>,
    /// Base keys in the order their first extension record was seen.
    extension_order: Vec<RecordKey>,
    /// Per base key, the first non-DOS name in any of its extension records
    /// (merged into a directory base record).
    extension_name: HashMap<RecordKey, DirName>,
    /// Per base key, the first non-DOS name in one of its extension records
    /// that is itself a directory (used when there is no base record).
    extension_dir_name: HashMap<RecordKey, DirName>,
    in_use_dirs: Vec<DirCandidate>,
    free_dirs: Vec<DirCandidate>,
    first_in_use_allocated_size: Option<i32>,
}

impl PassOne {
    /// `Mft.cs:91-148` for one record.
    fn add(&mut self, record: &FileRecord, offset: u64) {
        let mut slot = Slot::Skip;
        if record.kind == RecordKind::File {
            let key = record.key();
            let (keys, set) = if record.in_use() {
                (&mut self.in_use_keys, Slot::InUse)
            } else {
                (&mut self.free_keys, Slot::Free)
            };
            let first = match keys.entry(key) {
                Entry::Vacant(vacant) => {
                    vacant.insert(offset);
                    if set == Slot::InUse {
                        self.first_in_use_allocated_size
                            .get_or_insert(record.allocated_size);
                    }
                    true
                }
                Entry::Occupied(_) => {
                    self.skipped_duplicates.push(offset);
                    false
                }
            };
            if record.is_extension() {
                if first {
                    slot = Slot::Extension;
                }
                // Added even when the record's own key is a duplicate.
                let base = RecordKey {
                    entry: record.base_entry,
                    sequence: i64::from(record.base_sequence),
                };
                match self.extensions.entry(base) {
                    Entry::Vacant(vacant) => {
                        self.extension_order.push(base);
                        vacant.insert(vec![offset]);
                    }
                    Entry::Occupied(mut occupied) => occupied.get_mut().push(offset),
                }
                if let Some(name) = first_dir_name(record) {
                    if record.is_directory() {
                        self.extension_dir_name
                            .entry(base)
                            .or_insert_with(|| name.clone());
                    }
                    self.extension_name.entry(base).or_insert(name);
                }
            } else if first {
                slot = set;
                if record.is_directory() {
                    let candidate = DirCandidate {
                        key,
                        offset,
                        own: first_dir_name(record),
                    };
                    if set == Slot::InUse {
                        self.in_use_dirs.push(candidate);
                    } else {
                        self.free_dirs.push(candidate);
                    }
                }
            }
        }
        self.slots.push(slot);
    }

    /// `ProcessExtensionBlocks`, then `BuildMaps` over the in-use records, the
    /// free records and the unassociated extension records.
    fn finish(self, record_size: usize) -> MftTable {
        let PassOne {
            slots,
            in_use_keys,
            free_keys,
            skipped_duplicates,
            mut extensions,
            extension_order,
            mut extension_name,
            extension_dir_name,
            in_use_dirs,
            free_dirs,
            first_in_use_allocated_size,
        } = self;

        let merge_targets: HashMap<RecordKey, u64> = extension_order
            .iter()
            .filter_map(|key| {
                in_use_keys
                    .get(key)
                    .or_else(|| free_keys.get(key))
                    .map(|&offset| (*key, offset))
            })
            .collect();

        let mut index = MftPathIndex::default();
        for candidate in in_use_dirs.into_iter().chain(free_dirs) {
            // Own names first, then the merged extension records' names.
            let merged = merge_targets.get(&candidate.key) == Some(&candidate.offset);
            let name = candidate.own.or_else(|| {
                merged
                    .then(|| extension_name.remove(&candidate.key))
                    .flatten()
            });
            if let Some(name) = name {
                index.push(candidate.key, name, false);
            }
        }
        for key in &extension_order {
            if merge_targets.contains_key(key) || index.by_key.contains_key(key) {
                continue;
            }
            if let Some(name) = extension_dir_name.get(key) {
                index.push(*key, name.clone(), true);
            }
        }

        extensions.retain(|key, _| merge_targets.contains_key(key));
        MftTable {
            record_size,
            index,
            slots,
            extensions,
            merge_targets,
            skipped_duplicates,
            first_in_use_allocated_size,
            in_use_keys,
            free_keys,
        }
    }
}

impl MftTable {
    /// Pass 1: reads every record once, keeping only what the directory map
    /// and the merge need.
    pub fn build(path: &Path) -> Result<MftTable> {
        let file = File::open(path)?;
        let file_len = file.metadata()?.len();
        let mut reader = BufReader::with_capacity(READ_BUFFER, file);
        let mut head = [0u8; HEAD_SIZE];
        let read = read_fully(&mut reader, &mut head)?;
        let record_size = first_record_size(head.get(..read).unwrap_or_default(), file_len)
            .map_err(|e| match e {
                MftriageError::MalformedArtifact { message, .. } => {
                    MftriageError::MalformedArtifact {
                        path: path.to_path_buf(),
                        message,
                    }
                }
                other => other,
            })?;
        reader.rewind()?;

        let mut pass = PassOne::default();
        let mut raw = vec![0u8; record_size];
        let mut offset = 0u64;
        while let Some(read) = read_record(&mut reader, &mut raw)? {
            let record = parse_file_record(&mut raw, offset);
            pass.add(&record, offset);
            offset = offset.saturating_add(record_size as u64);
            if read < record_size {
                break;
            }
        }
        Ok(pass.finish(record_size))
    }

    pub fn index(&self) -> &MftPathIndex {
        &self.index
    }

    pub fn into_index(self) -> MftPathIndex {
        self.index
    }

    /// The offsets of the records skipped because an earlier record of the
    /// same set (in use or free) has their key: upstream logs a warning for
    /// each (`Mft.cs:110-128`).
    pub fn skipped_duplicates(&self) -> &[u64] {
        &self.skipped_duplicates
    }

    /// The allocated record size of the first in-use FILE record in file
    /// order, the one upstream's `FileRecords.Values.First()` returns (`--dd`
    /// multiplies its offset by it). `None` when no record is in use.
    pub fn first_in_use_allocated_size(&self) -> Option<i32> {
        self.first_in_use_allocated_size
    }

    /// Passes 2 and 3: the in-use base records, then the free base records,
    /// each in file order, with the attributes of their extension records
    /// appended in file order (`ProcessExtensionBlocks`). Extension records
    /// and duplicate keys are not visited. Extension records are re-read by
    /// offset through a second handle.
    pub fn visit_merged<E>(
        &self,
        path: &Path,
        mut visitor: impl FnMut(&FileRecord) -> std::result::Result<(), E>,
    ) -> std::result::Result<(), MftVisitError<E>> {
        let io = |e: std::io::Error| MftVisitError::Parse(e.into());
        let mut extension_file: Option<File> = None;
        let mut extension_raw = vec![0u8; self.record_size];
        let mut raw = vec![0u8; self.record_size];
        for pass in [Slot::InUse, Slot::Free] {
            let mut reader = BufReader::with_capacity(READ_BUFFER, File::open(path).map_err(io)?);
            let mut offset = 0u64;
            for &slot in &self.slots {
                if read_record(&mut reader, &mut raw).map_err(io)?.is_none() {
                    break;
                }
                if slot == pass {
                    let mut record = parse_file_record(&mut raw, offset);
                    self.merge_extensions(
                        &mut record,
                        path,
                        &mut extension_file,
                        &mut extension_raw,
                    )
                    .map_err(io)?;
                    visitor(&record).map_err(MftVisitError::Visitor)?;
                }
                offset = offset.saturating_add(self.record_size as u64);
            }
        }
        Ok(())
    }

    /// The extension records upstream keeps in `FileRecords` or
    /// `FreeFileRecords` (the first of their set with their own key), each
    /// with only its own attributes, in file order. [`Self::visit_merged`]
    /// skips them; `$LogFile` targets look them up by entry and key.
    pub fn visit_extension_records<E>(
        &self,
        path: &Path,
        mut visitor: impl FnMut(&FileRecord) -> std::result::Result<(), E>,
    ) -> std::result::Result<(), MftVisitError<E>> {
        let io = |e: std::io::Error| MftVisitError::Parse(e.into());
        if !self.slots.contains(&Slot::Extension) {
            return Ok(());
        }
        let mut raw = vec![0u8; self.record_size];
        let mut reader = BufReader::with_capacity(READ_BUFFER, File::open(path).map_err(io)?);
        let mut offset = 0u64;
        for &slot in &self.slots {
            if read_record(&mut reader, &mut raw).map_err(io)?.is_none() {
                break;
            }
            if slot == Slot::Extension {
                let record = parse_file_record(&mut raw, offset);
                visitor(&record).map_err(MftVisitError::Visitor)?;
            }
            offset = offset.saturating_add(self.record_size as u64);
        }
        Ok(())
    }

    /// The keys of the records with entry number `entry`, as upstream's
    /// `{entry:X8}-` prefix match finds them: those in `FileRecords`, else
    /// (when there are none) those in `FreeFileRecords`, each set in file
    /// order. A negative `--de` entry is passed as `entry as u32 as u64`,
    /// which is what its eight hex digits match.
    pub fn keys_for_entry(&self, entry: u64) -> Vec<RecordKey> {
        let matching = |keys: &HashMap<RecordKey, u64>| {
            let mut found: Vec<(u64, RecordKey)> = keys
                .iter()
                .filter(|(key, _)| key.entry == entry)
                .map(|(key, &offset)| (offset, *key))
                .collect();
            found.sort_unstable_by_key(|&(offset, _)| offset);
            found.into_iter().map(|(_, key)| key).collect::<Vec<_>>()
        };
        let in_use = matching(&self.in_use_keys);
        if in_use.is_empty() {
            matching(&self.free_keys)
        } else {
            in_use
        }
    }

    /// The record with `key`: the one in `FileRecords`, else the one in
    /// `FreeFileRecords`, as upstream's `--de` looks it up.
    pub fn locate(&self, key: RecordKey) -> Option<RecordLocation> {
        let (offset, in_use) = match self.in_use_keys.get(&key) {
            Some(&offset) => (offset, true),
            None => (*self.free_keys.get(&key)?, false),
        };
        let extensions = if self.merge_targets.get(&key) == Some(&offset) {
            self.extensions.get(&key).cloned().unwrap_or_default()
        } else {
            Vec::new()
        };
        Some(RecordLocation {
            offset,
            in_use,
            extensions,
        })
    }

    /// The record-size bytes of `path` at `offset`, with a partial last
    /// record zero-filled as the table read it. Empty past the end.
    pub fn read_raw(&self, path: &Path, offset: u64) -> std::io::Result<Vec<u8>> {
        let mut file = File::open(path)?;
        file.seek(SeekFrom::Start(offset))?;
        let mut raw = vec![0u8; self.record_size];
        if read_record(&mut file, &mut raw)?.is_none() {
            raw.clear();
        }
        Ok(raw)
    }

    fn merge_extensions(
        &self,
        record: &mut FileRecord,
        path: &Path,
        extension_file: &mut Option<File>,
        raw: &mut [u8],
    ) -> std::io::Result<()> {
        let key = record.key();
        if self.merge_targets.get(&key) != Some(&record.offset) {
            return Ok(());
        }
        let Some(offsets) = self.extensions.get(&key) else {
            return Ok(());
        };
        let file = match extension_file {
            Some(file) => file,
            None => extension_file.insert(File::open(path)?),
        };
        for &offset in offsets {
            file.seek(SeekFrom::Start(offset))?;
            if read_record(file, raw)?.is_none() {
                continue;
            }
            let extension = parse_file_record(raw, offset);
            record.attributes.extend(extension.attributes);
        }
        Ok(())
    }
}

/// A test directory: `(entry, sequence, name, parent, unassociated)`.
#[cfg(test)]
pub(crate) type TestDir<'a> = (u64, u16, &'a str, (u64, u16), bool);

impl MftPathIndex {
    fn push(&mut self, key: RecordKey, name: DirName, unassociated: bool) {
        let at = self.dirs.len();
        self.dirs.push(DirEntry {
            key,
            name: name.name,
            parent: name.parent,
            unassociated,
        });
        self.by_key.entry(key).or_insert(at);
    }

    /// An index of [`TestDir`] directories, in `BuildMaps` order, for other
    /// modules' unit tests.
    #[cfg(test)]
    pub(crate) fn from_test_dirs(dirs: &[TestDir<'_>]) -> MftPathIndex {
        let mut index = MftPathIndex::default();
        for &(entry, sequence, name, parent, unassociated) in dirs {
            index.push(
                RecordKey {
                    entry,
                    sequence: i64::from(sequence),
                },
                DirName {
                    name: name.to_string(),
                    parent,
                },
                unassociated,
            );
        }
        index
    }

    /// `Mft.GetFullParentPath` for the parent reference `entry`-`sequence`:
    /// the directory names from the root down, joined with `\`. A walk that
    /// leaves the map, or comes back to a directory it has seen, starts with
    /// `.\PathUnknown\Directory with ID 0x{key}` for the key it stopped on.
    /// With no root directory in the map, a chain that reaches the root key
    /// has no `.` in front, and the root itself is `""`, as upstream.
    pub fn full_parent_path(&self, parent_entry: u64, parent_sequence: u16) -> String {
        let mut key = RecordKey {
            entry: parent_entry,
            sequence: i64::from(parent_sequence),
        };
        let mut names: Vec<&str> = Vec::new();
        let mut seen = HashSet::new();
        while let Some(dir) = self.by_key.get(&key).and_then(|&at| self.dirs.get(at)) {
            if !seen.insert(key) {
                break;
            }
            names.push(&dir.name);
            if key == ROOT_KEY {
                break;
            }
            key = RecordKey {
                entry: dir.parent.0,
                sequence: i64::from(dir.parent.1),
            };
        }
        let marker;
        if key != ROOT_KEY {
            marker = format!(r".\PathUnknown\Directory with ID 0x{key}");
            names.push(&marker);
        }
        names.reverse();
        names.join("\\")
    }

    /// The `UsnRewind.GetParentPaths` seed: `(entry, sequence, name,
    /// parent entry, parent sequence)` for every directory that is not from an
    /// unassociated extension record, in-use records first. A free record's
    /// sequence is the one before it was freed, wrapped to 16 bits
    /// (`(ushort)(seq - 1)`, so 0 gives 0xFFFF). A later item with the same
    /// entry and sequence replaces an earlier one, as upstream's `state[key] =`.
    pub fn rewind_seed(&self) -> impl Iterator<Item = (u64, u16, &str, u64, u16)> {
        self.dirs.iter().filter(|dir| !dir.unassociated).map(|dir| {
            (
                dir.key.entry,
                // In-use: the sequence; free: sequence - 1, which is -1
                // for 0. The low 16 bits are upstream's wrapped value.
                dir.key.sequence as u16,
                dir.name.as_str(),
                dir.parent.0,
                dir.parent.1,
            )
        })
    }
}

/// Bounded-memory `$MFT` visitor: [`MftTable::build`] (pass 1), then
/// [`rows_for_record`] over each merged base record, in-use records first.
pub fn visit_mft<E>(
    path: impl AsRef<Path>,
    options: MftParseOptions,
    mut visitor: impl FnMut(MftRecord) -> std::result::Result<(), E>,
) -> std::result::Result<MftPathIndex, MftVisitError<E>> {
    visit_record_rows(path.as_ref(), options, |_, rows| {
        rows.into_iter().try_for_each(&mut visitor)
    })
}

/// [`visit_mft`] that hands the visitor each merged base record together with
/// its rows (in-use records first), for output that needs the record itself,
/// such as the `--dr` resident data dumps.
pub fn visit_mft_with_records<E>(
    path: &Path,
    options: MftParseOptions,
    mut visitor: impl FnMut(&FileRecord, &[MftRecord]) -> std::result::Result<(), E>,
) -> std::result::Result<MftPathIndex, MftVisitError<E>> {
    visit_record_rows(path, options, |record, rows| visitor(record, &rows))
}

/// The pass both visitors share; the rows are handed over owned so
/// [`visit_mft`] does not copy them.
fn visit_record_rows<E>(
    path: &Path,
    options: MftParseOptions,
    mut visitor: impl FnMut(&FileRecord, Vec<MftRecord>) -> std::result::Result<(), E>,
) -> std::result::Result<MftPathIndex, MftVisitError<E>> {
    let table = MftTable::build(path).map_err(MftVisitError::Parse)?;
    table.visit_merged(path, |record| {
        visitor(
            record,
            rows_for_record(table.index(), record, options, path),
        )
    })?;
    Ok(table.into_index())
}

const NAME_TYPE_DOS: u8 = 2;

/// One alternate data stream, as `GetAlternateDataStreams` yields it.
struct Ads<'a> {
    name: &'a str,
    size: u64,
    /// The stream's bytes when it is resident.
    resident: Option<&'a [u8]>,
}

/// `GetAlternateDataStreams`: every named `$DATA` attribute, skipping the
/// non-resident pieces that do not start at VCN 0, so a stream stored in
/// several extents (merged in from extension records) is one stream. A
/// resident stream's size is its attribute content length (`(ulong)` of the
/// signed field, as upstream casts it).
fn alternate_data_streams(record: &FileRecord) -> Vec<Ads<'_>> {
    record
        .attributes
        .iter()
        .filter(|attribute| !attribute.name.is_empty())
        .filter_map(|attribute| match &attribute.body {
            AttributeBody::Data(DataBody::NonResident {
                starting_vcn,
                actual_size,
            }) => (*starting_vcn == 0).then_some(Ads {
                name: &attribute.name,
                size: *actual_size,
                resident: None,
            }),
            AttributeBody::Data(DataBody::Resident(bytes)) => Some(Ads {
                name: &attribute.name,
                size: i64::from(attribute.content_length) as u64,
                resident: Some(bytes),
            }),
            _ => None,
        })
        .collect()
}

/// The file's size: 0 for a directory; else its unnamed `$DATA` stream's
/// (resident: its bytes; non-resident: the actual size); else, as MFTECmd's
/// `GetFileSize`, the first named stream's; else the first `$FILE_NAME`'s
/// logical size.
///
/// Deliberate difference: MFTECmd takes the first `$DATA` attribute it meets,
/// whichever stream or extent that is. When a file's attributes are spread
/// over extension records that can be a `Zone.Identifier` of 160 bytes in
/// front of a 91 MB file, or a later extent, whose size NTFS leaves at 0 (only
/// the extent at VCN 0 carries it).
pub fn file_size(record: &FileRecord) -> u64 {
    if record.is_directory() {
        return 0;
    }
    let data = || {
        record
            .attributes
            .iter()
            .filter_map(|attribute| match &attribute.body {
                AttributeBody::Data(data) => Some((attribute.name.as_str(), data)),
                _ => None,
            })
    };
    let carries_size = |body: &DataBody| !matches!(body, DataBody::NonResident { starting_vcn, .. } if *starting_vcn != 0);
    let first_data = data()
        .find(|(name, body)| name.is_empty() && carries_size(body))
        .or_else(|| data().next())
        .map(|(_, body)| body);
    match first_data {
        Some(DataBody::Resident(bytes)) => bytes.len() as u64,
        Some(DataBody::NonResident { actual_size, .. }) => *actual_size,
        None => record
            .attributes
            .iter()
            .find_map(|attribute| match &attribute.body {
                AttributeBody::FileName(file_name) => Some(file_name.logical_size),
                _ => None,
            })
            .unwrap_or(0),
    }
}

/// `GetReferenceCount`: the distinct (name, parent key) pairs among the
/// non-DOS `$FILE_NAME`s.
fn reference_count(record: &FileRecord) -> i32 {
    let distinct: HashSet<(&str, u64, u16)> = record
        .attributes
        .iter()
        .filter_map(|attribute| match &attribute.body {
            AttributeBody::FileName(file_name) if file_name.name_type != NAME_TYPE_DOS => Some((
                file_name.name.as_str(),
                file_name.parent_entry,
                file_name.parent_sequence,
            )),
            _ => None,
        })
        .collect();
    i32::try_from(distinct.len()).unwrap_or(i32::MAX)
}

/// The `NameTypes` enum's `ToString()`: the member name, or the decimal
/// value for one the enum does not define.
fn name_type_name(name_type: u8) -> String {
    match name_type {
        0 => "Posix".to_string(),
        1 => "Windows".to_string(),
        NAME_TYPE_DOS => "Dos".to_string(),
        3 => "DosWindows".to_string(),
        other => other.to_string(),
    }
}

/// A checked FILETIME (`record::check_filetime`) as the suite's ISO 8601;
/// 0 is upstream's `null` and renders empty.
fn format_filetime(filetime: i64) -> String {
    if filetime <= 0 {
        return String::new();
    }
    triage_core::timestamp::filetime_to_iso8601(i128::from(filetime)).unwrap_or_default()
}

/// `DateTimeOffset.Millisecond == 0` for a checked FILETIME; `false` for
/// upstream's `null` (0).
fn millisecond_is_zero(filetime: i64) -> bool {
    filetime > 0 && (filetime / 10_000) % 1000 == 0
}

/// What every row of one record shares: the record-level columns of
/// `GetCsvData`, computed once.
struct RecordColumns<'a> {
    record: &'a FileRecord,
    si: Option<&'a StandardInfo>,
    file_size: u64,
    reference_count: i32,
    object_id: String,
    logged_util_stream: String,
    reparse_target: String,
    parse_errors: String,
}

impl<'a> RecordColumns<'a> {
    fn new(record: &'a FileRecord) -> Self {
        let attributes = &record.attributes;
        // Ruling R13: upstream's `SingleOrDefault` throws on a second
        // $STANDARD_INFORMATION or $OBJECT_ID; the first one is used here.
        let si = attributes.iter().find_map(|a| match &a.body {
            AttributeBody::StandardInfo(si) => Some(si),
            _ => None,
        });
        let object_id = attributes
            .iter()
            .find_map(|a| match &a.body {
                AttributeBody::ObjectId(guid) => Some(guid_to_string(guid)),
                _ => None,
            })
            .unwrap_or_default();
        let logged_util_stream = attributes
            .iter()
            .find(|a| matches!(a.body, AttributeBody::LoggedUtilityStream))
            .map(|a| a.name.clone())
            .unwrap_or_default();
        let reparse_target = attributes
            .iter()
            .find_map(|a| match &a.body {
                AttributeBody::ReparsePoint { substitute_name } => {
                    Some(substitute_name.replace(r"\??\", ""))
                }
                _ => None,
            })
            .unwrap_or_default();
        Self {
            record,
            si,
            file_size: file_size(record),
            reference_count: reference_count(record),
            object_id,
            logged_util_stream,
            reparse_target,
            parse_errors: record.parse_errors.join("; "),
        }
    }

    /// `GetCsvData(fr, fn, adsinfo, ...)`: the row for one `$FILE_NAME`, or
    /// for one of the record's streams under that name.
    fn row(
        &self,
        index: &MftPathIndex,
        file_name: &FileNameAttr,
        ads: Option<&Ads<'_>>,
        options: MftParseOptions,
        source: &Path,
    ) -> MftRecord {
        let record = self.record;
        let is_directory = record.is_directory();
        let mut row = MftRecord {
            entry_number: record.entry_number,
            sequence_number: record.sequence_number,
            in_use: DotNetBool(record.in_use()),
            parent_entry_number: file_name.parent_entry,
            parent_sequence_number: file_name.parent_sequence,
            parent_path: index.full_parent_path(file_name.parent_entry, file_name.parent_sequence),
            file_name: file_name.name.clone(),
            extension: if is_directory {
                String::new()
            } else {
                get_extension(&file_name.name)
            },
            file_size: self.file_size,
            reference_count: self.reference_count,
            reparse_target: self.reparse_target.clone(),
            is_directory: DotNetBool(is_directory),
            has_ads: DotNetBool(false),
            is_ads: DotNetBool(ads.is_some()),
            timestomped: DotNetBool(false),
            usec_zeros: DotNetBool(false),
            copied: DotNetBool(false),
            si_flags: "None".to_string(),
            name_type: name_type_name(file_name.name_type),
            created0x10: String::new(),
            created0x30: String::new(),
            last_modified0x10: String::new(),
            last_modified0x30: String::new(),
            last_record_change0x10: String::new(),
            last_record_change0x30: String::new(),
            last_access0x10: String::new(),
            last_access0x30: String::new(),
            update_sequence_number: 0,
            logfile_sequence_number: record.logfile_sequence_number,
            security_id: 0,
            object_id_file_droid: self.object_id.clone(),
            logged_util_stream: self.logged_util_stream.clone(),
            zone_id_contents: String::new(),
            source_file: source.to_path_buf(),
            parse_errors: self.parse_errors.clone(),
        };

        if let Some(ads) = ads {
            row.file_name = format!("{}:{}", file_name.name, ads.name);
            row.file_size = ads.size;
            row.extension = get_extension(ads.name);
            if ads.name == "Zone.Identifier" {
                row.zone_id_contents = match ads.resident {
                    Some(bytes) => decode_cp1252(bytes),
                    None => "(Zone.Identifier data is non-resident)".to_string(),
                };
            }
        }

        match self.si {
            Some(si) => {
                let all = options.include_all_file_name_timestamps;
                // Each 0x30 time shows when it differs from its 0x10 one
                // (two absent times are equal), or always with --at.
                let shown = |fn_time: i64, si_time: i64| {
                    if all || fn_time != si_time {
                        format_filetime(fn_time)
                    } else {
                        String::new()
                    }
                };
                row.update_sequence_number = si.usn;
                row.created0x10 = format_filetime(si.created);
                row.last_modified0x10 = format_filetime(si.modified);
                row.last_record_change0x10 = format_filetime(si.record_changed);
                row.last_access0x10 = format_filetime(si.accessed);
                // `ContentModifiedOn < CreatedOn` on nullable times: false
                // when either is absent (0).
                row.copied = DotNetBool(si.modified > 0 && si.modified < si.created);
                row.created0x30 = shown(file_name.created, si.created);
                row.last_modified0x30 = shown(file_name.modified, si.modified);
                row.last_record_change0x30 = shown(file_name.record_changed, si.record_changed);
                row.last_access0x30 = shown(file_name.accessed, si.accessed);
                row.security_id = si.security_id;
                row.si_flags = flags_to_string(si.flags as u32, SI_FLAGS, Some("None"), true);
                // `Created0x30.HasValue && Created0x10 < Created0x30`: a
                // present $SI created time below the $FN one, which then
                // differs and so is shown.
                row.timestomped = DotNetBool(si.created > 0 && si.created < file_name.created);
                row.usec_zeros =
                    DotNetBool(millisecond_is_zero(si.created) || millisecond_is_zero(si.modified));
            }
            None => {
                // No $SI: the $FILE_NAME times stand in, and the flags that
                // compare $SI times stay false.
                row.created0x30 = format_filetime(file_name.created);
                row.last_modified0x10 = format_filetime(file_name.modified);
                row.last_record_change0x10 = format_filetime(file_name.record_changed);
                row.last_access0x10 = format_filetime(file_name.accessed);
            }
        }
        row
    }
}

/// The rows MFTECmd 2026.10.4 writes for one merged base record
/// (`ProcessRecords` and `GetCsvData`): one per `$FILE_NAME`, ordered by name
/// type (stable) and skipping DOS names unless `include_dos_names`, each
/// followed by one row per alternate data stream.
pub fn rows_for_record(
    index: &MftPathIndex,
    record: &FileRecord,
    options: MftParseOptions,
    source: &Path,
) -> Vec<MftRecord> {
    let mut file_names: Vec<&FileNameAttr> = record
        .attributes
        .iter()
        .filter_map(|attribute| match &attribute.body {
            AttributeBody::FileName(file_name) => Some(file_name),
            _ => None,
        })
        .collect();
    file_names.sort_by_key(|file_name| file_name.name_type);

    let columns = RecordColumns::new(record);
    let streams = alternate_data_streams(record);
    let mut rows = Vec::new();
    for file_name in file_names
        .into_iter()
        .filter(|file_name| options.include_dos_names || file_name.name_type != NAME_TYPE_DOS)
    {
        let mut base = columns.row(index, file_name, None, options, source);
        base.has_ads = DotNetBool(!streams.is_empty());
        rows.push(base);
        for stream in &streams {
            rows.push(columns.row(index, file_name, Some(stream), options, source));
        }
    }
    rows
}

fn malformed_mft(message: impl Into<String>) -> MftriageError {
    MftriageError::MalformedArtifact {
        path: PathBuf::from("$MFT"),
        message: message.into(),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::testutil::{
        build_record, file_name_content, non_resident_data, resident_attribute,
        standard_info_content, TEST_FILETIME,
    };

    const IN_USE: u16 = 1;
    const DIR: u16 = 2;

    // ---- synthetic $MFT files -------------------------------------------

    fn si() -> Vec<u8> {
        resident_attribute(0x10, "", &standard_info_content(0x48))
    }

    /// A Windows-namespace `$FILE_NAME` under `parent`.
    fn fname(parent: (u64, u16), name: &str) -> Vec<u8> {
        resident_attribute(0x30, "", &file_name_content(parent.0, parent.1, 1, name))
    }

    /// `record::testutil::build_record` with its entry, sequence, flags and
    /// base record reference set.
    fn file_record(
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

    fn root() -> Vec<u8> {
        file_record(5, 5, IN_USE | DIR, (0, 0), &[si(), fname((5, 5), ".")])
    }

    fn write_mft(bytes: &[u8]) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("$MFT");
        std::fs::write(&path, bytes).expect("write $MFT");
        (dir, path)
    }

    fn table(records: &[Vec<u8>]) -> MftTable {
        let (_dir, path) = write_mft(&records.concat());
        MftTable::build(&path).expect("build")
    }

    /// Every record `visit_merged` hands out, in order, and the table.
    fn visit(records: &[Vec<u8>]) -> (Vec<FileRecord>, MftTable) {
        let (_dir, path) = write_mft(&records.concat());
        let table = MftTable::build(&path).expect("build");
        let mut seen = Vec::new();
        table
            .visit_merged(&path, |record| {
                seen.push(record.clone());
                Ok::<(), std::convert::Infallible>(())
            })
            .expect("visit");
        (seen, table)
    }

    fn offsets(records: &[FileRecord]) -> Vec<u64> {
        records.iter().map(|record| record.offset).collect()
    }

    /// Each attribute as `SI`, `FN <name>`, `DATA <stream>` or its type.
    fn attribute_list(record: &FileRecord) -> Vec<String> {
        record
            .attributes
            .iter()
            .map(|attribute| match &attribute.body {
                AttributeBody::StandardInfo(_) => "SI".to_string(),
                AttributeBody::FileName(file_name) => format!("FN {}", file_name.name),
                AttributeBody::Data(_) => format!("DATA {}", attribute.name),
                _ => format!("0x{:X}", attribute.attr_type),
            })
            .collect()
    }

    fn build_error(bytes: &[u8]) -> (String, PathBuf, PathBuf) {
        let (_dir, path) = write_mft(bytes);
        match MftTable::build(&path) {
            Err(MftriageError::MalformedArtifact {
                path: error_path,
                message,
            }) => (message, error_path, path),
            Err(other) => panic!("unexpected error {other}"),
            Ok(_) => panic!("built a table from {} bytes", bytes.len()),
        }
    }

    // ---- record size ----------------------------------------------------

    #[test]
    fn record_size_comes_from_first_record() {
        let records: Vec<Vec<u8>> = (0..3)
            .map(|entry| {
                let mut raw = file_record(entry, 1, IN_USE, (0, 0), &[si(), fname((5, 5), "f")]);
                raw.resize(0x1000, 0);
                raw[0x1C..0x20].copy_from_slice(&0x1000_u32.to_le_bytes());
                raw
            })
            .collect();
        let (seen, table) = visit(&records);
        assert_eq!(table.record_size, 0x1000);
        assert_eq!(
            seen.iter().map(|r| r.entry_number).collect::<Vec<_>>(),
            [0, 1, 2]
        );
        assert_eq!(offsets(&seen), [0, 0x1000, 0x2000]);
    }

    #[test]
    fn record_size_zero_is_rejected_not_looped() {
        for (size, text) in [(0_u32, "0x0"), (0x300, "0x300")] {
            let mut first = root();
            first[0x1C..0x20].copy_from_slice(&size.to_le_bytes());
            let (message, error_path, path) = build_error(&[first, root()].concat());
            assert_eq!(
                message,
                format!(
                    "Invalid FILE record size {text} in the first record (expected a power of two such as 0x400)"
                )
            );
            assert_eq!(error_path, path);
        }
    }

    #[test]
    fn file_shorter_than_0x20_or_not_file_is_invalid_header() {
        let mut baad = root();
        baad[0..4].copy_from_slice(b"BAAD");
        for bytes in [Vec::new(), root()[..0x1F].to_vec(), baad] {
            let (message, _, _) = build_error(&bytes);
            assert_eq!(message, "Invalid header! Expected 'FILE' Signature.");
        }
    }

    #[test]
    fn partial_last_record_is_zero_filled_and_parsed() {
        let tail = file_record(6, 1, IN_USE, (0, 0), &[si(), fname((5, 5), "tail.txt")]);
        let (seen, _) = visit(&[root(), tail[..0x200].to_vec()]);
        assert_eq!(offsets(&seen), [0, 0x400]);
        assert_eq!(seen[1].entry_number, 6);
        assert_eq!(attribute_list(&seen[1]), ["SI", "FN tail.txt"]);
    }

    // ---- classification, order, duplicates ------------------------------

    #[test]
    fn visit_merged_emits_in_use_before_free() {
        let records: Vec<Vec<u8>> = [0, IN_USE, 0, IN_USE]
            .into_iter()
            .enumerate()
            .map(|(entry, flags)| {
                file_record(entry as u32, 1, flags, (0, 0), &[si(), fname((5, 5), "f")])
            })
            .collect();
        let (seen, _) = visit(&records);
        assert_eq!(offsets(&seen), [0x400, 0xC00, 0, 0x800]);
    }

    #[test]
    fn duplicate_key_keeps_first_record() {
        let (seen, table) = visit(&[
            file_record(50, 2, IN_USE, (0, 0), &[si(), fname((5, 5), "first")]),
            file_record(50, 2, IN_USE, (0, 0), &[si(), fname((5, 5), "second")]),
        ]);
        assert_eq!(offsets(&seen), [0]);
        assert_eq!(attribute_list(&seen[0]), ["SI", "FN first"]);
        assert_eq!(table.skipped_duplicates, [0x400]);
    }

    #[test]
    fn bad_and_uninitialized_records_are_dropped() {
        let mut baad = file_record(7, 1, IN_USE, (0, 0), &[si(), fname((5, 5), "x")]);
        baad[0..4].copy_from_slice(b"BAAD");
        let (seen, _) = visit(&[root(), baad, vec![0u8; 0x400]]);
        assert_eq!(offsets(&seen), [0]);
    }

    // ---- extension records ----------------------------------------------

    #[test]
    fn extension_record_attributes_merge_into_base() {
        let base = file_record(100, 3, IN_USE, (0, 0), &[si(), fname((5, 5), "a.txt")]);
        let extension = file_record(
            101,
            1,
            IN_USE,
            (100, 3),
            &[
                fname((5, 5), "b.txt"),
                resident_attribute(0x80, "s", b"stream"),
            ],
        );
        for records in [
            [base.clone(), extension.clone()],
            [extension.clone(), base.clone()],
        ] {
            let (seen, _) = visit(&records);
            assert_eq!(seen.len(), 1, "visited once; 101-1 is not visited");
            assert_eq!(seen[0].entry_number, 100);
            assert_eq!(
                attribute_list(&seen[0]),
                ["SI", "FN a.txt", "FN b.txt", "DATA s"]
            );
        }
    }

    #[test]
    fn extension_list_merges_into_in_use_record_before_free() {
        // Key 70-2 is held by an in-use record (seq 2) and a free one (seq 3).
        let free = file_record(70, 3, 0, (0, 0), &[si(), fname((5, 5), "free")]);
        let in_use = file_record(70, 2, IN_USE, (0, 0), &[si(), fname((5, 5), "live")]);
        let extension = file_record(71, 1, IN_USE, (70, 2), &[fname((5, 5), "more")]);
        let (seen, _) = visit(&[free, in_use, extension]);
        assert_eq!(offsets(&seen), [0x400, 0]);
        assert_eq!(attribute_list(&seen[0]), ["SI", "FN live", "FN more"]);
        assert_eq!(attribute_list(&seen[1]), ["SI", "FN free"]);
    }

    #[test]
    fn directory_named_only_in_extension_record_resolves_children() {
        let records = [
            root(),
            file_record(200, 1, IN_USE | DIR, (0, 0), &[si()]),
            file_record(201, 1, IN_USE, (200, 1), &[fname((5, 5), "WinSxS")]),
            file_record(300, 1, IN_USE, (0, 0), &[si(), fname((200, 1), "x.dll")]),
        ];
        assert_eq!(
            table(&records).index().full_parent_path(200, 1),
            r".\WinSxS"
        );

        let (_dir, path) = write_mft(&records.concat());
        let mut rows = Vec::new();
        visit_mft(&path, MftParseOptions::default(), |row| {
            rows.push(row);
            Ok::<(), std::convert::Infallible>(())
        })
        .expect("visit_mft");
        let file = rows
            .iter()
            .find(|row| row.file_name == "x.dll")
            .expect("row");
        assert_eq!(file.parent_path, r".\WinSxS");
    }

    #[test]
    fn unassociated_extension_directory_names_its_base_key() {
        let t = table(&[
            root(),
            file_record(500, 1, IN_USE | DIR, (499, 2), &[fname((5, 5), "orphan")]),
        ]);
        assert_eq!(t.index().full_parent_path(499, 2), r".\orphan");
        assert!(
            t.index()
                .rewind_seed()
                .all(|(_, _, name, _, _)| name != "orphan"),
            "the rewind seed leaves unassociated extension records out"
        );
    }

    // ---- GetFullParentPath ----------------------------------------------

    #[test]
    fn deleted_parent_directory_resolves_via_sequence_minus_one() {
        let t = table(&[
            root(),
            file_record(400, 7, DIR, (0, 0), &[si(), fname((5, 5), "old")]),
        ]);
        assert_eq!(t.index().full_parent_path(400, 6), r".\old");
        assert_eq!(
            t.index().full_parent_path(400, 7),
            r".\PathUnknown\Directory with ID 0x00000190-00000007"
        );
    }

    #[test]
    fn cyclic_directory_chain_ends_in_path_unknown_like_mftecmd() {
        let t = table(&[
            file_record(40, 1, IN_USE | DIR, (0, 0), &[si(), fname((41, 1), "A")]),
            file_record(41, 1, IN_USE | DIR, (0, 0), &[si(), fname((40, 1), "B")]),
        ]);
        assert_eq!(
            t.index().full_parent_path(40, 1),
            r".\PathUnknown\Directory with ID 0x00000028-00000001\B\A"
        );
    }

    #[test]
    fn missing_parent_uses_x8_key_marker() {
        assert_eq!(
            table(&[root()]).index().full_parent_path(0x1949, 1),
            r".\PathUnknown\Directory with ID 0x00001949-00000001"
        );
    }

    #[test]
    fn rewind_seed_wraps_free_sequence_zero() {
        let t = table(&[
            root(),
            file_record(60, 0, DIR, (0, 0), &[si(), fname((5, 5), "z")]),
        ]);
        let seed: Vec<_> = t.index().rewind_seed().collect();
        assert_eq!(seed, [(5, 5, ".", 5, 5), (60, 0xFFFF, "z", 5, 5)]);
        let key = t
            .index()
            .dirs
            .iter()
            .find(|dir| dir.name == "z")
            .expect("z")
            .key;
        assert_eq!(key.to_string(), "0000003C-FFFFFFFF");
    }

    /// A path index holding in-use directories `(entry, sequence, name,
    /// parent entry, parent sequence)`.
    fn index_with(dirs: &[(u64, u16, &str, u64, u16)]) -> MftPathIndex {
        let mut index = MftPathIndex::default();
        for &(entry, sequence, name, parent_entry, parent_sequence) in dirs {
            index.push(
                RecordKey {
                    entry,
                    sequence: i64::from(sequence),
                },
                DirName {
                    name: name.to_string(),
                    parent: (parent_entry, parent_sequence),
                },
                false,
            );
        }
        index
    }

    fn root_index() -> MftPathIndex {
        index_with(&[(5, 5, ".", 5, 5)])
    }

    #[test]
    fn parent_path_distinguishes_root_from_missing_parent() {
        let index = index_with(&[(5, 5, ".", 5, 5), (20, 1, "known", 999, 1)]);
        assert_eq!(index.full_parent_path(5, 5), ".");
        assert_eq!(
            index.full_parent_path(999, 1),
            r".\PathUnknown\Directory with ID 0x000003E7-00000001"
        );
        assert_eq!(
            index.full_parent_path(20, 1),
            r".\PathUnknown\Directory with ID 0x000003E7-00000001\known"
        );
    }

    /// A reused ancestor -- its `$MFT` slot exists but was recycled under a
    /// new sequence number -- is a missing key at that level, exactly like an
    /// absent record. The known name below it stays.
    #[test]
    fn parent_path_keeps_known_names_below_a_reused_ancestor() {
        let index = index_with(&[(20, 1, "known", 30, 3), (30, 9, "reused", 5, 5)]);
        assert_eq!(
            index.full_parent_path(20, 1),
            r".\PathUnknown\Directory with ID 0x0000001E-00000003\known"
        );
    }

    #[test]
    fn parent_path_marks_direct_parent_when_its_own_sequence_is_reused() {
        let index = index_with(&[(20, 9, "reused", 5, 5)]);
        assert_eq!(
            index.full_parent_path(20, 1),
            r".\PathUnknown\Directory with ID 0x00000014-00000001"
        );
    }

    /// `GetFullParentPath` without a root record: the root key is still where
    /// a walk ends, but nothing is pushed for it.
    #[test]
    fn root_absent_gives_upstream_bare_forms() {
        let index = index_with(&[(20, 1, "x", 5, 5)]);
        assert_eq!(index.full_parent_path(5, 5), "");
        assert_eq!(index.full_parent_path(20, 1), "x");
    }

    #[test]
    fn first_key_wins_in_the_directory_map() {
        let index = index_with(&[
            (20, 1, "first", 5, 5),
            (20, 1, "second", 5, 5),
            (5, 5, ".", 5, 5),
        ]);
        assert_eq!(index.full_parent_path(20, 1), r".\first");
        assert_eq!(index.rewind_seed().count(), 3, "the seed keeps both");
    }

    #[test]
    fn in_use_dir_and_free_dir_one_sequence_later_share_a_key() {
        // In-use directory 300/4 and free directory 300/5 (entry 300,
        // sequence 5): the free one's key is 300-4 too (sequence - 1).
        let t = table(&[
            root(),
            file_record(300, 4, IN_USE | DIR, (0, 0), &[si(), fname((5, 5), "live")]),
            file_record(300, 5, DIR, (0, 0), &[si(), fname((5, 5), "freed")]),
        ]);
        assert_eq!(t.index().full_parent_path(300, 4), r".\live");
        let seed: Vec<_> = t.index().rewind_seed().collect();
        assert_eq!(
            seed,
            [
                (5, 5, ".", 5, 5),
                (300, 4, "live", 5, 5),
                (300, 4, "freed", 5, 5)
            ],
            "the free directory comes last, so UsnRewind's overwrite keeps it"
        );
    }

    // ---- rows: GetCsvData -------------------------------------------------

    const SOURCE: &str = "synthetic_mft";
    /// `record::testutil`'s `$FILE_NAME` times are one second after its `$SI`.
    const FN_TIME: i64 = TEST_FILETIME + 10_000_000;
    const NAME_POSIX: u8 = 0;
    const NAME_WINDOWS: u8 = 1;
    const NAME_DOS: u8 = 2;
    const NAME_DOS_WINDOWS: u8 = 3;

    /// The rows of an entry-42 record with `flags` and `attributes`, against a
    /// path index holding only the root.
    fn rows_with(flags: u16, attributes: &[Vec<u8>], options: MftParseOptions) -> Vec<MftRecord> {
        let mut raw = file_record(42, 1, flags, (0, 0), attributes);
        let record = parse_file_record(&mut raw, 0);
        rows_for_record(&root_index(), &record, options, Path::new(SOURCE))
    }

    fn rows(attributes: &[Vec<u8>]) -> Vec<MftRecord> {
        rows_with(IN_USE, attributes, MftParseOptions::default())
    }

    /// A `$FILE_NAME` of `name_type` in the root.
    fn fn_typed(name_type: u8, name: &str) -> Vec<u8> {
        resident_attribute(0x30, "", &file_name_content(5, 5, name_type, name))
    }

    /// A `$FILE_NAME` in the root whose created time is `created`.
    fn fn_created(name: &str, created: i64) -> Vec<u8> {
        let mut content = file_name_content(5, 5, NAME_WINDOWS, name);
        content[0x08..0x10].copy_from_slice(&created.to_le_bytes());
        resident_attribute(0x30, "", &content)
    }

    /// A `$STANDARD_INFORMATION` with these created and modified times (the
    /// other two are `TEST_FILETIME`), flags `flags`, security id 7, USN 99.
    fn si_with(created: i64, modified: i64, flags: u32) -> Vec<u8> {
        let mut content = standard_info_content(0x48);
        content[0x00..0x08].copy_from_slice(&created.to_le_bytes());
        content[0x08..0x10].copy_from_slice(&modified.to_le_bytes());
        content[0x20..0x24].copy_from_slice(&flags.to_le_bytes());
        resident_attribute(0x10, "", &content)
    }

    fn data(name: &str, content: &[u8]) -> Vec<u8> {
        resident_attribute(0x80, name, content)
    }

    fn names(rows: &[MftRecord]) -> Vec<&str> {
        rows.iter().map(|row| row.file_name.as_str()).collect()
    }

    /// The header line and first data line `CsvSink` writes for `record`.
    fn csv_lines<T: Serialize>(record: &T) -> (String, String) {
        let mut buf = Vec::new();
        {
            let mut sink = triage_core::output::dataset::CsvSink::new(&mut buf);
            sink.write(record).expect("write");
            sink.finish().expect("finish");
        }
        let text = String::from_utf8(buf).expect("utf-8");
        let mut lines = text.lines();
        let header = lines.next().expect("header").to_string();
        let row = lines.next().expect("row").to_string();
        (header, row)
    }

    #[test]
    fn header_matches_mftecmd_2026_10() {
        let row = rows(&[si(), fname((5, 5), "a.txt")]).remove(0);
        let (header, _) = csv_lines(&row);
        assert_eq!(
            header,
            "EntryNumber,SequenceNumber,InUse,ParentEntryNumber,ParentSequenceNumber,ParentPath,\
             FileName,Extension,FileSize,ReferenceCount,ReparseTarget,IsDirectory,HasAds,IsAds,\
             SI<FN,uSecZeros,Copied,SiFlags,NameType,Created0x10,Created0x30,LastModified0x10,\
             LastModified0x30,LastRecordChange0x10,LastRecordChange0x30,LastAccess0x10,\
             LastAccess0x30,UpdateSequenceNumber,LogfileSequenceNumber,SecurityId,\
             ObjectIdFileDroid,LoggedUtilStream,ZoneIdContents,SourceFile,ParseErrors"
        );
        assert_eq!(header.split(',').count(), 35);
        let (listing, _) = csv_lines(&FileListingRecord::from(&row));
        assert_eq!(
            listing,
            "FullPath,Extension,IsDirectory,FileSize,Created0x10,LastModified0x10,SourceFile"
        );
    }

    #[test]
    fn bools_render_dotnet_true_false_in_csv() {
        let row = rows(&[si(), fname((5, 5), "a.txt")]).remove(0);
        let (_, line) = csv_lines(&row);
        assert!(line.contains(",True,"), "{line}");
        assert!(line.contains(",False,"), "{line}");
        assert!(
            !line.contains(",true,") && !line.contains(",false,"),
            "{line}"
        );
        let (_, listing) = csv_lines(&FileListingRecord::from(&row));
        assert!(listing.contains(",False,"), "{listing}");
    }

    #[test]
    fn extension_blank_for_directories_and_dotnet_rule_for_files() {
        let dir = rows_with(
            IN_USE | DIR,
            &[si(), fname((5, 5), "$Recycle.Bin")],
            MftParseOptions::default(),
        );
        assert_eq!(dir[0].extension, "");
        assert_eq!(dir[0].is_directory, DotNetBool(true));
        assert_eq!(dir[0].file_size, 0, "GetFileSize is 0 for a directory");
        let file = rows(&[si(), fname((5, 5), ".inUse")]);
        assert_eq!(file[0].extension, ".inUse");
    }

    #[test]
    fn is_directory_reads_the_record_flags_not_the_file_name_flags() {
        let mut content = file_name_content(5, 5, NAME_WINDOWS, "x");
        content[0x38..0x3C].copy_from_slice(&0x1000_0010_u32.to_le_bytes());
        let row = rows(&[si(), resident_attribute(0x30, "", &content)]).remove(0);
        assert_eq!(row.is_directory, DotNetBool(false));
    }

    #[test]
    fn ads_row_extension_comes_from_stream_name() {
        let rows = rows(&[
            si(),
            fname((5, 5), "report.txt"),
            data("", b"body"),
            data("Zone.Identifier", b"[ZoneTransfer]\r\nZoneId=3\r\n"),
        ]);
        assert_eq!(names(&rows), ["report.txt", "report.txt:Zone.Identifier"]);
        let (base, ads) = (&rows[0], &rows[1]);
        assert_eq!(base.has_ads, DotNetBool(true));
        assert_eq!(base.is_ads, DotNetBool(false));
        assert_eq!(base.extension, ".txt");
        assert_eq!(base.file_size, 4);
        assert_eq!(ads.extension, ".Identifier");
        assert_eq!(ads.has_ads, DotNetBool(false));
        assert_eq!(ads.is_ads, DotNetBool(true));
        assert_eq!(ads.file_size, 26);
        assert_eq!(ads.parent_path, base.parent_path);
        assert_eq!(ads.created0x10, base.created0x10);
        assert_eq!(ads.reference_count, base.reference_count);
    }

    #[test]
    fn file_size_without_an_unnamed_stream_follows_mftecmd() {
        // $Secure (entry 9) as on DESKTOP: no unnamed $DATA, only $SDS.
        let secure = rows(&[
            si(),
            fname((5, 5), "$Secure"),
            non_resident_data("$SDS", 0, 2_528_948),
        ]);
        assert_eq!(secure[0].file_size, 2_528_948);
        assert_eq!(secure[1].file_name, "$Secure:$SDS");
        assert_eq!(secure[1].file_size, 2_528_948);

        // Without $DATA: the first $FILE_NAME's logical size.
        assert_eq!(rows(&[si(), fname((5, 5), "f")])[0].file_size, 1234);
    }

    /// Attributes of one file spread over extension records come in any order;
    /// the size is still the unnamed stream's own (`SRUDB.dat` and
    /// `TimelineExplorer.zip` on the STDC1 capture; MFTECmd prints 0 and 160).
    #[test]
    fn file_size_is_the_unnamed_streams_whatever_comes_first() {
        let size = |pieces: &[Vec<u8>]| {
            let mut attributes = vec![si(), fname((5, 5), "big.zip")];
            attributes.extend_from_slice(pieces);
            rows(&attributes)[0].file_size
        };
        let late = non_resident_data("", 0x100, 0);
        let first = non_resident_data("", 0, 5_551_048);
        let other = non_resident_data("s", 0, 160);
        assert_eq!(size(&[late.clone(), first.clone()]), 5_551_048);
        assert_eq!(size(&[first.clone(), late.clone()]), 5_551_048);
        assert_eq!(size(&[other.clone(), first]), 5_551_048);
        // Only a named stream: MFTECmd's rule stands (`$Secure`).
        assert_eq!(size(&[other]), 160);
        // The extent that carries the size is missing: nothing is invented.
        assert_eq!(size(&[late]), 0);
    }

    #[test]
    fn ads_skips_nonresident_pieces_with_nonzero_start_vcn() {
        // $UsnJrnl:$J in three extents, as merged from extension records.
        let rows = rows(&[
            si(),
            fname((5, 5), "$UsnJrnl"),
            non_resident_data("$J", 0, 40_000_000),
            non_resident_data("$J", 0x1000, 40_000_000),
            non_resident_data("$J", 0x2000, 40_000_000),
            data("$Max", &[0; 0x20]),
        ]);
        assert_eq!(names(&rows), ["$UsnJrnl", "$UsnJrnl:$J", "$UsnJrnl:$Max"]);
        assert_eq!(rows[1].file_size, 40_000_000);
        assert_eq!(rows[2].file_size, 0x20);
    }

    #[test]
    fn reference_count_counts_distinct_non_dos_name_parent_pairs() {
        let pair = rows_with(
            IN_USE,
            &[
                si(),
                fn_typed(NAME_DOS_WINDOWS, "a"),
                fn_typed(NAME_DOS, "A~1"),
            ],
            MftParseOptions {
                include_dos_names: true,
                include_all_file_name_timestamps: false,
            },
        );
        assert_eq!(pair.len(), 2);
        assert!(pair.iter().all(|row| row.reference_count == 1));

        let links = rows(&[
            si(),
            resident_attribute(0x30, "", &file_name_content(5, 5, NAME_WINDOWS, "x")),
            resident_attribute(0x30, "", &file_name_content(77, 2, NAME_WINDOWS, "x")),
        ]);
        assert!(links.iter().all(|row| row.reference_count == 2));
    }

    #[test]
    fn usec_zeros_is_millisecond_zero_of_created_or_modified() {
        let usec = |created: i64, modified: i64| {
            rows(&[si_with(created, modified, 0x20), fname((5, 5), "f")])[0].usec_zeros
        };
        let base = 132_000_000_000_000_000;
        // created ms 0 (and sub-ms 0); modified 123.4567 ms.
        assert_eq!(usec(base, base + 1_234_567), DotNetBool(true));
        // created 1.1234 ms, modified 1 ms: neither millisecond is 0.
        assert_eq!(usec(base + 11_234, base + 10_000), DotNetBool(false));
        // Only the millisecond counts, not the sub-millisecond ticks.
        assert_eq!(usec(base + 1_234, base + 10_000), DotNetBool(true));
        // An absent (invalid) time is null upstream, never "0 ms".
        assert_eq!(usec(0, base + 10_000), DotNetBool(false));
    }

    #[test]
    fn no_standard_info_uses_file_name_times_like_mftecmd() {
        let fn_iso = "2019-04-17T18:40:01.0000000Z";
        for options in [
            MftParseOptions::default(),
            MftParseOptions {
                include_dos_names: false,
                include_all_file_name_timestamps: true,
            },
        ] {
            let row = rows_with(IN_USE, &[fname((5, 5), "nosi.txt")], options).remove(0);
            assert_eq!(row.created0x10, "");
            assert_eq!(row.created0x30, fn_iso);
            assert_eq!(row.last_modified0x10, fn_iso);
            assert_eq!(row.last_modified0x30, "");
            assert_eq!(row.last_record_change0x10, fn_iso);
            assert_eq!(row.last_record_change0x30, "");
            assert_eq!(row.last_access0x10, fn_iso);
            assert_eq!(row.last_access0x30, "");
            assert_eq!(row.si_flags, "None");
            assert_eq!(row.update_sequence_number, 0);
            assert_eq!(row.security_id, 0);
            assert_eq!(row.timestomped, DotNetBool(false));
            assert_eq!(row.usec_zeros, DotNetBool(false));
            assert_eq!(row.copied, DotNetBool(false));
        }
    }

    #[test]
    fn zone_identifier_resident_cp1252_and_nonresident_placeholder() {
        let resident = rows(&[
            si(),
            fname((5, 5), "a.exe"),
            data("Zone.Identifier", b"ZoneId=3\r\nHostUrl=caf\xe9 \x80"),
        ]);
        assert_eq!(resident[0].zone_id_contents, "", "only the ADS row");
        assert_eq!(
            resident[1].zone_id_contents,
            "ZoneId=3\r\nHostUrl=caf\u{e9} \u{20AC}"
        );

        let non_resident = rows(&[
            si(),
            fname((5, 5), "b.exe"),
            non_resident_data("Zone.Identifier", 0, 5000),
            data("other", b"x"),
        ]);
        assert_eq!(
            non_resident[1].zone_id_contents,
            "(Zone.Identifier data is non-resident)"
        );
        assert_eq!(non_resident[2].zone_id_contents, "");
    }

    #[test]
    fn logged_util_stream_is_attribute_name() {
        let rows = rows(&[
            si(),
            fname((5, 5), "t"),
            resident_attribute(0x100, "$TXF_DATA", &[0; 0x38]),
            resident_attribute(0x100, "$EFS", &[0; 0x10]),
        ]);
        assert_eq!(rows[0].logged_util_stream, "$TXF_DATA");
    }

    fn object_id(first_byte: u8) -> Vec<u8> {
        let mut guid: Vec<u8> = (0..16).collect();
        guid[0] = first_byte;
        resident_attribute(0x40, "", &guid)
    }

    #[test]
    fn object_id_renders_guid_d_format() {
        let row = rows(&[si(), fname((5, 5), "o"), object_id(0)]).remove(0);
        assert_eq!(
            row.object_id_file_droid,
            "03020100-0504-0706-0809-0a0b0c0d0e0f"
        );
    }

    #[test]
    fn a_second_standard_info_or_object_id_is_ignored() {
        // Ruling R13: upstream's SingleOrDefault would throw; the first wins.
        let row = rows(&[
            si_with(TEST_FILETIME, TEST_FILETIME, 0x02),
            fname((5, 5), "o"),
            object_id(0xAA),
            object_id(0xBB),
            si_with(TEST_FILETIME + 5, TEST_FILETIME, 0x04),
        ])
        .remove(0);
        assert_eq!(row.si_flags, "Hidden");
        assert_eq!(row.created0x10, "2019-04-17T18:40:00.0000000Z");
        assert!(row.object_id_file_droid.starts_with("030201aa-"));
    }

    fn mount_point(target: &str) -> Vec<u8> {
        let name: Vec<u8> = target.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let mut content = vec![0u8; 0x10];
        content[0..4].copy_from_slice(&0xA000_0003_u32.to_le_bytes());
        content[10..12].copy_from_slice(&(name.len() as u16).to_le_bytes());
        content.extend(name);
        content.extend([0u8; 4]);
        resident_attribute(0xC0, "", &content)
    }

    #[test]
    fn reparse_target_strips_nt_prefix() {
        let row = rows_with(
            IN_USE | DIR,
            &[
                si(),
                fname((5, 5), "My Documents"),
                mount_point(r"\??\C:\Users\localadmin\Documents"),
            ],
            MftParseOptions::default(),
        )
        .remove(0);
        assert_eq!(row.reparse_target, r"C:\Users\localadmin\Documents");
    }

    #[test]
    fn si_fn_only_when_0x30_shown_and_later() {
        let row = |si_created: i64, fn_created_at: i64| {
            rows(&[
                si_with(si_created, TEST_FILETIME, 0x20),
                fn_created("f", fn_created_at),
            ])
            .remove(0)
        };
        // $FN later than $SI: shown and flagged.
        let later = row(TEST_FILETIME, FN_TIME);
        assert_eq!(later.created0x30, "2019-04-17T18:40:01.0000000Z");
        assert_eq!(later.timestomped, DotNetBool(true));
        // Equal: not shown, not flagged.
        let equal = row(TEST_FILETIME, TEST_FILETIME);
        assert_eq!(equal.created0x30, "");
        assert_eq!(equal.timestomped, DotNetBool(false));
        // $FN earlier: shown, not flagged.
        assert_eq!(row(FN_TIME, TEST_FILETIME).timestomped, DotNetBool(false));
        // $SI created absent: $FN shown, nothing to compare.
        let absent = row(0, FN_TIME);
        assert_eq!(absent.created0x10, "");
        assert_eq!(absent.created0x30, "2019-04-17T18:40:01.0000000Z");
        assert_eq!(absent.timestomped, DotNetBool(false));
    }

    #[test]
    fn copied_means_modified_before_created_like_mftecmd() {
        let copied = |created: i64, modified: i64| {
            rows(&[si_with(created, modified, 0x20), fname((5, 5), "c")])[0].copied
        };
        let t = TEST_FILETIME;
        assert_eq!(copied(t, t - 1), DotNetBool(true));
        assert_eq!(copied(t, t), DotNetBool(false));
        assert_eq!(copied(t, t + 1), DotNetBool(false));
        // An absent time is null upstream: the comparison is false.
        assert_eq!(copied(t, 0), DotNetBool(false));
        assert_eq!(copied(0, t), DotNetBool(false));
    }

    #[test]
    fn si_flags_render_as_dotnet_flags_enum() {
        let flags = |value: u32| {
            rows(&[
                si_with(TEST_FILETIME, TEST_FILETIME, value),
                fname((5, 5), "f"),
            ])[0]
                .si_flags
                .clone()
        };
        assert_eq!(flags(0), "None");
        assert_eq!(flags(0x06), "Hidden|System");
        assert_eq!(flags(0x2000_0000), "IsIndexView");
        assert_eq!(flags(0x8000_0006), "-2147483642");
    }

    #[test]
    fn parse_errors_joined_with_semicolon_space() {
        let unknown = |attr_type: u32| resident_attribute(attr_type, "", &[0; 8]);
        let row = rows(&[si(), fname((5, 5), "e"), unknown(0x1230), unknown(0x4560)]).remove(0);
        assert_eq!(
            row.parse_errors,
            "Unknown attribute type 0x1230 at 0xF8; skipped; \
             Unknown attribute type 0x4560 at 0x118; skipped"
        );
        assert_eq!(rows(&[si(), fname((5, 5), "ok")])[0].parse_errors, "");
    }

    #[test]
    fn file_listing_includes_ads_rows_and_concatenates_parent_path() {
        let mut raw = file_record(5, 5, IN_USE | DIR, (0, 0), &[si(), fname((5, 5), ".")]);
        let record = parse_file_record(&mut raw, 0);
        let root_rows = rows_for_record(
            &root_index(),
            &record,
            MftParseOptions::default(),
            Path::new(SOURCE),
        );
        let listing = FileListingRecord::from(&root_rows[0]);
        assert_eq!(listing.full_path, r".\.");
        assert_eq!(listing.source_file, Path::new(SOURCE));

        let file = rows(&[si(), fname((5, 5), "a.txt"), data("s", b"x")]);
        let listed: Vec<String> = file
            .iter()
            .map(|row| FileListingRecord::from(row).full_path)
            .collect();
        assert_eq!(listed, [r".\a.txt", r".\a.txt:s"]);
    }

    #[test]
    fn rows_order_fn_by_name_type_then_ads() {
        let rows = rows(&[
            si(),
            fn_typed(NAME_DOS_WINDOWS, "dw"),
            fn_typed(NAME_WINDOWS, "w"),
            fn_typed(NAME_POSIX, "p"),
            data("s", b"x"),
        ]);
        assert_eq!(names(&rows), ["p", "p:s", "w", "w:s", "dw", "dw:s"]);
        let types: Vec<&str> = rows.iter().map(|row| row.name_type.as_str()).collect();
        assert_eq!(
            types,
            [
                "Posix",
                "Posix",
                "Windows",
                "Windows",
                "DosWindows",
                "DosWindows"
            ]
        );
    }

    #[test]
    fn hard_links_of_one_name_type_keep_attribute_order() {
        let rows = rows(&[
            si(),
            resident_attribute(0x30, "", &file_name_content(77, 2, NAME_WINDOWS, "second")),
            resident_attribute(0x30, "", &file_name_content(5, 5, NAME_POSIX, "first")),
            resident_attribute(0x30, "", &file_name_content(5, 5, NAME_WINDOWS, "third")),
        ]);
        assert_eq!(names(&rows), ["first", "second", "third"]);
        assert_eq!(rows[1].parent_entry_number, 77);
    }

    #[test]
    fn unknown_name_type_renders_decimal_and_sorts_last() {
        let rows = rows(&[si(), fn_typed(7, "odd"), fn_typed(NAME_WINDOWS, "w")]);
        assert_eq!(names(&rows), ["w", "odd"]);
        assert_eq!(rows[1].name_type, "7");
    }

    #[test]
    fn default_omits_dos_names_but_option_includes_them() {
        let attributes = [si(), fn_typed(NAME_DOS, "DOSNAME.TXT")];
        assert!(rows(&attributes).is_empty());
        let with = rows_with(
            IN_USE,
            &attributes,
            MftParseOptions {
                include_dos_names: true,
                include_all_file_name_timestamps: false,
            },
        );
        assert_eq!(names(&with), ["DOSNAME.TXT"]);
        assert_eq!(with[0].name_type, "Dos");
    }

    #[test]
    fn include_all_file_name_timestamps_controls_equal_0x30_fields() {
        let attributes = [si(), fn_created("same.txt", TEST_FILETIME)];
        let default_row = rows(&attributes).remove(0);
        assert_eq!(default_row.created0x30, "");
        // The other $FN times differ from $SI's, so they show anyway.
        assert_eq!(
            default_row.last_modified0x30,
            "2019-04-17T18:40:01.0000000Z"
        );
        let all = rows_with(
            IN_USE,
            &attributes,
            MftParseOptions {
                include_dos_names: false,
                include_all_file_name_timestamps: true,
            },
        )
        .remove(0);
        assert_eq!(all.created0x30, "2019-04-17T18:40:00.0000000Z");
    }

    #[test]
    fn record_level_columns_come_from_the_header() {
        let row = rows_with(
            0,
            &[si(), fname((5, 5), "gone.txt")],
            MftParseOptions::default(),
        )
        .remove(0);
        assert_eq!(row.entry_number, 42);
        assert_eq!(row.sequence_number, 1);
        assert_eq!(row.in_use, DotNetBool(false));
        assert_eq!(row.logfile_sequence_number, 123);
        assert_eq!(row.update_sequence_number, 99);
        assert_eq!(row.security_id, 7);
        assert_eq!(row.parent_entry_number, 5);
        assert_eq!(row.parent_sequence_number, 5);
        assert_eq!(row.parent_path, ".");
        assert_eq!(row.source_file, Path::new(SOURCE));
    }

    #[test]
    fn mft_records_preserve_48_bit_parent_entry_numbers() {
        let high_parent = u64::from(u32::MAX) + 17;
        let row = rows(&[
            si(),
            resident_attribute(
                0x30,
                "",
                &file_name_content(high_parent, 5, NAME_WINDOWS, "h"),
            ),
        ])
        .remove(0);
        assert_eq!(row.parent_entry_number, high_parent);
    }

    #[test]
    fn parses_first_mft_rows() {
        if !std::path::Path::new("../../sample_files/$MFT").exists() {
            return; // sample evidence absent — skip (TriageSuite convention)
        }
        let mut rows = Vec::new();
        visit_mft(
            "../../sample_files/$MFT",
            MftParseOptions::default(),
            |row| {
                rows.push(row);
                Ok::<(), std::convert::Infallible>(())
            },
        )
        .unwrap();
        let first = &rows[0];

        assert_eq!(first.entry_number, 0);
        assert_eq!(first.sequence_number, 1);
        assert_eq!(first.in_use, DotNetBool(true));
        assert_eq!(first.parent_entry_number, 5);
        assert_eq!(first.parent_sequence_number, 5);
        assert_eq!(first.parent_path, ".");
        assert_eq!(first.file_name, "$MFT");
        assert_eq!(first.extension, "");
        assert_eq!(first.file_size, 1_084_227_584);
        assert_eq!(first.si_flags, "Hidden|System");
        assert_eq!(first.name_type, "DosWindows");
        assert_eq!(first.last_modified0x10, "2024-01-31T10:34:13.3529500Z");
        assert_eq!(first.last_modified0x30, "");
        assert_eq!(first.logfile_sequence_number, 26_812_764_244);
    }
}
