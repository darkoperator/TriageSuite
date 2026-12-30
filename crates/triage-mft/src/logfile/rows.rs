//! MFTECmd 2026.10.4's `$LogFile` rows: a port of `MFTECmd/LogFileRows.cs`
//! (`GetRow`, `Decode`, `SetOpenAttribute`, `SetResidentValue` and their
//! helpers) and `LogFileOut.cs` (the 39 columns).
//!
//! One row per LFS record. The NTFS columns come from the decoded client
//! record; the decoded columns (`EntryNumber` through `Details`) describe the
//! FILE record, attribute, index entry or timestamps in its redo or undo
//! data; `TargetPath` and `ParentPath` need the `$MFT` of the same volume
//! ([`LogTargetIndex`]), and are empty without it.

use std::collections::HashMap;
use std::path::Path;

use serde::Serialize;
use triage_core::output::dataset::DotNetBool;

use super::ntfs::{op, FileNameUpdate, LoggedIndexEntry};
use super::targets::LogTargetIndex;
use super::{LogFile, LogRecord, NtfsRecord, OpenAttribute, CLIENT_RESTART, ENTRY_FLAGS};
use crate::dotnet::{flags_to_string, ntfs_operation_name, SI_FLAGS};
use crate::mft::file_size;
use crate::record::{
    attribute_type_name, check_filetime, Attribute, AttributeBody, DataBody, FileNameAttr,
    StandardInfo,
};

/// The resident attribute header before `$STANDARD_INFORMATION`'s value.
const RESIDENT_HEADER_SIZE: i32 = 0x18;
/// Where the first attribute starts in NTFS 3.1 FILE records.
const DEFAULT_FIRST_ATTRIBUTE_OFFSET: i32 = 0x38;
const SI_TIMESTAMP_NAMES: [&str; 4] = ["Created", "Modified", "Record changed", "Accessed"];
const NAME_TYPE_DOS: u8 = 2;
/// `$STANDARD_INFORMATION`'s and `$FILE_NAME`'s attribute types.
const STANDARD_INFORMATION: u32 = 0x10;
const FILE_NAME: u32 = 0x30;

/// `LogFileOut`: one `$LogFile` row, in MFTECmd's column order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct LogFileRecord {
    pub lsn: u64,
    pub transaction_id: u32,
    /// The first record of this record's transaction.
    pub transaction_first_lsn: u64,
    pub redo_operation: String,
    pub undo_operation: String,
    /// The `$MFT` entry the operation changes, or the file of its open
    /// attribute.
    pub target_entry_number: Option<u64>,
    pub target_sequence_number: Option<u16>,
    pub target_attribute_type: String,
    pub target_attribute_name: String,
    pub target_path: String,
    /// The file the decoded data is about.
    pub entry_number: Option<u64>,
    pub sequence_number: Option<u16>,
    pub file_name: String,
    pub parent_entry_number: Option<u64>,
    pub parent_sequence_number: Option<u16>,
    pub parent_path: String,
    pub created_on: String,
    pub content_modified_on: String,
    pub record_modified_on: String,
    pub last_accessed_on: String,
    pub file_size: Option<u64>,
    pub file_attributes: String,
    pub attribute_type: String,
    pub details: String,
    pub previous_lsn: u64,
    pub undo_next_lsn: u64,
    pub record_type: String,
    pub target_attribute: Option<u16>,
    pub target_inferred: DotNetBool,
    pub target_vcn: Option<i64>,
    pub lcns: String,
    pub record_offset: Option<u16>,
    pub attribute_offset: Option<u16>,
    pub cluster_block_offset: Option<u16>,
    pub redo_length: Option<u16>,
    pub undo_length: Option<u16>,
    pub truncated: DotNetBool,
    pub file_offset: i64,
    pub source_file: String,
}

/// `LogFileRows`: the state shared by every row of one log.
pub struct LogRows<'a> {
    targets: Option<&'a LogTargetIndex>,
    source: String,
    /// Where `$STANDARD_INFORMATION` starts when the `$MFT` does not say:
    /// the most common first attribute offset of the logged FILE records.
    first_attribute_offset: i32,
    /// `_targetPaths`: `TargetPath` by entry, worked out once.
    target_paths: HashMap<i64, String>,
}

/// Every row of `log`, in LSN order (`log.Records.OrderBy(t => t.Lsn)`;
/// the records already are).
pub fn log_rows<'a>(
    log: &'a LogFile,
    targets: Option<&'a LogTargetIndex>,
    source: &'a Path,
) -> impl Iterator<Item = LogFileRecord> + 'a {
    let mut rows = LogRows::new(log, targets, source);
    log.records.iter().map(move |record| rows.row(record))
}

/// .NET `{n:N0}` in the invariant culture: thousands separated by `,`.
fn n0(n: usize) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// A checked FILETIME (0: none) as the suite's ISO 8601, or `""`.
fn iso(filetime: i64) -> String {
    if filetime <= 0 {
        return String::new();
    }
    triage_core::timestamp::filetime_to_iso8601(i128::from(filetime)).unwrap_or_default()
}

/// A checked FILETIME as .NET's `yyyy-MM-dd HH:mm:ss.fffffff`, or
/// `(none)`.
fn literal(filetime: i64) -> String {
    if filetime <= 0 {
        return "(none)".to_string();
    }
    triage_core::timestamp::filetime_to_recmd_literal(i128::from(filetime))
        .unwrap_or_else(|| "(none)".to_string())
}

/// `Flags(StandardInfo.Flag)`: an `int` `[Flags]` enum with `None`.
fn si_flags(flags: i32) -> String {
    flags_to_string(flags as u32, SI_FLAGS, Some("None"), true)
}

/// `FileTime(data, offset)`: the FILETIME at `at`, checked (0: none);
/// `None` when it does not fit.
fn file_time(data: &[u8], at: usize) -> Option<i64> {
    let bytes: [u8; 8] = data.get(at..at.checked_add(8)?)?.try_into().ok()?;
    Some(check_filetime(i64::from_le_bytes(bytes)))
}

impl<'a> LogRows<'a> {
    pub fn new(log: &LogFile, targets: Option<&'a LogTargetIndex>, source: &Path) -> Self {
        Self {
            targets,
            source: source.display().to_string(),
            first_attribute_offset: most_common_first_attribute_offset(log),
            target_paths: HashMap::new(),
        }
    }

    /// `GetRow`.
    pub fn row(&mut self, record: &LogRecord) -> LogFileRecord {
        let lfs = &record.lfs;
        let mut row = LogFileRecord {
            lsn: lfs.lsn,
            previous_lsn: lfs.previous_lsn,
            undo_next_lsn: lfs.undo_next_lsn,
            transaction_id: lfs.transaction_id,
            transaction_first_lsn: record.transaction_first_lsn,
            record_type: match lfs.record_type {
                1 => "ClientRecord".to_string(),
                2 => "ClientRestart".to_string(),
                other => other.to_string(),
            },
            truncated: DotNetBool(lfs.truncated),
            file_offset: lfs.file_offset,
            source_file: self.source.clone(),
            ..LogFileRecord::empty()
        };

        let Some(ntfs) = &record.ntfs else {
            if lfs.record_type == CLIENT_RESTART {
                row.details = match &record.restart {
                    Some(a) if a.open_attribute_table_lsn != 0 => format!(
                        "Checkpoint (NTFS restart area {}.{}): open attribute table at LSN {}, attribute names at LSN {}",
                        a.major_version,
                        a.minor_version,
                        a.open_attribute_table_lsn,
                        a.attribute_names_lsn
                    ),
                    _ => "Checkpoint (NTFS restart area), without tables".to_string(),
                };
            }
            return row;
        };

        row.redo_operation = ntfs_operation_name(ntfs.redo_op);
        row.undo_operation = ntfs_operation_name(ntfs.undo_op);
        // `(ulong?)TargetMftEntry`: a negative entry wraps, as the cast does.
        row.target_entry_number = ntfs.target_mft_entry.map(|e| e as u64);
        row.target_attribute = Some(ntfs.target_attribute);
        row.target_vcn = Some(ntfs.target_vcn);
        row.lcns = ntfs
            .lcns
            .iter()
            .map(i64::to_string)
            .collect::<Vec<_>>()
            .join("|");
        row.record_offset = Some(ntfs.record_offset);
        row.attribute_offset = Some(ntfs.attribute_offset);
        row.cluster_block_offset = Some(ntfs.cluster_block_offset);
        row.redo_length = Some(ntfs.redo_length);
        row.undo_length = Some(ntfs.undo_length);

        if let Some(entry) = ntfs.target_mft_entry {
            row.target_path = self.target_path(entry);
        } else if let Some(target) = &ntfs.target_open_attribute {
            self.set_open_attribute(&mut row, target);
            row.target_inferred = DotNetBool(ntfs.target_inferred);
        }

        self.decode(ntfs, &mut row);
        row
    }

    /// `TargetPath`, cached by entry.
    fn target_path(&mut self, entry: i64) -> String {
        let Some(targets) = self.targets else {
            return String::new();
        };
        self.target_paths
            .entry(entry)
            .or_insert_with(|| targets.target_path(entry))
            .clone()
    }

    /// `SetOpenAttribute`: the file and attribute an operation on an open
    /// attribute changes.
    fn set_open_attribute(&self, row: &mut LogFileRecord, target: &OpenAttribute) {
        row.target_entry_number = Some(target.entry);
        row.target_sequence_number = Some(target.sequence);
        row.target_attribute_type = attribute_type_name(target.attribute_type);
        let mut name = target.name.clone();

        if let Some(record) = self
            .targets
            .and_then(|t| t.open_target(target.entry, target.sequence).map(|r| (t, r)))
        {
            let (targets, record) = record;
            if name.is_none() {
                // Not in the log (Windows 7 open records): the record's only
                // attribute of that type has it.
                let mut named: Vec<&str> = Vec::new();
                for (attr_type, attr_name) in &record.attribute_names {
                    if *attr_type == target.attribute_type && !named.contains(&attr_name.as_str()) {
                        named.push(attr_name);
                    }
                }
                if let [only] = named.as_slice() {
                    name = Some((*only).to_string());
                }
            }
            row.target_path = if target.entry == 5 {
                ".".to_string()
            } else {
                targets.path_of(record)
            };
        }
        row.target_attribute_name = name.unwrap_or_default();
    }

    /// `Decode`: what the redo or undo data is.
    fn decode(&self, ntfs: &NtfsRecord, row: &mut LogFileRecord) {
        if let Some(fr) = &ntfs.file_record {
            row.entry_number = Some(u64::from(fr.entry_number));
            row.sequence_number = Some(fr.sequence_number);
            // `EntryFlag` is an `int` enum read from a `short`.
            row.details = format!(
                "FILE record written ({})",
                flags_to_string(
                    i32::from(fr.flags as i16) as u32,
                    ENTRY_FLAGS,
                    Some("IsFree"),
                    true
                )
            );
            let file_names = || {
                fr.attributes.iter().filter_map(|a| match &a.body {
                    AttributeBody::FileName(f) => Some(f),
                    _ => None,
                })
            };
            if let Some(f) = file_names()
                .find(|f| f.name_type != NAME_TYPE_DOS)
                .or_else(|| file_names().next())
            {
                self.set_file_info(row, f);
            }
            if let Some(si) = fr.attributes.iter().find_map(|a| match &a.body {
                AttributeBody::StandardInfo(si) => Some(si),
                _ => None,
            }) {
                set_standard_info(row, si);
            }
            if !fr.is_directory() {
                row.file_size = Some(file_size(fr));
            }
            return;
        }
        if let Some(table) = &ntfs.open_attribute_table {
            row.details = format!(
                "Checkpoint: open attribute table ({} attributes)",
                n0(table.len())
            );
            return;
        }
        if let Some(names) = &ntfs.attribute_names {
            row.details = format!("Checkpoint: attribute names ({})", n0(names.len()));
            return;
        }
        if ntfs.opened_attribute.is_some() {
            row.details = "Attribute opened".to_string();
            return;
        }
        match ntfs.redo_op {
            op::DEALLOCATE_FILE_RECORD_SEGMENT => row.details = "FILE record freed".to_string(),
            op::CREATE_ATTRIBUTE if ntfs.redo_attribute.is_some() => {
                if let Some(a) = &ntfs.redo_attribute {
                    self.set_attribute(row, a, ntfs.target_mft_entry, "Attribute created");
                }
            }
            op::DELETE_ATTRIBUTE if ntfs.undo_attribute.is_some() => {
                if let Some(a) = &ntfs.undo_attribute {
                    self.set_attribute(row, a, ntfs.target_mft_entry, "Attribute deleted");
                }
            }
            op::ADD_INDEX_ENTRY_ROOT | op::ADD_INDEX_ENTRY_ALLOCATION
                if ntfs.redo_index_entry.is_some() =>
            {
                if let Some(e) = &ntfs.redo_index_entry {
                    self.set_index_entry(row, e, "Index entry added");
                }
            }
            op::DELETE_INDEX_ENTRY_ROOT | op::DELETE_INDEX_ENTRY_ALLOCATION
                if ntfs.undo_index_entry.is_some() =>
            {
                if let Some(e) = &ntfs.undo_index_entry {
                    self.set_index_entry(row, e, "Index entry deleted");
                }
            }
            op::UPDATE_FILE_NAME_ROOT | op::UPDATE_FILE_NAME_ALLOCATION
                if ntfs.redo_fn_update.is_some() =>
            {
                if let Some(redo) = &ntfs.redo_fn_update {
                    set_file_name_update(row, redo, ntfs.undo_fn_update.as_ref());
                }
            }
            op::UPDATE_RESIDENT_VALUE => self.set_resident_value(row, ntfs),
            _ => {}
        }
    }

    /// `SetAttribute`: a created or deleted attribute.
    fn set_attribute(
        &self,
        row: &mut LogFileRecord,
        attribute: &Attribute,
        entry: Option<i64>,
        what: &str,
    ) {
        row.attribute_type = attribute_type_name(attribute.attr_type);
        row.details = if attribute.name.is_empty() {
            what.to_string()
        } else {
            format!("{what} (named '{}')", attribute.name)
        };
        if let Some(entry) = entry {
            row.entry_number = Some(entry as u64);
        }
        match &attribute.body {
            AttributeBody::FileName(f) => self.set_file_info(row, f),
            AttributeBody::StandardInfo(si) => set_standard_info(row, si),
            AttributeBody::Data(DataBody::Resident(bytes)) => {
                row.file_size = Some(bytes.len() as u64);
            }
            AttributeBody::Data(DataBody::NonResident { actual_size, .. }) => {
                row.file_size = Some(*actual_size);
            }
            _ => {}
        }
    }

    /// `SetIndexEntry`.
    fn set_index_entry(&self, row: &mut LogFileRecord, entry: &LoggedIndexEntry, what: &str) {
        let Some(file_name) = &entry.file_name else {
            // Another index ($O, $Q, $R, $SDH, $SII): its entries do not
            // start with a file reference.
            row.details = format!("{what} (not a file name index)");
            return;
        };
        row.details = what.to_string();
        row.entry_number = Some(entry.entry);
        row.sequence_number = Some(entry.sequence);
        row.attribute_type = attribute_type_name(FILE_NAME);
        self.set_file_info(row, file_name);
    }

    /// `SetResidentValue`: an update of `$STANDARD_INFORMATION` timestamps
    /// (such as a time stomp) is an `UpdateResidentValue` of the first
    /// attribute; anything else stays raw.
    fn set_resident_value(&self, row: &mut LogFileRecord, ntfs: &NtfsRecord) {
        let Some(entry) = ntfs.target_mft_entry else {
            return;
        };
        if i32::from(ntfs.record_offset) != self.first_attribute_offset_of(entry)
            || i32::from(ntfs.attribute_offset) < RESIDENT_HEADER_SIZE
        {
            return;
        }
        let value_offset = i32::from(ntfs.attribute_offset) - RESIDENT_HEADER_SIZE;
        let mut changed = Vec::new();
        let mut previous = Vec::new();
        let mut values = [0i64; 4];
        for (i, name) in SI_TIMESTAMP_NAMES.iter().enumerate() {
            let at = i as i32 * 8 - value_offset;
            let Ok(at) = usize::try_from(at) else {
                continue;
            };
            let Some(value) = file_time(&ntfs.redo, at) else {
                continue;
            };
            values[i] = value;
            changed.push(*name);
            if let Some(before) = file_time(&ntfs.undo, at) {
                previous.push(format!("{name} {}", literal(before)));
            }
        }
        if changed.is_empty() {
            return;
        }
        row.attribute_type = attribute_type_name(STANDARD_INFORMATION);
        row.created_on = iso(values[0]);
        row.content_modified_on = iso(values[1]);
        row.record_modified_on = iso(values[2]);
        row.last_accessed_on = iso(values[3]);
        row.entry_number = Some(entry as u64);
        row.details = format!(
            "$STANDARD_INFORMATION timestamps changed: {}",
            changed.join(", ")
        );
        if !previous.is_empty() {
            row.details
                .push_str(&format!("; previous: {}", previous.join(", ")));
        }
    }

    /// `FirstAttributeOffset(entry)`: the `$MFT` record's, when it is
    /// positive, else the log's most common one.
    fn first_attribute_offset_of(&self, entry: i64) -> i32 {
        self.targets
            .and_then(|t| t.first_attribute_offset(entry))
            .filter(|&o| o > 0)
            .map_or(self.first_attribute_offset, i32::from)
    }

    /// `SetFileInfo`.
    fn set_file_info(&self, row: &mut LogFileRecord, f: &FileNameAttr) {
        row.file_name = f.name.clone();
        row.parent_entry_number = Some(f.parent_entry);
        row.parent_sequence_number = Some(f.parent_sequence);
        row.created_on = iso(f.created);
        row.content_modified_on = iso(f.modified);
        row.record_modified_on = iso(f.record_changed);
        row.last_accessed_on = iso(f.accessed);
        row.file_size = Some(f.logical_size);
        row.file_attributes = si_flags(f.flags);
        if let Some(targets) = self.targets {
            row.parent_path = targets.parent_path(f.parent_entry, f.parent_sequence);
        }
    }
}

impl LogFileRecord {
    /// Every column empty (upstream's `null`s), the bools false.
    fn empty() -> Self {
        Self {
            lsn: 0,
            transaction_id: 0,
            transaction_first_lsn: 0,
            redo_operation: String::new(),
            undo_operation: String::new(),
            target_entry_number: None,
            target_sequence_number: None,
            target_attribute_type: String::new(),
            target_attribute_name: String::new(),
            target_path: String::new(),
            entry_number: None,
            sequence_number: None,
            file_name: String::new(),
            parent_entry_number: None,
            parent_sequence_number: None,
            parent_path: String::new(),
            created_on: String::new(),
            content_modified_on: String::new(),
            record_modified_on: String::new(),
            last_accessed_on: String::new(),
            file_size: None,
            file_attributes: String::new(),
            attribute_type: String::new(),
            details: String::new(),
            previous_lsn: 0,
            undo_next_lsn: 0,
            record_type: String::new(),
            target_attribute: None,
            target_inferred: DotNetBool(false),
            target_vcn: None,
            lcns: String::new(),
            record_offset: None,
            attribute_offset: None,
            cluster_block_offset: None,
            redo_length: None,
            undo_length: None,
            truncated: DotNetBool(false),
            file_offset: 0,
            source_file: String::new(),
        }
    }
}

/// `SetStandardInfo`: `$STANDARD_INFORMATION` wins over `$FILE_NAME`, as in
/// the `$MFT` output.
fn set_standard_info(row: &mut LogFileRecord, si: &StandardInfo) {
    row.created_on = iso(si.created);
    row.content_modified_on = iso(si.modified);
    row.record_modified_on = iso(si.record_changed);
    row.last_accessed_on = iso(si.accessed);
    row.file_attributes = si_flags(si.flags);
}

/// `SetFileNameUpdate`: a directory entry's new times and sizes, and the
/// previous values that changed.
fn set_file_name_update(
    row: &mut LogFileRecord,
    redo: &FileNameUpdate,
    undo: Option<&FileNameUpdate>,
) {
    row.attribute_type = attribute_type_name(FILE_NAME);
    row.created_on = iso(redo.created);
    row.content_modified_on = iso(redo.modified);
    row.record_modified_on = iso(redo.record_changed);
    row.last_accessed_on = iso(redo.accessed);
    row.file_size = Some(redo.real_size);
    row.file_attributes = si_flags(redo.file_attributes);
    row.details = "Directory entry updated".to_string();
    let Some(undo) = undo else {
        return;
    };
    let mut previous = Vec::new();
    for (name, before, after) in [
        ("Created", undo.created, redo.created),
        ("Modified", undo.modified, redo.modified),
        ("Record changed", undo.record_changed, redo.record_changed),
        ("Accessed", undo.accessed, redo.accessed),
    ] {
        if before != after {
            previous.push(format!("{name} {}", literal(before)));
        }
    }
    if undo.real_size != redo.real_size {
        previous.push(format!("Size {}", undo.real_size));
    }
    if !previous.is_empty() {
        row.details
            .push_str(&format!("; previous: {}", previous.join(", ")));
    }
}

/// The constructor's fallback first attribute offset: the most common
/// positive `FirstAttributeOffset` of the logged FILE records (a tie goes to
/// the one seen first), else 0x38.
fn most_common_first_attribute_offset(log: &LogFile) -> i32 {
    // offset -> (count, order first seen)
    let mut groups: HashMap<i16, (usize, usize)> = HashMap::new();
    for offset in log
        .records
        .iter()
        .filter_map(|r| r.ntfs.as_ref()?.file_record.as_ref())
        .map(|f| f.first_attribute_offset)
        .filter(|&o| o > 0)
    {
        let seen = groups.len();
        groups.entry(offset).or_insert((0, seen)).0 += 1;
    }
    groups
        .into_iter()
        // the highest count, then the earliest group
        .max_by_key(|&(_, (count, order))| (count, std::cmp::Reverse(order)))
        .map_or(DEFAULT_FIRST_ATTRIBUTE_OFFSET, |(o, _)| i32::from(o))
}

#[cfg(test)]
mod tests;
