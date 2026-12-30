//! MFTECmd's inspection options, which write files or text rather than rows
//! and need no `--csv` (T22 Ruling R11). Their text goes to stderr: stdout is
//! never written (spec 3.3). With `--csv`/`--json` they run after the
//! export, as upstream's do.
//!
//! `--dd`/`--do` and `--de` read an `$MFT`; `--ds` reads an `$SDS`.

use std::path::{Path, PathBuf};

use triage_core::error::TriageError;
use triage_mft::detail::{attribute_lines, record_header_lines};
use triage_mft::dump::{dump_record_bytes, parse_dotnet_int, parse_dump_offset, write_dump};
use triage_mft::mft::MftTable;
use triage_mft::record::{parse_file_record, RecordKey};
use triage_mft::sds::parse_sds;
use triage_mft::security::ds_lines;

/// The inspection options of one run.
#[derive(Debug, Default, Clone)]
pub struct InspectArgs {
    /// `--dd`: the directory the FILE record is written to.
    pub dd: Option<PathBuf>,
    /// `--do`: the FILE record (entry number) to dump, as typed.
    pub do_offset: Option<String>,
    /// `--de`: the FILE record to print, as typed (`entry` or
    /// `entry-sequence`, decimal or `0x` hex).
    pub de: Option<String>,
    /// `--ds`: the `$SDS` security id to print, as typed (decimal, or hex
    /// after `0x` in either case).
    pub ds: Option<String>,
}

impl InspectArgs {
    /// Whether any inspection was asked for. An empty `--de` asks for
    /// nothing, as upstream's `IsNullOrEmpty` check skips it.
    pub fn requested(&self) -> bool {
        self.dd.is_some() || self.de_spec().is_some() || self.ds_spec().is_some()
    }

    /// Whether an option that reads an `$MFT` (`--dd`, `--de`) was given.
    pub fn reads_mft(&self) -> bool {
        self.dd.is_some() || self.de_spec().is_some()
    }

    /// Whether `--ds`, which reads an `$SDS`, was given.
    pub fn reads_sds(&self) -> bool {
        self.ds_spec().is_some()
    }

    fn ds_spec(&self) -> Option<&str> {
        self.ds.as_deref().filter(|spec| !spec.is_empty())
    }

    /// The first inspection option given, for usage messages.
    pub fn option_name(&self) -> &'static str {
        if self.dd.is_some() {
            "--dd"
        } else if self.de_spec().is_some() {
            "--de"
        } else {
            "--ds"
        }
    }

    fn de_spec(&self) -> Option<&str> {
        self.de.as_deref().filter(|spec| !spec.is_empty())
    }

    /// The `--do` offset, or upstream's usage message for one it cannot
    /// parse. Checked before anything runs.
    pub fn dump_offset(&self) -> Result<Option<i64>, TriageError> {
        if self.dd.is_none() {
            return Ok(None);
        }
        let text = self.do_offset.as_deref().unwrap_or_default();
        parse_dump_offset(text)
            .map(Some)
            .ok_or_else(|| TriageError::Usage(format!("Could not parse {text} to valid value")))
    }
}

/// Runs the requested inspections against `file` and returns the exit code:
/// `--dd` first, then `--de`, in upstream's order. The `$MFT` is read into
/// one [`MftTable`] that both share.
pub fn run(
    args: &InspectArgs,
    file: &Path,
    err: &mut dyn std::io::Write,
) -> Result<i32, TriageError> {
    let offset = args.dump_offset()?;
    let table = if args.reads_mft() {
        Some(build_table(file)?)
    } else {
        None
    };
    if let (Some(dd), Some(offset), Some(table)) = (&args.dd, offset, &table) {
        dump_record(file, table, dd, offset, err)?;
    }
    if let (Some(spec), Some(table)) = (args.de_spec(), &table) {
        return dump_entry(file, table, spec, err);
    }
    if let Some(spec) = args.ds_spec() {
        return dump_security(file, spec, err);
    }
    Ok(0)
}

/// The `--ds` id as upstream reads it: hex after a `0x` or `0X` prefix
/// (every one removed, case-insensitively), else a decimal `int`.
pub fn parse_ds_id(spec: &str) -> Option<i32> {
    let upper = spec.to_ascii_uppercase();
    if upper.starts_with("0X") {
        parse_dotnet_int(&upper.replace("0X", ""), true)
    } else {
        parse_dotnet_int(spec, false)
    }
}

/// `--ds`: the first `$SDS` entry with the id (`Program.cs:1690-1770`). An
/// id that does not parse exits 1; one that no entry has is only a warning,
/// as upstream's.
fn dump_security(
    file: &Path,
    spec: &str,
    err: &mut dyn std::io::Write,
) -> Result<i32, TriageError> {
    let mut lines = Vec::new();
    let code = match parse_ds_id(spec) {
        None => {
            lines.push(format!("Could not parse {spec} to valid value. Exiting"));
            1
        }
        Some(id) => {
            let bytes = std::fs::read(file).map_err(|e| artifact(file, e))?;
            let sds = parse_sds(&bytes);
            // `t.Id == secId`: a uint against an int, so a negative id
            // matches nothing.
            match sds
                .entries
                .iter()
                .find(|e| i64::from(e.id) == i64::from(id))
            {
                Some(entry) => {
                    lines.push(String::new());
                    lines.extend(ds_lines(entry, &file.display().to_string()));
                }
                None => lines.push(format!("Could not find entry with Id: {id}")),
            }
            0
        }
    };
    for line in lines {
        // Best effort, as a log line is.
        let _ = writeln!(err, "{line}");
    }
    Ok(code)
}

/// `--dd`: the record at `offset` times the first in-use record's size,
/// written to `dd/MFTriage_FILE_Offset0x{offset:X}.bin` (T22 Ruling R18;
/// upstream names it `MFTECmd_…`).
fn dump_record(
    file: &Path,
    table: &MftTable,
    dd: &Path,
    offset: i64,
    err: &mut dyn std::io::Write,
) -> Result<(), TriageError> {
    let bytes = dump_record_bytes(file, table, offset).map_err(|e| artifact(file, e))?;
    let name = format!("MFTriage_FILE_Offset0x{offset:X}.bin");
    let out = dd.join(&name);
    let output = |e: std::io::Error| TriageError::Output {
        path: out.clone(),
        message: e.to_string(),
    };
    // Upstream writes into an existing directory only; creating it is a
    // convenience. The file itself is never written through a link.
    std::fs::create_dir_all(dd).map_err(output)?;
    write_dump(dd, &name, &bytes).map_err(output)?;
    // Best effort, as a log line is.
    let _ = writeln!(
        err,
        "FILE record at offset 0x{offset:X} dumped to {}",
        out.display()
    );
    Ok(())
}

fn artifact(file: &Path, e: impl std::fmt::Display) -> TriageError {
    TriageError::Artifact {
        path: file.to_path_buf(),
        message: e.to_string(),
    }
}

fn build_table(file: &Path) -> Result<MftTable, TriageError> {
    MftTable::build(file).map_err(|e| artifact(file, e))
}

/// What a `--de` value names (`Program.cs:2357-2520`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeLookup {
    /// One record.
    Found(RecordKey),
    /// An entry number alone that more than one record has.
    Ambiguous(Vec<RecordKey>),
    /// No record has that entry (and sequence) number.
    NotFound,
    /// Three or more segments whose first two are not numbers.
    Unparseable,
}

/// Resolves a `--de` value as upstream does:
/// - one segment is an entry number, hex when the value starts `0x` (every
///   `0x` removed). One that does not parse is entry 0: upstream never checks
///   its parse result there. The keys are matched by their `{entry:X8}-`
///   prefix, the entry taken as a 32-bit pattern, in `FileRecords` and only
///   then in `FreeFileRecords`;
/// - two segments are an entry and a sequence number (a sequence number that
///   does not parse is 0 too), and the key must match exactly;
/// - three or more segments use the first two, which must parse.
pub fn resolve_de(spec: &str, table: &MftTable) -> DeLookup {
    let hex = spec.starts_with("0x");
    let number = |segment: &str| parse_dotnet_int(&segment.replace("0x", ""), hex);
    // `{entry:X8}` of an `int`: a negative entry is its 32-bit pattern.
    let key = |entry: i32, sequence: i32| RecordKey {
        entry: u64::from(entry as u32),
        sequence: i64::from(sequence),
    };
    let segments: Vec<&str> = spec.split('-').collect();
    match segments.as_slice() {
        [entry] => {
            let entry = number(entry).unwrap_or(0);
            let mut keys = table.keys_for_entry(u64::from(entry as u32));
            match keys.len() {
                0 => DeLookup::NotFound,
                1 => DeLookup::Found(keys.remove(0)),
                _ => DeLookup::Ambiguous(keys),
            }
        }
        [entry, sequence] => {
            let key = key(number(entry).unwrap_or(0), number(sequence).unwrap_or(0));
            match table.locate(key) {
                Some(_) => DeLookup::Found(key),
                None => DeLookup::NotFound,
            }
        }
        [entry, sequence, ..] => {
            let (Some(entry), Some(sequence)) = (number(entry), number(sequence)) else {
                return DeLookup::Unparseable;
            };
            let key = key(entry, sequence);
            match table.locate(key) {
                Some(_) => DeLookup::Found(key),
                None => DeLookup::NotFound,
            }
        }
        // `split` always yields a segment.
        [] => DeLookup::NotFound,
    }
}

/// `--de`: the record detail dump, or upstream's message when the value
/// names no single record (exit code 1).
fn dump_entry(
    file: &Path,
    table: &MftTable,
    spec: &str,
    err: &mut dyn std::io::Write,
) -> Result<i32, TriageError> {
    let mut lines = vec![String::new()];
    let code = match resolve_de(spec, table) {
        DeLookup::Found(key) => {
            lines.extend(detail_lines(file, table, key).map_err(|e| artifact(file, e))?);
            0
        }
        DeLookup::Ambiguous(keys) => {
            lines.extend([
                String::new(),
                "More than one FILE record found. Please specify one of the values below and try \
                 again!"
                    .to_string(),
                String::new(),
            ]);
            for key in keys {
                // The record's own sequence number: a free record's key has
                // one less.
                let in_use = table.locate(key).is_some_and(|l| l.in_use);
                let sequence = if in_use {
                    key.sequence
                } else {
                    key.sequence + 1
                };
                lines.push(format!("0x{:X}-0x{:X}", key.entry, sequence as u16));
            }
            1
        }
        DeLookup::NotFound if spec.split('-').count() >= 3 => {
            lines.push(format!(
                "Could not find file record with entry/seq {spec}. Exiting"
            ));
            1
        }
        DeLookup::NotFound => {
            lines.extend([
                String::new(),
                "Could not find FILE record with specified Entry #. Use the --csv option and \
                 verify"
                    .to_string(),
                String::new(),
            ]);
            1
        }
        DeLookup::Unparseable => {
            lines.push(format!("Could not parse {spec} to valid values. Exiting"));
            1
        }
    };
    for line in lines {
        // Best effort, as a log line is.
        let _ = writeln!(err, "{line}");
    }
    Ok(code)
}

/// The dump of the record with `key`: its header lines, then a section per
/// attribute. A base record's attributes are followed by those of its
/// extension records, in file order, as upstream merges them; an extension
/// record found by its own key shows only its own.
pub fn detail_lines(file: &Path, table: &MftTable, key: RecordKey) -> std::io::Result<Vec<String>> {
    let Some(location) = table.locate(key) else {
        return Ok(Vec::new());
    };
    let original = table.read_raw(file, location.offset)?;
    let mut raw = original.clone();
    let record = parse_file_record(&mut raw, location.offset);
    let mut lines = vec![
        format!("Dumping details for file record with key {key}"),
        String::new(),
    ];
    lines.extend(record_header_lines(&original, &record));
    lines.push(String::new());
    for attribute in &record.attributes {
        lines.extend(attribute_lines(&raw, attribute));
    }
    for &offset in &location.extensions {
        let mut extension_raw = table.read_raw(file, offset)?;
        if extension_raw.is_empty() {
            continue;
        }
        let extension = parse_file_record(&mut extension_raw, offset);
        for attribute in &extension.attributes {
            lines.extend(attribute_lines(&extension_raw, attribute));
        }
    }
    Ok(lines)
}

#[cfg(test)]
mod tests {
    use super::*;

    const RECORD_SIZE: usize = 0x400;

    /// A FILE record with no attributes: entry `entry`, sequence `sequence`,
    /// in use or free, with valid fixups.
    fn record(entry: u32, sequence: u16, in_use: bool) -> Vec<u8> {
        let mut raw = vec![0u8; RECORD_SIZE];
        raw[0..4].copy_from_slice(b"FILE");
        raw[0x04..0x06].copy_from_slice(&0x30u16.to_le_bytes());
        raw[0x06..0x08].copy_from_slice(&3u16.to_le_bytes());
        raw[0x08..0x10].copy_from_slice(&0x1234u64.to_le_bytes());
        raw[0x10..0x12].copy_from_slice(&sequence.to_le_bytes());
        raw[0x12..0x14].copy_from_slice(&1u16.to_le_bytes());
        raw[0x14..0x16].copy_from_slice(&0x38u16.to_le_bytes());
        raw[0x16..0x18].copy_from_slice(&u16::from(in_use).to_le_bytes());
        raw[0x18..0x1C].copy_from_slice(&0x40u32.to_le_bytes());
        raw[0x1C..0x20].copy_from_slice(&(RECORD_SIZE as u32).to_le_bytes());
        raw[0x2C..0x30].copy_from_slice(&entry.to_le_bytes());
        raw[0x38..0x3C].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        raw[0x30..0x32].copy_from_slice(&[1, 0]);
        raw[0x1FE..0x200].copy_from_slice(&[1, 0]);
        raw[0x3FE..0x400].copy_from_slice(&[1, 0]);
        raw
    }

    /// An `$MFT` of: 0-1, 5-5, 9-9, 0x24-1, a free 7 (sequence 3, key 7-2),
    /// two in-use 8s (8-1, 8-2) and two free 6s (keys 6-2, 6-3).
    fn mft() -> (tempfile::TempDir, PathBuf, MftTable) {
        let records = [
            record(0, 1, true),
            record(5, 5, true),
            record(9, 9, true),
            record(0x24, 1, true),
            record(7, 3, false),
            record(8, 1, true),
            record(8, 2, true),
            record(6, 3, false),
            record(6, 4, false),
        ];
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("$MFT");
        std::fs::write(&path, records.concat()).unwrap();
        let table = MftTable::build(&path).unwrap();
        (dir, path, table)
    }

    fn key(entry: u64, sequence: i64) -> RecordKey {
        RecordKey { entry, sequence }
    }

    fn found(spec: &str, table: &MftTable) -> String {
        match resolve_de(spec, table) {
            DeLookup::Found(key) => key.to_string(),
            other => panic!("{spec}: {other:?}"),
        }
    }

    fn inspect(spec: &str, file: &Path) -> (i32, String) {
        let args = InspectArgs {
            de: Some(spec.to_string()),
            ..InspectArgs::default()
        };
        let mut err = Vec::new();
        let code = run(&args, file, &mut err).unwrap();
        (code, String::from_utf8(err).unwrap())
    }

    #[test]
    fn resolve_de_forms() {
        let (_dir, _path, table) = mft();
        assert_eq!(found("9", &table), "00000009-00000009");
        assert_eq!(found("0x24", &table), "00000024-00000001");
        assert_eq!(found("5-5", &table), "00000005-00000005");
        assert_eq!(found("0x5-0x5", &table), "00000005-00000005");
        assert_eq!(found("5-5-9", &table), "00000005-00000005");
        // Not "0x": not hex, and not a number either, so entry 0.
        assert_eq!(found("0X10", &table), "00000000-00000001");
        // Only free: found among the free records, under the free key.
        assert_eq!(found("7", &table), "00000007-00000002");
        assert_eq!(found("7-2", &table), "00000007-00000002");
        assert_eq!(
            resolve_de("8", &table),
            DeLookup::Ambiguous(vec![key(8, 1), key(8, 2)])
        );
        assert_eq!(resolve_de("77", &table), DeLookup::NotFound);
        assert_eq!(resolve_de("5-6", &table), DeLookup::NotFound);
        assert_eq!(resolve_de("5-6-0", &table), DeLookup::NotFound);
        assert_eq!(resolve_de("x-5-9", &table), DeLookup::Unparseable);
    }

    #[test]
    fn ambiguous_entry_lists_keys_and_exits_1() {
        let (_dir, path, _table) = mft();
        let (code, text) = inspect("8", &path);
        assert_eq!(code, 1);
        assert_eq!(
            text,
            "\n\nMore than one FILE record found. Please specify one of the values below and \
             try again!\n\n0x8-0x1\n0x8-0x2\n"
        );
        // Free records list their own sequence number, not the key's.
        let (code, text) = inspect("6", &path);
        assert_eq!(code, 1);
        assert!(text.ends_with("\n0x6-0x3\n0x6-0x4\n"), "{text}");
    }

    #[test]
    fn missing_and_unparseable_entries_exit_1() {
        let (_dir, path, _table) = mft();
        assert_eq!(
            inspect("77", &path),
            (
                1,
                "\n\nCould not find FILE record with specified Entry #. Use the --csv option and \
                 verify\n\n"
                    .to_string()
            )
        );
        assert_eq!(
            inspect("5-6-0", &path),
            (
                1,
                "\nCould not find file record with entry/seq 5-6-0. Exiting\n".to_string()
            )
        );
        assert_eq!(
            inspect("x-5-9", &path),
            (
                1,
                "\nCould not parse x-5-9 to valid values. Exiting\n".to_string()
            )
        );
    }

    /// `--dd` and `--de` in one run share one table: the record file is
    /// written, then the dump printed, and the run exits 0.
    #[test]
    fn dd_and_de_together_dump_then_print() {
        let (dir, path, _table) = mft();
        let dd = dir.path().join("dd");
        let args = InspectArgs {
            dd: Some(dd.clone()),
            do_offset: Some("2".to_string()),
            de: Some("9".to_string()),
            ..InspectArgs::default()
        };
        let mut err = Vec::new();
        assert_eq!(run(&args, &path, &mut err).unwrap(), 0);
        let text = String::from_utf8(err).unwrap();
        let written = std::fs::read(dd.join("MFTriage_FILE_Offset0x2.bin")).unwrap();
        assert_eq!(written, record(9, 9, true));
        let dumped = text.find("FILE record at offset 0x2 dumped to").unwrap();
        let detail = text
            .find("Dumping details for file record with key 00000009-00000009")
            .unwrap();
        assert!(dumped < detail, "{text}");
    }

    #[test]
    fn found_entry_prints_its_detail_dump() {
        let (_dir, path, _table) = mft();
        let (code, text) = inspect("9", &path);
        assert_eq!(code, 0);
        assert_eq!(
            text,
            "\nDumping details for file record with key 00000009-00000009\n\n\
             Entry-seq #: 0x9-0x9, Offset: 0x800, Flags: InUse, Log seq #: 0x1234, \
             Base Record entry-seq: 0x0-0x0\n\
             Reference count: 0x1, FixUp Data Expected: 01-00, FixUp Data Actual: 00-00 | 00-00 \
             (FixUp OK: True)\n\n"
        );
    }

    /// `record` with one resident attribute of `attr_type` holding `content`
    /// (no name, content at 0x18) and, for an extension, its base reference.
    fn with_attribute(mut raw: Vec<u8>, attr_type: u32, content: &[u8], base: u64) -> Vec<u8> {
        let size = (0x18 + content.len()).div_ceil(8) * 8;
        let at = 0x38;
        raw[at..at + 4].copy_from_slice(&attr_type.to_le_bytes());
        raw[at + 4..at + 8].copy_from_slice(&(size as u32).to_le_bytes());
        raw[at + 0x10..at + 0x14].copy_from_slice(&(content.len() as u32).to_le_bytes());
        raw[at + 0x14..at + 0x16].copy_from_slice(&0x18u16.to_le_bytes());
        raw[at + 0x18..at + 0x18 + content.len()].copy_from_slice(content);
        raw[at + size..at + size + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        raw[0x18..0x1C].copy_from_slice(&((at + size + 8) as u32).to_le_bytes());
        raw[0x20..0x28].copy_from_slice(&base.to_le_bytes());
        raw
    }

    #[test]
    fn base_record_dump_appends_extension_attributes() {
        // 10-1 holds a $DATA "a"; its extension 11-1 (base 10-1) holds "b".
        let base = with_attribute(record(10, 1, true), 0x80, b"a", 0);
        let extension = with_attribute(record(11, 1, true), 0x80, b"b", (1 << 48) | 10);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("$MFT");
        std::fs::write(&path, [record(0, 1, true), base, extension].concat()).unwrap();

        let data_lines = |text: &str| -> Vec<String> {
            text.lines()
                .filter(|l| l.starts_with("  Data: "))
                .map(str::to_string)
                .collect()
        };
        let (code, text) = inspect("10", &path);
        assert_eq!(code, 0);
        assert_eq!(data_lines(&text), ["  Data: 61", "  Data: 62"]);
        // The extension record found directly: its own attributes only.
        let (code, text) = inspect("11", &path);
        assert_eq!(code, 0);
        assert_eq!(data_lines(&text), ["  Data: 62"]);
        assert!(text.contains("Base Record entry-seq: 0xA-0x1\n"), "{text}");
    }

    /// A one-entry `$SDS`: id 256 with a SYSTEM-owned descriptor.
    fn sds_file(dir: &Path) -> PathBuf {
        let mut descriptor = vec![1u8, 0, 0x04, 0x80];
        descriptor.extend(0x14u32.to_le_bytes()); // owner
        descriptor.extend(0x14u32.to_le_bytes()); // group
        descriptor.extend(0u32.to_le_bytes()); // SACL
        descriptor.extend(0u32.to_le_bytes()); // DACL (absent)
        descriptor.extend([1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]);
        let mut bytes = Vec::new();
        bytes.extend(0x32FE_C6CBu32.to_le_bytes());
        bytes.extend(256u32.to_le_bytes());
        bytes.extend(0u64.to_le_bytes());
        bytes.extend((0x14 + descriptor.len() as u32).to_le_bytes());
        bytes.extend(descriptor);
        bytes.resize(0x100, 0);
        let path = dir.join("$SDS");
        std::fs::write(&path, bytes).unwrap();
        path
    }

    fn inspect_ds(spec: &str, file: &Path) -> (i32, String) {
        let args = InspectArgs {
            ds: Some(spec.to_string()),
            ..InspectArgs::default()
        };
        let mut err = Vec::new();
        let code = run(&args, file, &mut err).unwrap();
        (code, String::from_utf8(err).unwrap())
    }

    #[test]
    fn ds_unknown_id_and_bad_number_messages() {
        let dir = tempfile::tempdir().unwrap();
        let sds = sds_file(dir.path());
        assert_eq!(
            inspect_ds("x", &sds),
            (1, "Could not parse x to valid value. Exiting\n".to_string())
        );
        assert_eq!(
            inspect_ds("257", &sds),
            (0, "Could not find entry with Id: 257\n".to_string())
        );
        // 0xFFFFFFFF is -1, which no (unsigned) id equals.
        assert_eq!(
            inspect_ds("0xffffffff", &sds),
            (0, "Could not find entry with Id: -1\n".to_string())
        );
        let system = "S-1-5-18: An account that is used by the operating system.";
        let expected = format!(
            "\nDetails for security record # 256 (0x100), Found in {}\nHash value: CBC6FE32, \
             Offset: 0x0\nControl flags: SeDaclPresent | SeSelfRelative\n\nOwner SID: {system}\n\
             Group SID: {system}\n",
            sds.display()
        );
        for spec in ["256", "0x100", "0X100", " 256 "] {
            assert_eq!(inspect_ds(spec, &sds), (0, expected.clone()), "{spec}");
        }
    }

    #[test]
    fn parse_ds_id_forms() {
        assert_eq!(parse_ds_id("256"), Some(256));
        assert_eq!(parse_ds_id("0x100"), Some(256));
        assert_eq!(parse_ds_id("0X0x100"), Some(256));
        assert_eq!(parse_ds_id("-5"), Some(-5));
        assert_eq!(parse_ds_id("0x"), None);
        assert_eq!(parse_ds_id(""), None);
    }

    #[test]
    fn empty_de_asks_for_nothing() {
        let args = InspectArgs {
            de: Some(String::new()),
            ..InspectArgs::default()
        };
        assert!(!args.requested());
    }
}
