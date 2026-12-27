//! `$UsnJrnl:$J`, as MFT 2026.10.4's `Usn/Usn.cs`, `Usn/UsnFile.cs` and
//! `Usn/UsnEntry.cs` read it.
//!
//! Records are 8-byte aligned: length (4), major version (2), minor version
//! (2), then the record. V2 and V3 records are decoded; V4 records (range
//! tracking, no name) are skipped by their length. Zeros between records are
//! skipped 8 bytes at a time, and anything that is not a record skips to the
//! next 4 KB page. A journal whose first byte is zero is sparse at the start;
//! the first record is found by `FindStartingOffset`'s binary search.

use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::dotnet::{flags_to_string, get_extension, USN_FILE_ATTRIBUTES, USN_REASONS};
use crate::error::Result;

const PAGE_SIZE: u64 = 0x1000;
/// The V3 fixed part plus a 255-character name, rounded up (`Usn.MaxRecordSize`).
const MAX_RECORD_SIZE: u32 = 0x260;
const MIN_RECORD_SIZE: u32 = 0x38;
/// `Usn._buffer`: the read window.
const READ_BUFFER: usize = 0x10_0000;
/// The fixed part of a V2 record; a V3 record's is 16 bytes longer.
const V2_FIXED: usize = 0x3C;
/// 9999-12-31 as a FILETIME, the largest a .NET `DateTimeOffset` holds
/// (`UsnEntry.MaxFileTime`).
const MAX_FILE_TIME: i64 = 2_650_467_743_999_999_999;
/// `DateTimeOffset.MinValue`, which upstream gives an out-of-range timestamp
/// (plan Ruling R10). A literal, not epoch arithmetic.
const MIN_VALUE_TIMESTAMP: &str = "0001-01-01T00:00:00.0000000Z";
/// `FindStartingOffset`: "0x90 bytes of 0s is good enough to know where to
/// start".
const PROBE_SIZE: usize = 0x90;
/// `FindStartingOffset` walks forward once the bracket is this narrow.
const CLOSE_ENOUGH: u64 = 300;
/// A bound on the binary search, which upstream does not have (Ruling R11).
/// Each step halves a gap of at most 2^64, so a terminating search needs far
/// fewer; this only stops a search that has stopped making progress.
const MAX_SEARCH_STEPS: u32 = 10_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct JEntryRecord {
    pub name: String,
    pub extension: String,
    pub entry_number: u64,
    pub sequence_number: u16,
    pub parent_entry_number: u64,
    pub parent_sequence_number: u16,
    pub parent_path: String,
    pub update_sequence_number: u64,
    pub update_timestamp: String,
    pub update_reasons: String,
    pub file_attributes: String,
    pub offset_to_data: u64,
    pub source_file: PathBuf,
}

/// One V2 or V3 USN record, with its raw values (`UsnEntry`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsnEntry {
    /// `OffsetToData`: where the record starts in the `$J`.
    pub offset: u64,
    pub name: String,
    pub entry: u64,
    pub sequence: u16,
    pub parent_entry: u64,
    pub parent_sequence: u16,
    pub usn: u64,
    /// The raw FILETIME; [`format_update_timestamp`] renders it.
    pub timestamp: i64,
    pub reasons: u32,
    pub file_attributes: i32,
}

impl UsnEntry {
    /// The `UsnEntry` constructor over one record's `raw` bytes (its declared
    /// size). `None` where upstream throws: not a V2 or V3 record, or shorter
    /// than its fixed part (0x3C for V2, 0x4C for V3).
    pub fn decode(raw: &[u8], offset: u64) -> Option<UsnEntry> {
        let extra = match le_i16(raw, 4)? {
            2 => 0,
            3 => 16,
            _ => return None,
        };
        if raw.len() < V2_FIXED + extra {
            return None;
        }
        // NTFS uses the low 64 bits of a V3 record's 128-bit references.
        let (entry, sequence) = split_reference(raw, 8)?;
        let (parent_entry, parent_sequence) = split_reference(raw, 8 + 8 + extra / 2)?;
        let name_size = le_i16(raw, 56 + extra)?;
        let name_offset = le_i16(raw, 58 + extra)?;
        Some(UsnEntry {
            offset,
            name: record_name(raw, name_size, name_offset),
            entry,
            sequence,
            parent_entry,
            parent_sequence,
            usn: le_u64(raw, 24 + extra)?,
            timestamp: le_i64(raw, 32 + extra)?,
            reasons: le_u32(raw, 40 + extra)?,
            file_attributes: le_i32(raw, 52 + extra)?,
        })
    }

    /// The row MFTECmd's `JEntryOut` builds from this entry.
    pub fn to_record(&self, parent_path: String, source: &Path) -> JEntryRecord {
        JEntryRecord {
            extension: get_extension(&self.name),
            name: self.name.clone(),
            entry_number: self.entry,
            sequence_number: self.sequence,
            parent_entry_number: self.parent_entry,
            parent_sequence_number: self.parent_sequence,
            parent_path,
            update_sequence_number: self.usn,
            update_timestamp: format_update_timestamp(self.timestamp),
            update_reasons: update_reasons_text(self.reasons),
            file_attributes: flags_to_string(
                self.file_attributes as u32,
                USN_FILE_ATTRIBUTES,
                None,
                true,
            ),
            offset_to_data: self.offset,
            source_file: source.to_path_buf(),
        }
    }
}

/// `UpdateReasons`: the names of the reasons, and any bits no reason names as
/// one hex number after them.
///
/// Deliberate difference: MFTECmd prints the bare decimal value of the whole
/// field as soon as one bit is unknown to it, which hides the reasons that are
/// known. Windows 11 journals carry `0x01000000` on thousands of records.
pub fn update_reasons_text(reasons: u32) -> String {
    let known = USN_REASONS.iter().fold(0, |bits, (bit, _)| bits | bit);
    let unknown = reasons & !known;
    if unknown == 0 {
        return flags_to_string(reasons, USN_REASONS, None, false);
    }
    match reasons & known {
        0 => format!("{unknown:#x}"),
        named => format!(
            "{}|{unknown:#x}",
            flags_to_string(named, USN_REASONS, None, false)
        ),
    }
}

/// The name of a record: cut to what the record holds when it runs past the
/// end, empty when its offset is outside the record (`UsnEntry` ctor).
fn record_name(raw: &[u8], size: i16, offset: i16) -> String {
    let Ok(start) = usize::try_from(offset) else {
        return String::new();
    };
    let Some(left) = raw.len().checked_sub(start) else {
        return String::new();
    };
    let size = usize::try_from(size).unwrap_or(0).min(left);
    let bytes = raw
        .get(start..start.saturating_add(size - size % 2))
        .unwrap_or_default();
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&pair| u16::from_le_bytes(pair))
        .collect();
    String::from_utf16_lossy(&units)
}

/// A file reference's 48-bit entry number and 16-bit sequence
/// (`MftInformation`).
fn split_reference(raw: &[u8], at: usize) -> Option<(u64, u16)> {
    let low = u64::from(le_u32(raw, at)?);
    let high = u64::from(le_u16(raw, at + 4)?);
    Some((low | (high << 32), le_u16(raw, at + 6)?))
}

/// `UpdateTimestamp`: a FILETIME from 0 to 9999-12-31 as ISO 8601 (0 is
/// `1601-01-01T00:00:00.0000000Z`), anything else `DateTimeOffset.MinValue`
/// (Ruling R10).
pub fn format_update_timestamp(raw: i64) -> String {
    if (0..=MAX_FILE_TIME).contains(&raw) {
        if let Some(text) = triage_core::timestamp::filetime_to_iso8601(i128::from(raw)) {
            return text;
        }
    }
    MIN_VALUE_TIMESTAMP.to_string()
}

pub fn parse_usn_journal(path: impl AsRef<Path>) -> Result<Vec<JEntryRecord>> {
    let mut records = Vec::new();
    match visit_usn_journal(path, |record| {
        records.push(record);
        Ok::<(), std::convert::Infallible>(())
    }) {
        Ok(()) => Ok(records),
        Err(UsnVisitError::Parse(error)) => Err(error),
        Err(UsnVisitError::Visitor(never)) => match never {},
    }
}

#[derive(Debug)]
pub enum UsnVisitError<E> {
    Parse(crate::error::MftriageError),
    Visitor(E),
}

/// Every row of the journal at `path`, in file order, with an empty
/// `ParentPath`.
pub fn visit_usn_journal<E>(
    path: impl AsRef<Path>,
    mut visitor: impl FnMut(JEntryRecord) -> std::result::Result<(), E>,
) -> std::result::Result<(), UsnVisitError<E>> {
    let path = path.as_ref();
    visit_usn_entries(path, |entry| visitor(entry.to_record(String::new(), path)))
}

/// Every V2/V3 entry of the journal at `path`, in file order
/// (`UsnFile.FindStartingOffset`, then the `Usn` constructor).
pub fn visit_usn_entries<E>(
    path: &Path,
    visitor: impl FnMut(UsnEntry) -> std::result::Result<(), E>,
) -> std::result::Result<(), UsnVisitError<E>> {
    let parse = |e: std::io::Error| UsnVisitError::Parse(e.into());
    let file = std::fs::File::open(path).map_err(parse)?;
    let len = file.metadata().map_err(parse)?.len();
    visit_usn_stream(file, len, visitor)
}

/// [`visit_usn_entries`] over any seekable stream of `len` bytes.
pub fn visit_usn_stream<R: Read + Seek, E>(
    mut reader: R,
    len: u64,
    mut visitor: impl FnMut(UsnEntry) -> std::result::Result<(), E>,
) -> std::result::Result<(), UsnVisitError<E>> {
    let parse = |e: std::io::Error| UsnVisitError::Parse(e.into());
    let Some(start) = find_starting_offset(&mut reader, len).map_err(parse)? else {
        return Ok(());
    };
    let mut window = Window::new(reader, start);
    let mut position = start;
    while window.ensure(position, 8).map_err(parse)? {
        let head = window.get(position, 8);
        let size = le_u32(head, 0).unwrap_or(0);
        let major = le_i16(head, 4).unwrap_or(0);
        if size == 0 {
            // Records are 8-byte aligned.
            position = position.saturating_add(8);
            continue;
        }
        let valid = (MIN_RECORD_SIZE..=MAX_RECORD_SIZE).contains(&size)
            && size.is_multiple_of(8)
            && matches!(major, 2..=4)
            && window.ensure(position, size as usize).map_err(parse)?;
        if !valid {
            position = (position / PAGE_SIZE)
                .saturating_add(1)
                .saturating_mul(PAGE_SIZE);
            continue;
        }
        if major != 4 {
            if let Some(entry) = UsnEntry::decode(window.get(position, size as usize), position) {
                visitor(entry).map_err(UsnVisitError::Visitor)?;
            }
        }
        position = position.saturating_add(u64::from(size));
    }
    Ok(())
}

/// `UsnFile.FindStartingOffset`: 0 when the first byte is not zero; otherwise
/// a binary search with 0x90-byte zero probes for where the data starts, then
/// a walk forward over zero bytes. `None` means there are no records: the
/// stream is empty, the search stopped advancing without seeing data (an
/// all-zero journal, or one sparse to its end, on which upstream loops
/// forever; Ruling R11), or the walk reached the end.
pub fn find_starting_offset(
    file: &mut (impl Read + Seek),
    len: u64,
) -> std::io::Result<Option<u64>> {
    let mut first = [0u8; 1];
    file.seek(SeekFrom::Start(0))?;
    if read_fully(file, &mut first)? == 0 {
        return Ok(None);
    }
    if first[0] != 0 {
        return Ok(Some(0));
    }

    let mut last_checked = 0u64;
    let mut last_data = 0u64;
    let mut current = len / 2;
    let mut probe = [0u8; PROBE_SIZE];
    let mut steps = 0u32;
    loop {
        if last_data > 0 && last_data.saturating_sub(last_checked) < CLOSE_ENOUGH {
            break;
        }
        steps += 1;
        if steps > MAX_SEARCH_STEPS {
            if last_data == 0 {
                return Ok(None);
            }
            break;
        }
        file.seek(SeekFrom::Start(current))?;
        let read = read_fully(file, &mut probe)?;
        let probe = probe.get(..read).unwrap_or_default();
        if probe.iter().any(|&b| b != 0) {
            last_data = current;
            current = last_checked + (current.saturating_sub(last_checked)) / 2;
        } else {
            let next = current + (len.saturating_sub(current)) / 2;
            if next == current && last_data == 0 {
                return Ok(None);
            }
            last_checked = current;
            current = next;
        }
    }

    // Ignore zeros until the first size.
    file.seek(SeekFrom::Start(last_checked))?;
    let mut position = last_checked;
    let mut chunk = vec![0u8; 0x1000];
    loop {
        let read = read_fully(file, &mut chunk)?;
        let chunk = chunk.get(..read).unwrap_or_default();
        if let Some(at) = chunk.iter().position(|&b| b != 0) {
            return Ok(Some(position.saturating_add(at as u64)));
        }
        if read == 0 {
            return Ok(None);
        }
        position = position.saturating_add(read as u64);
    }
}

/// Reads until `buf` is full or the stream ends; returns the bytes read.
fn read_fully(reader: &mut impl Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(buf.get_mut(filled..).unwrap_or_default()) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

/// `Usn._buffer` and `Ensure`: a 1 MiB window refilled from the requested
/// position whenever a read falls outside it.
struct Window<R> {
    reader: R,
    buf: Vec<u8>,
    start: u64,
    len: usize,
}

impl<R: Read + Seek> Window<R> {
    fn new(reader: R, start: u64) -> Self {
        Window {
            reader,
            buf: vec![0u8; READ_BUFFER],
            start,
            len: 0,
        }
    }

    /// Makes `count` bytes at `position` available; false when the stream
    /// ends first.
    fn ensure(&mut self, position: u64, count: usize) -> std::io::Result<bool> {
        let end = self.start.saturating_add(self.len as u64);
        if position >= self.start && position.saturating_add(count as u64) <= end {
            return Ok(true);
        }
        self.reader.seek(SeekFrom::Start(position))?;
        self.start = position;
        self.len = read_fully(&mut self.reader, &mut self.buf)?;
        Ok(count <= self.len)
    }

    /// The `count` bytes at `position`, which [`Window::ensure`] made
    /// available (empty otherwise).
    fn get(&self, position: u64, count: usize) -> &[u8] {
        let Ok(at) = usize::try_from(position.saturating_sub(self.start)) else {
            return &[];
        };
        self.buf
            .get(at..at.saturating_add(count))
            .unwrap_or_default()
    }
}

fn le_u16(raw: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(*raw.get(at..)?.first_chunk()?))
}

fn le_i16(raw: &[u8], at: usize) -> Option<i16> {
    Some(i16::from_le_bytes(*raw.get(at..)?.first_chunk()?))
}

fn le_u32(raw: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(*raw.get(at..)?.first_chunk()?))
}

fn le_i32(raw: &[u8], at: usize) -> Option<i32> {
    Some(i32::from_le_bytes(*raw.get(at..)?.first_chunk()?))
}

fn le_u64(raw: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(*raw.get(at..)?.first_chunk()?))
}

fn le_i64(raw: &[u8], at: usize) -> Option<i64> {
    Some(i64::from_le_bytes(*raw.get(at..)?.first_chunk()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_FILETIME: i64 = 134_214_381_591_095_084;

    #[test]
    fn unknown_reason_bits_follow_the_known_names_as_hex() {
        assert_eq!(
            update_reasons_text(0x8100_0100),
            "FileCreate|Close|0x1000000"
        );
        assert_eq!(update_reasons_text(0x8000_0100), "FileCreate|Close");
        assert_eq!(update_reasons_text(0x0100_0000), "0x1000000");
        assert_eq!(update_reasons_text(0), "0");
        triage_testkit::boundary::assert_total(
            "usn::update_reasons_text",
            triage_testkit::boundary::EXTREME_U32,
            update_reasons_text,
        );
    }

    #[test]
    fn parses_first_sample_record() {
        if !std::path::Path::new("../../sample_files/$Extend/$UsnJrnl%3A$J").exists() {
            return; // sample evidence absent — skip (TriageSuite convention)
        }
        let records = parse_usn_journal("../../sample_files/$Extend/$UsnJrnl%3A$J").unwrap();
        let first = records.first().expect("expected at least one USN record");

        assert_eq!(first.name, "DLLHOST.EXE-7D5CE0CA.pf");
        assert_eq!(first.extension, ".pf");
        assert_eq!(first.entry_number, 2171);
        assert_eq!(first.sequence_number, 709);
        assert_eq!(first.parent_entry_number, 52874);
        assert_eq!(first.parent_sequence_number, 57);
        assert_eq!(first.parent_path, "");
        assert_eq!(first.update_sequence_number, 20040384512);
        assert_eq!(first.update_timestamp, "2026-04-23T17:15:59.1095084Z");
        assert_eq!(first.update_reasons, "DataExtend|DataTruncation");
        assert_eq!(first.file_attributes, "Archive|NotContentIndexed");
        assert_eq!(first.offset_to_data, 0);
    }

    /// A USN record of `version` (2, 3 or 4) padded to a multiple of 8.
    struct Rec {
        version: u16,
        name: String,
        entry: u64,
        parent: u64,
        timestamp: i64,
        reasons: u32,
        attributes: u32,
    }

    fn rec(name: &str) -> Rec {
        Rec {
            version: 2,
            name: name.to_string(),
            entry: (7_u64 << 48) | 42,
            parent: (8_u64 << 48) | 84,
            timestamp: SAMPLE_FILETIME,
            reasons: 0x0000_0002,
            attributes: 0x0000_0020,
        }
    }

    impl Rec {
        fn v(mut self, version: u16) -> Self {
            self.version = version;
            self
        }
        fn bytes(&self) -> Vec<u8> {
            let extra = if self.version == 3 { 16 } else { 0 };
            let name: Vec<u8> = self
                .name
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect();
            let fixed = 0x3C + extra;
            let size = (fixed + name.len()).div_ceil(8) * 8;
            let mut r = vec![0u8; size];
            write_u32(&mut r, 0, size as u32);
            write_u16(&mut r, 4, self.version);
            write_u64(&mut r, 8, self.entry);
            write_u64(&mut r, 8 + 8 + extra / 2, self.parent);
            write_u64(&mut r, 24 + extra, 123_456);
            write_i64(&mut r, 32 + extra, self.timestamp);
            write_u32(&mut r, 40 + extra, self.reasons);
            write_u32(&mut r, 52 + extra, self.attributes);
            write_u16(&mut r, 56 + extra, name.len() as u16);
            write_u16(&mut r, 58 + extra, fixed as u16);
            r[fixed..fixed + name.len()].copy_from_slice(&name);
            r
        }
    }

    fn names(records: &[JEntryRecord]) -> Vec<&str> {
        records.iter().map(|r| r.name.as_str()).collect()
    }

    #[test]
    fn zero_padding_mid_page_is_skipped_8_bytes_at_a_time() {
        let mut bytes = rec("A.txt").bytes();
        bytes.extend([0u8; 24]);
        bytes.extend(rec("B.txt").bytes());
        assert_eq!(names(&parse_usn_bytes(bytes)), ["A.txt", "B.txt"]);
    }

    #[test]
    fn record_with_bad_size_skips_to_next_page() {
        let mut bytes = rec("A.txt").bytes();
        let mut bad = rec("bad.txt").bytes();
        write_u32(&mut bad, 0, 0x3A);
        bytes.extend(bad);
        bytes.resize(0x1000, 0xEE);
        bytes.extend(rec("B.txt").bytes());
        assert_eq!(names(&parse_usn_bytes(bytes)), ["A.txt", "B.txt"]);
    }

    #[test]
    fn v3_record_fields_are_16_bytes_further() {
        let mut r = rec("v3.dat").v(3);
        r.entry = (3_u64 << 48) | 0x0001_0000_002A;
        r.reasons = 0x8000_0100;
        let records = parse_usn_bytes(r.bytes());
        assert_eq!(names(&records), ["v3.dat"]);
        let v3 = &records[0];
        assert_eq!(v3.entry_number, 0x1_0000_002A);
        assert_eq!(v3.sequence_number, 3);
        assert_eq!(v3.parent_entry_number, 84);
        assert_eq!(v3.parent_sequence_number, 8);
        assert_eq!(v3.update_sequence_number, 123_456);
        assert_eq!(v3.update_reasons, "FileCreate|Close");
        assert_eq!(v3.update_timestamp, "2026-04-23T17:15:59.1095084Z");
    }

    #[test]
    fn v4_record_is_skipped_by_its_length() {
        let mut bytes = rec("A.txt").bytes();
        let mut v4 = vec![0x11u8; 0x40];
        write_u32(&mut v4, 0, 0x40);
        write_u16(&mut v4, 4, 4);
        bytes.extend(v4);
        bytes.extend(rec("B.txt").bytes());
        assert_eq!(names(&parse_usn_bytes(bytes)), ["A.txt", "B.txt"]);
    }

    #[test]
    fn invalid_timestamp_keeps_row_as_min_value() {
        assert_eq!(format_update_timestamp(-1), "0001-01-01T00:00:00.0000000Z");
        assert_eq!(
            format_update_timestamp(i64::MAX),
            "0001-01-01T00:00:00.0000000Z"
        );
        assert_eq!(
            format_update_timestamp(2_650_467_744_000_000_000),
            "0001-01-01T00:00:00.0000000Z"
        );
        assert_eq!(format_update_timestamp(0), "1601-01-01T00:00:00.0000000Z");
        assert_eq!(
            format_update_timestamp(2_650_467_743_999_999_999),
            "9999-12-31T23:59:59.9999999Z"
        );

        let mut negative = rec("negative");
        negative.timestamp = -1;
        let mut huge = rec("huge");
        huge.timestamp = i64::MAX;
        let mut bytes = negative.bytes();
        bytes.extend(huge.bytes());
        bytes.extend(rec("after").bytes());
        let records = parse_usn_bytes(bytes);
        assert_eq!(names(&records), ["negative", "huge", "after"]);
        assert_eq!(records[0].update_timestamp, "0001-01-01T00:00:00.0000000Z");
        assert_eq!(records[1].update_timestamp, "0001-01-01T00:00:00.0000000Z");
        assert_eq!(records[2].update_timestamp, "2026-04-23T17:15:59.1095084Z");
    }

    #[test]
    fn name_past_record_end_is_cut() {
        // A 0x48-byte record whose name starts at 0x42 and claims 0x40
        // bytes: the 6 bytes that are there give 3 characters.
        let mut bytes = rec("abc").bytes();
        assert_eq!(bytes.len(), 0x48);
        write_u16(&mut bytes, 56, 0x40);
        write_u16(&mut bytes, 58, 0x42);
        bytes[0x42..0x48].copy_from_slice(&[b'x', 0, b'y', 0, b'z', 0]);
        bytes.extend(rec("next").bytes());
        let records = parse_usn_bytes(bytes);
        assert_eq!(names(&records), ["xyz", "next"]);
    }

    #[test]
    fn record_shorter_than_fixed_part_is_skipped() {
        let mut short = vec![0x22u8; 0x38];
        write_u32(&mut short, 0, 0x38);
        write_u16(&mut short, 4, 2);
        let mut bytes = short;
        bytes.extend(rec("after-short").bytes());
        assert_eq!(names(&parse_usn_bytes(bytes)), ["after-short"]);
    }

    #[test]
    fn sparse_leading_region_found_by_binary_search() {
        let mut bytes = vec![0u8; 1 << 20];
        let mut records = Vec::new();
        for i in 0..200 {
            records.extend(rec(&format!("f{i}.txt")).bytes());
        }
        bytes.extend(&records);
        let mut cursor = std::io::Cursor::new(&bytes);
        assert_eq!(
            find_starting_offset(&mut cursor, bytes.len() as u64).unwrap(),
            Some(1 << 20)
        );
        let parsed = parse_usn_bytes(bytes);
        assert_eq!(parsed.len(), 200);
        assert_eq!(parsed[0].offset_to_data, 1 << 20);

        // Eight zero bytes before the first record: found at 8, one row.
        let mut padded = vec![0u8; 8];
        padded.extend(rec("after-pad").bytes());
        let mut cursor = std::io::Cursor::new(&padded);
        assert_eq!(
            find_starting_offset(&mut cursor, padded.len() as u64).unwrap(),
            Some(8)
        );
        let parsed = parse_usn_bytes(padded);
        assert_eq!(names(&parsed), ["after-pad"]);
        assert_eq!(parsed[0].offset_to_data, 8);

        // A non-zero first byte: the scan starts at 0.
        let first = rec("first").bytes();
        let mut cursor = std::io::Cursor::new(&first);
        assert_eq!(
            find_starting_offset(&mut cursor, first.len() as u64).unwrap(),
            Some(0)
        );
    }

    #[test]
    fn all_zero_journal_yields_no_records_and_terminates() {
        let bytes = vec![0u8; 3 << 20];
        let mut cursor = std::io::Cursor::new(&bytes);
        assert_eq!(
            find_starting_offset(&mut cursor, bytes.len() as u64).unwrap(),
            None
        );
        // Records only before the midpoint and zeros to the end ("sparse to
        // its end"): upstream's search never sees them and loops; ours ends.
        let mut tail_sparse = vec![0u8; 8];
        tail_sparse.extend(rec("early").bytes());
        tail_sparse.resize(3 << 20, 0);
        let mut cursor = std::io::Cursor::new(&tail_sparse);
        assert_eq!(
            find_starting_offset(&mut cursor, tail_sparse.len() as u64).unwrap(),
            None
        );
        for tiny in [vec![], vec![0u8], vec![0u8; 7]] {
            let mut cursor = std::io::Cursor::new(&tiny);
            assert_eq!(
                find_starting_offset(&mut cursor, tiny.len() as u64).unwrap(),
                None
            );
        }

        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("$J");
        std::fs::write(&path, &bytes).unwrap();
        let mut visits = 0;
        let result = visit_usn_journal(&path, |_| {
            visits += 1;
            Ok::<(), std::convert::Infallible>(())
        });
        assert!(result.is_ok());
        assert_eq!(visits, 0);
    }

    #[test]
    fn update_reasons_and_attributes_are_named() {
        let mut bytes = Vec::new();
        for (reasons, attributes) in [(0x8100_0100, 0), (0x8000_0100, 0x20), (0x0000_0002, 0x10)] {
            let mut r = rec("x");
            r.reasons = reasons;
            r.attributes = attributes;
            bytes.extend(r.bytes());
        }
        let records = parse_usn_bytes(bytes);
        let got: Vec<(&str, &str)> = records
            .iter()
            .map(|r| (r.update_reasons.as_str(), r.file_attributes.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                ("FileCreate|Close|0x1000000", "0"),
                ("FileCreate|Close", "Archive"),
                ("DataExtend", "Directory"),
            ]
        );
    }

    #[test]
    fn extension_uses_dotnet_rule() {
        let records = parse_usn_bytes(rec(".inUse").bytes());
        assert_eq!(records[0].extension, ".inUse");
    }

    #[test]
    fn skips_incomplete_trailing_record_without_panic() {
        let mut bytes = vec![0; 16];
        write_u32(&mut bytes, 0, 128);
        bytes[4] = 2;

        let records = parse_usn_bytes(bytes);

        assert!(records.is_empty());
    }

    #[test]
    fn parent_path_is_empty_without_an_index() {
        // No $MFT: the journal alone leaves ParentPath empty.
        let records = parse_usn_bytes(rec("child.txt").bytes());
        assert_eq!(records[0].parent_path, "");
    }

    fn parse_usn_bytes(bytes: Vec<u8>) -> Vec<JEntryRecord> {
        let temp_dir = tempfile::tempdir().unwrap();
        let path = temp_dir.path().join("$J");
        std::fs::write(&path, bytes).unwrap();
        parse_usn_journal(&path).unwrap()
    }

    fn write_u16(bytes: &mut [u8], offset: usize, value: u16) {
        bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn write_u32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn write_i64(bytes: &mut [u8], offset: usize, value: i64) {
        bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn write_u64(bytes: &mut [u8], offset: usize, value: u64) {
        bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }
}
