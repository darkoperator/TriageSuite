//! `$I30` directory index allocations, as MFT 2026.10.4 reads them
//! (`I30/I30.cs`, `MFT/Other/IndexEntryI30.cs`, `FileRecord.GetSlackFileEntries`)
//! and MFTECmd 2026.10.4 writes them (`ProcessI30`, `I30Out`).
//!
//! The file is 4 KB `INDX` pages. Each page's fixups are put back, its active
//! entries (from the node header's entries offset to its size) are read, and
//! the slack after them is searched for the remains of older entries.

use std::collections::HashSet;
use std::path::Path;

use serde::Serialize;
use triage_core::output::dataset::DotNetBool;

use crate::dotnet::{flags_to_string, NAME_TYPES, SI_FLAGS};
use crate::error::{MftriageError, Result};
use crate::record::{decode_file_name_content, FileNameAttr};

/// INDX pages (index records) are 4096 bytes each.
const PAGE_SIZE: usize = 0x1000;
/// The index node header starts at 0x18; its offsets are relative to it.
const NODE_HEADER: i64 = 0x18;
const INDX: &[u8; 4] = b"INDX";

/// One index entry: active (with the entry's own MFT reference) or found in
/// slack.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct I30Entry {
    /// The entry's offset in the file; for a slack entry, 0x10 before its
    /// `$FILE_NAME` content.
    pub offset: i64,
    pub from_slack: bool,
    /// The 48-bit entry number and sequence number of the indexed file;
    /// `None` for a slack entry.
    pub self_ref: Option<(u64, u16)>,
    pub page: u32,
    pub file_name: FileNameAttr,
}

/// The entries of an `$I30`, and the problems skipped on the way.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct I30File {
    pub entries: Vec<I30Entry>,
    pub parse_errors: Vec<String>,
}

/// `I30` ctor. `Err` only when the first page is not `INDX` (an empty page
/// of zeros is skipped wherever it is).
pub fn parse_i30(bytes: &[u8], source: &Path) -> Result<I30File> {
    let mut file = I30File::default();
    let mut seen_slack: HashSet<Vec<u8>> = HashSet::new();
    for (number, chunk) in bytes.chunks(PAGE_SIZE).enumerate() {
        let page_offset = (number * PAGE_SIZE) as i64;
        if chunk.len() < 0x28 {
            file.parse_errors.push(format!(
                "Page at 0x{page_offset:X} is only 0x{:X} bytes",
                chunk.len()
            ));
            break;
        }
        let signature = chunk.get(..4).unwrap_or_default();
        if signature == [0, 0, 0, 0] {
            // An empty page.
            continue;
        }
        if signature != INDX {
            if number == 0 {
                return Err(MftriageError::MalformedArtifact {
                    path: source.to_path_buf(),
                    message: "Invalid header! Expected 'INDX' Signature".to_string(),
                });
            }
            file.parse_errors.push(format!(
                "Page at 0x{page_offset:X} has no 'INDX' signature; skipped"
            ));
            continue;
        }
        let page_number = u32::try_from(number).unwrap_or(u32::MAX);
        process_page(
            &mut file,
            chunk.to_vec(),
            page_number,
            page_offset,
            &mut seen_slack,
        );
    }
    Ok(file)
}

/// `I30.ProcessPage`.
fn process_page(
    file: &mut I30File,
    mut page: Vec<u8>,
    page_number: u32,
    page_offset: i64,
    seen_slack: &mut HashSet<Vec<u8>>,
) {
    let len = page.len() as i64;
    let fixup_offset = read_i16(&page, 4).unwrap_or(0);
    let fixup_count = read_i16(&page, 6).unwrap_or(0);
    let data_start = read_i32(&page, 0x18).unwrap_or(0);
    let data_size = read_i32(&page, 0x1C).unwrap_or(0);

    // Fixups: the last 2 bytes of each 512-byte sector were replaced by the
    // update sequence number; put the stored bytes back, even where the
    // sector does not hold the expected value (upstream only warns).
    let (fo, fc) = (i64::from(fixup_offset), i64::from(fixup_count));
    if fo > 0 && fc > 0 && fo + fc * 2 <= len {
        let array = page
            .get(fo as usize..(fo + fc * 2) as usize)
            .unwrap_or_default()
            .to_vec();
        let mut sector_end = 510usize;
        for stored in array.as_chunks::<2>().0.iter().skip(1) {
            let Some(slot) = page.get_mut(sector_end..sector_end + 2) else {
                break;
            };
            slot.copy_from_slice(stored);
            sector_end += 512;
        }
    } else {
        file.parse_errors.push(format!(
            "Page at 0x{page_offset:X}: fixup array at 0x{fixup_offset:X} with 0x{fixup_count:X} entries does not fit; fixups not applied"
        ));
    }

    // Entries run from the data start to the data size (both relative to
    // 0x18); after that is slack.
    let active_start = NODE_HEADER + i64::from(data_start);
    let active_end = NODE_HEADER + i64::from(data_size);
    if data_start < 0x10 || active_start > len || active_end < active_start || active_end > len {
        file.parse_errors.push(format!(
            "Page at 0x{page_offset:X}: entries from 0x{data_start:X} to 0x{data_size:X} do not fit in the page"
        ));
        return;
    }
    let (active_start, active_end) = (active_start as usize, active_end as usize);

    let mut index = active_start;
    while active_end - index >= 0x10 {
        let absolute = page_offset + index as i64;
        let size = read_i16(&page, index + 8).unwrap_or(0);
        if size < 0x10 || size as usize > active_end - index {
            file.parse_errors.push(format!(
                "Page at 0x{page_offset:X}: index entry at 0x{absolute:X} has size 0x{size:X}; rest of the page skipped"
            ));
            break;
        }
        let entry = page.get(index..index + size as usize).unwrap_or_default();
        index += size as usize;
        let Some(self_ref) = read_reference(entry, 0) else {
            continue;
        };
        if self_ref.0 == 0 {
            continue;
        }
        match entry.get(0x10..).and_then(decode_file_name_content) {
            Some(file_name) => file.entries.push(I30Entry {
                offset: absolute,
                from_slack: false,
                self_ref: Some(self_ref),
                page: page_number,
                file_name,
            }),
            None => file.parse_errors.push(format!(
                "Page at 0x{page_offset:X}: index entry at 0x{absolute:X} could not be parsed: data out of range"
            )),
        }
    }

    let slack = page.get(active_end..).unwrap_or_default();
    for (offset, key, file_name) in slack_index_entries(slack, page_offset + active_end as i64) {
        if seen_slack.insert(key) {
            file.entries.push(I30Entry {
                offset,
                from_slack: true,
                self_ref: None,
                page: page_number,
                file_name,
            });
        }
    }
}

/// `FileRecord.GetSlackFileEntries`: index entries whose file name survives
/// in `slack`. Each run of 3 or more printable ASCII UTF-16LE code units (not
/// all spaces) is taken as a name: the byte before it is the name length, and
/// the `$FILE_NAME` content starts 0x42 bytes before it. Runs that leave no
/// room for that, run past the slack, or decode with an empty name or
/// negative flags are skipped. Each hit is its offset (0x10 before the
/// content, where the entry header would start), the content bytes (the
/// de-duplication key, T22 Ruling R9) and the decoded name.
pub fn slack_index_entries(slack: &[u8], start_offset: i64) -> Vec<(i64, Vec<u8>, FileNameAttr)> {
    let mut found = Vec::new();
    for hit in printable_runs(slack) {
        if hit == 0 {
            continue;
        }
        let Some(&name_length) = slack.get(hit - 2) else {
            continue;
        };
        let Some(start) = hit.checked_sub(0x42) else {
            continue;
        };
        let end = hit + 2 * usize::from(name_length);
        let Some(bytes) = slack.get(start..end) else {
            continue;
        };
        let Some(file_name) = decode_file_name_content(bytes) else {
            continue;
        };
        if file_name.name_length == 0 || file_name.flags < 0 {
            continue;
        }
        // Upstream's `int` arithmetic wraps; so does this, rather than fail.
        let offset = start_offset.wrapping_add(start as i64).wrapping_sub(0x10);
        found.push((offset, bytes.to_vec(), file_name));
    }
    found
}

/// `FileRecord.GetUnicodeHits`: the byte offset of each maximal run of 3 or
/// more UTF-16LE code units in 0x20..=0x7E that is not all spaces. Scanning
/// the code units equals upstream's regex over `Encoding.Unicode.GetString`:
/// every unit outside the range (a surrogate, a trailing odd byte's U+FFFD)
/// is one non-matching character there too.
fn printable_runs(bytes: &[u8]) -> Vec<usize> {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect();
    let mut runs = Vec::new();
    let mut at = 0;
    while at < units.len() {
        if !(0x20..=0x7E).contains(&units[at]) {
            at += 1;
            continue;
        }
        let start = at;
        while at < units.len() && (0x20..=0x7E).contains(&units[at]) {
            at += 1;
        }
        let run = &units[start..at];
        if run.len() >= 3 && run.iter().any(|&u| u != 0x20) {
            runs.push(start * 2);
        }
    }
    runs
}

/// One `$I30` CSV row (MFTECmd `I30Out`, 16 columns).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct I30Record {
    pub offset: i64,
    pub from_slack: DotNetBool,
    pub self_mft_entry: Option<u64>,
    pub self_mft_sequence: Option<i32>,
    pub file_name: String,
    pub flags: String,
    pub name_type: String,
    pub parent_mft_entry: u64,
    pub parent_mft_sequence: i32,
    pub created_on: String,
    pub content_modified_on: String,
    pub record_modified_on: String,
    pub last_accessed_on: String,
    pub physical_size: u64,
    pub logical_size: u64,
    pub source_file: String,
}

impl I30Entry {
    pub fn to_record(&self, source: &Path) -> I30Record {
        let f = &self.file_name;
        I30Record {
            offset: self.offset,
            from_slack: DotNetBool(self.from_slack),
            self_mft_entry: self.self_ref.map(|(entry, _)| entry),
            self_mft_sequence: self.self_ref.map(|(_, sequence)| i32::from(sequence)),
            file_name: f.name.clone(),
            flags: flags_to_string(f.flags as u32, SI_FLAGS, Some("None"), true),
            name_type: flags_to_string(u32::from(f.name_type), NAME_TYPES, Some("Posix"), false),
            parent_mft_entry: f.parent_entry,
            parent_mft_sequence: i32::from(f.parent_sequence),
            created_on: format_filetime(f.created),
            content_modified_on: format_filetime(f.modified),
            record_modified_on: format_filetime(f.record_changed),
            last_accessed_on: format_filetime(f.accessed),
            physical_size: f.physical_size,
            logical_size: f.logical_size,
            source_file: source.to_string_lossy().into_owned(),
        }
    }
}

/// A checked FILETIME as ISO 8601; `""` for upstream's `null` (0).
fn format_filetime(filetime: i64) -> String {
    if filetime <= 0 {
        return String::new();
    }
    triage_core::timestamp::filetime_to_iso8601(i128::from(filetime)).unwrap_or_default()
}

/// `MftEntryInfo`: a 48-bit entry number and a 16-bit sequence number.
fn read_reference(bytes: &[u8], offset: usize) -> Option<(u64, u16)> {
    let low = u64::from(u32::from_le_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ));
    let high = u64::from(u16::from_le_bytes(
        bytes.get(offset + 4..offset + 6)?.try_into().ok()?,
    ));
    let sequence = u16::from_le_bytes(bytes.get(offset + 6..offset + 8)?.try_into().ok()?);
    Some((low | (high << 32), sequence))
}

fn read_i16(bytes: &[u8], offset: usize) -> Option<i16> {
    Some(i16::from_le_bytes(
        bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn read_i32(bytes: &[u8], offset: usize) -> Option<i32> {
    Some(i32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dotnet::NAME_TYPES;

    /// A committed upstream sample (`private/fixtures/mftecmd/i30/<name>/$I30`,
    /// T22 Ruling R5), or `None` where the fixtures are not checked out.
    fn sample(name: &str) -> Option<Vec<u8>> {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../private/fixtures/mftecmd/i30")
            .join(name)
            .join("$I30");
        if triage_testkit::skip_if_missing(&path, &format!("$I30 sample {name}")) {
            return None;
        }
        Some(std::fs::read(&path).unwrap())
    }

    fn parse(bytes: &[u8]) -> I30File {
        parse_i30(bytes, Path::new("$I30")).unwrap()
    }

    fn counts(file: &I30File) -> (usize, usize, usize) {
        let slack = file.entries.iter().filter(|e| e.from_slack).count();
        (file.entries.len(), file.entries.len() - slack, slack)
    }

    #[test]
    fn i30_upstream_samples_have_mftecmd_counts() {
        for (name, expected) in [
            ("Start", (88, 50, 38)),
            ("FirstDelete", (62, 20, 42)),
            ("SecondDelete", (57, 10, 47)),
            ("Generated", (58, 42, 16)),
        ] {
            let Some(bytes) = sample(name) else { continue };
            let file = parse(&bytes);
            assert_eq!(counts(&file), expected, "{name}");
            assert!(
                file.parse_errors.is_empty(),
                "{name}: {:?}",
                file.parse_errors
            );
        }
    }

    #[test]
    fn generated_root_index_names() {
        let Some(bytes) = sample("Generated") else {
            return;
        };
        let file = parse(&bytes);
        let names: Vec<&str> = file
            .entries
            .iter()
            .filter(|e| !e.from_slack && e.file_name.name_type != 2)
            .map(|e| e.file_name.name.as_str())
            .collect();
        for name in [
            "hello.txt",
            "a.bin",
            "Long file name number 1.txt",
            "Long file name number 30.txt",
        ] {
            assert!(names.contains(&name), "{name} not in {names:?}");
        }
        assert!(!names.contains(&"$MFT"));
        let hello = file
            .entries
            .iter()
            .find(|e| e.file_name.name == "hello.txt")
            .unwrap();
        assert_eq!(hello.self_ref.map(|r| r.0), Some(64));
    }

    #[test]
    fn start_first_rows_match_mftecmd() {
        let Some(bytes) = sample("Start") else {
            return;
        };
        let file = parse(&bytes);
        let row = |offset: i64| {
            file.entries
                .iter()
                .find(|e| e.offset == offset)
                .unwrap_or_else(|| panic!("no entry at {offset}"))
                .to_record(Path::new("$I30"))
        };
        let r = row(64);
        assert_eq!(
            (
                r.from_slack,
                r.self_mft_entry.zip(r.self_mft_sequence),
                r.file_name.as_str(),
                r.flags.as_str(),
                r.name_type.as_str(),
                r.parent_mft_entry,
                r.parent_mft_sequence,
            ),
            (
                DotNetBool(false),
                Some((118098, 28)),
                "Folder1",
                "IsDirectory",
                "DosWindows",
                118852,
                18
            )
        );
        assert_eq!(r.created_on, "2020-02-07T16:43:31.0890720Z");
        let s = row(960);
        assert_eq!(
            (
                s.from_slack,
                s.self_mft_entry,
                s.self_mft_sequence,
                s.file_name.as_str()
            ),
            (DotNetBool(true), None, None, "Folder5a")
        );
    }

    #[test]
    fn i30_entry_of_size_zero_does_not_hang() {
        let Some(mut bytes) = sample("Start") else {
            return;
        };
        let start = 0x18 + i32::from_le_bytes(bytes[0x18..0x1C].try_into().unwrap()) as usize;
        bytes[start + 8..start + 10].copy_from_slice(&[0, 0]);
        let file = parse(&bytes);
        assert!(
            file.parse_errors.iter().any(|e| e.contains("has size 0x0")),
            "{:?}",
            file.parse_errors
        );
        assert!(file.entries.iter().all(|e| e.page != 0 || e.from_slack));
    }

    #[test]
    fn i30_page_without_signature_is_skipped() {
        let Some(mut bytes) = sample("Start") else {
            return;
        };
        let whole = parse(&bytes);
        bytes[0x1000..0x1004].copy_from_slice(b"JUNK");
        let file = parse(&bytes);
        let errors: Vec<&String> = file
            .parse_errors
            .iter()
            .filter(|e| e.contains("no 'INDX' signature"))
            .collect();
        assert_eq!(errors, ["Page at 0x1000 has no 'INDX' signature; skipped"]);
        assert_eq!(
            file.entries.len(),
            whole.entries.iter().filter(|e| e.page != 1).count()
        );
    }

    #[test]
    fn first_page_without_signature_is_an_error() {
        let mut bytes = vec![0u8; 0x1000];
        bytes[..4].copy_from_slice(b"JUNK");
        match parse_i30(&bytes, Path::new("x")) {
            Err(MftriageError::MalformedArtifact { message, .. }) => {
                assert_eq!(message, "Invalid header! Expected 'INDX' Signature")
            }
            other => panic!(
                "expected an error, got {:?}",
                other.map(|f| f.entries.len())
            ),
        }
        // An empty first page is skipped, not an error.
        let mut empty_first = vec![0u8; 0x2000];
        empty_first[0x1000..0x1004].copy_from_slice(b"JUNK");
        let file = parse(&empty_first);
        assert_eq!(file.parse_errors.len(), 1, "{:?}", file.parse_errors);
    }

    /// mkntfs leaves fixup mismatches in Generated; the stored values are put
    /// back anyway, as MFTECmd does (it only warns).
    #[test]
    fn fixup_mismatch_still_applies() {
        let Some(bytes) = sample("Generated") else {
            return;
        };
        assert_eq!(parse(&bytes).entries.len(), 58);
    }

    #[test]
    fn short_page_stops_the_parse() {
        let Some(bytes) = sample("Start") else {
            return;
        };
        let file = parse(&bytes[..0x1000 + 0x20]);
        assert_eq!(file.parse_errors, ["Page at 0x1000 is only 0x20 bytes"]);
    }

    fn utf16(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    #[test]
    fn slack_run_at_offset_zero_or_short_prefix_is_skipped() {
        // A run at byte 0 has no length byte before it.
        assert!(slack_index_entries(&utf16("Folder"), 0).is_empty());
        // A run whose entry would start before the slack.
        let mut short = vec![0u8; 0x20];
        short[0x1E] = 6;
        short.extend_from_slice(&utf16("Folder"));
        assert!(slack_index_entries(&short, 0).is_empty());
        // The same run with a whole entry in front of it is found.
        let mut whole = vec![0u8; 0x42];
        whole[0x40] = 6;
        whole[0x41] = 1;
        whole.extend_from_slice(&utf16("Folder"));
        let found = slack_index_entries(&whole, 0x100);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].0, 0x100 - 0x10);
        assert_eq!(found[0].2.name, "Folder");
        // All spaces is not a run.
        let mut spaces = vec![0u8; 0x42];
        spaces[0x40] = 3;
        spaces.extend_from_slice(&utf16("   "));
        assert!(slack_index_entries(&spaces, 0).is_empty());
    }

    #[test]
    fn name_type_seven_is_decimal() {
        assert_eq!(flags_to_string(7, NAME_TYPES, Some("Posix"), false), "7");
        assert_eq!(
            flags_to_string(0, NAME_TYPES, Some("Posix"), false),
            "Posix"
        );
        assert_eq!(
            flags_to_string(3, NAME_TYPES, Some("Posix"), false),
            "DosWindows"
        );
    }
}
