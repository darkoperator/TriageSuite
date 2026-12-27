//! Windows 7 / Server 2008 R2 `RecentFileCache.bcf`, parsed as
//! RecentFileCacheParser 2026.10.1 (`RecentFileCacheFile`) parses it.
//!
//! Layout: a 20-byte header (signature `0xFFEEFFFE` at 0x00, a CRC-32 at
//! 0x10), then entries to the end of the file. Each entry is a 32-bit
//! character count, that many UTF-16LE characters and a NUL character.

use serde::Serialize;
use std::path::Path;
use std::time::SystemTime;
use triage_core::error::TriageError;
use triage_core::output::dataset::{DatasetSpec, JsonFraming};
use triage_core::output::duckdb::types::{ColumnType, DatasetColumnTypes, SqlType, TimeSemantics};
use triage_core::output::router::OutputRouter;
use triage_core::timestamp::WinTimestamp;
use triage_core::tool::{Scope, Tool};

pub const SIGNATURE: u32 = 0xFFEE_FFFE;

/// Size of the header, which is also where the first entry starts.
pub const HEADER_SIZE: usize = 0x14;

const CHECKSUM_OFFSET: usize = 0x10;

/// The reflected IEEE CRC-32 table (polynomial 0xEDB88320), built as
/// upstream's `Crc32.BuildTable` builds it.
const CRC_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut value = i as u32;
        let mut bit = 0;
        while bit < 8 {
            value = if value & 1 != 0 {
                0xEDB8_8320 ^ (value >> 1)
            } else {
                value >> 1
            };
            bit += 1;
        }
        table[i] = value;
        i += 1;
    }
    table
};

/// CRC-32 (IEEE, reflected 0xEDB88320) of `data` without the 4 bytes at `skip` (RecentFileCache Crc32.Compute).
///
/// As upstream, the 4 skipped bytes may run past the end of `data`, and a
/// `skip` beyond it skips nothing.
pub fn crc32_skipping(data: &[u8], skip: usize) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    let mut i = 0usize;
    while let Some(&byte) = data.get(i) {
        if i == skip {
            i = i.saturating_add(4);
            continue;
        }
        crc = CRC_TABLE[usize::from((crc as u8) ^ byte)] ^ (crc >> 8);
        i += 1;
    }
    !crc
}

/// Why `data` is not a RecentFileCache at all. Everything past the header is
/// reported through [`RecentFileCache::parse_errors`] instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RfcError {
    /// The data is smaller than the 20-byte header (its length).
    TooSmall(usize),
    /// The first four bytes are not `0xFFEEFFFE` (what they are).
    BadSignature(u32),
}

impl std::fmt::Display for RfcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RfcError::TooSmall(n) => write!(
                f,
                "File is {n} bytes, smaller than the {HEADER_SIZE} byte header"
            ),
            RfcError::BadSignature(sig) => {
                write!(
                    f,
                    "Invalid signature 0x{sig:08X}! Should be 0x{SIGNATURE:08X}"
                )
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecentFileCache {
    /// CRC-32 stored in the header at 0x10.
    pub checksum: u32,
    /// CRC-32 of the file with the 4 checksum bytes left out.
    pub calculated_checksum: u32,
    /// File names in stored order. An entry whose length runs past the end of
    /// the file is left out.
    pub file_names: Vec<String>,
    /// Problems found while parsing (upstream's texts, verbatim). Parsing
    /// continues where it can.
    pub parse_errors: Vec<String>,
}

impl RecentFileCache {
    pub fn checksum_valid(&self) -> bool {
        self.checksum == self.calculated_checksum
    }
}

fn read_u32(bytes: &[u8], at: usize) -> Option<u32> {
    let end = at.checked_add(4)?;
    Some(u32::from_le_bytes(bytes.get(at..end)?.try_into().ok()?))
}

fn read_u16(bytes: &[u8], at: usize) -> Option<u16> {
    let end = at.checked_add(2)?;
    Some(u16::from_le_bytes(bytes.get(at..end)?.try_into().ok()?))
}

/// Parse a whole `RecentFileCache.bcf` (`RecentFileCacheFile`'s constructor).
///
/// Only a short header or a bad signature is an error. A checksum mismatch
/// and a damaged entry go to `parse_errors`, keeping every entry before it.
pub fn parse(bytes: &[u8]) -> Result<RecentFileCache, RfcError> {
    if bytes.len() < HEADER_SIZE {
        return Err(RfcError::TooSmall(bytes.len()));
    }
    let signature = read_u32(bytes, 0).unwrap_or_default();
    if signature != SIGNATURE {
        return Err(RfcError::BadSignature(signature));
    }
    let checksum = read_u32(bytes, CHECKSUM_OFFSET).unwrap_or_default();
    let mut rfc = RecentFileCache {
        checksum,
        calculated_checksum: crc32_skipping(bytes, CHECKSUM_OFFSET),
        file_names: Vec::new(),
        parse_errors: Vec::new(),
    };
    if !rfc.checksum_valid() {
        rfc.parse_errors.push(format!(
            "Checksum mismatch: header has 0x{:08X}, contents give 0x{:08X}. The file may have been modified or damaged",
            rfc.checksum, rfc.calculated_checksum
        ));
    }
    parse_entries(bytes, &mut rfc);
    Ok(rfc)
}

/// Upstream `ParseEntries`: entries carry no marker but their length, so a bad
/// length ends the walk.
fn parse_entries(bytes: &[u8], rfc: &mut RecentFileCache) {
    let mut index = HEADER_SIZE;
    while index < bytes.len() {
        let remaining = bytes.len() - index;
        if remaining < 4 {
            rfc.parse_errors.push(format!(
                "{remaining} trailing byte(s) at 0x{index:X} are too short for an entry"
            ));
            return;
        }
        let length = read_u32(bytes, index).unwrap_or_default() as i32;
        // `remaining - 4` is at least 0 here; i64 holds any i32 doubled.
        let room = remaining as i64 - 4;
        if length < 0 || i64::from(length) * 2 > room {
            rfc.parse_errors.push(format!(
                "Entry at 0x{index:X} has a length of {length} characters, but only {room} bytes remain. Stopping"
            ));
            return;
        }
        let start = index + 4;
        // 0 <= length * 2 <= room, so the name lies inside `bytes`.
        let terminator = start + length as usize * 2;
        let units: Vec<u16> = bytes
            .get(start..terminator)
            .unwrap_or_default()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&pair| u16::from_le_bytes(pair))
            .collect();
        // Encoding.Unicode replaces a lone surrogate with U+FFFD, as this does.
        let name = String::from_utf16_lossy(&units);
        match read_u16(bytes, terminator) {
            None => {
                rfc.parse_errors.push(format!(
                    "Entry at 0x{index:X} ('{name}') is missing its NUL terminator"
                ));
                rfc.file_names.push(name);
                return;
            }
            Some(0) => {}
            Some(other) => rfc.parse_errors.push(format!(
                "Entry at 0x{index:X} ('{name}') has 0x{other:04X} instead of a NUL terminator"
            )),
        }
        rfc.file_names.push(name);
        index = terminator + 2;
    }
}

/// One file name from a `RecentFileCache.bcf` (RecentFileCacheParser's `CsvOut`).
#[derive(Serialize)]
pub struct RfcRecord {
    #[serde(rename = "SourceFile")]
    pub source_file: String,
    #[serde(rename = "SourceCreated")]
    pub source_created: WinTimestamp,
    #[serde(rename = "SourceModified")]
    pub source_modified: WinTimestamp,
    #[serde(rename = "SourceAccessed")]
    pub source_accessed: WinTimestamp,
    #[serde(rename = "Filename")]
    pub filename: String,
}

pub const DATASETS: &[DatasetSpec] = &[DatasetSpec {
    id: "main",
    default_basename: "RecentFileCacheTriage_Output",
    framing: JsonFraming::Ndjson,
    csv_only: false,
    override_suffix: None,
}];

const fn utc_timestamp(column: &'static str) -> ColumnType {
    ColumnType {
        column,
        sql_type: SqlType::Timestamp,
        time_semantics: Some(TimeSemantics::Utc),
    }
}

pub const COLUMN_TYPES: &[DatasetColumnTypes] = &[DatasetColumnTypes {
    dataset_id: "main",
    columns: &[
        utc_timestamp("SourceCreated"),
        utc_timestamp("SourceModified"),
        utc_timestamp("SourceAccessed"),
    ],
}];

/// `SourceCreated`, `SourceModified` and `SourceAccessed` from the file's
/// metadata; each is absent when the platform cannot supply it.
fn source_times(path: &Path) -> (WinTimestamp, WinTimestamp, WinTimestamp) {
    match std::fs::metadata(path) {
        Ok(md) => {
            let ts = |t: std::io::Result<SystemTime>| {
                t.map_or_else(|_| WinTimestamp::none(), WinTimestamp::from_system_time)
            };
            (ts(md.created()), ts(md.modified()), ts(md.accessed()))
        }
        Err(_) => (
            WinTimestamp::none(),
            WinTimestamp::none(),
            WinTimestamp::none(),
        ),
    }
}

pub struct RfcTool;

impl Tool for RfcTool {
    fn binary_name(&self) -> &'static str {
        "RecentFileCacheTriage"
    }

    fn patterns(&self) -> &[&'static str] {
        &["RecentFileCache*.bcf"]
    }

    /// The header is present and the signature is `0xFFEEFFFE`.
    fn validate_legacy(&self, path: &Path) -> bool {
        std::fs::read(path).is_ok_and(|bytes| parse(&bytes).is_ok())
    }

    /// A file named `RecentFileCache*.bcf` that fails the signature check is
    /// damaged evidence, not some other format.
    fn invalid_content_is_corrupt(&self) -> bool {
        true
    }

    fn datasets(&self) -> &'static [DatasetSpec] {
        DATASETS
    }

    fn column_types(&self) -> &'static [DatasetColumnTypes] {
        COLUMN_TYPES
    }

    fn scope(&self) -> Scope {
        Scope::SystemWide
    }

    fn parse(&self, path: &Path, out: &mut OutputRouter) -> Result<u64, TriageError> {
        let artifact_error = |message: String| TriageError::Artifact {
            path: path.to_path_buf(),
            message,
        };
        let bytes = std::fs::read(path).map_err(|e| artifact_error(e.to_string()))?;
        let rfc = parse(&bytes).map_err(|e| artifact_error(e.to_string()))?;
        for line in &rfc.parse_errors {
            eprintln!("warning: {}: {line}", path.display());
        }
        let source_file = path.display().to_string();
        let (source_created, source_modified, source_accessed) = source_times(path);
        let mut n = 0u64;
        for filename in rfc.file_names {
            out.write(
                "main",
                &RfcRecord {
                    source_file: source_file.clone(),
                    source_created,
                    source_modified,
                    source_accessed,
                    filename,
                },
            )?;
            n += 1;
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> Vec<u8> {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../private/fixtures/recentfilecacheparser")
            .join(name);
        std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
    }

    /// True when the committed RecentFileCacheParser fixtures are not
    /// checked out and skipping is allowed (`skip_if_missing`; a checkout
    /// without `private/` has none).
    fn fixtures_missing() -> bool {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../private/fixtures/recentfilecacheparser");
        triage_testkit::skip_if_missing(&dir, "RecentFileCacheParser fixtures")
    }

    /// A header (with a correct checksum unless one is given) followed by
    /// `entries` (upstream `RobustnessTests.Build`).
    fn build(entries: &[Vec<u8>], checksum: Option<u32>) -> Vec<u8> {
        let mut data = Vec::new();
        for word in [SIGNATURE, 0x2211, 3, 1, 0] {
            data.extend_from_slice(&word.to_le_bytes());
        }
        for entry in entries {
            data.extend_from_slice(entry);
        }
        let crc = checksum.unwrap_or_else(|| crc32_skipping(&data, CHECKSUM_OFFSET));
        data[CHECKSUM_OFFSET..CHECKSUM_OFFSET + 4].copy_from_slice(&crc.to_le_bytes());
        data
    }

    /// Upstream `RobustnessTests.Entry`: a length (the name's unless given),
    /// the UTF-16LE name and a terminator.
    fn entry(name: &str, length: Option<i32>, terminator: u16) -> Vec<u8> {
        let units: Vec<u16> = name.encode_utf16().collect();
        let len = length.unwrap_or(units.len() as i32);
        let mut out = len.to_le_bytes().to_vec();
        out.extend(units.iter().flat_map(|u| u.to_le_bytes()));
        out.extend_from_slice(&terminator.to_le_bytes());
        out
    }

    fn named(name: &str) -> Vec<u8> {
        entry(name, None, 0)
    }

    #[test]
    fn built_file_matches_the_sample_layout() {
        if fixtures_missing() {
            return;
        }
        let built = build(
            &[
                named(r"c:\windows\psexesvc.exe"),
                named(r"c:\windows\system32\tasklist.exe"),
            ],
            None,
        );
        assert_eq!(built, fixture("RecentFileCache2.bcf"));
    }

    #[test]
    fn data_smaller_than_the_header_is_too_small() {
        for n in [0usize, 1, 19] {
            assert_eq!(parse(&vec![0u8; n]), Err(RfcError::TooSmall(n)), "{n}");
        }
    }

    #[test]
    fn bad_signature_is_rejected() {
        if fixtures_missing() {
            return;
        }
        assert_eq!(
            parse(&fixture("NotARecentFileCache.bcf")),
            Err(RfcError::BadSignature(0x4C))
        );
        assert_eq!(
            RfcError::BadSignature(0x4C).to_string(),
            "Invalid signature 0x0000004C! Should be 0xFFEEFFFE"
        );
    }

    #[test]
    fn header_only_has_no_entries() {
        let rfc = parse(&build(&[], None)).unwrap();
        assert!(rfc.file_names.is_empty());
        assert!(rfc.parse_errors.is_empty(), "{:?}", rfc.parse_errors);
        assert!(rfc.checksum_valid());
    }

    /// Review Focus 4: a checksum mismatch is a warning, not a stop.
    #[test]
    fn checksum_mismatch_still_parses_every_entry() {
        let rfc = parse(&build(&[named("a.exe")], Some(0x1234_5678))).unwrap();
        assert!(!rfc.checksum_valid());
        assert_eq!(rfc.checksum, 0x1234_5678);
        assert_eq!(rfc.file_names, ["a.exe"]);
        assert_eq!(rfc.parse_errors.len(), 1, "{:?}", rfc.parse_errors);
        assert!(rfc.parse_errors[0].contains("Checksum mismatch"));
    }

    #[test]
    fn empty_name_is_an_entry() {
        let rfc = parse(&build(&[named(""), named("b.exe")], None)).unwrap();
        assert_eq!(rfc.file_names, ["", "b.exe"]);
        assert!(rfc.parse_errors.is_empty(), "{:?}", rfc.parse_errors);
    }

    /// Review Focus 4: a bad length mid-file keeps the entries before it, and
    /// one warning names it.
    #[test]
    fn bad_length_keeps_the_earlier_entries() {
        for len in [-1, i32::MIN, i32::MAX, 1000] {
            let data = build(
                &[
                    named("good.exe"),
                    entry("bad.exe", Some(len), 0),
                    named("never.exe"),
                ],
                None,
            );
            let rfc = parse(&data).unwrap();
            assert_eq!(rfc.file_names, ["good.exe"], "{len}");
            assert_eq!(rfc.parse_errors.len(), 1, "{len}: {:?}", rfc.parse_errors);
            assert!(
                rfc.parse_errors[0].contains(&format!("length of {len} characters")),
                "{len}: {:?}",
                rfc.parse_errors
            );
        }
    }

    #[test]
    fn entry_cut_before_its_terminator_is_kept() {
        let data = build(&[named("good.exe"), named("cut.exe")], None);
        let rfc = parse(&data[..data.len() - 2]).unwrap();
        assert_eq!(rfc.file_names, ["good.exe", "cut.exe"]);
        assert!(
            rfc.parse_errors
                .iter()
                .any(|e| e.contains("missing its NUL terminator")),
            "{:?}",
            rfc.parse_errors
        );
    }

    #[test]
    fn non_nul_terminator_is_reported_and_parsing_continues() {
        let data = build(&[entry("odd.exe", None, 0x4141), named("next.exe")], None);
        let rfc = parse(&data).unwrap();
        assert_eq!(rfc.file_names, ["odd.exe", "next.exe"]);
        assert_eq!(rfc.parse_errors.len(), 1, "{:?}", rfc.parse_errors);
        assert!(rfc.parse_errors[0].contains("0x4141 instead of a NUL terminator"));
    }

    #[test]
    fn trailing_bytes_are_reported() {
        for extra in [1usize, 3] {
            let data = build(&[named("a.exe"), vec![0u8; extra]], None);
            let rfc = parse(&data).unwrap();
            assert_eq!(rfc.file_names, ["a.exe"]);
            assert_eq!(rfc.parse_errors.len(), 1, "{:?}", rfc.parse_errors);
            assert!(
                rfc.parse_errors[0].contains(&format!("{extra} trailing byte(s)")),
                "{:?}",
                rfc.parse_errors
            );
        }
    }

    #[test]
    fn crc32_matches_the_check_value() {
        // Four skipped bytes, then the standard CRC-32/ISO-HDLC check input.
        let data = [&[0u8; 4][..], b"123456789"].concat();
        assert_eq!(crc32_skipping(&data, 0), 0xCBF4_3926);
    }

    #[test]
    fn samples_parse_with_valid_checksums() {
        if fixtures_missing() {
            return;
        }
        let rfc = parse(&fixture("RecentFileCache.bcf")).unwrap();
        assert_eq!(
            rfc.file_names,
            [
                r"c:\windows\system32\werfault.exe",
                r"c:\program files\jetico\bcwipe\bcwipesvc.exe",
                r"c:\program files\jetico\bcwipe\bcwipetm.exe",
                r"c:\windows\system32\icacls.exe",
                r"c:\windows\system32\systempropertiesprotection.exe",
                r"c:\windows\bcuninstall.exe",
            ]
        );
        assert_eq!(rfc.checksum, 0xF463_7B64);
        assert!(rfc.checksum_valid());
        assert!(rfc.parse_errors.is_empty(), "{:?}", rfc.parse_errors);

        let rfc = parse(&fixture("RecentFileCache2.bcf")).unwrap();
        assert_eq!(
            rfc.file_names,
            [
                r"c:\windows\psexesvc.exe",
                r"c:\windows\system32\tasklist.exe"
            ]
        );
        assert_eq!(rfc.checksum, 0xE591_8E10);
        assert!(rfc.checksum_valid());
    }

    /// The measured damaged copies: the exact problem lines EZ prints.
    #[test]
    fn damaged_samples_report_the_measured_problems() {
        if fixtures_missing() {
            return;
        }
        let rfc = parse(&fixture("crc_bad.bcf")).unwrap();
        assert_eq!(rfc.file_names.len(), 6);
        // 'y' (0x79) XOR 0xFF is U+0086, a C1 control: the console shows
        // `sstem32`, the name holds the character.
        assert_eq!(
            rfc.file_names[0],
            "c:\\windows\\s\u{86}stem32\\werfault.exe"
        );
        assert_eq!(
            rfc.parse_errors,
            ["Checksum mismatch: header has 0xF4637B64, contents give 0xE49F883E. The file may have been modified or damaged"]
        );

        let rfc = parse(&fixture("truncated.bcf")).unwrap();
        assert_eq!(rfc.file_names.len(), 5);
        assert_eq!(
            rfc.parse_errors,
            [
                "Checksum mismatch: header has 0xF4637B64, contents give 0x69E83E41. The file may have been modified or damaged",
                "Entry at 0x1C0 has a length of 26 characters, but only 47 bytes remain. Stopping",
            ]
        );
    }
}
