//! MFTECmd 2026.10.4's file dumps: `--dr`, the resident `$DATA` of every
//! base record (`ProcessRecords`, `Program.cs:3248-3268`), and `--dd`/`--do`,
//! one raw FILE record (`Program.cs:2309-2350`).
//!
//! A `$FILE_NAME` is attacker-controlled, and upstream joins it straight into
//! the output path, so a name such as `../../x` would write outside the dump
//! directory. Here a name is sanitized (T22 Ruling R13) and every file is
//! written by [`write_dump`], which creates it fresh and never follows a link.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use crate::mft::MftTable;
use crate::record::{AttributeBody, DataBody, FileNameAttr, FileRecord};

/// The characters a dump name may not hold (T22 Ruling R13): path
/// separators, NUL, and `:*?"<>|`, which Windows refuses in a name (`:`
/// would open an alternate data stream on NTFS).
const UNSAFE_NAME_CHARS: [char; 10] = ['/', '\\', '\0', ':', '*', '?', '"', '<', '>', '|'];

/// The bytes `--dd` writes: one FILE record at most.
const DUMP_RECORD_BYTES: u64 = 1024;
const NAME_TYPE_DOS: u8 = 2;

/// The `--dr` file name for one resident `$DATA` attribute under one
/// `$FILE_NAME`: `{entry}-{sequence}-{attribute number}_{name}.bin`, all
/// decimal, as upstream formats it. `/`, `\`, NUL and `:*?"<>|` in the name
/// become `_` (T22 Ruling R13), so the result is always one path component.
pub fn resident_dump_name(
    entry: u32,
    sequence: u16,
    attribute_number: i16,
    file_name: &str,
) -> String {
    let name: String = file_name
        .chars()
        .map(|c| {
            if UNSAFE_NAME_CHARS.contains(&c) {
                '_'
            } else {
                c
            }
        })
        .collect();
    format!("{entry}-{sequence}-{attribute_number}_{name}.bin")
}

/// `ProcessRecords` `--dr` for one merged base record: for each `$FILE_NAME`
/// in name-type order (stable; DOS names only when `include_dos`), every
/// resident `$DATA` attribute, named or not, in attribute order. Each entry
/// is the file name and the bytes as stored.
pub fn resident_dumps(record: &FileRecord, include_dos: bool) -> Vec<(String, &[u8])> {
    resident_dumps_named(record, include_dos)
        .into_iter()
        .map(|dump| (dump.file, dump.bytes))
        .collect()
}

/// One `--dr` file: its sanitized name, the `$FILE_NAME` it came from, and
/// the bytes.
struct ResidentDump<'r> {
    file: String,
    name: &'r str,
    bytes: &'r [u8],
}

fn resident_dumps_named(record: &FileRecord, include_dos: bool) -> Vec<ResidentDump<'_>> {
    let mut file_names: Vec<&FileNameAttr> = record
        .attributes
        .iter()
        .filter_map(|attribute| match &attribute.body {
            AttributeBody::FileName(file_name) => Some(file_name),
            _ => None,
        })
        .collect();
    // OrderBy(NameType) is stable, as sort_by_key is.
    file_names.sort_by_key(|file_name| file_name.name_type);
    let resident: Vec<(i16, &[u8])> = record
        .attributes
        .iter()
        .filter_map(|attribute| match &attribute.body {
            AttributeBody::Data(DataBody::Resident(bytes)) => {
                Some((attribute.number, bytes.as_slice()))
            }
            _ => None,
        })
        .collect();
    file_names
        .into_iter()
        .filter(|file_name| include_dos || file_name.name_type != NAME_TYPE_DOS)
        .flat_map(|file_name| {
            resident.iter().map(move |&(number, bytes)| ResidentDump {
                file: resident_dump_name(
                    record.entry_number,
                    record.sequence_number,
                    number,
                    &file_name.name,
                ),
                name: &file_name.name,
                bytes,
            })
        })
        .collect()
}

/// The `--do` offset as upstream reads it: text starting with `0x` (case
/// sensitive) is hex after every `0x` is removed, anything else is decimal.
/// Both accept surrounding white space, as .NET's `long.TryParse` does; the
/// decimal form also takes a sign, the hex form is a 64-bit pattern.
pub fn parse_dump_offset(text: &str) -> Option<i64> {
    if text.starts_with("0x") {
        let hex = text.replace("0x", "");
        let digits = trim_dotnet_white(&hex);
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let significant = digits.trim_start_matches('0');
        if significant.len() > 16 {
            return None;
        }
        if significant.is_empty() {
            return Some(0);
        }
        // AllowHexSpecifier reads the digits as the value's bit pattern.
        u64::from_str_radix(significant, 16)
            .ok()
            .map(|bits| bits as i64)
    } else {
        // NumberStyles.Integer: white space around an optional sign and
        // digits; Rust's parser takes exactly the sign and digits.
        trim_dotnet_white(text).parse::<i64>().ok()
    }
}

/// .NET's `int.TryParse`: with `hex`, `NumberStyles.HexNumber` (white space
/// around up to eight significant hex digits, read as the value's bit
/// pattern); without, `NumberStyles.Integer` (white space around an optional
/// sign and decimal digits). `--de` and `--ds` read their numbers with it.
pub fn parse_dotnet_int(text: &str, hex: bool) -> Option<i32> {
    let digits = trim_dotnet_white(text);
    if !hex {
        return digits.parse::<i32>().ok();
    }
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let significant = digits.trim_start_matches('0');
    if significant.len() > 8 {
        return None;
    }
    if significant.is_empty() {
        return Some(0);
    }
    u32::from_str_radix(significant, 16)
        .ok()
        .map(|bits| bits as i32)
}

/// .NET number parsing's white space: U+0009 to U+000D and U+0020.
fn trim_dotnet_white(text: &str) -> &str {
    text.trim_matches(|c: char| matches!(c, '\u{9}'..='\u{D}' | ' '))
}

/// `--dd`: at most 1024 bytes of `mft` from `offset` times the allocated size
/// of the first in-use record. Past the end of the file the result is empty,
/// as upstream's `ReadBytes` returns. A position that is negative or does not
/// fit in 64 bits is an error (upstream's `Seek` throws there).
pub fn dump_record_bytes(mft: &Path, table: &MftTable, offset: i64) -> std::io::Result<Vec<u8>> {
    let size = table.first_in_use_allocated_size().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "the $MFT has no in-use FILE record to take the record size from",
        )
    })?;
    let position = offset
        .checked_mul(i64::from(size))
        .and_then(|position| u64::try_from(position).ok())
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "offset 0x{offset:X} times the record size 0x{size:X} is not a position in the file"
                ),
            )
        })?;
    let mut file = File::open(mft)?;
    file.seek(SeekFrom::Start(position))?;
    let mut bytes = Vec::new();
    file.take(DUMP_RECORD_BYTES).read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// What [`write_dump`] found where it wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Written {
    /// Nothing was there.
    Created,
    /// A regular file was there: it was unlinked first, so a hard link to a
    /// file elsewhere is left untouched (upstream's `File.WriteAllBytes`
    /// overwrites).
    Replaced,
    /// A symbolic link was there: the link itself was removed, and its target
    /// was never opened.
    ReplacedLink,
}

/// Writes `bytes` to `dir/name` without following a link. `name` must be one
/// plain path component without any of the R13 characters (`/`, `\`, NUL,
/// `:*?"<>|`), so this is safe whatever the caller passes. The file is
/// always created new: whatever was at that name (a file, or a link, which
/// is removed rather than followed) is unlinked first, and a directory or
/// other special file there is an error.
pub fn write_dump(dir: &Path, name: &str, bytes: &[u8]) -> std::io::Result<Written> {
    let mut components = Path::new(name).components();
    let single = matches!(components.next(), Some(std::path::Component::Normal(_)))
        && components.next().is_none();
    if !single || name.contains(UNSAFE_NAME_CHARS) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{name:?} is not a plain file name"),
        ));
    }
    let path = dir.join(name);
    let mut found = Written::Created;
    // Twice at most: create; if something is there, unlink it and create
    // again. `create_new` is O_CREAT|O_EXCL (CREATE_NEW on Windows), which
    // fails on any existing name, a dangling link included, and never
    // follows one. A link that reappears between the two steps fails the
    // second create rather than being followed.
    for attempt in 0..2 {
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(mut file) => {
                file.write_all(bytes)?;
                return Ok(found);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && attempt == 0 => {
                let file_type = std::fs::symlink_metadata(&path)?.file_type();
                found = if file_type.is_symlink() {
                    Written::ReplacedLink
                } else if file_type.is_file() {
                    Written::Replaced
                } else {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::AlreadyExists,
                        format!("{} exists and is not a regular file", path.display()),
                    ));
                };
                std::fs::remove_file(&path)?;
            }
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        format!("{} reappeared while it was replaced", path.display()),
    ))
}

/// Makes sure `dir` is a real directory, creating it (and its parents) when
/// it does not exist. A `dir` that is itself a symbolic link is refused, so
/// a link planted where the dump directory goes before the run cannot
/// redirect the dumps. The check is made once: a directory swapped for a
/// link while the run is writing is not detected, because the dumps are
/// opened by path under `dir`, not relative to a handle held on it. Each
/// file itself is still never written through a link ([`write_dump`]).
pub fn prepare_dump_dir(dir: &Path) -> std::io::Result<()> {
    match std::fs::symlink_metadata(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => std::fs::create_dir_all(dir)?,
        Err(e) => return Err(e),
        Ok(_) => {}
    }
    // Checked after creating too, in case a link was planted meanwhile.
    let file_type = std::fs::symlink_metadata(dir)?.file_type();
    if file_type.is_symlink() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "{} is a symbolic link; refusing to write dumps through it",
                dir.display()
            ),
        ));
    }
    if !file_type.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            format!("{} exists and is not a directory", dir.display()),
        ));
    }
    Ok(())
}

/// What [`write_resident_dumps`] did for one record.
#[derive(Debug, Default)]
pub struct ResidentWrite {
    /// Files written.
    pub written: usize,
    /// Files that could not be written (skipped).
    pub failed: Vec<String>,
    /// Written, but worth a warning: links that were replaced, and different
    /// names that became one file only after sanitizing.
    pub warnings: Vec<String>,
}

/// Writes one record's [`resident_dumps`] into `dir`, which
/// [`prepare_dump_dir`] has checked. A name repeated within the record is
/// written again and the later write wins, as upstream's does; two different
/// names that sanitize to the same file are reported.
pub fn write_resident_dumps(record: &FileRecord, include_dos: bool, dir: &Path) -> ResidentWrite {
    let mut result = ResidentWrite::default();
    // Per record is enough: the entry and sequence prefix keeps files of
    // different records apart.
    let mut seen: HashMap<String, &str> = HashMap::new();
    for dump in resident_dumps_named(record, include_dos) {
        if let Some(earlier) = seen.insert(dump.file.clone(), dump.name) {
            if earlier != dump.name {
                result.warnings.push(format!(
                    "the names {earlier:?} and {:?} both become {}; the later write replaces the earlier",
                    dump.name, dump.file
                ));
            }
        }
        match write_dump(dir, &dump.file, dump.bytes) {
            Ok(written) => {
                result.written += 1;
                if written == Written::ReplacedLink {
                    result.warnings.push(format!(
                        "{} was a symbolic link; it was replaced, not followed",
                        dir.join(&dump.file).display()
                    ));
                }
            }
            Err(e) => result.failed.push(format!(
                "{} could not be written: {e}",
                dir.join(&dump.file).display()
            )),
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::parse_file_record;
    use crate::record::testutil::{
        build_record, file_name_content, non_resident_data, resident_attribute,
        standard_info_content, RECORD_SIZE,
    };

    fn si() -> Vec<u8> {
        resident_attribute(0x10, "", &standard_info_content(0x48))
    }

    fn fname(name_type: u8, name: &str) -> Vec<u8> {
        resident_attribute(0x30, "", &file_name_content(5, 5, name_type, name))
    }

    /// A resident `$DATA` attribute named `name` holding `content`, with
    /// attribute number `number`.
    fn data(name: &str, number: i16, content: &[u8]) -> Vec<u8> {
        let mut a = resident_attribute(0x80, name, content);
        a[0x0E..0x10].copy_from_slice(&number.to_le_bytes());
        a
    }

    /// An in-use record with entry `entry`, sequence 1 and `attributes`.
    fn raw_record(entry: u32, attributes: &[Vec<u8>]) -> Vec<u8> {
        let mut raw = build_record(attributes);
        raw[0x2C..0x30].copy_from_slice(&entry.to_le_bytes());
        raw
    }

    fn record(attributes: &[Vec<u8>]) -> FileRecord {
        parse_file_record(&mut raw_record(42, attributes), 0)
    }

    fn names(dumps: &[(String, &[u8])]) -> Vec<String> {
        dumps.iter().map(|(name, _)| name.clone()).collect()
    }

    fn listing(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn resident_dump_names_match_mftecmd() {
        assert_eq!(
            resident_dump_name(10, 10, 4, "$UpCase"),
            "10-10-4_$UpCase.bin"
        );
        // AttributeNumber is upstream's int read from a short
        assert_eq!(resident_dump_name(7, 2, -1, "a.txt"), "7-2--1_a.txt.bin");
        assert_eq!(
            resident_dump_name(u32::MAX, u16::MAX, i16::MIN, ""),
            "4294967295-65535--32768_.bin"
        );
    }

    /// Review Focus 1: a crafted `$FILE_NAME` cannot leave the dump directory.
    #[test]
    fn resident_dump_name_cannot_escape_the_dump_directory() {
        assert_eq!(resident_dump_name(5, 1, 1, "../../x"), "5-1-1_.._.._x.bin");
        assert_eq!(resident_dump_name(5, 1, 1, "a/b\\c:d"), "5-1-1_a_b_c_d.bin");
        assert_eq!(
            resident_dump_name(5, 1, 1, "/etc/passwd"),
            "5-1-1__etc_passwd.bin"
        );
        assert_eq!(
            resident_dump_name(5, 1, 1, "C:\\Windows"),
            "5-1-1_C__Windows.bin"
        );
        assert_eq!(resident_dump_name(5, 1, 1, "a\0b"), "5-1-1_a_b.bin");
        assert_eq!(resident_dump_name(5, 1, 1, "*?\"<>|"), "5-1-1_______.bin");
        assert_eq!(resident_dump_name(5, 1, 1, ".."), "5-1-1_...bin");
        for hostile in [
            "../../x",
            "/abs",
            "\\\\server\\share",
            "a\0b",
            "..",
            "C:x",
            "*?\"<>|",
        ] {
            let name = resident_dump_name(5, 1, 1, hostile);
            let mut components = Path::new(&name).components();
            assert!(
                matches!(components.next(), Some(std::path::Component::Normal(_)))
                    && components.next().is_none(),
                "{hostile:?} -> {name:?}"
            );
        }

        // End to end: a synthetic $MFT whose one record names "../evil" and
        // has resident data writes one file, inside Resident/.
        let temp = tempfile::tempdir().unwrap();
        let mft = temp.path().join("$MFT");
        std::fs::write(
            &mft,
            raw_record(42, &[si(), fname(1, "../evil"), data("", 1, b"payload")]),
        )
        .unwrap();
        let out = temp.path().join("out");
        let resident = out.join("Resident");
        prepare_dump_dir(&resident).unwrap();
        let table = MftTable::build(&mft).unwrap();
        let mut written = 0;
        table
            .visit_merged(&mft, |record| {
                let result = write_resident_dumps(record, false, &resident);
                assert!(result.failed.is_empty() && result.warnings.is_empty());
                written += result.written;
                Ok::<(), std::convert::Infallible>(())
            })
            .unwrap();
        assert_eq!(written, 1);
        assert_eq!(listing(&resident), ["42-1-1_.._evil.bin"]);
        assert_eq!(listing(&out), ["Resident"]);
        assert_eq!(listing(temp.path()), ["$MFT", "out"]);
        assert_eq!(
            std::fs::read(resident.join("42-1-1_.._evil.bin")).unwrap(),
            b"payload"
        );
    }

    #[test]
    fn resident_dumps_follow_fn_rows_and_include_named_streams() {
        let rec = record(&[
            si(),
            fname(3, "Both.txt"),
            fname(1, "long name.txt"),
            fname(2, "LONGNA~1.TXT"),
            data("", 4, b"main"),
            data("Zone.Identifier", 5, b"[ZoneTransfer]"),
        ]);
        let dumps = resident_dumps(&rec, false);
        assert_eq!(
            names(&dumps),
            [
                "42-1-4_long name.txt.bin",
                "42-1-5_long name.txt.bin",
                "42-1-4_Both.txt.bin",
                "42-1-5_Both.txt.bin",
            ]
        );
        assert_eq!(dumps[0].1, b"main");
        assert_eq!(dumps[1].1, b"[ZoneTransfer]");

        // --sn: the DOS name too, in name-type order (Windows 1, Dos 2,
        // DosWindows 3)
        let dumps = resident_dumps(&rec, true);
        assert_eq!(
            names(&dumps),
            [
                "42-1-4_long name.txt.bin",
                "42-1-5_long name.txt.bin",
                "42-1-4_LONGNA~1.TXT.bin",
                "42-1-5_LONGNA~1.TXT.bin",
                "42-1-4_Both.txt.bin",
                "42-1-5_Both.txt.bin",
            ]
        );
    }

    #[test]
    fn zero_length_resident_data_is_dumped_and_no_name_means_no_dump() {
        let rec = record(&[si(), fname(1, "empty"), data("", 2, b"")]);
        let dumps = resident_dumps(&rec, false);
        assert_eq!(names(&dumps), ["42-1-2_empty.bin"]);
        assert!(dumps[0].1.is_empty());
        // upstream dumps inside the $FILE_NAME loop: no name, no dump
        assert!(resident_dumps(&record(&[si(), data("", 2, b"x")]), true).is_empty());
    }

    #[test]
    fn nonresident_data_is_not_dumped() {
        let rec = record(&[
            si(),
            fname(1, "big.bin"),
            non_resident_data("", 0, 1 << 20),
            non_resident_data("ads", 0, 4096),
        ]);
        assert!(resident_dumps(&rec, true).is_empty());
    }

    #[test]
    fn parse_dotnet_int_hex_and_decimal() {
        assert_eq!(parse_dotnet_int("42", false), Some(42));
        assert_eq!(parse_dotnet_int(" +42 ", false), Some(42));
        assert_eq!(parse_dotnet_int("-7", false), Some(-7));
        assert_eq!(parse_dotnet_int("2147483648", false), None);
        assert_eq!(parse_dotnet_int("0X10", false), None);
        assert_eq!(parse_dotnet_int("", false), None);
        assert_eq!(parse_dotnet_int("24", true), Some(0x24));
        assert_eq!(parse_dotnet_int(" ff ", true), Some(0xFF));
        assert_eq!(parse_dotnet_int("FFFFFFFF", true), Some(-1));
        assert_eq!(parse_dotnet_int("0000000000001", true), Some(1));
        assert_eq!(parse_dotnet_int("100000000", true), None);
        assert_eq!(parse_dotnet_int("-1", true), None);
        assert_eq!(parse_dotnet_int("", true), None);
    }

    #[test]
    fn parse_dump_offset_hex_and_decimal() {
        assert_eq!(parse_dump_offset("5120"), Some(5120));
        assert_eq!(parse_dump_offset("0x1400"), Some(5120));
        // upstream's StartsWith("0x") is case-sensitive, and "0X1400" is not
        // a decimal number
        assert_eq!(parse_dump_offset("0X1400"), None);
        assert_eq!(parse_dump_offset("x"), None);
        // every "0x" is removed, white space is allowed around the digits
        assert_eq!(parse_dump_offset("0x0x10"), Some(16));
        assert_eq!(parse_dump_offset(" 42 "), Some(42));
        assert_eq!(parse_dump_offset("0x 1A "), Some(26));
        assert_eq!(parse_dump_offset("-3"), Some(-3));
        assert_eq!(parse_dump_offset("+3"), Some(3));
        // hex is a 64-bit pattern; leading zeros do not count toward 16 digits
        assert_eq!(parse_dump_offset("0xFFFFFFFFFFFFFFFF"), Some(-1));
        assert_eq!(parse_dump_offset("0x000000000000000000001"), Some(1));
        assert_eq!(parse_dump_offset("0x1FFFFFFFFFFFFFFFF"), None);
        assert_eq!(parse_dump_offset("0x+1"), None);
        assert_eq!(parse_dump_offset("0x"), None);
        assert_eq!(parse_dump_offset(""), None);
        assert_eq!(parse_dump_offset("9223372036854775808"), None);
        assert_eq!(parse_dump_offset("1 2"), None);
    }

    #[test]
    fn dd_reads_1024_bytes_at_entry_times_record_size() {
        let temp = tempfile::tempdir().unwrap();
        let mft = temp.path().join("$MFT");
        let mut bytes = Vec::new();
        for entry in 0..3 {
            bytes.extend(raw_record(entry, &[si(), fname(1, &format!("f{entry}"))]));
        }
        // a partial fourth record
        bytes.extend(vec![0xAB; 100]);
        std::fs::write(&mft, &bytes).unwrap();
        let table = MftTable::build(&mft).unwrap();
        assert_eq!(
            table.first_in_use_allocated_size(),
            Some(RECORD_SIZE as i32)
        );

        let second = dump_record_bytes(&mft, &table, 2).unwrap();
        assert_eq!(second, &bytes[2 * RECORD_SIZE..3 * RECORD_SIZE]);
        assert_eq!(
            dump_record_bytes(&mft, &table, 0).unwrap(),
            &bytes[..RECORD_SIZE]
        );
        // the tail: what is there
        assert_eq!(dump_record_bytes(&mft, &table, 3).unwrap(), vec![0xAB; 100]);
        // past the end: nothing, as ReadBytes returns
        assert!(dump_record_bytes(&mft, &table, 50).unwrap().is_empty());
        // negative or overflowing positions are errors, not panics
        assert!(dump_record_bytes(&mft, &table, -1).is_err());
        assert!(dump_record_bytes(&mft, &table, i64::MAX).is_err());
        assert!(dump_record_bytes(&mft, &table, i64::MIN).is_err());
    }

    #[test]
    fn dd_multiplies_by_the_first_in_use_records_allocated_size() {
        let temp = tempfile::tempdir().unwrap();
        let mft = temp.path().join("$MFT");
        // entry 0 is free; entry 1 is the first in use and claims 0x800
        let mut free = raw_record(0, &[si(), fname(1, "free")]);
        free[0x16..0x18].copy_from_slice(&0u16.to_le_bytes());
        let mut first = raw_record(1, &[si(), fname(1, "first")]);
        first[0x1C..0x20].copy_from_slice(&0x800u32.to_le_bytes());
        let mut bytes = [free, first].concat();
        bytes.extend((0..4096u32).map(|i| i as u8));
        std::fs::write(&mft, &bytes).unwrap();
        let table = MftTable::build(&mft).unwrap();
        assert_eq!(table.first_in_use_allocated_size(), Some(0x800));
        assert_eq!(
            dump_record_bytes(&mft, &table, 1).unwrap(),
            &bytes[0x800..0xC00]
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_planted_symlink_is_replaced_not_followed() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("Resident");
        prepare_dump_dir(&dir).unwrap();
        let victim = temp.path().join("victim.txt");
        std::fs::write(&victim, b"keep me").unwrap();
        std::os::unix::fs::symlink(&victim, dir.join("5-1-1_x.bin")).unwrap();
        // a dangling link too
        std::os::unix::fs::symlink(temp.path().join("nowhere"), dir.join("5-1-2_y.bin")).unwrap();

        assert_eq!(
            write_dump(&dir, "5-1-1_x.bin", b"dump").unwrap(),
            Written::ReplacedLink
        );
        assert_eq!(
            write_dump(&dir, "5-1-2_y.bin", b"dump").unwrap(),
            Written::ReplacedLink
        );
        assert_eq!(std::fs::read(&victim).unwrap(), b"keep me");
        assert!(!temp.path().join("nowhere").exists());
        for name in ["5-1-1_x.bin", "5-1-2_y.bin"] {
            let meta = std::fs::symlink_metadata(dir.join(name)).unwrap();
            assert!(meta.is_file(), "{name} is a regular file now");
            assert_eq!(std::fs::read(dir.join(name)).unwrap(), b"dump");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_planted_hard_link_is_unlinked_not_overwritten() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("Resident");
        prepare_dump_dir(&dir).unwrap();
        let victim = temp.path().join("victim.txt");
        std::fs::write(&victim, b"keep me").unwrap();
        std::fs::hard_link(&victim, dir.join("5-1-1_x.bin")).unwrap();
        assert_eq!(
            write_dump(&dir, "5-1-1_x.bin", b"dump").unwrap(),
            Written::Replaced
        );
        assert_eq!(std::fs::read(&victim).unwrap(), b"keep me");
        assert_eq!(std::fs::read(dir.join("5-1-1_x.bin")).unwrap(), b"dump");
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_dump_directory_is_refused() {
        let temp = tempfile::tempdir().unwrap();
        let elsewhere = temp.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        let dir = temp.path().join("Resident");
        std::os::unix::fs::symlink(&elsewhere, &dir).unwrap();
        let err = prepare_dump_dir(&dir).unwrap_err();
        assert!(err.to_string().contains("symbolic link"), "{err}");
    }

    #[test]
    fn write_dump_refuses_names_that_are_not_one_component_and_directories() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("d");
        prepare_dump_dir(&dir).unwrap();
        for bad in ["", ".", "..", "../x", "a/b", "/abs", "a\0b"] {
            assert!(write_dump(&dir, bad, b"x").is_err(), "{bad:?}");
        }
        // the rest of the R13 set, so write_dump is safe on its own: ':'
        // would open an alternate data stream on NTFS
        for bad in ["a\\b", "x:$DATA", "a*", "a?", "a\"", "a<", "a>", "a|"] {
            let e = write_dump(&dir, bad, b"x").unwrap_err();
            assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput, "{bad:?}");
        }
        std::fs::create_dir(dir.join("taken.bin")).unwrap();
        assert!(write_dump(&dir, "taken.bin", b"x").is_err());
        assert!(dir.join("taken.bin").is_dir());
        assert_eq!(listing(&dir), ["taken.bin"]);
        assert_eq!(listing(temp.path()), ["d"]);
        // a file in the way is not a directory to dump into
        std::fs::write(temp.path().join("f"), b"").unwrap();
        assert!(prepare_dump_dir(&temp.path().join("f")).is_err());
    }

    #[test]
    fn repeated_names_overwrite_and_sanitize_collisions_are_reported() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("Resident");
        prepare_dump_dir(&dir).unwrap();
        // the same name twice (Posix and Windows): written twice, later wins,
        // as upstream's File.WriteAllBytes does -- no problem to report
        let same = record(&[si(), fname(0, "a"), fname(1, "a"), data("", 1, b"x")]);
        let result = write_resident_dumps(&same, false, &dir);
        assert_eq!(result.written, 2);
        assert!(result.failed.is_empty() && result.warnings.is_empty());

        // "a:b" and "a_b" are different names that land on one file: the
        // later (name-type order) wins, deterministically, and it is reported
        let clash = record(&[si(), fname(1, "a_b"), fname(3, "a:b"), data("", 1, b"y")]);
        let result = write_resident_dumps(&clash, false, &dir);
        assert_eq!(result.written, 2);
        assert!(result.failed.is_empty());
        assert_eq!(result.warnings.len(), 1, "{:?}", result.warnings);
        assert!(
            result.warnings[0].contains("42-1-1_a_b.bin"),
            "{:?}",
            result.warnings
        );
        assert_eq!(listing(&dir), ["42-1-1_a.bin", "42-1-1_a_b.bin"]);
    }
}
