//! Old-format (Windows 8 / Server 2012 R2) Amcache: `Root\Programs` and
//! `Root\File\<volume>\<file>`, as AmcacheParser 2026.10's `AmcacheOld`,
//! `FileEntryOld` and `ProgramsEntryOld` read them.

use chrono::{DateTime, Utc};
use notatin::cell_key_node::CellKeyNode;
use notatin::cell_key_value::CellKeyValue;
use serde::Serialize;
use triage_core::error::TriageError;
use triage_core::output::router::OutputRouter;
use triage_core::timestamp::{
    dotnet_dt_to_iso8601, dotnet_unix_seconds_to_datetime, filetime_to_datetime,
};
use triage_registry::value::{render_value_data, value_bytes, value_content};
use triage_registry::Hive;

pub use crate::records::dotnet_get_extension;
use crate::values::{key_last_write, strip_sha1, ts_string};

/// One registry value of an old-format key, in registry order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OldValue {
    pub name: String,
    /// `render_value_data` of the value's content (Registry's `ValueData`).
    pub data: String,
    /// The value's stored bytes (Registry's `ValueDataRaw`), whatever its type.
    pub raw: Vec<u8>,
}

impl OldValue {
    /// Read one value of a live (or recovered) key.
    pub fn from_cell(value: &CellKeyValue) -> OldValue {
        OldValue {
            name: value.get_pretty_name(),
            data: render_value_data(&value_content(value)),
            raw: value_bytes(value),
        }
    }
}

/// The whitespace .NET's number parser skips (`Number.IsWhite`).
fn is_dotnet_white(c: char) -> bool {
    c == ' ' || ('\u{9}'..='\u{d}').contains(&c)
}

/// What .NET accepts after a number: trailing whitespace, then nothing but
/// NUL characters (`Number.TrailingZeros`).
fn dotnet_tail_ok(rest: &str) -> bool {
    rest.trim_start_matches(is_dotnet_white)
        .chars()
        .all(|c| c == '\0')
}

/// `long.Parse` / `int.Parse` / `uint.Parse` / `ulong.Parse` with
/// `NumberStyles.Integer` and the invariant culture: leading whitespace, an
/// optional `+`/`-`, decimal digits, trailing whitespace and NULs. The value
/// comes back wide so each caller applies its own type's range, as .NET's
/// `OverflowException` does.
fn dotnet_parse_integer(s: &str) -> Option<i128> {
    let t = s.trim_start_matches(is_dotnet_white);
    let (negative, t) = if let Some(rest) = t.strip_prefix('-') {
        (true, rest)
    } else {
        (false, t.strip_prefix('+').unwrap_or(t))
    };
    let digits = t.bytes().take_while(u8::is_ascii_digit).count();
    let (number, tail) = t.split_at(digits);
    if digits == 0 || !dotnet_tail_ok(tail) {
        return None;
    }
    let mut n: i128 = 0;
    for c in number.chars() {
        n = n
            .checked_mul(10)?
            .checked_add(i128::from(c.to_digit(10)?))?;
    }
    Some(if negative { -n } else { n })
}

fn parse_i32(s: &str) -> Option<i32> {
    dotnet_parse_integer(s).and_then(|n| i32::try_from(n).ok())
}

fn parse_u32(s: &str) -> Option<u32> {
    dotnet_parse_integer(s).and_then(|n| u32::try_from(n).ok())
}

fn parse_i64(s: &str) -> Option<i64> {
    dotnet_parse_integer(s).and_then(|n| i64::try_from(n).ok())
}

fn parse_u64(s: &str) -> Option<u64> {
    dotnet_parse_integer(s).and_then(|n| u64::try_from(n).ok())
}

/// Hex digits accumulated as a `u32`; `None` past `u32::MAX` however the
/// digits are padded, and `None` on a non-hex character.
fn hex_u32(digits: &str) -> Option<u32> {
    let mut n: u32 = 0;
    for c in digits.chars() {
        n = n.checked_mul(16)?.checked_add(c.to_digit(16)?)?;
    }
    Some(n)
}

/// A `DateTimeOffset` rendered as the suite's ISO 8601 (7 digits, `Z`).
///
/// `triage_core::timestamp::dotnet_dt_to_iso8601`, so the years before 1601,
/// which `FromUnixTimeSeconds` accepts and `WinTimestamp` does not, are
/// printed as AmcacheParser prints them rather than left empty. Every date
/// here comes from a .NET-range decoder, so the `None` arm is unreachable in
/// practice and renders empty.
fn render_dt(dt: DateTime<Utc>) -> String {
    dotnet_dt_to_iso8601(dt).unwrap_or_default()
}

fn render_opt(dt: Option<DateTime<Utc>>) -> String {
    dt.map(render_dt).unwrap_or_default()
}

fn render_nullable<T: ToString>(n: Option<T>) -> String {
    n.map(|n| n.to_string()).unwrap_or_default()
}

/// CsvHelper's `ByteArrayConverter` default: `0x`, then two uppercase hex
/// digits per byte, so an empty array is `0x` (Ruling R18; the museum oracle
/// shows the empty case).
fn render_bytes(bytes: &[u8]) -> String {
    let hex: String = bytes.iter().map(|b| format!("{b:02X}")).collect();
    format!("0x{hex}")
}

/// `Convert.ToInt32(s, 16)` (`ParseNumbers.StringToInt` with `IsTight`): an
/// optional `+` (a `-` throws for base 16), an optional `0x`/`0X`, then hex
/// digits to the end of the string whose value fits a `u32`, reinterpreted as
/// `i32`. No whitespace. Anything else is `None`.
pub fn dotnet_hex_i32(s: &str) -> Option<i32> {
    let t = s.strip_prefix('+').unwrap_or(s);
    let t = if t.len() > 1 {
        t.strip_prefix("0x")
            .or_else(|| t.strip_prefix("0X"))
            .unwrap_or(t)
    } else {
        t
    };
    if t.is_empty() {
        return None;
    }
    // Reinterpreting the u32 bit pattern is the point: "FFFFFFFF" is -1.
    hex_u32(t).map(|n| n as i32)
}

/// `int.Parse(s, NumberStyles.HexNumber)`: leading and trailing whitespace,
/// no sign and no prefix, hex digits whose value fits a `u32` (leading zeros
/// are free), reinterpreted as `i32`; trailing NULs are accepted as .NET does.
pub fn dotnet_parse_hex_name(s: &str) -> Option<i32> {
    let t = s.trim_start_matches(is_dotnet_white);
    let digits = t.bytes().take_while(u8::is_ascii_hexdigit).count();
    let (number, tail) = t.split_at(digits);
    if digits == 0 || !dotnet_tail_ok(tail) {
        return None;
    }
    // Same bit-pattern reinterpretation as `dotnet_hex_i32`.
    hex_u32(number).map(|n| n as i32)
}

/// `(MFTEntryNumber, MFTSequenceNumber)` from a file key's name, as
/// `FileEntryOld` derives them: left-pad to 8 with `0`; the sequence is the
/// first four characters with trailing `0`s trimmed (`"0"` if none remain);
/// the entry is the rest. Both go through `Convert.ToInt32(_, 16)`.
pub fn mft_from_key_name(key: &str) -> Option<(i32, i32)> {
    let pad = 8usize.saturating_sub(key.chars().count());
    let padded: Vec<char> = std::iter::repeat_n('0', pad).chain(key.chars()).collect();
    let (head, tail) = padded.split_at(4);
    let head: String = head.iter().collect();
    let seq = match head.trim_end_matches('0') {
        "" => "0",
        s => s,
    };
    let entry: String = tail.iter().collect();
    Some((dotnet_hex_i32(&entry)?, dotnet_hex_i32(seq)?))
}

/// A program's `Files` list, as `ProgramsEntryOld` splits it: chunks on `' '`,
/// stopping at the first blank chunk; each chunk is `<volume>@<file>`
/// (`Split('@')`, the first two parts). A chunk without `@` is `None`:
/// upstream's `segs[1]` throws and the program is dropped.
pub fn parse_files_links(raw: &str) -> Option<Vec<(String, String)>> {
    let mut links = Vec::new();
    for chunk in raw.split(' ') {
        if chunk.trim().is_empty() {
            break;
        }
        let mut segs = chunk.split('@');
        let volume = segs.next()?;
        let file = segs.next()?;
        links.push((volume.to_string(), file.to_string()));
    }
    Some(links)
}

/// A `ProgramEntries` row, in AmcacheParser 2026.10's measured column order.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct OldProgramRecord {
    #[serde(rename = "ProgramID")]
    pub program_id: String,
    #[serde(rename = "LastWriteTimestamp")]
    pub last_write_timestamp: String,
    #[serde(rename = "ProgramName_0")]
    pub program_name_0: String,
    #[serde(rename = "ProgramVersion_1")]
    pub program_version_1: String,
    #[serde(rename = "VendorName_2")]
    pub vendor_name_2: String,
    #[serde(rename = "InstallDateEpoch_a")]
    pub install_date_epoch_a: String,
    #[serde(rename = "UnknownGuid_10")]
    pub unknown_guid_10: String,
    #[serde(rename = "InstallDateEpoch_b")]
    pub install_date_epoch_b: String,
    #[serde(rename = "LanguageCode_3")]
    pub language_code_3: String,
    #[serde(rename = "UnknownGuid_12")]
    pub unknown_guid_12: String,
    #[serde(rename = "InstallSource_6")]
    pub install_source_6: String,
    #[serde(rename = "UninstallGuid_11")]
    pub uninstall_guid_11: String,
    #[serde(rename = "UninstallRegistryKey_7")]
    pub uninstall_registry_key_7: String,
    #[serde(rename = "UnknownDword_5")]
    pub unknown_dword_5: String,
    #[serde(rename = "PathsList_d")]
    pub paths_list_d: String,
    #[serde(rename = "UnknownDword_13")]
    pub unknown_dword_13: String,
    #[serde(rename = "UnknownDword_14")]
    pub unknown_dword_14: String,
    #[serde(rename = "UnknownDword_15")]
    pub unknown_dword_15: String,
    #[serde(rename = "UnknownBytes_16")]
    pub unknown_bytes_16: String,
    #[serde(rename = "UnknownQWord_17")]
    pub unknown_qword_17: String,
    #[serde(rename = "UnknownDword_18")]
    pub unknown_dword_18: String,
    #[serde(rename = "UninstallGuid_f")]
    pub uninstall_guid_f: String,
}

/// A decoded `Root\File\<volume>\<file>` key, every column already rendered.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OldFileEntry {
    pub program_id: String,
    pub volume_id: String,
    pub volume_id_last_write_timestamp: String,
    pub file_id: String,
    pub file_id_last_write_timestamp: String,
    pub sha1: String,
    pub full_path: String,
    pub file_extension: String,
    pub mft_entry_number: String,
    pub mft_sequence_number: String,
    pub file_size: String,
    pub file_version_string: String,
    pub file_version_number: String,
    pub file_description: String,
    pub size_of_image: String,
    pub pe_header_hash: String,
    pub pe_header_checksum: String,
    pub bin_product_version: String,
    pub bin_file_version: String,
    pub linker_version: String,
    pub binary_type: String,
    pub is_local: String,
    pub guess_program_id: String,
    pub created: String,
    pub last_modified: String,
    pub last_modified_store: String,
    pub link_date: String,
    pub language_id: String,
    pub product_name: String,
    pub company_name: String,
    pub switch_back_context: String,
}

/// An `UnassociatedFileEntries` row, in the measured column order.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct OldUnassociatedRow {
    #[serde(rename = "ProgramName")]
    pub program_name: String,
    #[serde(rename = "ProgramID")]
    pub program_id: String,
    #[serde(rename = "VolumeID")]
    pub volume_id: String,
    #[serde(rename = "VolumeIDLastWriteTimestamp")]
    pub volume_id_last_write_timestamp: String,
    #[serde(rename = "FileID")]
    pub file_id: String,
    #[serde(rename = "FileIDLastWriteTimestamp")]
    pub file_id_last_write_timestamp: String,
    #[serde(rename = "SHA1")]
    pub sha1: String,
    #[serde(rename = "FullPath")]
    pub full_path: String,
    #[serde(rename = "FileExtension")]
    pub file_extension: String,
    #[serde(rename = "MFTEntryNumber")]
    pub mft_entry_number: String,
    #[serde(rename = "MFTSequenceNumber")]
    pub mft_sequence_number: String,
    #[serde(rename = "FileSize")]
    pub file_size: String,
    #[serde(rename = "FileVersionString")]
    pub file_version_string: String,
    #[serde(rename = "FileVersionNumber")]
    pub file_version_number: String,
    #[serde(rename = "FileDescription")]
    pub file_description: String,
    #[serde(rename = "SizeOfImage")]
    pub size_of_image: String,
    #[serde(rename = "PEHeaderHash")]
    pub pe_header_hash: String,
    #[serde(rename = "PEHeaderChecksum")]
    pub pe_header_checksum: String,
    #[serde(rename = "BinProductVersion")]
    pub bin_product_version: String,
    #[serde(rename = "BinFileVersion")]
    pub bin_file_version: String,
    #[serde(rename = "LinkerVersion")]
    pub linker_version: String,
    #[serde(rename = "BinaryType")]
    pub binary_type: String,
    #[serde(rename = "IsLocal")]
    pub is_local: String,
    #[serde(rename = "GuessProgramID")]
    pub guess_program_id: String,
    #[serde(rename = "Created")]
    pub created: String,
    #[serde(rename = "LastModified")]
    pub last_modified: String,
    #[serde(rename = "LastModifiedStore")]
    pub last_modified_store: String,
    #[serde(rename = "LinkDate")]
    pub link_date: String,
    #[serde(rename = "LanguageID")]
    pub language_id: String,
    #[serde(rename = "ProductName")]
    pub product_name: String,
    #[serde(rename = "CompanyName")]
    pub company_name: String,
    #[serde(rename = "SwitchBackContext")]
    pub switch_back_context: String,
}

/// An `AssociatedFileEntries` row, in the measured column order (which is not
/// the unassociated one).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct OldAssociatedRow {
    #[serde(rename = "ProgramName")]
    pub program_name: String,
    #[serde(rename = "ProgramID")]
    pub program_id: String,
    #[serde(rename = "ProductName")]
    pub product_name: String,
    #[serde(rename = "VolumeID")]
    pub volume_id: String,
    #[serde(rename = "CompanyName")]
    pub company_name: String,
    #[serde(rename = "VolumeIDLastWriteTimestamp")]
    pub volume_id_last_write_timestamp: String,
    #[serde(rename = "FileID")]
    pub file_id: String,
    #[serde(rename = "FileIDLastWriteTimestamp")]
    pub file_id_last_write_timestamp: String,
    #[serde(rename = "SHA1")]
    pub sha1: String,
    #[serde(rename = "FullPath")]
    pub full_path: String,
    #[serde(rename = "FileExtension")]
    pub file_extension: String,
    #[serde(rename = "MFTEntryNumber")]
    pub mft_entry_number: String,
    #[serde(rename = "MFTSequenceNumber")]
    pub mft_sequence_number: String,
    #[serde(rename = "FileSize")]
    pub file_size: String,
    #[serde(rename = "FileVersionString")]
    pub file_version_string: String,
    #[serde(rename = "FileVersionNumber")]
    pub file_version_number: String,
    #[serde(rename = "FileDescription")]
    pub file_description: String,
    #[serde(rename = "SwitchBackContext")]
    pub switch_back_context: String,
    #[serde(rename = "SizeOfImage")]
    pub size_of_image: String,
    #[serde(rename = "PEHeaderHash")]
    pub pe_header_hash: String,
    #[serde(rename = "PEHeaderChecksum")]
    pub pe_header_checksum: String,
    #[serde(rename = "BinProductVersion")]
    pub bin_product_version: String,
    #[serde(rename = "BinFileVersion")]
    pub bin_file_version: String,
    #[serde(rename = "LinkerVersion")]
    pub linker_version: String,
    #[serde(rename = "BinaryType")]
    pub binary_type: String,
    #[serde(rename = "IsLocal")]
    pub is_local: String,
    #[serde(rename = "GuessProgramID")]
    pub guess_program_id: String,
    #[serde(rename = "Created")]
    pub created: String,
    #[serde(rename = "LastModified")]
    pub last_modified: String,
    #[serde(rename = "LastModifiedStore")]
    pub last_modified_store: String,
    #[serde(rename = "LinkDate")]
    pub link_date: String,
    #[serde(rename = "LanguageID")]
    pub language_id: String,
}

/// `program_name` is left empty: the caller sets it (`"Unassociated"`).
impl From<&OldFileEntry> for OldUnassociatedRow {
    fn from(e: &OldFileEntry) -> Self {
        OldUnassociatedRow {
            program_name: String::new(),
            program_id: e.program_id.clone(),
            volume_id: e.volume_id.clone(),
            volume_id_last_write_timestamp: e.volume_id_last_write_timestamp.clone(),
            file_id: e.file_id.clone(),
            file_id_last_write_timestamp: e.file_id_last_write_timestamp.clone(),
            sha1: e.sha1.clone(),
            full_path: e.full_path.clone(),
            file_extension: e.file_extension.clone(),
            mft_entry_number: e.mft_entry_number.clone(),
            mft_sequence_number: e.mft_sequence_number.clone(),
            file_size: e.file_size.clone(),
            file_version_string: e.file_version_string.clone(),
            file_version_number: e.file_version_number.clone(),
            file_description: e.file_description.clone(),
            size_of_image: e.size_of_image.clone(),
            pe_header_hash: e.pe_header_hash.clone(),
            pe_header_checksum: e.pe_header_checksum.clone(),
            bin_product_version: e.bin_product_version.clone(),
            bin_file_version: e.bin_file_version.clone(),
            linker_version: e.linker_version.clone(),
            binary_type: e.binary_type.clone(),
            is_local: e.is_local.clone(),
            guess_program_id: e.guess_program_id.clone(),
            created: e.created.clone(),
            last_modified: e.last_modified.clone(),
            last_modified_store: e.last_modified_store.clone(),
            link_date: e.link_date.clone(),
            language_id: e.language_id.clone(),
            product_name: e.product_name.clone(),
            company_name: e.company_name.clone(),
            switch_back_context: e.switch_back_context.clone(),
        }
    }
}

/// `program_name` is left empty: the caller sets it (the program's `ProgramName_0`).
impl From<&OldFileEntry> for OldAssociatedRow {
    fn from(e: &OldFileEntry) -> Self {
        OldAssociatedRow {
            program_name: String::new(),
            program_id: e.program_id.clone(),
            product_name: e.product_name.clone(),
            volume_id: e.volume_id.clone(),
            company_name: e.company_name.clone(),
            volume_id_last_write_timestamp: e.volume_id_last_write_timestamp.clone(),
            file_id: e.file_id.clone(),
            file_id_last_write_timestamp: e.file_id_last_write_timestamp.clone(),
            sha1: e.sha1.clone(),
            full_path: e.full_path.clone(),
            file_extension: e.file_extension.clone(),
            mft_entry_number: e.mft_entry_number.clone(),
            mft_sequence_number: e.mft_sequence_number.clone(),
            file_size: e.file_size.clone(),
            file_version_string: e.file_version_string.clone(),
            file_version_number: e.file_version_number.clone(),
            file_description: e.file_description.clone(),
            switch_back_context: e.switch_back_context.clone(),
            size_of_image: e.size_of_image.clone(),
            pe_header_hash: e.pe_header_hash.clone(),
            pe_header_checksum: e.pe_header_checksum.clone(),
            bin_product_version: e.bin_product_version.clone(),
            bin_file_version: e.bin_file_version.clone(),
            linker_version: e.linker_version.clone(),
            binary_type: e.binary_type.clone(),
            is_local: e.is_local.clone(),
            guess_program_id: e.guess_program_id.clone(),
            created: e.created.clone(),
            last_modified: e.last_modified.clone(),
            last_modified_store: e.last_modified_store.clone(),
            link_date: e.link_date.clone(),
            language_id: e.language_id.clone(),
        }
    }
}

/// One `Root\Programs\<id>` key, as `AmcacheOld` reads it (values in registry
/// order). `None` is upstream's per-key `catch`: a number that does not
/// parse (`5`, `b`, `13`-`15`, `17`, `18`), a `b` outside
/// `FromUnixTimeSeconds`' range, or a `Files` chunk without `@`.
pub fn build_old_program(
    key_name: &str,
    last_write: DateTime<Utc>,
    values: &[OldValue],
) -> Option<OldProgramRecord> {
    let mut p = OldProgramRecord {
        program_id: key_name.to_string(),
        last_write_timestamp: ts_string(last_write),
        ..OldProgramRecord::default()
    };
    let mut dword5 = 0i32;
    // AmcacheOld assigns values 13, 14 and 15 all to Dword13 (ported as is), so
    // UnknownDword_14 and UnknownDword_15 are always 0.
    let mut dword13 = 0i32;
    let mut qword17 = 0i64;
    let mut dword18 = 0i32;
    let mut bytes16: &[u8] = &[];
    let mut epoch_a = None;
    let mut epoch_b = None;
    let mut raw_files = "";
    for value in values {
        let data = value.data.as_str();
        match value.name.as_str() {
            "0" => p.program_name_0 = data.to_string(),
            "1" => p.program_version_1 = data.to_string(),
            "2" => p.vendor_name_2 = data.to_string(),
            "3" => p.language_code_3 = data.to_string(),
            "5" => dword5 = parse_i32(data)?,
            "6" => p.install_source_6 = data.to_string(),
            "7" => p.uninstall_registry_key_7 = data.to_string(),
            // Its own try/catch upstream: "sometimes the number is way too big".
            "a" => {
                if let Some(secs) = parse_i64(data).filter(|&s| s > 0) {
                    if let Some(dt) = dotnet_unix_seconds_to_datetime(secs) {
                        epoch_a = Some(dt);
                    }
                }
            }
            "b" => {
                let secs = parse_i64(data)?;
                if secs > 0 {
                    epoch_b = Some(dotnet_unix_seconds_to_datetime(secs)?);
                }
            }
            "d" => p.paths_list_d = data.to_string(),
            "f" => p.uninstall_guid_f = data.to_string(),
            "10" => p.unknown_guid_10 = data.to_string(),
            "11" => p.uninstall_guid_11 = data.to_string(),
            "12" => p.unknown_guid_12 = data.to_string(),
            "13" | "14" | "15" => dword13 = parse_i32(data)?,
            "16" => bytes16 = &value.raw,
            "17" => qword17 = parse_i64(data)?,
            "18" => dword18 = parse_i32(data)?,
            "Files" => raw_files = data,
            _ => {}
        }
    }
    parse_files_links(raw_files)?;
    p.unknown_dword_5 = dword5.to_string();
    p.unknown_dword_13 = dword13.to_string();
    p.unknown_dword_14 = "0".to_string();
    p.unknown_dword_15 = "0".to_string();
    p.unknown_bytes_16 = render_bytes(bytes16);
    p.unknown_qword_17 = qword17.to_string();
    p.unknown_dword_18 = dword18.to_string();
    p.install_date_epoch_a = render_opt(epoch_a);
    p.install_date_epoch_b = render_opt(epoch_b);
    Some(p)
}

/// One `Root\File\<volume>\<file>` key, as `AmcacheOld` and `FileEntryOld`
/// read it (values in registry order).
///
/// - `Err` is upstream's per-key `catch`: a value name that is not hex, a
///   number that does not parse in its .NET type, a date outside
///   `FromUnixTimeSeconds`/`FromFileTime`'s range, or (once there is a
///   `FullPath`) a key name `mft_from_key_name` rejects.
/// - `Ok(None)` is an empty `FullPath`, which upstream skips without counting.
// `Err` carries nothing because it is exactly upstream's per-key `catch`,
// which drops the key; there is no cause to report.
#[allow(clippy::result_unit_err)]
pub fn build_old_file_entry(
    volume_key: &str,
    volume_lw: DateTime<Utc>,
    file_key: &str,
    file_lw: DateTime<Utc>,
    values: &[OldValue],
) -> Result<Option<OldFileEntry>, ()> {
    let mut e = OldFileEntry::default();
    let mut lang_id: Option<i32> = None;
    let mut file_size: Option<i32> = None;
    let mut size_of_image: Option<i32> = None;
    let mut pe_checksum: Option<u32> = None;
    let mut bin_product_version = 0i64;
    let mut bin_file_version = 0u64;
    let mut linker_version = 0i32;
    let mut binary_type = 0i32;
    let mut is_local = 0i32;
    let mut guess_program_id = 0i32;
    let mut created = None;
    let mut last_modified = None;
    let mut last_modified_store = None;
    let mut link_date = None;
    let mut sha = "";
    // DateTimeOffset.FromFileTime: 0 is the 1601 epoch, a negative count throws.
    let filetime = |s: &str| parse_i64(s).and_then(|t| filetime_to_datetime(i128::from(t)));

    for value in values {
        let data = value.data.as_str();
        match dotnet_parse_hex_name(&value.name).ok_or(())? {
            0x0 => e.product_name = data.to_string(),
            0x1 => e.company_name = data.to_string(),
            0x2 => e.file_version_number = data.to_string(),
            0x3 => lang_id = Some(parse_i32(data).ok_or(())?),
            0x4 => e.switch_back_context = data.to_string(),
            0x5 => e.file_version_string = data.to_string(),
            0x6 => file_size = Some(parse_i32(data).ok_or(())?),
            0x7 => size_of_image = Some(parse_i32(data).ok_or(())?),
            0x8 => e.pe_header_hash = data.to_string(),
            0x9 => pe_checksum = Some(parse_u32(data).ok_or(())?),
            0xa => bin_product_version = parse_i64(data).ok_or(())?,
            0xb => bin_file_version = parse_u64(data).ok_or(())?,
            0xc => e.file_description = data.to_string(),
            0xd => linker_version = parse_i32(data).ok_or(())?,
            0xf => {
                let secs = parse_i64(data).ok_or(())?;
                link_date = Some(dotnet_unix_seconds_to_datetime(secs).ok_or(())?);
            }
            0x10 => binary_type = parse_i32(data).ok_or(())?,
            0x11 => last_modified = Some(filetime(data).ok_or(())?),
            0x12 => created = Some(filetime(data).ok_or(())?),
            0x15 => e.full_path = data.to_string(),
            0x16 => is_local = parse_i32(data).ok_or(())?,
            0x17 => last_modified_store = Some(filetime(data).ok_or(())?),
            0x100 => e.program_id = data.to_string(),
            0x101 => sha = data,
            0x106 => guess_program_id = parse_i32(data).ok_or(())?,
            _ => {}
        }
    }

    if e.full_path.is_empty() {
        return Ok(None);
    }

    let (entry, seq) = mft_from_key_name(file_key).ok_or(())?;
    e.volume_id = volume_key.to_string();
    e.volume_id_last_write_timestamp = ts_string(volume_lw);
    e.file_id = file_key.to_string();
    e.file_id_last_write_timestamp = ts_string(file_lw);
    e.sha1 = strip_sha1(sha);
    e.file_extension = dotnet_get_extension(&e.full_path);
    e.mft_entry_number = entry.to_string();
    e.mft_sequence_number = seq.to_string();
    e.file_size = render_nullable(file_size);
    e.size_of_image = render_nullable(size_of_image);
    e.pe_header_checksum = render_nullable(pe_checksum);
    e.language_id = render_nullable(lang_id);
    e.bin_product_version = bin_product_version.to_string();
    e.bin_file_version = bin_file_version.to_string();
    e.linker_version = linker_version.to_string();
    e.binary_type = binary_type.to_string();
    e.is_local = is_local.to_string();
    e.guess_program_id = guess_program_id.to_string();
    e.created = render_opt(created);
    e.last_modified = render_opt(last_modified);
    e.last_modified_store = render_opt(last_modified_store);
    e.link_date = render_opt(link_date);
    Ok(Some(e))
}

/// The association step of `AmcacheOld`: a file whose `ProgramID` is the key
/// name of exactly one surviving program is associated, named after that
/// program's `ProgramName_0`; one with no such program is `"Unassociated"`.
/// Associated rows come out program by program, as AmcacheParser writes them.
///
/// Two surviving programs with the same key name (possible only among
/// recovered deleted keys) make upstream's `SingleOrDefault` throw inside the
/// file key's `try`, so such a file is dropped.
pub fn associate(
    programs: &[OldProgramRecord],
    files: Vec<OldFileEntry>,
) -> (Vec<OldAssociatedRow>, Vec<OldUnassociatedRow>) {
    let mut per_program: Vec<Vec<OldAssociatedRow>> = vec![Vec::new(); programs.len()];
    let mut unassociated = Vec::new();
    for file in files {
        let mut matches = programs
            .iter()
            .enumerate()
            .filter(|(_, p)| p.program_id == file.program_id);
        match (matches.next(), matches.next()) {
            (None, _) => {
                let mut row = OldUnassociatedRow::from(&file);
                row.program_name = "Unassociated".to_string();
                unassociated.push(row);
            }
            (Some((i, p)), None) => {
                let mut row = OldAssociatedRow::from(&file);
                row.program_name = p.program_name_0.clone();
                if let Some(rows) = per_program.get_mut(i) {
                    rows.push(row);
                }
            }
            (Some(_), Some(_)) => {}
        }
    }
    (per_program.into_iter().flatten().collect(), unassociated)
}

/// `AmcacheNew.HasOldFormatEntries`: `Root\File` or `Root\Programs` has a subkey.
pub fn has_old_format_entries(hive: &mut Hive) -> bool {
    [r"Root\File", r"Root\Programs"].iter().any(|path| {
        hive.get_key(path)
            .map(|mut key| !hive.sub_keys(&mut key).is_empty())
            .unwrap_or(false)
    })
}

fn old_values(key: &CellKeyNode) -> Vec<OldValue> {
    key.value_iter().map(|v| OldValue::from_cell(&v)).collect()
}

/// The old-format datasets of one hive, as `AmcacheOld` builds them and
/// `WriteOldFormat` writes them: programs, then the file entries of every
/// volume, associated or not. Keys upstream's `catch` would drop are left
/// out. Returns the number of rows written.
pub fn emit_old_format(hive: &mut Hive, out: &mut OutputRouter) -> Result<u64, TriageError> {
    let (Some(mut file_key), Some(mut programs_key)) =
        (hive.get_key(r"Root\File"), hive.get_key(r"Root\Programs"))
    else {
        eprintln!("Hive does not contain a File and/or Programs key");
        return Ok(0);
    };

    let mut programs = Vec::new();
    for key in hive.sub_keys(&mut programs_key) {
        if let Some(p) = build_old_program(&key.key_name, key_last_write(&key), &old_values(&key)) {
            programs.push(p);
        }
    }

    let mut files = Vec::new();
    for mut volume in hive.sub_keys(&mut file_key) {
        let volume_lw = key_last_write(&volume);
        for key in hive.sub_keys(&mut volume) {
            if let Ok(Some(entry)) = build_old_file_entry(
                &volume.key_name,
                volume_lw,
                &key.key_name,
                key_last_write(&key),
                &old_values(&key),
            ) {
                files.push(entry);
            }
        }
    }

    let (associated, unassociated) = associate(&programs, files);
    let mut count = 0u64;
    for row in &unassociated {
        out.write("old_format_unassociated_file_entries", row)?;
        count += 1;
    }
    for row in &programs {
        out.write("old_format_program_entries", row)?;
        count += 1;
    }
    for row in &associated {
        out.write("old_format_associated_file_entries", row)?;
        count += 1;
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use triage_core::output::dataset::CsvSink;
    use triage_core::timestamp::filetime_to_datetime;

    use crate::values::ts_string;

    fn v(name: &str, data: &str) -> OldValue {
        OldValue {
            name: name.to_string(),
            data: data.to_string(),
            raw: Vec::new(),
        }
    }

    fn lw() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2020, 9, 18, 22, 37, 30).unwrap()
    }

    fn file(values: &[OldValue]) -> Result<Option<OldFileEntry>, ()> {
        build_old_file_entry("vol", lw(), "200004f06", lw(), values)
    }

    fn with_path(mut values: Vec<OldValue>) -> Vec<OldValue> {
        values.push(v("15", r"C:\Windows\a.exe"));
        values
    }

    #[test]
    fn mft_from_key_name_matches_the_museum_oracle() {
        assert_eq!(mft_from_key_name("200004f06"), Some((20230, 2)));
        assert_eq!(mft_from_key_name("1000015114"), Some((86292, 1)));
        assert_eq!(mft_from_key_name("100001514e"), Some((86350, 1)));
        assert_eq!(mft_from_key_name("0"), Some((0, 0)));
        assert_eq!(mft_from_key_name("zz"), None);
        assert_eq!(mft_from_key_name("123456789abcdef"), None); // 11 entry digits overflow
    }

    #[test]
    fn dotnet_hex_i32_wraps_and_takes_a_prefix() {
        assert_eq!(dotnet_hex_i32("FFFFFFFF"), Some(-1));
        assert_eq!(dotnet_hex_i32("0x10"), Some(16));
        assert_eq!(dotnet_hex_i32("123456789"), None);
        assert_eq!(dotnet_hex_i32(""), None);
        // ParseNumbers.StringToInt: a '+' sign is taken, a '-' is not for base 16,
        // leading zeros do not count toward the width, and "0x" alone has no digits.
        assert_eq!(dotnet_hex_i32("+0x10"), Some(16));
        assert_eq!(dotnet_hex_i32("-1"), None);
        assert_eq!(dotnet_hex_i32("000000001"), Some(1));
        assert_eq!(dotnet_hex_i32("0x"), None);
        assert_eq!(dotnet_hex_i32(" 1"), None);
    }

    #[test]
    fn hex_value_names_parse_like_int_parse_hexnumber() {
        assert_eq!(dotnet_parse_hex_name("15"), Some(0x15));
        assert_eq!(dotnet_parse_hex_name(" 101 "), Some(0x101));
        assert_eq!(dotnet_parse_hex_name("0x15"), None);
        assert_eq!(dotnet_parse_hex_name("Files"), None);
        assert_eq!(dotnet_parse_hex_name("0000000000ffffffff"), Some(-1));
        assert_eq!(dotnet_parse_hex_name("100000000"), None);
        assert_eq!(dotnet_parse_hex_name(""), None);
        assert_eq!(dotnet_parse_hex_name("+1"), None);
    }

    #[test]
    fn program_with_malformed_files_list_is_dropped() {
        assert_eq!(
            build_old_program("p", lw(), &[v("0", "x"), v("Files", "a@b c")]),
            None
        );
        assert!(build_old_program("p", lw(), &[v("Files", "a@b  c@d")]).is_some());
        assert!(build_old_program("p", lw(), &[v("Files", "")]).is_some());
        assert_eq!(
            parse_files_links("a@b  c@d"),
            Some(vec![("a".to_string(), "b".to_string())])
        );
        assert_eq!(parse_files_links("a@b c"), None);
        assert_eq!(parse_files_links(""), Some(Vec::new()));
        // Split('@') takes the first two segments.
        assert_eq!(
            parse_files_links("a@b@c"),
            Some(vec![("a".to_string(), "b".to_string())])
        );
    }

    #[test]
    fn program_b_not_a_number_is_dropped_but_a_is_tolerated() {
        assert_eq!(build_old_program("p", lw(), &[v("b", "x")]), None);
        assert_eq!(
            build_old_program("p", lw(), &[v("b", "253402300800")]),
            None
        );
        let p = build_old_program("p", lw(), &[v("a", "x")]).expect("a is tolerated");
        assert_eq!(p.install_date_epoch_a, "");
        let p = build_old_program("p", lw(), &[v("a", "253402300800")]).expect("tolerated");
        assert_eq!(p.install_date_epoch_a, "");
        let p = build_old_program("p", lw(), &[v("a", "0"), v("b", "-5")]).expect("<= 0 is absent");
        assert_eq!(
            (
                p.install_date_epoch_a.as_str(),
                p.install_date_epoch_b.as_str()
            ),
            ("", "")
        );
        let p = build_old_program("p", lw(), &[v("a", "1600468650"), v("b", "1600468650")])
            .expect("in range");
        assert_eq!(p.install_date_epoch_a, "2020-09-18T22:37:30.0000000Z");
        assert_eq!(p.install_date_epoch_b, "2020-09-18T22:37:30.0000000Z");
    }

    #[test]
    fn dwords_14_and_15_overwrite_13_in_value_order() {
        let p = build_old_program("p", lw(), &[v("13", "1"), v("15", "3"), v("14", "2")])
            .expect("a program");
        assert_eq!(p.unknown_dword_13, "2");
        assert_eq!(p.unknown_dword_14, "0");
        assert_eq!(p.unknown_dword_15, "0");
    }

    #[test]
    fn program_fields_render_like_amcacheparser() {
        let mut bytes = v("16", "");
        bytes.raw = vec![0x0A, 0xFF];
        let p = build_old_program(
            "0000e2ce9887c6c3734778b91e2495348be900000904",
            lw(),
            &[
                v("0", "VMware Tools"),
                v("1", "11.0.6.15940789"),
                v("2", "VMware, Inc."),
                v("3", "1033"),
                v("5", "256"),
                v("6", "AddRemoveProgram"),
                v("7", r"HKEY_LOCAL_MACHINE\Software"),
                v("d", r"c:\program files\vmware"),
                v("f", "{d5}"),
                v("10", "{e3}"),
                v("11", "{u11}"),
                v("12", "{e12}"),
                v("17", "-9223372036854775808"),
                v("18", " -7 "),
                bytes,
                v("Unknown", "ignored"),
                v("Files", "x@y"),
            ],
        )
        .expect("a program");
        let want = OldProgramRecord {
            program_id: "0000e2ce9887c6c3734778b91e2495348be900000904".into(),
            last_write_timestamp: "2020-09-18T22:37:30.0000000Z".into(),
            program_name_0: "VMware Tools".into(),
            program_version_1: "11.0.6.15940789".into(),
            vendor_name_2: "VMware, Inc.".into(),
            install_date_epoch_a: String::new(),
            unknown_guid_10: "{e3}".into(),
            install_date_epoch_b: String::new(),
            language_code_3: "1033".into(),
            unknown_guid_12: "{e12}".into(),
            install_source_6: "AddRemoveProgram".into(),
            uninstall_guid_11: "{u11}".into(),
            uninstall_registry_key_7: r"HKEY_LOCAL_MACHINE\Software".into(),
            unknown_dword_5: "256".into(),
            paths_list_d: r"c:\program files\vmware".into(),
            unknown_dword_13: "0".into(),
            unknown_dword_14: "0".into(),
            unknown_dword_15: "0".into(),
            unknown_bytes_16: "0x0AFF".into(),
            unknown_qword_17: "-9223372036854775808".into(),
            unknown_dword_18: "-7".into(),
            uninstall_guid_f: "{d5}".into(),
        };
        assert_eq!(p, want);
        let empty = build_old_program("p", lw(), &[]).expect("no values is a program");
        assert_eq!(empty.unknown_bytes_16, "0x");
        assert_eq!(build_old_program("p", lw(), &[v("5", "2147483648")]), None);
        assert_eq!(build_old_program("p", lw(), &[v("17", "1.5")]), None);
    }

    #[test]
    fn file_entry_without_full_path_is_skipped_not_dropped() {
        assert_eq!(file(&[v("0", "product")]), Ok(None));
        // The key name is read after the FullPath check, as in FileEntryOld.
        assert_eq!(
            build_old_file_entry("vol", lw(), "zz", lw(), &[v("0", "product")]),
            Ok(None)
        );
    }

    #[test]
    fn file_entry_with_bad_number_is_dropped() {
        assert_eq!(file(&with_path(vec![v("3", "abc")])), Err(()));
        assert_eq!(file(&with_path(vec![v("6", "4294967296")])), Err(()));
        assert_eq!(file(&with_path(vec![v("9", "-1")])), Err(()));
        assert_eq!(file(&with_path(vec![v("b", "-1")])), Err(()));
        // A value name that is not hex fails the whole key, FullPath or not.
        assert_eq!(file(&[v("Files", "x")]), Err(()));
        // A key name that is not hex is a failure once there is a FullPath.
        assert_eq!(
            build_old_file_entry("vol", lw(), "zz", lw(), &with_path(vec![])),
            Err(())
        );
    }

    #[test]
    fn file_entry_times_and_sha1() {
        let store = 132_443_580_620_000_000_i64;
        let e = file(&with_path(vec![
            v("17", &store.to_string()),
            v("101", "0000F5C81CFAF96B8569F586C0B0944D0DA620F4B5FC"),
            v("11", "0"),
            v("f", "-62135596800"),
        ]))
        .expect("parses")
        .expect("has a FullPath");
        let want_store = ts_string(filetime_to_datetime(i128::from(store)).expect("in range"));
        assert_eq!(e.last_modified_store, want_store);
        assert_eq!(e.sha1, "f5c81cfaf96b8569f586c0b0944d0da620f4b5fc");
        assert_eq!(e.last_modified, "1601-01-01T00:00:00.0000000Z");
        assert_eq!(e.link_date, "0001-01-01T00:00:00.0000000Z");
        assert_eq!(e.created, "");
        assert_eq!(file(&with_path(vec![v("11", "-1")])), Err(()));
        assert_eq!(
            file(&with_path(vec![v("12", "2650467744000000000")])),
            Err(())
        );
        assert_eq!(file(&with_path(vec![v("f", "-62135596801")])), Err(()));
        let short = file(&with_path(vec![v("101", "0000")])).unwrap().unwrap();
        assert_eq!(short.sha1, "");
    }

    #[test]
    fn file_entry_matches_a_museum_row() {
        // Amcache_AssociatedFileEntries.csv row 1 (museum-win2012r2).
        let e = build_old_file_entry(
            "a7f6108c-f8fd-11ea-80b5-806e6f6e6963",
            lw(),
            "200004f06",
            lw(),
            &[
                v("100", "0000a636d5d4fb40a944b3f5294471cb4bb90000ffff"),
                v(
                    "15",
                    r"c:\programdata\package cache\{8c3f}\VC_redist.x86.exe",
                ),
                v("16", "0"),
                v("6", " 13767776 "),
                v("a", "0"),
                v("b", "18446744073709551615"),
                v("106", "0"),
            ],
        )
        .expect("parses")
        .expect("has a FullPath");
        assert_eq!(e.program_id, "0000a636d5d4fb40a944b3f5294471cb4bb90000ffff");
        assert_eq!(e.volume_id, "a7f6108c-f8fd-11ea-80b5-806e6f6e6963");
        assert_eq!(e.file_id, "200004f06");
        assert_eq!(
            e.volume_id_last_write_timestamp,
            "2020-09-18T22:37:30.0000000Z"
        );
        assert_eq!(e.file_extension, ".exe");
        assert_eq!(
            (e.mft_entry_number.as_str(), e.mft_sequence_number.as_str()),
            ("20230", "2")
        );
        assert_eq!(e.file_size, "13767776");
        assert_eq!(e.size_of_image, "");
        assert_eq!(e.pe_header_checksum, "");
        assert_eq!(e.language_id, "");
        assert_eq!(e.bin_product_version, "0");
        assert_eq!(e.bin_file_version, "18446744073709551615");
        assert_eq!(e.is_local, "0");

        let mut a = OldAssociatedRow::from(&e);
        assert_eq!(a.program_name, "");
        a.program_name = "Prog".into();
        assert_eq!(a.file_id, "200004f06");
        assert_eq!(a.file_size, "13767776");
        assert_eq!(a.bin_file_version, "18446744073709551615");
        let u = OldUnassociatedRow::from(&e);
        assert_eq!(u.full_path, e.full_path);
        assert_eq!(u.mft_entry_number, "20230");
    }

    fn csv_header<T: Serialize>(row: &T) -> String {
        let mut buf = Vec::new();
        let mut sink = CsvSink::new(&mut buf);
        sink.write(row).unwrap();
        sink.finish().unwrap();
        String::from_utf8(buf)
            .unwrap()
            .lines()
            .next()
            .unwrap()
            .to_string()
    }

    #[test]
    fn associated_and_unassociated_headers_are_the_measured_ones() {
        assert_eq!(
            csv_header(&OldUnassociatedRow::default()),
            "ProgramName,ProgramID,VolumeID,VolumeIDLastWriteTimestamp,FileID,FileIDLastWriteTimestamp,SHA1,FullPath,FileExtension,MFTEntryNumber,MFTSequenceNumber,FileSize,FileVersionString,FileVersionNumber,FileDescription,SizeOfImage,PEHeaderHash,PEHeaderChecksum,BinProductVersion,BinFileVersion,LinkerVersion,BinaryType,IsLocal,GuessProgramID,Created,LastModified,LastModifiedStore,LinkDate,LanguageID,ProductName,CompanyName,SwitchBackContext"
        );
        assert_eq!(
            csv_header(&OldAssociatedRow::default()),
            "ProgramName,ProgramID,ProductName,VolumeID,CompanyName,VolumeIDLastWriteTimestamp,FileID,FileIDLastWriteTimestamp,SHA1,FullPath,FileExtension,MFTEntryNumber,MFTSequenceNumber,FileSize,FileVersionString,FileVersionNumber,FileDescription,SwitchBackContext,SizeOfImage,PEHeaderHash,PEHeaderChecksum,BinProductVersion,BinFileVersion,LinkerVersion,BinaryType,IsLocal,GuessProgramID,Created,LastModified,LastModifiedStore,LinkDate,LanguageID"
        );
        assert_eq!(
            csv_header(&OldProgramRecord::default()),
            "ProgramID,LastWriteTimestamp,ProgramName_0,ProgramVersion_1,VendorName_2,InstallDateEpoch_a,UnknownGuid_10,InstallDateEpoch_b,LanguageCode_3,UnknownGuid_12,InstallSource_6,UninstallGuid_11,UninstallRegistryKey_7,UnknownDword_5,PathsList_d,UnknownDword_13,UnknownDword_14,UnknownDword_15,UnknownBytes_16,UnknownQWord_17,UnknownDword_18,UninstallGuid_f"
        );
    }

    fn entry(program_id: &str, file_id: &str) -> OldFileEntry {
        OldFileEntry {
            program_id: program_id.to_string(),
            file_id: file_id.to_string(),
            ..OldFileEntry::default()
        }
    }

    #[test]
    fn files_of_a_dropped_program_are_unassociated() {
        // Program "bad" has a Files chunk without '@', so it is dropped.
        let dropped = build_old_program("bad", lw(), &[v("0", "Bad"), v("Files", "nope")]);
        assert_eq!(dropped, None);
        let kept = build_old_program("good", lw(), &[v("0", "Good")]).expect("a program");
        let other = build_old_program("other", lw(), &[v("0", "Other")]).expect("a program");
        let programs = vec![kept, other];

        let (assoc, unassoc) = associate(
            &programs,
            vec![
                entry("other", "f1"),
                entry("bad", "f2"),
                entry("good", "f3"),
                entry("", "f4"),
                entry("other", "f5"),
            ],
        );
        let unassoc: Vec<(&str, &str)> = unassoc
            .iter()
            .map(|r| (r.program_name.as_str(), r.file_id.as_str()))
            .collect();
        assert_eq!(unassoc, [("Unassociated", "f2"), ("Unassociated", "f4")]);
        // Program by program (programs' order), then file order within each.
        let assoc: Vec<(&str, &str)> = assoc
            .iter()
            .map(|r| (r.program_name.as_str(), r.file_id.as_str()))
            .collect();
        assert_eq!(assoc, [("Good", "f3"), ("Other", "f1"), ("Other", "f5")]);
    }

    #[test]
    fn a_program_id_matching_two_programs_drops_the_file() {
        // `SingleOrDefault` throws on two matches; the file key's catch drops it.
        let p = build_old_program("dup", lw(), &[]).expect("a program");
        let (assoc, unassoc) = associate(&[p.clone(), p], vec![entry("dup", "f1")]);
        assert!(assoc.is_empty() && unassoc.is_empty());
    }

    #[test]
    fn extension_like_windows_path_getextension() {
        assert_eq!(dotnet_get_extension(r"C:\a\b.exe"), ".exe");
        assert_eq!(dotnet_get_extension(r"C:\a.b\c"), "");
        assert_eq!(dotnet_get_extension(r"C:\a\b."), "");
        assert_eq!(dotnet_get_extension("x.tar.gz"), ".gz");
    }
}
