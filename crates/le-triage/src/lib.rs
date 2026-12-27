//! LETriage — LECmd-compatible Windows Shell Link parser.

pub mod macvendor;

use serde::Serialize;
use std::path::Path;
use triage_core::error::TriageError;
use triage_core::output::dataset::{DatasetSpec, JsonFraming};
use triage_core::output::duckdb::types::{ColumnType, DatasetColumnTypes, SqlType, TimeSemantics};
use triage_core::output::router::OutputRouter;
use triage_core::timestamp::WinTimestamp;
use triage_core::tool::{Scope, Tool, Validation};
use triage_lnk::LnkFile;

/// `DRIVE_REMOVABLE` from the LinkInfo drive-type enum (used by `--removable-only`).
const DRIVE_REMOVABLE: u32 = 2;

/// One LECmd `CsvOut`-compatible record (the 36-column LECmd 2026.10 contract; column names
/// and order are pinned to `private/fixtures/lecmd/DESKTOP/lecmd.csv`). Optional
/// fields use `Option`/`WinTimestamp` so JSON null-omission (M1 convention)
/// drops absent values, matching LECmd's `ToJson` nuke-nulls behavior. Fields
/// LECmd always emits (`FileSize`, `TargetIDAbsolutePath`, `ExtraBlocksPresent`)
/// are non-optional.
#[derive(Serialize)]
pub struct LnkRecord {
    #[serde(rename = "SourceFile")]
    pub source_file: String,
    #[serde(rename = "SourceCreated")]
    pub source_created: WinTimestamp,
    #[serde(rename = "SourceModified")]
    pub source_modified: WinTimestamp,
    #[serde(rename = "SourceAccessed")]
    pub source_accessed: WinTimestamp,
    #[serde(rename = "TargetCreated")]
    pub target_created: WinTimestamp,
    #[serde(rename = "TargetModified")]
    pub target_modified: WinTimestamp,
    #[serde(rename = "TargetAccessed")]
    pub target_accessed: WinTimestamp,
    #[serde(rename = "FileSize")]
    pub file_size: u32,
    #[serde(rename = "RelativePath")]
    pub relative_path: Option<String>,
    #[serde(rename = "WorkingDirectory")]
    pub working_directory: Option<String>,
    #[serde(rename = "FileAttributes")]
    pub file_attributes: String,
    #[serde(rename = "HeaderFlags")]
    pub header_flags: String,
    #[serde(rename = "DriveType")]
    pub drive_type: String,
    #[serde(rename = "VolumeSerialNumber")]
    pub volume_serial_number: Option<String>,
    #[serde(rename = "VolumeLabel")]
    pub volume_label: Option<String>,
    #[serde(rename = "LocalPath")]
    pub local_path: Option<String>,
    #[serde(rename = "NetworkPath")]
    pub network_path: Option<String>,
    #[serde(rename = "CommonPath")]
    pub common_path: Option<String>,
    #[serde(rename = "Arguments")]
    pub arguments: Option<String>,
    /// `Option` so an empty path serializes as JSON null (omitted by the
    /// null-nuking sink, matching LECmd's `ToJson`) yet renders as an empty CSV
    /// cell. LECmd omits this property from JSON when no Target ID list resolves.
    #[serde(rename = "TargetIDAbsolutePath")]
    pub target_id_absolute_path: Option<String>,
    #[serde(rename = "TargetMFTEntryNumber")]
    pub target_mft_entry_number: Option<String>,
    #[serde(rename = "TargetMFTSequenceNumber")]
    pub target_mft_sequence_number: Option<String>,
    #[serde(rename = "MachineID")]
    pub machine_id: Option<String>,
    #[serde(rename = "MachineMACAddress")]
    pub machine_mac_address: Option<String>,
    #[serde(rename = "MACVendor")]
    pub mac_vendor: Option<String>,
    #[serde(rename = "TrackerCreatedOn")]
    pub tracker_created_on: WinTimestamp,
    /// `Option` for the same reason as `TargetIDAbsolutePath`: LECmd omits this
    /// property from JSON when no extra-data blocks are present, but the CSV
    /// cell is empty rather than absent.
    #[serde(rename = "ExtraBlocksPresent")]
    pub extra_blocks_present: Option<String>,
    // The nine columns LECmd 2026.10 appends.
    #[serde(rename = "Name")]
    pub name: Option<String>,
    #[serde(rename = "IconLocation")]
    pub icon_location: Option<String>,
    #[serde(rename = "ShowWindow")]
    pub show_window: String,
    /// The first EnvironmentVariableDataBlock's UTF-16 target, else its ANSI one.
    #[serde(rename = "EnvironmentVariables")]
    pub environment_variables: Option<String>,
    #[serde(rename = "VolumeDroid")]
    pub volume_droid: Option<String>,
    #[serde(rename = "FileDroid")]
    pub file_droid: Option<String>,
    #[serde(rename = "VolumeDroidBirth")]
    pub volume_droid_birth: Option<String>,
    #[serde(rename = "FileDroidBirth")]
    pub file_droid_birth: Option<String>,
    /// Problems worth a look, joined with `" | "`; see [`argument_anomalies`].
    #[serde(rename = "Anomalies")]
    pub anomalies: Option<String>,
}

/// LECmd 2026.10 `GetAnomalies` argument checks: Arguments longer than the
/// 260 characters the shortcut properties dialog shows, or a run of 32 or more
/// whitespace characters, are known ways of hiding a payload. Lengths count
/// UTF-16 units, as .NET's `string.Length` does.
///
/// LECmd also lists the Lnk library's parse errors here. We have no
/// equivalent list, so only the argument checks are reproduced.
fn argument_anomalies(args: &str) -> Vec<String> {
    let mut out = Vec::new();
    if args.is_empty() {
        return out;
    }
    let len = args.encode_utf16().count();
    if len > 260 {
        out.push(format!(
            "Arguments are {} characters long (the shortcut properties dialog shows 260)",
            group_thousands(len)
        ));
    }
    let (mut run, mut longest) = (0usize, 0usize);
    for c in args.chars() {
        run = if c.is_whitespace() { run + 1 } else { 0 };
        longest = longest.max(run);
    }
    if longest >= 32 {
        out.push(format!(
            "Arguments contain {} consecutive whitespace characters",
            group_thousands(longest)
        ));
    }
    out
}

/// .NET `{n:N0}` under the invariant culture: comma thousands separators.
fn group_thousands(n: usize) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, ch) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

/// LECmd `IsTimeBasedGuid`: a version-1 UUID, i.e. the first hex digit of the
/// third group is `1`. Only such a file droid encodes a MAC and a time.
fn is_time_based_droid(droid: &str) -> bool {
    droid.as_bytes().get(14) == Some(&b'1')
}

pub const DATASETS: &[DatasetSpec] = &[DatasetSpec {
    id: "main",
    default_basename: "LETriage_Output",
    framing: JsonFraming::Ndjson,
    csv_only: false,
    override_suffix: None,
}];

/// Declared SQL types for the DuckDB view layer: the seven native
/// `WinTimestamp` columns plus `FileSize` (`u32`). Every other column is
/// `String`/`Option<String>` free text or a hex/GUID rendering with no
/// type-guaranteed shape, so it stays undeclared.
pub const COLUMN_TYPES: &[DatasetColumnTypes] = &[DatasetColumnTypes {
    dataset_id: "main",
    columns: &[
        ColumnType {
            column: "SourceCreated",
            sql_type: SqlType::Timestamp,
            time_semantics: Some(TimeSemantics::Utc),
        },
        ColumnType {
            column: "SourceModified",
            sql_type: SqlType::Timestamp,
            time_semantics: Some(TimeSemantics::Utc),
        },
        ColumnType {
            column: "SourceAccessed",
            sql_type: SqlType::Timestamp,
            time_semantics: Some(TimeSemantics::Utc),
        },
        ColumnType {
            column: "TargetCreated",
            sql_type: SqlType::Timestamp,
            time_semantics: Some(TimeSemantics::Utc),
        },
        ColumnType {
            column: "TargetModified",
            sql_type: SqlType::Timestamp,
            time_semantics: Some(TimeSemantics::Utc),
        },
        ColumnType {
            column: "TargetAccessed",
            sql_type: SqlType::Timestamp,
            time_semantics: Some(TimeSemantics::Utc),
        },
        ColumnType {
            column: "FileSize",
            sql_type: SqlType::UBigInt,
            time_semantics: None,
        },
        ColumnType {
            column: "TrackerCreatedOn",
            sql_type: SqlType::Timestamp,
            time_semantics: Some(TimeSemantics::Utc),
        },
    ],
}];

/// LECmd target FILETIME -> WinTimestamp with the 1601->null rule. LECmd emits
/// an empty cell when a target timestamp is unset; an unset FILETIME is either
/// literally 0 (handled by `from_filetime`) or a value that renders in year
/// 1601. `from_filetime` already maps 0 and out-of-range values to None, but a
/// small non-zero FILETIME (e.g. an offset) can still land in 1601; treat that
/// as unset too so our Target* cells match the fixture's empties.
fn target_filetime(ft: u64) -> WinTimestamp {
    let ts = WinTimestamp::from_filetime(ft);
    if ts.is_none() {
        return ts;
    }
    // `Display` renders ISO 8601 with a 4-digit year prefix; a 1601 year means
    // the value is the FILETIME epoch (unset), so drop it.
    if ts.to_string().starts_with("1601") {
        return WinTimestamp::none();
    }
    ts
}

/// Assemble the 36-column record from a parsed LNK plus its source path.
fn build_record(source_file: String, path: &Path, lnk: &LnkFile) -> LnkRecord {
    // Source* = fs metadata of the LNK file itself; on metadata error, none.
    let (source_created, source_modified, source_accessed) = match std::fs::metadata(path) {
        Ok(md) => (
            md.created()
                .map(WinTimestamp::from_system_time)
                .unwrap_or_else(|_| WinTimestamp::none()),
            md.modified()
                .map(WinTimestamp::from_system_time)
                .unwrap_or_else(|_| WinTimestamp::none()),
            md.accessed()
                .map(WinTimestamp::from_system_time)
                .unwrap_or_else(|_| WinTimestamp::none()),
        ),
        Err(_) => (
            WinTimestamp::none(),
            WinTimestamp::none(),
            WinTimestamp::none(),
        ),
    };

    let li = lnk.link_info.as_ref();

    // MFT info: LECmd reads the LAST target ID's last Beef0004 extension block
    // (Program.cs ~843: `lnk.TargetIDs.Last()`), rendering entry/sequence as
    // uppercase hex `0x{X}` strings; empty when absent.
    let (mft_entry, mft_seq) = lnk
        .target_ids
        .last()
        .and_then(|si| si.extension.as_ref())
        .map(|ext| {
            (
                ext.mft_entry.map(|e| format!("0x{e:X}")),
                ext.mft_sequence.map(|s| format!("0x{s:X}")),
            )
        })
        .unwrap_or((None, None));

    let tracker = lnk.extra_data.tracker.as_ref();
    // LECmd 2026.10: the MAC address, its vendor and the creation time come
    // only from a version-1 (time-based) file droid; any other droid encodes
    // neither, so those cells stay empty.
    let v1 = tracker.filter(|t| t.file_droid.as_deref().is_some_and(is_time_based_droid));
    let machine_mac_address = v1.and_then(|t| t.mac_address.clone());
    // LECmd: MACVendor = GetVendorFromMac(tnbBlock?.MacAddress). With no
    // tracker the MAC is null and the resulting MACVendor cell is EMPTY
    // (verified: all 14 no-MAC fixture rows have empty MACVendor). So only
    // resolve a vendor when a MAC is present.
    let mac_vendor = machine_mac_address
        .as_deref()
        .map(macvendor::vendor_for_mac);
    let tracker_created_on = v1
        .map(|t| WinTimestamp::from_filetime(t.created_on))
        .unwrap_or_else(WinTimestamp::none);

    LnkRecord {
        source_file,
        source_created,
        source_modified,
        source_accessed,
        target_created: target_filetime(lnk.header.target_creation),
        target_modified: target_filetime(lnk.header.target_write),
        target_accessed: target_filetime(lnk.header.target_access),
        file_size: lnk.header.file_size,
        relative_path: lnk.string_data.relative_path.clone(),
        working_directory: lnk.string_data.working_directory.clone(),
        file_attributes: lnk.header.file_attributes_string(),
        header_flags: lnk.header.header_flags_string(),
        drive_type: li
            .and_then(|l| l.drive_type.as_deref())
            .map(|s| s.to_string())
            .unwrap_or_else(|| "(None)".to_string()),
        volume_serial_number: li.and_then(|l| l.volume_serial_number.clone()),
        volume_label: li.and_then(|l| l.volume_label.clone()),
        local_path: li.and_then(|l| l.local_path.clone()),
        network_path: li.and_then(|l| l.network_path.clone()),
        common_path: li.and_then(|l| l.common_path.clone()),
        arguments: lnk.string_data.arguments.clone(),
        target_id_absolute_path: non_empty(triage_shellitems::absolute_path(&lnk.target_ids)),
        target_mft_entry_number: mft_entry,
        target_mft_sequence_number: mft_seq,
        machine_id: tracker.and_then(|t| t.machine_id.clone()),
        machine_mac_address,
        mac_vendor,
        tracker_created_on,
        extra_blocks_present: non_empty(lnk.extra_data.blocks_present.join(", ")),
        name: lnk.string_data.name.clone(),
        icon_location: lnk.string_data.icon_location.clone(),
        show_window: lnk.header.show_window_string(),
        environment_variables: lnk.extra_data.environment.as_ref().and_then(|e| {
            non_empty(if e.unicode.is_empty() {
                e.ansi.clone()
            } else {
                e.unicode.clone()
            })
        }),
        volume_droid: tracker.and_then(|t| t.volume_droid.clone()),
        file_droid: tracker.and_then(|t| t.file_droid.clone()),
        volume_droid_birth: tracker.and_then(|t| t.volume_droid_birth.clone()),
        file_droid_birth: tracker.and_then(|t| t.file_droid_birth.clone()),
        anomalies: non_empty(
            argument_anomalies(lnk.string_data.arguments.as_deref().unwrap_or_default())
                .join(" | "),
        ),
    }
}

/// `Some(s)` when non-empty, else `None`. Used so empty LECmd-always-present
/// fields serialize as a JSON null (omitted) but an empty CSV cell.
fn non_empty(s: String) -> Option<String> {
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

pub struct LeTool {
    /// Only emit LNKs whose target volume is removable (LECmd `--removable`).
    pub removable_only: bool,
    /// Examine every file as an LNK candidate (content validation still gates).
    pub all: bool,
    /// Code page for legacy (non-Unicode) string decoding.
    pub codepage: u16,
}

impl Default for LeTool {
    fn default() -> Self {
        LeTool {
            removable_only: false,
            all: false,
            codepage: 1252,
        }
    }
}

impl Tool for LeTool {
    fn binary_name(&self) -> &'static str {
        "LETriage"
    }

    fn patterns(&self) -> &[&'static str] {
        if self.all {
            &["*"]
        } else {
            &["*.lnk"]
        }
    }

    /// Content validation (spec 3.2, never extension-only): the fixed 0x4C-byte
    /// header must parse. This rejects `$I` decoys and non-LNK files even under
    /// `--all`.
    fn validate_legacy(&self, path: &Path) -> bool {
        let Ok(bytes) = read_header_bytes(path) else {
            return false;
        };
        triage_lnk::header::Header::parse(&bytes).is_ok()
    }

    fn validate(&self, path: &Path) -> Validation {
        if let Err(error) = std::fs::File::open(path) {
            return Validation::Unreadable {
                error: error.to_string(),
            };
        }
        if self.validate_legacy(path) {
            Validation::Supported
        } else {
            Validation::Unsupported {
                reason: "filename matched .lnk but content is not a Shell Link".into(),
            }
        }
    }

    fn datasets(&self) -> &'static [DatasetSpec] {
        DATASETS
    }

    fn column_types(&self) -> &'static [DatasetColumnTypes] {
        COLUMN_TYPES
    }

    /// LNK files attribute to the in-capture user when derivable, else system.
    fn scope(&self) -> Scope {
        Scope::UserElseSystem
    }

    fn parse(&self, path: &Path, out: &mut OutputRouter) -> Result<u64, TriageError> {
        let raw = std::fs::read(path).map_err(|e| TriageError::Artifact {
            path: path.to_path_buf(),
            message: e.to_string(),
        })?;
        // LECmd 2026.10 renders target IDs with ExtensionBlocks 2026.10's
        // shell items.
        let opts = triage_shellitems::ParseOptions::ez2026_10(self.codepage);
        let lnk =
            triage_lnk::parse_with_options(&raw, &opts).map_err(|e| TriageError::Artifact {
                path: path.to_path_buf(),
                message: e.to_string(),
            })?;

        // `--removable-only`: skip links whose target volume is not removable
        // (LECmd returns null for these). drive_type_raw absent => not removable.
        if self.removable_only {
            let is_removable = lnk
                .link_info
                .as_ref()
                .and_then(|l| l.drive_type_raw)
                .is_some_and(|dt| dt == DRIVE_REMOVABLE);
            if !is_removable {
                return Ok(0);
            }
        }

        let record = build_record(path.display().to_string(), path, &lnk);
        out.write("main", &record)?;
        Ok(1)
    }
}

/// Read up to the fixed-header length (0x4C) for content validation.
fn read_header_bytes(path: &Path) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let mut f = std::fs::File::open(path)?;
    let mut buf = vec![0u8; triage_lnk::header::Header::SIZE];
    let n = f.read(&mut buf)?;
    buf.truncate(n);
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anomalies_flag_long_and_padded_arguments() {
        assert!(argument_anomalies("").is_empty());
        assert!(argument_anomalies("/c calc.exe").is_empty());
        let long = "a".repeat(1234);
        assert_eq!(
            argument_anomalies(&long),
            ["Arguments are 1,234 characters long (the shortcut properties dialog shows 260)"]
        );
        // Exactly 260 is what the dialog shows: not an anomaly.
        assert!(argument_anomalies(&"a".repeat(260)).is_empty());
        let padded = format!("/c{}calc.exe", " ".repeat(40));
        assert_eq!(
            argument_anomalies(&padded),
            ["Arguments contain 40 consecutive whitespace characters"]
        );
        assert!(argument_anomalies(&format!("a{}b", " ".repeat(31))).is_empty());
        // Length is counted in UTF-16 units, as .NET's string.Length is.
        assert!(argument_anomalies(&"é".repeat(260)).is_empty());
        assert_eq!(argument_anomalies(&"😀".repeat(131)).len(), 1);
        // Tabs and newlines are whitespace too; both checks can fire.
        let both = format!("{}{}", "\t".repeat(300), "x");
        assert_eq!(
            argument_anomalies(&both),
            [
                "Arguments are 301 characters long (the shortcut properties dialog shows 260)",
                "Arguments contain 300 consecutive whitespace characters",
            ]
        );
    }

    #[test]
    fn thousands_grouping_matches_dotnet_n0() {
        assert_eq!(group_thousands(0), "0");
        assert_eq!(group_thousands(999), "999");
        assert_eq!(group_thousands(1000), "1,000");
        assert_eq!(group_thousands(1_234_567), "1,234,567");
    }

    #[test]
    fn tracker_mac_and_time_only_for_v1_droids() {
        assert!(is_time_based_droid("0f1aa496-35c4-11ef-a275-00155d7c0133"));
        assert!(!is_time_based_droid("2969d890-75fc-43a4-8e2a-ea616f8b7071"));
        assert!(!is_time_based_droid(""));
    }
}
