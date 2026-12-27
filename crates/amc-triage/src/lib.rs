//! AmcacheTriage: AmcacheParser-compatible Amcache.hve parser.
//! Emits 8 datasets from the new-format Root\Inventory* keys, and 3
//! `_OldFormat_*` datasets from the Windows 8 Root\File/Root\Programs keys
//! (a pure old hive, or a new hive upgraded from Windows 8). The Windows 11
//! 26H1+ `Inventory*.db` databases beside the hive give the 8 datasets again
//! as `_Databases_*`.

pub mod cli;
pub mod databases;
pub mod old_format;
pub mod records;
pub mod values;

use std::path::{Path, PathBuf};

use triage_core::error::TriageError;
use triage_core::output::dataset::{DatasetSpec, JsonFraming};
use triage_core::output::duckdb::types::{ColumnType, DatasetColumnTypes, SqlType, TimeSemantics};
use triage_core::output::router::OutputRouter;
use triage_core::tool::{Scope, Tool, Validation};
use triage_registry::{amcache_log_files, Hive};

/// Declared SQL types for the DuckDB view layer.
///
/// Every field on every record in `records.rs` is a Rust `String`: the whole
/// point of this crate is byte-for-byte AmcacheParser CSV parity, so nothing
/// here is a native `WinTimestamp`/`bool`/integer the way the other six
/// seeded crates are. Two of `values.rs`'s renderers are nonetheless total
/// and unambiguous regardless of the field's Rust type:
///
/// - `values::ts_string` / `values::ts_opt` render through
///   `triage_core::timestamp::dotnet_dt_to_iso8601` (`WinTimestamp`'s format,
///   reaching back to year 1 for `_Databases`' `DateTimeOffset.MinValue`;
///   `FileEntryRecord::link_date`'s parse-failure sentinel is a literal in
///   that same format), so a column built from either is exactly as safe to
///   declare `Timestamp` as a native `WinTimestamp` field would be.
/// - `ValueMap::dotnet_bool` always renders the literal `"True"` or `"False"`,
///   so a column built from it is exactly as safe to declare `Boolean` as a
///   native `bool` field would be.
///
/// Every other column is either free text (`ValueMap::str`) or an integer
/// rendered by a helper this task does not model (`parse_int`, `parse_size`,
/// `parse_usn`, `strip_sha1`, `strip_prefix4`) and stays undeclared: the
/// OMIT rule for a custom serializer applies to a rendering function exactly
/// as it would to a Rust wrapper type -- the CSV shape is chosen by the
/// function, not proven by this task's `WinTimestamp`/`bool`-only stance.
pub const COLUMN_TYPES: &[DatasetColumnTypes] = &[
    types("program_entries", PROGRAM_TYPES),
    types("associated_file_entries", FILE_TYPES),
    types("unassociated_file_entries", FILE_TYPES),
    types("shortcuts", SHORTCUT_TYPES),
    types("driver_binaries", DRIVER_BINARY_TYPES),
    types("device_containers", DEVICE_CONTAINER_TYPES),
    types("driver_packages", DRIVER_PACKAGE_TYPES),
    types("device_pnps", DEVICE_PNP_TYPES),
    types("old_format_unassociated_file_entries", OLD_FILE_TIMESTAMPS),
    types("old_format_associated_file_entries", OLD_FILE_TIMESTAMPS),
    types(
        "old_format_program_entries",
        &[
            utc_timestamp("LastWriteTimestamp"),
            utc_timestamp("InstallDateEpoch_a"),
            utc_timestamp("InstallDateEpoch_b"),
        ],
    ),
    // The `_Databases` datasets are built by the same record builders as
    // their hive counterparts, so they declare the same columns.
    types("databases_program_entries", PROGRAM_TYPES),
    types("databases_associated_file_entries", FILE_TYPES),
    types("databases_unassociated_file_entries", FILE_TYPES),
    types("databases_shortcuts", SHORTCUT_TYPES),
    types("databases_driver_binaries", DRIVER_BINARY_TYPES),
    types("databases_device_containers", DEVICE_CONTAINER_TYPES),
    types("databases_driver_packages", DRIVER_PACKAGE_TYPES),
    types("databases_device_pnps", DEVICE_PNP_TYPES),
];

const fn types(dataset_id: &'static str, columns: &'static [ColumnType]) -> DatasetColumnTypes {
    DatasetColumnTypes {
        dataset_id,
        columns,
    }
}

/// A UTC `Timestamp` column. Every old-format date is rendered by
/// `old_format`'s `render_dt` (`ts_string`'s format) or `ts_string` itself.
const fn utc_timestamp(column: &'static str) -> ColumnType {
    ColumnType {
        column,
        sql_type: SqlType::Timestamp,
        time_semantics: Some(TimeSemantics::Utc),
    }
}

/// A `Boolean` column (`ValueMap::dotnet_bool`).
const fn boolean(column: &'static str) -> ColumnType {
    ColumnType {
        column,
        sql_type: SqlType::Boolean,
        time_semantics: None,
    }
}

const PROGRAM_TYPES: &[ColumnType] = &[
    utc_timestamp("KeyLastWriteTimestamp"),
    utc_timestamp("InstallDate"),
    utc_timestamp("InstallDateMsi"),
    utc_timestamp("MsiInstallDate"),
    boolean("HiddenArp"),
    boolean("InboxModernApp"),
];

/// Both file-entry datasets (associated and unassociated) share one schema.
const FILE_TYPES: &[ColumnType] = &[
    utc_timestamp("FileKeyLastWriteTimestamp"),
    utc_timestamp("LinkDate"),
    boolean("IsOsComponent"),
    boolean("IsPeFile"),
];

const SHORTCUT_TYPES: &[ColumnType] = &[utc_timestamp("KeyLastWriteTimestamp")];

const DRIVER_BINARY_TYPES: &[ColumnType] = &[
    utc_timestamp("KeyLastWriteTimestamp"),
    utc_timestamp("DriverTimeStamp"),
    utc_timestamp("DriverLastWriteTime"),
    boolean("DriverInBox"),
    boolean("DriverIsKernelMode"),
    boolean("DriverSigned"),
];

const DEVICE_CONTAINER_TYPES: &[ColumnType] = &[
    utc_timestamp("KeyLastWriteTimestamp"),
    boolean("IsActive"),
    boolean("IsConnected"),
    boolean("IsMachineContainer"),
    boolean("IsNetworked"),
    boolean("IsPaired"),
];

const DRIVER_PACKAGE_TYPES: &[ColumnType] = &[
    utc_timestamp("KeyLastWriteTimestamp"),
    utc_timestamp("Date"),
    boolean("DriverInBox"),
];

/// DevicePnp `InstallDate`/`FirstInstallDate` are `MM-dd-yyyy` text, kept
/// as stored, so only the key's last write is a timestamp.
const DEVICE_PNP_TYPES: &[ColumnType] = &[utc_timestamp("KeyLastWriteTimestamp")];

/// The timestamp columns both old-format file-entry datasets carry.
const OLD_FILE_TIMESTAMPS: &[ColumnType] = &[
    utc_timestamp("VolumeIDLastWriteTimestamp"),
    utc_timestamp("FileIDLastWriteTimestamp"),
    utc_timestamp("Created"),
    utc_timestamp("LastModified"),
    utc_timestamp("LastModifiedStore"),
    utc_timestamp("LinkDate"),
];

pub const DATASETS: &[DatasetSpec] = &[
    DatasetSpec {
        id: "unassociated_file_entries",
        default_basename: "AmcacheTriage_UnassociatedFileEntries_Output",
        framing: JsonFraming::Ndjson,
        csv_only: false,
        override_suffix: None,
    },
    DatasetSpec {
        id: "associated_file_entries",
        default_basename: "AmcacheTriage_AssociatedFileEntries_Output",
        framing: JsonFraming::Ndjson,
        csv_only: false,
        override_suffix: Some("_AssociatedFileEntries"),
    },
    DatasetSpec {
        id: "program_entries",
        default_basename: "AmcacheTriage_ProgramEntries_Output",
        framing: JsonFraming::Ndjson,
        csv_only: false,
        override_suffix: Some("_ProgramEntries"),
    },
    DatasetSpec {
        id: "shortcuts",
        default_basename: "AmcacheTriage_ShortCuts_Output",
        framing: JsonFraming::Ndjson,
        csv_only: false,
        override_suffix: Some("_ShortCuts"),
    },
    DatasetSpec {
        id: "driver_binaries",
        default_basename: "AmcacheTriage_DriverBinaries_Output",
        framing: JsonFraming::Ndjson,
        csv_only: false,
        override_suffix: Some("_DriverBinaries"),
    },
    DatasetSpec {
        id: "device_containers",
        default_basename: "AmcacheTriage_DeviceContainers_Output",
        framing: JsonFraming::Ndjson,
        csv_only: false,
        override_suffix: Some("_DeviceContainers"),
    },
    DatasetSpec {
        id: "driver_packages",
        default_basename: "AmcacheTriage_DriverPackages_Output",
        framing: JsonFraming::Ndjson,
        csv_only: false,
        override_suffix: Some("_DriverPackages"),
    },
    DatasetSpec {
        id: "device_pnps",
        default_basename: "AmcacheTriage_DevicePnps_Output",
        framing: JsonFraming::Ndjson,
        csv_only: false,
        override_suffix: Some("_DevicePnps"),
    },
    // Old format (Windows 8 `Root\File`/`Root\Programs`): always these
    // datasets, even from a pure old hive, where AmcacheParser writes the
    // same columns unsuffixed (Ruling R8).
    DatasetSpec {
        id: "old_format_unassociated_file_entries",
        default_basename: "AmcacheTriage_OldFormat_UnassociatedFileEntries_Output",
        framing: JsonFraming::Ndjson,
        csv_only: false,
        override_suffix: Some("_OldFormat_UnassociatedFileEntries"),
    },
    DatasetSpec {
        id: "old_format_associated_file_entries",
        default_basename: "AmcacheTriage_OldFormat_AssociatedFileEntries_Output",
        framing: JsonFraming::Ndjson,
        csv_only: false,
        override_suffix: Some("_OldFormat_AssociatedFileEntries"),
    },
    DatasetSpec {
        id: "old_format_program_entries",
        default_basename: "AmcacheTriage_OldFormat_ProgramEntries_Output",
        framing: JsonFraming::Ndjson,
        csv_only: false,
        override_suffix: Some("_OldFormat_ProgramEntries"),
    },
    // Windows 11 26H1+ `Inventory*.db` databases beside the hive: the hive's
    // 8 datasets again, read from SQLite (`databases.rs`).
    DatasetSpec {
        id: "databases_unassociated_file_entries",
        default_basename: "AmcacheTriage_Databases_UnassociatedFileEntries_Output",
        framing: JsonFraming::Ndjson,
        csv_only: false,
        override_suffix: Some("_Databases_UnassociatedFileEntries"),
    },
    DatasetSpec {
        id: "databases_associated_file_entries",
        default_basename: "AmcacheTriage_Databases_AssociatedFileEntries_Output",
        framing: JsonFraming::Ndjson,
        csv_only: false,
        override_suffix: Some("_Databases_AssociatedFileEntries"),
    },
    DatasetSpec {
        id: "databases_program_entries",
        default_basename: "AmcacheTriage_Databases_ProgramEntries_Output",
        framing: JsonFraming::Ndjson,
        csv_only: false,
        override_suffix: Some("_Databases_ProgramEntries"),
    },
    DatasetSpec {
        id: "databases_shortcuts",
        default_basename: "AmcacheTriage_Databases_ShortCuts_Output",
        framing: JsonFraming::Ndjson,
        csv_only: false,
        override_suffix: Some("_Databases_ShortCuts"),
    },
    DatasetSpec {
        id: "databases_driver_binaries",
        default_basename: "AmcacheTriage_Databases_DriverBinaries_Output",
        framing: JsonFraming::Ndjson,
        csv_only: false,
        override_suffix: Some("_Databases_DriverBinaries"),
    },
    DatasetSpec {
        id: "databases_device_containers",
        default_basename: "AmcacheTriage_Databases_DeviceContainers_Output",
        framing: JsonFraming::Ndjson,
        csv_only: false,
        override_suffix: Some("_Databases_DeviceContainers"),
    },
    DatasetSpec {
        id: "databases_driver_packages",
        default_basename: "AmcacheTriage_Databases_DriverPackages_Output",
        framing: JsonFraming::Ndjson,
        csv_only: false,
        override_suffix: Some("_Databases_DriverPackages"),
    },
    DatasetSpec {
        id: "databases_device_pnps",
        default_basename: "AmcacheTriage_Databases_DevicePnps_Output",
        framing: JsonFraming::Ndjson,
        csv_only: false,
        override_suffix: Some("_Databases_DevicePnps"),
    },
];

#[derive(Default)]
pub struct AmcacheTool {
    /// Skip pairing the hive with its `.LOG`/`.LOG1`/`.LOG2` siblings.
    pub no_logs: bool,
}

/// Which formats a hive run emits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AmcachePlan {
    pub new_format: bool,
    pub old_format: bool,
}

/// AmcacheParser 2026.10's dispatch (`Program.cs`): a new-format hive emits
/// the new format, plus `_OldFormat` when it also has old keys (a hive
/// upgraded from Windows 8, upstream issue 203); any other hive is read as
/// old format (Ruling R10).
pub fn amcache_plan(is_new: bool, has_old_keys: bool) -> AmcachePlan {
    AmcachePlan {
        new_format: is_new,
        old_format: !is_new || has_old_keys,
    }
}

/// New format iff `Root\InventoryApplicationFile` exists (AmcacheNew Helper.IsNewFormat).
pub fn is_new_format(hive: &mut Hive) -> bool {
    hive.get_key(r"Root\InventoryApplicationFile").is_some()
}

impl Tool for AmcacheTool {
    fn binary_name(&self) -> &'static str {
        "AmcacheTriage"
    }

    fn patterns(&self) -> &[&'static str] {
        &["Amcache.hve", "Inventory*.db"]
    }

    /// The default rule, except that a zero-length `.db` is skipped rather
    /// than corrupt: AmcacheParser reads an empty database as holding
    /// nothing and does not count it as unread.
    fn validate(&self, path: &Path) -> Validation {
        let meta = match std::fs::metadata(path) {
            Ok(m) => m,
            Err(error) => {
                return Validation::Unreadable {
                    error: error.to_string(),
                }
            }
        };
        if let Err(error) = std::fs::File::open(path) {
            return Validation::Unreadable {
                error: error.to_string(),
            };
        }
        if databases::is_db_path(path) && meta.len() == 0 {
            Validation::Unsupported {
                reason: "empty database".into(),
            }
        } else if self.validate_legacy(path) {
            Validation::Supported
        } else {
            Validation::Corrupt {
                reason: "matching artifact failed content or structure validation".into(),
            }
        }
    }

    fn validate_legacy(&self, path: &Path) -> bool {
        if databases::is_db_path(path) {
            return databases::is_sqlite_file(path);
        }
        let name_upper = path
            .file_name()
            .and_then(|n| n.to_str())
            .map(|n| n.to_ascii_uppercase())
            .unwrap_or_default();
        if name_upper.ends_with(".LOG")
            || name_upper.ends_with(".LOG1")
            || name_upper.ends_with(".LOG2")
        {
            return false;
        }
        // One rule with `db_path_owns_directory`'s sibling-hive check.
        databases::is_regf_file(path)
    }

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

    /// AmcacheParser 2026.10's dispatch (`Program.cs`), option A (Ruling
    /// R14): a hive run also reads the `Inventory*.db` databases beside it; a
    /// database path reads its directory's databases only when no hive is
    /// there and it is the first database, so a directory scan reads them
    /// once. A hive that fails to open beside databases is a warning and the
    /// databases are still read (Ruling R15).
    fn parse(&self, path: &Path, out: &mut OutputRouter) -> Result<u64, TriageError> {
        let dir = databases::parent_dir(path);
        if databases::is_db_path(path) {
            if databases::db_path_owns_directory(path) {
                return emit_all_databases(dir, out);
            }
            // Say who reads them, so `-f` on this database is not silent.
            match databases::valid_sibling_hive(dir) {
                Some(hive) => tracing::info!(
                    "{}: the databases are read with the hive beside them, {}",
                    path.display(),
                    hive.display()
                ),
                None => tracing::info!(
                    "{}: the databases are read with the first Inventory*.db, {}",
                    path.display(),
                    databases::first_inventory_db(dir)
                        .map(|p| p.display().to_string())
                        .unwrap_or_default()
                ),
            }
            return Ok(0);
        }
        let has_databases = databases::has_databases(dir);

        let logs: Vec<PathBuf> = if self.no_logs {
            Vec::new()
        } else {
            amcache_log_files(path)
        };
        let mut hive = match Hive::open(path, &logs, true) {
            Ok(hive) => hive,
            Err(e) if has_databases => {
                eprintln!(
                    "Warning: {} could not be read ({e}); reading the Inventory*.db databases beside it",
                    path.display()
                );
                return emit_all_databases(dir, out);
            }
            Err(e) => {
                return Err(TriageError::Artifact {
                    path: path.to_path_buf(),
                    message: e.to_string(),
                })
            }
        };

        let is_new = is_new_format(&mut hive);
        let has_old_keys = is_new && old_format::has_old_format_entries(&mut hive);
        let plan = amcache_plan(is_new, has_old_keys);

        let mut count = 0u64;
        if plan.new_format {
            let (n_prog, program_names) = records::emit_program_entries(&mut hive, out)?;
            count += n_prog;
            count += records::emit_file_entries(&mut hive, out, &program_names)?;
            count += records::emit_shortcuts(&mut hive, out)?;
            count += records::emit_driver_binaries(&mut hive, out)?;
            count += records::emit_device_containers(&mut hive, out)?;
            count += records::emit_driver_packages(&mut hive, out)?;
            count += records::emit_device_pnps(&mut hive, out)?;
        }
        if plan.old_format {
            count += old_format::emit_old_format(&mut hive, out)?;
        }
        if has_databases {
            count += emit_all_databases(dir, out)?;
        }
        Ok(count)
    }
}

/// The `Inventory*.db` databases in `dir`: the typed `databases_*` datasets,
/// then the other tables and Metadata `emit_databases` returned. Returns
/// the rows written.
fn emit_all_databases(dir: &Path, out: &mut OutputRouter) -> Result<u64, TriageError> {
    let (count, other, metadata) = databases::emit_databases(dir, out)?;
    Ok(count + databases::emit_other_tables(out, &other, &metadata)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn datasets_have_one_primary() {
        let primaries = DATASETS
            .iter()
            .filter(|d| d.override_suffix.is_none())
            .count();
        assert_eq!(primaries, 1, "exactly one primary dataset");
        assert_eq!(DATASETS.len(), 19);
    }

    #[test]
    fn amcache_plan_matches_amcacheparser_dispatch() {
        assert_eq!(
            amcache_plan(true, false),
            AmcachePlan {
                new_format: true,
                old_format: false
            }
        );
        assert_eq!(
            amcache_plan(true, true),
            AmcachePlan {
                new_format: true,
                old_format: true
            }
        );
        assert_eq!(
            amcache_plan(false, false),
            AmcachePlan {
                new_format: false,
                old_format: true
            }
        );
        assert_eq!(
            amcache_plan(false, true),
            AmcachePlan {
                new_format: false,
                old_format: true
            }
        );
    }

    #[test]
    fn old_format_datasets_are_suffixed() {
        for (id, basename, suffix) in [
            (
                "old_format_unassociated_file_entries",
                "AmcacheTriage_OldFormat_UnassociatedFileEntries_Output",
                "_OldFormat_UnassociatedFileEntries",
            ),
            (
                "old_format_associated_file_entries",
                "AmcacheTriage_OldFormat_AssociatedFileEntries_Output",
                "_OldFormat_AssociatedFileEntries",
            ),
            (
                "old_format_program_entries",
                "AmcacheTriage_OldFormat_ProgramEntries_Output",
                "_OldFormat_ProgramEntries",
            ),
        ] {
            let spec = DATASETS
                .iter()
                .find(|d| d.id == id)
                .unwrap_or_else(|| panic!("no {id} dataset"));
            assert_eq!(spec.default_basename, basename);
            assert_eq!(spec.override_suffix, Some(suffix));
            assert!(!declared(id).is_empty(), "{id} has column types");
        }
        let files = declared("old_format_unassociated_file_entries");
        for col in [
            "VolumeIDLastWriteTimestamp",
            "FileIDLastWriteTimestamp",
            "Created",
            "LastModified",
            "LastModifiedStore",
            "LinkDate",
        ] {
            assert!(files.iter().any(|c| c.column == col), "{col}");
        }
        let programs = declared("old_format_program_entries");
        for col in [
            "LastWriteTimestamp",
            "InstallDateEpoch_a",
            "InstallDateEpoch_b",
        ] {
            assert!(programs.iter().any(|c| c.column == col), "{col}");
        }
    }

    fn declared(dataset: &str) -> &'static [ColumnType] {
        COLUMN_TYPES
            .iter()
            .find(|d| d.dataset_id == dataset)
            .unwrap_or_else(|| panic!("no column types for {dataset}"))
            .columns
    }

    /// AmcacheParser 2026.10 renamed `_DriveBinaries` to `_DriverBinaries`.
    #[test]
    fn driver_binaries_dataset_is_named_like_amcacheparser() {
        let spec = DATASETS
            .iter()
            .find(|d| d.id == "driver_binaries")
            .expect("a driver_binaries dataset");
        assert_eq!(spec.override_suffix, Some("_DriverBinaries"));
        assert_eq!(spec.default_basename, "AmcacheTriage_DriverBinaries_Output");
        for d in DATASETS {
            assert!(!d.id.contains("drive_binaries"), "{}", d.id);
            assert!(
                !d.default_basename.contains("DriveBinaries"),
                "{}",
                d.default_basename
            );
        }
        assert!(!declared("driver_binaries").is_empty());
    }

    /// DevicePnp InstallDate / FirstInstallDate are `MM-dd-yyyy` text, kept as stored.
    #[test]
    fn device_pnp_dates_are_not_declared_timestamps() {
        for c in declared("device_pnps") {
            assert!(
                c.column != "InstallDate" && c.column != "FirstInstallDate",
                "{} must stay text",
                c.column
            );
        }
    }

    #[test]
    fn program_msi_install_date_is_a_timestamp() {
        let c = declared("program_entries")
            .iter()
            .find(|c| c.column == "MsiInstallDate")
            .expect("MsiInstallDate declared");
        assert_eq!(c.sql_type, SqlType::Timestamp);
    }

    #[test]
    fn validate_rejects_log_siblings() {
        let tool = AmcacheTool::default();
        assert!(!tool.validate_legacy(Path::new("/x/Amcache.hve.LOG1")));
    }

    #[test]
    fn binary_name_and_patterns() {
        let tool = AmcacheTool::default();
        assert_eq!(tool.binary_name(), "AmcacheTriage");
        assert_eq!(tool.patterns(), &["Amcache.hve", "Inventory*.db"]);
    }

    /// Each `_Databases_<Name>` dataset mirrors its hive counterpart: the
    /// same declared columns, and AmcacheParser's `_Databases_<Name>` suffix.
    #[test]
    fn databases_datasets_mirror_the_hive_datasets() {
        for (hive_id, name) in [
            ("unassociated_file_entries", "UnassociatedFileEntries"),
            ("associated_file_entries", "AssociatedFileEntries"),
            ("program_entries", "ProgramEntries"),
            ("shortcuts", "ShortCuts"),
            ("driver_binaries", "DriverBinaries"),
            ("device_containers", "DeviceContainers"),
            ("driver_packages", "DriverPackages"),
            ("device_pnps", "DevicePnps"),
        ] {
            let id = format!("databases_{hive_id}");
            let spec = DATASETS
                .iter()
                .find(|d| d.id == id)
                .unwrap_or_else(|| panic!("no {id} dataset"));
            assert_eq!(
                spec.default_basename,
                format!("AmcacheTriage_Databases_{name}_Output")
            );
            assert_eq!(
                spec.override_suffix.map(str::to_string),
                Some(format!("_Databases_{name}"))
            );
            assert!(
                std::ptr::eq(declared(&id), declared(hive_id)),
                "{id} must reuse {hive_id}'s column types"
            );
        }
    }

    #[test]
    fn validate_takes_sqlite_databases_and_skips_empty_ones() {
        let dir = tempfile::tempdir().unwrap();
        let tool = AmcacheTool::default();
        let db = dir.path().join("InventoryApplication.db");
        let mut bytes = b"SQLite format 3\0".to_vec();
        bytes.resize(4096, 0);
        std::fs::write(&db, &bytes).unwrap();
        assert!(matches!(tool.validate(&db), Validation::Supported));
        let empty = dir.path().join("InventoryEmpty.db");
        std::fs::write(&empty, b"").unwrap();
        assert!(matches!(
            tool.validate(&empty),
            Validation::Unsupported { .. }
        ));
        let junk = dir.path().join("InventoryJunk.db");
        std::fs::write(&junk, b"regf but not a database").unwrap();
        assert!(matches!(tool.validate(&junk), Validation::Corrupt { .. }));
        // A regf file named .db is not a hive.
        let regf = dir.path().join("InventoryRegf.db");
        std::fs::write(&regf, b"regf\0\0\0\0").unwrap();
        assert!(!tool.validate_legacy(&regf));
    }
}
