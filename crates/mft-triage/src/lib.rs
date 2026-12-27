//! MFTriage: MFTECmd-compatible NTFS $MFT / $J / $Boot / $SDS / $I30 / $LogFile
//! parser.

pub mod cli;
pub mod inspect;

use std::path::{Path, PathBuf};

use triage_core::error::TriageError;
use triage_core::output::dataset::{DatasetSpec, JsonFraming};
use triage_core::output::duckdb::types::{ColumnType, DatasetColumnTypes, SqlType, TimeSemantics};
use triage_core::output::router::OutputRouter;
use triage_core::tool::{Scope, Tool, Validation};

pub const DATASETS: &[DatasetSpec] = &[
    DatasetSpec {
        id: "mft",
        default_basename: "MFTriage_$MFT_Output",
        framing: JsonFraming::Ndjson,
        csv_only: false,
        override_suffix: None,
    },
    DatasetSpec {
        id: "mft_file_listing",
        default_basename: "MFTriage_$MFT_Output_FileListing",
        framing: JsonFraming::Ndjson,
        csv_only: false,
        override_suffix: Some("_FileListing"),
    },
    DatasetSpec {
        id: "usn",
        default_basename: "MFTriage_$J_Output",
        framing: JsonFraming::Ndjson,
        csv_only: false,
        override_suffix: Some("_J"),
    },
    DatasetSpec {
        id: "boot",
        default_basename: "MFTriage_$Boot_Output",
        framing: JsonFraming::Ndjson,
        csv_only: false,
        override_suffix: Some("_Boot"),
    },
    DatasetSpec {
        id: "sds",
        default_basename: "MFTriage_$SDS_Output",
        framing: JsonFraming::Ndjson,
        csv_only: false,
        override_suffix: Some("_SDS"),
    },
    DatasetSpec {
        id: "i30",
        default_basename: "MFTriage_$I30_Output",
        framing: JsonFraming::Ndjson,
        csv_only: false,
        override_suffix: Some("_I30"),
    },
    DatasetSpec {
        id: "logfile",
        default_basename: "MFTriage_$LogFile_Output",
        framing: JsonFraming::Ndjson,
        csv_only: false,
        override_suffix: Some("_LogFile"),
    },
];

/// Declared SQL types for the DuckDB view layer.
///
/// The timestamp columns are `String` on the record structs, not
/// `WinTimestamp` -- but unlike PETriage's pre-rendered PECmd-parity
/// strings, every one of them is produced by a single call to
/// `triage_core::timestamp::filetime_to_iso8601` (via the `$MFT`
/// `format_filetime` helper and `$J` `format_update_timestamp`), whose only
/// outcomes are a canonical ISO-8601 instant or the empty string (the `$J`
/// renders an out-of-range FILETIME as the canonical instant
/// `0001-01-01T00:00:00.0000000Z` instead). So the shape is proven by that one
/// core function rather than by the field type, and an empty cell is a
/// missing value -- NULL in both the typed column and its `__text`
/// companion -- not a conversion failure.
///
/// The bools are `DotNetBool`, which the CSV sink writes as `True`/`False`
/// (MFTECmd's CsvHelper literals); DuckDB reads both cases as BOOLEAN.
///
/// `EntryNumber`, `FileSize` and the other unsigned fields are UBIGINT: a
/// $MFT file size or parent entry genuinely uses the top bit, and BIGINT
/// would turn those into negative numbers. `SecurityId` is MFTECmd's `int`
/// and stays BIGINT.
///
/// Left undeclared, all free text: `ParentPath`, `FileName`, `Extension`,
/// `ReparseTarget`, `SiFlags`, `NameType` (flag names joined with `|`),
/// `ObjectIdFileDroid`, `LoggedUtilStream`, `ZoneIdContents`, `SourceFile`,
/// `ParseErrors` (the record's problems joined with `"; "`),
/// the `$J` `UpdateReasons`/`FileAttributes` flag strings, every `$Boot`
/// field that is a hex spelling (`EntryPoint`, `Signature`,
/// `VolumeSerialNumber*`, `SectorSignature`) rather than a number, and the
/// `$SDS` `Hash` (hex), SIDs, `Control` and `Unique*AceTypes` (names joined
/// with `|`), and the `$I30` `FileName`, `Flags` and `NameType`. The `$I30`
/// `Offset` is MFTECmd's `long` (BIGINT), its entry numbers `ulong`s
/// (UBIGINT, 48-bit) and sequence numbers `int`s; its four timestamps come
/// from the same `filetime_to_iso8601`.
///
/// `$LogFile`: LSNs, entry numbers and `FileSize` are MFTECmd's `ulong`s
/// (UBIGINT); `TransactionId`, the sequence numbers, the `ushort` offsets
/// and lengths, `TargetVcn` and `FileOffset` fit BIGINT; its four timestamps
/// come from `filetime_to_iso8601`. Left as text: the operation, attribute
/// type and record type names, `TargetAttributeName`, the two paths,
/// `FileName`, `FileAttributes` (flag names), `Details`, `Lcns` (LCNs joined
/// with `|`) and `SourceFile`.
pub const COLUMN_TYPES: &[DatasetColumnTypes] = &[
    DatasetColumnTypes {
        dataset_id: "mft",
        columns: &[
            ColumnType {
                column: "EntryNumber",
                sql_type: SqlType::UBigInt,
                time_semantics: None,
            },
            ColumnType {
                column: "SequenceNumber",
                sql_type: SqlType::BigInt,
                time_semantics: None,
            },
            ColumnType {
                column: "InUse",
                sql_type: SqlType::Boolean,
                time_semantics: None,
            },
            ColumnType {
                column: "ParentEntryNumber",
                sql_type: SqlType::UBigInt,
                time_semantics: None,
            },
            ColumnType {
                column: "ParentSequenceNumber",
                sql_type: SqlType::BigInt,
                time_semantics: None,
            },
            ColumnType {
                column: "FileSize",
                sql_type: SqlType::UBigInt,
                time_semantics: None,
            },
            ColumnType {
                column: "ReferenceCount",
                sql_type: SqlType::BigInt,
                time_semantics: None,
            },
            ColumnType {
                column: "IsDirectory",
                sql_type: SqlType::Boolean,
                time_semantics: None,
            },
            ColumnType {
                column: "HasAds",
                sql_type: SqlType::Boolean,
                time_semantics: None,
            },
            ColumnType {
                column: "IsAds",
                sql_type: SqlType::Boolean,
                time_semantics: None,
            },
            ColumnType {
                column: "SI<FN",
                sql_type: SqlType::Boolean,
                time_semantics: None,
            },
            ColumnType {
                column: "uSecZeros",
                sql_type: SqlType::Boolean,
                time_semantics: None,
            },
            ColumnType {
                column: "Copied",
                sql_type: SqlType::Boolean,
                time_semantics: None,
            },
            ColumnType {
                column: "Created0x10",
                sql_type: SqlType::Timestamp,
                time_semantics: Some(TimeSemantics::Utc),
            },
            ColumnType {
                column: "Created0x30",
                sql_type: SqlType::Timestamp,
                time_semantics: Some(TimeSemantics::Utc),
            },
            ColumnType {
                column: "LastModified0x10",
                sql_type: SqlType::Timestamp,
                time_semantics: Some(TimeSemantics::Utc),
            },
            ColumnType {
                column: "LastModified0x30",
                sql_type: SqlType::Timestamp,
                time_semantics: Some(TimeSemantics::Utc),
            },
            ColumnType {
                column: "LastRecordChange0x10",
                sql_type: SqlType::Timestamp,
                time_semantics: Some(TimeSemantics::Utc),
            },
            ColumnType {
                column: "LastRecordChange0x30",
                sql_type: SqlType::Timestamp,
                time_semantics: Some(TimeSemantics::Utc),
            },
            ColumnType {
                column: "LastAccess0x10",
                sql_type: SqlType::Timestamp,
                time_semantics: Some(TimeSemantics::Utc),
            },
            ColumnType {
                column: "LastAccess0x30",
                sql_type: SqlType::Timestamp,
                time_semantics: Some(TimeSemantics::Utc),
            },
            ColumnType {
                column: "UpdateSequenceNumber",
                sql_type: SqlType::BigInt,
                time_semantics: None,
            },
            ColumnType {
                column: "LogfileSequenceNumber",
                sql_type: SqlType::BigInt,
                time_semantics: None,
            },
            ColumnType {
                column: "SecurityId",
                sql_type: SqlType::BigInt,
                time_semantics: None,
            },
        ],
    },
    DatasetColumnTypes {
        dataset_id: "mft_file_listing",
        columns: &[
            ColumnType {
                column: "IsDirectory",
                sql_type: SqlType::Boolean,
                time_semantics: None,
            },
            ColumnType {
                column: "FileSize",
                sql_type: SqlType::UBigInt,
                time_semantics: None,
            },
            ColumnType {
                column: "Created0x10",
                sql_type: SqlType::Timestamp,
                time_semantics: Some(TimeSemantics::Utc),
            },
            ColumnType {
                column: "LastModified0x10",
                sql_type: SqlType::Timestamp,
                time_semantics: Some(TimeSemantics::Utc),
            },
        ],
    },
    DatasetColumnTypes {
        dataset_id: "usn",
        columns: &[
            ColumnType {
                column: "EntryNumber",
                sql_type: SqlType::UBigInt,
                time_semantics: None,
            },
            ColumnType {
                column: "SequenceNumber",
                sql_type: SqlType::BigInt,
                time_semantics: None,
            },
            ColumnType {
                column: "ParentEntryNumber",
                sql_type: SqlType::UBigInt,
                time_semantics: None,
            },
            ColumnType {
                column: "ParentSequenceNumber",
                sql_type: SqlType::BigInt,
                time_semantics: None,
            },
            ColumnType {
                column: "UpdateSequenceNumber",
                sql_type: SqlType::UBigInt,
                time_semantics: None,
            },
            ColumnType {
                column: "UpdateTimestamp",
                sql_type: SqlType::Timestamp,
                time_semantics: Some(TimeSemantics::Utc),
            },
            ColumnType {
                column: "OffsetToData",
                sql_type: SqlType::UBigInt,
                time_semantics: None,
            },
        ],
    },
    DatasetColumnTypes {
        dataset_id: "boot",
        columns: &[
            ColumnType {
                column: "BytesPerSector",
                sql_type: SqlType::BigInt,
                time_semantics: None,
            },
            ColumnType {
                column: "SectorsPerCluster",
                sql_type: SqlType::BigInt,
                time_semantics: None,
            },
            ColumnType {
                column: "ClusterSize",
                sql_type: SqlType::BigInt,
                time_semantics: None,
            },
            ColumnType {
                column: "ReservedSectors",
                sql_type: SqlType::BigInt,
                time_semantics: None,
            },
            ColumnType {
                column: "TotalSectors",
                sql_type: SqlType::BigInt,
                time_semantics: None,
            },
            ColumnType {
                column: "MftClusterBlockNumber",
                sql_type: SqlType::BigInt,
                time_semantics: None,
            },
            ColumnType {
                column: "MftMirrClusterBlockNumber",
                sql_type: SqlType::BigInt,
                time_semantics: None,
            },
            ColumnType {
                column: "MftEntrySize",
                sql_type: SqlType::BigInt,
                time_semantics: None,
            },
            ColumnType {
                column: "IndexEntrySize",
                sql_type: SqlType::BigInt,
                time_semantics: None,
            },
        ],
    },
    DatasetColumnTypes {
        dataset_id: "sds",
        columns: &[
            ColumnType {
                column: "Id",
                sql_type: SqlType::BigInt,
                time_semantics: None,
            },
            ColumnType {
                column: "Offset",
                sql_type: SqlType::UBigInt,
                time_semantics: None,
            },
            ColumnType {
                column: "SaclAceCount",
                sql_type: SqlType::BigInt,
                time_semantics: None,
            },
            ColumnType {
                column: "DaclAceCount",
                sql_type: SqlType::BigInt,
                time_semantics: None,
            },
            ColumnType {
                column: "FileOffset",
                sql_type: SqlType::UBigInt,
                time_semantics: None,
            },
            ColumnType {
                column: "FromMirror",
                sql_type: SqlType::Boolean,
                time_semantics: None,
            },
        ],
    },
    DatasetColumnTypes {
        dataset_id: "i30",
        columns: &[
            ColumnType {
                column: "Offset",
                sql_type: SqlType::BigInt,
                time_semantics: None,
            },
            ColumnType {
                column: "FromSlack",
                sql_type: SqlType::Boolean,
                time_semantics: None,
            },
            ColumnType {
                column: "SelfMftEntry",
                sql_type: SqlType::UBigInt,
                time_semantics: None,
            },
            ColumnType {
                column: "SelfMftSequence",
                sql_type: SqlType::BigInt,
                time_semantics: None,
            },
            ColumnType {
                column: "ParentMftEntry",
                sql_type: SqlType::UBigInt,
                time_semantics: None,
            },
            ColumnType {
                column: "ParentMftSequence",
                sql_type: SqlType::BigInt,
                time_semantics: None,
            },
            ColumnType {
                column: "CreatedOn",
                sql_type: SqlType::Timestamp,
                time_semantics: Some(TimeSemantics::Utc),
            },
            ColumnType {
                column: "ContentModifiedOn",
                sql_type: SqlType::Timestamp,
                time_semantics: Some(TimeSemantics::Utc),
            },
            ColumnType {
                column: "RecordModifiedOn",
                sql_type: SqlType::Timestamp,
                time_semantics: Some(TimeSemantics::Utc),
            },
            ColumnType {
                column: "LastAccessedOn",
                sql_type: SqlType::Timestamp,
                time_semantics: Some(TimeSemantics::Utc),
            },
            ColumnType {
                column: "PhysicalSize",
                sql_type: SqlType::UBigInt,
                time_semantics: None,
            },
            ColumnType {
                column: "LogicalSize",
                sql_type: SqlType::UBigInt,
                time_semantics: None,
            },
        ],
    },
    DatasetColumnTypes {
        dataset_id: "logfile",
        columns: &[
            ColumnType {
                column: "Lsn",
                sql_type: SqlType::UBigInt,
                time_semantics: None,
            },
            ColumnType {
                column: "TransactionId",
                sql_type: SqlType::BigInt,
                time_semantics: None,
            },
            ColumnType {
                column: "TransactionFirstLsn",
                sql_type: SqlType::UBigInt,
                time_semantics: None,
            },
            ColumnType {
                column: "TargetEntryNumber",
                sql_type: SqlType::UBigInt,
                time_semantics: None,
            },
            ColumnType {
                column: "TargetSequenceNumber",
                sql_type: SqlType::BigInt,
                time_semantics: None,
            },
            ColumnType {
                column: "EntryNumber",
                sql_type: SqlType::UBigInt,
                time_semantics: None,
            },
            ColumnType {
                column: "SequenceNumber",
                sql_type: SqlType::BigInt,
                time_semantics: None,
            },
            ColumnType {
                column: "ParentEntryNumber",
                sql_type: SqlType::UBigInt,
                time_semantics: None,
            },
            ColumnType {
                column: "ParentSequenceNumber",
                sql_type: SqlType::BigInt,
                time_semantics: None,
            },
            ColumnType {
                column: "CreatedOn",
                sql_type: SqlType::Timestamp,
                time_semantics: Some(TimeSemantics::Utc),
            },
            ColumnType {
                column: "ContentModifiedOn",
                sql_type: SqlType::Timestamp,
                time_semantics: Some(TimeSemantics::Utc),
            },
            ColumnType {
                column: "RecordModifiedOn",
                sql_type: SqlType::Timestamp,
                time_semantics: Some(TimeSemantics::Utc),
            },
            ColumnType {
                column: "LastAccessedOn",
                sql_type: SqlType::Timestamp,
                time_semantics: Some(TimeSemantics::Utc),
            },
            ColumnType {
                column: "FileSize",
                sql_type: SqlType::UBigInt,
                time_semantics: None,
            },
            ColumnType {
                column: "PreviousLsn",
                sql_type: SqlType::UBigInt,
                time_semantics: None,
            },
            ColumnType {
                column: "UndoNextLsn",
                sql_type: SqlType::UBigInt,
                time_semantics: None,
            },
            ColumnType {
                column: "TargetAttribute",
                sql_type: SqlType::BigInt,
                time_semantics: None,
            },
            ColumnType {
                column: "TargetInferred",
                sql_type: SqlType::Boolean,
                time_semantics: None,
            },
            ColumnType {
                column: "TargetVcn",
                sql_type: SqlType::BigInt,
                time_semantics: None,
            },
            ColumnType {
                column: "RecordOffset",
                sql_type: SqlType::BigInt,
                time_semantics: None,
            },
            ColumnType {
                column: "AttributeOffset",
                sql_type: SqlType::BigInt,
                time_semantics: None,
            },
            ColumnType {
                column: "ClusterBlockOffset",
                sql_type: SqlType::BigInt,
                time_semantics: None,
            },
            ColumnType {
                column: "RedoLength",
                sql_type: SqlType::BigInt,
                time_semantics: None,
            },
            ColumnType {
                column: "UndoLength",
                sql_type: SqlType::BigInt,
                time_semantics: None,
            },
            ColumnType {
                column: "Truncated",
                sql_type: SqlType::Boolean,
                time_semantics: None,
            },
            ColumnType {
                column: "FileOffset",
                sql_type: SqlType::BigInt,
                time_semantics: None,
            },
        ],
    },
];

#[derive(Default)]
pub struct MftTool {
    pub sn: bool,
    pub at: bool,
    pub fl: bool,
    pub mft: Option<PathBuf>,
    /// Keeps only `$J` records whose `UpdateTimestamp` falls inside the range.
    /// `$MFT` and `$Boot` are never filtered.
    pub range: triage_core::timestamp::TimeRange,
    /// `--dr`: the directory the resident `$DATA` dumps go to,
    /// `<json root or csv root>/Resident` (see [`resident_dump_dir`]).
    pub dr: Option<PathBuf>,
}

/// Whether a `$J` record's `UpdateTimestamp` text is inside `range`. An empty
/// or unparseable timestamp is kept: dropping it would hide evidence. So is a
/// FILETIME of zero, which the decoder renders as the 1601 epoch instant: that
/// is "no timestamp recorded", not a real date.
fn usn_in_range(range: &triage_core::timestamp::TimeRange, update_timestamp: &str) -> bool {
    /// Unix seconds of 1601-01-01T00:00:00Z, the FILETIME epoch.
    const FILETIME_EPOCH_UNIX: i64 = -11_644_473_600;
    let parsed = triage_core::timestamp::parse_rfc3339_utc(update_timestamp)
        .filter(|t| t.timestamp() != FILETIME_EPOCH_UNIX || t.timestamp_subsec_nanos() != 0);
    range.keeps(parsed)
}

/// Where `--dr` writes: `Resident` under the JSON root, else the CSV root,
/// as upstream picks it (`Program.cs:566-571`).
pub fn resident_dump_dir(common: &triage_cli::args::CommonArgs) -> Option<PathBuf> {
    common
        .json
        .as_ref()
        .or(common.csv.as_ref())
        .map(|root| root.join("Resident"))
}

/// What clap cannot check about the dump options, before anything runs.
///
/// - `--dr` needs exactly one `-f` input (T22 Ruling R12: a `-d` run can find
///   several `$MFT`s, whose dumps would collide in one `Resident`
///   directory) and an output root to put `Resident` under.
/// - `--dd` reads one `$MFT`, the `-f` input.
/// - A `--do` upstream cannot parse is upstream's usage message.
pub fn validate_dump_options(
    common: &triage_cli::args::CommonArgs,
    dr: bool,
    inspect: &inspect::InspectArgs,
) -> Result<(), TriageError> {
    let one_file = common.directory.is_none() && common.files.len() == 1;
    if dr && !one_file {
        return Err(TriageError::Usage(
            "--dr needs exactly one -f input (not -d), so the dumps of one $MFT go to one Resident directory".into(),
        ));
    }
    if dr && common.csv.is_none() && common.json.is_none() {
        return Err(TriageError::Usage(
            "--dr needs --csv or --json: the dumps go to <json or csv root>/Resident".into(),
        ));
    }
    if inspect.requested() && !one_file {
        return Err(TriageError::Usage(format!(
            "{} needs exactly one -f input, the {} to read",
            inspect.option_name(),
            if inspect.reads_mft() { "$MFT" } else { "$SDS" }
        )));
    }
    // Upstream dumps only in ProcessMft. An input that exists and is typed
    // as something else would be skipped silently; a missing one is left
    // for the runner to report.
    if let (true, [file]) = (dr || inspect.requested(), common.files.as_slice()) {
        use triage_mft::detect::{detect, ArtifactType};
        let kind = detect(file);
        if file.is_file() {
            // `--ds` is MFTECmd's `$SDS` option; the others read an `$MFT`.
            let wrong = if (dr || inspect.reads_mft()) && kind != ArtifactType::Mft {
                Some((if dr { "--dr" } else { inspect.option_name() }, "an $MFT"))
            } else if inspect.reads_sds() && kind != ArtifactType::Sds {
                Some(("--ds", "an $SDS"))
            } else {
                None
            };
            if let Some((option, needs)) = wrong {
                return Err(TriageError::Usage(format!(
                    "{option} needs {needs}, but {} is typed as {kind:?}",
                    file.display()
                )));
            }
        }
    }
    inspect.dump_offset().map(|_| ())
}

impl MftTool {
    /// The `$MFT` for a `$J` or `$LogFile`: the explicit `--mft`, else the
    /// sibling `$MFT` in the NTFS root. A `$J` lives in `<root>/$Extend`, so
    /// the root is its parent's parent; a `$LogFile` sits in the root. The
    /// other directory is tried second (T22 Ruling R3).
    fn resolve_sibling_mft(&self, path: &Path) -> Option<PathBuf> {
        if let Some(mft) = &self.mft {
            return Some(mft.clone());
        }
        let parent = path.parent();
        let grandparent = parent.and_then(Path::parent);
        let in_extend = parent
            .and_then(Path::file_name)
            .is_some_and(|name| name.eq_ignore_ascii_case("$Extend"));
        let candidates = if in_extend {
            [grandparent, parent]
        } else {
            [parent, grandparent]
        };
        candidates
            .into_iter()
            .flatten()
            .map(|dir| dir.join("$MFT"))
            .find(|p| p.is_file())
    }

    /// Build an $MFT path index for $J parent-path resolution. Returns None
    /// if no $MFT is found/parseable.
    fn resolve_mft_index(&self, j_path: &Path) -> Option<triage_mft::mft::MftPathIndex> {
        let mft_path = self.resolve_sibling_mft(j_path)?;
        triage_mft::mft::MftTable::build(&mft_path)
            .ok()
            .map(triage_mft::mft::MftTable::into_index)
    }

    /// Every `$LogFile` row of `path`, in LSN order (MFTECmd
    /// `ProcessLogFile`). The whole log is read into memory, as upstream
    /// does, up to its 2 GB limit (T22 Ruling R15). With the sibling `$MFT`
    /// (R3) the rows carry `TargetPath` and `ParentPath`; an `$MFT` that
    /// cannot be read is a warning and the rows have no paths.
    fn visit_logfile_rows(
        &self,
        path: &Path,
        mut visitor: impl FnMut(triage_mft::logfile::LogFileRecord) -> Result<(), TriageError>,
    ) -> Result<(), TriageError> {
        use triage_mft::logfile::{log_rows, parse_logfile, LogFileError, LogTargetIndex};
        let artifact = |message: String| TriageError::Artifact {
            path: path.to_path_buf(),
            message,
        };
        // Checked before reading, so a file of several GB is never loaded.
        let len = std::fs::metadata(path)
            .map_err(|e| artifact(e.to_string()))?
            .len();
        if len > i32::MAX as u64 {
            return Err(artifact(LogFileError::TooLarge(len).to_string()));
        }
        let bytes = std::fs::read(path).map_err(|e| artifact(e.to_string()))?;
        let log = parse_logfile(&bytes).map_err(|e| artifact(e.to_string()))?;
        drop(bytes);
        report_problems(path, "pages or records", &log.parse_errors);

        let targets =
            self.resolve_sibling_mft(path)
                .and_then(|mft| {
                    match triage_mft::mft::MftTable::build(&mft)
                        .and_then(|table| LogTargetIndex::build(table, &mft))
                    {
                        Ok(targets) => Some(targets),
                        Err(e) => {
                            tracing::warn!(
                                "{}: the $MFT {} could not be read, so the rows have no paths: {e}",
                                path.display(),
                                mft.display()
                            );
                            None
                        }
                    }
                });
        for row in log_rows(&log, targets.as_ref(), path) {
            visitor(row)?;
        }
        Ok(())
    }
}

impl MftTool {
    /// Every `$J` row of `path`, in file order. With an `$MFT`, `ParentPath`
    /// is rewound through the journal (MFTECmd 2026.10 `-m`,
    /// `UsnRewind.GetParentPaths`): two passes collect what the rewind needs
    /// (one parent key per record, and the records of directories), the
    /// rewind keeps one path id per record, and a last pass writes the rows.
    /// Without an `$MFT`, one pass with an empty `ParentPath`.
    fn visit_usn_rows<E>(
        &self,
        path: &Path,
        mut visitor: impl FnMut(triage_mft::usn::JEntryRecord) -> Result<(), E>,
    ) -> Result<(), triage_mft::usn::UsnVisitError<E>> {
        use triage_mft::rewind::journal_parent_paths;
        use triage_mft::usn::{visit_usn_entries, visit_usn_journal};

        let Some(index) = self.resolve_mft_index(path) else {
            return visit_usn_journal(path, visitor);
        };
        let paths = journal_parent_paths(&index, path)?;
        drop(index);
        let mut at = 0usize;
        visit_usn_entries(path, |entry| {
            let parent_path = paths.get(at).to_string();
            at += 1;
            visitor(entry.to_record(parent_path, path))
        })?;
        check_rewind_alignment(path, at, paths.len())
    }
}

/// Why `path` cannot be a `$LogFile`, from its length and first 4 KB, in
/// the parse's own words; `None` when it starts with a restart page
/// (`RSTR`, or `CHKD` after chkdsk) and the parse may go on.
fn logfile_start_problem(path: &Path) -> Option<String> {
    use std::io::Read;
    use triage_mft::logfile::{check_log_start, LogFileError};
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(e) => return Some(e.to_string()),
    };
    let len = file.metadata().map(|m| m.len()).unwrap_or(0);
    let mut head = Vec::with_capacity(0x1000);
    if let Err(e) = file.take(0x1000).read_to_end(&mut head) {
        return Some(e.to_string());
    }
    if let Err(e) = check_log_start(len, &head) {
        return Some(e.to_string());
    }
    if head.starts_with(b"RSTR") || head.starts_with(b"CHKD") {
        None
    } else {
        Some(LogFileError::NoRestartPage.to_string())
    }
}

/// The NTFS name of an artifact type, for log lines.
fn artifact_name(kind: triage_mft::detect::ArtifactType) -> &'static str {
    use triage_mft::detect::ArtifactType;
    match kind {
        ArtifactType::Mft => "$MFT",
        ArtifactType::UsnJournal => "$J",
        ArtifactType::Boot => "$Boot",
        ArtifactType::Sds => "$SDS",
        ArtifactType::LogFile => "$LogFile",
        ArtifactType::I30 => "$I30",
        ArtifactType::Unknown => "unknown",
    }
}

/// MFTECmd `ReportProblems`: one warning with the count of damaged parts
/// that were skipped, and each problem at debug level.
fn report_problems(path: &Path, what: &str, problems: &[String]) {
    if problems.is_empty() {
        return;
    }
    tracing::warn!(
        "{}: {} problem(s) with {what} were found and skipped. Use --debug to see them",
        path.display(),
        problems.len()
    );
    for problem in problems {
        tracing::debug!("  {problem}");
    }
}

/// The rows pass and the rewind passes must have seen the same entries; a
/// `$J` that changed between passes would otherwise pair rows with the wrong
/// parent paths.
fn check_rewind_alignment<E>(
    path: &Path,
    rows: usize,
    paths: usize,
) -> Result<(), triage_mft::usn::UsnVisitError<E>> {
    if rows == paths {
        return Ok(());
    }
    Err(triage_mft::usn::UsnVisitError::Parse(
        triage_mft::error::MftriageError::MalformedArtifact {
            path: path.to_path_buf(),
            message: format!(
                "the journal changed while it was read: {rows} records, but {paths} parent paths"
            ),
        },
    ))
}

impl Tool for MftTool {
    fn binary_name(&self) -> &'static str {
        "MFTriage"
    }

    fn patterns(&self) -> &[&'static str] {
        &[
            "$MFT",
            "$Boot",
            "$LogFile",
            "$UsnJrnl%3A$J",
            "$UsnJrnl:$J",
            "$J",
            "$Secure%3A$SDS",
            "$Secure:$SDS",
            "$SDS",
            "$I30",
        ]
    }

    fn validate_legacy(&self, path: &Path) -> bool {
        use triage_mft::detect::{detect, detect_by_signature, read_head, ArtifactType};
        if std::fs::File::open(path).is_err() {
            return false;
        }
        let head = read_head(path);
        match detect(path) {
            // $MFT FILE records start with "FILE".
            ArtifactType::Mft => head.starts_with(b"FILE"),
            // $Boot OEM id "NTFS" sits at offset 3.
            ArtifactType::Boot => head.get(3..7) == Some(b"NTFS"),
            // $UsnJrnl:$J is a sparse file with no fixed header magic; accept on the
            // name match (the only signal available — documented exception to the
            // content-validation rule).
            ArtifactType::UsnJournal => true,
            // $SDS: MFTECmd's own signature typing (the first hash, or a first
            // entry whose offset field is 0).
            ArtifactType::Sds => detect_by_signature(&head) == ArtifactType::Sds,
            // An index allocation's pages start with "INDX".
            ArtifactType::I30 => head.starts_with(b"INDX"),
            ArtifactType::LogFile => logfile_start_problem(path).is_none(),
            _ => false,
        }
    }

    /// The default validation, except that a `$LogFile` which cannot be a log
    /// is `Corrupt` with the reason the parse would give (plan Review Focus
    /// 2): never initialized, under 4 KB, over 2 GB, or no restart page.
    fn validate(&self, path: &Path) -> Validation {
        if let Err(error) = std::fs::File::open(path) {
            return Validation::Unreadable {
                error: error.to_string(),
            };
        }
        if triage_mft::detect::detect(path) == triage_mft::detect::ArtifactType::LogFile {
            return match logfile_start_problem(path) {
                None => Validation::Supported,
                Some(reason) => Validation::Corrupt { reason },
            };
        }
        if self.validate_legacy(path) {
            Validation::Supported
        } else {
            Validation::Corrupt {
                reason: "matching artifact failed content or structure validation".into(),
            }
        }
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

    fn resource_class(&self) -> triage_core::tool::ResourceClass {
        triage_core::tool::ResourceClass::Heavy
    }

    fn parse(&self, path: &Path, out: &mut OutputRouter) -> Result<u64, TriageError> {
        use triage_mft::detect::{detect, ArtifactType};
        let to_err = |e: triage_mft::error::MftriageError| TriageError::Artifact {
            path: path.to_path_buf(),
            message: e.to_string(),
        };

        let mut count = 0u64;
        let kind = detect(path);
        if kind != ArtifactType::Unknown
            && triage_mft::detect::detect_by_path(path) == ArtifactType::Unknown
        {
            tracing::info!(
                "{}: name is not an NTFS metadata file's; typed as {} from its content",
                path.display(),
                artifact_name(kind)
            );
        }
        match kind {
            ArtifactType::Mft => {
                let opts = triage_mft::mft::MftParseOptions {
                    include_dos_names: self.sn,
                    include_all_file_name_timestamps: self.at,
                };
                // A Resident that is a planted link aborts before anything
                // is written through it.
                if let Some(dir) = &self.dr {
                    triage_mft::dump::prepare_dump_dir(dir).map_err(|e| TriageError::Output {
                        path: dir.clone(),
                        message: e.to_string(),
                    })?;
                }
                let mut dump_failures = Vec::new();
                match triage_mft::mft::visit_mft_with_records(path, opts, |record, rows| {
                    for rec in rows {
                        out.write("mft", rec)?;
                        count += 1;
                        // One listing row per $MFT row, ADS rows included, as
                        // MFTECmd's --fl writes it.
                        if self.fl {
                            let listing = triage_mft::mft::FileListingRecord::from(rec);
                            out.write("mft_file_listing", &listing)?;
                            count += 1;
                        }
                    }
                    // ProcessRecords :3248: the dumps of the same FN rows.
                    if let Some(dir) = &self.dr {
                        let written = triage_mft::dump::write_resident_dumps(record, self.sn, dir);
                        for warning in &written.warnings {
                            tracing::warn!("{}: {warning}", path.display());
                        }
                        dump_failures.extend(written.failed);
                    }
                    Ok::<(), TriageError>(())
                }) {
                    Ok(_) => {}
                    Err(triage_mft::mft::MftVisitError::Parse(error)) => return Err(to_err(error)),
                    Err(triage_mft::mft::MftVisitError::Visitor(error)) => return Err(error),
                }
                report_problems(path, "resident data dumps", &dump_failures);
            }
            ArtifactType::Boot => {
                let rec = triage_mft::boot::parse_boot(path).map_err(to_err)?;
                out.write("boot", &rec)?;
                count += 1;
            }
            ArtifactType::UsnJournal => {
                match self.visit_usn_rows(path, |rec| {
                    if !usn_in_range(&self.range, &rec.update_timestamp) {
                        return Ok(());
                    }
                    out.write("usn", &rec)?;
                    count += 1;
                    Ok::<(), TriageError>(())
                }) {
                    Ok(()) => {}
                    Err(triage_mft::usn::UsnVisitError::Parse(error)) => return Err(to_err(error)),
                    Err(triage_mft::usn::UsnVisitError::Visitor(error)) => return Err(error),
                }
            }
            ArtifactType::Sds => {
                let bytes = std::fs::read(path).map_err(|e| TriageError::Artifact {
                    path: path.to_path_buf(),
                    message: e.to_string(),
                })?;
                let sds = triage_mft::sds::parse_sds(&bytes);
                drop(bytes);
                report_problems(path, "entries", &sds.parse_errors);
                for entry in &sds.entries {
                    out.write("sds", &entry.to_record(path))?;
                    count += 1;
                }
            }
            ArtifactType::I30 => {
                let bytes = std::fs::read(path).map_err(|e| TriageError::Artifact {
                    path: path.to_path_buf(),
                    message: e.to_string(),
                })?;
                let i30 = triage_mft::i30::parse_i30(&bytes, path).map_err(to_err)?;
                drop(bytes);
                report_problems(path, "pages or entries", &i30.parse_errors);
                for entry in &i30.entries {
                    out.write("i30", &entry.to_record(path))?;
                    count += 1;
                }
            }
            ArtifactType::LogFile => {
                self.visit_logfile_rows(path, |row| {
                    out.write("logfile", &row)?;
                    count += 1;
                    Ok(())
                })?;
            }
            ArtifactType::Unknown => {}
        }
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn range(day: u32) -> triage_core::timestamp::TimeRange {
        let sd = format!("2026-04-{day:02}T00:00:00Z");
        triage_core::timestamp::TimeRange::from_flags(Some(&sd), None).unwrap()
    }

    #[test]
    fn undated_usn_record_is_kept() {
        let r = range(30);
        assert!(usn_in_range(&r, ""));
        assert!(usn_in_range(&r, "not a timestamp"));
        assert!(usn_in_range(&r, "1601-01-01T00:00:00.0000000Z"));
        assert!(!usn_in_range(&r, "2026-04-23T17:15:59.1095084Z"));
        assert!(usn_in_range(&r, "2026-05-01T00:00:00.0000000Z"));
    }

    /// A V2 USN record named `name` under parent 84-8, padded to 8 bytes.
    fn usn_record(name: &str) -> Vec<u8> {
        let name: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let size = (0x3C + name.len()).div_ceil(8) * 8;
        let mut r = vec![0u8; size];
        r[0..4].copy_from_slice(&(size as u32).to_le_bytes());
        r[4..6].copy_from_slice(&2u16.to_le_bytes());
        r[8..16].copy_from_slice(&((1u64 << 48) | 42).to_le_bytes());
        r[16..24].copy_from_slice(&((8u64 << 48) | 84).to_le_bytes());
        r[56..58].copy_from_slice(&(name.len() as u16).to_le_bytes());
        r[58..60].copy_from_slice(&0x3Cu16.to_le_bytes());
        r[0x3C..0x3C + name.len()].copy_from_slice(&name);
        r
    }

    #[test]
    fn usn_without_mft_has_empty_parent_path() {
        let temp = tempfile::tempdir().unwrap();
        let extend = temp.path().join("$Extend");
        std::fs::create_dir(&extend).unwrap();
        let j = extend.join("$UsnJrnl%3A$J");
        let mut bytes = usn_record("a.txt");
        bytes.extend(usn_record("b.txt"));
        std::fs::write(&j, bytes).unwrap();

        let mut rows = Vec::new();
        let result = MftTool::default().visit_usn_rows(&j, |rec| {
            rows.push((rec.name, rec.parent_path));
            Ok::<(), std::convert::Infallible>(())
        });
        assert!(result.is_ok());
        assert_eq!(
            rows,
            [
                ("a.txt".to_string(), String::new()),
                ("b.txt".to_string(), String::new())
            ]
        );
    }

    /// The CSV header of one serialized record.
    fn csv_header(record: &impl serde::Serialize) -> Vec<String> {
        let mut w = csv::Writer::from_writer(Vec::new());
        w.serialize(record).unwrap();
        let text = String::from_utf8(w.into_inner().unwrap()).unwrap();
        text.lines()
            .next()
            .unwrap()
            .split(',')
            .map(str::to_string)
            .collect()
    }

    /// Every declared `sds` column names a real `$SDS` column, in MFTECmd's
    /// 13-column header.
    #[test]
    fn sds_header_and_declared_columns() {
        let record = triage_mft::sds::SdsRecord {
            hash: String::new(),
            id: 0,
            offset: 0,
            owner_sid: String::new(),
            group_sid: String::new(),
            control: String::new(),
            sacl_ace_count: 0,
            unique_sacl_ace_types: String::new(),
            dacl_ace_count: 0,
            unique_dacl_ace_types: String::new(),
            file_offset: 0,
            source_file: String::new(),
            from_mirror: triage_core::output::dataset::DotNetBool(false),
        };
        let header = csv_header(&record);
        assert_eq!(
            header.join(","),
            "Hash,Id,Offset,OwnerSid,GroupSid,Control,SaclAceCount,UniqueSaclAceTypes,\
             DaclAceCount,UniqueDaclAceTypes,FileOffset,SourceFile,FromMirror"
        );
        let declared = COLUMN_TYPES
            .iter()
            .find(|d| d.dataset_id == "sds")
            .expect("sds column types");
        for c in declared.columns {
            assert!(header.iter().any(|h| h == c.column), "{}", c.column);
        }
        assert!(DATASETS.iter().any(|d| d.id == "sds"));
    }

    /// Every declared `i30` column names a real `$I30` column, in MFTECmd's
    /// 16-column header.
    #[test]
    fn i30_header_and_declared_columns() {
        let record = triage_mft::i30::I30Record {
            offset: 0,
            from_slack: triage_core::output::dataset::DotNetBool(true),
            self_mft_entry: None,
            self_mft_sequence: None,
            file_name: String::new(),
            flags: String::new(),
            name_type: String::new(),
            parent_mft_entry: 0,
            parent_mft_sequence: 0,
            created_on: String::new(),
            content_modified_on: String::new(),
            record_modified_on: String::new(),
            last_accessed_on: String::new(),
            physical_size: 0,
            logical_size: 0,
            source_file: String::new(),
        };
        let header = csv_header(&record);
        assert_eq!(
            header.join(","),
            "Offset,FromSlack,SelfMftEntry,SelfMftSequence,FileName,Flags,NameType,\
             ParentMftEntry,ParentMftSequence,CreatedOn,ContentModifiedOn,RecordModifiedOn,\
             LastAccessedOn,PhysicalSize,LogicalSize,SourceFile"
        );
        let declared = COLUMN_TYPES
            .iter()
            .find(|d| d.dataset_id == "i30")
            .expect("i30 column types");
        for c in declared.columns {
            assert!(header.iter().any(|h| h == c.column), "{}", c.column);
        }
        assert!(DATASETS.iter().any(|d| d.id == "i30"));
    }

    /// The DFIR Artifact Museum `$LogFile` (MIT), gunzipped to `dir/$LogFile`,
    /// or `None` where the committed fixtures are not checked out and
    /// skipping is allowed (a checkout without `private/` has none).
    fn museum_logfile(dir: &Path) -> Option<PathBuf> {
        let gz = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../private/fixtures/mftecmd/museum/$LogFile.gz");
        if triage_testkit::skip_if_missing(&gz, "museum $LogFile fixture") {
            return None;
        }
        let path = dir.join("$LogFile");
        let mut out = std::fs::File::create(&path).unwrap();
        std::io::copy(
            &mut flate2::read::GzDecoder::new(std::fs::File::open(gz).unwrap()),
            &mut out,
        )
        .unwrap();
        Some(path)
    }

    /// A `$LogFile` is parsed, not detected and dropped: one row per record.
    #[test]
    fn logfile_is_parsed_not_dropped() {
        let temp = tempfile::tempdir().unwrap();
        let Some(path) = museum_logfile(temp.path()) else {
            return;
        };
        let tool = MftTool::default();
        assert!(tool.validate_legacy(&path));
        assert!(tool.patterns().contains(&"$LogFile"));
        let mut rows = 0usize;
        let mut first_lsn = None;
        tool.visit_logfile_rows(&path, |row| {
            rows += 1;
            first_lsn.get_or_insert(row.lsn);
            Ok(())
        })
        .unwrap();
        assert_eq!(rows, 113_738);
        assert_eq!(first_lsn, Some(8_527_269));
    }

    /// Without a sibling `$MFT` the rows have no paths; one that does not
    /// parse is a warning, not an error.
    #[test]
    fn logfile_with_a_bad_sibling_mft_still_has_rows() {
        let temp = tempfile::tempdir().unwrap();
        let Some(path) = museum_logfile(temp.path()) else {
            return;
        };
        std::fs::write(temp.path().join("$MFT"), b"not an MFT").unwrap();
        let mut rows = 0usize;
        MftTool::default()
            .visit_logfile_rows(&path, |row| {
                assert!(row.target_path.is_empty() && row.parent_path.is_empty());
                rows += 1;
                Ok(())
            })
            .unwrap();
        assert_eq!(rows, 113_738);
    }

    /// Plan Review Focus 2: content validation names why a `$LogFile` is
    /// not a log, so the CLI's `corrupt` line says it.
    #[test]
    fn logfile_validation_names_the_cause() {
        use triage_core::tool::Validation;
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("$LogFile");
        let cases: [(Vec<u8>, &str); 4] = [
            (
                vec![0xFF; 0x10000],
                "$LogFile has not been initialized (all 0xFF)",
            ),
            (
                vec![0; 0x10000],
                "No valid restart page ('RSTR' or 'CHKD') found",
            ),
            (vec![0; 0x100], "$LogFile is only 0x100 bytes"),
            (b"RSTR".to_vec(), "$LogFile is only 0x4 bytes"),
        ];
        for (bytes, reason) in cases {
            std::fs::write(&path, &bytes).unwrap();
            assert_eq!(
                MftTool::default().validate(&path),
                Validation::Corrupt {
                    reason: reason.to_string()
                },
                "{} bytes",
                bytes.len()
            );
        }
        // A restart page passes (the parse checks the rest), and a non-log
        // artifact whose check fails keeps the generic reason.
        let mut log = b"RSTR".to_vec();
        log.resize(0x2000, 0);
        std::fs::write(&path, &log).unwrap();
        assert_eq!(MftTool::default().validate(&path), Validation::Supported);
        let boot = temp.path().join("$Boot");
        std::fs::write(&boot, vec![0; 512]).unwrap();
        assert!(matches!(
            MftTool::default().validate(&boot),
            Validation::Corrupt { reason } if reason.contains("content or structure")
        ));
    }

    #[test]
    fn logfile_that_is_not_a_log_is_an_artifact_error() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("$LogFile");
        std::fs::write(&path, vec![0xFF; 0x10000]).unwrap();
        match MftTool::default().visit_logfile_rows(&path, |_| Ok(())) {
            Err(TriageError::Artifact { message, .. }) => {
                assert_eq!(message, "$LogFile has not been initialized (all 0xFF)")
            }
            other => panic!("expected an artifact error, got {other:?}"),
        }
    }

    #[test]
    fn sibling_mft_is_next_to_the_logfile_or_above_extend() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("C");
        let extend = root.join("$Extend");
        std::fs::create_dir_all(&extend).unwrap();
        let tool = MftTool::default();
        assert_eq!(tool.resolve_sibling_mft(&root.join("$LogFile")), None);
        std::fs::write(root.join("$MFT"), b"FILE").unwrap();
        // the $MFT a parent level up does not win over the one alongside
        std::fs::write(temp.path().join("$MFT"), b"FILE").unwrap();
        assert_eq!(
            tool.resolve_sibling_mft(&root.join("$LogFile")),
            Some(root.join("$MFT"))
        );
        assert_eq!(
            tool.resolve_sibling_mft(&extend.join("$UsnJrnl%3A$J")),
            Some(root.join("$MFT"))
        );
        // A flat $J (not in $Extend) is looked up as a $LogFile is: the
        // $MFT beside it wins over the one a level up (T22 Task 6 ruling).
        let flat = temp.path().join("flat");
        std::fs::create_dir_all(flat.join("vol")).unwrap();
        std::fs::write(flat.join("$MFT"), b"FILE").unwrap();
        assert_eq!(
            tool.resolve_sibling_mft(&flat.join("vol").join("$J")),
            Some(flat.join("$MFT")),
            "the grandparent when nothing is beside it"
        );
        std::fs::write(flat.join("vol").join("$MFT"), b"FILE").unwrap();
        assert_eq!(
            tool.resolve_sibling_mft(&flat.join("vol").join("$J")),
            Some(flat.join("vol").join("$MFT"))
        );
        // ... while a $J in $Extend still prefers the root above it.
        std::fs::write(extend.join("$MFT"), b"FILE").unwrap();
        assert_eq!(
            tool.resolve_sibling_mft(&extend.join("$UsnJrnl%3A$J")),
            Some(root.join("$MFT"))
        );
        let explicit = MftTool {
            mft: Some(PathBuf::from("/x/$MFT")),
            ..MftTool::default()
        };
        assert_eq!(
            explicit.resolve_sibling_mft(&root.join("$LogFile")),
            Some(PathBuf::from("/x/$MFT"))
        );
    }

    /// Every declared `logfile` column names a real `$LogFile` column.
    #[test]
    fn logfile_declared_columns_exist() {
        let temp = tempfile::tempdir().unwrap();
        let Some(path) = museum_logfile(temp.path()) else {
            return;
        };
        let mut header = Vec::new();
        MftTool::default()
            .visit_logfile_rows(&path, |row| {
                if header.is_empty() {
                    header = csv_header(&row);
                }
                Ok(())
            })
            .unwrap();
        assert_eq!(header.len(), 39);
        let declared = COLUMN_TYPES
            .iter()
            .find(|d| d.dataset_id == "logfile")
            .expect("logfile column types");
        assert_eq!(declared.columns.len(), 26);
        for c in declared.columns {
            assert!(header.iter().any(|h| h == c.column), "{}", c.column);
        }
        assert!(DATASETS.iter().any(|d| d.id == "logfile"));
    }

    /// The rows pass must see as many entries as the rewind gave paths for.
    #[test]
    fn rewind_alignment_mismatch_is_an_error() {
        let j = Path::new("$J");
        assert!(check_rewind_alignment::<std::convert::Infallible>(j, 3, 3).is_ok());
        match check_rewind_alignment::<std::convert::Infallible>(j, 3, 2) {
            Err(triage_mft::usn::UsnVisitError::Parse(e)) => {
                assert!(
                    e.to_string().contains("3 records, but 2 parent paths"),
                    "{e}"
                )
            }
            other => panic!("expected a parse error, got {other:?}"),
        }
    }
}
