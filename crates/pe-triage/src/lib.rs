//! PETriage: Windows Prefetch parser producing PECmd-compatible output.
//!
//! Field semantics are ported from Eric Zimmerman's PECmd
//! (PECmd-master/PECmd/Program.cs, `GetCsvFormat` and the CSV/timeline
//! output loop) and his Prefetch library (Prefetch-master/Prefetch).

use serde::Serialize;
use std::path::Path;
use triage_core::error::TriageError;
use triage_core::output::dataset::{DatasetSpec, DotNetBool, JsonFraming};
use triage_core::output::duckdb::types::{ColumnType, DatasetColumnTypes, SqlType, TimeSemantics};
use triage_core::output::router::OutputRouter;
use triage_core::timestamp::WinTimestamp;
use triage_core::tool::{Scope, Tool};
use triage_prefetch::format::{parse_file_bytes, PrefetchFile};
use triage_prefetch::hash::resolve_executable_path;

/// One row of the main output. Column names and order match PECmd's CsvOut
/// (verified against the PECmd fixture header).
///
/// Field TYPES mirror PECmd's null-vs-empty-string split because the JSON
/// writer omits null properties (like PECmd's ServiceStack `ToJson()`) but
/// keeps empty strings: `Option<_>` here = nullable in CsvOut (omitted from
/// JSON when unset), `String`/`WinTimestamp`-rendered-empty = C# string.Empty
/// (kept as `""`). Both serialize to an empty CSV cell.
#[derive(Serialize)]
pub struct PrefetchRecord {
    /// None unless the pf file references more than two volumes
    /// (Program.cs GetCsvFormat leaves CsvOut.Note null otherwise, so the
    /// property is absent from PECmd's JSON).
    #[serde(rename = "Note")]
    pub note: Option<String>,
    #[serde(rename = "SourceFilename")]
    pub source_filename: String,
    /// Pre-rendered string (PECmd's CsvOut stores formatted strings, never
    /// null): present in JSON even when empty.
    #[serde(rename = "SourceCreated")]
    pub source_created: String,
    #[serde(rename = "SourceModified")]
    pub source_modified: String,
    #[serde(rename = "SourceAccessed")]
    pub source_accessed: String,
    #[serde(rename = "ExecutableName")]
    pub executable_name: String,
    /// PECmd 2026.10: the executable's path, validated against the header
    /// hash when possible (see `triage_prefetch::hash::resolve_executable_path`).
    #[serde(rename = "FullPath")]
    pub full_path: String,
    #[serde(rename = "PathValidated")]
    pub path_validated: DotNetBool,
    /// Header hash as uppercase hex without zero-padding
    /// (Header.cs: `ToString("X")`).
    #[serde(rename = "Hash")]
    pub hash: String,
    /// Decompressed pf size from the header field at 0x0C, not the on-disk
    /// MAM size. String to match PECmd's CsvOut (`FileSize.ToString()`).
    #[serde(rename = "Size")]
    pub size: String,
    #[serde(rename = "Version")]
    pub version: String,
    #[serde(rename = "RunCount")]
    pub run_count: String,
    /// "" when the file records no run times (PECmd initializes lrTime to
    /// string.Empty), so the JSON property is always present. Held as a
    /// `WinTimestamp` rather than a pre-rendered `String` so its shape is
    /// the same as `PreviousRunN`'s and it can be declared a TIMESTAMP.
    #[serde(rename = "LastRun", serialize_with = "none_as_empty_string")]
    pub last_run: WinTimestamp,
    /// None (omitted from JSON) when the file records fewer runs, exactly
    /// like PECmd's nullable PreviousRunN strings.
    #[serde(rename = "PreviousRun0")]
    pub previous_run0: WinTimestamp,
    #[serde(rename = "PreviousRun1")]
    pub previous_run1: WinTimestamp,
    #[serde(rename = "PreviousRun2")]
    pub previous_run2: WinTimestamp,
    #[serde(rename = "PreviousRun3")]
    pub previous_run3: WinTimestamp,
    #[serde(rename = "PreviousRun4")]
    pub previous_run4: WinTimestamp,
    #[serde(rename = "PreviousRun5")]
    pub previous_run5: WinTimestamp,
    #[serde(rename = "PreviousRun6")]
    pub previous_run6: WinTimestamp,
    /// "" when the file lists no volumes (PECmd initializes these to
    /// string.Empty, so the JSON properties are always present).
    #[serde(rename = "Volume0Name")]
    pub volume0_name: String,
    /// Uppercase hex without zero-padding (Version30or31.cs `ToString("X")`).
    #[serde(rename = "Volume0Serial")]
    pub volume0_serial: String,
    /// Pre-rendered string: "" when there are no volumes OR when the year
    /// is 1601 (PECmd blanks it to string.Empty, which its JSON keeps).
    #[serde(rename = "Volume0Created")]
    pub volume0_created: String,
    /// None when the file lists fewer than two volumes (nullable in CsvOut,
    /// omitted from PECmd's JSON).
    #[serde(rename = "Volume1Name")]
    pub volume1_name: Option<String>,
    #[serde(rename = "Volume1Serial")]
    pub volume1_serial: Option<String>,
    #[serde(rename = "Volume1Created")]
    pub volume1_created: Option<String>,
    #[serde(rename = "Directories")]
    pub directories: String,
    #[serde(rename = "FilesLoaded")]
    pub files_loaded: String,
    /// "False"/"True" to match PECmd's C# bool rendering in CSV. Always
    /// "False" here: parse failures abort the record instead of emitting
    /// a partial one.
    #[serde(rename = "ParsingError")]
    pub parsing_error: String,
}

/// One row of the timeline output (CSV only, like PECmd's CsvOutTl).
#[derive(Serialize)]
pub struct TimelineRecord {
    #[serde(rename = "RunTime")]
    pub run_time: WinTimestamp,
    /// PECmd 2026.10: the main record's `FullPath`, or the header executable
    /// name when that is empty.
    #[serde(rename = "ExecutableName")]
    pub executable_name: String,
    #[serde(rename = "SourceFilename")]
    pub source_filename: String,
    #[serde(rename = "PathValidated")]
    pub path_validated: DotNetBool,
}

pub const DATASETS: &[DatasetSpec] = &[
    DatasetSpec {
        id: "main",
        default_basename: "PETriage_Output",
        framing: JsonFraming::Ndjson,
        csv_only: false,
        override_suffix: None,
    },
    DatasetSpec {
        id: "timeline",
        default_basename: "PETriage_Output_Timeline",
        framing: JsonFraming::Ndjson, // unused; csv_only
        csv_only: true,
        override_suffix: Some("_Timeline"),
    },
];

/// Serializes an unset timestamp as `""` instead of `WinTimestamp`'s `null`,
/// for PECmd's string.Empty fields. A set value renders exactly as
/// `WinTimestamp` does, so the CSV cell is the same either way.
fn none_as_empty_string<S: serde::Serializer>(ts: &WinTimestamp, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&ts.to_string())
}

/// Declared SQL types for the DuckDB view layer. Only the `WinTimestamp`
/// fields (`LastRun`, `PreviousRun0..6`, `RunTime`) are declared; the
/// PECmd-parity `String` fields (`SourceCreated`, `Volume0Created`, ...)
/// are pre-rendered by this crate for JSON null-vs-empty-string fidelity
/// (see the doc comment on `PrefetchRecord`) and are not proven by their
/// Rust type to hold a fixed shape, so they stay undeclared.
pub const COLUMN_TYPES: &[DatasetColumnTypes] = &[
    DatasetColumnTypes {
        dataset_id: "main",
        columns: &[
            ColumnType {
                column: "LastRun",
                sql_type: SqlType::Timestamp,
                time_semantics: Some(TimeSemantics::Utc),
            },
            ColumnType {
                column: "PreviousRun0",
                sql_type: SqlType::Timestamp,
                time_semantics: Some(TimeSemantics::Utc),
            },
            ColumnType {
                column: "PreviousRun1",
                sql_type: SqlType::Timestamp,
                time_semantics: Some(TimeSemantics::Utc),
            },
            ColumnType {
                column: "PreviousRun2",
                sql_type: SqlType::Timestamp,
                time_semantics: Some(TimeSemantics::Utc),
            },
            ColumnType {
                column: "PreviousRun3",
                sql_type: SqlType::Timestamp,
                time_semantics: Some(TimeSemantics::Utc),
            },
            ColumnType {
                column: "PreviousRun4",
                sql_type: SqlType::Timestamp,
                time_semantics: Some(TimeSemantics::Utc),
            },
            ColumnType {
                column: "PreviousRun5",
                sql_type: SqlType::Timestamp,
                time_semantics: Some(TimeSemantics::Utc),
            },
            ColumnType {
                column: "PreviousRun6",
                sql_type: SqlType::Timestamp,
                time_semantics: Some(TimeSemantics::Utc),
            },
        ],
    },
    DatasetColumnTypes {
        dataset_id: "timeline",
        columns: &[ColumnType {
            column: "RunTime",
            sql_type: SqlType::Timestamp,
            time_semantics: Some(TimeSemantics::Utc),
        }],
    },
];

/// Per-version OS description, matching the Description attributes on the
/// Prefetch library's Version enum (IPrefetch.cs).
fn version_description(version: u32) -> String {
    match version {
        17 => "Windows XP or Windows Server 2003".into(),
        23 => "Windows Vista or Windows 7".into(),
        26 => "Windows 8.0, Windows 8.1, or Windows Server 2012(R2)".into(),
        30 => "Windows 10 or Windows 11".into(),
        31 => "Windows 11".into(),
        other => other.to_string(),
    }
}

/// Volume0Created with PECmd's year-1601 blanking (GetCsvFormat blanks the
/// volume 0 creation time when its year is 1601; volume 1 is NOT blanked).
fn volume0_created(filetime: u64) -> WinTimestamp {
    // 1601 is not a leap year: anything below 365 days of ticks is in 1601.
    const TICKS_END_OF_1601: u64 = 365 * 86_400 * 10_000_000;
    if filetime < TICKS_END_OF_1601 {
        WinTimestamp::none()
    } else {
        WinTimestamp::from_filetime(filetime)
    }
}

fn run_time(pf: &PrefetchFile, idx: usize) -> WinTimestamp {
    pf.run_times
        .get(idx)
        .map(|&ft| WinTimestamp::from_filetime(ft))
        .unwrap_or_else(WinTimestamp::none)
}

fn build_record(pf: &PrefetchFile, path: &Path) -> PrefetchRecord {
    let resolved = resolve_executable_path(pf);
    let meta = std::fs::metadata(path);
    // created() is unavailable on some filesystems; unset rather than invented.
    let (created, modified, accessed) = match &meta {
        Ok(m) => (
            m.created()
                .map(WinTimestamp::from_system_time)
                .unwrap_or_else(|_| WinTimestamp::none()),
            m.modified()
                .map(WinTimestamp::from_system_time)
                .unwrap_or_else(|_| WinTimestamp::none()),
            m.accessed()
                .map(WinTimestamp::from_system_time)
                .unwrap_or_else(|_| WinTimestamp::none()),
        ),
        Err(_) => (
            WinTimestamp::none(),
            WinTimestamp::none(),
            WinTimestamp::none(),
        ),
    };

    let (v0_name, v0_serial, v0_created) = match pf.volumes.first() {
        Some(v) => (
            v.device_name.clone(),
            format!("{:X}", v.serial_number),
            volume0_created(v.creation_time).to_string(),
        ),
        None => (String::new(), String::new(), String::new()),
    };
    // Note: PECmd does not apply the 1601 blanking to Volume1Created.
    let (v1_name, v1_serial, v1_created) = match pf.volumes.get(1) {
        Some(v) => (
            Some(v.device_name.clone()),
            Some(format!("{:X}", v.serial_number)),
            Some(WinTimestamp::from_filetime(v.creation_time).to_string()),
        ),
        None => (None, None, None),
    };

    let note = (pf.volumes.len() > 2).then(|| {
        "File contains > 2 volumes! Please inspect output from main program for full details!"
            .to_string()
    });

    // PECmd quirk replicated exactly: each volume's directories are joined
    // with ", ", but consecutive volumes' lists are appended with NO
    // separator between them (GetCsvFormat's sbDirs.Append loop).
    let directories: String = pf
        .volumes
        .iter()
        .map(|v| v.directories.join(", "))
        .collect::<Vec<_>>()
        .concat();

    PrefetchRecord {
        note,
        source_filename: path.display().to_string(),
        source_created: created.to_string(),
        source_modified: modified.to_string(),
        source_accessed: accessed.to_string(),
        executable_name: pf.executable_name.clone(),
        full_path: resolved.full_path,
        path_validated: DotNetBool(resolved.validated),
        hash: format!("{:X}", pf.hash),
        size: pf.file_size.to_string(),
        version: version_description(pf.version),
        run_count: pf.run_count.to_string(),
        last_run: run_time(pf, 0),
        previous_run0: run_time(pf, 1),
        previous_run1: run_time(pf, 2),
        previous_run2: run_time(pf, 3),
        previous_run3: run_time(pf, 4),
        previous_run4: run_time(pf, 5),
        previous_run5: run_time(pf, 6),
        previous_run6: run_time(pf, 7),
        volume0_name: v0_name,
        volume0_serial: v0_serial,
        volume0_created: v0_created,
        volume1_name: v1_name,
        volume1_serial: v1_serial,
        volume1_created: v1_created,
        directories,
        files_loaded: pf.files_loaded.join(", "),
        parsing_error: "False".to_string(),
    }
}

pub struct PeTool {
    /// Lowercased keywords to flag (PECmd -k semantics; temp/tmp always
    /// included). Hits are surfaced via tracing::warn!; output files are
    /// unaffected, matching PECmd's console-only highlighting.
    pub keywords: Vec<String>,
}

impl Default for PeTool {
    fn default() -> Self {
        PeTool {
            keywords: vec!["temp".into(), "tmp".into()],
        }
    }
}

impl Tool for PeTool {
    fn binary_name(&self) -> &'static str {
        "PETriage"
    }

    fn patterns(&self) -> &[&'static str] {
        &["*.pf"]
    }

    fn validate_legacy(&self, path: &Path) -> bool {
        use std::io::Read;
        let Ok(mut f) = std::fs::File::open(path) else {
            return false;
        };
        let mut magic = [0u8; 8];
        if f.read_exact(&mut magic).is_err() {
            return false;
        }
        &magic[..3] == b"MAM" || &magic[4..8] == b"SCCA"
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

    fn parse(&self, path: &Path, out: &mut OutputRouter) -> Result<u64, TriageError> {
        let raw = std::fs::read(path).map_err(|e| TriageError::Artifact {
            path: path.to_path_buf(),
            message: e.to_string(),
        })?;
        let pf = parse_file_bytes(&raw).map_err(|e| TriageError::Artifact {
            path: path.to_path_buf(),
            message: e.to_string(),
        })?;

        let hits = keyword_hits(&pf, &self.keywords);
        if !hits.is_empty() {
            tracing::warn!("keyword hit in {}: {}", path.display(), hits.join(", "));
        }

        let record = build_record(&pf, path);
        let exe_path = if record.full_path.is_empty() {
            pf.executable_name.clone()
        } else {
            record.full_path.clone()
        };
        let path_validated = record.path_validated;
        let source_filename = record.source_filename.clone();
        out.write("main", &record)?;

        for &ft in &pf.run_times {
            out.write(
                "timeline",
                &TimelineRecord {
                    run_time: WinTimestamp::from_filetime(ft),
                    executable_name: exe_path.clone(),
                    source_filename: source_filename.clone(),
                    path_validated,
                },
            )?;
        }
        Ok(1 + pf.run_times.len() as u64)
    }
}

/// Keywords matched anywhere in the loaded-file or directory strings
/// (case-insensitive; keywords are pre-lowercased by main).
fn keyword_hits(pf: &PrefetchFile, keywords: &[String]) -> Vec<String> {
    keywords
        .iter()
        .filter(|k| {
            pf.files_loaded
                .iter()
                .any(|f| f.to_lowercase().contains(k.as_str()))
                || pf
                    .volumes
                    .iter()
                    .flat_map(|v| &v.directories)
                    .any(|d| d.to_lowercase().contains(k.as_str()))
        })
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_accepts_any_mam_variant() {
        // PrefetchFile.IsCompressed sniffs only "MAM"; the format byte is
        // judged later by the decompressor.
        let dir = tempfile::tempdir().unwrap();
        let pf = dir.path().join("X.EXE-12345678.pf");
        let mut bytes = b"MAM\x84".to_vec();
        bytes.extend(0x1000u32.to_le_bytes());
        bytes.extend([0xEF, 0xBE, 0xAD, 0xDE, 0, 0, 0, 0]);
        std::fs::write(&pf, &bytes).unwrap();
        assert!(PeTool::default().validate_legacy(&pf));
    }

    #[test]
    fn version_descriptions_match_prefetch_library_enum() {
        assert_eq!(version_description(17), "Windows XP or Windows Server 2003");
        assert_eq!(version_description(23), "Windows Vista or Windows 7");
        assert_eq!(
            version_description(26),
            "Windows 8.0, Windows 8.1, or Windows Server 2012(R2)"
        );
        assert_eq!(version_description(30), "Windows 10 or Windows 11");
        assert_eq!(version_description(31), "Windows 11");
    }

    #[test]
    fn hash_and_serial_format_is_unpadded_uppercase_hex() {
        // C# ToString("X"): 0x02C9109F9 stays unpadded
        assert_eq!(format!("{:X}", 0x2C9109F9u32), "2C9109F9");
        assert_eq!(format!("{:X}", 0x0000ABCu32), "ABC");
    }

    #[test]
    fn volume0_created_blanks_year_1601() {
        // 1601-06-01 ~= 151 days of ticks: blanked
        assert!(volume0_created(151 * 86_400 * 10_000_000).is_none());
        // 1602-01-02: kept
        let kept = volume0_created(366 * 86_400 * 10_000_000);
        assert!(kept.to_string().starts_with("1602-"));
    }

    #[test]
    fn last_run_is_declared_a_utc_timestamp_like_previous_runs() {
        let main = COLUMN_TYPES
            .iter()
            .find(|d| d.dataset_id == "main")
            .expect("main dataset declared");
        let last_run = main
            .columns
            .iter()
            .find(|c| c.column == "LastRun")
            .expect("LastRun declared");
        assert_eq!(last_run.sql_type, SqlType::Timestamp);
        assert_eq!(last_run.time_semantics, Some(TimeSemantics::Utc));
    }

    #[test]
    fn last_run_without_runs_stays_an_empty_json_string() {
        // PECmd initializes lrTime to string.Empty, so the property is
        // present as "" -- never null, never omitted -- while the
        // PreviousRunN beside it are omitted.
        let json = serde_json::to_value(empty_record()).unwrap();
        assert_eq!(json["LastRun"], serde_json::json!(""));
        assert_eq!(json["PreviousRun0"], serde_json::Value::Null);
    }

    #[test]
    fn main_csv_header_matches_pecmd_fixture() {
        let mut buf = Vec::new();
        {
            let mut w = triage_core::output::dataset::CsvSink::new(&mut buf);
            w.write(&empty_record()).unwrap();
            w.finish().unwrap();
        }
        let text = String::from_utf8(buf).unwrap();
        let header = text.lines().next().unwrap();
        assert_eq!(
            header,
            "Note,SourceFilename,SourceCreated,SourceModified,SourceAccessed,\
             ExecutableName,FullPath,PathValidated,Hash,Size,Version,RunCount,LastRun,PreviousRun0,\
             PreviousRun1,PreviousRun2,PreviousRun3,PreviousRun4,PreviousRun5,\
             PreviousRun6,Volume0Name,Volume0Serial,Volume0Created,Volume1Name,\
             Volume1Serial,Volume1Created,Directories,FilesLoaded,ParsingError"
        );
    }

    #[test]
    fn timeline_csv_header_matches_pecmd() {
        let mut buf = Vec::new();
        {
            let mut w = triage_core::output::dataset::CsvSink::new(&mut buf);
            w.write(&TimelineRecord {
                run_time: WinTimestamp::none(),
                executable_name: String::new(),
                source_filename: String::new(),
                path_validated: DotNetBool(false),
            })
            .unwrap();
            w.finish().unwrap();
        }
        let text = String::from_utf8(buf).unwrap();
        assert_eq!(
            text.lines().next().unwrap(),
            "RunTime,ExecutableName,SourceFilename,PathValidated"
        );
    }

    fn empty_record() -> PrefetchRecord {
        PrefetchRecord {
            note: None,
            source_filename: String::new(),
            source_created: String::new(),
            source_modified: String::new(),
            source_accessed: String::new(),
            executable_name: String::new(),
            full_path: String::new(),
            path_validated: DotNetBool(false),
            hash: String::new(),
            size: String::new(),
            version: String::new(),
            run_count: String::new(),
            last_run: WinTimestamp::none(),
            previous_run0: WinTimestamp::none(),
            previous_run1: WinTimestamp::none(),
            previous_run2: WinTimestamp::none(),
            previous_run3: WinTimestamp::none(),
            previous_run4: WinTimestamp::none(),
            previous_run5: WinTimestamp::none(),
            previous_run6: WinTimestamp::none(),
            volume0_name: String::new(),
            volume0_serial: String::new(),
            volume0_created: String::new(),
            volume1_name: None,
            volume1_serial: None,
            volume1_created: None,
            directories: String::new(),
            files_loaded: String::new(),
            parsing_error: String::new(),
        }
    }
}
