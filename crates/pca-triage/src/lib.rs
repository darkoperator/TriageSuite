use chrono::NaiveDateTime;
use serde::Serialize;
use std::path::Path;
use triage_core::error::TriageError;
use triage_core::output::dataset::{DatasetSpec, JsonFraming};
use triage_core::output::duckdb::types::{ColumnType, DatasetColumnTypes, SqlType, TimeSemantics};
use triage_core::output::router::OutputRouter;
use triage_core::timestamp::WinTimestamp;
use triage_core::tool::{Scope, Tool};

/// One `PcaAppLaunchDic.txt` line: the last time PCA saw a GUI program launch.
#[derive(Serialize)]
pub struct AppLaunchRecord {
    #[serde(rename = "Path")]
    pub path: String,
    #[serde(rename = "LastRun")]
    pub last_run: WinTimestamp,
    #[serde(rename = "SourceFile")]
    pub source_file: String,
}

/// One `PcaGeneralDb0/1.txt` record: a PCA event about a program (often an
/// abnormal exit or a compatibility resolution).
#[derive(Serialize)]
pub struct GeneralDbRecord {
    #[serde(rename = "RunTime")]
    pub run_time: WinTimestamp,
    /// `None` (blank in the CSV) when the field is not a parseable `i64` --
    /// never silently coerced to `0`, which is itself a real PCA status code.
    #[serde(rename = "RunStatus")]
    pub run_status: Option<i64>,
    #[serde(rename = "Path")]
    pub path: String,
    #[serde(rename = "Description")]
    pub description: String,
    #[serde(rename = "Vendor")]
    pub vendor: String,
    #[serde(rename = "FileVersion")]
    pub file_version: String,
    /// Joins to Amcache `ProgramId`.
    #[serde(rename = "ProgramId")]
    pub program_id: String,
    #[serde(rename = "ExitMessage")]
    pub exit_message: String,
    #[serde(rename = "SourceFile")]
    pub source_file: String,
}

pub const DATASETS: &[DatasetSpec] = &[
    DatasetSpec {
        id: "app_launch",
        default_basename: "PcaTriage_Output",
        framing: JsonFraming::Ndjson,
        csv_only: false,
        override_suffix: None,
    },
    DatasetSpec {
        id: "general_db",
        default_basename: "PcaTriage_Output_GeneralDb",
        framing: JsonFraming::Ndjson,
        csv_only: false,
        override_suffix: Some("_GeneralDb"),
    },
];

pub const COLUMN_TYPES: &[DatasetColumnTypes] = &[
    DatasetColumnTypes {
        dataset_id: "app_launch",
        columns: &[ColumnType {
            column: "LastRun",
            sql_type: SqlType::Timestamp,
            time_semantics: Some(TimeSemantics::Utc),
        }],
    },
    DatasetColumnTypes {
        dataset_id: "general_db",
        columns: &[
            ColumnType {
                column: "RunTime",
                sql_type: SqlType::Timestamp,
                time_semantics: Some(TimeSemantics::Utc),
            },
            ColumnType {
                column: "RunStatus",
                sql_type: SqlType::BigInt,
                time_semantics: None,
            },
        ],
    },
];

/// PCA writes `yyyy-MM-dd HH:mm:ss.fff` in UTC. Anything else is absent, not an error.
pub fn parse_pca_time(text: &str) -> WinTimestamp {
    match NaiveDateTime::parse_from_str(text.trim(), "%Y-%m-%d %H:%M:%S%.f") {
        Ok(dt) => {
            let utc = dt.and_utc();
            let nanos = utc.timestamp_subsec_nanos();
            // A leap second (`23:59:60`) is a real, parseable chrono value,
            // but chrono stores its fractional second in the
            // 1_000_000_000..2_000_000_000 range. Rendered through this
            // suite's fixed 7-digit tick format that becomes an 8-digit
            // fraction (`...T23:59:60.15000000Z`), which is a malformed
            // timestamp, not merely an unusual one. Absent is correct here.
            if nanos >= 1_000_000_000 {
                return WinTimestamp::none();
            }
            WinTimestamp::from_unix_nanos(utc.timestamp(), nanos)
        }
        Err(_) => WinTimestamp::none(),
    }
}

/// `path|time` per line. Split on the LAST pipe: a path may itself contain `|`.
/// A leading UTF-8 BOM, if present, is dropped so it never prefixes the first path.
/// Lines without a pipe, a path or a parseable time are skipped.
pub fn parse_app_launch(text: &str) -> Vec<(String, WinTimestamp)> {
    text.trim_start_matches('\u{feff}')
        .lines()
        .filter_map(|line| {
            let (path, time) = line.trim_end_matches('\r').rsplit_once('|')?;
            let ts = parse_pca_time(time);
            (!path.is_empty() && !ts.to_string().is_empty()).then(|| (path.to_string(), ts))
        })
        .collect()
}

/// `PcaGeneralDb*.txt` is UTF-16LE without a BOM. A BOM, if present, is dropped.
pub fn decode_general_db(bytes: &[u8]) -> String {
    let (text, _, _) = encoding_rs::UTF_16LE.decode(bytes);
    text.trim_start_matches('\u{feff}').to_string()
}

/// Eight `|`-separated fields per line; the last (ExitMessage) keeps any further pipes.
pub fn parse_general_db(text: &str) -> Vec<GeneralDbRecord> {
    text.lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.trim_end_matches('\r').splitn(8, '|').collect();
            if f.len() != 8 {
                return None;
            }
            Some(GeneralDbRecord {
                run_time: parse_pca_time(f[0]),
                run_status: f[1].trim().parse().ok(),
                path: f[2].to_string(),
                description: f[3].to_string(),
                vendor: f[4].to_string(),
                file_version: f[5].to_string(),
                program_id: f[6].to_string(),
                exit_message: f[7].to_string(),
                source_file: String::new(),
            })
        })
        .collect()
}

pub struct PcaTool;

fn is_general_db(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("pcageneraldb") && lower.ends_with(".txt")
}

impl Tool for PcaTool {
    fn binary_name(&self) -> &'static str {
        "PcaTriage"
    }

    fn patterns(&self) -> &[&'static str] {
        &["PcaAppLaunchDic.txt", "PcaGeneralDb*.txt"]
    }

    /// Non-empty, and the first record parses. A zero-byte `PcaGeneralDb1.txt`
    /// is normal (PCA rotates between 0 and 1) and is unsupported, not corrupt.
    fn validate_legacy(&self, path: &Path) -> bool {
        let Ok(bytes) = std::fs::read(path) else {
            return false;
        };
        if bytes.is_empty() {
            return false;
        }
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        if is_general_db(&name) {
            !parse_general_db(&decode_general_db(&bytes)).is_empty()
        } else {
            !parse_app_launch(&String::from_utf8_lossy(&bytes)).is_empty()
        }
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
        let bytes = std::fs::read(path).map_err(|e| TriageError::Artifact {
            path: path.to_path_buf(),
            message: e.to_string(),
        })?;
        let source = path.display().to_string();
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        let mut n = 0u64;
        if is_general_db(&name) {
            for mut record in parse_general_db(&decode_general_db(&bytes)) {
                record.source_file = source.clone();
                out.write("general_db", &record)?;
                n += 1;
            }
        } else {
            for (entry_path, last_run) in parse_app_launch(&String::from_utf8_lossy(&bytes)) {
                out.write(
                    "app_launch",
                    &AppLaunchRecord {
                        path: entry_path,
                        last_run,
                        source_file: source.clone(),
                    },
                )?;
                n += 1;
            }
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pca_time_is_utc_with_milliseconds() {
        assert_eq!(
            parse_pca_time("2026-02-08 14:41:02.756").to_string(),
            "2026-02-08T14:41:02.7560000Z"
        );
        assert_eq!(parse_pca_time("not a time").to_string(), "");
        assert_eq!(parse_pca_time("").to_string(), "");
    }

    #[test]
    fn app_launch_lines_split_on_the_last_pipe() {
        let text = "C:\\Program Files\\A|B\\a.exe|2025-02-02 21:32:41.860\r\nbroken line\r\n\r\n";
        let rows = parse_app_launch(text);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].0, "C:\\Program Files\\A|B\\a.exe");
        assert_eq!(rows[0].1.to_string(), "2025-02-02T21:32:41.8600000Z");
    }

    #[test]
    fn app_launch_leading_bom_is_not_part_of_the_first_path() {
        let text = "\u{feff}C:\\Tools\\a.exe|2025-02-02 21:32:41.860\r\nC:\\b.exe|2025-02-03 01:00:00.000\r\n";
        let rows = parse_app_launch(text);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].0, "C:\\Tools\\a.exe");
        assert_eq!(rows[1].0, "C:\\b.exe");
    }

    #[test]
    fn general_db_records_need_eight_fields() {
        let line = "2026-02-08 14:41:02.756|3|\\mimikatz_trunk\\x64\\mimikatz.exe|mimikatz|gentilkiwi (benjamin delpy)|2.2.0.0|0006474843b18c8fcb1dda3a11ea33af7ed000000904|PCA resolve is called, resolver name: DetectorShim_KernelDriver, result: 0";
        let rows = parse_general_db(&format!("{line}\nshort|line\n"));
        assert_eq!(rows.len(), 1);
        let r = &rows[0];
        assert_eq!(r.run_status, Some(3));
        assert_eq!(r.path, "\\mimikatz_trunk\\x64\\mimikatz.exe");
        assert_eq!(r.program_id, "0006474843b18c8fcb1dda3a11ea33af7ed000000904");
        assert!(r.exit_message.starts_with("PCA resolve is called"));
    }

    #[test]
    fn general_db_decodes_utf16le_without_bom() {
        let text = "2026-02-08 14:41:02.756|0|\\a.exe|d|v|1.0|id|msg\n";
        let bytes: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(decode_general_db(&bytes), text);
    }

    /// An unparseable or overflowing `RunStatus` must come back as an absent
    /// value (blank in the CSV), never silently coerced to `0` -- `0` is
    /// itself a real PCA status code, so `unwrap_or_default()` would make a
    /// garbled field indistinguishable from a genuine zero.
    #[test]
    fn run_status_is_blank_when_unparseable() {
        let record_with = |status: &str| {
            parse_general_db(&format!("2026-01-01 00:00:00.000|{status}|p|d|v|f|id|m\n")).remove(0)
        };
        assert_eq!(record_with("junk").run_status, None);
        assert_eq!(record_with("99999999999999999999999999").run_status, None);
        assert_eq!(record_with("3").run_status, Some(3));
    }

    /// `23:59:60` (a leap second) is a real, parseable time in chrono's
    /// representation, but its fractional second is stored in the
    /// 1_000_000_000..2_000_000_000 range -- rendering it through the
    /// suite's fixed 7-digit tick format would silently emit an 8-digit
    /// fraction (`...T23:59:60.15000000Z`), corrupting the suite-wide
    /// ISO-8601 output contract. Absent is correct; a malformed timestamp is
    /// not.
    #[test]
    fn leap_second_time_is_absent_not_malformed() {
        assert_eq!(parse_pca_time("2026-06-30 23:59:60.500").to_string(), "");
    }
}
