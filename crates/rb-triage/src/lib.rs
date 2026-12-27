use serde::Serialize;
use std::io::Read;
use std::path::Path;
use triage_core::error::TriageError;
use triage_core::output::dataset::{DatasetSpec, DotNetBool, JsonFraming};
use triage_core::output::duckdb::types::{ColumnType, DatasetColumnTypes, SqlType, TimeSemantics};
use triage_core::output::router::OutputRouter;
use triage_core::timestamp::WinTimestamp;
use triage_core::tool::{Scope, Tool};

/// RBCmd CsvOut-compatible record (column names and order are the contract).
/// RBTriage adds JSON output using these same fields (spec section 6.4).
#[derive(Serialize)]
pub struct RecycleRecord {
    #[serde(rename = "SourceName")]
    pub source_name: String,
    #[serde(rename = "FileType")]
    pub file_type: String, // "$I" or "INFO2"
    #[serde(rename = "FileName")]
    pub file_name: String,
    #[serde(rename = "FileSize")]
    pub file_size: i64,
    #[serde(rename = "DeletedOn")]
    pub deleted_on: WinTimestamp,
    /// RBCmd 2026.10: an INFO2 record whose file has left the Recycle Bin
    /// (restored or emptied). Always False for `$I`.
    #[serde(rename = "Removed")]
    pub removed: DotNetBool,
}

pub const DATASETS: &[DatasetSpec] = &[DatasetSpec {
    id: "main",
    default_basename: "RBTriage_Output",
    framing: JsonFraming::Ndjson,
    csv_only: false,
    override_suffix: None,
}];

/// Declared SQL types for the DuckDB view layer. `SourceName`, `FileType`
/// and `FileName` are free text and stay undeclared.
pub const COLUMN_TYPES: &[DatasetColumnTypes] = &[DatasetColumnTypes {
    dataset_id: "main",
    columns: &[
        ColumnType {
            column: "FileSize",
            sql_type: SqlType::BigInt,
            time_semantics: None,
        },
        ColumnType {
            column: "DeletedOn",
            sql_type: SqlType::Timestamp,
            time_semantics: Some(TimeSemantics::Utc),
        },
    ],
}];

pub struct RbTool;

impl Default for RbTool {
    fn default() -> Self {
        RbTool
    }
}

impl Tool for RbTool {
    fn binary_name(&self) -> &'static str {
        "RBTriage"
    }

    /// $I records and legacy INFO2. validate() is the real content gate.
    fn patterns(&self) -> &[&'static str] {
        &["$I*", "INFO2"]
    }

    /// Content validation (spec 3.2, never extension-only): INFO2 = name +
    /// readable 4-byte header; $I = first i64 format field is 1 or 2.
    fn validate_legacy(&self, path: &Path) -> bool {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        let Ok(mut f) = std::fs::File::open(path) else {
            return false;
        };
        if name.eq_ignore_ascii_case("INFO2") {
            let mut head = [0u8; 4];
            return f.read_exact(&mut head).is_ok();
        }
        let mut head = [0u8; 8];
        if f.read_exact(&mut head).is_err() {
            return false;
        }
        matches!(i64::from_le_bytes(head), 1 | 2)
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

    /// User-specific: the Attributor already maps `$Recycle.Bin/<SID>/...` to
    /// Identity::User(<SID>) (M0). ProfileList SID->username resolution is
    /// deferred to M5 when the registry engine lands.
    fn scope(&self) -> Scope {
        Scope::UserSpecific
    }

    fn parse(&self, path: &Path, out: &mut OutputRouter) -> Result<u64, TriageError> {
        let raw = std::fs::read(path).map_err(|e| TriageError::Artifact {
            path: path.to_path_buf(),
            message: e.to_string(),
        })?;
        let source = path.display().to_string();
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        let mut n = 0u64;

        if name.eq_ignore_ascii_case("INFO2") {
            let entries =
                triage_recyclebin::info2::parse(&raw).map_err(|e| TriageError::Artifact {
                    path: path.to_path_buf(),
                    message: e.to_string(),
                })?;
            for e in entries {
                out.write(
                    "main",
                    &RecycleRecord {
                        source_name: source.clone(),
                        file_type: "INFO2".into(),
                        file_name: e.file_name,
                        file_size: e.file_size,
                        deleted_on: WinTimestamp::from_filetime(e.deleted_on),
                        removed: DotNetBool(e.removed),
                    },
                )?;
                n += 1;
            }
        } else {
            let e =
                triage_recyclebin::dollar_i::parse(&raw).map_err(|e| TriageError::Artifact {
                    path: path.to_path_buf(),
                    message: e.to_string(),
                })?;
            let deleted_on = WinTimestamp::from_filetime(e.deleted_on);
            let children = directory_files(path, &e.file_name);
            out.write(
                "main",
                &RecycleRecord {
                    source_name: source.clone(),
                    file_type: "$I".into(),
                    file_name: e.file_name,
                    file_size: e.file_size,
                    deleted_on,
                    removed: DotNetBool(false),
                },
            )?;
            n += 1;
            // A deleted folder: one more row per file under its $R directory,
            // with the $I's source and deletion time (RBCmd DisplayDollarI).
            for (file_name, file_size) in children {
                out.write(
                    "main",
                    &RecycleRecord {
                        source_name: source.clone(),
                        file_type: "$I".into(),
                        file_name,
                        file_size,
                        deleted_on,
                        removed: DotNetBool(false),
                    },
                )?;
                n += 1;
            }
        }
        Ok(n)
    }
}

/// The files of a deleted folder (RecycleBin DollarI.FindDirectoryFiles):
/// when `$IXXXXXX.ext` has a sibling `$RXXXXXX.ext` directory, every file
/// under it, recursively, as (`folder_name` + the relative path with `\`
/// separators, size). Empty for a deleted file or when the directory cannot
/// be read. Each directory's files come before its subdirectories', each in
/// name order (.NET's own order is the filesystem's).
pub fn directory_files(dollar_i: &Path, folder_name: &str) -> Vec<(String, i64)> {
    let Some(name) = dollar_i.file_name().and_then(|n| n.to_str()) else {
        return Vec::new();
    };
    let Some(rest) = name
        .get(..2)
        .filter(|p| p.eq_ignore_ascii_case("$I"))
        .and_then(|_| name.get(2..))
    else {
        return Vec::new();
    };
    let dollar_r = dollar_i.with_file_name(format!("$R{rest}"));
    if !dollar_r.is_dir() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut queue = std::collections::VecDeque::from([(dollar_r, folder_name.to_string())]);
    while let Some((dir, prefix)) = queue.pop_front() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut entries: Vec<_> = rd.filter_map(|e| e.ok()).collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let child = format!("{prefix}\\{}", e.file_name().to_string_lossy());
            let Ok(meta) = e.metadata() else { continue };
            if meta.is_dir() {
                queue.push_back((e.path(), child));
            } else {
                out.push((child, i64::try_from(meta.len()).unwrap_or(i64::MAX)));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use triage_core::output::dataset::CsvSink;

    #[test]
    fn csv_has_removed_after_deleted_on() {
        let mut buf = Vec::new();
        {
            let mut w = CsvSink::new(&mut buf);
            w.write(&RecycleRecord {
                source_name: "s".into(),
                file_type: "$I".into(),
                file_name: "f".into(),
                file_size: 1,
                deleted_on: WinTimestamp::none(),
                removed: DotNetBool(false),
            })
            .unwrap();
            w.finish().unwrap();
        }
        let text = String::from_utf8(buf).unwrap();
        let mut lines = text.lines();
        assert_eq!(
            lines.next().unwrap().trim_start_matches('\u{feff}'),
            "SourceName,FileType,FileName,FileSize,DeletedOn,Removed"
        );
        assert!(lines.next().unwrap().ends_with(",False"));
    }

    #[test]
    fn a_deleted_folder_lists_the_files_under_its_dollar_r_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let dollar_i = tmp.path().join("$IABC123");
        std::fs::write(&dollar_i, b"").unwrap();
        let dollar_r = tmp.path().join("$RABC123");
        std::fs::create_dir_all(dollar_r.join("sub")).unwrap();
        std::fs::write(dollar_r.join("sub").join("b.bin"), b"12345").unwrap();
        std::fs::write(dollar_r.join("a.txt"), b"123").unwrap();

        assert_eq!(
            directory_files(&dollar_i, r"C:\Users\x\Folder"),
            vec![
                (r"C:\Users\x\Folder\a.txt".to_string(), 3),
                (r"C:\Users\x\Folder\sub\b.bin".to_string(), 5),
            ]
        );
    }

    #[test]
    fn a_deleted_file_has_no_directory_files() {
        let tmp = tempfile::tempdir().unwrap();
        let dollar_i = tmp.path().join("$IABC123.txt");
        std::fs::write(&dollar_i, b"").unwrap();
        assert!(directory_files(&dollar_i, r"C:\a.txt").is_empty());
        std::fs::write(tmp.path().join("$RABC123.txt"), b"data").unwrap();
        assert!(directory_files(&dollar_i, r"C:\a.txt").is_empty());
    }
}
