use crate::sniff::SourceKind;

#[derive(Debug, Clone)]
pub struct Candidate {
    pub source_tool: &'static str,
    pub source_dataset: &'static str,
    pub evidence_path: String,
    pub basename: String,
    pub sha1: Option<String>,
    pub evidence_timestamp: String,
    pub source_file: String,
}

fn basename_of(path: &str) -> String {
    let start = path.rfind(['\\', '/']).map_or(0, |i| i + 1);
    path[start..].to_ascii_lowercase()
}

pub fn from_record(
    kind: SourceKind,
    row: &csv::StringRecord,
    source_file: &str,
) -> Option<Candidate> {
    let get = |i: usize| row.get(i).map(str::to_string).unwrap_or_default();
    match kind {
        SourceKind::AmcacheFileEntries => {
            // 21 columns before AmcacheParser 2026.10; 2026.10 (and
            // AmcacheTriage) append six. The fields read here do not move.
            if row.len() != 21 && row.len() != 27 {
                return None;
            }
            let full_path = get(5);
            let sha1 = get(3);
            Some(Candidate {
                source_tool: "AmcacheTriage",
                // AmcacheTriage routes both its Associated and Unassociated
                // file-entry datasets through the identical schema, so a row's
                // content cannot tell us which of the two files it came from.
                source_dataset: "FileEntries",
                basename: basename_of(&full_path),
                sha1: (!sha1.is_empty()).then(|| sha1.to_ascii_lowercase()),
                evidence_timestamp: get(2),
                evidence_path: full_path,
                source_file: source_file.to_string(),
            })
        }
        SourceKind::AmcacheDriverBinaries => {
            if row.len() != 20 {
                return None;
            }
            let driver_name = get(4);
            let driver_id = get(10);
            Some(Candidate {
                source_tool: "AmcacheTriage",
                source_dataset: "DriverBinaries",
                basename: basename_of(&driver_name),
                sha1: (!driver_id.is_empty()).then(|| driver_id.to_ascii_lowercase()),
                evidence_timestamp: get(3),
                evidence_path: driver_name,
                source_file: source_file.to_string(),
            })
        }
        SourceKind::AppCompatCache => {
            // 7 columns before AppCompatCacheParser 2026.10; 2026.10 (and
            // AppCompatTriage) append FromSlack. Path and time do not move.
            if row.len() != 7 && row.len() != 8 {
                return None;
            }
            let path = get(2);
            Some(Candidate {
                source_tool: "AppCompatTriage",
                source_dataset: "AppCompatCache",
                basename: basename_of(&path),
                sha1: None,
                evidence_timestamp: get(3),
                evidence_path: path,
                source_file: source_file.to_string(),
            })
        }
        SourceKind::Mft => {
            // 34 columns from MFTriage before 2026.10; MFTriage 2026.10 (and
            // MFTECmd 2026.10.3+) append ParseErrors. FileName and
            // Created0x10 do not move.
            if row.len() != 34 && row.len() != 35 {
                return None;
            }
            let file_name = get(6);
            Some(Candidate {
                source_tool: "MFTriage",
                source_dataset: "$MFT",
                basename: basename_of(&file_name),
                sha1: None,
                evidence_timestamp: get(19), // Created0x10
                evidence_path: file_name,
                source_file: source_file.to_string(),
            })
        }
        SourceKind::Prefetch => {
            // 27 columns before PECmd 2026.10; 2026.10 (and PETriage) insert
            // FullPath and PathValidated after ExecutableName, moving LastRun.
            let last_run = match row.len() {
                27 => 10,
                29 => 12,
                _ => return None,
            };
            let exe = get(5);
            Some(Candidate {
                source_tool: "PETriage",
                source_dataset: "Prefetch",
                basename: basename_of(&exe),
                sha1: None,
                evidence_timestamp: get(last_run), // LastRun
                evidence_path: exe,
                source_file: source_file.to_string(),
            })
        }
        SourceKind::RecycleBin => {
            // 5 columns before RBCmd 2026.10; 2026.10 (and RBTriage) append
            // Removed. FileName and DeletedOn do not move.
            if row.len() != 5 && row.len() != 6 {
                return None;
            }
            let file_name = get(2);
            Some(Candidate {
                source_tool: "RBTriage",
                source_dataset: "RecycleBin",
                basename: basename_of(&file_name),
                sha1: None,
                evidence_timestamp: get(4), // DeletedOn
                evidence_path: file_name,
                source_file: source_file.to_string(),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use csv::StringRecord;

    fn record(fields: &[&str]) -> StringRecord {
        StringRecord::from(fields.to_vec())
    }

    #[test]
    fn mft_34_and_35_columns_both_become_candidates() {
        // MFTriage before 2026.10 (34 columns), and MFTriage 2026.10 /
        // MFTECmd 2026.10.3+ with ParseErrors appended (35). FileName and
        // Created0x10 do not move.
        let mut fields = vec![""; 34];
        fields[6] = "KiTTY.exe";
        fields[19] = "2024-07-07 01:02:03.0000000";
        for len in [34, 35] {
            fields.resize(len, "");
            let c = from_record(SourceKind::Mft, &record(&fields), "mft.csv")
                .unwrap_or_else(|| panic!("no candidate from {len} columns"));
            assert_eq!(c.source_tool, "MFTriage");
            assert_eq!(c.basename, "kitty.exe");
            assert_eq!(c.evidence_timestamp, fields[19]);
        }
        fields.resize(36, "");
        assert!(from_record(SourceKind::Mft, &record(&fields), "mft.csv").is_none());
    }

    #[test]
    fn amcache_file_entries_extracts_hash_and_basename() {
        let row = record(&[
            "Unassociated",
            "prog-1",
            "2024-01-01T00:00:00.0000000Z",
            "B9C3F4DCC7463CBEC84B808D880194BBC304CCD0",
            "False",
            r"C:\Windows\System32\drivers\nvflash.sys",
            "nvflash.sys",
            ".sys",
            "",
            "",
            "1024",
            "",
            "",
            "",
            "",
            "False",
            "",
            "",
            "0",
            "",
            "",
        ]);
        let c = from_record(SourceKind::AmcacheFileEntries, &row, "amcache.csv").unwrap();
        assert_eq!(c.source_tool, "AmcacheTriage");
        assert_eq!(c.source_dataset, "FileEntries");
        assert_eq!(c.basename, "nvflash.sys");
        assert_eq!(
            c.sha1.as_deref(),
            Some("b9c3f4dcc7463cbec84b808d880194bbc304ccd0")
        );
        assert_eq!(c.evidence_timestamp, "2024-01-01T00:00:00.0000000Z");
    }

    #[test]
    fn appcompat_cache_has_no_hash() {
        let row = record(&[
            "1",
            "0",
            r"C:\Windows\System32\kitty.exe",
            "2024-01-01T00:00:00.0000000Z",
            "Yes",
            "False",
            r"C:\triage\SYSTEM",
        ]);
        let c = from_record(SourceKind::AppCompatCache, &row, "appcompat.csv").unwrap();
        assert_eq!(c.source_tool, "AppCompatTriage");
        assert_eq!(c.basename, "kitty.exe");
        assert_eq!(c.sha1, None);
    }

    #[test]
    fn short_row_returns_none() {
        let row = record(&["only", "two"]);
        assert!(from_record(SourceKind::AppCompatCache, &row, "x.csv").is_none());
    }

    /// DriverBinaries: 20 columns; DriverName is col 4, DriverLastWriteTime col
    /// 3, DriverId col 10 (used as the SHA-1-shaped hash field).
    #[test]
    fn amcache_driver_binaries_extracts_name_id_and_timestamp() {
        let row = record(&[
            "Root\\InventoryDriverBinary\\nvflash.sys",
            "2024-02-02T00:00:00.0000000Z",
            "2023-01-01T00:00:00.0000000Z",
            "2024-03-03T00:00:00.0000000Z",
            r"C:\Windows\System32\drivers\NVFLASH.SYS",
            "False",
            "True",
            "True",
            "0x12345",
            "NVIDIA",
            "B9C3F4DCC7463CBEC84B808D880194BBC304CCD0",
            "strongname",
            "kernel",
            "1.0.0.0",
            "4096",
            "oem1.inf",
            "NVIDIA Driver",
            "1.0",
            "nvflash",
            "1.11",
        ]);
        assert_eq!(row.len(), 20);
        let c = from_record(SourceKind::AmcacheDriverBinaries, &row, "drivebinaries.csv").unwrap();
        assert_eq!(c.source_tool, "AmcacheTriage");
        assert_eq!(c.source_dataset, "DriverBinaries");
        assert_eq!(c.basename, "nvflash.sys");
        assert_eq!(
            c.sha1.as_deref(),
            Some("b9c3f4dcc7463cbec84b808d880194bbc304ccd0")
        );
        assert_eq!(c.evidence_timestamp, "2024-03-03T00:00:00.0000000Z");
        assert_eq!(c.evidence_path, r"C:\Windows\System32\drivers\NVFLASH.SYS");
        assert_eq!(c.source_file, "drivebinaries.csv");
    }

    /// $MFT: 34 columns; FileName is col 6, Created0x10 is col 19. No hash.
    #[test]
    fn mft_extracts_filename_and_created_timestamp() {
        let mut fields = vec![""; 34];
        fields[5] = r".\Windows\System32\drivers";
        fields[6] = "NvFlash.sys";
        fields[7] = ".sys";
        fields[19] = "2024-04-04T00:00:00.0000000Z";
        fields[20] = "2024-05-05T00:00:00.0000000Z"; // Created0x30 must be ignored
        fields[33] = r"C:\triage\$MFT";
        let row = record(&fields);
        assert_eq!(row.len(), 34);
        let c = from_record(SourceKind::Mft, &row, "mft.csv").unwrap();
        assert_eq!(c.source_tool, "MFTriage");
        assert_eq!(c.source_dataset, "$MFT");
        assert_eq!(c.basename, "nvflash.sys");
        assert_eq!(c.sha1, None);
        assert_eq!(c.evidence_timestamp, "2024-04-04T00:00:00.0000000Z");
        assert_eq!(c.evidence_path, "NvFlash.sys");
    }

    /// Prefetch: 27 columns; ExecutableName is col 5, LastRun col 10. No hash.
    #[test]
    fn prefetch_extracts_executable_and_last_run() {
        let mut fields = vec![""; 27];
        fields[1] = r"C:\Windows\Prefetch\KITTY.EXE-1A2B3C4D.pf";
        fields[5] = "KITTY.EXE";
        fields[6] = "1A2B3C4D"; // Prefetch "Hash" is a path hash, never a file hash
        fields[9] = "3";
        fields[10] = "2024-06-06T00:00:00.0000000Z";
        fields[11] = "2024-05-05T00:00:00.0000000Z"; // PreviousRun0 must be ignored
        let row = record(&fields);
        assert_eq!(row.len(), 27);
        let c = from_record(SourceKind::Prefetch, &row, "prefetch.csv").unwrap();
        assert_eq!(c.source_tool, "PETriage");
        assert_eq!(c.source_dataset, "Prefetch");
        assert_eq!(c.basename, "kitty.exe");
        assert_eq!(c.sha1, None);
        assert_eq!(c.evidence_timestamp, "2024-06-06T00:00:00.0000000Z");
        assert_eq!(c.evidence_path, "KITTY.EXE");
    }

    /// PECmd 2026.10 / PETriage: 29 columns, FullPath and PathValidated
    /// inserted after ExecutableName, so LastRun moves to col 12.
    #[test]
    fn prefetch_2026_10_layout_extracts_executable_and_last_run() {
        let mut fields = vec![""; 29];
        fields[5] = "KITTY.EXE";
        fields[6] = r"\VOLUME{v}\TOOLS\KITTY.EXE";
        fields[7] = "True";
        fields[8] = "1A2B3C4D";
        fields[12] = "2024-06-06T00:00:00.0000000Z";
        fields[13] = "2024-05-05T00:00:00.0000000Z"; // PreviousRun0 must be ignored
        let c = from_record(SourceKind::Prefetch, &record(&fields), "prefetch.csv").unwrap();
        assert_eq!(c.basename, "kitty.exe");
        assert_eq!(c.evidence_timestamp, "2024-06-06T00:00:00.0000000Z");
        assert_eq!(c.evidence_path, "KITTY.EXE");
    }

    /// AppCompatCacheParser 2026.10 / AppCompatTriage append FromSlack (col 7).
    #[test]
    fn appcompat_2026_10_layout_extracts_path_and_time() {
        let row = record(&[
            "1",
            "0",
            r"C:\Users\Public\kitty.exe",
            "2024-07-07T00:00:00.0000000Z",
            "No",
            "False",
            "SYSTEM",
            "False",
        ]);
        let c = from_record(SourceKind::AppCompatCache, &row, "acc.csv").unwrap();
        assert_eq!(c.basename, "kitty.exe");
        assert_eq!(c.evidence_timestamp, "2024-07-07T00:00:00.0000000Z");
    }

    /// Recycle Bin: 5 columns; FileName is col 2, DeletedOn col 4. No hash.
    #[test]
    fn recycle_bin_extracts_filename_and_deleted_on() {
        let row = record(&[
            r"C:\$Recycle.Bin\S-1-5-21-1\$I8Q2K3L.exe",
            "$I",
            r"C:\Users\alice\Downloads\KiTTY.exe",
            "1024",
            "2024-07-07T00:00:00.0000000Z",
        ]);
        assert_eq!(row.len(), 5);
        let c = from_record(SourceKind::RecycleBin, &row, "recyclebin.csv").unwrap();
        assert_eq!(c.source_tool, "RBTriage");
        assert_eq!(c.source_dataset, "RecycleBin");
        assert_eq!(c.basename, "kitty.exe");
        assert_eq!(c.sha1, None);
        assert_eq!(c.evidence_timestamp, "2024-07-07T00:00:00.0000000Z");
        assert_eq!(c.evidence_path, r"C:\Users\alice\Downloads\KiTTY.exe");
    }

    /// AmcacheParser before 2026.10 writes 21 file-entry columns; 2026.10 and
    /// AmcacheTriage append six. The fields LolTriage reads do not move.
    #[test]
    fn file_entries_21_and_27_columns_both_become_candidates() {
        let mut row21: Vec<&str> = vec![""; 21];
        row21[2] = "2025-01-01 00:00:00";
        row21[3] = "ABCDEF";
        row21[5] = r"c:\tools\kitty.exe";
        let mut row27 = row21.clone();
        row27.extend(["kitty.exe", "simon tatham", "", "kitty.exe|1a2b", "", ""]);
        for row in [row21, row27] {
            let rec = record(&row);
            let c = from_record(SourceKind::AmcacheFileEntries, &rec, "fe.csv")
                .unwrap_or_else(|| panic!("no candidate from a {}-column row", row.len()));
            assert_eq!(c.basename, "kitty.exe");
            assert_eq!(c.sha1.as_deref(), Some("abcdef"));
        }
    }

    /// Every kind rejects a row whose column count does not match its schema.
    #[test]
    fn wrong_column_count_returns_none_for_every_kind() {
        for kind in [
            SourceKind::AmcacheFileEntries,
            SourceKind::AmcacheDriverBinaries,
            SourceKind::AppCompatCache,
            SourceKind::Mft,
            SourceKind::Prefetch,
            SourceKind::RecycleBin,
        ] {
            let row = record(&["a", "b", "c"]);
            assert!(
                from_record(kind, &row, "x.csv").is_none(),
                "{kind:?} accepted a 3-column row"
            );
        }
    }

    #[test]
    fn basename_of_handles_bare_names_and_both_separators() {
        assert_eq!(basename_of("NVFLASH.SYS"), "nvflash.sys");
        assert_eq!(basename_of(r"C:\Windows\nvflash.sys"), "nvflash.sys");
        assert_eq!(basename_of("/usr/local/KiTTY.exe"), "kitty.exe");
        assert_eq!(basename_of(""), "");
        assert_eq!(basename_of(r"C:\Windows\"), "");
    }
}
