//! Ports of the four RegistryPlugins 2026.10 7-Zip history plugins
//! (7-ZipCopyHistory, 7-ZipFolderHistory, 7-ZipPathHistory and 7-ZipHistory,
//! each `<Class>.cs` + `ValuesOut.cs`): paths the user copied to, browsed,
//! extracted to, and archives they created, from NTUSER.DAT.
//!
//! | Struct | Key | Value | Detail column | ValueData1 |
//! |---|---|---|---|---|
//! | [`SevenZipCopyHistory`] | `Software\7-Zip\FM` | `CopyHistory` | `CopyPath` | `Path: {p}` |
//! | [`SevenZipFolderHistory`] | `Software\7-Zip\FM` | `FolderHistory` | `FolderPath` | `Folder: {p}` |
//! | [`SevenZipPathHistory`] | `Software\7-Zip\Extraction` | `PathHistory` | `ExtractionPath` | `Path: {p}` |
//! | [`SevenZipArchiveHistory`] | `Software\7-Zip\Compression` | `ArcHistory` | `ArchiveName` | `Archive: {p}` |
//!
//! Each plugin declares a ValueName, so RECmd runs it only for a batch entry
//! naming that value (DFIRBatch has an `ArcHistory` entry and none for the
//! other three). The archive plugin's C# class is `SevenZip`, the name RECmd
//! gives its detail file.
//!
//! Detail-CSV columns (RECmd 2026.10, measured): `{column}, BatchKeyPath,
//! BatchValueName`. Batch row: ValueName = the value's name, ValueData1 as
//! above, ValueData2 = ValueData3 = `""`.
//!
//! `ProcessValues`: the first value named exactly the plugin's value
//! (ordinal) is decoded as `Encoding.Unicode.GetString(ValueDataRaw)` and
//! split on NUL; an entry that is empty after `Trim()` is skipped, the rest
//! are kept untrimmed, one row each. A REG_SZ value decodes its re-encoded
//! string, so bytes past its terminator are ignored (plan ruling). Nothing
//! here can fail.

use notatin::cell_key_node::CellKeyNode;
use triage_registry::hive::Hive;
use triage_registry::plugin::{PluginRow, PluginValue, RegistryPlugin};

use super::dotnet::utf16le_lossy;
use super::key_snapshot::{snapshot, KeySnapshot};

pub struct SevenZipCopyHistory;
pub struct SevenZipFolderHistory;
pub struct SevenZipPathHistory;
pub struct SevenZipArchiveHistory;

/// The history entries in one value's raw bytes: UTF-16LE split on NUL,
/// entries blank after trimming dropped, kept entries left untrimmed.
pub fn history_entries(raw: &[u8]) -> Vec<String> {
    utf16le_lossy(raw)
        .split('\0')
        .filter(|e| !e.trim().is_empty())
        .map(str::to_owned)
        .collect()
}

/// One plugin's rows for its key: `value_name` is the value it decodes,
/// `column` its detail column and `prefix` its ValueData1 label.
fn rows(key: &KeySnapshot, value_name: &str, column: &str, prefix: &str) -> Vec<PluginRow> {
    let Some(v) = key.value(value_name) else {
        return Vec::new();
    };
    history_entries(&v.raw)
        .into_iter()
        .map(|entry| PluginRow {
            batch_value_name: v.name.clone(),
            batch_value_data1: format!("{prefix}{entry}"),
            batch_value_data2: String::new(),
            batch_value_data3: String::new(),
            detail_columns: vec![
                (column.to_owned(), entry),
                ("BatchKeyPath".to_owned(), key.path.clone()),
                ("BatchValueName".to_owned(), v.name.clone()),
            ],
        })
        .collect()
}

/// One `RegistryPlugin` impl per history: name, key, value, column, prefix.
macro_rules! seven_zip_plugin {
    ($ty:ident, $name:literal, $key:literal, $value:literal, $column:literal, $prefix:literal) => {
        impl RegistryPlugin for $ty {
            fn plugin_name(&self) -> &'static str {
                $name
            }

            fn key_paths(&self) -> &[&'static str] {
                &[$key]
            }

            fn value_name(&self) -> Option<&'static str> {
                Some($value)
            }

            fn process_with_hive(
                &self,
                key: &mut CellKeyNode,
                _values: &[PluginValue],
                hive: &mut Hive,
            ) -> Vec<PluginRow> {
                rows(&snapshot(hive, key, 0), $value, $column, $prefix)
            }
        }
    };
}

seven_zip_plugin!(
    SevenZipCopyHistory,
    "7-Zip copy history",
    r"Software\7-Zip\FM",
    "CopyHistory",
    "CopyPath",
    "Path: "
);
seven_zip_plugin!(
    SevenZipFolderHistory,
    "7-Zip folder history",
    r"Software\7-Zip\FM",
    "FolderHistory",
    "FolderPath",
    "Folder: "
);
seven_zip_plugin!(
    SevenZipPathHistory,
    "7-Zip extraction path history",
    r"Software\7-Zip\Extraction",
    "PathHistory",
    "ExtractionPath",
    "Path: "
);
seven_zip_plugin!(
    SevenZipArchiveHistory,
    "7-Zip archive history",
    r"Software\7-Zip\Compression",
    "ArcHistory",
    "ArchiveName",
    "Archive: "
);

#[cfg(test)]
mod tests {
    use super::super::key_snapshot::{binary, node, sz};
    use super::super::{plugins_to_activate, registry};
    use super::*;

    const FM: &str = r"ROOT\Software\7-Zip\FM";

    /// `sz(s)` of `scripts/make-synthetic-hives.py`: UTF-16LE plus a NUL unit.
    fn utf16z(s: &str) -> Vec<u8> {
        sz("", s).raw
    }

    /// The `basic` NTUSER's `CopyHistory` bytes.
    fn basic_copy() -> Vec<u8> {
        [utf16z(r"C:\out"), utf16z(r"D:\x"), vec![0, 0]].concat()
    }

    /// The `edge` NTUSER's `CopyHistory` bytes: a blank entry, one with a
    /// leading space, and an odd trailing byte.
    fn edge_copy() -> Vec<u8> {
        [utf16z("  "), utf16z(" lead"), b"A\x00B".to_vec()].concat()
    }

    fn batch(r: &PluginRow) -> (&str, &str, &str, &str) {
        (
            &r.batch_value_name,
            &r.batch_value_data1,
            &r.batch_value_data2,
            &r.batch_value_data3,
        )
    }

    #[test]
    fn history_entries_split_and_skip_blank() {
        assert_eq!(history_entries(&basic_copy()), [r"C:\out", r"D:\x"]);
        assert_eq!(history_entries(&edge_copy()), [" lead", "A\u{FFFD}"]);
        assert!(history_entries(&[]).is_empty());
    }

    #[test]
    fn seven_zip_rows_shape() {
        let k = node(
            FM,
            "FM",
            vec![binary(
                "FolderHistory",
                &[utf16z(r"C:\Users\u\Downloads"), vec![0, 0]].concat(),
            )],
            Vec::new(),
        );
        let r = rows(&k, "FolderHistory", "FolderPath", "Folder: ");
        assert_eq!(r.len(), 1);
        assert_eq!(
            batch(&r[0]),
            ("FolderHistory", r"Folder: C:\Users\u\Downloads", "", "")
        );
        let detail: Vec<(&str, &str)> = r[0]
            .detail_columns
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        assert_eq!(
            detail,
            [
                ("FolderPath", r"C:\Users\u\Downloads"),
                ("BatchKeyPath", FM),
                ("BatchValueName", "FolderHistory"),
            ]
        );
    }

    #[test]
    fn seven_zip_folder_history_as_reg_sz() {
        let k = node(FM, "FM", vec![sz("FolderHistory", r"C:\as_sz")], Vec::new());
        let r = rows(&k, "FolderHistory", "FolderPath", "Folder: ");
        let got: Vec<&str> = r.iter().map(|r| r.batch_value_data1.as_str()).collect();
        assert_eq!(got, [r"Folder: C:\as_sz"]);
    }

    #[test]
    fn seven_zip_value_lookup_is_ordinal() {
        let k = node(
            FM,
            "FM",
            vec![binary("copyhistory", &basic_copy())],
            Vec::new(),
        );
        assert!(rows(&k, "CopyHistory", "CopyPath", "Path: ").is_empty());
    }

    #[test]
    fn fm_plugins_activate_only_for_their_value_name() {
        let plugins = registry();
        let names = |entry: Option<&str>| -> Vec<&'static str> {
            plugins_to_activate(&plugins, r"Software\7-Zip\FM", entry)
                .iter()
                .map(|p| p.plugin_name())
                .collect()
        };
        assert_eq!(names(Some("CopyHistory")), ["7-Zip copy history"]);
        assert!(names(None).is_empty());
    }
}
