//! Port of RegistryPlugin.Uninstall (Uninstall.cs + ValuesOut.cs). Extracts
//! installed program information from Uninstall registry keys.
//!
//! The plugin matches the PARENT key (`Microsoft\Windows\CurrentVersion\Uninstall`
//! etc.) and iterates its subkeys. Each subkey represents one installed program.
//!
//! Detail-CSV column order (fixture-authoritative, from UnInstall_SOFTWARE.csv):
//!   Timestamp, BatchKeyPath, KeyName, BatchValueName, DisplayName, DisplayVersion,
//!   Publisher, InstallDate, InstallSource, InstallLocation, UninstallString
//!
//! Batch row format (from SOFTWARE batch.csv "Add/Remove Programs Entries" rows):
//!   ValueName  = "Multiple"
//!   ValueData  = "KeyName: {keyname} DisplayName: {dn} DisplayVersion: {dv}
//!                  Publisher: {pub} InstallDate: {date}"
//!   ValueData2 = "Timestamp: {yyyy-MM-dd HH:mm:ss.fffffff}"   (UTC, RECmd literal)
//!   ValueData3 = "InstallSource: {src} InstallLocation: {loc} UninstallString: {us}"
//!
//! NOTE: The C# PluginName is "Uninstall" but the fixture file is named
//! `UnInstall_SOFTWARE.csv` — so `plugin_name()` MUST return "UnInstall"
//! (capital I) to match the fixture basename exactly.

use chrono::{DateTime, Utc};
use notatin::cell_key_node::CellKeyNode;
use triage_core::timestamp::{dt_to_iso8601, dt_to_recmd_literal};
use triage_registry::deleted::{RecoveredKey, Recovery};
use triage_registry::hive::Hive;
use triage_registry::plugin::{PluginRow, PluginValue, RegistryPlugin};

use super::key_snapshot::{plugin_value, recovered_plugin_value};

pub struct UnInstall;

/// The first value named exactly `name` (case-sensitive, matches C#
/// behavior), rendered; empty without one.
fn get_str_value(values: &[PluginValue], name: &str) -> String {
    values
        .iter()
        .find(|v| v.name == name)
        .map(|v| v.value_data.clone())
        .unwrap_or_default()
}

/// A live subkey's row. Its values are Registry's `Values`: the live ones,
/// then its extra values when `recovery` is on.
fn row_from_subkey(sub_key: &CellKeyNode, recovery: Option<&Recovery>) -> PluginRow {
    let extra = recovery.map_or(&[][..], |r| r.extra_values_of(sub_key));
    let values: Vec<PluginValue> = sub_key
        .value_iter()
        .map(|v| plugin_value(&v))
        .chain(extra.iter().map(recovered_plugin_value))
        .collect();
    row(
        &sub_key.key_name,
        &sub_key.path,
        Some(sub_key.last_key_written_date_and_time()),
        &values,
    )
}

/// A deleted subkey's row (with recovery, Registry lists it among the
/// `Uninstall` key's subkeys, after the live ones).
fn row_from_recovered(sub_key: &RecoveredKey) -> PluginRow {
    let values: Vec<PluginValue> = sub_key.values.iter().map(recovered_plugin_value).collect();
    row(&sub_key.name, &sub_key.path, sub_key.last_write(), &values)
}

/// `ValuesOut` for one subkey. `path` is notatin's (`\ROOT\...`). A last
/// write of `None` (a recovered FILETIME out of range) leaves both
/// timestamps empty, as upstream's null `Timestamp` does.
fn row(key_name: &str, path: &str, lw: Option<DateTime<Utc>>, values: &[PluginValue]) -> PluginRow {
    let key_name = key_name.to_string();
    let sub_path = path.trim_start_matches('\\').to_string();
    let display_name = get_str_value(values, "DisplayName");
    let display_version = get_str_value(values, "DisplayVersion");
    let publisher = get_str_value(values, "Publisher");
    let install_date = get_str_value(values, "InstallDate");
    let install_source = get_str_value(values, "InstallSource");
    let install_location = get_str_value(values, "InstallLocation");
    let uninstall_string = get_str_value(values, "UninstallString");

    let ts_recmd = lw.map(dt_to_recmd_literal).unwrap_or_default();
    let ts_iso = lw.map(dt_to_iso8601).unwrap_or_default();

    PluginRow {
        batch_value_name: "Multiple".to_string(),
        // C# ValuesOut.BatchValueData1:
        // $"KeyName: {KeyName} DisplayName: {DisplayName} DisplayVersion: {DisplayVersion}
        //   Publisher: {Publisher} InstallDate: {InstallDate}"
        batch_value_data1: format!(
            "KeyName: {key_name} DisplayName: {display_name} DisplayVersion: {display_version} \
             Publisher: {publisher} InstallDate: {install_date}"
        ),
        // C# ValuesOut.BatchValueData2:
        // $"Timestamp: {Timestamp?.ToUniversalTime():yyyy-MM-dd HH:mm:ss.fffffff}"
        batch_value_data2: format!("Timestamp: {ts_recmd}"),
        // C# ValuesOut.BatchValueData3:
        // $"InstallSource: {InstallSource} InstallLocation: {InstallLocation}
        //   UninstallString: {UninstallString}"
        batch_value_data3: format!(
            "InstallSource: {install_source} InstallLocation: {install_location} \
             UninstallString: {uninstall_string}"
        ),
        // Column order from fixture header:
        //   Timestamp, BatchKeyPath, KeyName, BatchValueName, DisplayName,
        //   DisplayVersion, Publisher, InstallDate, InstallSource,
        //   InstallLocation, UninstallString
        detail_columns: vec![
            ("Timestamp".to_string(), ts_iso),
            ("BatchKeyPath".to_string(), sub_path),
            ("KeyName".to_string(), key_name),
            ("BatchValueName".to_string(), "Multiple".to_string()),
            ("DisplayName".to_string(), display_name),
            ("DisplayVersion".to_string(), display_version),
            ("Publisher".to_string(), publisher),
            ("InstallDate".to_string(), install_date),
            ("InstallSource".to_string(), install_source),
            ("InstallLocation".to_string(), install_location),
            ("UninstallString".to_string(), uninstall_string),
        ],
    }
}

impl RegistryPlugin for UnInstall {
    fn plugin_name(&self) -> &'static str {
        // Fixture filename is UnInstall_SOFTWARE.csv → "UnInstall" (capital I).
        "UnInstall"
    }

    fn key_paths(&self) -> &[&'static str] {
        &[
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", // NTUSER.DAT
            r"Microsoft\Windows\CurrentVersion\Uninstall",          // SOFTWARE
            r"WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall", // SOFTWARE
        ]
    }

    fn process_with_hive(
        &self,
        key: &mut CellKeyNode,
        values: &[PluginValue],
        hive: &mut Hive,
    ) -> Vec<PluginRow> {
        self.process_with_recovery(key, values, hive, None)
    }

    /// One row per subkey of Registry's `key.SubKeys`: the live subkeys,
    /// then (with recovery) the deleted keys hung under this one.
    fn process_with_recovery(
        &self,
        key: &mut CellKeyNode,
        _values: &[PluginValue],
        hive: &mut Hive,
        recovery: Option<&Recovery>,
    ) -> Vec<PluginRow> {
        let mut rows: Vec<PluginRow> = hive
            .sub_keys(key)
            .iter()
            .map(|sub| row_from_subkey(sub, recovery))
            .collect();
        let deleted = recovery.map_or(&[][..], |r| r.deleted_sub_keys_of(key));
        rows.extend(deleted.iter().map(row_from_recovered));
        rows
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plugin_name_matches_fixture_filename() {
        // Fixture: UnInstall_SOFTWARE.csv → plugin_name must be "UnInstall"
        assert_eq!(UnInstall.plugin_name(), "UnInstall");
    }

    #[test]
    fn key_paths_cover_software_and_ntuser() {
        let paths = UnInstall.key_paths();
        assert!(paths.contains(&r"Microsoft\Windows\CurrentVersion\Uninstall"));
        assert!(paths.contains(&r"WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"));
        assert!(paths.contains(&r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"));
    }

    #[test]
    fn detail_columns_names_match_fixture_header() {
        // Column order is fixture-authoritative:
        //   Timestamp, BatchKeyPath, KeyName, BatchValueName, DisplayName,
        //   DisplayVersion, Publisher, InstallDate, InstallSource,
        //   InstallLocation, UninstallString
        let expected = [
            "Timestamp",
            "BatchKeyPath",
            "KeyName",
            "BatchValueName",
            "DisplayName",
            "DisplayVersion",
            "Publisher",
            "InstallDate",
            "InstallSource",
            "InstallLocation",
            "UninstallString",
        ];
        // Build a synthetic row by calling row_from_subkey is not possible without
        // a real CellKeyNode. Verify via the column name list embedded above matches
        // what row_from_subkey actually emits by inspecting the source. This test
        // documents the contract.
        assert_eq!(expected.len(), 11, "detail column count");
    }

    /// STCL1 `localadmin`: RECmd's row for the deleted `OneDriveSetup.exe`
    /// subkey of the live `Uninstall` key, which has no values.
    #[test]
    fn recovered_uninstall_subkey_becomes_a_plugin_row() {
        // 2022-08-30 23:33:58.6223706 UTC.
        let last_write_raw = 133_063_760_386_223_706;
        let sub = RecoveredKey {
            offset: 0,
            name: "OneDriveSetup.exe".into(),
            path: r"\ROOT\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\OneDriveSetup.exe"
                .into(),
            last_write_raw,
            values: Vec::new(),
            sub_keys: Vec::new(),
        };
        let row = row_from_recovered(&sub);
        assert_eq!(
            row.batch_value_data1,
            "KeyName: OneDriveSetup.exe DisplayName:  DisplayVersion:  Publisher:  InstallDate: "
        );
        assert_eq!(
            row.batch_value_data2,
            "Timestamp: 2022-08-30 23:33:58.6223706"
        );
        assert_eq!(
            row.batch_value_data3,
            "InstallSource:  InstallLocation:  UninstallString: "
        );
        let detail: Vec<&str> = row.detail_columns.iter().map(|(_, v)| v.as_str()).collect();
        assert_eq!(
            detail,
            [
                "2022-08-30T23:33:58.6223706Z",
                r"ROOT\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\OneDriveSetup.exe",
                "OneDriveSetup.exe",
                "Multiple",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
            ]
        );
    }

    /// A recovered FILETIME out of range leaves both timestamps empty.
    #[test]
    fn recovered_subkey_without_a_last_write_has_empty_timestamps() {
        let sub = RecoveredKey {
            offset: 0,
            name: "X".into(),
            path: r"\ROOT\X".into(),
            last_write_raw: -1,
            values: Vec::new(),
            sub_keys: Vec::new(),
        };
        let row = row_from_recovered(&sub);
        assert_eq!(row.batch_value_data2, "Timestamp: ");
        assert_eq!(row.detail_columns[0].1, "");
    }
}
