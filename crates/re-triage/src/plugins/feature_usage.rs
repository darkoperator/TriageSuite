//! Port of RegistryPlugin.FeatureUsage 2026.10 (FeatureUsage.cs +
//! ValuesOut.cs): taskbar launch, switch, jump-view and badge counts per app.
//!
//! Fires on NTUSER.DAT at `Software\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage`.
//! DFIRBatch names the subkeys (`…\FeatureUsage\AppLaunch`) rather than this
//! key, so under that profile the plugin never activates, in RECmd as here.
//!
//! Detail-CSV columns (RECmd 2026.10, measured):
//!   KeyPath, BatchKeyPath, ValueName, BatchValueName, Count
//! where `KeyPath` is the subkey's name and `BatchKeyPath` its path.
//!
//! Batch row (ValuesOut):
//!   ValueName  = "Multiple"
//!   ValueData1 = "KeyPath: {subkey name}"
//!   ValueData2 = "ValueName: {name}"
//!   ValueData3 = "Count: {ValueData}"
//!
//! `ProcessKey`: every value of every subkey is one row, in order. Values on
//! the key itself are ignored. Nothing in the walk can throw.

use notatin::cell_key_node::CellKeyNode;
use triage_registry::hive::Hive;
use triage_registry::plugin::{PluginRow, PluginValue, RegistryPlugin};

use super::key_snapshot::{snapshot, KeySnapshot};

pub struct FeatureUsage;

/// FeatureUsage's rows for one `FeatureUsage` key, snapshotted to depth 1.
pub fn rows(key: &KeySnapshot) -> Vec<PluginRow> {
    key.subkeys
        .iter()
        .flat_map(|sub| {
            sub.values.iter().map(move |v| PluginRow {
                batch_value_name: "Multiple".to_owned(),
                batch_value_data1: format!("KeyPath: {}", sub.name),
                batch_value_data2: format!("ValueName: {}", v.name),
                batch_value_data3: format!("Count: {}", v.value_data),
                detail_columns: vec![
                    ("KeyPath".to_owned(), sub.name.clone()),
                    ("BatchKeyPath".to_owned(), sub.path.clone()),
                    ("ValueName".to_owned(), v.name.clone()),
                    ("BatchValueName".to_owned(), "Multiple".to_owned()),
                    ("Count".to_owned(), v.value_data.clone()),
                ],
            })
        })
        .collect()
}

impl RegistryPlugin for FeatureUsage {
    fn plugin_name(&self) -> &'static str {
        "FeatureUsage"
    }

    fn key_paths(&self) -> &[&'static str] {
        &[r"Software\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage"]
    }

    fn process_with_hive(
        &self,
        key: &mut CellKeyNode,
        _values: &[PluginValue],
        hive: &mut Hive,
    ) -> Vec<PluginRow> {
        rows(&snapshot(hive, key, 1))
    }
}

#[cfg(test)]
mod tests {
    use super::super::key_snapshot::{binary, dword, node, qword, sz};
    use super::*;

    const PATH: &str = r"ROOT\Software\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage";

    #[test]
    fn feature_usage_one_row_per_subkey_value() {
        // The `edge` synthetic hive's shape.
        let sw = format!(r"{PATH}\AppSwitched");
        let k = node(
            PATH,
            "FeatureUsage",
            vec![dword("TopLevel", 9)],
            vec![
                node(
                    &sw,
                    "AppSwitched",
                    vec![sz("S1", "text"), binary("B1", &[1, 2]), qword("Q1", 5)],
                    Vec::new(),
                ),
                node(&format!(r"{PATH}\Empty"), "Empty", Vec::new(), Vec::new()),
            ],
        );
        let r = rows(&k);
        let batch: Vec<(&str, &str, &str, &str)> = r
            .iter()
            .map(|r| {
                (
                    r.batch_value_name.as_str(),
                    r.batch_value_data1.as_str(),
                    r.batch_value_data2.as_str(),
                    r.batch_value_data3.as_str(),
                )
            })
            .collect();
        assert_eq!(
            batch,
            [
                (
                    "Multiple",
                    "KeyPath: AppSwitched",
                    "ValueName: S1",
                    "Count: text"
                ),
                (
                    "Multiple",
                    "KeyPath: AppSwitched",
                    "ValueName: B1",
                    "Count: 01-02"
                ),
                (
                    "Multiple",
                    "KeyPath: AppSwitched",
                    "ValueName: Q1",
                    "Count: 5"
                ),
            ]
        );
        let detail: Vec<(&str, &str)> = r[1]
            .detail_columns
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        assert_eq!(
            detail,
            [
                ("KeyPath", "AppSwitched"),
                ("BatchKeyPath", sw.as_str()),
                ("ValueName", "B1"),
                ("BatchValueName", "Multiple"),
                ("Count", "01-02"),
            ]
        );
    }

    #[test]
    fn feature_usage_key_without_subkeys_yields_nothing() {
        let k = node(PATH, "FeatureUsage", vec![dword("TopLevel", 9)], Vec::new());
        assert!(rows(&k).is_empty());
    }
}
