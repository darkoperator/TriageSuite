//! Port of RegistryPlugin.DsrmAdminLogonBehaviour 2026.10
//! (DsrmAdminLogonBehaviour.cs + ValuesOut.cs): the Directory Services
//! Restore Mode administrator's logon behaviour on a domain controller. The
//! value is absent by default; 1 or 2 lets the DSRM account log on over the
//! network, a known persistence technique.
//!
//! Fires on SYSTEM at `ControlSet00*\Control\Lsa`, and (the plugin declares a
//! ValueName) only for a batch entry naming `DsrmAdminLogonBehavior`. A key
//! holding only the British `DsrmAdminLogonBehaviour` is therefore reported
//! by a default-dump entry, not by the plugin; once the plugin runs, it
//! reports both spellings.
//!
//! Detail-CSV columns (RECmd 2026.10, measured):
//!   ValueName, BatchKeyPath, ValueData, BatchValueName, LastWriteTime,
//!   PersistenceDetection
//!
//! Batch row (ValuesOut): ValueName = the value's own name,
//! ValueData1 = `Value: {ValueData}`,
//! ValueData2 = `Last write: {yyyy-MM-dd HH:mm:ss}` (the key's, no fraction),
//! ValueData3 = `Potential Persistence: DsrmAdminLogonBehavior value found
//! (1 or 2)` when `int.TryParse(ValueData)` gives 1 or 2, else
//! `DsrmAdminLogonBehavior value found`.
//!
//! `ProcessValues`: every value, in order, whose name equals either spelling
//! (`OrdinalIgnoreCase`) is one row. Nothing here can fail.

use notatin::cell_key_node::CellKeyNode;
use triage_core::timestamp::dt_to_iso8601;
use triage_registry::hive::Hive;
use triage_registry::plugin::{PluginRow, PluginValue, RegistryPlugin};

use super::dotnet::parse_i32;
use super::key_snapshot::{snapshot, KeySnapshot};

pub struct DsrmAdminLogonBehaviour;

/// The plugin's ValueName (US spelling) and the British one it also reports.
const NAMES: [&str; 2] = ["DsrmAdminLogonBehavior", "DsrmAdminLogonBehaviour"];

/// DsrmAdminLogonBehaviour's rows for one `Control\Lsa` key, snapshotted to
/// depth 0.
pub fn rows(key: &KeySnapshot) -> Vec<PluginRow> {
    let last_write_iso = dt_to_iso8601(key.last_write);
    let last_write_text = format!("Last write: {}", key.last_write.format("%Y-%m-%d %H:%M:%S"));
    key.values
        .iter()
        .filter(|v| NAMES.iter().any(|n| v.name.eq_ignore_ascii_case(n)))
        .map(|v| {
            let persistence = matches!(parse_i32(&v.value_data), Some(1 | 2));
            let data3 = if persistence {
                "Potential Persistence: DsrmAdminLogonBehavior value found (1 or 2)"
            } else {
                "DsrmAdminLogonBehavior value found"
            };
            PluginRow {
                batch_value_name: v.name.clone(),
                batch_value_data1: format!("Value: {}", v.value_data),
                batch_value_data2: last_write_text.clone(),
                batch_value_data3: data3.to_owned(),
                detail_columns: vec![
                    ("ValueName".to_owned(), v.name.clone()),
                    ("BatchKeyPath".to_owned(), key.path.clone()),
                    ("ValueData".to_owned(), v.value_data.clone()),
                    ("BatchValueName".to_owned(), v.name.clone()),
                    ("LastWriteTime".to_owned(), last_write_iso.clone()),
                    (
                        "PersistenceDetection".to_owned(),
                        if persistence { "True" } else { "False" }.to_owned(),
                    ),
                ],
            }
        })
        .collect()
}

impl RegistryPlugin for DsrmAdminLogonBehaviour {
    fn plugin_name(&self) -> &'static str {
        "DsrmAdminLogonBehaviour Value"
    }

    fn key_paths(&self) -> &[&'static str] {
        &[r"ControlSet00*\Control\Lsa"]
    }

    fn value_name(&self) -> Option<&'static str> {
        Some("DsrmAdminLogonBehavior")
    }

    fn process_with_hive(
        &self,
        key: &mut CellKeyNode,
        _values: &[PluginValue],
        hive: &mut Hive,
    ) -> Vec<PluginRow> {
        rows(&snapshot(hive, key, 0))
    }
}

#[cfg(test)]
mod tests {
    use super::super::key_snapshot::{dword, node, sz};
    use super::*;

    const LSA: &str = r"ROOT\ControlSet001\Control\Lsa";

    fn batch(r: &PluginRow) -> (&str, &str, &str, &str) {
        (
            &r.batch_value_name,
            &r.batch_value_data1,
            &r.batch_value_data2,
            &r.batch_value_data3,
        )
    }

    fn detail(r: &PluginRow) -> Vec<(&str, &str)> {
        r.detail_columns
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect()
    }

    fn lsa(values: Vec<PluginValue>) -> KeySnapshot {
        node(LSA, "Lsa", values, Vec::new())
    }

    #[test]
    fn dsrm_value_two_flags_persistence() {
        // The `basic` SYSTEM's ControlSet001 key.
        let r = rows(&lsa(vec![dword("DsrmAdminLogonBehavior", 2)]));
        assert_eq!(r.len(), 1);
        assert_eq!(
            batch(&r[0]),
            (
                "DsrmAdminLogonBehavior",
                "Value: 2",
                "Last write: 2024-01-17 21:20:00",
                "Potential Persistence: DsrmAdminLogonBehavior value found (1 or 2)"
            )
        );
        assert_eq!(
            detail(&r[0]),
            [
                ("ValueName", "DsrmAdminLogonBehavior"),
                ("BatchKeyPath", LSA),
                ("ValueData", "2"),
                ("BatchValueName", "DsrmAdminLogonBehavior"),
                ("LastWriteTime", "2024-01-17T21:20:00.0000000Z"),
                ("PersistenceDetection", "True"),
            ]
        );
    }

    #[test]
    fn dsrm_matches_both_spellings_any_case() {
        // The `edge` SYSTEM's key, plus a value that matches neither name.
        let r = rows(&lsa(vec![
            dword("DsrmAdminLogonBehaviour", 1),
            sz("NoLmHash", "1"),
            sz("DsrmAdminLogonBehavior", "abc"),
            dword("dsrmadminlogonbehavior", 5),
        ]));
        let got: Vec<(&str, &str, &str, &str)> = r
            .iter()
            .map(|r| {
                let d = detail(r);
                (
                    r.batch_value_name.as_str(),
                    d[2].1,
                    d[5].1,
                    r.batch_value_data3.as_str(),
                )
            })
            .collect();
        assert_eq!(
            got,
            [
                (
                    "DsrmAdminLogonBehaviour",
                    "1",
                    "True",
                    "Potential Persistence: DsrmAdminLogonBehavior value found (1 or 2)"
                ),
                (
                    "DsrmAdminLogonBehavior",
                    "abc",
                    "False",
                    "DsrmAdminLogonBehavior value found"
                ),
                (
                    "dsrmadminlogonbehavior",
                    "5",
                    "False",
                    "DsrmAdminLogonBehavior value found"
                ),
            ]
        );
        assert_eq!(r[1].batch_value_data1, "Value: abc");
    }

    #[test]
    fn dsrm_dword_above_i32_is_not_persistence() {
        let r = rows(&lsa(vec![dword("DsrmAdminLogonBehavior", 0x8000_0001)]));
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].batch_value_data1, "Value: 2147483649");
        assert_eq!(detail(&r[0])[5], ("PersistenceDetection", "False"));
    }

    #[test]
    fn dsrm_key_without_the_value_yields_nothing() {
        assert!(rows(&lsa(vec![dword("DisableRestrictedAdmin", 1)])).is_empty());
    }
}
