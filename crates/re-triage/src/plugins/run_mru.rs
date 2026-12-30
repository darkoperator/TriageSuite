//! Port of RegistryPlugin.RunMRU 2026.10 (RunMRU.cs + ValuesOut.cs): commands
//! typed into the Run dialog.
//!
//! Fires on NTUSER.DAT at `Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU`.
//!
//! Detail-CSV columns (RECmd 2026.10, measured):
//!   ValueName, BatchKeyPath, MruPosition, BatchValueName, Executable, OpenedOn
//!
//! Batch row (ValuesOut):
//!   ValueData1 = "Executable: {exe}"
//!   ValueData2 = "Opened on: {yyyy-MM-dd HH:mm:ss.fffffff}" or "Opened on: "
//!   ValueData3 = "MRU: {pos}"
//!
//! `ProcessValues`: each char of `MRUList`'s ValueData is one list entry; a
//! value's position is the index of its name in that list (`ArrayList.IndexOf`,
//! so -1 when absent and the first index on a duplicate). Only position 0
//! carries `OpenedOn`, the key's last write. One trailing `\1` is cut from the
//! data. Rows are stably sorted by position (`OrderBy`).

use notatin::cell_key_node::CellKeyNode;
use triage_core::timestamp::{dt_to_iso8601, dt_to_recmd_literal};
use triage_registry::hive::Hive;
use triage_registry::plugin::{PluginRow, PluginValue, RegistryPlugin};

use super::key_snapshot::{snapshot, KeySnapshot};

pub struct RunMru;

/// RunMRU's rows for one RunMRU key.
pub fn rows(key: &KeySnapshot) -> Vec<PluginRow> {
    // `ValueData.ToCharArray()`: .NET chars are UTF-16 code units.
    let order: Vec<u16> = key
        .value("MRUList")
        .map(|v| v.value_data.encode_utf16().collect())
        .unwrap_or_default();
    let mut out: Vec<(i64, PluginRow)> = key
        .values
        .iter()
        .filter(|v| v.name != "MRUList")
        .map(|v| {
            let pos = mru_position(&order, &v.name);
            let opened = (pos == 0).then_some(key.last_write);
            let exe = v.value_data.strip_suffix(r"\1").unwrap_or(&v.value_data);
            let row = PluginRow {
                batch_value_name: v.name.clone(),
                batch_value_data1: format!("Executable: {exe}"),
                batch_value_data2: format!(
                    "Opened on: {}",
                    opened.map(dt_to_recmd_literal).unwrap_or_default()
                ),
                batch_value_data3: format!("MRU: {pos}"),
                detail_columns: vec![
                    ("ValueName".to_owned(), v.name.clone()),
                    ("BatchKeyPath".to_owned(), key.path.clone()),
                    ("MruPosition".to_owned(), pos.to_string()),
                    ("BatchValueName".to_owned(), v.name.clone()),
                    ("Executable".to_owned(), exe.to_owned()),
                    (
                        "OpenedOn".to_owned(),
                        opened.map(dt_to_iso8601).unwrap_or_default(),
                    ),
                ],
            };
            (pos, row)
        })
        .collect();
    // `OrderBy` is stable; so is `sort_by_key`.
    out.sort_by_key(|(pos, _)| *pos);
    out.into_iter().map(|(_, r)| r).collect()
}

/// `mruListOrder.IndexOf(valueName)`: each list entry is a one-char string,
/// so only a name of exactly one UTF-16 unit can match; -1 when none does.
fn mru_position(order: &[u16], name: &str) -> i64 {
    let mut units = name.encode_utf16();
    match (units.next(), units.next()) {
        (Some(u), None) => order
            .iter()
            .position(|&c| c == u)
            .and_then(|i| i64::try_from(i).ok())
            .unwrap_or(-1),
        _ => -1,
    }
}

impl RegistryPlugin for RunMru {
    fn plugin_name(&self) -> &'static str {
        "RunMRU"
    }

    fn key_paths(&self) -> &[&'static str] {
        &[r"Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU"]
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
    use super::super::key_snapshot::sz;
    use super::*;
    use chrono::{DateTime, Utc};

    const PATH: &str = r"ROOT\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU";

    fn key(values: Vec<PluginValue>) -> KeySnapshot {
        KeySnapshot {
            name: "RunMRU".to_owned(),
            path: PATH.to_owned(),
            last_write: "2024-01-17T21:20:01Z".parse::<DateTime<Utc>>().unwrap(),
            values,
            subkeys: Vec::new(),
            subkey_count: 0,
        }
    }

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

    #[test]
    fn run_mru_orders_by_mrulist_and_stamps_first() {
        // The `basic` synthetic hive's values.
        let r = rows(&key(vec![
            sz("a", r"cmd\1"),
            sz("b", r"notepad\1"),
            sz("c", "mstsc /v:10.0.0.5"),
            sz("MRUList", "cab"),
        ]));
        let names: Vec<&str> = r.iter().map(|r| r.batch_value_name.as_str()).collect();
        assert_eq!(names, ["c", "a", "b"]);
        assert_eq!(
            batch(&r[0]),
            (
                "c",
                "Executable: mstsc /v:10.0.0.5",
                "Opened on: 2024-01-17 21:20:01.0000000",
                "MRU: 0"
            )
        );
        assert_eq!(
            batch(&r[1]),
            ("a", "Executable: cmd", "Opened on: ", "MRU: 1")
        );
        assert_eq!(r[2].batch_value_data3, "MRU: 2");
        assert_eq!(
            detail(&r[0]),
            [
                ("ValueName", "c"),
                ("BatchKeyPath", PATH),
                ("MruPosition", "0"),
                ("BatchValueName", "c"),
                ("Executable", "mstsc /v:10.0.0.5"),
                ("OpenedOn", "2024-01-17T21:20:01.0000000Z"),
            ]
        );
        assert_eq!(detail(&r[1])[5], ("OpenedOn", ""));
    }

    #[test]
    fn run_mru_without_mrulist_keeps_value_order() {
        // The `edge` synthetic hive's values.
        let r = rows(&key(vec![
            sz("x", r"calc\1\1"),
            sz("y", r"\1"),
            sz("z", "powershell -enc AAA"),
        ]));
        let got: Vec<(&str, &str, &str)> = r
            .iter()
            .map(|r| {
                (
                    r.batch_value_name.as_str(),
                    r.batch_value_data1.as_str(),
                    r.batch_value_data3.as_str(),
                )
            })
            .collect();
        assert_eq!(
            got,
            [
                ("x", r"Executable: calc\1", "MRU: -1"),
                ("y", "Executable: ", "MRU: -1"),
                ("z", "Executable: powershell -enc AAA", "MRU: -1"),
            ]
        );
        assert!(r.iter().all(|r| r.batch_value_data2 == "Opened on: "));
    }

    #[test]
    fn run_mru_duplicate_list_entry_takes_first_index_and_sort_is_stable() {
        // IndexOf finds the first 'a'; 'q' and 'r' are both -1 and keep their order.
        let r = rows(&key(vec![
            sz("q", "1"),
            sz("a", "2"),
            sz("r", "3"),
            sz("MRUList", "aa"),
        ]));
        let names: Vec<&str> = r.iter().map(|r| r.batch_value_name.as_str()).collect();
        assert_eq!(names, ["q", "r", "a"]);
        assert_eq!(r[2].batch_value_data3, "MRU: 0");
    }

    #[test]
    fn run_mru_empty_key_yields_no_rows() {
        assert!(rows(&key(Vec::new())).is_empty());
        assert!(rows(&key(vec![sz("MRUList", "ab")])).is_empty());
    }

    /// With recovery attached, RunMRU reads Registry's `key.Values`
    /// (RunMRU.cs), which hold a free value still listed past the key's
    /// count: entry `b` is a row, after the live entry `a`.
    #[test]
    fn run_mru_sees_an_extra_value_on_its_key() {
        use super::super::key_snapshot::{open_recovered, sz_vk};
        use triage_testkit::regf::RegfBuilder;
        let image = RegfBuilder::new()
            .value(sz_vk("MRUList", "ba"))
            .value(sz_vk("a", r"cmd\1"))
            .free_value(sz_vk("b", r"calc\1"))
            .build();
        let (_dir, mut hive) = open_recovered(&image);
        let mut root = hive.root().unwrap();
        let rows = RunMru.process_with_hive(&mut root, &[], &mut hive);
        let data: Vec<&str> = rows.iter().map(|r| r.batch_value_data1.as_str()).collect();
        assert_eq!(data.len(), 2, "{data:?}");
        assert!(data[0].contains("calc"), "{data:?}");
        assert!(data[1].contains("cmd"), "{data:?}");
    }
}
