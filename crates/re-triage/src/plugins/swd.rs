//! Port of RegistryPlugin.SWD 2026.10 (SWD.cs + ValuesOut.cs): every
//! software-enumerated device instance under SYSTEM `ControlSet00*\Enum\SWD`
//! (audio endpoints, print queues, WPD/MTP bus children, …), with the PnP
//! install/connect/remove times from the device property store.
//!
//! Walk: each type key (`MMDEVAPI`, `PRINTENUM`, `WPDBUSENUM`, …), then each
//! of its instance keys. One row per instance.
//!
//! Detail-CSV columns (RECmd 2026.10, measured):
//!   Type, BatchKeyPath, KeyName, BatchValueName, Service, DeviceDesc,
//!   FriendlyName, Installed, FirstInstalled, LastConnected, LastRemoved
//! There is no `DeviceName`: unlike USB and USBSTOR, SWD never reads the
//! `0004` property. `BatchKeyPath` is the instance key's root-including path;
//! the batch row's `KeyPath`/`LastWriteTimestamp` stay the matched
//! `Enum\SWD` key's.
//!
//! Batch row (ValueName `Multiple`):
//!   ValueData1 = `Type: {t} KeyName: {k} Service: {svc}`
//!   ValueData2 = `DeviceDesc: {d} FriendlyName: {f}`
//!   ValueData3 = `Installed: {t} FirstInstalled: {t} LastConnected: {t} LastRemoved: {t}`
//!
//! `DeviceDesc` and `FriendlyName` keep only the text after the last `;`
//! (`SplitData`). As in USB, the `try` wraps one type key's whole instance
//! loop and only `FromFileTime` throws in it: a FILETIME out of .NET's range
//! drops that instance and every later instance of the same type key, keeping
//! the earlier ones. The next type key starts afresh.

use notatin::cell_key_node::CellKeyNode;
use triage_registry::hive::Hive;
use triage_registry::plugin::{PluginRow, PluginValue, RegistryPlugin};

use super::device_props::{
    iso, lit, prop_times, read_device_props, split_data, str_value, DeviceProps, FileTimeThrows,
};
use super::key_snapshot::snapshot;

pub struct Swd;

/// One instance key's inputs, as upstream reads them.
#[derive(Debug, Clone, Default)]
pub struct SwdInstance {
    /// The type key's name.
    pub type_name: String,
    /// The instance key's name.
    pub key_name: String,
    /// The instance key's path without its leading `\` (`RegistryKey.KeyPath`).
    pub key_path: String,
    pub service: Option<String>,
    /// After `SplitData`.
    pub device_desc: Option<String>,
    /// After `SplitData`.
    pub friendly_name: Option<String>,
    /// Only the four times are used; `device_name` is never read.
    pub props: DeviceProps,
}

/// One instance's row, or `Err` where upstream's `FromFileTime` throws.
pub fn swd_row(i: &SwdInstance) -> Result<PluginRow, FileTimeThrows> {
    let t = prop_times(&i.props)?;
    let s = |o: &Option<String>| o.clone().unwrap_or_default();
    let (service, desc, friendly) = (s(&i.service), s(&i.device_desc), s(&i.friendly_name));
    Ok(PluginRow {
        batch_value_name: "Multiple".to_owned(),
        batch_value_data1: format!(
            "Type: {} KeyName: {} Service: {service}",
            i.type_name, i.key_name
        ),
        batch_value_data2: format!("DeviceDesc: {desc} FriendlyName: {friendly}"),
        batch_value_data3: format!(
            "Installed: {} FirstInstalled: {} LastConnected: {} LastRemoved: {}",
            lit(t.installed),
            lit(t.first_installed),
            lit(t.last_connected),
            lit(t.last_removed)
        ),
        detail_columns: vec![
            ("Type".to_owned(), i.type_name.clone()),
            ("BatchKeyPath".to_owned(), i.key_path.clone()),
            ("KeyName".to_owned(), i.key_name.clone()),
            ("BatchValueName".to_owned(), "Multiple".to_owned()),
            ("Service".to_owned(), service),
            ("DeviceDesc".to_owned(), desc),
            ("FriendlyName".to_owned(), friendly),
            ("Installed".to_owned(), iso(t.installed)),
            ("FirstInstalled".to_owned(), iso(t.first_installed)),
            ("LastConnected".to_owned(), iso(t.last_connected)),
            ("LastRemoved".to_owned(), iso(t.last_removed)),
        ],
    })
}

/// One type key's rows: its instances in order, stopping at the first that
/// throws (the per-type-key `try`).
pub fn swd_type_rows(instances: &[SwdInstance]) -> Vec<PluginRow> {
    instances.iter().map_while(|i| swd_row(i).ok()).collect()
}

impl RegistryPlugin for Swd {
    fn plugin_name(&self) -> &'static str {
        "SWD"
    }

    fn key_paths(&self) -> &[&'static str] {
        &[r"ControlSet00*\Enum\SWD"]
    }

    fn process_with_hive(
        &self,
        key: &mut CellKeyNode,
        _values: &[PluginValue],
        hive: &mut Hive,
    ) -> Vec<PluginRow> {
        let pretty = key.get_pretty_path().to_owned();
        // Type keys, their instance keys, and the instances' values.
        let swd = snapshot(hive, key, 2);
        let mut rows = Vec::new();
        for ty in &swd.subkeys {
            let instances: Vec<SwdInstance> = ty
                .subkeys
                .iter()
                .map(|inst| SwdInstance {
                    type_name: ty.name.clone(),
                    key_name: inst.name.clone(),
                    key_path: inst.path.clone(),
                    service: str_value(inst, "Service"),
                    device_desc: split_data(str_value(inst, "DeviceDesc").as_deref()),
                    friendly_name: split_data(str_value(inst, "FriendlyName").as_deref()),
                    props: read_device_props(
                        hive,
                        &format!("{pretty}\\{}\\{}", ty.name, inst.name),
                    ),
                })
                .collect();
            rows.extend(swd_type_rows(&instances));
        }
        rows
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FILETIMEs of STDC1's `COMPUTER` instance (RECmd 2026.10 detail).
    const INSTALLED: i64 = 133_829_352_576_010_709; // 2025-02-02 02:00:57.6010709
    const CONNECTED: i64 = 134_177_342_688_452_703; // 2026-03-11 20:24:28.8452703

    fn stdc1_computer() -> SwdInstance {
        let key_name =
            "MFG_Microsoft_Corporation&FAM_Virtual_Machine&PROD_Virtual_Machine&SKU_None";
        SwdInstance {
            type_name: "COMPUTER".into(),
            key_name: key_name.into(),
            key_path: format!(r"ROOT\ControlSet001\Enum\SWD\COMPUTER\{key_name}"),
            service: None,
            device_desc: split_data(Some("@machine.inf,%computer.devicedesc%;Computer Device")),
            friendly_name: split_data(Some("Microsoft Corporation Virtual Machine")),
            props: DeviceProps {
                device_name: Some(b"I\0g\0n\0o\0r\0e\0d\0\0\0".to_vec()),
                installed: Some(INSTALLED.to_le_bytes().to_vec()),
                first_installed: Some(INSTALLED.to_le_bytes().to_vec()),
                last_connected: Some(CONNECTED.to_le_bytes().to_vec()),
                last_removed: None,
            },
        }
    }

    fn header(row: &PluginRow) -> String {
        row.detail_columns
            .iter()
            .map(|(k, _)| k.as_str())
            .collect::<Vec<_>>()
            .join(",")
    }

    #[test]
    fn swd_row_shapes_match_recmd() {
        let row = swd_row(&stdc1_computer()).unwrap();
        assert_eq!(row.batch_value_name, "Multiple");
        assert_eq!(
            row.batch_value_data1,
            "Type: COMPUTER KeyName: MFG_Microsoft_Corporation&FAM_Virtual_Machine&\
             PROD_Virtual_Machine&SKU_None Service: "
        );
        assert_eq!(
            row.batch_value_data2,
            "DeviceDesc: Computer Device FriendlyName: Microsoft Corporation Virtual Machine"
        );
        assert_eq!(
            row.batch_value_data3,
            "Installed: 2025-02-02 02:00:57.6010709 FirstInstalled: 2025-02-02 02:00:57.6010709 \
             LastConnected: 2026-03-11 20:24:28.8452703 LastRemoved: "
        );
        assert_eq!(
            header(&row),
            "Type,BatchKeyPath,KeyName,BatchValueName,Service,DeviceDesc,FriendlyName,Installed,\
             FirstInstalled,LastConnected,LastRemoved"
        );
        let cell = |k: &str| {
            row.detail_columns
                .iter()
                .find(|(c, _)| c == k)
                .map(|(_, v)| v.as_str())
                .unwrap()
        };
        assert_eq!(cell("Installed"), "2025-02-02T02:00:57.6010709Z");
        assert_eq!(cell("LastRemoved"), "");
        assert_eq!(cell("Service"), "");
    }

    #[test]
    fn swd_has_no_device_name_column() {
        let row = swd_row(&stdc1_computer()).unwrap();
        assert!(!header(&row).contains("DeviceName"));
        assert!(!row.batch_value_data2.contains("Ignored"));
    }

    #[test]
    fn swd_bad_filetime_drops_rest_of_type_key() {
        let first = stdc1_computer();
        let mut second = stdc1_computer();
        second.key_name = "bad".into();
        second.props.last_removed = Some(i64::MAX.to_le_bytes().to_vec());
        let mut third = stdc1_computer();
        third.key_name = "after".into();
        let rows = swd_type_rows(&[first, second, third]);
        assert_eq!(rows.len(), 1);
        assert!(rows[0].batch_value_data1.contains("KeyName: MFG_"));
    }

    /// With recovery attached, SWD walks Registry's `key.SubKeys`, which
    /// hold a deleted type key (and its deleted instance) under the live
    /// key: the instance is a row.
    #[test]
    fn swd_sees_a_deleted_subkey_under_its_key() {
        use super::super::key_snapshot::{open_recovered, sz_vk};
        use triage_testkit::regf::{DeletedKey, Parent, RegfBuilder};
        const RECENT: i64 = 0x01DC_0000_0000_0000;
        let ty = DeletedKey::new(b"MSRRAS", Parent::Root, RECENT);
        let mut inst = DeletedKey::new(b"MS_NDISWANIP", Parent::Deleted(0), RECENT);
        inst.values = vec![sz_vk("Service", "Rasl2tp")];
        let image = RegfBuilder::new().deleted_key(ty).deleted_key(inst).build();
        let (_dir, mut hive) = open_recovered(&image);
        let mut root = hive.root().unwrap();
        let rows = Swd.process_with_hive(&mut root, &[], &mut hive);
        let data: Vec<&str> = rows.iter().map(|r| r.batch_value_data1.as_str()).collect();
        assert_eq!(
            data,
            ["Type: MSRRAS KeyName: MS_NDISWANIP Service: Rasl2tp"]
        );
    }
}
