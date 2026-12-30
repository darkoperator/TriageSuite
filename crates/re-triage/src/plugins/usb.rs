//! Port of RegistryPlugin.USB 2026.10 (USB.cs + ValuesOut.cs): every device
//! instance under SYSTEM `ControlSet00*\Enum\USB`, with its serial,
//! ParentIdPrefix and the PnP install/connect/remove times from the device
//! property store.
//!
//! Walk: each vendor key (`VID_xxxx&PID_xxxx`, `ROOT_HUB30`, …), then each of
//! its instance keys (the serial). One row per instance.
//!
//! Detail-CSV columns (RECmd 2026.10, measured):
//!   KeyName, BatchKeyPath, SerialNumber, BatchValueName, ParentidPrefix,
//!   Service, DeviceDesc, FriendlyName, DeviceName, LocationInformation,
//!   Installed, FirstInstalled, LastConnected, LastRemoved
//! `BatchKeyPath` is the instance key's root-including path; the batch row's
//! `KeyPath`/`LastWriteTimestamp` stay the matched `Enum\USB` key's.
//!
//! Batch row (ValueName `Multiple`):
//!   ValueData1 = `KeyName: {k} SerialNumber: {s} ParentIdPrefix: {p} Service: {svc}`
//!   ValueData2 = `DeviceDesc: {d} FriendlyName: {f} DeviceName: {n} Location Information: {l}`
//!   ValueData3 = `Installed: {t} FirstInstalled: {t} LastConnected: {t} LastRemoved: {t}`
//!
//! `DeviceDesc` and `FriendlyName` keep only the text after the last `;`
//! (`SplitData`); `DeviceName` is `Encoding.Unicode.GetString` of the property
//! bytes, trailing NUL included.
//!
//! The `try` wraps one vendor key's whole instance loop, and the only thing in
//! it that throws is `FromFileTime`: a FILETIME out of .NET's range drops that
//! instance and every later instance of the same vendor key, keeping the
//! earlier ones. The next vendor key starts afresh.

use notatin::cell_key_node::CellKeyNode;
use triage_registry::hive::Hive;
use triage_registry::plugin::{PluginRow, PluginValue, RegistryPlugin};

use super::device_props::{
    iso, lit, prop_times, read_device_props, split_data, str_value, DeviceProps, FileTimeThrows,
};
use super::dotnet::utf16le_lossy;
use super::key_snapshot::snapshot;

pub struct Usb;

/// One instance key's inputs, as upstream reads them.
#[derive(Debug, Clone, Default)]
pub struct UsbInstance {
    /// The vendor key's name.
    pub key_name: String,
    /// The instance key's name.
    pub serial: String,
    /// The instance key's path without its leading `\` (`RegistryKey.KeyPath`).
    pub key_path: String,
    pub parent_id_prefix: Option<String>,
    pub service: Option<String>,
    /// After `SplitData`.
    pub device_desc: Option<String>,
    /// After `SplitData`.
    pub friendly_name: Option<String>,
    pub location_information: Option<String>,
    pub props: DeviceProps,
}

/// One instance's row, or `Err` where upstream's `FromFileTime` throws.
pub fn usb_row(i: &UsbInstance) -> Result<PluginRow, FileTimeThrows> {
    let t = prop_times(&i.props)?;
    let device_name = i
        .props
        .device_name
        .as_deref()
        .map(utf16le_lossy)
        .unwrap_or_default();
    let s = |o: &Option<String>| o.clone().unwrap_or_default();
    let (parent, service, desc, friendly, location) = (
        s(&i.parent_id_prefix),
        s(&i.service),
        s(&i.device_desc),
        s(&i.friendly_name),
        s(&i.location_information),
    );
    Ok(PluginRow {
        batch_value_name: "Multiple".to_owned(),
        batch_value_data1: format!(
            "KeyName: {} SerialNumber: {} ParentIdPrefix: {parent} Service: {service}",
            i.key_name, i.serial
        ),
        batch_value_data2: format!(
            "DeviceDesc: {desc} FriendlyName: {friendly} DeviceName: {device_name} \
             Location Information: {location}"
        ),
        batch_value_data3: format!(
            "Installed: {} FirstInstalled: {} LastConnected: {} LastRemoved: {}",
            lit(t.installed),
            lit(t.first_installed),
            lit(t.last_connected),
            lit(t.last_removed)
        ),
        detail_columns: vec![
            ("KeyName".to_owned(), i.key_name.clone()),
            ("BatchKeyPath".to_owned(), i.key_path.clone()),
            ("SerialNumber".to_owned(), i.serial.clone()),
            ("BatchValueName".to_owned(), "Multiple".to_owned()),
            ("ParentidPrefix".to_owned(), parent),
            ("Service".to_owned(), service),
            ("DeviceDesc".to_owned(), desc),
            ("FriendlyName".to_owned(), friendly),
            ("DeviceName".to_owned(), device_name),
            ("LocationInformation".to_owned(), location),
            ("Installed".to_owned(), iso(t.installed)),
            ("FirstInstalled".to_owned(), iso(t.first_installed)),
            ("LastConnected".to_owned(), iso(t.last_connected)),
            ("LastRemoved".to_owned(), iso(t.last_removed)),
        ],
    })
}

/// One vendor key's rows: its instances in order, stopping at the first that
/// throws (the per-vendor-key `try`).
pub fn usb_vendor_rows(instances: &[UsbInstance]) -> Vec<PluginRow> {
    instances.iter().map_while(|i| usb_row(i).ok()).collect()
}

impl RegistryPlugin for Usb {
    fn plugin_name(&self) -> &'static str {
        "USB"
    }

    fn key_paths(&self) -> &[&'static str] {
        &[r"ControlSet00*\Enum\USB"]
    }

    fn process_with_hive(
        &self,
        key: &mut CellKeyNode,
        _values: &[PluginValue],
        hive: &mut Hive,
    ) -> Vec<PluginRow> {
        let pretty = key.get_pretty_path().to_owned();
        // Vendor keys, their instance keys, and the instances' values.
        let usb = snapshot(hive, key, 2);
        let mut rows = Vec::new();
        for vendor in &usb.subkeys {
            let instances: Vec<UsbInstance> = vendor
                .subkeys
                .iter()
                .map(|inst| UsbInstance {
                    key_name: vendor.name.clone(),
                    serial: inst.name.clone(),
                    key_path: inst.path.clone(),
                    parent_id_prefix: str_value(inst, "ParentIdPrefix"),
                    service: str_value(inst, "Service"),
                    device_desc: split_data(str_value(inst, "DeviceDesc").as_deref()),
                    friendly_name: split_data(str_value(inst, "FriendlyName").as_deref()),
                    location_information: str_value(inst, "LocationInformation"),
                    props: read_device_props(
                        hive,
                        &format!("{pretty}\\{}\\{}", vendor.name, inst.name),
                    ),
                })
                .collect();
            rows.extend(usb_vendor_rows(&instances));
        }
        rows
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FILETIMEs of the museum hive's `VID_0E0F&PID_0002` instance.
    const INSTALLED: i64 = 132_885_713_949_606_711; // 2022-02-05 21:49:54.9606711
    const CONNECTED: i64 = 132_886_930_803_485_401; // 2022-02-07 07:38:00.3485401

    fn museum_hub() -> UsbInstance {
        let name: Vec<u8> = "VMware Virtual USB Hub\0"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        UsbInstance {
            key_name: "VID_0E0F&PID_0002".into(),
            serial: "6&35d1f50b&0&2".into(),
            key_path: r"ROOT\ControlSet001\Enum\USB\VID_0E0F&PID_0002\6&35d1f50b&0&2".into(),
            parent_id_prefix: None,
            service: Some("usbhub".into()),
            device_desc: split_data(Some(
                "@usb.inf,%usb\\genericusbhub.devicedesc%;Generic USB Hub",
            )),
            friendly_name: None,
            location_information: Some("Port_#0002.Hub_#0001".into()),
            props: DeviceProps {
                device_name: Some(name),
                installed: Some(INSTALLED.to_le_bytes().to_vec()),
                first_installed: Some(INSTALLED.to_le_bytes().to_vec()),
                last_connected: Some(CONNECTED.to_le_bytes().to_vec()),
                last_removed: None,
            },
        }
    }

    #[test]
    fn usb_row_shapes_match_recmd() {
        let row = usb_row(&museum_hub()).unwrap();
        assert_eq!(row.batch_value_name, "Multiple");
        assert_eq!(
            row.batch_value_data1,
            "KeyName: VID_0E0F&PID_0002 SerialNumber: 6&35d1f50b&0&2 ParentIdPrefix:  Service: usbhub"
        );
        assert_eq!(
            row.batch_value_data2,
            "DeviceDesc: Generic USB Hub FriendlyName:  DeviceName: VMware Virtual USB Hub\u{0} \
             Location Information: Port_#0002.Hub_#0001"
        );
        assert_eq!(
            row.batch_value_data3,
            "Installed: 2022-02-05 21:49:54.9606711 FirstInstalled: 2022-02-05 21:49:54.9606711 \
             LastConnected: 2022-02-07 07:38:00.3485401 LastRemoved: "
        );
        let header: Vec<&str> = row.detail_columns.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(
            header.join(","),
            "KeyName,BatchKeyPath,SerialNumber,BatchValueName,ParentidPrefix,Service,DeviceDesc,\
             FriendlyName,DeviceName,LocationInformation,Installed,FirstInstalled,LastConnected,\
             LastRemoved"
        );
        let cell = |k: &str| {
            row.detail_columns
                .iter()
                .find(|(c, _)| c == k)
                .map(|(_, v)| v.as_str())
                .unwrap()
        };
        assert_eq!(
            cell("BatchKeyPath"),
            r"ROOT\ControlSet001\Enum\USB\VID_0E0F&PID_0002\6&35d1f50b&0&2"
        );
        assert_eq!(cell("Installed"), "2022-02-05T21:49:54.9606711Z");
        assert_eq!(cell("LastRemoved"), "");
        assert_eq!(cell("DeviceName"), "VMware Virtual USB Hub\u{0}");
    }

    #[test]
    fn absent_device_name_is_empty() {
        let mut i = museum_hub();
        i.props.device_name = None;
        assert!(usb_row(&i)
            .unwrap()
            .batch_value_data2
            .contains("DeviceName:  Location"));
    }

    #[test]
    fn bad_filetime_drops_rest_of_vendor_key() {
        let first = museum_hub();
        let mut second = museum_hub();
        second.serial = "bad".into();
        second.props.installed = Some((-1i64).to_le_bytes().to_vec());
        let mut third = museum_hub();
        third.serial = "after".into();
        let rows = usb_vendor_rows(&[first, second, third]);
        assert_eq!(rows.len(), 1);
        assert!(rows[0]
            .batch_value_data1
            .contains("SerialNumber: 6&35d1f50b&0&2 "));
    }

    #[test]
    fn zero_filetime_is_1601_not_absent() {
        let mut i = museum_hub();
        i.props.last_removed = Some(vec![0; 8]);
        assert!(usb_row(&i)
            .unwrap()
            .batch_value_data3
            .ends_with("LastRemoved: 1601-01-01 00:00:00.0000000"));
    }
}
