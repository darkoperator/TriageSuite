//! Port of RegistryPlugin.USBSTOR 2026.10 (USBSTOR.cs + ValuesOut.cs): every
//! USB mass-storage device under SYSTEM `ControlSet00*\Enum\USBSTOR`, with
//! vendor/product/revision, serial, device name, the partition manager's
//! `DiskId` and the PnP install/connect/remove times.
//!
//! Walk: each vendor key (`Disk&Ven_X&Prod_Y&Rev_Z`), then each of its serial
//! keys. One row per serial.
//!
//! Detail-CSV columns (RECmd 2026.10, from the plugin DLL's CsvHelper map):
//!   Timestamp, BatchKeyPath, Manufacturer, BatchValueName, Title, Version,
//!   SerialNumber, DeviceName, DiskId, Installed, FirstInstalled,
//!   LastConnected, LastRemoved
//!
//! Batch row (ValueName `Multiple`):
//!   ValueData1 = `Manufacturer: {m} Title: {t} Version: {v} SerialNumber: {s} DeviceName: {n} DiskId: {d}`
//!   ValueData2 = `Timestamp: {ts}`
//!   ValueData3 = `Installed: {t}FirstInstalled: {t}LastConnected: {t}LastRemoved: {t}`
//!   (ValueData3 has no separators between the four fields: upstream
//!   concatenates four interpolated strings that end in the time.)
//!
//! Upstream quirks kept as RECmd has them:
//! - a vendor key with no subkeys is skipped;
//! - the vendor key name must split on `&` into exactly four parts
//!   (Manufacturer = [1], Title = [2], Version = [3]), or the vendor key is
//!   skipped;
//! - `Timestamp` is the **vendor** key's last write, and `BatchKeyPath` the
//!   **vendor** key's path, for every serial;
//! - `DiskId` is read from the **first** serial's
//!   `Device Parameters\Partmgr` `DiskId` (each name matched exactly) and
//!   shared by every serial of the vendor key; `""` when absent;
//! - `DeviceName` (property `0004`, UTF-16LE, trailing NUL kept) is `""` when
//!   absent;
//! - the `try` wraps one vendor key's serial loop, and only `FromFileTime`
//!   throws in it: a FILETIME out of .NET's range drops that serial and every
//!   later serial of the vendor key, keeping the earlier ones.

use chrono::{DateTime, Utc};
use notatin::cell_key_node::CellKeyNode;
use triage_registry::hive::Hive;
use triage_registry::plugin::{PluginRow, PluginValue, RegistryPlugin};

use super::device_props::{
    child, iso, lit, prop_times, read_device_props, str_value, DeviceProps, FileTimeThrows,
};
use super::dotnet::utf16le_lossy;
use super::key_snapshot::snapshot;

pub struct UsbStor;

/// One serial key's inputs.
#[derive(Debug, Clone, Default)]
pub struct UsbStorSerial {
    /// The serial key's name.
    pub serial: String,
    pub props: DeviceProps,
}

/// One vendor key's inputs, as upstream reads them.
#[derive(Debug, Clone)]
pub struct UsbStorVendor {
    /// The vendor key's name (`Disk&Ven_X&Prod_Y&Rev_Z`).
    pub key_name: String,
    /// The vendor key's path without its leading `\` (`RegistryKey.KeyPath`).
    pub key_path: String,
    /// The vendor key's last write.
    pub last_write: DateTime<Utc>,
    /// The first serial's `Device Parameters\Partmgr` `DiskId`, or `""`.
    pub first_serial_disk_id: String,
    pub serials: Vec<UsbStorSerial>,
}

/// One serial's row, or `Err` where upstream's `FromFileTime` throws.
fn usbstor_row(
    v: &UsbStorVendor,
    parts: [&str; 3],
    s: &UsbStorSerial,
) -> Result<PluginRow, FileTimeThrows> {
    let [manufacturer, title, version] = parts;
    let device_name = s
        .props
        .device_name
        .as_deref()
        .map(utf16le_lossy)
        .unwrap_or_default();
    let t = prop_times(&s.props)?;
    let disk_id = &v.first_serial_disk_id;
    let ts = Some(v.last_write);
    Ok(PluginRow {
        batch_value_name: "Multiple".to_owned(),
        batch_value_data1: format!(
            "Manufacturer: {manufacturer} Title: {title} Version: {version} SerialNumber: {} \
             DeviceName: {device_name} DiskId: {disk_id}",
            s.serial
        ),
        batch_value_data2: format!("Timestamp: {}", lit(ts)),
        batch_value_data3: format!(
            "Installed: {}FirstInstalled: {}LastConnected: {}LastRemoved: {}",
            lit(t.installed),
            lit(t.first_installed),
            lit(t.last_connected),
            lit(t.last_removed)
        ),
        detail_columns: vec![
            ("Timestamp".to_owned(), iso(ts)),
            ("BatchKeyPath".to_owned(), v.key_path.clone()),
            ("Manufacturer".to_owned(), manufacturer.to_owned()),
            ("BatchValueName".to_owned(), "Multiple".to_owned()),
            ("Title".to_owned(), title.to_owned()),
            ("Version".to_owned(), version.to_owned()),
            ("SerialNumber".to_owned(), s.serial.clone()),
            ("DeviceName".to_owned(), device_name),
            ("DiskId".to_owned(), disk_id.clone()),
            ("Installed".to_owned(), iso(t.installed)),
            ("FirstInstalled".to_owned(), iso(t.first_installed)),
            ("LastConnected".to_owned(), iso(t.last_connected)),
            ("LastRemoved".to_owned(), iso(t.last_removed)),
        ],
    })
}

/// One vendor key's rows: none unless the key name has exactly four
/// `&`-separated parts, then its serials in order, stopping at the first that
/// throws (the per-vendor-key `try`).
pub fn usbstor_rows(v: &UsbStorVendor) -> Vec<PluginRow> {
    let words: Vec<&str> = v.key_name.split('&').collect();
    let [_, manufacturer, title, version] = words.as_slice() else {
        return Vec::new();
    };
    let parts = [*manufacturer, *title, *version];
    v.serials
        .iter()
        .map_while(|s| usbstor_row(v, parts, s).ok())
        .collect()
}

/// `subKey.SubKeys.First()` → `Device Parameters` → `Partmgr` → `DiskId`
/// (`ValueData`), each name matched exactly; `""` where any step is missing.
fn first_serial_disk_id(hive: &mut Hive, serial_pretty_path: &str) -> String {
    let Some(mut serial) = hive.get_key(serial_pretty_path) else {
        return String::new();
    };
    let Some(mut params) = child(hive, &mut serial, "Device Parameters") else {
        return String::new();
    };
    let Some(mut partmgr) = child(hive, &mut params, "Partmgr") else {
        return String::new();
    };
    str_value(&snapshot(hive, &mut partmgr, 0), "DiskId").unwrap_or_default()
}

impl RegistryPlugin for UsbStor {
    fn plugin_name(&self) -> &'static str {
        "USBSTOR"
    }

    fn key_paths(&self) -> &[&'static str] {
        &[r"ControlSet00*\Enum\USBSTOR"]
    }

    fn process_with_hive(
        &self,
        key: &mut CellKeyNode,
        _values: &[PluginValue],
        hive: &mut Hive,
    ) -> Vec<PluginRow> {
        let pretty = key.get_pretty_path().to_owned();
        // Vendor keys and their serial keys.
        let usbstor = snapshot(hive, key, 2);
        let mut rows = Vec::new();
        for vendor in &usbstor.subkeys {
            let Some(first) = vendor.subkeys.first() else {
                continue;
            };
            let vendor_pretty = format!("{pretty}\\{}", vendor.name);
            let disk_id = first_serial_disk_id(hive, &format!("{vendor_pretty}\\{}", first.name));
            let serials = vendor
                .subkeys
                .iter()
                .map(|s| UsbStorSerial {
                    serial: s.name.clone(),
                    props: read_device_props(hive, &format!("{vendor_pretty}\\{}", s.name)),
                })
                .collect();
            rows.extend(usbstor_rows(&UsbStorVendor {
                key_name: vendor.name.clone(),
                key_path: vendor.path.clone(),
                last_write: vendor.last_write,
                first_serial_disk_id: disk_id,
                serials,
            }));
        }
        rows
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    /// 2024-01-02 03:04:05.1234567 UTC as a FILETIME.
    const FT: i64 = 133_486_382_451_234_567;

    fn when() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2024, 1, 2, 3, 4, 5).unwrap()
            + chrono::Duration::nanoseconds(123_456_700)
    }

    fn serial(name: &str, device_name: Option<&str>) -> UsbStorSerial {
        UsbStorSerial {
            serial: name.into(),
            props: DeviceProps {
                device_name: device_name
                    .map(|n| n.encode_utf16().flat_map(u16::to_le_bytes).collect()),
                installed: Some(FT.to_le_bytes().to_vec()),
                first_installed: None,
                last_connected: Some(FT.to_le_bytes().to_vec()),
                last_removed: None,
            },
        }
    }

    fn vendor(key_name: &str, serials: Vec<UsbStorSerial>) -> UsbStorVendor {
        UsbStorVendor {
            key_name: key_name.into(),
            key_path: format!(r"ROOT\ControlSet001\Enum\USBSTOR\{key_name}"),
            last_write: when(),
            first_serial_disk_id: "{disk}".into(),
            serials,
        }
    }

    fn cell<'a>(row: &'a PluginRow, k: &str) -> &'a str {
        row.detail_columns
            .iter()
            .find(|(c, _)| c == k)
            .map(|(_, v)| v.as_str())
            .unwrap()
    }

    #[test]
    fn usbstor_row_shapes_match_harness() {
        let v = vendor(
            "Disk&Ven_X&Prod_Y&Rev_1",
            vec![serial("SER&0", Some("Dev Name\0"))],
        );
        let rows = usbstor_rows(&v);
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!(row.batch_value_name, "Multiple");
        assert_eq!(
            row.batch_value_data1,
            "Manufacturer: Ven_X Title: Prod_Y Version: Rev_1 SerialNumber: SER&0 \
             DeviceName: Dev Name\u{0} DiskId: {disk}"
        );
        assert_eq!(
            row.batch_value_data2,
            "Timestamp: 2024-01-02 03:04:05.1234567"
        );
        assert_eq!(
            row.batch_value_data3,
            "Installed: 2024-01-02 03:04:05.1234567FirstInstalled: \
             LastConnected: 2024-01-02 03:04:05.1234567LastRemoved: "
        );
        let header: Vec<&str> = row.detail_columns.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(
            header.join(","),
            "Timestamp,BatchKeyPath,Manufacturer,BatchValueName,Title,Version,SerialNumber,\
             DeviceName,DiskId,Installed,FirstInstalled,LastConnected,LastRemoved"
        );
        assert_eq!(cell(row, "Timestamp"), "2024-01-02T03:04:05.1234567Z");
        assert_eq!(cell(row, "Installed"), "2024-01-02T03:04:05.1234567Z");
        assert_eq!(cell(row, "FirstInstalled"), "");
        assert_eq!(cell(row, "DeviceName"), "Dev Name\u{0}");
    }

    #[test]
    fn usbstor_vendor_quirks() {
        // Two serials share the vendor's Timestamp, BatchKeyPath and DiskId.
        let v = vendor(
            "Disk&Ven_X&Prod_Y&Rev_1",
            vec![serial("A&0", Some("a\0")), serial("B&0", None)],
        );
        let rows = usbstor_rows(&v);
        assert_eq!(rows.len(), 2);
        for row in &rows {
            assert_eq!(cell(row, "Timestamp"), "2024-01-02T03:04:05.1234567Z");
            assert_eq!(
                cell(row, "BatchKeyPath"),
                r"ROOT\ControlSet001\Enum\USBSTOR\Disk&Ven_X&Prod_Y&Rev_1"
            );
            assert_eq!(cell(row, "DiskId"), "{disk}");
        }
        assert_eq!(cell(&rows[0], "SerialNumber"), "A&0");
        assert_eq!(cell(&rows[1], "SerialNumber"), "B&0");
        // A serial without 0004 has an empty DeviceName.
        assert!(rows[1]
            .batch_value_data1
            .contains("DeviceName:  DiskId: {disk}"));
        assert_eq!(cell(&rows[1], "DeviceName"), "");

        // Not exactly four `&` parts: the vendor key is skipped.
        let three = vendor("Disk&Ven_X&Prod_Y", vec![serial("A&0", None)]);
        assert!(usbstor_rows(&three).is_empty());
        let five = vendor("Disk&Ven_X&Prod_Y&Rev_1&x", vec![serial("A&0", None)]);
        assert!(usbstor_rows(&five).is_empty());

        // No serials: nothing.
        assert!(usbstor_rows(&vendor("Disk&Ven_X&Prod_Y&Rev_1", vec![])).is_empty());
    }

    #[test]
    fn usbstor_bad_filetime_stops_vendor() {
        let mut bad = serial("BAD", None);
        bad.props.installed = Some((-1i64).to_le_bytes().to_vec());
        let v = vendor(
            "Disk&Ven_X&Prod_Y&Rev_1",
            vec![serial("FIRST", None), bad, serial("AFTER", None)],
        );
        let rows = usbstor_rows(&v);
        assert_eq!(rows.len(), 1);
        assert_eq!(cell(&rows[0], "SerialNumber"), "FIRST");
    }
}
