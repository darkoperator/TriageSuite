//! Port of RegistryExplorer.MountedDevices 2026.10 (MountedDevices.cs +
//! ValuesOut.cs; the DLL is `RegistryPlugin.MountedDevices`): the drive
//! letters and volume GUIDs the mount manager has mapped to disks and
//! partitions.
//!
//! Fires on SYSTEM at the root key `MountedDevices` (a literal path, so only
//! that exact key; `ControlSet001\MountedDevices` does not match).
//!
//! Detail-CSV columns (RECmd 2026.10, measured):
//!   DeviceName, BatchKeyPath, DeviceData, BatchValueName
//! The plugin never sets `BatchKeyPath` or `BatchValueName`, so both are empty.
//!
//! Batch row (ValuesOut): ValueName empty, ValueData1 = `Name: {DeviceName}`,
//! ValueData2 = `Data: {DeviceData}`, ValueData3 empty. The key's one last
//! write covers every value.
//!
//! `ProcessValues`, per value in order:
//! - data that starts with ASCII `DMIO:ID` and is at least 16 bytes long is a
//!   GPT partition: `Partition: GPT DMIO:ID: ` + the last 16 bytes as
//!   `BitConverter.ToString` (dashed upper-case hex);
//! - otherwise the first byte picks the decoding: `{`, `\` or `_` mean UTF-16LE
//!   (`Encoding.Unicode`), anything else code page 1252 (the MBR form: disk
//!   signature + partition offset);
//! - empty data makes `ValueDataRaw[0]` throw inside the one `try` around the
//!   loop, so that value and every later one are dropped and the earlier rows
//!   are kept.

use notatin::cell_key_node::CellKeyNode;
use triage_registry::plugin::{PluginRow, PluginValue, RegistryPlugin};
use triage_registry::value::bytes_to_hex_dashed;

use super::dotnet::{cp1252, utf16le_lossy};

pub struct MountedDevices;

/// A value's `DeviceData`, or `None` where upstream throws (empty data).
pub fn device_data(raw: &[u8]) -> Option<String> {
    if raw.starts_with(b"DMIO:ID") && raw.len() >= 16 {
        let last16 = raw.get(raw.len().saturating_sub(16)..).unwrap_or(raw);
        return Some(format!(
            "Partition: GPT DMIO:ID: {}",
            bytes_to_hex_dashed(last16)
        ));
    }
    match raw.first()? {
        0x7b | 0x5c | 0x5f => Some(utf16le_lossy(raw)),
        _ => Some(cp1252(raw)),
    }
}

/// MountedDevices' rows for the key's `(name, raw data)` values, in order,
/// stopping at the first value whose data is empty.
pub fn mounted_device_rows(values: &[(String, Vec<u8>)]) -> Vec<PluginRow> {
    values
        .iter()
        .map_while(|(name, raw)| {
            let data = device_data(raw)?;
            Some(PluginRow {
                batch_value_name: String::new(),
                batch_value_data1: format!("Name: {name}"),
                batch_value_data2: format!("Data: {data}"),
                batch_value_data3: String::new(),
                detail_columns: vec![
                    ("DeviceName".to_owned(), name.clone()),
                    ("BatchKeyPath".to_owned(), String::new()),
                    ("DeviceData".to_owned(), data),
                    ("BatchValueName".to_owned(), String::new()),
                ],
            })
        })
        .collect()
}

impl RegistryPlugin for MountedDevices {
    fn plugin_name(&self) -> &'static str {
        "MountedDevices"
    }

    fn key_paths(&self) -> &[&'static str] {
        &["MountedDevices"]
    }

    fn process(&self, _key: &CellKeyNode, values: &[PluginValue]) -> Vec<PluginRow> {
        let pairs: Vec<(String, Vec<u8>)> = values
            .iter()
            .map(|v| (v.name.clone(), v.raw.clone()))
            .collect();
        mounted_device_rows(&pairs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dmio_id_renders_last_16_bytes_dashed() {
        let mut raw = b"DMIO:ID:".to_vec();
        raw.extend([
            0x5e, 0x74, 0xec, 0x18, 0x02, 0xac, 0x69, 0x48, 0xa5, 0x49, 0xd7, 0x19, 0xf0, 0x56,
            0x63, 0x60,
        ]);
        assert_eq!(
            device_data(&raw).unwrap(),
            "Partition: GPT DMIO:ID: 5E-74-EC-18-02-AC-69-48-A5-49-D7-19-F0-56-63-60"
        );
    }

    #[test]
    fn brace_backslash_underscore_decode_utf16() {
        let s: Vec<u8> = r"\??\SCSI#CdRom"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(device_data(&s).unwrap(), r"\??\SCSI#CdRom");
        assert_eq!(device_data(&[0x5f, 0x00, 0x41]).unwrap(), "_\u{FFFD}");
        let g: Vec<u8> = "{a}".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(device_data(&g).unwrap(), "{a}");
    }

    #[test]
    fn other_first_byte_decodes_cp1252() {
        // MBR form: 4-byte disk signature + 8-byte offset
        assert_eq!(
            device_data(&[0x80, 0x81, 0x41, 0x00]).unwrap(),
            "\u{20AC}\u{0081}A\u{0}"
        );
        // "DMIO:ID" shorter than 16 bytes is not the GPT form: falls to the switch ('D' → cp1252)
        assert_eq!(device_data(b"DMIO:ID").unwrap(), "DMIO:ID");
    }

    #[test]
    fn empty_data_is_upstreams_throw() {
        assert_eq!(device_data(&[]), None);
    }

    #[test]
    fn empty_value_stops_remaining_values() {
        let rows = mounted_device_rows(&[
            (
                r"\DosDevices\C:".into(),
                b"DMIO:ID:0123456789abcdef".to_vec(),
            ),
            (r"\DosDevices\E:".into(), vec![]),
            (r"\DosDevices\F:".into(), vec![0x41]),
        ]);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].batch_value_name, "");
        assert_eq!(rows[0].batch_value_data1, r"Name: \DosDevices\C:");
        assert_eq!(rows[0].batch_value_data3, "");
        let cols: Vec<&str> = rows[0]
            .detail_columns
            .iter()
            .map(|(k, _)| k.as_str())
            .collect();
        assert_eq!(
            cols,
            ["DeviceName", "BatchKeyPath", "DeviceData", "BatchValueName"]
        );
    }

    #[test]
    fn rows_carry_name_and_data() {
        let rows = mounted_device_rows(&[
            (r"\DosDevices\D:".into(), vec![0x41, 0x42]),
            (r"\??\Volume{1}".into(), vec![0x5c, 0x00]),
        ]);
        let got: Vec<(&str, &str, Vec<&str>)> = rows
            .iter()
            .map(|r| {
                (
                    r.batch_value_data1.as_str(),
                    r.batch_value_data2.as_str(),
                    r.detail_columns.iter().map(|(_, v)| v.as_str()).collect(),
                )
            })
            .collect();
        assert_eq!(
            got,
            [
                (
                    r"Name: \DosDevices\D:",
                    "Data: AB",
                    vec![r"\DosDevices\D:", "", "AB", ""]
                ),
                (
                    r"Name: \??\Volume{1}",
                    r"Data: \",
                    vec![r"\??\Volume{1}", "", r"\", ""]
                ),
            ]
        );
    }
}
