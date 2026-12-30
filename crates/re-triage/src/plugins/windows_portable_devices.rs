//! Port of RegistryPlugin.WindowsPortableDevices 2026.10
//! (WindowsPortableDevices.cs + ValuesOut.cs): the MTP/WPD devices under
//! SOFTWARE `Microsoft\Windows Portable Devices\Devices`, with the device and
//! serial parsed out of each device key's name and its `FriendlyName` (often
//! the volume label the user saw).
//!
//! Detail-CSV columns (RECmd 2026.10, from the plugin DLL's CsvHelper map):
//!   Timestamp, BatchKeyPath, Device, BatchValueName, SerialNumber, Guid,
//!   FriendlyName
//! `Timestamp` is the device key's last write and `BatchKeyPath` its path.
//!
//! Batch row (ValueName `Multiple`):
//!   ValueData1 = `Device: {d} SerialNumber: {s} Guid: {g}`
//!   ValueData2 = `FriendlyName: {f}`
//!   ValueData3 = `Timestamp: {ts}`
//!
//! Key-name parsing follows upstream (after RegRipper's `portdev.pl`):
//! - a name containing `##` takes `Split("##")[1]`; then a name containing
//!   `??` takes `Split("??")[1]` of the **whole key name**. .NET's
//!   `Split(..)[1]` is the segment between the first two separators, not the
//!   rest of the string;
//! - that segment is split on `#`: Device = [1], SerialNumber = [2]. Fewer
//!   than three parts throws `IndexOutOfRange`, which upstream's per-device
//!   `try` turns into a dropped row;
//! - Guid is the first match of
//!   `[{]?[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}[}]` in the key
//!   name.
//!
//! Only the first subkey named exactly `Devices` is walked.

use chrono::{DateTime, Utc};
use notatin::cell_key_node::CellKeyNode;
use triage_registry::hive::Hive;
use triage_registry::plugin::{PluginRow, PluginValue, RegistryPlugin};

use super::device_props::{iso, lit, str_value};
use super::key_snapshot::snapshot;

pub struct WindowsPortableDevices;

/// What upstream parses out of a device key's name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WpdName {
    pub device: Option<String>,
    pub serial: Option<String>,
    pub guid: Option<String>,
}

/// Parse a device key name as upstream does; `None` where upstream's
/// `result[1]`/`result[2]` throws `IndexOutOfRange` (the row is dropped).
pub fn parse_wpd_key_name(key_name: &str) -> Option<WpdName> {
    let mut name = None;
    if key_name.contains("##") {
        name = key_name.split("##").nth(1);
    }
    if key_name.contains("??") {
        name = key_name.split("??").nth(1);
    }
    let (device, serial) = match name {
        Some(n) => {
            let mut parts = n.split('#').skip(1);
            let device = parts.next()?;
            let serial = parts.next()?;
            (Some(device.to_owned()), Some(serial.to_owned()))
        }
        None => (None, None),
    };
    Some(WpdName {
        device,
        serial,
        guid: first_guid(key_name).map(str::to_owned),
    })
}

/// `length` ASCII hex digits at the start of `b`.
fn hex_run(b: &[u8], length: usize) -> bool {
    b.get(..length)
        .is_some_and(|r| r.iter().all(u8::is_ascii_hexdigit))
}

/// The unbraced body `8-4-4-4-12` hex digits followed by `}` at the start of
/// `b`; its length including the `}`.
fn guid_body(b: &[u8]) -> Option<usize> {
    let mut at = 0usize;
    for (i, run) in [8usize, 4, 4, 4, 12].into_iter().enumerate() {
        let rest = b.get(at..)?;
        if !hex_run(rest, run) {
            return None;
        }
        at = at.checked_add(run)?;
        let sep = if i < 4 { b'-' } else { b'}' };
        if b.get(at) != Some(&sep) {
            return None;
        }
        at = at.checked_add(1)?;
    }
    Some(at)
}

/// The first (leftmost) match of upstream's GUID regex
/// `[{]?[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}[}]`. A start at a
/// `{` can only match with it (the body never begins with `{`); any other
/// start matches the unbraced body.
fn first_guid(s: &str) -> Option<&str> {
    let b = s.as_bytes();
    (0..b.len()).find_map(|start| {
        let rest = b.get(start..)?;
        let len = if rest.first() == Some(&b'{') {
            rest.get(1..)
                .and_then(guid_body)
                .and_then(|n| n.checked_add(1))
        } else {
            guid_body(rest)
        }?;
        // Every byte of a match is ASCII, so both ends are char boundaries.
        s.get(start..start.checked_add(len)?)
    })
}

/// One device key's inputs.
#[derive(Debug, Clone)]
pub struct WpdDevice {
    pub key_name: String,
    /// The device key's path without its leading `\`.
    pub key_path: String,
    pub last_write: DateTime<Utc>,
    pub friendly_name: Option<String>,
}

/// One device key's row, or `None` where upstream drops it.
pub fn wpd_row(d: &WpdDevice) -> Option<PluginRow> {
    let n = parse_wpd_key_name(&d.key_name)?;
    let s = |o: Option<String>| o.unwrap_or_default();
    let (device, serial, guid) = (s(n.device), s(n.serial), s(n.guid));
    let friendly = d.friendly_name.clone().unwrap_or_default();
    let ts = Some(d.last_write);
    Some(PluginRow {
        batch_value_name: "Multiple".to_owned(),
        batch_value_data1: format!("Device: {device} SerialNumber: {serial} Guid: {guid}"),
        batch_value_data2: format!("FriendlyName: {friendly}"),
        batch_value_data3: format!("Timestamp: {}", lit(ts)),
        detail_columns: vec![
            ("Timestamp".to_owned(), iso(ts)),
            ("BatchKeyPath".to_owned(), d.key_path.clone()),
            ("Device".to_owned(), device),
            ("BatchValueName".to_owned(), "Multiple".to_owned()),
            ("SerialNumber".to_owned(), serial),
            ("Guid".to_owned(), guid),
            ("FriendlyName".to_owned(), friendly),
        ],
    })
}

impl RegistryPlugin for WindowsPortableDevices {
    fn plugin_name(&self) -> &'static str {
        "WindowsPortableDevices"
    }

    fn key_paths(&self) -> &[&'static str] {
        &[r"Microsoft\Windows Portable Devices"]
    }

    fn process_with_hive(
        &self,
        key: &mut CellKeyNode,
        _values: &[PluginValue],
        hive: &mut Hive,
    ) -> Vec<PluginRow> {
        // `Devices` and its device keys with their values.
        let wpd = snapshot(hive, key, 2);
        let Some(devices) = wpd.subkey("Devices") else {
            return Vec::new();
        };
        devices
            .subkeys
            .iter()
            .filter_map(|k| {
                wpd_row(&WpdDevice {
                    key_name: k.name.clone(),
                    key_path: k.path.clone(),
                    last_write: k.last_write,
                    friendly_name: str_value(k, "FriendlyName"),
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn some(s: &str) -> Option<String> {
        Some(s.to_owned())
    }

    #[test]
    fn wpd_parses_usbstor_style_key() {
        let n = parse_wpd_key_name(
            "SWD#WPDBUSENUM#_??_USBSTOR#DISK&VEN_SANDISK&PROD_CRUZER&REV_1.26#\
             20043512300FC3A1D3F3&0#{53F56307-B6BF-11D0-94F2-00A0C91EFB8B}",
        )
        .unwrap();
        assert_eq!(n.device, some("DISK&VEN_SANDISK&PROD_CRUZER&REV_1.26"));
        assert_eq!(n.serial, some("20043512300FC3A1D3F3&0"));
        assert_eq!(n.guid, some("{53F56307-B6BF-11D0-94F2-00A0C91EFB8B}"));
    }

    #[test]
    fn wpd_split_takes_segment_between_separators() {
        let n = parse_wpd_key_name("a??_X#dev#ser??tail").unwrap();
        assert_eq!(n.device, some("dev"));
        assert_eq!(n.serial, some("ser"));
        assert_eq!(n.guid, None);
        // `##` then `??`: the `??` split of the whole key name wins.
        let n = parse_wpd_key_name("p##_A#d1#s1##q??_B#d2#s2").unwrap();
        assert_eq!((n.device, n.serial), (some("d2"), some("s2")));
        let n = parse_wpd_key_name("p##_A#d1#s1##tail").unwrap();
        assert_eq!((n.device, n.serial), (some("d1"), some("s1")));
    }

    #[test]
    fn wpd_short_name_drops_row() {
        assert_eq!(parse_wpd_key_name("x??onlyone"), None);
        assert_eq!(parse_wpd_key_name("x??a#b"), None);
        assert_eq!(parse_wpd_key_name("x##"), None);
    }

    #[test]
    fn wpd_no_separator_has_only_guid() {
        let n = parse_wpd_key_name("{0a1b2c3d-0000-1111-2222-333344445555}").unwrap();
        assert_eq!(n.device, None);
        assert_eq!(n.serial, None);
        assert_eq!(n.guid, some("{0a1b2c3d-0000-1111-2222-333344445555}"));
    }

    #[test]
    fn wpd_guid_scan_matches_upstream_regex() {
        let g = |s: &str| first_guid(s).map(str::to_owned);
        // The `{` is optional, the `}` required.
        assert_eq!(
            g("x0a1b2c3d-0000-1111-2222-333344445555}y"),
            some("0a1b2c3d-0000-1111-2222-333344445555}")
        );
        assert_eq!(g("{0a1b2c3d-0000-1111-2222-333344445555"), None);
        // `{{`: the match starts at the second brace.
        assert_eq!(
            g("{{0a1b2c3d-0000-1111-2222-333344445555}"),
            some("{0a1b2c3d-0000-1111-2222-333344445555}")
        );
        // A failed candidate does not hide a later one; the first one wins.
        assert_eq!(
            g(
                "{zzzzzzzz-0000-1111-2222-333344445555} AAAAAAAA-0000-1111-2222-333344445555} \
               {BBBBBBBB-0000-1111-2222-333344445555}"
            ),
            some("AAAAAAAA-0000-1111-2222-333344445555}")
        );
        // Non-ASCII around a match.
        assert_eq!(
            g("é{0a1b2c3d-0000-1111-2222-333344445555}é"),
            some("{0a1b2c3d-0000-1111-2222-333344445555}")
        );
        assert_eq!(g(""), None);
    }

    #[test]
    fn wpd_row_shapes() {
        let row = wpd_row(&WpdDevice {
            key_name: "x??_P#DEV#SER??{0a1b2c3d-0000-1111-2222-333344445555}".into(),
            key_path: r"ROOT\Microsoft\Windows Portable Devices\Devices\x".into(),
            last_write: Utc.with_ymd_and_hms(2024, 1, 2, 3, 4, 5).unwrap()
                + chrono::Duration::nanoseconds(123_456_700),
            friendly_name: some("Friendly"),
        })
        .unwrap();
        assert_eq!(row.batch_value_name, "Multiple");
        assert_eq!(
            row.batch_value_data1,
            "Device: DEV SerialNumber: SER Guid: {0a1b2c3d-0000-1111-2222-333344445555}"
        );
        assert_eq!(row.batch_value_data2, "FriendlyName: Friendly");
        assert_eq!(
            row.batch_value_data3,
            "Timestamp: 2024-01-02 03:04:05.1234567"
        );
        let header: Vec<&str> = row.detail_columns.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(
            header.join(","),
            "Timestamp,BatchKeyPath,Device,BatchValueName,SerialNumber,Guid,FriendlyName"
        );
        assert_eq!(row.detail_columns[0].1, "2024-01-02T03:04:05.1234567Z");
        assert_eq!(
            row.detail_columns[1].1,
            r"ROOT\Microsoft\Windows Portable Devices\Devices\x"
        );
    }
}
