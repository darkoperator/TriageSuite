//! The device-property reads RegistryPlugins 2026.10's USB, SWD and USBSTOR
//! plugins share: an `Enum` instance key's `Properties` store, its four PnP
//! FILETIMEs, and the small .NET helpers each plugin repeats (`SplitData`,
//! `FirstOrDefault(t => t.ValueName == name)?.ValueData`).
//!
//! Upstream's `GetData(serialSubKey, guid, num)` walks
//! `Properties\{guid}\{num}` by exact (ordinal) key name and returns the
//! `(default)` value's `ValueDataRaw`:
//! - `{540b947e-8b40-45bc-a8a2-6a0b894cbda2}\0004`: the device name, UTF-16LE
//!   with its trailing NUL kept;
//! - `{83da6326-97a6-4088-9453-a1923f573b29}\0064..0067`: Installed,
//!   FirstInstalled, LastConnected, LastRemoved as 8-byte FILETIMEs.
//!
//! `GetUTC` is `DateTimeOffset.FromFileTime(BitConverter.ToInt64(data))` for an
//! 8-byte value: 0 is the 1601 epoch (not absent), and a negative tick count
//! or one past `DateTime.MaxValue` throws `ArgumentOutOfRangeException`. The
//! throw lands in the plugin's per-vendor-key `try`, so [`FileTimeThrows`]
//! carries it back to the caller, which stops that vendor key.
//!
//! The exact upper bound .NET enforces depends on the host's time zone:
//! `FromFileTime` converts to local time first, so east of UTC it also throws
//! for the last few hours before `DateTime.MaxValue`. We use the UTC range,
//! the bound RECmd has on a UTC host.

use chrono::{DateTime, Utc};
use notatin::cell_key_node::CellKeyNode;
use triage_core::timestamp::{dt_to_iso8601, dt_to_recmd_literal, filetime_to_datetime};
use triage_registry::hive::Hive;

use super::key_snapshot::{plugin_value, KeySnapshot};

const GUID_NAME: &str = "{540b947e-8b40-45bc-a8a2-6a0b894cbda2}";
const GUID_TIMES: &str = "{83da6326-97a6-4088-9453-a1923f573b29}";

/// .NET `DateTimeOffset.FromFileTime` threw (a negative tick count, or one
/// past `DateTime.MaxValue`; the UTC range, see the module doc for the
/// host-time-zone window).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileTimeThrows;

/// Upstream `GetUTC`: `None` for a missing value or one not exactly 8 bytes
/// long, otherwise the FILETIME (0 is 1601-01-01), or `Err` where
/// `FromFileTime` throws.
pub fn prop_time(raw: Option<&[u8]>) -> Result<Option<DateTime<Utc>>, FileTimeThrows> {
    let Some(bytes) = raw.and_then(|r| <[u8; 8]>::try_from(r).ok()) else {
        return Ok(None);
    };
    filetime_to_datetime(i128::from(i64::from_le_bytes(bytes)))
        .map(Some)
        .ok_or(FileTimeThrows)
}

/// The raw `(default)` bytes of an instance's device properties; `None` where
/// any key on the way, or the value, is missing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeviceProps {
    pub device_name: Option<Vec<u8>>,
    pub installed: Option<Vec<u8>>,
    pub first_installed: Option<Vec<u8>>,
    pub last_connected: Option<Vec<u8>>,
    pub last_removed: Option<Vec<u8>>,
}

/// The direct subkey of `key` named exactly `name` (ordinal, as upstream's
/// `SubKeys.FirstOrDefault(t => t.KeyName == name)`).
pub(super) fn child(hive: &mut Hive, key: &mut CellKeyNode, name: &str) -> Option<CellKeyNode> {
    hive.sub_keys(key).into_iter().find(|k| k.key_name == name)
}

/// `GetData`'s last two steps over a GUID key's subkeys (read once per GUID
/// key): the subkey named exactly `num`, then its `(default)` value's raw
/// bytes.
fn default_raw(nums: &[CellKeyNode], num: &str) -> Option<Vec<u8>> {
    nums.iter()
        .find(|k| k.key_name == num)?
        .value_iter()
        .find(|v| v.get_pretty_name() == "(default)")
        .map(|v| plugin_value(&v).raw)
}

/// Read the device-property values of the instance key at
/// `instance_pretty_path` (root-stripped, as `get_pretty_path`).
pub fn read_device_props(hive: &mut Hive, instance_pretty_path: &str) -> DeviceProps {
    let Some(mut instance) = hive.get_key(instance_pretty_path) else {
        return DeviceProps::default();
    };
    let Some(mut props) = child(hive, &mut instance, "Properties") else {
        return DeviceProps::default();
    };
    let mut nums = |guid: &str| {
        child(hive, &mut props, guid)
            .map(|mut g| hive.sub_keys(&mut g))
            .unwrap_or_default()
    };
    let name_nums = nums(GUID_NAME);
    let time_nums = nums(GUID_TIMES);
    DeviceProps {
        device_name: default_raw(&name_nums, "0004"),
        installed: default_raw(&time_nums, "0064"),
        first_installed: default_raw(&time_nums, "0065"),
        last_connected: default_raw(&time_nums, "0066"),
        last_removed: default_raw(&time_nums, "0067"),
    }
}

/// The four PnP times, decoded.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PropTimes {
    pub installed: Option<DateTime<Utc>>,
    pub first_installed: Option<DateTime<Utc>>,
    pub last_connected: Option<DateTime<Utc>>,
    pub last_removed: Option<DateTime<Utc>>,
}

/// Decode all four times in upstream's order; `Err` if any one throws.
pub fn prop_times(p: &DeviceProps) -> Result<PropTimes, FileTimeThrows> {
    Ok(PropTimes {
        installed: prop_time(p.installed.as_deref())?,
        first_installed: prop_time(p.first_installed.as_deref())?,
        last_connected: prop_time(p.last_connected.as_deref())?,
        last_removed: prop_time(p.last_removed.as_deref())?,
    })
}

/// Upstream `SplitData`: the segment after the last `;` (`Split(';')[^1]`),
/// the whole string when it has none.
pub fn split_data(s: Option<&str>) -> Option<String> {
    s.map(|s| s.rsplit(';').next().unwrap_or(s).to_owned())
}

/// A time as RECmd embeds it in a batch cell (`yyyy-MM-dd HH:mm:ss.fffffff`),
/// or `""`.
pub fn lit(t: Option<DateTime<Utc>>) -> String {
    t.map(dt_to_recmd_literal).unwrap_or_default()
}

/// A time as a standalone detail cell (ISO 8601), or `""`.
pub fn iso(t: Option<DateTime<Utc>>) -> String {
    t.map(dt_to_iso8601).unwrap_or_default()
}

/// `key.Values.FirstOrDefault(t => t.ValueName == name)?.ValueData`: the
/// first value named exactly `name` (case-sensitive), rendered.
pub fn str_value(key: &KeySnapshot, name: &str) -> Option<String> {
    key.value(name).map(|v| v.value_data.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plugins::key_snapshot::{node, sz};

    #[test]
    fn prop_time_matches_from_file_time() {
        assert_eq!(prop_time(None).ok(), Some(None));
        assert_eq!(prop_time(Some(&[0; 7])).ok(), Some(None));
        assert_eq!(prop_time(Some(&[0; 9])).ok(), Some(None));
        assert_eq!(
            lit(prop_time(Some(&0i64.to_le_bytes())).unwrap()),
            "1601-01-01 00:00:00.0000000"
        );
        assert!(prop_time(Some(&(-1i64).to_le_bytes())).is_err());
        assert!(prop_time(Some(&i64::MAX.to_le_bytes())).is_err());
        // DateTime.MaxValue is the last instant FromFileTime accepts.
        assert_eq!(
            lit(prop_time(Some(&2_650_467_743_999_999_999i64.to_le_bytes())).unwrap()),
            "9999-12-31 23:59:59.9999999"
        );
        assert!(prop_time(Some(&2_650_467_744_000_000_000i64.to_le_bytes())).is_err());
    }

    #[test]
    fn split_data_takes_last_semicolon_segment() {
        assert_eq!(
            split_data(Some("@usb.inf,%usb\\roothub.devicedesc%;USB Root Hub")).as_deref(),
            Some("USB Root Hub")
        );
        assert_eq!(split_data(Some("plain")).as_deref(), Some("plain"));
        assert_eq!(split_data(Some("a;")).as_deref(), Some(""));
        assert_eq!(split_data(Some("")).as_deref(), Some(""));
        assert_eq!(split_data(None), None);
    }

    #[test]
    fn lit_and_iso_render_or_empty() {
        let t = prop_time(Some(&0i64.to_le_bytes())).unwrap();
        assert_eq!(iso(t), "1601-01-01T00:00:00.0000000Z");
        assert_eq!(lit(None), "");
        assert_eq!(iso(None), "");
    }

    #[test]
    fn str_value_matches_name_case_sensitively() {
        let k = node(
            r"ROOT\X",
            "X",
            vec![sz("service", "lower"), sz("Service", "usbhub")],
            vec![],
        );
        assert_eq!(str_value(&k, "Service").as_deref(), Some("usbhub"));
        assert_eq!(str_value(&k, "SERVICE"), None);
    }

    #[test]
    fn prop_times_throws_if_any_time_throws() {
        let ok = DeviceProps {
            installed: Some(0i64.to_le_bytes().to_vec()),
            ..DeviceProps::default()
        };
        let t = prop_times(&ok).unwrap();
        assert_eq!(lit(t.installed), "1601-01-01 00:00:00.0000000");
        assert_eq!(t.last_removed, None);
        let bad = DeviceProps {
            last_removed: Some((-5i64).to_le_bytes().to_vec()),
            ..ok
        };
        assert_eq!(prop_times(&bad), Err(FileTimeThrows));
    }
}
