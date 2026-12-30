//! Port of RegistryPlugin.BluetoothServicesBthPort 2026.10
//! (BluetoothBthPort.cs + ValuesOut.cs): paired Bluetooth devices, their
//! names and when each was last seen.
//!
//! Fires on SYSTEM at `ControlSet00*\Services\BTHPORT\Parameters\Devices`.
//!
//! Detail-CSV columns (RECmd 2026.10, measured):
//!   Name, BatchKeyPath, Address, BatchValueName, LastSeen
//!
//! Batch row (ValuesOut):
//!   ValueName  = "Name/LastSeen"
//!   ValueData1 = "Name: {name}"
//!   ValueData2 = "Last seen: {recmd literal}", or "Last seen: "
//!   ValueData3 = "Address: {address}"
//!
//! `ProcessKey`: for each device subkey that has subkeys of its own, the
//! device itself and then each of its subkeys that has subkeys of its own
//! give one row, when that key has a `Name` value. The Address is always the
//! device subkey's name. The whole walk sits in one `try`: the first LastSeen
//! that `BitConverter.ToUInt64` or `FromFileTime` rejects ends it, keeping the
//! rows already made.

use chrono::{DateTime, Utc};
use notatin::cell_key_node::CellKeyNode;
use triage_core::timestamp::{dt_to_iso8601, dt_to_recmd_literal, filetime_to_datetime};
use triage_registry::hive::Hive;
use triage_registry::plugin::{PluginRow, PluginValue, RegistryPlugin};

use super::key_snapshot::{snapshot, KeySnapshot};

pub struct BluetoothBthPort;

/// `FromFileTime((long) BitConverter.ToUInt64(raw, 0))`. `Err` where upstream
/// throws: fewer than 8 bytes, or a tick count (after the cast to `i64`,
/// negative above `i64::MAX`) outside what `FromFileTime` accepts.
// `Err` carries no detail: the only consequence upstream is "the walk stops".
#[allow(clippy::result_unit_err)]
pub fn last_seen(raw: &[u8]) -> Result<Option<DateTime<Utc>>, ()> {
    let bytes: [u8; 8] = raw.get(..8).ok_or(())?.try_into().map_err(|_| ())?;
    // `(long)` on a ulong is an unchecked reinterpretation.
    let ticks = u64::from_le_bytes(bytes) as i64;
    filetime_to_datetime(i128::from(ticks)).map(Some).ok_or(())
}

/// `CodePagesEncodingProvider.GetEncoding(1252).GetString(raw)`: cp1252, NULs
/// kept.
pub fn name_cp1252(raw: &[u8]) -> String {
    super::dotnet::cp1252(raw)
}

/// `ProcessVals`: `Ok(None)` for a key without a `Name` value, `Err` where
/// upstream throws (an unreadable LastSeen).
fn process_vals(key: &KeySnapshot, address: &str) -> Result<Option<PluginRow>, ()> {
    let Some(name) = key.value("Name") else {
        return Ok(None);
    };
    let seen = match key.value("LastSeen") {
        Some(v) => last_seen(&v.raw)?,
        None => None,
    };
    let name = name_cp1252(&name.raw);
    Ok(Some(PluginRow {
        batch_value_name: "Name/LastSeen".to_owned(),
        batch_value_data1: format!("Name: {name}"),
        batch_value_data2: format!(
            "Last seen: {}",
            seen.map(dt_to_recmd_literal).unwrap_or_default()
        ),
        batch_value_data3: format!("Address: {address}"),
        detail_columns: vec![
            ("Name".to_owned(), name),
            ("BatchKeyPath".to_owned(), key.path.clone()),
            ("Address".to_owned(), address.to_owned()),
            ("BatchValueName".to_owned(), "Name/LastSeen".to_owned()),
            (
                "LastSeen".to_owned(),
                seen.map(dt_to_iso8601).unwrap_or_default(),
            ),
        ],
    }))
}

/// BluetoothBthPort's rows for one `Devices` key, snapshotted to depth 2
/// (a depth-0 snapshot still carries the true `subkey_count`, which is all
/// the second level needs).
pub fn rows(key: &KeySnapshot) -> Vec<PluginRow> {
    let mut out = Vec::new();
    // The first `Err` ends the walk, as upstream's single `try` does.
    let _ = walk(key, &mut out);
    out
}

fn walk(key: &KeySnapshot, out: &mut Vec<PluginRow>) -> Result<(), ()> {
    for device in key.subkeys.iter().filter(|k| k.subkey_count != 0) {
        out.extend(process_vals(device, &device.name)?);
        for sub in device.subkeys.iter().filter(|k| k.subkey_count != 0) {
            out.extend(process_vals(sub, &device.name)?);
        }
    }
    Ok(())
}

impl RegistryPlugin for BluetoothBthPort {
    fn plugin_name(&self) -> &'static str {
        "BluetoothBthPort"
    }

    fn key_paths(&self) -> &[&'static str] {
        &[r"ControlSet00*\Services\BTHPORT\Parameters\Devices"]
    }

    fn process_with_hive(
        &self,
        key: &mut CellKeyNode,
        _values: &[PluginValue],
        hive: &mut Hive,
    ) -> Vec<PluginRow> {
        rows(&snapshot(hive, key, 2))
    }
}

#[cfg(test)]
mod tests {
    use super::super::key_snapshot::{binary, dword, node, qword};
    use super::*;

    const PATH: &str = r"ROOT\ControlSet001\Services\BTHPORT\Parameters\Devices";
    /// 2024-01-17 21:20:00 UTC as a FILETIME (the generator's `FT`).
    const FT: u64 = 133_500_000_000_000_000;
    const SEC: u64 = 10_000_000;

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

    /// A key under `parent` with `values` and `subkeys`.
    fn key(
        parent: &str,
        name: &str,
        values: Vec<PluginValue>,
        subkeys: Vec<KeySnapshot>,
    ) -> KeySnapshot {
        node(&format!(r"{parent}\{name}"), name, values, subkeys)
    }

    /// The `basic` synthetic SYSTEM hive's Devices key.
    fn basic() -> KeySnapshot {
        let dev = format!(r"{PATH}\001122aabbcc");
        let inner = format!(r"{dev}\Inner");
        node(
            PATH,
            "Devices",
            Vec::new(),
            vec![
                key(
                    PATH,
                    "001122aabbcc",
                    vec![
                        binary("Name", b"Caf\xe9 Speaker\0"),
                        qword("LastSeen", FT + 6 * SEC),
                    ],
                    vec![
                        key(&dev, "CachedServices", vec![dword("x", 1)], Vec::new()),
                        key(
                            &dev,
                            "Inner",
                            vec![binary("Name", b"Inner\0")],
                            vec![key(&inner, "Deeper", Vec::new(), Vec::new())],
                        ),
                    ],
                ),
                key(PATH, "ffeeddccbbaa", Vec::new(), Vec::new()),
            ],
        )
    }

    /// The `edge` synthetic SYSTEM hive's Devices key: no LastSeen, then a
    /// 4-byte LastSeen (throws upstream), then a device never reached.
    fn edge() -> KeySnapshot {
        let dev = |name: &str, values: Vec<PluginValue>| {
            let p = format!(r"{PATH}\{name}");
            key(
                PATH,
                name,
                values,
                vec![key(&p, "s", Vec::new(), Vec::new())],
            )
        };
        node(
            PATH,
            "Devices",
            Vec::new(),
            vec![
                dev("aaaaaaaaaaaa", vec![binary("Name", b"NoTime")]),
                dev(
                    "bbbbbbbbbbbb",
                    vec![binary("Name", b"Short"), binary("LastSeen", &[1, 2, 3, 4])],
                ),
                dev("cccccccccccc", vec![binary("Name", b"After")]),
            ],
        )
    }

    #[test]
    fn bluetooth_name_is_cp1252_and_keeps_nul() {
        assert_eq!(name_cp1252(b"Caf\xe9 Speaker\0"), "Café Speaker\0");
        // 0x80 is the euro sign in cp1252, not U+0080 as in Latin-1.
        assert_eq!(name_cp1252(b"\x80"), "\u{20ac}");
    }

    #[test]
    fn bluetooth_last_seen_reads_le_u64_as_filetime() {
        let t = last_seen(&(FT + 6 * SEC).to_le_bytes()).unwrap().unwrap();
        assert_eq!(dt_to_recmd_literal(t), "2024-01-17 21:20:06.0000000");
        // Only the first 8 bytes count.
        let mut long = (FT + 6 * SEC).to_le_bytes().to_vec();
        long.extend_from_slice(&[0xFF; 4]);
        assert_eq!(last_seen(&long), Ok(Some(t)));
        // Tick 0 is the 1601 epoch, a valid FromFileTime.
        assert!(last_seen(&[0; 8]).unwrap().is_some());
        assert_eq!(last_seen(&[1, 2, 3, 4]), Err(()));
        assert_eq!(last_seen(&[]), Err(()));
        // Above i64::MAX the cast goes negative, which FromFileTime rejects.
        assert_eq!(last_seen(&u64::MAX.to_le_bytes()), Err(()));
        // Past 9999-12-31 is out of range too.
        assert_eq!(last_seen(&(i64::MAX as u64).to_le_bytes()), Err(()));
    }

    #[test]
    fn bluetooth_rows_walk_two_levels() {
        let r = rows(&basic());
        let b: Vec<_> = r.iter().map(batch).collect();
        assert_eq!(
            b,
            [
                (
                    "Name/LastSeen",
                    "Name: Café Speaker\0",
                    "Last seen: 2024-01-17 21:20:06.0000000",
                    "Address: 001122aabbcc"
                ),
                (
                    "Name/LastSeen",
                    "Name: Inner\0",
                    "Last seen: ",
                    "Address: 001122aabbcc"
                ),
            ]
        );
        let dev = format!(r"{PATH}\001122aabbcc");
        let inner = format!(r"{dev}\Inner");
        assert_eq!(
            detail(&r[0]),
            [
                ("Name", "Café Speaker\0"),
                ("BatchKeyPath", dev.as_str()),
                ("Address", "001122aabbcc"),
                ("BatchValueName", "Name/LastSeen"),
                ("LastSeen", "2024-01-17T21:20:06.0000000Z"),
            ]
        );
        assert_eq!(
            detail(&r[1]),
            [
                ("Name", "Inner\0"),
                ("BatchKeyPath", inner.as_str()),
                ("Address", "001122aabbcc"),
                ("BatchValueName", "Name/LastSeen"),
                ("LastSeen", ""),
            ]
        );
    }

    #[test]
    fn bluetooth_key_without_name_gives_nothing_but_its_subkeys_still_count() {
        let dev = format!(r"{PATH}\001122aabbcc");
        let k = node(
            PATH,
            "Devices",
            Vec::new(),
            vec![key(
                PATH,
                "001122aabbcc",
                vec![qword("LastSeen", FT)],
                vec![key(
                    &dev,
                    "Inner",
                    vec![binary("Name", b"Inner\0")],
                    vec![key(
                        &format!(r"{dev}\Inner"),
                        "Deeper",
                        Vec::new(),
                        Vec::new(),
                    )],
                )],
            )],
        );
        let r = rows(&k);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].batch_value_data1, "Name: Inner\0");
        assert_eq!(r[0].batch_value_data3, "Address: 001122aabbcc");
    }

    #[test]
    fn bluetooth_short_last_seen_stops_walk() {
        let r = rows(&edge());
        let b: Vec<_> = r.iter().map(batch).collect();
        assert_eq!(
            b,
            [(
                "Name/LastSeen",
                "Name: NoTime",
                "Last seen: ",
                "Address: aaaaaaaaaaaa"
            )]
        );
    }
}
