//! Port of RegistryPlugin.AppCompatFlags 2026.10 (AppCompatFlags.cs +
//! ValuesOut.cs + Lznt1.cs): executable paths from the Compatibility
//! Infrastructure Telemetry (CIT) store, LZNT1-compressed.
//!
//! Fires on SOFTWARE at `Microsoft\Windows NT\CurrentVersion\AppCompatFlags\CIT\System`.
//! DFIRBatch has no entry for that key, so only a custom batch runs it, in
//! RECmd as here. Unrelated to `AppCompatFlags2` (NTUSER `Layers` /
//! Compatibility Assistant), a different plugin.
//!
//! Detail-CSV columns (RECmd 2026.10, measured):
//!   Executable, BatchKeyPath, ValueName, BatchValueName
//!
//! Batch row (ValuesOut): ValueName = `""` (BatchValueName is never set
//! upstream), ValueData1 = `{executable}`, ValueData2 = ValueData3 = `""`.
//!
//! `ProcessValues`: each value is `<compSize:i32><decompSize:i32><LZNT1>`.
//! A value under 8 bytes, a non-positive size, or a decompressed size over
//! 16 MiB is skipped. The decompressed bytes (an even count) are UTF-16LE;
//! from the first `\DEV` they split on NUL, and every piece of at least 8
//! UTF-16 units is one executable, one row each, in value order. Each value
//! is caught on its own upstream, and nothing here can fail.

use notatin::cell_key_node::CellKeyNode;
use triage_registry::hive::Hive;
use triage_registry::plugin::{PluginRow, PluginValue, RegistryPlugin};

use super::key_snapshot::{snapshot, KeySnapshot};
use super::lznt1::decompress;

pub struct AppCompatFlags;

/// Upstream's largest accepted decompressed size (16 MiB).
const MAX_DECOMP: i32 = 0x100_0000;

/// `"\DEV"` as UTF-16 units.
const DEV: [u16; 4] = [b'\\' as u16, b'D' as u16, b'E' as u16, b'V' as u16];

/// `BitConverter.ToInt32(raw, pos)`, or `None` past the end.
fn i32_at(raw: &[u8], pos: usize) -> Option<i32> {
    let b = raw.get(pos..pos.checked_add(4)?)?;
    Some(i32::from_le_bytes(b.try_into().ok()?))
}

/// The executable paths in one CIT\System value's raw bytes.
pub fn executables_from_value(raw: &[u8]) -> Vec<String> {
    // compressed size, decompressed size, LZNT1 data
    let (Some(comp), Some(decomp)) = (i32_at(raw, 0), i32_at(raw, 4)) else {
        return Vec::new();
    };
    if comp <= 0 || decomp <= 0 || decomp > MAX_DECOMP {
        return Vec::new();
    }
    let Ok(decomp) = usize::try_from(decomp) else {
        return Vec::new();
    };
    let mut decompressed = vec![0u8; decomp];
    let n = decompress(raw, 8, comp, &mut decompressed);

    // `Encoding.Unicode.GetString(decompressed, 0, n & ~1)`. Splitting and
    // measuring in UTF-16 units before the lossy decode matches .NET: an
    // unpaired surrogate becomes one U+FFFD unit, never NUL or `\DEV`.
    let (pairs, _) = decompressed.get(..n).unwrap_or_default().as_chunks::<2>();
    let units: Vec<u16> = pairs.iter().map(|&p| u16::from_le_bytes(p)).collect();
    let Some(start) = units.windows(DEV.len()).position(|w| w == DEV) else {
        return Vec::new();
    };
    units
        .get(start..)
        .unwrap_or_default()
        .split(|&u| u == 0)
        .filter(|piece| piece.len() >= 8)
        .map(String::from_utf16_lossy)
        .collect()
}

/// AppCompatFlags' rows for one `CIT\System` key, snapshotted to depth 0.
pub fn rows(key: &KeySnapshot) -> Vec<PluginRow> {
    key.values
        .iter()
        .flat_map(|v| {
            executables_from_value(&v.raw)
                .into_iter()
                .map(move |exe| PluginRow {
                    batch_value_name: String::new(),
                    batch_value_data1: exe.clone(),
                    batch_value_data2: String::new(),
                    batch_value_data3: String::new(),
                    detail_columns: vec![
                        ("Executable".to_owned(), exe),
                        ("BatchKeyPath".to_owned(), key.path.clone()),
                        ("ValueName".to_owned(), v.name.clone()),
                        ("BatchValueName".to_owned(), String::new()),
                    ],
                })
        })
        .collect()
}

impl RegistryPlugin for AppCompatFlags {
    fn plugin_name(&self) -> &'static str {
        "AppCompatFlags"
    }

    fn key_paths(&self) -> &[&'static str] {
        &[r"Microsoft\Windows NT\CurrentVersion\AppCompatFlags\CIT\System"]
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
    use super::super::key_snapshot::{binary, node};
    use super::*;
    use triage_testkit::cit::{cit_frame, BASIC_STREAM_HEX, BASIC_TEXT_LEN};
    use triage_testkit::hex::hex_to_bytes;

    const PATH: &str = r"ROOT\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\CIT\System";

    /// `lznt1_compress` of the `edge` SOFTWARE text (308 bytes of UTF-16LE):
    /// the generator's 86-byte stream, from `scripts/make-synthetic-hives.py`
    /// (`edge_software`, which asserts its length).
    const EDGE_STREAM: &str = "53b0005c004400450056000849004300705c0048002841005200984400885300024b00c84f004c005500aa4d007432007c41000c42000c6a43000c44000c54003e01422eb5003e58000600022e9da27830550258861f";
    const EDGE_LEN: i32 = 308;

    /// `lznt1_compress` of `"nothing here\0"` (26 bytes of UTF-16LE), the
    /// generator's `nodev` value.
    const NODEV_STREAM: &str = "1ab0006e006f00740068008069006e0067002000900865007200180000";
    const NODEV_LEN: i32 = 26;

    fn len_i32(b: &[u8]) -> i32 {
        i32::try_from(b.len()).unwrap()
    }

    #[test]
    fn cit_rows_one_per_executable() {
        let c = hex_to_bytes(BASIC_STREAM_HEX);
        let k = node(
            PATH,
            "System",
            vec![binary(
                r"C:\something",
                &cit_frame(len_i32(&c), BASIC_TEXT_LEN, &c),
            )],
            Vec::new(),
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
                    "",
                    r"\DEVICE\HARDDISKVOLUME3\WINDOWS\SYSTEM32\CMD.EXE",
                    "",
                    ""
                ),
                ("", r"\DEVICE\HARDDISKVOLUME3\TOOLS\PSEXEC.EXE", "", ""),
            ]
        );
        let detail: Vec<(&str, &str)> = r[0]
            .detail_columns
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        assert_eq!(
            detail,
            [
                (
                    "Executable",
                    r"\DEVICE\HARDDISKVOLUME3\WINDOWS\SYSTEM32\CMD.EXE"
                ),
                ("BatchKeyPath", PATH),
                ("ValueName", r"C:\something"),
                ("BatchValueName", ""),
            ]
        );
    }

    #[test]
    fn cit_value_guards() {
        const TOOL: &str = r"\DEVICE\HARDDISKVOLUME2\A\B\C\D\TOOL.EXE";
        const X: &str = r"\DEVICE\HARDDISKVOLUME2\X.EXE";
        let real_paths = [TOOL, TOOL, TOOL, X];
        let c = hex_to_bytes(EDGE_STREAM);
        assert_eq!(c.len(), 86);
        let n = hex_to_bytes(NODEV_STREAM);

        let real = cit_frame(len_i32(&c), EDGE_LEN, &c);
        let nodev = cit_frame(len_i32(&n), NODEV_LEN, &n);
        let short = [1u8, 0, 0, 0];
        let huge = cit_frame(4, 0x100_0001, &[0; 4]);
        let trunc = cit_frame(1000, EDGE_LEN, &c[..20]);
        let wrap = cit_frame(0x7FFF_FFFF, EDGE_LEN, &c);
        let nearwrap = cit_frame(0x7FFF_FFF7, EDGE_LEN, &c);

        assert_eq!(executables_from_value(&real), real_paths);
        assert_eq!(executables_from_value(&trunc), [r"\DEVICE\"]);
        assert_eq!(executables_from_value(&nearwrap), real_paths);
        for (name, raw) in [
            ("nodev", &nodev[..]),
            ("short", &short[..]),
            ("huge", &huge[..]),
            ("wrap", &wrap[..]),
        ] {
            assert!(executables_from_value(raw).is_empty(), "{name}");
        }
    }
}
