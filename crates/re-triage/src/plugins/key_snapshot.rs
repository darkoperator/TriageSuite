//! A detached copy of a registry key: its values (as plugins see them) and,
//! to a chosen depth, its subkeys. Upstream plugins walk Registry's
//! `RegistryKey` tree freely; a `KeySnapshot` gives a ported plugin the same
//! shape as plain data, so its row logic is a pure function testable without
//! a hive.

use chrono::{DateTime, Utc};
use notatin::cell_key_node::CellKeyNode;
use notatin::cell_key_value::{CellKeyValue, CellKeyValueDataTypes};
use triage_core::timestamp::filetime_to_datetime;
use triage_registry::deleted::{RecoveredContent, RecoveredKey, RecoveredValue, Recovery};
use triage_registry::hive::Hive;
use triage_registry::plugin::PluginValue;
use triage_registry::value::{
    data_type_from_raw, plugin_raw_bytes, render_value_data, value_content,
};

/// One key: name, root-including path, last write, values and subkeys.
#[derive(Debug, Clone)]
pub struct KeySnapshot {
    pub name: String,
    /// `key.path` without its leading `\` (`ROOT\Software\…`), as upstream's
    /// `RegistryKey.KeyPath`.
    pub path: String,
    pub last_write: DateTime<Utc>,
    pub values: Vec<PluginValue>,
    /// Subkeys, empty when `depth` stopped the walk here.
    pub subkeys: Vec<KeySnapshot>,
    /// The key's true subkey count, even where `depth` cut `subkeys`.
    pub subkey_count: usize,
}

impl KeySnapshot {
    /// The first value named exactly `name` (ordinal, case-sensitive), as
    /// upstream's `Values.FirstOrDefault(t => t.ValueName == name)`.
    pub fn value(&self, name: &str) -> Option<&PluginValue> {
        self.values.iter().find(|v| v.name == name)
    }

    /// The first subkey named exactly `name` (ordinal, case-sensitive).
    pub fn subkey(&self, name: &str) -> Option<&KeySnapshot> {
        self.subkeys.iter().find(|k| k.name == name)
    }
}

/// Snapshot `key`, descending `depth` levels of subkeys. Depth 0 is values
/// only (the subkey count is still taken).
///
/// With a recovery overlay attached to the hive ([`Hive::attach_recovery`],
/// RETriage's default `--recover true`), this is [`snapshot_recovered`]:
/// the snapshot holds what Registry's `key.Values` and `key.SubKeys` hold,
/// recovered values and deleted subkeys included, at every depth. Without
/// one it is the live tree.
pub fn snapshot(hive: &mut Hive, key: &mut CellKeyNode, depth: usize) -> KeySnapshot {
    let recovery = hive.recovery();
    snapshot_recovered(hive, key, depth, recovery.as_deref())
}

/// [`snapshot`] of the tree Registry builds with recovery on: at every
/// level a live key's values are followed by its extra values and its
/// subkeys by the deleted keys hung under it, and a deleted key brings its
/// recovered subtree. With `recovery` `None` this is [`snapshot`].
pub fn snapshot_recovered(
    hive: &mut Hive,
    key: &mut CellKeyNode,
    depth: usize,
    recovery: Option<&Recovery>,
) -> KeySnapshot {
    let extra = recovery.map_or(&[][..], |r| r.extra_values_of(key));
    let deleted = recovery.map_or(&[][..], |r| r.deleted_sub_keys_of(key));
    let values = key
        .value_iter()
        .map(|v| plugin_value(&v))
        .chain(extra.iter().map(recovered_plugin_value))
        .collect();
    let mut children = hive.sub_keys(key);
    let subkey_count = children.len().saturating_add(deleted.len());
    let subkeys = match depth.checked_sub(1) {
        Some(next) => {
            let mut subkeys: Vec<KeySnapshot> = children
                .iter_mut()
                .map(|c| snapshot_recovered(hive, c, next, recovery))
                .collect();
            subkeys.extend(deleted.iter().map(|d| recovered_snapshot(d, next)));
            subkeys
        }
        None => Vec::new(),
    };
    KeySnapshot {
        name: key.key_name.clone(),
        path: key.path.trim_start_matches('\\').to_owned(),
        last_write: key.last_key_written_date_and_time(),
        values,
        subkeys,
        subkey_count,
    }
}

/// A recovered key as a [`KeySnapshot`], `depth` levels down. A last write
/// outside FILETIME's range (where Registry's `LastWriteTime` throws) reads
/// as the 1601 epoch.
pub fn recovered_snapshot(key: &RecoveredKey, depth: usize) -> KeySnapshot {
    let subkeys = match depth.checked_sub(1) {
        Some(next) => key
            .sub_keys
            .iter()
            .map(|k| recovered_snapshot(k, next))
            .collect(),
        None => Vec::new(),
    };
    KeySnapshot {
        name: key.name.clone(),
        path: key.path.trim_start_matches('\\').to_owned(),
        last_write: key
            .last_write()
            .or_else(|| filetime_to_datetime(0))
            .unwrap_or_default(),
        values: key.values.iter().map(recovered_plugin_value).collect(),
        subkeys,
        subkey_count: key.sub_keys.len(),
    }
}

/// A value as `batch.rs::dump_key` hands it to plugins.
pub fn plugin_value(v: &CellKeyValue) -> PluginValue {
    let content = value_content(v);
    PluginValue {
        name: v.get_pretty_name(),
        raw: plugin_raw_bytes(&content),
        value_data: render_value_data(&content),
        data_type: v.data_type,
    }
}

/// A recovered value as plugins see it, built as [`plugin_value`] builds a
/// live one, from the decoded content. Where Registry's `ValueData` is the
/// data block itself ([`RecoveredContent::Hex`]), `value_data` is that hex
/// and `raw` the data (`ValueDataRaw`). A type Registry does not name is
/// `REG_UNKNOWN`.
pub fn recovered_plugin_value(v: &RecoveredValue) -> PluginValue {
    let block = v.block();
    let (raw, value_data) = match v.content_of(&block) {
        RecoveredContent::Value(content) => {
            (plugin_raw_bytes(&content), render_value_data(&content))
        }
        RecoveredContent::Hex(hex) => (v.raw_of(&block), hex),
    };
    PluginValue {
        name: v.name.clone(),
        raw,
        value_data,
        data_type: data_type_from_raw(v.data_type_raw)
            .unwrap_or(CellKeyValueDataTypes::REG_UNKNOWN),
    }
}

#[cfg(test)]
use notatin::cell_value::CellValue;

#[cfg(test)]
fn from_content(name: &str, content: CellValue, data_type: CellKeyValueDataTypes) -> PluginValue {
    PluginValue {
        name: name.to_owned(),
        raw: plugin_raw_bytes(&content),
        value_data: render_value_data(&content),
        data_type,
    }
}

/// A synthetic REG_SZ value (NUL-terminated UTF-16 in a data cell) for a
/// `RegfBuilder` hive.
#[cfg(test)]
pub(crate) fn sz_vk(name: &str, s: &str) -> triage_testkit::regf::Vk {
    use triage_testkit::regf::{Vk, VkData, VkName};
    Vk {
        name: VkName::Latin1(name.as_bytes().to_vec()),
        data_type: 1,
        data: VkData::Cell {
            data: s
                .encode_utf16()
                .chain([0])
                .flat_map(u16::to_le_bytes)
                .collect(),
            slack: Vec::new(),
        },
        cell_slack: Vec::new(),
    }
}

/// `image` written as an NTUSER.DAT and opened as RETriage opens a hive at
/// its default `--recover true`: notatin's recovery off, the recovery
/// overlay built and attached.
#[cfg(test)]
pub(crate) fn open_recovered(image: &[u8]) -> (tempfile::TempDir, Hive) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("NTUSER.DAT");
    std::fs::write(&path, image).unwrap();
    let mut hive = Hive::open(&path, &[], false).unwrap();
    let recovery = Recovery::build(&mut hive);
    hive.attach_recovery(std::sync::Arc::new(recovery));
    (dir, hive)
}

/// A REG_SZ value as `plugin_value` would build it.
#[cfg(test)]
pub(crate) fn sz(name: &str, s: &str) -> PluginValue {
    from_content(
        name,
        CellValue::String(s.to_owned()),
        CellKeyValueDataTypes::REG_SZ,
    )
}

/// A REG_DWORD value as `plugin_value` would build it.
#[cfg(test)]
pub(crate) fn dword(name: &str, n: u32) -> PluginValue {
    from_content(name, CellValue::U32(n), CellKeyValueDataTypes::REG_DWORD)
}

/// A REG_QWORD value as `plugin_value` would build it.
#[cfg(test)]
pub(crate) fn qword(name: &str, n: u64) -> PluginValue {
    from_content(name, CellValue::U64(n), CellKeyValueDataTypes::REG_QWORD)
}

/// A REG_BINARY value as `plugin_value` would build it.
#[cfg(test)]
pub(crate) fn binary(name: &str, bytes: &[u8]) -> PluginValue {
    from_content(
        name,
        CellValue::Binary(bytes.to_vec()),
        CellKeyValueDataTypes::REG_BIN,
    )
}

/// A fully walked key for plugin unit tests: `path` is the whole
/// root-including path, `subkey_count` is `subkeys.len()`, and the last write
/// is the synthetic hives' 2024-01-17 21:20:00 UTC (override it with struct
/// update syntax where a test needs another).
#[cfg(test)]
pub(crate) fn node(
    path: &str,
    name: &str,
    values: Vec<PluginValue>,
    subkeys: Vec<KeySnapshot>,
) -> KeySnapshot {
    use chrono::TimeZone;
    KeySnapshot {
        name: name.to_owned(),
        path: path.to_owned(),
        last_write: Utc.with_ymd_and_hms(2024, 1, 17, 21, 20, 0).unwrap(),
        values,
        subkey_count: subkeys.len(),
        subkeys,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn node_counts_subkeys_and_uses_the_synthetic_last_write() {
        let leaf = node(r"ROOT\K\S", "S", Vec::new(), Vec::new());
        let k = node(r"ROOT\K", "K", vec![sz("A", "x")], vec![leaf]);
        assert_eq!(k.name, "K");
        assert_eq!(k.path, r"ROOT\K");
        assert_eq!(k.subkey_count, 1);
        assert_eq!(k.subkeys[0].subkey_count, 0);
        assert_eq!(k.values.len(), 1);
        assert_eq!(
            k.last_write,
            "2024-01-17T21:20:00Z".parse::<DateTime<Utc>>().unwrap()
        );
    }

    #[test]
    fn value_helpers_build_raw_and_text_like_plugin_value() {
        let s = sz("a", "hi");
        assert_eq!(s.raw, b"h\0i\0\0\0");
        assert_eq!(s.value_data, "hi");
        let d = dword("d", 0x0102_0304);
        assert_eq!(d.raw, [4, 3, 2, 1]);
        assert_eq!(d.value_data, "16909060");
        let q = qword("q", 5);
        assert_eq!(q.raw, 5u64.to_le_bytes());
        assert_eq!(q.value_data, "5");
        let b = binary("b", &[0xde, 0xad]);
        assert_eq!(b.raw, [0xde, 0xad]);
        assert_eq!(b.value_data, "DE-AD");
    }

    /// Over the committed `basic` synthetic NTUSER: below the depth cut the
    /// subkeys are empty while `subkey_count` still holds the true count.
    #[test]
    fn depth_cuts_subkeys_but_keeps_true_count() {
        let hive_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../private/fixtures/recmd/exec/synthetic/basic/ntuser/NTUSER.DAT");
        // Committed under private/, which a public checkout lacks.
        if triage_testkit::skip_if_missing(&hive_path, "RECmd exec synthetic NTUSER") {
            return;
        }
        let mut hive = Hive::open(&hive_path, &[], false).unwrap();
        let mut key = hive
            .get_key(r"Software\Microsoft\Terminal Server Client")
            .unwrap();

        let d1 = snapshot(&mut hive, &mut key, 1);
        assert_eq!(d1.path, r"ROOT\Software\Microsoft\Terminal Server Client");
        assert_eq!(d1.subkey_count, 2);
        let servers = d1.subkey("Servers").unwrap();
        assert!(servers.subkeys.is_empty(), "depth 1 stops at Servers");
        assert_eq!(servers.subkey_count, 2);
        assert_eq!(d1.subkey("Default").unwrap().values.len(), 2);

        let d2 = snapshot(&mut hive, &mut key, 2);
        let servers = d2.subkey("Servers").unwrap();
        let names: Vec<&str> = servers.subkeys.iter().map(|k| k.name.as_str()).collect();
        assert_eq!(names, ["10.0.0.5", "fileserver"]);
        let host = &servers.subkeys[0];
        assert_eq!(
            host.path,
            r"ROOT\Software\Microsoft\Terminal Server Client\Servers\10.0.0.5"
        );
        assert_eq!(
            host.value("UsernameHint").map(|v| v.value_data.as_str()),
            Some(r"CORP\admin")
        );
        assert_eq!(host.subkey_count, 0);

        let d0 = snapshot(&mut hive, &mut key, 0);
        assert!(d0.subkeys.is_empty());
        assert_eq!(d0.subkey_count, 2);
    }

    fn dword_vk(name: &str, v: u32) -> triage_testkit::regf::Vk {
        use triage_testkit::regf::{Vk, VkData, VkName};
        Vk {
            name: VkName::Latin1(name.as_bytes().to_vec()),
            data_type: 4,
            data: VkData::Resident {
                len: 4,
                field: v.to_le_bytes(),
            },
            cell_slack: Vec::new(),
        }
    }

    /// With recovery, a snapshot is Registry's recovered tree: the extra
    /// value after the live one, the deleted subkey after the live one (with
    /// its values and its last write), and the counts to match. Without it,
    /// the live tree.
    #[test]
    fn recovered_snapshot_adds_extra_values_and_deleted_subkeys() {
        use triage_registry::deleted::Recovery;
        use triage_testkit::regf::{DeletedKey, Parent, RegfBuilder};
        const RECENT: i64 = 0x01DC_0000_0000_0000;
        let mut gone = DeletedKey::new(b"Gone", Parent::Root, RECENT);
        gone.values = vec![dword_vk("a", 7)];
        let image = RegfBuilder::new()
            .value(dword_vk("v", 1))
            .free_value(dword_vk("Extra", 5))
            .sub_key(b"Live")
            .deleted_key(gone)
            .build();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("NTUSER.DAT");
        std::fs::write(&path, image).unwrap();
        let mut hive = Hive::open(&path, &[], false).unwrap();
        let recovery = Recovery::build(&mut hive);
        let mut root = hive.root().unwrap();

        let snap = snapshot_recovered(&mut hive, &mut root, 1, Some(&recovery));
        let values: Vec<(&str, &str)> = snap
            .values
            .iter()
            .map(|v| (v.name.as_str(), v.value_data.as_str()))
            .collect();
        assert_eq!(values, [("v", "1"), ("Extra", "5")]);
        assert_eq!(snap.values[1].raw, 5u32.to_le_bytes());
        assert_eq!(snap.values[1].data_type, CellKeyValueDataTypes::REG_DWORD);
        let names: Vec<&str> = snap.subkeys.iter().map(|k| k.name.as_str()).collect();
        assert_eq!(names, ["Live", "Gone"]);
        assert_eq!(snap.subkey_count, 2);
        let gone = snap.subkey("Gone").unwrap();
        assert_eq!(gone.path, r"ROOT\Gone");
        assert_eq!(gone.value("a").map(|v| v.value_data.as_str()), Some("7"));
        assert_eq!(
            Some(gone.last_write),
            filetime_to_datetime(i128::from(RECENT))
        );

        let live = snapshot(&mut hive, &mut root, 1);
        assert_eq!(live.values.len(), 1);
        assert_eq!(live.subkey_count, 1);
        assert_eq!(live.subkeys[0].name, "Live");
    }

    #[test]
    fn lookups_are_ordinal_and_first_match() {
        let leaf = |name: &str| KeySnapshot {
            name: name.to_owned(),
            path: format!(r"ROOT\{name}"),
            last_write: Utc.timestamp_opt(0, 0).unwrap(),
            values: Vec::new(),
            subkeys: Vec::new(),
            subkey_count: 0,
        };
        let mut k = leaf("K");
        k.values = vec![sz("A", "first"), sz("a", "lower"), sz("A", "second")];
        k.subkeys = vec![leaf("S"), leaf("s")];
        k.subkey_count = 2;
        assert_eq!(k.value("A").map(|v| v.value_data.as_str()), Some("first"));
        assert_eq!(k.value("a").map(|v| v.value_data.as_str()), Some("lower"));
        assert!(k.value("B").is_none());
        assert_eq!(k.subkey("s").map(|s| s.path.as_str()), Some(r"ROOT\s"));
        assert!(k.subkey("x").is_none());
    }
}
