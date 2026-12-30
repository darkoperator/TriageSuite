//! Port of RegistryPlugin.TerminalServerClient 2026.10
//! (TerminalServerClient.cs + ValuesOut.cs): RDP servers this user connected
//! to, with the username hint and MRU order.
//!
//! Fires on NTUSER.DAT at `Software\Microsoft\Terminal Server Client`.
//!
//! Detail-CSV columns (RECmd 2026.10, measured):
//!   HostName, BatchKeyPath, Username, BatchValueName, MRUPosition, LastModified
//!
//! Batch row (ValuesOut):
//!   ValueName  = "UsernameHint", or "" when the server has none
//!   ValueData1 = "{host}"
//!   ValueData2 = "User: {hint|<None>}, MRU: {mru}"
//!   ValueData3 = "Last modified: {yyyy-MM-dd HH:mm:ss.fffffff}"
//!
//! `ProcessKey`: every value of the `Default` subkey maps its data (a host)
//! to `int.Parse(name.Remove(0, 3))`; then each `Servers` subkey is one row,
//! its MRU position looked up by host (-1 when absent). The whole walk sits
//! in one `try`, and every way it can throw (a name shorter than three
//! characters, an unparsable position, a host listed twice) happens before
//! the first row, so any of them yields no rows at all.

use std::collections::HashMap;

use notatin::cell_key_node::CellKeyNode;
use triage_core::timestamp::{dt_to_iso8601, dt_to_recmd_literal};
use triage_registry::hive::Hive;
use triage_registry::plugin::{PluginRow, PluginValue, RegistryPlugin};

use super::dotnet::parse_i32;
use super::key_snapshot::{snapshot, KeySnapshot};

pub struct TerminalServerClient;

/// TerminalServerClient's rows for one `Terminal Server Client` key,
/// snapshotted to depth 2 (`Servers\<host>` values).
pub fn rows(key: &KeySnapshot) -> Vec<PluginRow> {
    let Some(default) = key.subkey("Default") else {
        return Vec::new();
    };
    let mut mru_order: HashMap<&str, i32> = HashMap::new();
    for v in &default.values {
        let Some(pos) = remove_first_3(&v.name).and_then(parse_i32) else {
            return Vec::new();
        };
        // `Dictionary.Add` throws on a duplicate key.
        if mru_order.insert(v.value_data.as_str(), pos).is_some() {
            return Vec::new();
        }
    }
    let Some(servers) = key.subkey("Servers") else {
        return Vec::new();
    };
    servers
        .subkeys
        .iter()
        .map(|server| {
            let host = server.name.as_str();
            let mru = mru_order.get(host).copied().unwrap_or(-1);
            let hint_val = server.value("UsernameHint");
            let hint = hint_val.map_or("<None>", |v| v.value_data.as_str());
            let value_name = hint_val.map(|v| v.name.clone()).unwrap_or_default();
            PluginRow {
                batch_value_name: value_name.clone(),
                batch_value_data1: host.to_owned(),
                batch_value_data2: format!("User: {hint}, MRU: {mru}"),
                batch_value_data3: format!(
                    "Last modified: {}",
                    dt_to_recmd_literal(server.last_write)
                ),
                detail_columns: vec![
                    ("HostName".to_owned(), host.to_owned()),
                    ("BatchKeyPath".to_owned(), key.path.clone()),
                    ("Username".to_owned(), hint.to_owned()),
                    ("BatchValueName".to_owned(), value_name),
                    ("MRUPosition".to_owned(), mru.to_string()),
                    ("LastModified".to_owned(), dt_to_iso8601(server.last_write)),
                ],
            }
        })
        .collect()
}

/// `s.Remove(0, 3)` over UTF-16 code units. `None` where .NET throws (fewer
/// than three units) and where the cut would split a surrogate pair: the
/// remainder would then open with a lone surrogate, which `int.Parse`
/// rejects anyway.
fn remove_first_3(s: &str) -> Option<&str> {
    let mut units = 0usize;
    for (i, c) in s.char_indices() {
        if units == 3 {
            return s.get(i..);
        }
        if units > 3 {
            return None;
        }
        units = units.saturating_add(c.len_utf16());
    }
    (units == 3).then_some("")
}

impl RegistryPlugin for TerminalServerClient {
    fn plugin_name(&self) -> &'static str {
        "TerminalServerClient"
    }

    fn key_paths(&self) -> &[&'static str] {
        &[r"Software\Microsoft\Terminal Server Client"]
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
    use super::super::key_snapshot::{node, sz};
    use super::*;

    const PATH: &str = r"ROOT\Software\Microsoft\Terminal Server Client";

    /// A TSC key holding `default` values and `servers` (name, last write,
    /// values), either subkey left out when `None`.
    fn tsc(
        default: Option<Vec<PluginValue>>,
        servers: Option<Vec<(&str, &str, Vec<PluginValue>)>>,
    ) -> KeySnapshot {
        let mut subs = Vec::new();
        if let Some(d) = default {
            subs.push(node(&format!(r"{PATH}\Default"), "Default", d, Vec::new()));
        }
        if let Some(s) = servers {
            let sp = format!(r"{PATH}\Servers");
            let hosts = s
                .into_iter()
                .map(|(n, lw, v)| KeySnapshot {
                    last_write: lw.parse().unwrap(),
                    ..node(&format!(r"{sp}\{n}"), n, v, Vec::new())
                })
                .collect();
            subs.push(node(&sp, "Servers", Vec::new(), hosts));
        }
        node(PATH, "Terminal Server Client", Vec::new(), subs)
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

    fn basic() -> KeySnapshot {
        tsc(
            Some(vec![sz("MRU0", "10.0.0.5"), sz("MRU1", "dc01.corp.local")]),
            Some(vec![
                (
                    "10.0.0.5",
                    "2024-01-17T21:20:02Z",
                    vec![sz("UsernameHint", r"CORP\admin")],
                ),
                ("fileserver", "2024-01-17T21:20:03Z", Vec::new()),
            ]),
        )
    }

    #[test]
    fn tsc_rows_join_servers_with_default_mru() {
        let r = rows(&basic());
        assert_eq!(r.len(), 2);
        assert_eq!(
            batch(&r[0]),
            (
                "UsernameHint",
                "10.0.0.5",
                r"User: CORP\admin, MRU: 0",
                "Last modified: 2024-01-17 21:20:02.0000000"
            )
        );
        assert_eq!(
            batch(&r[1]),
            (
                "",
                "fileserver",
                "User: <None>, MRU: -1",
                "Last modified: 2024-01-17 21:20:03.0000000"
            )
        );
        assert_eq!(
            detail(&r[0]),
            [
                ("HostName", "10.0.0.5"),
                ("BatchKeyPath", PATH),
                ("Username", r"CORP\admin"),
                ("BatchValueName", "UsernameHint"),
                ("MRUPosition", "0"),
                ("LastModified", "2024-01-17T21:20:02.0000000Z"),
            ]
        );
        assert_eq!(
            detail(&r[1]),
            [
                ("HostName", "fileserver"),
                ("BatchKeyPath", PATH),
                ("Username", "<None>"),
                ("BatchValueName", ""),
                ("MRUPosition", "-1"),
                ("LastModified", "2024-01-17T21:20:03.0000000Z"),
            ]
        );
    }

    #[test]
    fn tsc_duplicate_default_host_yields_nothing() {
        // The `edge` synthetic hive's shape.
        let k = tsc(
            Some(vec![sz("MRU0", "a.example"), sz("MRU1", "a.example")]),
            Some(vec![(
                "a.example",
                "2024-01-17T21:20:00Z",
                vec![sz("UsernameHint", "u1")],
            )]),
        );
        assert!(rows(&k).is_empty());
    }

    #[test]
    fn tsc_unparsable_mru_name_yields_no_rows() {
        let servers = || Some(vec![("h", "2024-01-17T21:20:00Z", Vec::new())]);
        for name in ["MR", "MRUx", "MRU", "", "MR\u{1F600}1"] {
            let k = tsc(Some(vec![sz(name, "h")]), servers());
            assert!(rows(&k).is_empty(), "{name:?}");
        }
        // Control: a parsable name does give the row, with .NET's trimming.
        let k = tsc(Some(vec![sz("MRU 4 ", "h")]), servers());
        assert_eq!(rows(&k)[0].batch_value_data2, "User: <None>, MRU: 4");
        // Three UTF-16 units of any kind are cut, not three bytes.
        let k = tsc(Some(vec![sz("\u{e9}\u{e9}\u{e9}7", "h")]), servers());
        assert_eq!(rows(&k)[0].batch_value_data2, "User: <None>, MRU: 7");
    }

    #[test]
    fn tsc_without_default_or_servers_yields_nothing() {
        let hosts = || Some(vec![("h", "2024-01-17T21:20:00Z", Vec::new())]);
        assert!(rows(&tsc(None, hosts())).is_empty());
        assert!(rows(&tsc(Some(vec![sz("MRU0", "h")]), None)).is_empty());
        assert!(rows(&tsc(None, None)).is_empty());
        // An empty Default still lets Servers through.
        assert_eq!(rows(&tsc(Some(Vec::new()), hosts())).len(), 1);
    }
}
