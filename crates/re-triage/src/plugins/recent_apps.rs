//! Port of RegistryPlugin.RecentApps 2026.10 (RecentApps.cs + ValuesOut.cs):
//! apps Windows Search recorded as launched, with launch count, last access
//! and the documents each opened.
//!
//! Fires on NTUSER.DAT at `Software\Microsoft\Windows\CurrentVersion\Search\RecentApps`.
//!
//! Detail-CSV columns (RECmd 2026.10, measured):
//!   KeyName, BatchKeyPath, AppId, BatchValueName, AppPath, LastAccessed,
//!   LaunchCount, RecentDocs
//!
//! Batch row (ValuesOut):
//!   ValueName  = "Multiple"
//!   ValueData1 = "AppId: {id} App path: {path}"
//!   ValueData2 = "Last Accessed: {yyyy-MM-dd HH:mm:ss.fffffff}"
//!   ValueData3 = "Launch count: {n}"
//!
//! `ProcessValues`: one row per app subkey, in order. `LastAccessedTime` goes
//! through `DateTimeOffset.FromFileTime(long.Parse(..))` and `LaunchCount`
//! through `int.Parse`; each `RecentItems` subkey adds
//! `"{DisplayName}/{Path}: {LastAccessed}"` to `RecentDocs`, joined with `,`,
//! its time also parsed with `long.Parse` + `FromFileTime`. The whole walk sits
//! in one `try`: the first missing or unparsable value ends the output, the
//! current app included, and keeps the rows already added.

use chrono::{DateTime, Utc};
use notatin::cell_key_node::CellKeyNode;
use triage_core::timestamp::{dt_to_iso8601, dt_to_recmd_literal, filetime_to_datetime};
use triage_registry::hive::Hive;
use triage_registry::plugin::{PluginRow, PluginValue, RegistryPlugin};

use super::dotnet::{en_us_offset_string, parse_i32, parse_i64};
use super::key_snapshot::{snapshot, KeySnapshot};

pub struct RecentApps;

/// `DateTimeOffset.FromFileTime(long.Parse(s))`: `None` where either throws
/// (not a .NET integer, or a FILETIME outside `DateTime`'s range).
pub fn filetime_text(s: &str) -> Option<DateTime<Utc>> {
    parse_i64(s).and_then(|n| filetime_to_datetime(i128::from(n)))
}

/// The `ValueData` of the first value named `name`, as upstream's
/// `Values.FirstOrDefault(t => t.ValueName == name)?.ValueData`.
fn data<'a>(key: &'a KeySnapshot, name: &str) -> Option<&'a str> {
    key.value(name).map(|v| v.value_data.as_str())
}

/// RecentApps' rows for one `RecentApps` key, snapshotted to depth 3
/// (`<app>\RecentItems\<item>` values).
pub fn rows(key: &KeySnapshot) -> Vec<PluginRow> {
    let mut out = Vec::new();
    for app in &key.subkeys {
        match app_row(app) {
            Some(row) => out.push(row),
            None => break,
        }
    }
    out
}

/// One app's row, or `None` where upstream throws.
fn app_row(app: &KeySnapshot) -> Option<PluginRow> {
    let app_id = data(app, "AppId").unwrap_or_default();
    let app_path = data(app, "AppPath").unwrap_or_default();
    let last_accessed = data(app, "LastAccessedTime").and_then(filetime_text)?;
    let launch_count = data(app, "LaunchCount").and_then(parse_i32)?;
    let mut docs = Vec::new();
    if let Some(items) = app.subkey("RecentItems") {
        for item in &items.subkeys {
            let display = data(item, "DisplayName").unwrap_or_default();
            let t = data(item, "LastAccessedTime").and_then(filetime_text)?;
            let path = data(item, "Path").unwrap_or_default();
            docs.push(format!("{display}/{path}: {}", en_us_offset_string(t)));
        }
    }
    Some(PluginRow {
        batch_value_name: "Multiple".to_owned(),
        batch_value_data1: format!("AppId: {app_id} App path: {app_path}"),
        batch_value_data2: format!("Last Accessed: {}", dt_to_recmd_literal(last_accessed)),
        batch_value_data3: format!("Launch count: {launch_count}"),
        detail_columns: vec![
            ("KeyName".to_owned(), app.name.clone()),
            ("BatchKeyPath".to_owned(), app.path.clone()),
            ("AppId".to_owned(), app_id.to_owned()),
            ("BatchValueName".to_owned(), "Multiple".to_owned()),
            ("AppPath".to_owned(), app_path.to_owned()),
            ("LastAccessed".to_owned(), dt_to_iso8601(last_accessed)),
            ("LaunchCount".to_owned(), launch_count.to_string()),
            ("RecentDocs".to_owned(), docs.join(",")),
        ],
    })
}

impl RegistryPlugin for RecentApps {
    fn plugin_name(&self) -> &'static str {
        "RecentApps"
    }

    fn key_paths(&self) -> &[&'static str] {
        &[r"Software\Microsoft\Windows\CurrentVersion\Search\RecentApps"]
    }

    fn process_with_hive(
        &self,
        key: &mut CellKeyNode,
        _values: &[PluginValue],
        hive: &mut Hive,
    ) -> Vec<PluginRow> {
        rows(&snapshot(hive, key, 3))
    }
}

#[cfg(test)]
mod tests {
    use super::super::key_snapshot::{dword, node, qword, sz};
    use super::*;

    const PATH: &str = r"ROOT\Software\Microsoft\Windows\CurrentVersion\Search\RecentApps";
    /// 2024-01-17 21:20:00 UTC as a FILETIME (the generator's `FT`).
    const FT: u64 = 133_500_000_000_000_000;
    const SEC: u64 = 10_000_000;
    const DAY: u64 = 864_000_000_000;

    /// An app subkey with `values` and, when given, `RecentItems` holding one
    /// item per `(name, values)`.
    fn app(
        name: &str,
        values: Vec<PluginValue>,
        items: Option<Vec<(&str, Vec<PluginValue>)>>,
    ) -> KeySnapshot {
        let app_path = format!(r"{PATH}\{name}");
        let subs = items
            .map(|items| {
                let rp = format!(r"{app_path}\RecentItems");
                let kids = items
                    .into_iter()
                    .map(|(n, v)| node(&format!(r"{rp}\{n}"), n, v, Vec::new()))
                    .collect();
                vec![node(&rp, "RecentItems", Vec::new(), kids)]
            })
            .unwrap_or_default();
        node(&app_path, name, values, subs)
    }

    fn recent_apps(apps: Vec<KeySnapshot>) -> KeySnapshot {
        node(PATH, "RecentApps", Vec::new(), apps)
    }

    fn col<'a>(r: &'a PluginRow, name: &str) -> &'a str {
        r.detail_columns
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
            .unwrap()
    }

    /// The `edge` synthetic hive's three apps.
    fn edge() -> KeySnapshot {
        recent_apps(vec![
            app(
                "{AAAAAAAA-0000-0000-0000-000000000001}",
                vec![
                    sz("AppId", "App1"),
                    sz("AppPath", r"C:\a1.exe"),
                    qword("LastAccessedTime", FT),
                    dword("LaunchCount", 1),
                ],
                Some(vec![
                    (
                        "{BBBBBBBB-0000-0000-0000-000000000000}",
                        vec![
                            sz("DisplayName", "one.txt"),
                            qword("LastAccessedTime", FT + DAY),
                            sz("Path", r"C:\one.txt"),
                        ],
                    ),
                    (
                        "{BBBBBBBB-0000-0000-0000-000000000001}",
                        vec![
                            sz("DisplayName", "two.txt"),
                            qword("LastAccessedTime", FT + 2 * DAY),
                            sz("Path", r"C:\two.txt"),
                        ],
                    ),
                ]),
            ),
            app(
                "{AAAAAAAA-0000-0000-0000-000000000002}",
                vec![sz("AppId", "App2"), qword("LastAccessedTime", FT)],
                None,
            ),
            app(
                "{AAAAAAAA-0000-0000-0000-000000000003}",
                vec![
                    sz("AppId", "App3"),
                    qword("LastAccessedTime", FT),
                    dword("LaunchCount", 3),
                ],
                None,
            ),
        ])
    }

    #[test]
    fn recent_apps_row_with_recent_items() {
        // The `basic` synthetic hive's app.
        let guid = "{11111111-1111-1111-1111-111111111111}";
        let k = recent_apps(vec![app(
            guid,
            vec![
                sz("AppId", "Microsoft.Windows.Explorer"),
                sz("AppPath", r"C:\Windows\explorer.exe"),
                qword("LastAccessedTime", FT + 4 * SEC),
                dword("LaunchCount", 7),
            ],
            Some(vec![(
                "{22222222-2222-2222-2222-222222222222}",
                vec![
                    sz("DisplayName", "report.docx"),
                    qword("LastAccessedTime", FT + 5 * SEC),
                    sz("Path", r"C:\Users\u\report.docx"),
                ],
            )]),
        )]);
        let r = rows(&k);
        assert_eq!(r.len(), 1);
        let r = &r[0];
        assert_eq!(
            (
                r.batch_value_name.as_str(),
                r.batch_value_data1.as_str(),
                r.batch_value_data2.as_str(),
                r.batch_value_data3.as_str(),
            ),
            (
                "Multiple",
                r"AppId: Microsoft.Windows.Explorer App path: C:\Windows\explorer.exe",
                "Last Accessed: 2024-01-17 21:20:04.0000000",
                "Launch count: 7"
            )
        );
        let names: Vec<&str> = r.detail_columns.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(
            names,
            [
                "KeyName",
                "BatchKeyPath",
                "AppId",
                "BatchValueName",
                "AppPath",
                "LastAccessed",
                "LaunchCount",
                "RecentDocs"
            ]
        );
        assert_eq!(col(r, "KeyName"), guid);
        assert_eq!(col(r, "BatchKeyPath"), format!(r"{PATH}\{guid}"));
        assert_eq!(col(r, "AppId"), "Microsoft.Windows.Explorer");
        assert_eq!(col(r, "BatchValueName"), "Multiple");
        assert_eq!(col(r, "AppPath"), r"C:\Windows\explorer.exe");
        assert_eq!(col(r, "LastAccessed"), "2024-01-17T21:20:04.0000000Z");
        assert_eq!(col(r, "LaunchCount"), "7");
        assert_eq!(
            col(r, "RecentDocs"),
            "report.docx/C:\\Users\\u\\report.docx: 1/17/2024 9:20:05\u{202F}PM +00:00"
        );
    }

    #[test]
    fn recent_apps_joins_items_with_comma() {
        let r = rows(&edge());
        assert_eq!(
            col(&r[0], "RecentDocs"),
            "one.txt/C:\\one.txt: 1/18/2024 9:20:00\u{202F}PM +00:00,\
             two.txt/C:\\two.txt: 1/19/2024 9:20:00\u{202F}PM +00:00"
        );
    }

    #[test]
    fn recent_apps_stops_at_first_unparsable_entry() {
        // App2 has no LaunchCount, so App3 is never reached.
        let r = rows(&edge());
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].batch_value_data1, r"AppId: App1 App path: C:\a1.exe");
    }

    #[test]
    fn recent_apps_launch_count_overflow_stops() {
        let k = recent_apps(vec![app(
            "{X}",
            vec![
                qword("LastAccessedTime", FT),
                dword("LaunchCount", 0xFFFF_FFFF),
            ],
            None,
        )]);
        assert!(rows(&k).is_empty());
    }

    #[test]
    fn recent_apps_bad_item_time_drops_the_app() {
        // A recent item whose time is past DateTime.MaxValue throws inside the
        // app, so the app is not added and the walk ends.
        let good = || vec![qword("LastAccessedTime", FT), dword("LaunchCount", 2)];
        let k = recent_apps(vec![
            app("{A}", good(), None),
            app(
                "{B}",
                good(),
                Some(vec![("{I}", vec![qword("LastAccessedTime", u64::MAX)])]),
            ),
            app("{C}", good(), None),
        ]);
        let r = rows(&k);
        assert_eq!(r.len(), 1);
        assert_eq!(col(&r[0], "KeyName"), "{A}");
    }

    #[test]
    fn recent_apps_missing_app_id_renders_empty() {
        let k = recent_apps(vec![app(
            "{X}",
            vec![qword("LastAccessedTime", FT), dword("LaunchCount", 0)],
            Some(vec![("{I}", vec![qword("LastAccessedTime", FT)])]),
        )]);
        let r = rows(&k);
        assert_eq!(r[0].batch_value_data1, "AppId:  App path: ");
        assert_eq!(col(&r[0], "AppId"), "");
        assert_eq!(col(&r[0], "AppPath"), "");
        assert_eq!(
            col(&r[0], "RecentDocs"),
            "/: 1/17/2024 9:20:00\u{202F}PM +00:00"
        );
    }

    #[test]
    fn filetime_text_matches_from_file_time_range() {
        assert_eq!(
            filetime_text("0").map(dt_to_iso8601).as_deref(),
            Some("1601-01-01T00:00:00.0000000Z")
        );
        assert_eq!(
            filetime_text("2650467743999999999")
                .map(dt_to_iso8601)
                .as_deref(),
            Some("9999-12-31T23:59:59.9999999Z")
        );
        assert!(filetime_text("2650467744000000000").is_none());
        assert!(filetime_text("-1").is_none());
        assert!(filetime_text("").is_none());
        assert!(filetime_text("1e3").is_none());
    }
}
