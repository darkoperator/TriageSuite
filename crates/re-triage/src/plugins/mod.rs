//! Plugin registry + RECmd GetPluginsToActivate auto-match. A plugin activates
//! when one of its key paths matches the current key path by RECmd's rules
//! (suffix-anchored wildcard, or literal `Contains`) AND, if it declares a
//! ValueName, the batch entry names that ValueName.

use triage_registry::plugin::RegistryPlugin;

// One module per ported plugin (Phase 2). Bam is the worked example.
pub mod app_compat_cache;
pub mod app_compat_flags;
pub mod app_compat_flags2;
pub mod app_paths;
pub mod bam;
pub mod bluetooth_bth_port;
pub mod cid_size_mru;
pub mod device_classes;
pub mod device_props;
pub mod dotnet;
pub mod dsrm_admin_logon_behaviour;
pub mod etw;
pub mod feature_usage;
pub mod file_exts;
pub mod firewall_rules;
pub mod first_folder;
pub mod icon_layouts;
pub mod jumplist_data;
pub mod key_snapshot;
pub mod known_networks;
pub mod last_visited_pidl_mru;
pub mod lznt1;
pub mod mounted_devices;
pub mod network_adapters;
pub mod network_setup2;
pub mod office_mru;
pub mod open_save_pidl_mru;
pub mod products;
pub mod profile_list;
pub mod radar;
pub mod recent_apps;
pub mod recent_docs;
pub mod run_mru;
pub mod sam_builtin;
pub mod scsi;
pub mod services;
pub mod seven_zip;
pub mod shimcache;
pub mod swd;
pub mod task_cache;
pub mod taskband;
pub mod terminal_server_client;
pub mod time_zone_info;
pub mod trusted_documents;
pub mod typed_urls;
pub mod uninstall;
pub mod usb;
pub mod usbstor;
pub mod user_accounts;
pub mod user_assist;
pub mod volume_info_cache;
pub mod windows_app;
pub mod windows_portable_devices;
pub mod word_wheel_query;

/// All ported plugins. Phase 2 appends one entry per plugin the captures fire.
pub fn registry() -> Vec<Box<dyn RegistryPlugin>> {
    vec![
        Box::new(bam::BamDam),
        Box::new(app_paths::AppPaths),
        Box::new(uninstall::UnInstall),
        Box::new(profile_list::ProfileList),
        Box::new(products::Products),
        Box::new(typed_urls::TypedURLs),
        Box::new(word_wheel_query::WordWheelQuery),
        Box::new(cid_size_mru::CIDSizeMRU),
        Box::new(first_folder::FirstFolder),
        Box::new(task_cache::TaskCache),
        Box::new(radar::Radar),
        Box::new(known_networks::KnownNetworks),
        Box::new(volume_info_cache::VolumeInfoCache),
        Box::new(services::Services),
        Box::new(firewall_rules::FirewallRules),
        Box::new(etw::Etw),
        Box::new(time_zone_info::TimeZoneInfo),
        Box::new(network_setup2::NetworkSetup2),
        Box::new(network_adapters::NetworkAdapters),
        Box::new(device_classes::DeviceClasses),
        Box::new(scsi::Scsi),
        Box::new(file_exts::FileExts),
        Box::new(office_mru::OfficeMru),
        Box::new(app_compat_flags2::AppCompatFlags2),
        Box::new(trusted_documents::TrustedDocuments),
        Box::new(icon_layouts::IconLayouts),
        Box::new(jumplist_data::JumplistData),
        Box::new(recent_docs::RecentDocs),
        Box::new(open_save_pidl_mru::OpenSavePidlMru),
        Box::new(last_visited_pidl_mru::LastVisitedPidlMru),
        Box::new(user_assist::UserAssist),
        Box::new(windows_app::WindowsApp),
        Box::new(app_compat_cache::AppCompatCache),
        Box::new(taskband::Taskband),
        Box::new(run_mru::RunMru),
        Box::new(terminal_server_client::TerminalServerClient),
        Box::new(recent_apps::RecentApps),
        Box::new(feature_usage::FeatureUsage),
        Box::new(bluetooth_bth_port::BluetoothBthPort),
        Box::new(app_compat_flags::AppCompatFlags),
        Box::new(seven_zip::SevenZipCopyHistory),
        Box::new(seven_zip::SevenZipFolderHistory),
        Box::new(seven_zip::SevenZipPathHistory),
        Box::new(seven_zip::SevenZipArchiveHistory),
        Box::new(dsrm_admin_logon_behaviour::DsrmAdminLogonBehaviour),
        Box::new(mounted_devices::MountedDevices),
        Box::new(usb::Usb),
        Box::new(swd::Swd),
        Box::new(usbstor::UsbStor),
        Box::new(windows_portable_devices::WindowsPortableDevices),
        Box::new(sam_builtin::SamBuiltin),
        Box::new(user_accounts::UserAccounts),
    ]
}

/// Plugins RECmd's `GetPluginsToActivate` would run for a batch entry on
/// `key_path` (root-stripped). Both sides are compared lowercased.
///
/// - Wildcard plugin path: the key path must match it as RECmd's regex does
///   (`recmd_wildcard_matches`). A plugin without a ValueName then activates;
///   one with a ValueName activates only when the entry names that ValueName.
/// - Literal plugin path: the plugin path must *contain* the key path (RECmd
///   uses `Contains`, not equality). A plugin without a ValueName also needs
///   the two to be equal; one with a ValueName needs the entry to name it.
///
/// Unlike RECmd, a plugin is returned at most once even when several of its
/// paths match (the OfficeMRU AcceptedDelta).
pub fn plugins_to_activate<'a>(
    plugins: &'a [Box<dyn RegistryPlugin>],
    key_path: &str,
    entry_value_name: Option<&str>,
) -> Vec<&'a dyn RegistryPlugin> {
    let kp = key_path.to_lowercase();
    let entry_vn = entry_value_name.map(str::to_lowercase);
    plugins
        .iter()
        .filter(|p| {
            let plugin_vn = p.value_name().map(str::to_lowercase);
            let names_match = matches!((&plugin_vn, &entry_vn), (Some(pv), Some(ev)) if pv == ev);
            p.key_paths().iter().any(|kpat| {
                let pat = kpat.to_lowercase();
                if pat.contains('*') {
                    recmd_wildcard_matches(&pat, &kp) && (plugin_vn.is_none() || names_match)
                } else if pat.contains(kp.as_str()) {
                    (plugin_vn.is_none() && pat == kp) || names_match
                } else {
                    false
                }
            })
        })
        .map(|b| b.as_ref())
        .collect()
}

/// RECmd's wildcard test, `Regex.IsMatch(keyPath, path.Replace("*", ".+?") +
/// @"\z")`: the regex `P1.+?P2…Pn\z`, unanchored at the start, where the `Pi`
/// are the literal pieces between `*`. Each `*` takes at least one character
/// and, like .NET's `.`, never a `\n`; it does cross `\`. Both arguments are
/// already lowercased.
///
/// A set-of-positions sweep rather than backtracking, so a long hostile key
/// path costs O(pieces × len × piece length), never exponential time.
fn recmd_wildcard_matches(pattern: &str, key_path: &str) -> bool {
    let text = key_path.as_bytes();
    let len = text.len();
    let mut pieces = pattern.split('*').map(str::as_bytes);
    let Some(first) = pieces.next() else {
        return false;
    };
    // reach[i]: the pieces consumed so far can end exactly at byte i.
    let mut reach = vec![false; len.saturating_add(1)];
    for start in 0..=len {
        if text.get(start..).is_some_and(|t| t.starts_with(first)) {
            if let Some(slot) = reach.get_mut(start.saturating_add(first.len())) {
                *slot = true;
            }
        }
    }
    for piece in pieces {
        let mut next = vec![false; len.saturating_add(1)];
        // active: some reached position lies before `j` with no `\n` between,
        // so the `.+?` gap can end at `j`.
        let mut active = false;
        for j in 1..=len {
            let prev = j.saturating_sub(1);
            let reached = reach.get(prev).copied().unwrap_or(false);
            let gap_ok = text.get(prev).is_some_and(|&b| b != b'\n');
            active = (active || reached) && gap_ok;
            if active && text.get(j..).is_some_and(|t| t.starts_with(piece)) {
                if let Some(slot) = next.get_mut(j.saturating_add(piece.len())) {
                    *slot = true;
                }
            }
        }
        reach = next;
    }
    reach.get(len).copied().unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bam_matches_usersettings_path() {
        let plugins = registry();
        let hits = plugins_to_activate(
            &plugins,
            r"ControlSet001\Services\bam\State\UserSettings\S-1-5-21-1004336348",
            None,
        );
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].plugin_name(), "BamDam");
    }

    #[test]
    fn mounted_devices_matches_root_key_only() {
        let plugins = registry();
        let names = |key: &str| -> Vec<&str> {
            plugins_to_activate(&plugins, key, None)
                .iter()
                .map(|p| p.plugin_name())
                .collect()
        };
        assert_eq!(names("MountedDevices"), ["MountedDevices"]);
        assert!(!names(r"ControlSet001\MountedDevices").contains(&"MountedDevices"));
    }

    #[test]
    fn usb_plugin_does_not_claim_usbstor() {
        let plugins = registry();
        let names = |key: &str| -> Vec<&str> {
            plugins_to_activate(&plugins, key, None)
                .iter()
                .map(|p| p.plugin_name())
                .collect()
        };
        assert_eq!(names(r"ControlSet001\Enum\USB"), ["USB"]);
        assert!(!names(r"ControlSet001\Enum\USBSTOR").contains(&"USB"));
    }

    #[test]
    fn unrelated_path_no_match() {
        let plugins = registry();
        assert!(
            plugins_to_activate(&plugins, r"Microsoft\Windows\CurrentVersion\Run", None).is_empty()
        );
    }

    struct Fake {
        paths: &'static [&'static str],
        vn: Option<&'static str>,
    }
    impl RegistryPlugin for Fake {
        fn plugin_name(&self) -> &'static str {
            "Fake"
        }
        fn key_paths(&self) -> &[&'static str] {
            self.paths
        }
        fn value_name(&self) -> Option<&'static str> {
            self.vn
        }
    }
    fn hits(p: Fake, key: &str, entry: Option<&str>) -> usize {
        let v: Vec<Box<dyn RegistryPlugin>> = vec![Box::new(p)];
        plugins_to_activate(&v, key, entry).len()
    }
    const LSA: &[&str] = &[r"ControlSet00*\Control\Lsa"];
    const FM: &[&str] = &[r"Software\7-Zip\FM"];
    const TSC: &[&str] = &[r"Software\Microsoft\Terminal Server Client"];

    #[test]
    fn value_name_plugin_needs_matching_entry_value_name() {
        let dsrm = || Fake {
            paths: LSA,
            vn: Some("DsrmAdminLogonBehavior"),
        };
        assert_eq!(hits(dsrm(), r"ControlSet001\Control\Lsa", None), 0);
        assert_eq!(
            hits(
                dsrm(),
                r"ControlSet001\Control\Lsa",
                Some("DisableRestrictedAdmin")
            ),
            0
        );
        assert_eq!(
            hits(
                dsrm(),
                r"ControlSet001\Control\Lsa",
                Some("dsrmadminlogonbehavior")
            ),
            1
        );
        assert_eq!(
            hits(
                dsrm(),
                r"ControlSet001\Control\Lsa",
                Some("DsrmAdminLogonBehaviour")
            ),
            0
        );
    }
    #[test]
    fn value_name_alone_does_not_activate_off_path() {
        let dsrm = Fake {
            paths: LSA,
            vn: Some("DsrmAdminLogonBehavior"),
        };
        assert_eq!(
            hits(dsrm, r"Software\Foo", Some("DsrmAdminLogonBehavior")),
            0
        );
    }
    #[test]
    fn literal_value_name_plugin_matches_key_path_substring() {
        let copy = || Fake {
            paths: FM,
            vn: Some("CopyHistory"),
        };
        assert_eq!(hits(copy(), r"Software\7-Zip\FM", Some("CopyHistory")), 1);
        assert_eq!(hits(copy(), r"software\7-zip", Some("copyhistory")), 1); // RECmd Contains quirk
        assert_eq!(hits(copy(), r"Software\7-Zip\FM", Some("FolderHistory")), 0);
        assert_eq!(
            hits(copy(), r"Software\7-Zip\FM\Sub", Some("CopyHistory")),
            0
        );
        assert_eq!(hits(copy(), r"Software\7-Zip\FM", None), 0);
    }
    #[test]
    fn literal_plugin_without_value_name_needs_exact_path() {
        let t = || Fake {
            paths: TSC,
            vn: None,
        };
        assert_eq!(
            hits(t(), r"SOFTWARE\Microsoft\Terminal Server Client", None),
            1
        );
        assert_eq!(hits(t(), r"Software\Microsoft", None), 0);
        assert_eq!(hits(t(), r"Software\Microsoft", Some("x")), 0);
    }
    #[test]
    fn wildcard_is_suffix_anchored_and_star_needs_a_char() {
        let l = || Fake {
            paths: LSA,
            vn: None,
        };
        assert_eq!(hits(l(), r"ControlSet001\Control\Lsa", None), 1);
        assert_eq!(hits(l(), r"ControlSet00\Control\Lsa", None), 0);
        assert_eq!(hits(l(), r"Foo\ControlSet001\Control\Lsa", None), 1);
        assert_eq!(hits(l(), r"ControlSet001\Control\Lsa\Sub", None), 0);
    }
    #[test]
    fn recmd_wildcard_matches_regex_edges() {
        // `.+?` crosses `\` but never takes `\n` (.NET `.`).
        assert!(recmd_wildcard_matches(r"a\*\c", r"a\x\y\c"));
        assert!(!recmd_wildcard_matches(r"a\*\c", "a\\x\ny\\c"));
        // `**` is `.+?.+?`: two characters at least.
        assert!(!recmd_wildcard_matches("a**b", "axb"));
        assert!(recmd_wildcard_matches("a**b", "axyb"));
        // Trailing `*` needs a character before `\z`.
        assert!(!recmd_wildcard_matches(r"a\*", r"a\"));
        assert!(recmd_wildcard_matches(r"a\*", r"a\b\c"));
        assert!(!recmd_wildcard_matches("*", ""));
        // A long hostile path is answered, not backtracked forever.
        let long = "a\\".repeat(4096);
        assert!(!recmd_wildcard_matches(r"a\*\a\*\a\*\b", &long));
    }
}
