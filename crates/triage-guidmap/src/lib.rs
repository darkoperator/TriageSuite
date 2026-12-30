//! The EZ GuidMapping table (14,464 entries) plus a brace/case-insensitive
//! lookup. RECmd's ETW plugin and WxTTriage both resolve GUIDs through this.
//!
//! The table lives in `table.rs` (auto-generated; kept sorted ascending by GUID
//! for binary search). Each consumer decides its own not-found behavior, so the
//! lookup returns `Option` rather than a formatted fallback string.

mod table;

pub use table::{GUID_MAP, GUID_PREFIXES};

/// Look up a GUID's description. Accepts the GUID with or without surrounding
/// braces and in any case (e.g. `{6D809377-...}` or `6d809377-...`). A GUID
/// not in the table is named by the longest family prefix it starts with, as
/// GuidMapping 2026.10 does. Returns `None` when neither matches.
pub fn description_for(guid: &str) -> Option<&'static str> {
    let stripped = guid
        .trim_start_matches('{')
        .trim_end_matches('}')
        .to_lowercase();
    if let Ok(i) = GUID_MAP.binary_search_by(|(k, _)| (*k).cmp(stripped.as_str())) {
        return Some(GUID_MAP[i].1);
    }
    if !is_d_guid(&stripped) {
        return None;
    }
    GUID_PREFIXES
        .iter()
        .find(|(prefix, _)| stripped.starts_with(prefix))
        .map(|(_, desc)| *desc)
}

/// A GUID in .NET's "D" form: 36 characters, hyphens at 8, 13, 18 and 23.
fn is_d_guid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

#[cfg(test)]
mod lib_tests {
    use super::*;

    #[test]
    fn lookup_is_brace_and_case_insensitive() {
        // Pick a stable entry from the table for the spot check.
        let braced = "{00000300-0000-0000-c000-000000000046}";
        let bare_upper = "00000300-0000-0000-C000-000000000046";
        assert_eq!(description_for(braced), Some("StdOleLink"));
        assert_eq!(description_for(bare_upper), Some("StdOleLink"));
    }

    #[test]
    fn unknown_guid_is_none() {
        assert_eq!(
            description_for("{ffffffff-ffff-ffff-ffff-ffffffffffff}"),
            None
        );
    }

    /// GuidMapping 2026.10: a GUID that is not mapped itself is named by the
    /// longest family prefix it starts with (per-account sync roots).
    #[test]
    fn unmapped_guid_falls_back_to_its_family_prefix() {
        assert_eq!(
            description_for("{04271989-0000-1111-2222-333344445555}"),
            Some("OneDrive (per-account sync root)")
        );
        assert_eq!(
            description_for("0E270DAA-1BE6-48F2-AC49-000000000000"),
            Some("Creative Cloud Files")
        );
        // Not a GUID: no prefix match.
        assert_eq!(description_for("04271989-"), None);
    }

    /// Descriptions are trimmed as GuidMapping 2026.10 reads them.
    #[test]
    fn descriptions_are_trimmed() {
        assert_eq!(
            description_for("15eae92e-f17a-4431-9f28-805e482dafd4"),
            Some("Install New Programs")
        );
    }

    /// GuidMapping 2026.10.2 (RECmd 2026.10's ETW plugin) maps these two
    /// providers that 2026.5.0 did not.
    #[test]
    fn guidmapping_2026_10_providers_resolve() {
        assert_eq!(
            description_for("{3da494e4-0fe2-415c-b895-fb5265c5c83b}"),
            Some("Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider")
        );
        assert_eq!(
            description_for("{aaf67066-0bf8-469f-ab76-275590c434ee}"),
            Some("Microsoft-Windows-PowerShell-DesiredStateConfiguration-FileDownloadManager")
        );
    }
}
