//! Which tool, on which platform, and which release asset that means.

use serde::Serialize;

/// An external tool TriageSuite can install.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Tool {
    Hayabusa,
    Takajo,
}

impl Tool {
    /// The tool's name in the tools folder, `installed.json` and asset names.
    pub fn key(self) -> &'static str {
        match self {
            Tool::Hayabusa => "hayabusa",
            Tool::Takajo => "takajo",
        }
    }

    /// The GitHub `owner/name` the tool is released from.
    pub fn repo(self) -> &'static str {
        match self {
            Tool::Hayabusa => "Yamato-Security/hayabusa",
            Tool::Takajo => "Yamato-Security/takajo",
        }
    }
}

/// Operating system. `Other` is one that no release is built for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Os {
    Windows,
    Macos,
    Linux,
    Other,
}

/// CPU architecture. `Other` is one that no release is built for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arch {
    X86_64,
    Aarch64,
    X86,
    Other,
}

/// The platform an install is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Platform {
    pub os: Os,
    pub arch: Arch,
}

impl Platform {
    /// The platform this build of TriageSuite runs on.
    pub fn current() -> Self {
        let os = match std::env::consts::OS {
            "windows" => Os::Windows,
            "macos" => Os::Macos,
            "linux" => Os::Linux,
            _ => Os::Other,
        };
        let arch = match std::env::consts::ARCH {
            "x86_64" => Arch::X86_64,
            "aarch64" => Arch::Aarch64,
            "x86" => Arch::X86,
            _ => Arch::Other,
        };
        Platform { os, arch }
    }
}

impl Default for Platform {
    fn default() -> Self {
        Platform::current()
    }
}

/// The `<os>-<arch>[-<variant>]` part of the asset to download, or `None` when
/// the tool has no build for the platform.
pub fn asset_suffix(tool: Tool, p: Platform) -> Option<&'static str> {
    use Tool::{Hayabusa, Takajo};

    Some(match (p.os, p.arch, tool) {
        (Os::Windows, Arch::X86_64, _) => "win-x64",
        (Os::Windows, Arch::Aarch64, Hayabusa) => "win-aarch64",
        // No ARM build: the x64 one runs under Windows 11's emulation.
        (Os::Windows, Arch::Aarch64, Takajo) => "win-x64",
        (Os::Windows, Arch::X86, Hayabusa) => "win-x86",
        (Os::Macos, Arch::X86_64, _) => "mac-x64",
        (Os::Macos, Arch::Aarch64, _) => "mac-aarch64",
        (Os::Linux, Arch::X86_64, Hayabusa) => "lin-x64-musl",
        (Os::Linux, Arch::X86_64, Takajo) => "lin-x64-gnu",
        (Os::Linux, Arch::Aarch64, Hayabusa) => "lin-aarch64-musl",
        _ => return None,
    })
}

/// The release asset to download: exactly `<tool>-<version>-<suffix>.zip`, so
/// that the live-response and all-platforms bundles never match.
pub fn pick_asset(tool: Tool, p: Platform, names: &[String]) -> Option<&str> {
    let suffix = asset_suffix(tool, p)?;
    names.iter().map(String::as_str).find(|name| {
        name.strip_suffix(".zip")
            .and_then(parse_build)
            .is_some_and(|(t, _, s)| (t, s) == (tool, suffix))
    })
}

/// The tool, version and suffix in `<tool>-<version>-<suffix>`, the name that
/// a release's zip and the binary in it share.
pub(crate) fn parse_build(name: &str) -> Option<(Tool, &str, &str)> {
    let (tool, rest) = name.split_once('-')?;
    let tool = [Tool::Hayabusa, Tool::Takajo]
        .into_iter()
        .find(|t| t.key() == tool)?;
    let (version, suffix) = rest.split_once('-')?;
    let numbered = !version.is_empty() && version.bytes().all(|b| b.is_ascii_digit() || b == b'.');
    let built_for = ["win-", "mac-", "lin-"]
        .iter()
        .any(|os| suffix.starts_with(os))
        && suffix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-');
    (numbered && built_for).then_some((tool, version, suffix))
}

/// The binary's file name in the release zip for `suffix`.
pub(crate) fn binary_name(tool: Tool, version: &str, suffix: &str) -> String {
    let exe = if suffix.starts_with("win-") {
        ".exe"
    } else {
        ""
    };
    format!("{}-{version}-{suffix}{exe}", tool.key())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn on(os: Os, arch: Arch) -> Platform {
        Platform { os, arch }
    }

    /// GET https://api.github.com/repos/Yamato-Security/hayabusa/releases/latest,
    /// tag v4.5.2 (released 2026-12-08), asset names as of 2026-12-23.
    const HAYABUSA_ASSETS: [&str; 13] = [
        "hayabusa-4.5.2-all-platforms.zip",
        "hayabusa-4.5.2-lin-aarch64-gnu.zip",
        "hayabusa-4.5.2-lin-aarch64-musl.zip",
        "hayabusa-4.5.2-lin-x64-gnu.zip",
        "hayabusa-4.5.2-lin-x64-musl.zip",
        "hayabusa-4.5.2-mac-aarch64.zip",
        "hayabusa-4.5.2-mac-x64.zip",
        "hayabusa-4.5.2-win-aarch64-live-response.zip",
        "hayabusa-4.5.2-win-aarch64.zip",
        "hayabusa-4.5.2-win-x64-live-response.zip",
        "hayabusa-4.5.2-win-x64.zip",
        "hayabusa-4.5.2-win-x86-live-response.zip",
        "hayabusa-4.5.2-win-x86.zip",
    ];

    /// GET https://api.github.com/repos/Yamato-Security/takajo/releases/latest,
    /// tag v2.17.0 (released 2026-12-02), asset names as of 2026-12-23.
    const TAKAJO_ASSETS: [&str; 5] = [
        "takajo-2.17.0-all-platforms.zip",
        "takajo-2.17.0-lin-x64-gnu.zip",
        "takajo-2.17.0-mac-aarch64.zip",
        "takajo-2.17.0-mac-x64.zip",
        "takajo-2.17.0-win-x64.zip",
    ];

    fn owned(names: &[&str]) -> Vec<String> {
        names.iter().map(|n| n.to_string()).collect()
    }

    #[test]
    fn every_platform_maps_as_the_spec_says() {
        let table = [
            (Os::Windows, Arch::X86_64, Some("win-x64"), Some("win-x64")),
            (
                Os::Windows,
                Arch::Aarch64,
                Some("win-aarch64"),
                Some("win-x64"),
            ),
            (Os::Windows, Arch::X86, Some("win-x86"), None),
            (Os::Macos, Arch::X86_64, Some("mac-x64"), Some("mac-x64")),
            (
                Os::Macos,
                Arch::Aarch64,
                Some("mac-aarch64"),
                Some("mac-aarch64"),
            ),
            (
                Os::Linux,
                Arch::X86_64,
                Some("lin-x64-musl"),
                Some("lin-x64-gnu"),
            ),
            (Os::Linux, Arch::Aarch64, Some("lin-aarch64-musl"), None),
        ];
        for (os, arch, hayabusa, takajo) in table {
            let p = on(os, arch);
            assert_eq!(asset_suffix(Tool::Hayabusa, p), hayabusa, "{p:?}");
            assert_eq!(asset_suffix(Tool::Takajo, p), takajo, "{p:?}");
        }
    }

    #[test]
    fn every_platform_picks_its_release_asset() {
        let hayabusa_names = owned(&HAYABUSA_ASSETS);
        let takajo_names = owned(&TAKAJO_ASSETS);
        let table = [
            (
                Os::Windows,
                Arch::X86_64,
                "hayabusa-4.5.2-win-x64.zip",
                Some("takajo-2.17.0-win-x64.zip"),
            ),
            (
                Os::Windows,
                Arch::Aarch64,
                "hayabusa-4.5.2-win-aarch64.zip",
                Some("takajo-2.17.0-win-x64.zip"),
            ),
            (Os::Windows, Arch::X86, "hayabusa-4.5.2-win-x86.zip", None),
            (
                Os::Macos,
                Arch::X86_64,
                "hayabusa-4.5.2-mac-x64.zip",
                Some("takajo-2.17.0-mac-x64.zip"),
            ),
            (
                Os::Macos,
                Arch::Aarch64,
                "hayabusa-4.5.2-mac-aarch64.zip",
                Some("takajo-2.17.0-mac-aarch64.zip"),
            ),
            (
                Os::Linux,
                Arch::X86_64,
                "hayabusa-4.5.2-lin-x64-musl.zip",
                Some("takajo-2.17.0-lin-x64-gnu.zip"),
            ),
            (
                Os::Linux,
                Arch::Aarch64,
                "hayabusa-4.5.2-lin-aarch64-musl.zip",
                None,
            ),
        ];
        for (os, arch, hayabusa, takajo) in table {
            let p = on(os, arch);
            assert_eq!(
                pick_asset(Tool::Hayabusa, p, &hayabusa_names),
                Some(hayabusa),
                "{p:?}"
            );
            assert_eq!(pick_asset(Tool::Takajo, p, &takajo_names), takajo, "{p:?}");
        }
    }

    #[test]
    fn an_unknown_platform_picks_nothing() {
        let names = owned(&HAYABUSA_ASSETS);
        for p in [
            on(Os::Other, Arch::X86_64),
            on(Os::Linux, Arch::Other),
            on(Os::Linux, Arch::X86),
            on(Os::Macos, Arch::X86),
        ] {
            for tool in [Tool::Hayabusa, Tool::Takajo] {
                assert_eq!(asset_suffix(tool, p), None, "{tool:?} {p:?}");
                assert_eq!(pick_asset(tool, p, &names), None, "{tool:?} {p:?}");
            }
        }
    }

    #[test]
    fn live_response_and_all_platforms_are_never_picked() {
        let windows = on(Os::Windows, Arch::X86_64);
        let (variants, builds): (Vec<String>, Vec<String>) = owned(&HAYABUSA_ASSETS)
            .into_iter()
            .partition(|n| n.contains("live-response") || n.contains("all-platforms"));
        assert_eq!(pick_asset(Tool::Hayabusa, windows, &variants), None);
        // The variants first, so that a loose match would take one.
        let names = [variants, builds].concat();
        assert_eq!(
            pick_asset(Tool::Hayabusa, windows, &names),
            Some("hayabusa-4.5.2-win-x64.zip")
        );
        assert_eq!(
            pick_asset(Tool::Hayabusa, on(Os::Linux, Arch::X86_64), &names),
            Some("hayabusa-4.5.2-lin-x64-musl.zip")
        );
    }

    #[test]
    fn only_the_exact_name_of_this_tool_matches() {
        let p = on(Os::Windows, Arch::X86_64);
        let names = [
            "takajo-2.17.0-win-x64.zip",
            "hayabusa-win-x64.zip",
            "hayabusa--win-x64.zip",
            "hayabusa-4.5.2-win-x64.zip.sha256",
            "hayabusa-4.5.2-extra-win-x64.zip",
        ]
        .map(String::from);
        assert_eq!(pick_asset(Tool::Hayabusa, p, &names), None);
    }

    #[test]
    fn takajo_on_windows_arm_takes_the_x64_build() {
        assert_eq!(
            pick_asset(
                Tool::Takajo,
                on(Os::Windows, Arch::Aarch64),
                &owned(&TAKAJO_ASSETS)
            ),
            Some("takajo-2.17.0-win-x64.zip")
        );
    }

    #[test]
    fn keys_and_repositories() {
        assert_eq!(Tool::Hayabusa.key(), "hayabusa");
        assert_eq!(Tool::Takajo.key(), "takajo");
        assert_eq!(Tool::Hayabusa.repo(), "Yamato-Security/hayabusa");
        assert_eq!(Tool::Takajo.repo(), "Yamato-Security/takajo");
    }
}
