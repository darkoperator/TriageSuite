//! Which real capture hosts a capture-gated sweep runs on.
//!
//! The evidence tree is `test captures/` at the workspace root (a link made
//! by `private/setup.sh`), or `TRIAGE_CAPTURES_DIR` when set. Each capture is
//! a Velociraptor collection directory named `Collection-<HOST>...`.
//!
//! `TRIAGE_CAPTURE_HOSTS` picks the hosts a sweep covers:
//!
//! - unset, empty or `quick`: the cheapest host the sweep covers that is
//!   present, so each suite still runs once (`HOSTS` is cheapest first);
//! - `all`: every host the sweep covers;
//! - otherwise a comma-separated list of host names and OS tags (`win10`,
//!   `win11`, `server`), e.g. `win11,STDC1`.

use std::path::{Path, PathBuf};

/// The capture hosts, cheapest first (by capture size), with the OS tag
/// each answers to in `TRIAGE_CAPTURE_HOSTS`.
pub const HOSTS: &[(&str, &str)] = &[
    ("DESKTOP", "win11"),
    ("STDC1", "server"),
    ("STCL1", "win10"),
];

/// One capture present on disk.
#[derive(Debug, Clone)]
pub struct Capture {
    /// The sweep name it was found by (`DESKTOP`, `STDC1`, ...).
    pub host: String,
    /// The `Collection-...` directory.
    pub path: PathBuf,
}

/// The evidence tree: `TRIAGE_CAPTURES_DIR`, else the nearest `test captures`
/// directory at or above this crate's workspace. It may not exist.
pub fn root() -> PathBuf {
    if let Some(dir) = std::env::var_os("TRIAGE_CAPTURES_DIR").filter(|d| !d.is_empty()) {
        return PathBuf::from(dir);
    }
    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    here.ancestors()
        .map(|a| a.join("test captures"))
        .find(|p| p.is_dir())
        .unwrap_or_else(|| here.join("../../test captures"))
}

/// The sweep name `needle` stands for: a host name, or a collection prefix
/// such as `Collection-STDC1`. `None` when it names no known host.
fn host_of(needle: &str) -> Option<&'static str> {
    let bare = needle.strip_prefix("Collection-").unwrap_or(needle);
    HOSTS
        .iter()
        .map(|(h, _)| *h)
        .find(|h| bare.eq_ignore_ascii_case(h) || bare.starts_with(h))
}

/// The capture for `host` (a sweep name or a collection prefix), if present.
pub fn find(host: &str) -> Option<Capture> {
    let name = host_of(host)?;
    let mut found: Vec<PathBuf> = std::fs::read_dir(root())
        .ok()?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.is_dir()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with(&format!("Collection-{name}")))
        })
        .collect();
    found.sort();
    found.into_iter().next().map(|path| Capture {
        host: name.to_string(),
        path,
    })
}

/// Every known capture present on this machine, cheapest first.
pub fn available() -> Vec<Capture> {
    HOSTS.iter().filter_map(|(h, _)| find(h)).collect()
}

/// Whether a sweep over `sweep` runs `needle` under `TRIAGE_CAPTURE_HOSTS`
/// (see the module comment). A needle that names no known host runs only
/// under `all` or by its own name.
pub fn in_sweep(needle: &str, sweep: &[&str]) -> bool {
    let selection = std::env::var("TRIAGE_CAPTURE_HOSTS").unwrap_or_default();
    selected(needle, sweep, &selection, |h| find(h).is_some())
}

fn selected(needle: &str, sweep: &[&str], selection: &str, present: impl Fn(&str) -> bool) -> bool {
    let selection = selection.trim();
    let host = host_of(needle);
    if selection.eq_ignore_ascii_case("all") {
        return true;
    }
    if selection.is_empty() || selection.eq_ignore_ascii_case("quick") {
        let covered: Vec<&str> = sweep.iter().filter_map(|s| host_of(s)).collect();
        let cheapest = HOSTS
            .iter()
            .map(|(h, _)| *h)
            .find(|h| covered.contains(h) && present(h));
        return host.is_some() && host == cheapest;
    }
    selection.split(',').map(str::trim).any(|item| {
        HOSTS.iter().any(|(h, tag)| {
            Some(*h) == host && (item.eq_ignore_ascii_case(h) || item.eq_ignore_ascii_case(tag))
        }) || item.eq_ignore_ascii_case(needle)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SWEEP: &[&str] = &["DESKTOP", "STCL1", "STDC1"];

    #[test]
    fn quick_runs_only_the_cheapest_present_host() {
        let all = |_: &str| true;
        assert!(selected("DESKTOP", SWEEP, "", all));
        assert!(!selected("STDC1", SWEEP, "quick", all));
        // DESKTOP absent: STDC1 is next cheapest.
        let no_desktop = |h: &str| h != "DESKTOP";
        assert!(selected("STDC1", SWEEP, "", no_desktop));
        assert!(!selected("STCL1", SWEEP, "", no_desktop));
        // A sweep without DESKTOP starts at its own cheapest.
        assert!(selected("STDC1", &["STCL1", "STDC1"], "quick", all));
        // Collection prefixes name their host.
        assert!(selected("Collection-DESKTOP", SWEEP, "", all));
    }

    #[test]
    fn all_and_lists_of_names_and_tags() {
        let all = |_: &str| true;
        assert!(selected("STCL1", SWEEP, "all", all));
        assert!(selected("STCL1", SWEEP, "win10", all));
        assert!(selected("STDC1", SWEEP, "win11, STDC1", all));
        assert!(!selected("STCL1", SWEEP, "win11,STDC1", all));
        assert!(selected("DESKTOP", SWEEP, "WIN11", all));
    }
}
