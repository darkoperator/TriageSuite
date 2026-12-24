//! Installs the real releases from GitHub. Not part of the default suite, which
//! uses no network; run it by hand before a release:
//!
//! ```text
//! cargo test -p triage-tools --test live_github -- --ignored --nocapture
//! ```
//!
//! It downloads both tools and Hayabusa's rules, about 90 MB unpacked, into a
//! temporary folder.

use std::time::Duration;

use triage_tools::{
    asset_suffix, install, probe_version, tools_dir, Folder, Github, InstallOptions, OutcomeStatus,
    Platform, RulesStatus, Tool,
};

/// The only test here: it sets an environment variable of the process.
#[test]
#[ignore = "downloads Hayabusa and Takajo from GitHub; run by hand before a release"]
fn the_latest_releases_install_and_run() {
    let tmp = tempfile::tempdir().unwrap();
    std::env::set_var(
        "TRIAGE_TOOLS_DIR",
        tmp.path().join("Ana María").join("tools"),
    );
    let folder = Folder::open(tools_dir().unwrap()).unwrap();
    assert!(folder.dir().starts_with(tmp.path()));
    let gh = Github::from_env();
    let platform = Platform::current();
    let opts = InstallOptions {
        platform,
        ..InstallOptions::default()
    };

    let report = install(&folder, Some(&gh), &opts, &mut |_| {});

    assert_eq!(report.tools.len(), 2, "{report:#?}");
    for outcome in &report.tools {
        if asset_suffix(outcome.tool, platform).is_none() {
            assert_eq!(outcome.status, OutcomeStatus::Unavailable, "{outcome:#?}");
            continue;
        }
        assert_eq!(outcome.status, OutcomeStatus::Installed, "{outcome:#?}");
        let latest = gh.latest(outcome.tool.repo()).unwrap().version;
        assert_eq!(outcome.version.as_ref(), Some(&latest));
        let bin = outcome.bin.as_deref().unwrap();
        assert!(bin.starts_with(folder.dir()), "{}", bin.display());
        let answer = probe_version(bin, Duration::from_secs(60), &|| false).unwrap();
        println!("{}: {answer}", outcome.tool.key());
        assert!(
            answer.contains(&latest),
            "{answer:?} does not name {latest}"
        );
    }
    let rules = report.rules.expect("a new Hayabusa has its rules updated");
    println!("rules: {rules:?}");
    assert_eq!(rules.status, RulesStatus::Updated, "{rules:#?}");

    let again = install(&folder, Some(&gh), &opts, &mut |_| {});
    let hayabusa = again.tools.iter().find(|t| t.tool == Tool::Hayabusa);
    assert_eq!(hayabusa.unwrap().status, OutcomeStatus::Current);
}
