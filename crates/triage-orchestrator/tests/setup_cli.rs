//! `TriageSuite setup`, which only the installers call. No test runs
//! `setup path` on Windows: it would edit the real `PATH`.

use std::process::Output;
use tempfile::TempDir;
use triage_testkit::suite;

fn triage_suite(args: &[&str]) -> Output {
    suite::command(env!("CARGO_BIN_EXE_TriageSuite"))
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn setup_is_not_in_the_help() {
    let output = triage_suite(&["--help"]);
    assert!(output.status.success());
    let help = String::from_utf8(output.stdout).unwrap();
    assert!(help.contains("tools"), "{help}");
    assert!(!help.contains("setup"), "{help}");
}

/// The folder has no TriageSuite to start. On Windows the step can also be
/// skipped before that, depending on who runs the test.
#[test]
fn post_install_succeeds_even_when_the_tools_are_not_installed() {
    let td = TempDir::new().unwrap();
    let dir = td.path().join("Program Files");
    std::fs::create_dir(&dir).unwrap();
    let output = triage_suite(&[
        "setup",
        "post-install",
        "--install-dir",
        dir.to_str().unwrap(),
    ]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(
        stdout.contains("Hayabusa and Takajo were not installed"),
        "{stdout}"
    );
    assert!(
        stdout.contains("Install them later from OxideLens Settings"),
        "{stdout}"
    );
}

#[test]
fn post_install_needs_the_install_folder() {
    assert_eq!(
        triage_suite(&["setup", "post-install"]).status.code(),
        Some(2)
    );
}

#[cfg(not(windows))]
#[test]
fn path_is_windows_only() {
    for action in ["add", "remove"] {
        let output = triage_suite(&["setup", "path", action, "x"]);
        assert_eq!(output.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&output.stderr).contains("Windows only"));
    }
}
