//! `TriageSuite setup`, which only the installers call. No test runs
//! `setup path` on Windows: it would edit the real `PATH`.

use std::path::Path;
use std::process::Output;
use tempfile::TempDir;
use triage_testkit::fake_github::{failing_release_zip, release_zip, FakeGithub};
use triage_testkit::suite;
use triage_tools::{asset_suffix, Platform, Tool};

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

/// Makes `zip` the latest release of `tool`, for this platform.
fn release(github: &FakeGithub, tool: Tool, version: &str, zip: Vec<u8>) {
    let suffix = asset_suffix(tool, Platform::current()).unwrap();
    let name = format!("{}-{version}-{suffix}.zip", tool.key());
    github.set_release(tool.repo(), &format!("v{version}"), vec![(name, zip)]);
}

/// What `post-install` of this build prints, with the tools in `tools_dir`.
/// `None` where it is skipped: on Windows, when the test does not run as the
/// user of the desktop.
fn post_install(github: &str, tools_dir: &Path) -> Option<String> {
    let suite_exe = Path::new(env!("CARGO_BIN_EXE_TriageSuite"));
    let output = suite::command(suite_exe)
        .env("TRIAGE_TOOLS_DIR", tools_dir)
        .env("TRIAGE_TOOLS_GITHUB_API", github)
        .env_remove("GITHUB_TOKEN")
        .args(["setup", "post-install", "--install-dir"])
        .arg(suite_exe.parent().unwrap())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    if cfg!(windows) && stdout.contains("not running as the signed-in user") {
        eprintln!("skipped: the test does not run as the user of the desktop");
        return None;
    }
    Some(stdout)
}

#[test]
fn post_install_names_only_the_tool_that_is_missing() {
    let Some(suffix) = asset_suffix(Tool::Takajo, Platform::current()) else {
        return;
    };
    let td = TempDir::new().unwrap();
    let github = FakeGithub::start();
    let hayabusa = asset_suffix(Tool::Hayabusa, Platform::current()).unwrap();
    let working = release_zip("hayabusa", "4.5.2", hayabusa);
    release(&github, Tool::Hayabusa, "4.5.2", working);
    let failing = failing_release_zip("takajo", "2.17.0", suffix, 1);
    release(&github, Tool::Takajo, "2.17.0", failing);
    let Some(stdout) = post_install(&github.base_url(), &td.path().join("tools")) else {
        return;
    };
    assert!(
        stdout.contains(
            "\nTakajo was not installed (TriageSuite tools install ended with exit code 3).\n\
             Install it later from OxideLens Settings"
        ),
        "{stdout}"
    );
    assert!(!stdout.contains("Hayabusa and Takajo"), "{stdout}");
}

#[test]
fn post_install_says_when_installed_tools_were_not_updated() {
    let Some(suffix) = asset_suffix(Tool::Takajo, Platform::current()) else {
        return;
    };
    let td = TempDir::new().unwrap();
    let tools = td.path().join("tools");
    let github = FakeGithub::start();
    let hayabusa = asset_suffix(Tool::Hayabusa, Platform::current()).unwrap();
    let zip = release_zip("hayabusa", "4.5.2", hayabusa);
    release(&github, Tool::Hayabusa, "4.5.2", zip);
    let zip = release_zip("takajo", "2.17.0", suffix);
    release(&github, Tool::Takajo, "2.17.0", zip);
    let Some(stdout) = post_install(&github.base_url(), &tools) else {
        return;
    };
    assert!(
        stdout.contains("Hayabusa and Takajo installed."),
        "{stdout}"
    );

    let newer = failing_release_zip("takajo", "2.18.0", suffix, 1);
    release(&github, Tool::Takajo, "2.18.0", newer);
    let stdout = post_install(&github.base_url(), &tools).unwrap();
    assert!(
        stdout.contains("Hayabusa and Takajo are installed, but may not be up to date"),
        "{stdout}"
    );
    assert!(!stdout.contains("not installed"), "{stdout}");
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
