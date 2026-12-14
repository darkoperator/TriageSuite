//! Where the `oxl-fake-suite` binary is, for tests in other crates.
//!
//! Cargo sets `CARGO_BIN_EXE_<name>` only for the integration tests of the
//! package that owns the binary, so a test in `oxl-app` cannot name it that
//! way, and `cargo test -p oxl-app` does not build another package's binary.
//! `fake_suite` builds it once per test process with the cargo running the
//! tests (`CARGO`), in the test executable's profile, and answers its path.
//!
//! It builds into a target directory of its own, `<target>/fake-suite`.
//! Built on its own, `oxl-fixtures` resolves its dependencies' features
//! differently from a test build (no dev-dependencies), so building it into
//! the tests' own target directory rebuilt the bundled DuckDB there, and
//! the next test build rebuilt it back: minutes on every run. Apart, the
//! first build is the one slow one and every later one is a no-op.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

/// The path of `oxl-fake-suite`, built if it is not already.
pub fn fake_suite() -> PathBuf {
    static BUILT: OnceLock<PathBuf> = OnceLock::new();
    BUILT.get_or_init(build).clone()
}

fn build() -> PathBuf {
    // <target>/<profile>/deps/<test>[.exe]
    let exe = std::env::current_exe().expect("the test executable's path");
    let profile_dir = exe
        .parent()
        .and_then(Path::parent)
        .expect("the test executable is in <target>/<profile>/deps");
    let profile = profile_dir.file_name().expect("a profile directory");
    let target_dir = profile_dir
        .parent()
        .expect("a target directory")
        .join("fake-suite");
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.toml");
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut cmd = Command::new(cargo);
    cmd.args([
        "build",
        "--quiet",
        "-p",
        "oxl-fixtures",
        "--bin",
        "oxl-fake-suite",
    ])
    .arg("--manifest-path")
    .arg(&workspace)
    .arg("--target-dir")
    .arg(&target_dir);
    if profile == "release" {
        cmd.arg("--release");
    }
    let status = cmd.status().expect("cargo could not be run");
    assert!(status.success(), "building oxl-fake-suite failed: {status}");
    let bin = target_dir
        .join(profile)
        .join(format!("oxl-fake-suite{}", std::env::consts::EXE_SUFFIX));
    assert!(bin.is_file(), "{} was not built", bin.display());
    bin
}
