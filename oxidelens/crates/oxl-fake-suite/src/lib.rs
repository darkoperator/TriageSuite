//! Where the `oxl-fake-suite` binary is, for tests in other crates.
//!
//! The binary (`src/main.rs`) is a scripted stand-in for TriageSuite. Cargo
//! sets `CARGO_BIN_EXE_<name>` only for this package's own integration
//! tests, and `cargo test -p oxl-app` does not build another package's
//! binary, so `path` builds it with the cargo running the tests (`CARGO`)
//! and answers the executable cargo reports. The crate depends on nothing
//! but serde_json, so the build is seconds the first time and a no-op after.
//!
//! The nested build runs for the host, in the dev profile, into the
//! workspace's target directory:
//! - `CARGO_BUILD_TARGET` is removed, since the fake runs here whatever the
//!   tests were built for;
//! - the executable's path is read from cargo's `--message-format=json`
//!   artifact report, so neither a target triple nor a target directory set
//!   in the environment (`CARGO_TARGET_DIR`) puts it somewhere unexpected;
//! - everything else in the environment passes through, including
//!   `CARGO_NET_OFFLINE`.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;

/// The `oxl-fake-suite` executable, built once per process.
pub fn path() -> PathBuf {
    static BUILT: OnceLock<PathBuf> = OnceLock::new();
    BUILT.get_or_init(build).clone()
}

fn build() -> PathBuf {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let out = Command::new(cargo)
        .args([
            "build",
            "--quiet",
            "--message-format=json",
            "--bin",
            "oxl-fake-suite",
        ])
        .arg("--manifest-path")
        .arg(&manifest)
        .env_remove("CARGO_BUILD_TARGET")
        .stdin(Stdio::null())
        .stderr(Stdio::inherit())
        .output()
        .expect("cargo could not be run");
    assert!(
        out.status.success(),
        "building oxl-fake-suite failed: {}",
        out.status
    );
    executable(&out.stdout).expect("cargo reported no oxl-fake-suite executable")
}

/// The `oxl-fake-suite` executable named in cargo's JSON messages.
fn executable(messages: &[u8]) -> Option<PathBuf> {
    String::from_utf8_lossy(messages)
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|m| m["reason"] == "compiler-artifact" && m["target"]["name"] == "oxl-fake-suite")
        .find_map(|m| m["executable"].as_str().map(PathBuf::from))
}
