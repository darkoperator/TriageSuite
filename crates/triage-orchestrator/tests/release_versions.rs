//! The suite and OxideLens ship together in one installer, so they carry one
//! version, and the installers copy the repository's `LICENSE`.

use std::path::Path;

const VERSION: &str = "0.4.0";

fn read(relative: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(relative);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

#[test]
fn one_version_across_the_suite_and_oxidelens() {
    for file in ["Cargo.toml", "oxidelens/Cargo.toml"] {
        let manifest: toml::Table = toml::from_str(&read(file)).unwrap();
        let version = manifest["workspace"]["package"]["version"].as_str();
        assert_eq!(version, Some(VERSION), "{file}");
    }
    for file in [
        "oxidelens/app/package.json",
        "oxidelens/crates/oxl-app/tauri.conf.json",
    ] {
        let json: serde_json::Value = serde_json::from_str(&read(file)).unwrap();
        assert_eq!(json["version"].as_str(), Some(VERSION), "{file}");
    }
    let file = "installer/macos/distribution.xml";
    let title = format!("<title>TriageSuite {VERSION}</title>");
    assert!(read(file).contains(&title), "{file}: no {title}");
}

#[test]
fn licence_is_mit_with_the_copyright_line() {
    let licence = read("LICENSE");
    assert!(licence.starts_with("MIT License"));
    assert!(licence.contains("Copyright (c) 2026 Carlos Perez"));
}
