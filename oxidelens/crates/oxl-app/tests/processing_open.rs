//! The Settings → Processing section's Rust side: `processing_open`, which
//! resolves what to open from the app's own state and refuses a path that
//! is not there (ruling P16), and *Create from example*, which writes the
//! public `triage.example.toml` to a new file and never over an existing one
//! (ruling P15).
//!
//! The opener is a seam here: each test hands `processing_open` a closure
//! that records the path it would have opened, so no editor or file manager
//! is started.

mod common;

use oxl_app::cmd::processing::{
    processing_create_config_from_example, processing_open, OpenKind, EXAMPLE_CONFIG,
};
use std::cell::RefCell;
use std::path::{Path, PathBuf};

/// What `processing_open` handed the opener.
type Seen = RefCell<Vec<PathBuf>>;

/// An opener that records the path it was given.
fn record(seen: &Seen, p: &Path) -> Result<(), String> {
    seen.borrow_mut().push(p.to_path_buf());
    Ok(())
}

/// Turns red if a missing, unconfigured or non-`.toml` path reaches the
/// opener, or if the configured TOML is not what is opened.
#[test]
fn processing_open_refuses_a_missing_path() {
    let d = oxl_fixtures::tempdir().unwrap();
    let (_, state) = common::state();
    let seen = Seen::default();

    // No TOML configured.
    let e = processing_open(&state, OpenKind::Config, None, |p| record(&seen, p)).unwrap_err();
    assert_eq!(e.code, "invalid", "{e:?}");

    // A TOML configured but not on disk.
    let missing = d.path().join("missing.toml");
    state
        .settings
        .update(|s| s.processing.config = Some(missing.display().to_string()))
        .unwrap();
    let e = processing_open(&state, OpenKind::Config, None, |p| record(&seen, p)).unwrap_err();
    assert_eq!(e.code, "not_found", "{e:?}");
    assert!(e.message.contains("missing.toml"), "{e:?}");

    // A folder where the TOML should be is not a TOML.
    let folder = d.path().join("folder.toml");
    std::fs::create_dir(&folder).unwrap();
    state
        .settings
        .update(|s| s.processing.config = Some(folder.display().to_string()))
        .unwrap();
    let e = processing_open(&state, OpenKind::Config, None, |p| record(&seen, p)).unwrap_err();
    assert_eq!(e.code, "not_found", "{e:?}");
    assert!(seen.borrow().is_empty(), "{:?}", seen.borrow());

    // A file of another type is never opened: "open" would run a program.
    let program = d.path().join("triage.bat");
    std::fs::write(&program, "echo synthetic\n").unwrap();
    state
        .settings
        .update(|s| s.processing.config = Some(program.display().to_string()))
        .unwrap();
    let e = processing_open(&state, OpenKind::Config, None, |p| record(&seen, p)).unwrap_err();
    assert_eq!(e.code, "invalid", "{e:?}");
    assert!(seen.borrow().is_empty(), "{:?}", seen.borrow());

    // An item's process logs: no case is open.
    let e =
        processing_open(&state, OpenKind::ProcessLogs, Some(1), |p| record(&seen, p)).unwrap_err();
    assert_eq!(e.code, "no_case", "{e:?}");

    // A case is open: the item must be named, and be in the queue.
    oxl_app::cmd::case::case_new(&state, &d.path().join("case.duckdb"), "T").unwrap();
    let e = processing_open(&state, OpenKind::ProcessLogs, None, |p| record(&seen, p)).unwrap_err();
    assert_eq!(e.code, "invalid", "{e:?}");
    let e =
        processing_open(&state, OpenKind::ProcessLogs, Some(7), |p| record(&seen, p)).unwrap_err();
    assert_eq!(e.code, "not_found", "{e:?}");
    assert!(seen.borrow().is_empty(), "{:?}", seen.borrow());

    // The configured TOML, present, is opened: that path and only it.
    let toml = d.path().join("triage.toml");
    std::fs::write(&toml, "# synthetic\n").unwrap();
    state
        .settings
        .update(|s| s.processing.config = Some(toml.display().to_string()))
        .unwrap();
    processing_open(&state, OpenKind::Config, None, |p| record(&seen, p)).unwrap();
    assert_eq!(*seen.borrow(), vec![toml.clone()]);

    // The opener's own failure is the command's.
    let e = processing_open(&state, OpenKind::Config, None, |_| {
        Err("no application is associated with .toml".to_string())
    })
    .unwrap_err();
    assert_eq!(e.code, "io", "{e:?}");
    assert!(e.message.contains("no application"), "{e:?}");
}

/// Turns red if *Create from example* overwrites a file, writes anything
/// but the public example, or takes a relative or non-`.toml` path.
#[test]
fn create_from_example_refuses_an_existing_file() {
    let d = oxl_fixtures::tempdir().unwrap();
    let path = d.path().join("triage.toml");

    processing_create_config_from_example(&path.display().to_string()).unwrap();
    let repo_example = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../triage.example.toml");
    let written = std::fs::read_to_string(&path).unwrap();
    assert_eq!(written, EXAMPLE_CONFIG);
    assert_eq!(written, std::fs::read_to_string(repo_example).unwrap());
    assert!(written.contains("[profiles.quick.hayabusa]"));

    // A second time: refused, and the analyst's edits stand.
    std::fs::write(&path, "# the analyst's own\n").unwrap();
    let e = processing_create_config_from_example(&path.display().to_string()).unwrap_err();
    assert_eq!(e.code, "refused", "{e:?}");
    assert!(e.message.contains("already exists"), "{e:?}");
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        "# the analyst's own\n"
    );

    // Not a relative path, not an empty one, not into a missing folder.
    let not_toml = d.path().join("triage.cmd").display().to_string();
    for bad in ["triage.toml", "", not_toml.as_str()] {
        let e = processing_create_config_from_example(bad).unwrap_err();
        assert_eq!(e.code, "invalid", "{bad:?}: {e:?}");
    }
    let nowhere = d.path().join("no-such-folder").join("triage.toml");
    let e = processing_create_config_from_example(&nowhere.display().to_string()).unwrap_err();
    assert_eq!(e.code, "io", "{e:?}");
    assert!(!nowhere.exists());
}
