//! Finding the TriageSuite an installer put on this machine, for an app
//! whose settings name none: beside the app, in the macOS install folder,
//! then on `PATH`. The first that exists and passes `suite::check_binary`
//! is the one found.
//!
//! A path saved in the settings always wins, even when nothing is there any
//! more (`ProcessingManager::effective_binary`): the app never switches to
//! another binary on its own.

use super::suite::{self, BinaryCheck, Suite};
use serde::Serialize;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

/// Where the macOS package puts the suite's binaries.
const MACOS_INSTALL_DIR: &str = "/usr/local/triagesuite/bin";

/// The system whose install layout is looked in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetOs {
    Windows,
    MacOs,
    Other,
}

impl TargetOs {
    /// The one this build is for.
    pub fn current() -> TargetOs {
        if cfg!(windows) {
            TargetOs::Windows
        } else if cfg!(target_os = "macos") {
            TargetOs::MacOs
        } else {
            TargetOs::Other
        }
    }
}

/// Where an installed TriageSuite was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ts_rs::TS)]
#[serde(rename_all = "snake_case")]
pub enum FoundSource {
    /// In the app's own folder, or the `bin` folder in it.
    BesideApp,
    /// In the macOS package's install folder.
    InstallDir,
    /// On `PATH`.
    Path,
}

/// An installed TriageSuite this app can run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ts_rs::TS)]
pub struct FoundBinary {
    pub path: String,
    pub version: Option<String>,
    pub source: FoundSource,
}

/// Every place an installed TriageSuite may be, in the order they are looked
/// in, each once. `path_var` is split as the machine running this splits
/// `PATH`; an entry that is not a full path is passed over, since it depends
/// on the folder the app was started in.
pub fn candidates(
    exe_dir: Option<&Path>,
    path_var: Option<&OsStr>,
    os: TargetOs,
) -> Vec<(PathBuf, FoundSource)> {
    let name = match os {
        TargetOs::Windows => "TriageSuite.exe",
        TargetOs::MacOs | TargetOs::Other => "TriageSuite",
    };
    let mut found: Vec<(PathBuf, FoundSource)> = Vec::new();
    let mut add = |dir: &Path, source| {
        let path = dir.join(name);
        if !found.iter().any(|(p, _)| *p == path) {
            found.push((path, source));
        }
    };
    if let Some(dir) = exe_dir {
        add(dir, FoundSource::BesideApp);
        if os == TargetOs::Windows {
            // The installer puts the command-line programs in `bin`.
            add(&dir.join("bin"), FoundSource::BesideApp);
        }
    }
    if os == TargetOs::MacOs {
        add(Path::new(MACOS_INSTALL_DIR), FoundSource::InstallDir);
    }
    for dir in path_var.into_iter().flat_map(std::env::split_paths) {
        // A relative or empty entry resolves against OxideLens's working
        // directory, so a TriageSuite planted beside an opened case could be
        // run.
        if dir.is_absolute() {
            add(&dir, FoundSource::Path);
        }
    }
    found
}

/// The first of `cands` that is a file and that `check` says is ok. A path
/// that is not Unicode is passed over: the settings and the window could not
/// name it.
pub fn find_installed(
    cands: &[(PathBuf, FoundSource)],
    check: impl Fn(&Path) -> BinaryCheck,
) -> Option<FoundBinary> {
    cands.iter().find_map(|(path, source)| {
        let text = path.to_str()?;
        if !path.is_file() {
            return None;
        }
        let check = check(path);
        check.ok.then(|| FoundBinary {
            path: text.to_string(),
            version: check.version,
            source: *source,
        })
    })
}

/// The TriageSuite installed on this machine: the app's locator. It runs
/// each candidate that exists until one is ok, so not on the event loop's
/// thread.
pub fn installed() -> Option<FoundBinary> {
    let exe = std::env::current_exe().ok();
    let path_var = std::env::var_os("PATH");
    let cands = candidates(
        exe.as_deref().and_then(Path::parent),
        path_var.as_deref(),
        TargetOs::current(),
    );
    find_installed(&cands, |path| suite::check_binary(&Suite::new(path)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    fn check(ok: bool) -> BinaryCheck {
        BinaryCheck {
            ok,
            version: Some("9.9.9".into()),
            protocol: Some(1),
            tools: ok,
            message: None,
        }
    }

    /// Windows only: `PATH` is split as the machine running this splits it.
    #[cfg(windows)]
    #[test]
    fn windows_looks_beside_the_app_then_on_path() {
        let found = candidates(
            Some(Path::new(r"C:\Program Files\TriageSuite")),
            Some(OsStr::new(r"C:\a;C:\b")),
            TargetOs::Windows,
        );
        let want = [
            (
                r"C:\Program Files\TriageSuite\TriageSuite.exe",
                FoundSource::BesideApp,
            ),
            (
                r"C:\Program Files\TriageSuite\bin\TriageSuite.exe",
                FoundSource::BesideApp,
            ),
            (r"C:\a\TriageSuite.exe", FoundSource::Path),
            (r"C:\b\TriageSuite.exe", FoundSource::Path),
        ];
        assert_eq!(found, want.map(|(p, s)| (PathBuf::from(p), s)));
    }

    /// A folder that is a full path on the machine running this.
    fn full(name: &str) -> PathBuf {
        std::env::temp_dir().join(name)
    }

    #[test]
    fn macos_looks_in_the_install_folder_after_beside_the_app() {
        let app = full("OxideLens.app");
        let path = std::env::join_paths([full("a")]).unwrap();
        let found = candidates(Some(&app), Some(&path), TargetOs::MacOs);
        assert_eq!(
            found,
            [
                (app.join("TriageSuite"), FoundSource::BesideApp),
                (
                    PathBuf::from("/usr/local/triagesuite/bin/TriageSuite"),
                    FoundSource::InstallDir
                ),
                (full("a").join("TriageSuite"), FoundSource::Path),
            ]
        );
    }

    /// Turns red if a TriageSuite in the app's working directory, or below
    /// it, could be found through `PATH`.
    #[test]
    fn relative_and_empty_path_entries_are_skipped() {
        let path =
            std::env::join_paths([full("a"), PathBuf::from("tools"), PathBuf::new(), full("b")])
                .unwrap();
        assert_eq!(
            candidates(None, Some(&path), TargetOs::Other),
            [
                (full("a").join("TriageSuite"), FoundSource::Path),
                (full("b").join("TriageSuite"), FoundSource::Path),
            ]
        );
    }

    /// A folder met twice is looked in once, as the install folder is when
    /// it is also on `PATH`.
    #[test]
    fn a_repeated_folder_is_looked_in_once() {
        let app = full("app");
        let path = std::env::join_paths([app.clone(), full("a"), full("a")]).unwrap();
        let found = candidates(Some(&app), Some(&path), TargetOs::Other);
        assert_eq!(
            found,
            [
                (app.join("TriageSuite"), FoundSource::BesideApp),
                (full("a").join("TriageSuite"), FoundSource::Path),
            ]
        );
        assert_eq!(candidates(None, None, TargetOs::Other), []);
    }

    #[test]
    fn the_first_that_exists_and_is_ok_is_found() {
        let d = oxl_fixtures::tempdir().unwrap();
        let file = |name: &str| {
            let path = d.path().join(name);
            std::fs::write(&path, b"x").unwrap();
            path
        };
        let gone = d.path().join("gone");
        let folder = d.path().join("folder");
        std::fs::create_dir(&folder).unwrap();
        let (old, good, later) = (file("old"), file("good"), file("later"));
        let cands = [
            (gone, FoundSource::BesideApp),
            (folder, FoundSource::BesideApp),
            (old.clone(), FoundSource::InstallDir),
            (good.clone(), FoundSource::Path),
            (later, FoundSource::Path),
        ];
        let asked = RefCell::new(Vec::new());
        let found = find_installed(&cands, |path| {
            asked.borrow_mut().push(path.to_path_buf());
            check(path != old)
        });
        assert_eq!(
            found,
            Some(FoundBinary {
                path: good.display().to_string(),
                version: Some("9.9.9".into()),
                source: FoundSource::Path,
            })
        );
        assert_eq!(*asked.borrow(), [old, good], "only what exists is run");
        assert_eq!(find_installed(&cands, |_| check(false)), None);
    }

    #[test]
    fn sources_are_spelled_in_snake_case() {
        let all = [
            FoundSource::BesideApp,
            FoundSource::InstallDir,
            FoundSource::Path,
        ];
        assert_eq!(
            serde_json::to_value(all).unwrap(),
            serde_json::json!(["beside_app", "install_dir", "path"])
        );
    }
}
