//! The external tools the suite runs but does not ship: Hayabusa and Takajo.

use std::fmt;
use std::path::PathBuf;

pub mod folder;
pub mod github;
pub mod identify;
pub mod install;
pub mod platform;
pub mod probe;
pub mod rules;
pub mod unzip;

pub use folder::{tools_dir, Folder, FolderLock, Installed, InstalledTool, Source, Staging};
pub use github::{Asset, Github, Release};
pub use identify::{identify, identify_for, Identified};
pub use install::{
    install, sha256_of, InstallOptions, InstallReport, OutcomeStatus, Progress, RefusedZip,
    ToolOutcome,
};
pub use platform::{asset_suffix, pick_asset, Arch, Os, Platform, Tool};
pub use probe::probe_version;
pub use rules::{newest_mtime, RulesOutcome, RulesStatus};
pub use unzip::extract;

/// Why a tool could not be installed, found or updated.
#[derive(Debug)]
pub enum ToolsError {
    /// Another install holds the tools folder.
    Busy,
    /// A zip entry that would land outside its folder, or is a link.
    UnsafeEntry(String),
    Io {
        path: PathBuf,
        error: std::io::Error,
    },
    /// A JSON document that does not parse; `origin` is its file or URL.
    BadJson {
        origin: String,
        message: String,
    },
    /// The record of the installed tools, `installed.json`, does not parse.
    DamagedRecord {
        path: PathBuf,
        message: String,
    },
    /// The environment does not say where the user's data folder is.
    NoHome,
    /// A download that is not the file GitHub published.
    Digest {
        expected: String,
        actual: String,
    },
    NoAsset {
        tool: Tool,
        platform: Platform,
    },
    Network(String),
    RateLimited,
    /// A file, or something in it, that is not what was asked for.
    NotRecognised(String),
    /// A release zip for a platform other than `suffix`'s.
    WrongPlatform {
        file: String,
        suffix: String,
    },
    /// The binary did not start or did not answer.
    ProbeFailed(String),
    /// A zip that does not match the SHA-256 the user gave for it.
    Sha256Mismatch {
        file: String,
    },
}

impl ToolsError {
    /// For `map_err`: an I/O error about `path`.
    pub(crate) fn io(path: impl Into<PathBuf>) -> impl FnOnce(std::io::Error) -> Self {
        let path = path.into();
        move |error| ToolsError::Io { path, error }
    }
}

impl fmt::Display for ToolsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ToolsError::Busy => {
                f.write_str("another install is using the tools folder; try again when it is done")
            }
            // Debug formatting: the name comes from the zip and may hold
            // control characters.
            ToolsError::UnsafeEntry(name) => {
                write!(f, "the zip holds an unsafe entry, {name:?}; nothing from it was used")
            }
            ToolsError::Io { path, error } => write!(f, "{}: {error}", path.display()),
            ToolsError::BadJson { origin, message } => {
                write!(f, "{origin} is not valid: {message}")
            }
            ToolsError::DamagedRecord { path, message } => write!(
                f,
                "{}, the record of the installed tools, is damaged ({message}); `TriageSuite tools install --force` installs them again and writes a new one",
                path.display()
            ),
            ToolsError::NoHome => f.write_str(
                "cannot tell where your data folder is (LOCALAPPDATA on Windows, HOME elsewhere, is not set); set TRIAGE_TOOLS_DIR to a folder for the tools",
            ),
            ToolsError::Digest { expected, .. } if expected == "none" => {
                f.write_str("GitHub gives no SHA-256 for the download, so it cannot be checked and was refused")
            }
            ToolsError::Digest { expected, actual } => write!(
                f,
                "the download does not match GitHub's SHA-256 (expected {expected}, got {actual})"
            ),
            ToolsError::NoAsset { tool, platform } => write!(
                f,
                "{} has no release for {:?} {:?}",
                tool.key(),
                platform.os,
                platform.arch
            ),
            ToolsError::Network(message) => write!(
                f,
                "cannot reach GitHub: {message}; use --from with a zip downloaded some other way, or check the connection, HTTPS_PROXY and GITHUB_TOKEN"
            ),
            ToolsError::RateLimited => f.write_str(
                "GitHub's request limit is used up; set GITHUB_TOKEN, wait an hour, or install from a release zip with --from",
            ),
            ToolsError::NotRecognised(message) | ToolsError::ProbeFailed(message) => {
                f.write_str(message)
            }
            ToolsError::WrongPlatform { file, suffix } => {
                write!(f, "{file} is for another platform; this one needs {suffix}")
            }
            ToolsError::Sha256Mismatch { file } => {
                write!(f, "{file} does not match the SHA-256 given for it")
            }
        }
    }
}

impl std::error::Error for ToolsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ToolsError::Io { error, .. } => Some(error),
            _ => None,
        }
    }
}
