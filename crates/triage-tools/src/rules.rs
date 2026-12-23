//! Hayabusa's detection rules, which are updated apart from its releases.
//!
//! Seam: the two updates are not written yet (task 5 of the install plan).
//! Until then they report `Skipped`. Both are called without the folder's
//! lock held, because they have to take it themselves.

use std::path::Path;

use serde::Serialize;

use crate::{Folder, Github, ToolsError};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RulesStatus {
    Updated,
    /// The rules that were there still are.
    Failed,
    Skipped,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RulesOutcome {
    pub status: RulesStatus,
    /// When the newest rule file was last changed.
    pub newest_utc: Option<String>,
    pub message: Option<String>,
}

/// Brings the rules of the installed Hayabusa up to date from GitHub.
pub fn update_online(_folder: &Folder, _gh: &Github) -> RulesOutcome {
    not_written_yet()
}

/// Replaces the rules of the installed Hayabusa with those in `zip`.
pub fn import_archive(_folder: &Folder, _zip: &Path) -> Result<RulesOutcome, ToolsError> {
    Ok(not_written_yet())
}

fn not_written_yet() -> RulesOutcome {
    RulesOutcome {
        status: RulesStatus::Skipped,
        newest_utc: None,
        message: Some("updating the rules is not available yet".to_string()),
    }
}
