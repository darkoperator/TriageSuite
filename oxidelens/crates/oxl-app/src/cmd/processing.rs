//! The Processing commands the window calls to check its settings: the
//! TriageSuite binary (`capabilities`) and the config (`config check`).
//!
//! Window only: these are Tauri commands, and the agent bridge serves the
//! `oxidelens` CLI's commands, none of which reaches processing. They touch
//! no case, so they take no `AppState`.

use crate::error::{CmdError, SUITE_FAILED};
use crate::processing::suite::{self, BinaryCheck, ConfigReport, Suite};
use std::path::Path;

/// Characters in a path or profile a check is given; as the settings allow.
const MAX_PATH_CHARS: usize = 4096;
const MAX_PROFILE_CHARS: usize = 256;

fn check_text(what: &str, text: &str, max: usize) -> Result<(), CmdError> {
    if text.is_empty() || text.chars().count() > max {
        return Err(CmdError::invalid(format!(
            "the {what} is 1 to {max} characters"
        )));
    }
    Ok(())
}

/// What the binary at `path` says about itself: ok, too old, or why it
/// could not say. A binary that cannot be run is an answer (`ok: false`
/// with the reason), not an error; only an empty path is refused.
pub fn processing_check_binary(path: &str) -> Result<BinaryCheck, CmdError> {
    check_text("TriageSuite binary path", path, MAX_PATH_CHARS)?;
    Ok(suite::check_binary(&Suite::new(path)))
}

/// The suite at `binary`'s `config check` of `config` under `profile`.
/// `suite_failed` when the binary gave no report (it could not be started,
/// did not answer in time, or printed something else).
pub fn processing_check_config(
    binary: &str,
    config: &str,
    profile: Option<&str>,
) -> Result<ConfigReport, CmdError> {
    check_text("TriageSuite binary path", binary, MAX_PATH_CHARS)?;
    check_text("config path", config, MAX_PATH_CHARS)?;
    if let Some(profile) = profile {
        check_text("profile name", profile, MAX_PROFILE_CHARS)?;
    }
    suite::check_config(&Suite::new(binary), Path::new(config), profile, &[], &[])
        .map_err(|m| CmdError::new(SUITE_FAILED, m))
}

pub mod commands {
    use crate::error::CmdError;
    use crate::processing::suite::{BinaryCheck, ConfigReport};

    #[tauri::command(async)]
    pub fn processing_check_binary(path: String) -> Result<BinaryCheck, CmdError> {
        super::processing_check_binary(&path)
    }

    #[tauri::command(async)]
    pub fn processing_check_config(
        binary: String,
        config: String,
        profile: Option<String>,
    ) -> Result<ConfigReport, CmdError> {
        super::processing_check_config(&binary, &config, profile.as_deref())
    }
}
