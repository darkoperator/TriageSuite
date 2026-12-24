//! Hayabusa and Takajo, as the TriageSuite binary finds, installs and updates
//! them: its `tools` commands, run for the settings dialog. A suite from
//! before those commands is refused (`suite_failed`); the window does not
//! offer them for one (`BinaryCheck::tools`).
//!
//! Window only, as the Processing commands are, and none touches the case.

use super::processing::check_text;
use crate::error::{CmdError, SUITE_FAILED};
use crate::events::{ToolsProgress, TOOLS_PROGRESS};
use crate::processing::suite::Suite;
use crate::processing::tools::{self, InstallReport, RulesOutcome, ToolsStatus};
use crate::settings::MAX_PATH_CHARS;
use crate::state::AppState;
use std::path::{Path, PathBuf};

/// The most zips one install takes; there are three to have: two tools and
/// the rules.
pub const MAX_ZIPS: usize = 16;

fn suite_at(binary: &str) -> Result<Suite, CmdError> {
    check_text("TriageSuite binary path", binary, MAX_PATH_CHARS)?;
    Ok(Suite::new(binary))
}

fn zip_at(path: &str) -> Result<PathBuf, CmdError> {
    check_text("zip path", path, MAX_PATH_CHARS)?;
    if !Path::new(path).is_absolute() {
        return Err(CmdError::invalid("the zip path must be an absolute path"));
    }
    Ok(PathBuf::from(path))
}

fn failed(message: String) -> CmdError {
    CmdError::new(SUITE_FAILED, message)
}

/// Which tools a run without a TOML would use, and the latest versions.
pub fn tools_status(binary: &str) -> Result<ToolsStatus, CmdError> {
    tools::tools_status(&suite_at(binary)?).map_err(failed)
}

/// Install or update both tools: from GitHub without `from`, and otherwise
/// from those zips alone. An empty `from` is refused, so that a choice of no
/// zips never reaches for the network. What failed is in the report. `busy`
/// while another install or rules update runs.
pub fn tools_install(
    state: &AppState,
    binary: &str,
    from: Option<&[String]>,
) -> Result<InstallReport, CmdError> {
    install(state, &suite_at(binary)?, from)
}

pub fn install(
    state: &AppState,
    suite: &Suite,
    from: Option<&[String]>,
) -> Result<InstallReport, CmdError> {
    let zips = match from {
        None => Vec::new(),
        Some(paths) if (1..=MAX_ZIPS).contains(&paths.len()) => paths
            .iter()
            .map(|path| zip_at(path))
            .collect::<Result<_, _>>()?,
        Some(_) => {
            return Err(CmdError::invalid(format!(
                "choose 1 to {MAX_ZIPS} zips to install from"
            )))
        }
    };
    let _running = state.tools_gate()?;
    tools::tools_install(suite, &zips, &mut announce(state)).map_err(failed)
}

/// Update the installed Hayabusa's rules, from GitHub or from the archive
/// `from`. `busy` as for an install.
pub fn tools_update_rules(
    state: &AppState,
    binary: &str,
    from: Option<&str>,
) -> Result<RulesOutcome, CmdError> {
    update_rules(state, &suite_at(binary)?, from)
}

pub fn update_rules(
    state: &AppState,
    suite: &Suite,
    from: Option<&str>,
) -> Result<RulesOutcome, CmdError> {
    let zip = from.map(zip_at).transpose()?;
    let _running = state.tools_gate()?;
    tools::tools_update_rules(suite, zip.as_deref(), &mut announce(state)).map_err(failed)
}

/// Sends the window each progress line.
fn announce(state: &AppState) -> impl FnMut(&str) + '_ {
    |line| {
        let line = line.to_string();
        state.emit(TOOLS_PROGRESS, &ToolsProgress { line });
    }
}

pub mod commands {
    use crate::error::CmdError;
    use crate::processing::tools::{InstallReport, RulesOutcome, ToolsStatus};
    use crate::state::AppState;
    use tauri::State;

    #[tauri::command(async)]
    pub fn tools_status(binary: String) -> Result<ToolsStatus, CmdError> {
        super::tools_status(&binary)
    }

    #[tauri::command(async)]
    pub fn tools_install(
        state: State<'_, AppState>,
        binary: String,
        from: Option<Vec<String>>,
    ) -> Result<InstallReport, CmdError> {
        super::tools_install(&state, &binary, from.as_deref())
    }

    #[tauri::command(async)]
    pub fn tools_update_rules(
        state: State<'_, AppState>,
        binary: String,
        from: Option<String>,
    ) -> Result<RulesOutcome, CmdError> {
        super::tools_update_rules(&state, &binary, from.as_deref())
    }
}
