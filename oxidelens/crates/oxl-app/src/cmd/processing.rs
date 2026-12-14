//! The Processing commands: checking the settings (the TriageSuite binary's
//! `capabilities`, the config's `config check`), and the open case's queue
//! (`processing::manager`): what it holds, adding captures, their options,
//! the output folder, running, cancelling, retrying and removing, a run's
//! log, and the quit the window confirmed.
//!
//! Window only: these are Tauri commands, and the agent bridge serves the
//! `oxidelens` CLI's commands, none of which reaches processing. An agent
//! cannot start, cancel or configure a run.

use crate::error::{CmdError, SUITE_FAILED};
use crate::processing::manager::{self, AppAccess};
use crate::processing::queue::{ItemOptions, QueueView};
use crate::processing::suite::{self, BinaryCheck, ConfigReport, Suite};
use crate::settings::{MAX_KEY_CHARS, MAX_PATH_CHARS};
use crate::state::AppState;
use std::path::Path;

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
        check_text("profile name", profile, MAX_KEY_CHARS)?;
    }
    suite::check_config(&Suite::new(binary), Path::new(config), profile, &[], &[])
        .map_err(|m| CmdError::new(SUITE_FAILED, m))
}

/// The open case's processing queue; empty with no case open.
pub fn processing_state(state: &AppState) -> QueueView {
    manager::queue_view(state)
}

/// Add `paths`, each a capture (a collection, a `.zip`, or a folder of
/// them), to the open case's queue. Each is `validating` until `validate
/// --json` has looked at it; adding does not start the queue (ruling P9).
pub fn processing_add<A: AppAccess>(app: &A, paths: &[String]) -> Result<QueueView, CmdError> {
    manager::add(app, paths)
}

/// Set item `id`'s run options. Empty text is no value.
pub fn processing_set_options(
    state: &AppState,
    id: u32,
    options: ItemOptions,
) -> Result<QueueView, CmdError> {
    state.current()?;
    state.processing().set_options(id, options)?;
    Ok(manager::queue_view(state))
}

/// Make `parent`, an absolute folder, where the open case's runs go
/// (`ProcessingSettings::output_by_case`).
pub fn processing_set_output(state: &AppState, parent: &str) -> Result<QueueView, CmdError> {
    check_text("output folder path", parent, MAX_PATH_CHARS)?;
    if !Path::new(parent).is_absolute() {
        return Err(CmdError::invalid(
            "the output folder must be an absolute path",
        ));
    }
    let open = state.current()?;
    state.settings.update(|s| {
        s.processing
            .output_by_case
            .insert(open.case_id.clone(), parent.to_string());
    })?;
    state.processing().touch();
    Ok(manager::queue_view(state))
}

/// Start the open case's queue: one item at a time, until none is queued.
pub fn processing_run_queue<A: AppAccess>(app: &A) -> Result<(), CmdError> {
    manager::run_queue(app)
}

/// Cancel item `id`: a queued one at once, a running one gracefully, then
/// forcibly after the grace. Nothing it ran is added to the case.
pub fn processing_cancel(state: &AppState, id: u32) -> Result<(), CmdError> {
    state.current()?;
    state.processing().cancel(id)
}

/// Run item `id` again, into a fresh folder, and start the queue. With
/// `failed_only`, only the tools that failed, when every one of them is
/// in-process (ruling P11).
pub fn processing_retry<A: AppAccess>(app: &A, id: u32, failed_only: bool) -> Result<(), CmdError> {
    manager::retry(app, id, failed_only)
}

/// Remove item `id` from the queue; its folder stays on disk.
pub fn processing_remove(state: &AppState, id: u32) -> Result<(), CmdError> {
    state.current()?;
    state.processing().remove(id)
}

/// The last 256 KiB of item `id`'s `run.log`; empty before it has one.
pub fn processing_log_tail(state: &AppState, id: u32) -> Result<String, CmdError> {
    state.current()?;
    state.processing().log_tail(id)
}

/// The analyst confirmed quitting while the queue works (ruling PF5): what
/// is queued is discarded, the run is cancelled, and once it has ended the
/// app exits.
pub fn processing_quit_confirmed(state: &AppState) -> Result<(), CmdError> {
    state.processing().quit_confirmed();
    Ok(())
}

pub mod commands {
    use crate::error::CmdError;
    use crate::processing::queue::{ItemOptions, QueueView};
    use crate::processing::suite::{BinaryCheck, ConfigReport};
    use crate::state::AppState;
    use tauri::{AppHandle, Runtime, State};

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

    #[tauri::command(async)]
    pub fn processing_state(state: State<'_, AppState>) -> QueueView {
        super::processing_state(&state)
    }

    #[tauri::command(async)]
    pub fn processing_add<R: Runtime>(
        app: AppHandle<R>,
        paths: Vec<String>,
    ) -> Result<QueueView, CmdError> {
        super::processing_add(&app, &paths)
    }

    #[tauri::command(async)]
    pub fn processing_set_options(
        state: State<'_, AppState>,
        id: u32,
        options: ItemOptions,
    ) -> Result<QueueView, CmdError> {
        super::processing_set_options(&state, id, options)
    }

    #[tauri::command(async)]
    pub fn processing_set_output(
        state: State<'_, AppState>,
        parent: String,
    ) -> Result<QueueView, CmdError> {
        super::processing_set_output(&state, &parent)
    }

    #[tauri::command(async)]
    pub fn processing_run_queue<R: Runtime>(app: AppHandle<R>) -> Result<(), CmdError> {
        super::processing_run_queue(&app)
    }

    #[tauri::command(async)]
    pub fn processing_cancel(state: State<'_, AppState>, id: u32) -> Result<(), CmdError> {
        super::processing_cancel(&state, id)
    }

    #[tauri::command(async)]
    pub fn processing_retry<R: Runtime>(
        app: AppHandle<R>,
        id: u32,
        failed_only: bool,
    ) -> Result<(), CmdError> {
        super::processing_retry(&app, id, failed_only)
    }

    #[tauri::command(async)]
    pub fn processing_remove(state: State<'_, AppState>, id: u32) -> Result<(), CmdError> {
        super::processing_remove(&state, id)
    }

    #[tauri::command(async)]
    pub fn processing_log_tail(state: State<'_, AppState>, id: u32) -> Result<String, CmdError> {
        super::processing_log_tail(&state, id)
    }

    #[tauri::command(async)]
    pub fn processing_quit_confirmed(state: State<'_, AppState>) -> Result<(), CmdError> {
        super::processing_quit_confirmed(&state)
    }
}
