//! The Processing commands: checking the settings (the TriageSuite binary's
//! `capabilities`, the installed one, the config's `config check`), and the
//! open case's queue (`processing::manager`): what it holds, adding captures, their options,
//! the output folder, running, cancelling, retrying and removing, a run's
//! log, and the quit the window confirmed. And the two that reach the
//! analyst's files: *Open in editor* / *Open process logs*
//! (`processing_open`, ruling P16) and *Create from example*
//! (`processing_create_config_from_example`, ruling P15).
//!
//! Window only: these are Tauri commands, and the agent bridge serves the
//! `oxidelens` CLI's commands, none of which reaches processing. An agent
//! cannot start, cancel or configure a run.

use crate::error::{CmdError, SUITE_FAILED};
use crate::processing::locate::FoundBinary;
use crate::processing::manager::{self, AppAccess};
use crate::processing::queue::{ItemOptions, QueueView};
use crate::processing::suite::{self, BinaryCheck, ConfigReport, Suite};
use crate::settings::{MAX_KEY_CHARS, MAX_PATH_CHARS};
use crate::state::AppState;
use serde::{Deserialize, Serialize};
use std::io::Write as _;
use std::path::{Path, PathBuf};

/// The public `triage.example.toml` at the repository root, as this build
/// was made with it: what *Create from example* writes (ruling P15).
pub const EXAMPLE_CONFIG: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../triage.example.toml"
));

/// What `processing_open` opens (ruling P16): a name, never a path. The
/// path is the app's own: the configured TOML, or an item's
/// `out/process_logs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
#[serde(rename_all = "snake_case")]
pub enum OpenKind {
    /// The TOML in the processing settings, in the OS editor for `.toml`.
    Config,
    /// Item `id`'s `out/process_logs` folder, in the OS file manager.
    ProcessLogs,
}

pub(super) fn check_text(what: &str, text: &str, max: usize) -> Result<(), CmdError> {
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

/// The TriageSuite installed on this machine, whatever the settings name;
/// `None` when there is none this app can run. It is what processing uses
/// while no binary is saved.
pub fn processing_found_binary(state: &AppState) -> Option<FoundBinary> {
    state.processing().found_binary()
}

/// The suite at `binary`'s `config check` of `config` under `profile`, or of
/// its defaults without a `config`, which only a suite with the `tools`
/// commands can check (`BinaryCheck::tools`).
/// `suite_failed` when the binary gave no report (it could not be started,
/// did not answer in time, or printed something else).
pub fn processing_check_config(
    binary: &str,
    config: Option<&str>,
    profile: Option<&str>,
) -> Result<ConfigReport, CmdError> {
    check_text("TriageSuite binary path", binary, MAX_PATH_CHARS)?;
    if let Some(config) = config {
        check_text("config path", config, MAX_PATH_CHARS)?;
    }
    if let Some(profile) = profile {
        check_text("profile name", profile, MAX_KEY_CHARS)?;
    }
    let suite = Suite::new(binary);
    suite::check_config(&suite, config.map(Path::new), profile, &[], &[])
        .map_err(|m| CmdError::new(SUITE_FAILED, m))
}

/// Whether `path` names a `.toml` file (any case).
fn is_toml(path: &Path) -> bool {
    path.extension()
        .is_some_and(|x| x.eq_ignore_ascii_case("toml"))
}

/// Where `kind` is, refused unless it is on disk: the configured TOML (a
/// `.toml` file: it is opened with the OS default for its type), or the open case's item `id`'s `out/process_logs` (a folder).
pub fn processing_open_path(
    state: &AppState,
    kind: OpenKind,
    id: Option<u32>,
) -> Result<PathBuf, CmdError> {
    match kind {
        OpenKind::Config => {
            let Some(config) = state.settings.get().processing.config else {
                return Err(CmdError::invalid("no TOML is configured"));
            };
            let path = PathBuf::from(config);
            // Opened with the OS default for its type: a file of any other
            // type could be a program, which "open" would run.
            if !is_toml(&path) {
                return Err(CmdError::invalid(format!(
                    "Open in editor opens a .toml file; {} is not one",
                    path.display()
                )));
            }
            if !path.is_file() {
                return Err(CmdError::new(
                    "not_found",
                    format!("the TOML at {} is not there", path.display()),
                ));
            }
            Ok(path)
        }
        OpenKind::ProcessLogs => {
            state.current()?;
            let Some(id) = id else {
                return Err(CmdError::invalid(
                    "process logs are an item's: name the item",
                ));
            };
            let Some(dir) = state.processing().item_dir(id)? else {
                return Err(CmdError::new(
                    "not_found",
                    format!("item {id} has not run, so it has no process logs"),
                ));
            };
            let path = dir.join("out").join("process_logs");
            if !path.is_dir() {
                return Err(CmdError::new(
                    "not_found",
                    format!("item {id}'s run wrote no process logs ({})", path.display()),
                ));
            }
            Ok(path)
        }
    }
}

/// Open `kind` with `open` (the OS default for it, in the app): the window
/// names what to open, and the path is resolved here, never taken from it.
/// `open`'s failure is `io`.
pub fn processing_open(
    state: &AppState,
    kind: OpenKind,
    id: Option<u32>,
    open: impl FnOnce(&Path) -> Result<(), String>,
) -> Result<(), CmdError> {
    let path = processing_open_path(state, kind, id)?;
    open(&path)
        .map_err(|e| CmdError::new("io", format!("{} could not be opened: {e}", path.display())))
}

/// Write `EXAMPLE_CONFIG` to `path`, an absolute `.toml` path to a file
/// that does not exist yet: never over a file (`refused`), and never into a folder
/// that is not there (`io`). Setting it as the configured TOML is the
/// window's, through the settings like any other change.
pub fn processing_create_config_from_example(path: &str) -> Result<(), CmdError> {
    check_text("config path", path, MAX_PATH_CHARS)?;
    let target = Path::new(path);
    if !target.is_absolute() {
        return Err(CmdError::invalid(
            "the config path must be an absolute path",
        ));
    }
    if !is_toml(target) {
        return Err(CmdError::invalid(
            "the config path must end in .toml, so Open in editor can open it",
        ));
    }
    // create_new: the check that the file is not there and the creation are
    // one step, so nothing written in between is overwritten.
    let mut file = match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(target)
    {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(CmdError::new(
                "refused",
                format!(
                    "{} already exists; Create from example does not overwrite a file",
                    target.display()
                ),
            ))
        }
        Err(e) => {
            return Err(CmdError::new(
                "io",
                format!("{} could not be created: {e}", target.display()),
            ))
        }
    };
    file.write_all(EXAMPLE_CONFIG.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|e| {
            CmdError::new(
                "io",
                format!("{} could not be written: {e}", target.display()),
            )
        })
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
    // Stored in its normal form: on Windows `std::path::absolute` turns `/`
    // into `\` and resolves `..`, so the folders shown under it have one
    // kind of separator and preflight's inside-the-capture check sees a
    // clean path. It reads nothing on disk.
    let parent = std::path::absolute(parent)
        .map_err(|e| CmdError::invalid(format!("the output folder path: {e}")))?
        .to_string_lossy()
        .into_owned();
    check_text("output folder path", &parent, MAX_PATH_CHARS)?;
    let open = state.current()?;
    state.settings.update(|s| {
        s.processing
            .output_by_case
            .insert(open.case_id.clone(), parent);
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
    use super::OpenKind;
    use crate::error::CmdError;
    use crate::processing::locate::FoundBinary;
    use crate::processing::queue::{ItemOptions, QueueView};
    use crate::processing::suite::{BinaryCheck, ConfigReport};
    use crate::state::AppState;
    use tauri::{AppHandle, Runtime, State};

    #[tauri::command(async)]
    pub fn processing_check_binary(path: String) -> Result<BinaryCheck, CmdError> {
        super::processing_check_binary(&path)
    }

    #[tauri::command(async)]
    pub fn processing_found_binary(state: State<'_, AppState>) -> Option<FoundBinary> {
        super::processing_found_binary(&state)
    }

    #[tauri::command(async)]
    pub fn processing_check_config(
        binary: String,
        config: Option<String>,
        profile: Option<String>,
    ) -> Result<ConfigReport, CmdError> {
        super::processing_check_config(&binary, config.as_deref(), profile.as_deref())
    }

    /// Opens through `tauri-plugin-opener`'s Rust function, which checks no
    /// scope: the path is the app's own (`processing_open_path`), and the
    /// window holds no `opener:*` permission of its own.
    #[tauri::command(async)]
    pub fn processing_open(
        state: State<'_, AppState>,
        kind: OpenKind,
        id: Option<u32>,
    ) -> Result<(), CmdError> {
        super::processing_open(&state, kind, id, |path| {
            tauri_plugin_opener::open_path(path, None::<&str>).map_err(|e| e.to_string())
        })
    }

    #[tauri::command(async)]
    pub fn processing_create_config_from_example(path: String) -> Result<(), CmdError> {
        super::processing_create_config_from_example(&path)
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
