//! The events the app sends the window, and where they go.
//!
//! Each payload is one of the structs below and nothing else. No cell text,
//! relation or host name from the case rides on an event, with two
//! exceptions: `find-progress` streams a find's own answer, relation by
//! relation (ruling Q8), and carries exactly what the find answers for that
//! relation, which the window draws through `displaySafe` as it draws the
//! answer; and `agent-activity` carries a bridge request's arguments, drawn
//! the same way. Otherwise the window re-reads what it shows when one
//! arrives.

use serde::Serialize;

/// After every successful write: `CaseChanged`.
pub const CASE_CHANGED: &str = "case-changed";
/// A long write (a load) began: `JobStarted`.
pub const JOB_STARTED: &str = "job-started";
/// That write ended: `JobFinished`.
pub const JOB_FINISHED: &str = "job-finished";
/// The settings file could not be read and was set aside:
/// `settings::DamagedSettings`. Sent once, as the app starts, which may be
/// before the window listens: `settings_get` reports the same until the
/// settings are next saved.
pub const SETTINGS_DAMAGED: &str = "settings-damaged";
/// A find (`find_run`) has searched one more relation: `FindProgress`.
pub const FIND_PROGRESS: &str = "find-progress";
/// The agent bridge answered a request: `activity::ActivityRow` (ruling
/// S10). Its `args` are the request's own text, which the window draws
/// through `displaySafe`.
pub const AGENT_ACTIVITY: &str = "agent-activity";
/// The processing queue changed (an item's state, options or progress, the
/// output folder): `ProcessingChanged`. The window re-reads
/// `processing_state`. A running item's progress is announced at most four
/// times a second (`processing::manager::PROGRESS_EVERY`).
pub const PROCESSING_CHANGED: &str = "processing-changed";
/// The window was asked to close while the processing queue works (ruling
/// PF5): `QuitRequested`. The close was held back; the window asks the
/// analyst, and on confirm calls `processing_quit_confirmed`.
pub const PROCESSING_QUIT_REQUESTED: &str = "processing-quit-requested";

/// `tools_install` or `tools_update_rules` got a little further:
/// `ToolsProgress`. All of them come before the command answers.
pub const TOOLS_PROGRESS: &str = "tools-progress";

/// What changed in the case, and the app's change counter after it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ts_rs::TS)]
pub struct CaseChanged {
    /// What the write touched (`sources`, `marks`, `views`, `settings`...),
    /// so a screen re-reads only what it shows.
    pub kinds: Vec<String>,
    /// Rises with every open, close and successful write; an answer read
    /// before a higher generation is stale.
    pub generation: u64,
}

/// A job's kind: `load_run`, `load_file`, `load_trace`, `source_remove` or
/// `export`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ts_rs::TS)]
pub struct JobStarted {
    pub kind: String,
    /// What the status bar says: the name of the file or folder a load
    /// reads or an export writes, or `source <id>` for a source removal.
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, ts_rs::TS)]
pub struct JobFinished {
    pub kind: String,
    pub ok: bool,
    /// The error's message when the job failed.
    pub message: Option<String>,
}

/// One relation a running find has searched, in the order it searches them
/// (ruling Q8): the hits it found there, as the find's answer will hold
/// them, under the window's id for the find. The window draws one only
/// while `queryId` is the find it is showing; the find's own answer, the
/// whole `FindResult`, comes after the last.
#[derive(Debug, Clone, Serialize, ts_rs::TS)]
pub struct FindProgress {
    #[serde(rename = "queryId")]
    pub query_id: String,
    pub relation: String,
    /// The relation's hits; empty when it had none.
    pub hits: Vec<oxl_engine::FindHit>,
    /// The relation's note when the value is found in more than
    /// `FIND_BREAKDOWN_CAP` of its rows: it has no hits then, and is found,
    /// not a relation with no hit.
    pub common: Option<oxl_engine::FindCommon>,
    /// How many relations are searched with this one: the tab's "n".
    pub searched: u32,
    /// How many relations the find set out to search, the same on every
    /// event of one find: the tab's "of N".
    pub total: u32,
}

/// The processing queue changed; `seq` rises with every announcement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ts_rs::TS)]
pub struct ProcessingChanged {
    pub seq: u64,
}

/// Why the window is asked before it closes: `quit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ts_rs::TS)]
pub struct QuitRequested {
    pub reason: String,
}

/// What the suite is doing, in its own words: a line it printed. Text from
/// outside the app, which the window draws through `displaySafe`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ts_rs::TS)]
pub struct ToolsProgress {
    pub line: String,
}

/// Where events go: the window in the app, a recorder in tests.
pub trait EventSink: Send + Sync {
    fn emit(&self, event: &str, payload: serde_json::Value);
}

/// Send `payload` as `event` through `sink`. A payload that cannot be
/// serialised is a bug in this module's structs; it is dropped rather than
/// sent half-made.
pub fn send(sink: &dyn EventSink, event: &str, payload: &impl Serialize) {
    if let Ok(value) = serde_json::to_value(payload) {
        sink.emit(event, value);
    }
}

/// Events to every window of the running app.
pub struct TauriSink<R: tauri::Runtime>(pub tauri::AppHandle<R>);

impl<R: tauri::Runtime> EventSink for TauriSink<R> {
    fn emit(&self, event: &str, payload: serde_json::Value) {
        use tauri::Emitter;
        // A window that is gone cannot be told; the case is unaffected.
        let _ = self.0.emit(event, payload);
    }
}

/// Events to nowhere, for an `AppState` nothing listens to.
pub struct NoSink;

impl EventSink for NoSink {
    fn emit(&self, _event: &str, _payload: serde_json::Value) {}
}
