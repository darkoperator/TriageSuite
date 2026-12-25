//! Processing: running TriageSuite on captures from the window.
//!
//! `suite` asks the binary about itself, a config and a capture before a
//! run (`capabilities`, `config check`, `validate`), and `tools` has it
//! install and update Hayabusa and Takajo; `locate` finds the installed
//! binary when the settings name none; `events` reads a run's
//! progress stream as it grows and folds it into what the Processing tab
//! shows. `runner` runs the suite on one capture in its own job object or
//! process group, tails that stream, caps its log, and cancels it. The
//! settings it works from are `settings::ProcessingSettings`. `queue` is
//! the state machine of one item of the Processing tab's queue, and
//! `manager` owns the open case's queue: it validates what is added, and
//! takes one item at a time through preflight, its run, and its import
//! into the case.
//!
//! Only the window reaches any of this, through its Tauri commands
//! (`cmd::processing`): the agent bridge serves the `oxidelens` CLI's
//! commands, and none of them starts, cancels or configures processing.

pub mod events;
pub mod locate;
pub mod manager;
pub mod queue;
pub mod runner;
pub mod suite;
pub mod tools;

pub use events::{decode_line, fold, LineReader, ProgressEvent, RunProgress};
pub use locate::{FoundBinary, FoundSource};
pub use manager::{AppAccess, Locator, ProcessingManager};
pub use queue::{ItemOptions, ItemState, ItemView, QueueView};
pub use runner::{RunCanceller, RunHandle, RunLimits, RunOutcome, RunSpec};
pub use suite::{BinaryCheck, ConfigReport, Suite, ValidateReport, MIN_PROTOCOL};
