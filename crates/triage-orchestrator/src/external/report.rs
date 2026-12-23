use super::invoke::BinSource;
use serde::Serialize;
use std::path::PathBuf;

#[derive(Debug, Clone, Default, Serialize)]
pub struct ExternalToolReport {
    pub tool: String,
    pub found: bool,
    pub invoked: bool,
    pub exit_code: Option<i32>,
    pub output_paths: Vec<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// The binary that was run, absolute. This and `bin_source` are absent
    /// when no process was attempted for this entry.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bin: Option<PathBuf>,
    /// Where `bin` was found.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bin_source: Option<BinSource>,
    /// What the binary says its version is. Absent when it did not start or
    /// does not say, or the run was cancelled before it was asked.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

pub(super) fn not_found(tool: &str) -> ExternalToolReport {
    ExternalToolReport {
        tool: tool.to_string(),
        found: false,
        invoked: false,
        ..Default::default()
    }
}

/// A tool that was enabled and whose binary we never even looked for, because a
/// prerequisite from an earlier tool wasn't there. Reported as `found: true`:
/// the reason it didn't run has nothing to do with whether it is installed, and
/// silently omitting it from the manifest would be worse than saying so.
pub(super) fn skipped(tool: &str, reason: &str) -> ExternalToolReport {
    ExternalToolReport {
        tool: tool.to_string(),
        found: true,
        invoked: false,
        error: Some(reason.to_string()),
        ..Default::default()
    }
}

/// A tool, or one of its invocations, that was never started because the run
/// had been cancelled. `found: true` for the same reason as `skipped`: whether
/// it is installed was never the question.
pub(super) fn cancelled(tool: &str) -> ExternalToolReport {
    ExternalToolReport {
        tool: tool.to_string(),
        found: true,
        invoked: false,
        error: Some(crate::cancel::NOT_STARTED.to_string()),
        ..Default::default()
    }
}
