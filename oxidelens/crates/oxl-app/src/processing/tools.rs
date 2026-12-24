//! The suite's `tools` commands (`docs/tools/TriageSuite.md`): having the
//! TriageSuite binary look up, install and update Hayabusa and Takajo with
//! `tools status`, `tools install` and `tools update-rules`.
//!
//! The binary is run as the checks in `suite` are, and only when it has the
//! commands (`BinaryCheck::tools`). The decoders are total in the same way.

use super::suite::{
    decode_object, exit_text, output_with_progress, require_tools, shortened, BinSource,
    ConfigFinding, Suite,
};
use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// How long `tools status` gets: it asks GitHub for the latest versions, and
/// gives up on a silent one itself after about a minute.
pub const TOOLS_STATUS_TIMEOUT: Duration = Duration::from_secs(2 * 60);
/// How long `tools install` gets: two downloads, however slow the line, and a
/// rules update.
pub const TOOLS_INSTALL_TIMEOUT: Duration = Duration::from_secs(60 * 60);
/// How long `tools update-rules` gets: longer than the 10 minutes the suite
/// gives Hayabusa for it.
pub const TOOLS_UPDATE_RULES_TIMEOUT: Duration = Duration::from_secs(20 * 60);

/// `tools status --json`'s report.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
#[serde(default)]
pub struct ToolsStatus {
    /// Where the suite installs tools.
    pub folder: Option<String>,
    pub tools: Vec<ExternalTool>,
    /// What could not be found out, and why.
    pub note: Option<String>,
}

/// One tool in `ToolsStatus`. (`ToolStatus` is a tool's state in a run, and the
/// contract has one type of a name.)
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
#[serde(default)]
pub struct ExternalTool {
    /// `hayabusa` or `takajo`.
    pub tool: String,
    /// The version `tools install` installed, when it is still there.
    pub installed_version: Option<String>,
    /// What a run without a TOML would start.
    pub bin: Option<String>,
    pub bin_source: Option<BinSource>,
    pub rules_newest_utc: Option<String>,
    /// `null` when GitHub did not say; `ToolsStatus::note` has the reason.
    pub latest_version: Option<String>,
}

/// `tools install --json`'s report.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
#[serde(default)]
pub struct InstallReport {
    pub tools: Vec<ToolOutcome>,
    /// `null` when the rules were not touched.
    pub rules: Option<RulesOutcome>,
    /// Zips that cannot be used. Nothing was installed from them.
    pub refused: Vec<RefusedZip>,
    /// What `config check` says about the tools now installed.
    pub findings: Vec<ConfigFinding>,
}

/// What `tools install` did about one tool.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
#[serde(default)]
pub struct ToolOutcome {
    /// `hayabusa` or `takajo`.
    pub tool: String,
    pub status: OutcomeStatus,
    /// The version now current; `null` when it was not installed.
    pub version: Option<String>,
    /// The version an update replaced.
    pub previous: Option<String>,
    pub bin: Option<String>,
    /// Of the release zip.
    pub sha256: Option<String>,
    /// Why it was not installed.
    pub message: Option<String>,
}

/// `unknown` for a value this build does not know.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
#[serde(rename_all = "snake_case")]
pub enum OutcomeStatus {
    Installed,
    /// In place of another version.
    Updated,
    /// The latest version was there already.
    Current,
    /// There is no release for this platform.
    Unavailable,
    /// What was installed before, if anything, is still there.
    Failed,
    #[default]
    #[serde(other)]
    Unknown,
}

/// What became of Hayabusa's rules: `tools update-rules --json`'s report, and
/// part of an install's.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
#[serde(default)]
pub struct RulesOutcome {
    pub status: RulesStatus,
    /// When the newest rule now there was changed.
    pub newest_utc: Option<String>,
    /// Of the archive the analyst gave.
    pub sha256: Option<String>,
    /// Why they were not updated.
    pub message: Option<String>,
}

/// `unknown` for a value this build does not know.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
#[serde(rename_all = "snake_case")]
pub enum RulesStatus {
    Updated,
    Failed,
    /// There is no installed Hayabusa to update.
    Skipped,
    #[default]
    #[serde(other)]
    Unknown,
}

/// A zip that `tools install` refused.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
#[serde(default)]
pub struct RefusedZip {
    pub file: String,
    pub sha256: Option<String>,
    pub message: String,
}

/// `tools status --json`: which Hayabusa and Takajo a run without a TOML
/// would use, and the latest versions. The suite exits 3 with a report when
/// there is no Hayabusa.
pub fn tools_status(suite: &Suite) -> Result<ToolsStatus, String> {
    let args = tools_args("status", &[]);
    run_tools(
        suite,
        &args,
        TOOLS_STATUS_TIMEOUT,
        &mut |_| {},
        decode_tools_status,
    )
}

/// `tools install --json`: both tools' latest releases from GitHub, or only
/// what the zips `from` hold, without the network. `progress` gets each line
/// the suite prints on the way. A tool that failed or a zip that was refused
/// is in the report, with the reason, not an error.
pub fn tools_install(
    suite: &Suite,
    from: &[PathBuf],
    progress: &mut dyn FnMut(&str),
) -> Result<InstallReport, String> {
    run_tools(
        suite,
        &tools_install_args(from),
        TOOLS_INSTALL_TIMEOUT,
        progress,
        decode_install_report,
    )
}

/// `tools update-rules --json`: the installed Hayabusa's rules, from GitHub
/// or from the archive `from`. As `tools_install`.
pub fn tools_update_rules(
    suite: &Suite,
    from: Option<&Path>,
    progress: &mut dyn FnMut(&str),
) -> Result<RulesOutcome, String> {
    run_tools(
        suite,
        &tools_update_rules_args(from),
        TOOLS_UPDATE_RULES_TIMEOUT,
        progress,
        decode_rules_outcome,
    )
}

pub fn tools_install_args(from: &[PathBuf]) -> Vec<OsString> {
    let from: Vec<&Path> = from.iter().map(PathBuf::as_path).collect();
    tools_args("install", &from)
}

pub fn tools_update_rules_args(from: Option<&Path>) -> Vec<OsString> {
    tools_args("update-rules", from.as_slice())
}

/// Each path is one `--from=<path>` element, so one that starts with `-` is
/// still a path.
fn tools_args(command: &str, from: &[&Path]) -> Vec<OsString> {
    let mut args: Vec<OsString> = vec!["tools".into(), command.into(), "--json".into()];
    args.extend(from.iter().map(|path| {
        let mut arg = OsString::from("--from=");
        arg.push(path);
        arg
    }));
    args
}

fn run_tools<T>(
    suite: &Suite,
    args: &[OsString],
    timeout: Duration,
    progress: &mut dyn FnMut(&str),
    decode: fn(&[u8]) -> Option<T>,
) -> Result<T, String> {
    require_tools(suite)?;
    let named = suite.binary().display();
    let out = output_with_progress(suite.command(args), timeout, progress)
        .map_err(|why| format!("TriageSuite at {named} {why}"))?;
    match (out.code, decode(&out.stdout)) {
        (Some(0 | 2 | 3), Some(report)) => Ok(report),
        (code, _) => Err(format!(
            "TriageSuite at {named} did not report on its tools ({}){}",
            exit_text(code),
            error_line(&out.stderr)
        )),
    }
}

/// Why a `tools` command ended without a report: its `Error:` line, which
/// comes after the progress lines, or the last line when it has none.
fn error_line(stderr: &[u8]) -> String {
    const PREFIX: &str = "error:";
    let text = String::from_utf8_lossy(stderr);
    let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty()).rev();
    let reason = |line: &str| {
        let is_error = line
            .get(..PREFIX.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(PREFIX));
        is_error.then(|| line[PREFIX.len()..].to_string())
    };
    let last = lines.clone().next();
    match lines.find_map(reason).or(last.map(String::from)) {
        Some(why) => format!(": {}", shortened(&why, MAX_REASON_CHARS)),
        None => String::new(),
    }
}

/// Room for a message that names a long path or two.
const MAX_REASON_CHARS: usize = 1000;

/// `tools status --json`'s stdout as a report; `None` when it is not one.
pub fn decode_tools_status(stdout: &[u8]) -> Option<ToolsStatus> {
    decode_object(stdout)
}

/// `tools install --json`'s stdout as a report; `None` when it is not one.
pub fn decode_install_report(stdout: &[u8]) -> Option<InstallReport> {
    decode_object(stdout)
}

/// `tools update-rules --json`'s stdout as a report; `None` when it is not one.
pub fn decode_rules_outcome(stdout: &[u8]) -> Option<RulesOutcome> {
    decode_object(stdout)
}
